use base64::Engine;
use hudsucker::hyper::Uri;
use hudsucker::hyper::header::HeaderValue;
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::client::WebPkiServerVerifier;
use hudsucker::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use hudsucker::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use hudsucker::rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::rt::TokioIo;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::net::TcpStream;
use tower_service::Service;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone)]
pub struct ParentProxy {
    uri: Uri,
    auth: Option<HeaderValue>,
    no_proxy: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Parent {
    None,
    Chain(ParentProxy),
    Unsupported(String),
}

fn env_first(keys: &[&str]) -> Option<String> {
    keys.iter().filter_map(|k| std::env::var(k).ok()).map(|v| v.trim().to_string()).find(|v| !v.is_empty())
}

pub fn parent_from_env(own_port: Option<u16>) -> Parent {
    let Some(raw) = env_first(&["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]) else {
        return Parent::None;
    };
    let no_proxy = env_first(&["NO_PROXY", "no_proxy"]).unwrap_or_default();
    parse_parent(&raw, &no_proxy, own_port)
}

fn parse_parent(raw: &str, no_proxy: &str, own_port: Option<u16>) -> Parent {
    let full = if raw.contains("://") { raw.to_string() } else { format!("http://{raw}") };
    let Ok(parsed) = full.parse::<Uri>() else {
        return Parent::Unsupported("an unreadable proxy address".into());
    };
    let (Some(authority), Some(host)) = (parsed.authority(), parsed.host()) else {
        return Parent::Unsupported("an unreadable proxy address".into());
    };
    let port = parsed.port_u16().unwrap_or(80);
    let shown = format!("{}://{host}:{port}", parsed.scheme_str().unwrap_or("http"));
    if parsed.scheme_str() != Some("http") {
        return Parent::Unsupported(shown);
    }
    if own_port == Some(port) && is_loopback(host) {
        return Parent::None;
    }
    let auth = authority.as_str().rsplit_once('@').and_then(|(user, _)| {
        let token = base64::engine::general_purpose::STANDARD.encode(percent_decode(user));
        HeaderValue::from_str(&format!("Basic {token}")).ok()
    });
    let Ok(uri) = format!("http://{host}:{port}").parse::<Uri>() else {
        return Parent::Unsupported(shown);
    };
    let no_proxy = no_proxy.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect();
    Parent::Chain(ParentProxy { uri, auth, no_proxy })
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h.parse::<std::net::IpAddr>().map(|a| a.is_loopback()).unwrap_or(false)
}

impl ParentProxy {
    fn bypasses(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        is_loopback(&host)
            || self.no_proxy.iter().any(|e| {
                let e = e.trim_start_matches("*.").trim_start_matches('.');
                let e = match e.rsplit_once(':') {
                    Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => h,
                    _ => e,
                };
                e == "*" || host == e || host.ends_with(&format!(".{e}"))
            })
    }
}

pub fn notice(own_port: Option<u16>) -> Option<String> {
    match parent_from_env(own_port) {
        Parent::None => None,
        Parent::Chain(p) => Some(format!("forwarding upstream through your proxy {} (WebSocket connections still go direct)", p.uri.to_string().trim_end_matches('/'))),
        Parent::Unsupported(p) => Some(format!("your traffic already goes through {p}; wiretell can't chain to it yet and connects directly")),
    }
}

fn verifier_for(roots: RootCertStore) -> Result<Arc<WebPkiServerVerifier>, Error> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(aws_lc_rs::default_provider()))
        .build()
        .map_err(|e| Error::General(e.to_string()))
}

fn webpki_store() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

#[derive(Debug)]
struct SystemAsWell {
    public: Arc<WebPkiServerVerifier>,
    system: OnceLock<Option<Arc<WebPkiServerVerifier>>>,
}

impl SystemAsWell {
    fn system(&self) -> Option<&Arc<WebPkiServerVerifier>> {
        self.system
            .get_or_init(|| {
                let mut store = webpki_store();
                store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
                verifier_for(store).ok()
            })
            .as_ref()
    }
}

impl ServerCertVerifier for SystemAsWell {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, Error> {
        self.public.verify_server_cert(end_entity, intermediates, name, ocsp, now).or_else(|first| match self.system() {
            Some(v) => v.verify_server_cert(end_entity, intermediates, name, ocsp, now),
            None => Err(first),
        })
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.public.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.public.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.public.supported_verify_schemes()
    }
}

pub fn tls_config() -> anyhow::Result<ClientConfig> {
    let verifier = SystemAsWell { public: verifier_for(webpki_store())?, system: OnceLock::new() };
    Ok(ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

#[derive(Clone)]
pub struct Connector {
    direct: HttpConnector,
    parent: Option<Arc<ParentProxy>>,
}

impl Connector {
    pub fn new(own_port: u16) -> Connector {
        let mut direct = HttpConnector::new();
        direct.enforce_http(false);
        let parent = match parent_from_env(Some(own_port)) {
            Parent::Chain(p) => Some(Arc::new(p)),
            _ => None,
        };
        Connector { direct, parent }
    }
}

impl Service<Uri> for Connector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        match self.parent.as_ref().filter(|p| !p.bypasses(dst.host().unwrap_or(""))) {
            Some(p) => {
                let mut tunnel = Tunnel::new(p.uri.clone(), self.direct.clone());
                if let Some(auth) = &p.auth {
                    tunnel = tunnel.with_auth(auth.clone());
                }
                let connecting = tunnel.call(dst);
                Box::pin(async move { Ok(connecting.await?) })
            }
            None => {
                let connecting = self.direct.call(dst);
                Box::pin(async move { Ok(connecting.await?) })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(raw: &str, no_proxy: &str) -> ParentProxy {
        match parse_parent(raw, no_proxy, Some(7337)) {
            Parent::Chain(p) => p,
            other => panic!("expected a parent proxy, got {other:?}"),
        }
    }

    #[test]
    fn reads_parent_proxy_addresses() {
        let p = chain("user:p%40ss@proxy.corp:8080", "");
        assert_eq!(p.uri.to_string(), "http://proxy.corp:8080/");
        assert_eq!(p.auth.unwrap(), "Basic dXNlcjpwQHNz");
        assert!(matches!(parse_parent("socks5://proxy.corp:1080", "", None), Parent::Unsupported(_)));
        assert!(matches!(parse_parent("http://127.0.0.1:7337", "", Some(7337)), Parent::None));
    }

    #[test]
    fn honours_no_proxy() {
        let p = chain("http://proxy.corp:8080", "localhost,.internal.corp,*.lab,exact.host:443");
        for host in ["127.0.0.1", "localhost", "git.internal.corp", "a.lab", "exact.host"] {
            assert!(p.bypasses(host), "{host}");
        }
        for host in ["api.anthropic.com", "internal.corp.evil.com"] {
            assert!(!p.bypasses(host), "{host}");
        }
    }
}

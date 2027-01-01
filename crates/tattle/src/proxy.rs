use crate::capture::{FlowRecord, REQ_CAP, RES_CAP};
use crate::store::now;
use crate::writer::Msg;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hudsucker::hyper::{Method, Request, Response, StatusCode};
use hudsucker::tokio_tungstenite::tungstenite::Message;
use hudsucker::{Body, HttpContext, HttpHandler, Proxy, RequestOrResponse, WebSocketContext, WebSocketHandler};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

static NEXT_KEY: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct Tap {
    tx: Sender<Msg>,
    inflight: Arc<AtomicUsize>,
    cur: Option<(u64, Instant)>,
    gate: Option<Gate>,
}

pub type Gate = Arc<dyn Fn(std::net::SocketAddr, &str) -> bool + Send + Sync>;

fn content_length(h: &hudsucker::hyper::HeaderMap) -> usize {
    h.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0)
}

async fn read_body(mut body: Body, expected: usize) -> Result<Bytes, hudsucker::Error> {
    let mut buf = Vec::with_capacity(expected.min(REQ_CAP));
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(buf))
}

fn headers_vec(h: &hudsucker::hyper::HeaderMap) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).to_string()))
        .collect()
}

impl HttpHandler for Tap {
    async fn should_intercept_connect(&mut self, ctx: &HttpContext, req: &Request<Body>) -> bool {
        match &self.gate {
            Some(g) => g(ctx.client_addr, req.uri().authority().map(|a| a.as_str()).unwrap_or("")),
            None => true,
        }
    }

    async fn handle_request(&mut self, _ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        if req.method() == Method::CONNECT {
            return req.into();
        }
        if let Some(g) = &self.gate {
            if req.uri().scheme_str() != Some("https") && !g(_ctx.client_addr, "") {
                return req.into();
            }
        }
        let (mut parts, body) = req.into_parts();
        let started = Instant::now();
        let is_upgrade = parts
            .headers
            .get("upgrade")
            .and_then(|u| u.to_str().ok())
            .map(|u| u.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false);
        if is_upgrade {
            parts.headers.remove("sec-websocket-extensions");
        }
        let ts = now();
        let bytes = match read_body(body, content_length(&parts.headers)).await {
            Ok(b) => b,
            Err(e) => {
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Body::from(Full::new(Bytes::from(format!("wiretell: could not read request body: {e}")))))
                    .expect("response")
                    .into();
            }
        };
        let uri = &parts.uri;
        let host = uri
            .host()
            .map(String::from)
            .or_else(|| parts.headers.get("host").and_then(|h| h.to_str().ok()).map(|h| h.split(':').next().unwrap_or(h).to_string()))
            .unwrap_or_default();
        let scheme = uri.scheme_str().unwrap_or("http").to_string();
        let port = uri.port_u16().or(Some(if scheme == "https" { 443 } else { 80 }));
        let path = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
        let rec = FlowRecord {
            ts,
            method: parts.method.as_str().to_string(),
            scheme,
            host,
            port,
            path,
            http_version: format!("{:?}", parts.version),
            req_headers: headers_vec(&parts.headers),
            req_body: bytes.clone(),
            ..Default::default()
        };
        if is_upgrade {
            let mut rec = rec;
            rec.status = Some(101);
            let _ = self.tx.send(Msg::Flow(key, Box::new(rec)));
        } else {
            pending().lock().unwrap().insert(key, rec);
            self.cur = Some((key, started));
            self.inflight.fetch_add(1, Ordering::SeqCst);
        }
        Request::from_parts(parts, Body::from(Full::new(bytes))).into()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let Some((key, started)) = self.cur.take() else {
            return res;
        };
        let Some(mut rec) = pending().lock().unwrap().remove(&key) else {
            self.inflight.fetch_sub(1, Ordering::SeqCst);
            return res;
        };
        let (parts, body) = res.into_parts();
        rec.status = Some(parts.status.as_u16());
        rec.res_headers = headers_vec(&parts.headers);
        rec.duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        let _ = self.tx.send(Msg::Flow(key, Box::new(rec)));
        let tee = Tee {
            body,
            key,
            started,
            tx: self.tx.clone(),
            inflight: self.inflight.clone(),
            buf: Vec::new(),
            wire: 0,
            truncated: false,
            done: false,
            status: Some(parts.status.as_u16()),
        };
        Response::from_parts(parts, Body::from(http_body_util::combinators::BoxBody::new(tee)))
    }

    async fn handle_error(&mut self, _ctx: &HttpContext, err: hudsucker::hyper_util::client::legacy::Error) -> Response<Body> {
        if let Some((key, started)) = self.cur.take() {
            if let Some(mut rec) = pending().lock().unwrap().remove(&key) {
                rec.error = Some(error_chain(&err));
                rec.duration_ms = started.elapsed().as_secs_f64() * 1000.0;
                let _ = self.tx.send(Msg::Flow(key, Box::new(rec)));
            }
            self.inflight.fetch_sub(1, Ordering::SeqCst);
        }
        Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::empty())
            .expect("response")
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(x) = src {
        s.push_str(": ");
        s.push_str(&x.to_string());
        src = x.source();
    }
    s
}

fn pending() -> &'static Mutex<HashMap<u64, FlowRecord>> {
    static P: OnceLock<Mutex<HashMap<u64, FlowRecord>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

impl WebSocketHandler for Tap {
    async fn handle_message(&mut self, ctx: &WebSocketContext, msg: Message) -> Option<Message> {
        if let WebSocketContext::ClientToServer { dst, .. } = ctx {
            let body: Option<Bytes> = match &msg {
                Message::Text(t) => Some(Bytes::copy_from_slice(t.as_bytes())),
                Message::Binary(b) => Some(b.clone()),
                _ => None,
            };
            if let Some(body) = body {
                let scheme = match dst.scheme_str() {
                    Some("https") | Some("wss") => "wss",
                    _ => "ws",
                };
                let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
                let rec = FlowRecord {
                    ts: now(),
                    method: "WS".into(),
                    scheme: scheme.into(),
                    host: dst.host().unwrap_or("").to_string(),
                    port: dst.port_u16(),
                    path: dst.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into()),
                    http_version: "websocket".into(),
                    req_headers: vec![("content-type".into(), if matches!(msg, Message::Text(_)) { "application/json".into() } else { "application/octet-stream".into() })],
                    req_body: body,
                    ..Default::default()
                };
                let _ = self.tx.send(Msg::Flow(key, Box::new(rec)));
            }
        }
        Some(msg)
    }
}

struct Tee {
    body: Body,
    key: u64,
    started: Instant,
    tx: Sender<Msg>,
    inflight: Arc<AtomicUsize>,
    buf: Vec<u8>,
    wire: u64,
    truncated: bool,
    done: bool,
    status: Option<u16>,
}

impl Tee {
    fn finish(&mut self, error: Option<String>) {
        if self.done {
            return;
        }
        self.done = true;
        let _ = self.tx.send(Msg::Response {
            key: self.key,
            status: self.status,
            res_body: std::mem::take(&mut self.buf),
            res_wire_bytes: self.wire,
            res_truncated: self.truncated,
            duration_ms: self.started.elapsed().as_secs_f64() * 1000.0,
            error,
        });
        self.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        self.finish(None);
    }
}

impl hudsucker::hyper::body::Body for Tee {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hudsucker::hyper::body::Frame<Bytes>, Self::Error>>> {
        let polled = {
            let this = &mut *self;
            Pin::new(&mut this.body).poll_frame(cx)
        };
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.finish(None);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                let msg = e.to_string();
                self.finish(Some(msg));
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let this = &mut *self;
                    this.wire += data.len() as u64;
                    if this.buf.len() < RES_CAP {
                        let room = RES_CAP - this.buf.len();
                        this.buf.extend_from_slice(&data[..data.len().min(room)]);
                        if data.len() > room {
                            this.truncated = true;
                        }
                    } else {
                        this.truncated = true;
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hudsucker::hyper::body::SizeHint {
        self.body.size_hint()
    }
}

pub struct Running {
    pub port: u16,
    pub inflight: Arc<AtomicUsize>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Running {
    pub async fn stop(mut self) {
        if let Some(s) = self.shutdown.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), t).await;
        }
    }

    pub async fn drain(&self, max: std::time::Duration) {
        let start = Instant::now();
        while self.inflight.load(Ordering::SeqCst) > 0 && start.elapsed() < max {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

pub async fn start(listener: TcpListener, tx: Sender<Msg>) -> anyhow::Result<Running> {
    start_gated(listener, tx, None).await
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CaKind {
    Run,
    System,
}

pub async fn start_gated(listener: TcpListener, tx: Sender<Msg>, gate: Option<Gate>) -> anyhow::Result<Running> {
    start_scoped(listener, tx, gate, CaKind::Run).await
}

pub async fn start_scoped(listener: TcpListener, tx: Sender<Msg>, gate: Option<Gate>, kind: CaKind) -> anyhow::Result<Running> {
    let gate: Option<Gate> = match kind {
        CaKind::Run => gate,
        CaKind::System => {
            let ptx = tx.clone();
            let seen: Arc<std::sync::Mutex<HashMap<String, Instant>>> = Arc::new(std::sync::Mutex::new(HashMap::new()));
            Some(Arc::new(move |addr, auth: &str| {
                let mine = gate.as_ref().map(|g| g(addr, auth)).unwrap_or(true);
                if auth.is_empty() || !mine {
                    return mine;
                }
                if crate::ca::in_scope(auth) {
                    return true;
                }
                let (host, port) = match auth.rsplit_once(':') {
                    Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
                    None => (auth.to_string(), 443),
                };
                let mut m = seen.lock().unwrap();
                let fresh = m.get(&host).map(|t| t.elapsed() > Duration::from_secs(30)).unwrap_or(true);
                if fresh {
                    m.insert(host.clone(), Instant::now());
                    let _ = ptx.send(Msg::Passthrough { ts: crate::store::now(), host, port, reason: None });
                }
                false
            }))
        }
    };
    let port = listener.local_addr()?.port();
    let ca = match kind {
        CaKind::Run => crate::ca::authority()?,
        CaKind::System => crate::ca::system_authority()?,
    };
    let inflight = Arc::new(AtomicUsize::new(0));
    let tap = Tap { tx, inflight: inflight.clone(), cur: None, gate };
    let (stx, srx) = tokio::sync::oneshot::channel::<()>();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(ca)
        .with_http_connector(
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(crate::upstream::tls_config()?)
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .wrap_connector(crate::upstream::Connector::new(port)),
        )
        .with_websocket_connector(hudsucker::tokio_tungstenite::Connector::Rustls(Arc::new(crate::upstream::tls_config()?)))
        .with_http_handler(tap.clone())
        .with_websocket_handler(tap)
        .with_graceful_shutdown(async move {
            let _ = srx.await;
        })
        .build()?;
    let task = tokio::spawn(async move {
        if let Err(e) = proxy.start().await {
            eprintln!("wiretell: proxy stopped: {e}");
        }
    });
    Ok(Running { port, inflight, shutdown: Some(stx), task: Some(task) })
}

pub mod tls_watch {
    use crate::writer::Msg;
    use std::collections::HashMap;
    use std::sync::mpsc::Sender;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id};
    use tracing::{Event, Level, Subscriber};
    use tracing_subscriber::layer::{Context, Layer};
    use tracing_subscriber::registry::LookupSpan;

    pub struct TlsLayer {
        tx: Mutex<Sender<Msg>>,
        seen: Mutex<HashMap<String, Instant>>,
    }

    impl TlsLayer {
        pub fn new(tx: Sender<Msg>) -> TlsLayer {
            TlsLayer { tx: Mutex::new(tx), seen: Mutex::new(HashMap::new()) }
        }
    }

    struct UriField(String);

    #[derive(Default)]
    struct Fields {
        uri: Option<String>,
        message: Option<String>,
        error: Option<String>,
    }

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let s = format!("{value:?}");
            match field.name() {
                "uri" => self.uri = Some(s),
                "message" => self.message = Some(s),
                "error" => self.error = Some(s),
                _ => {}
            }
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            match field.name() {
                "uri" => self.uri = Some(value.to_string()),
                "message" => self.message = Some(value.to_string()),
                "error" => self.error = Some(value.to_string()),
                _ => {}
            }
        }
        fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
            if field.name() == "error" {
                self.error = Some(value.to_string());
            }
        }
    }

    impl<S> Layer<S> for TlsLayer
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
            if attrs.metadata().name() != "proxy" {
                return;
            }
            let mut f = Fields::default();
            attrs.record(&mut f);
            if let (Some(uri), Some(span)) = (f.uri, ctx.span(id)) {
                span.extensions_mut().insert(UriField(uri));
            }
        }

        fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
            if *event.metadata().level() != Level::ERROR {
                return;
            }
            let mut f = Fields::default();
            event.record(&mut f);
            let msg = f.message.unwrap_or_default();
            if !msg.contains("Failed to establish TLS connection") {
                return;
            }
            let mut authority = None;
            if let Some(scope) = ctx.event_scope(event) {
                for span in scope {
                    if let Some(u) = span.extensions().get::<UriField>() {
                        authority = Some(u.0.clone());
                        break;
                    }
                }
            }
            let Some(auth) = authority else { return };
            let auth = auth.trim_matches('"').to_string();
            let (host, port) = match auth.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
                None => (auth.clone(), 443),
            };
            {
                let mut seen = self.seen.lock().unwrap();
                if let Some(t) = seen.get(&host) {
                    if t.elapsed() < Duration::from_secs(30) {
                        return;
                    }
                }
                seen.insert(host.clone(), Instant::now());
            }
            let _ = self.tx.lock().unwrap().send(Msg::TlsFail {
                ts: crate::store::now(),
                host,
                port,
                error: f.error.unwrap_or(msg),
            });
        }
    }

    pub fn install(tx: Sender<Msg>) {
        use tracing_subscriber::prelude::*;
        let filter = tracing_subscriber::filter::Targets::new().with_target("hudsucker", Level::ERROR);
        let layer = TlsLayer::new(tx).with_filter(filter);
        let log = std::env::var("WIRETELL_LOG").ok().and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok());
        let reg = tracing_subscriber::registry().with(layer);
        match log {
            Some(f) => {
                let fmt = tracing_subscriber::fmt::layer()
                    .with_writer(Mutex::new(f))
                    .with_ansi(false)
                    .with_filter(tracing_subscriber::filter::Targets::new().with_target("hudsucker", Level::DEBUG));
                let _ = reg.with(fmt).try_init();
            }
            None => {
                let _ = reg.try_init();
            }
        }
    }
}

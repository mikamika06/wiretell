use anyhow::{Context, Result};
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, GeneralSubtree, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, NameConstraints,
};
use hudsucker::rustls::crypto::aws_lc_rs;
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::home;

pub const CA_NAME: &str = "wiretell local CA";
pub const SYSTEM_CA_NAME: &str = "wiretell AI-apps CA";

pub const SCOPE_DOMAINS: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "openai.com",
    "chatgpt.com",
    "oaiusercontent.com",
    "oaistatic.com",
    "sora.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "app-measurement.com",
    "google-analytics.com",
    "cursor.sh",
    "cursor.com",
    "cursorapi.com",
    "opencode.ai",
    "models.dev",
    "datadoghq.com",
    "datadoghq.eu",
    "browser-intake-datadoghq.com",
    "sentry.io",
    "statsig.com",
    "statsigapi.net",
    "featureassets.org",
    "prodregistryv2.org",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "mixpanel.com",
    "posthog.com",
    "growthbook.io",
    "launchdarkly.com",
    "intercom.io",
    "honeycomb.io",
];

pub fn in_scope(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let h = h.split(':').next().unwrap_or("");
    SCOPE_DOMAINS.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

pub fn ensure() -> Result<bool> {
    let cert = home::ca_cert();
    let key = home::ca_key();
    if cert.exists() && key.exists() {
        if !home::ca_bundle().exists() {
            write_bundle(&fs::read_to_string(&cert)?)?;
        }
        return Ok(false);
    }
    fs::create_dir_all(home::ca_dir())?;
    set_mode(&home::ca_dir(), 0o700);
    let kp = KeyPair::generate().context("generate CA key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    let host = hostname_short();
    dn.push(DnType::CommonName, format!("{CA_NAME} ({host})"));
    dn.push(DnType::OrganizationName, "wiretell");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = time_now();
    params.not_before = now - hudsucker_time_days(1);
    params.not_after = now + hudsucker_time_days(825);
    let cert_obj = params.self_signed(&kp).context("self-sign CA")?;
    let pem = cert_obj.pem();
    write_private(&key, kp.serialize_pem().as_bytes())?;
    fs::write(&cert, &pem)?;
    write_bundle(&pem)?;
    Ok(true)
}

fn hudsucker_time_days(d: i64) -> time_shim::Duration {
    time_shim::Duration::days(d)
}

fn time_now() -> time_shim::OffsetDateTime {
    time_shim::OffsetDateTime::now_utc()
}

mod time_shim {
    pub use ::time::{Duration, OffsetDateTime};
}

fn hostname_short() -> String {
    let mut buf = [0u8; 256];
    let r = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if r != 0 {
        return "this machine".into();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..end]).to_string();
    s.split('.').next().unwrap_or("this machine").to_string()
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

fn system_roots_pem() -> String {
    for p in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(s) = fs::read_to_string(p) {
            if s.contains("BEGIN CERTIFICATE") {
                return s;
            }
        }
    }
    if cfg!(target_os = "macos") {
        if let Ok(out) = std::process::Command::new("/usr/bin/security")
            .args([
                "find-certificate",
                "-a",
                "-p",
                "/System/Library/Keychains/SystemRootCertificates.keychain",
            ])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout).to_string();
            if s.contains("BEGIN CERTIFICATE") {
                return s;
            }
        }
    }
    String::new()
}

fn write_bundle(ca_pem: &str) -> Result<()> {
    let mut s = system_roots_pem();
    if !s.ends_with('\n') && !s.is_empty() {
        s.push('\n');
    }
    s.push_str(ca_pem);
    fs::write(home::ca_bundle(), s)?;
    Ok(())
}

pub fn ensure_system() -> Result<bool> {
    let cert = home::system_ca_cert();
    let key = home::system_ca_key();
    if cert.exists() && key.exists() {
        return Ok(false);
    }
    fs::create_dir_all(home::ca_dir())?;
    set_mode(&home::ca_dir(), 0o700);
    let kp = KeyPair::generate().context("generate system CA key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("{SYSTEM_CA_NAME} ({})", hostname_short()));
    dn.push(DnType::OrganizationName, "wiretell");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: SCOPE_DOMAINS.iter().map(|d| GeneralSubtree::DnsName(d.to_string())).collect(),
        excluded_subtrees: vec![],
    });
    let now = time_now();
    params.not_before = now - hudsucker_time_days(1);
    params.not_after = now + hudsucker_time_days(825);
    let cert_obj = params.self_signed(&kp).context("self-sign system CA")?;
    write_private(&key, kp.serialize_pem().as_bytes())?;
    fs::write(&cert, cert_obj.pem())?;
    Ok(true)
}

pub fn system_authority() -> Result<RcgenAuthority> {
    ensure_system()?;
    let key_pem = fs::read_to_string(home::system_ca_key())?;
    let cert_pem = fs::read_to_string(home::system_ca_cert())?;
    let kp = KeyPair::from_pem(&key_pem).context("parse system CA key")?;
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, kp).context("parse system CA cert")?;
    Ok(RcgenAuthority::new(issuer, 1000, aws_lc_rs::default_provider()))
}

pub fn authority() -> Result<RcgenAuthority> {
    ensure()?;
    let key_pem = fs::read_to_string(home::ca_key())?;
    let cert_pem = fs::read_to_string(home::ca_cert())?;
    let kp = KeyPair::from_pem(&key_pem).context("parse CA key")?;
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, kp).context("parse CA cert")?;
    Ok(RcgenAuthority::new(issuer, 1000, aws_lc_rs::default_provider()))
}

pub fn sha256_fingerprint_of(file: &std::path::Path) -> Option<String> {
    let out = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-fingerprint", "-sha256", "-in"])
        .arg(file)
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.split('=').nth(1).map(|x| x.trim().replace(':', ""))
}

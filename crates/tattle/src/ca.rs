use anyhow::{Context, Result};
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, GeneralSubtree, IsCa, Issuer, KeyPair,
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
    "claude.ai",
    "api.anthropic.com",
    "s-cdn.anthropic.com",
    "assets-proxy.anthropic.com",
    "bridge.claudeusercontent.com",
    "chatgpt.com",
    "chat.openai.com",
    "api.openai.com",
    "gemini.google.com",
    "robinfrontend-pa.googleapis.com",
    "play.googleapis.com",
    "speechs3proto2-pa.googleapis.com",
];

pub const SYSTEM_CA_DAYS: i64 = 14;
const RUN_CA_DAYS: i64 = 30;
const RENEW_BEFORE_DAYS: i64 = 2;

pub fn in_scope(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let h = h.split(':').next().unwrap_or("");
    SCOPE_DOMAINS.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

fn meta_path(cert: &Path) -> std::path::PathBuf {
    cert.with_extension("json")
}

fn scope_tag() -> String {
    SCOPE_DOMAINS.join(",")
}

pub fn expires_at(cert: &Path) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(meta_path(cert)).ok()?).ok()?;
    v["not_after"].as_i64()
}

fn still_good(cert: &Path, key: &Path, scoped: bool) -> bool {
    if !cert.exists() || !key.exists() {
        return false;
    }
    let Ok(text) = fs::read_to_string(meta_path(cert)) else { return false };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return false };
    let left = v["not_after"].as_i64().unwrap_or(0) - time_now().unix_timestamp();
    if left < RENEW_BEFORE_DAYS * 86400 {
        return false;
    }
    !scoped || v["scope"].as_str() == Some(scope_tag().as_str())
}

fn retire(cert: &Path, key: &Path) {
    let _ = fs::remove_file(key);
    let _ = fs::remove_file(cert);
    let _ = fs::remove_file(meta_path(cert));
}

fn write_meta(cert: &Path, not_after: i64, scoped: bool) -> Result<()> {
    let v = serde_json::json!({
        "created": time_now().unix_timestamp(),
        "not_after": not_after,
        "scope": if scoped { scope_tag() } else { String::new() },
    });
    fs::write(meta_path(cert), serde_json::to_vec_pretty(&v)?)?;
    Ok(())
}

fn created_label() -> String {
    let d = time_now().date();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

pub fn ensure() -> Result<bool> {
    for old in ["tattle-ca.key", "tattle-ca.pem"] {
        let _ = fs::remove_file(home::ca_dir().join(old));
    }
    let cert = home::ca_cert();
    let key = home::ca_key();
    if still_good(&cert, &key, false) {
        if !home::ca_bundle().exists() {
            write_bundle(&fs::read_to_string(&cert)?)?;
        }
        return Ok(false);
    }
    retire(&cert, &key);
    home::ensure()?;
    fs::create_dir_all(home::ca_dir())?;
    set_mode(&home::ca_dir(), 0o700);
    let kp = KeyPair::generate().context("generate CA key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("{CA_NAME} (created {})", created_label()));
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
    params.not_after = now + hudsucker_time_days(RUN_CA_DAYS);
    let cert_obj = params.self_signed(&kp).context("self-sign CA")?;
    let pem = cert_obj.pem();
    write_private(&key, kp.serialize_pem().as_bytes())?;
    fs::write(&cert, &pem)?;
    write_meta(&cert, params.not_after.unix_timestamp(), false)?;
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
    if still_good(&cert, &key, true) {
        return Ok(false);
    }
    retire(&cert, &key);
    home::ensure()?;
    fs::create_dir_all(home::ca_dir())?;
    set_mode(&home::ca_dir(), 0o700);
    let kp = KeyPair::generate().context("generate system CA key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("{SYSTEM_CA_NAME} (created {})", created_label()));
    dn.push(DnType::OrganizationName, "wiretell");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: SCOPE_DOMAINS.iter().map(|d| GeneralSubtree::DnsName(d.to_string())).collect(),
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([0, 0, 0, 0], 0)),
            GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix([0; 16], 0)),
        ],
    });
    let now = time_now();
    params.not_before = now - hudsucker_time_days(1);
    params.not_after = now + hudsucker_time_days(SYSTEM_CA_DAYS);
    let cert_obj = params.self_signed(&kp).context("self-sign system CA")?;
    write_private(&key, kp.serialize_pem().as_bytes())?;
    fs::write(&cert, cert_obj.pem())?;
    write_meta(&cert, params.not_after.unix_timestamp(), true)?;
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

pub fn expiry_label(cert: &Path) -> String {
    expires_at(cert)
        .and_then(|t| time_shim::OffsetDateTime::from_unix_timestamp(t).ok())
        .map(|d| format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day()))
        .unwrap_or_else(|| "unknown".into())
}

pub fn trust_warning() -> String {
    format!(
        "While it is trusted, any program running as you that can read {} can make certificates your Mac accepts for these {} hosts (and their subdomains) until it expires on {}: {}. It cannot sign for any other name or for an IP address. `wiretell untrust` removes it.",
        home::tilde(&home::system_ca_key()),
        SCOPE_DOMAINS.len(),
        expiry_label(&home::system_ca_cert()),
        SCOPE_DOMAINS.join(", ")
    )
}

pub fn check() -> Result<i32> {
    use hudsucker::rcgen::SanType;
    ensure_system()?;
    let cert_path = home::system_ca_cert();
    let key_pem = fs::read_to_string(home::system_ca_key())?;
    let cert_pem = fs::read_to_string(&cert_path)?;
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, KeyPair::from_pem(&key_pem)?)?;
    let dir = std::env::temp_dir().join(format!("wiretell-ca-check-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    set_mode(&dir, 0o700);
    let mut names: Vec<(String, bool)> = SCOPE_DOMAINS.iter().map(|d| (d.to_string(), true)).collect();
    for n in ["mail.google.com", "accounts.google.com", "oauth2.googleapis.com", "storage.googleapis.com", "console.anthropic.com", "platform.openai.com", "o1.ingest.sentry.io", "app.datadoghq.com", "github.com", "bank.example.com", "1.1.1.1", "2606:4700:4700::1111"] {
        names.push((n.to_string(), false));
    }
    println!("Signs a test certificate for each name with the wiretell AI-apps CA and asks {} whether it is valid.", if cfg!(target_os = "macos") { "macOS (security verify-cert)" } else { "openssl" });
    println!("CA {} · expires {}", home::tilde(&cert_path), expiry_label(&cert_path));
    let mut wrong = 0;
    for (name, expect) in &names {
        let leaf_kp = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![match name.parse::<std::net::IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(name.as_str().try_into()?),
        }];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name.as_str());
        params.distinguished_name = dn;
        let now = time_now();
        params.not_before = now - hudsucker_time_days(1);
        params.not_after = now + hudsucker_time_days(1);
        let leaf = params.signed_by(&leaf_kp, &issuer)?;
        let f = dir.join("leaf.pem");
        fs::write(&f, leaf.pem())?;
        let ok = if cfg!(target_os = "macos") {
            std::process::Command::new("/usr/bin/security")
                .args(["verify-cert", "-p", "basic", "-L", "-n", "-q", "-c"])
                .arg(&f)
                .arg("-r")
                .arg(&cert_path)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            std::process::Command::new("openssl")
                .arg("verify")
                .arg("-CAfile")
                .arg(&cert_path)
                .arg(&f)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        if ok != *expect {
            wrong += 1;
        }
        println!("  {:<34} {}{}", name, if ok { "accepted" } else { "rejected" }, if ok != *expect { "   UNEXPECTED" } else { "" });
    }
    let _ = fs::remove_dir_all(&dir);
    if wrong == 0 {
        println!("all as expected: only the {} listed hosts are accepted", SCOPE_DOMAINS.len());
        Ok(0)
    } else {
        println!("{wrong} unexpected results");
        Ok(1)
    }
}

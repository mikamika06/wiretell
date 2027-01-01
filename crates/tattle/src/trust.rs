use crate::{ca, home, undo};
use anyhow::{Context, Result, bail};
use base64::Engine;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

const SECURITY: &str = "/usr/bin/security";
const OLD_CA_NAMES: &[&str] = &[ca::CA_NAME, "tattle local CA"];

pub fn login_keychain() -> PathBuf {
    home::user_home().join("Library/Keychains/login.keychain-db")
}

fn sha256(data: &[u8]) -> Vec<u8> {
    use hudsucker::rustls::SupportedCipherSuite;
    match hudsucker::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        SupportedCipherSuite::Tls13(s) => s.common.hash_provider.hash(data).as_ref().to_vec(),
        _ => Vec::new(),
    }
}

pub fn spki_sha256_b64() -> Result<String> {
    use hudsucker::rcgen::PublicKeyData;
    ca::ensure_system()?;
    let key_pem = std::fs::read_to_string(home::system_ca_key())?;
    let kp = hudsucker::rcgen::KeyPair::from_pem(&key_pem).context("parse the system CA key")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sha256(&kp.subject_public_key_info())))
}

pub fn system_bundle() -> Result<PathBuf> {
    ca::ensure()?;
    ca::ensure_system()?;
    let path = home::ca_dir().join("system-bundle.pem");
    let run_ca = std::fs::read_to_string(home::ca_cert())?;
    let roots = std::fs::read_to_string(home::ca_bundle())?.replace(&run_ca, "");
    let mut s = roots.trim_end().to_string();
    s.push('\n');
    s.push_str(&std::fs::read_to_string(home::system_ca_cert())?);
    std::fs::write(&path, s)?;
    Ok(path)
}

fn pem_sha1(pem_path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/openssl").args(["x509", "-noout", "-fingerprint", "-sha1", "-in"]).arg(pem_path).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.split('=').nth(1).map(|x| x.trim().replace(':', "").to_ascii_uppercase())
}

fn file_sha1(p: &Path) -> Option<String> {
    if p.exists() { pem_sha1(p) } else { None }
}

pub struct KeychainCert {
    pub sha1: String,
    pub pem: String,
    pub old_name: bool,
}

pub fn keychain_certs() -> Vec<KeychainCert> {
    let mut certs = keychain_certs_named(ca::SYSTEM_CA_NAME, false);
    for n in OLD_CA_NAMES {
        certs.extend(keychain_certs_named(n, true));
    }
    certs
}

fn keychain_certs_named(name: &str, old_name: bool) -> Vec<KeychainCert> {
    let out = match Command::new(SECURITY).args(["find-certificate", "-a", "-Z", "-p", "-c", name]).arg(login_keychain()).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut certs = Vec::new();
    let mut sha1 = None;
    let mut pem = String::new();
    let mut in_pem = false;
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("SHA-1 hash:") {
            sha1 = Some(h.trim().to_ascii_uppercase());
        } else if line.starts_with("-----BEGIN CERTIFICATE") {
            in_pem = true;
            pem.clear();
            pem.push_str(line);
            pem.push('\n');
        } else if in_pem {
            pem.push_str(line);
            pem.push('\n');
            if line.starts_with("-----END CERTIFICATE") {
                in_pem = false;
                if let Some(h) = sha1.take() {
                    certs.push(KeychainCert { sha1: h, pem: pem.clone(), old_name });
                }
            }
        }
    }
    certs
}

pub fn has_trust_settings() -> bool {
    let out = match Command::new(SECURITY).arg("dump-trust-settings").stderr(std::process::Stdio::null()).output() {
        Ok(o) => o,
        Err(_) => return false,
    };
    String::from_utf8_lossy(&out.stdout).lines().any(|l| {
        l.trim_start().starts_with("Cert ") && (l.contains(ca::SYSTEM_CA_NAME) || OLD_CA_NAMES.iter().any(|n| l.contains(n)))
    })
}

pub fn is_trusted() -> bool {
    if !home::system_ca_cert().exists() {
        return false;
    }
    Command::new(SECURITY)
        .args(["verify-cert", "-L", "-q", "-p", "ssl", "-c"])
        .arg(home::system_ca_cert())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn trust() -> Result<i32> {
    if !cfg!(target_os = "macos") {
        bail!("wiretell trust is for macOS; on Linux wiretell run passes its CA to the child process only");
    }
    ca::ensure_system()?;
    let cert = home::system_ca_cert();
    if is_trusted() {
        println!("the wiretell AI-apps CA is already trusted ({})", home::tilde(&cert));
        return Ok(0);
    }
    let sha1 = file_sha1(&cert).context("could not read the CA fingerprint")?;
    undo::add_change(json!({
        "kind": "trust",
        "sha1": sha1,
        "keychain": login_keychain().display().to_string(),
        "cert": cert.display().to_string(),
    }))?;
    println!("Adding the wiretell AI-apps CA to your login keychain, trusted for TLS only.");
    println!("{}", ca::trust_warning());
    println!("It is valid for {} days; after that `wiretell open` makes a new one and reads the apps again only after you run `wiretell trust` once more.", ca::SYSTEM_CA_DAYS);
    println!("macOS asks for your password now, and again when you untrust it.");
    let st = Command::new(SECURITY)
        .args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"])
        .arg(login_keychain())
        .arg(&cert)
        .status()?;
    if !st.success() {
        bail!("security add-trusted-cert failed; nothing is trusted (the record stays in state.json so `wiretell undo` can clean up)");
    }
    println!("trusted: {} (SHA-1 {sha1})", home::tilde(&cert));
    Ok(0)
}

pub fn untrust() -> Result<i32> {
    let lines = untrust_all()?;
    if lines.is_empty() {
        println!("no wiretell CA is in the keychain");
    }
    for l in lines {
        println!("{l}");
    }
    Ok(0)
}

pub fn untrust_all() -> Result<Vec<String>> {
    let mut did = Vec::new();
    if !cfg!(target_os = "macos") {
        return Ok(did);
    }
    let in_keychain = keychain_certs();
    let mut wanted: Vec<String> = undo::changes()
        .iter()
        .filter(|e| e["kind"].as_str() == Some("trust"))
        .filter_map(|e| e["sha1"].as_str().map(|s| s.to_ascii_uppercase()))
        .collect();
    wanted.extend(file_sha1(&home::system_ca_cert()));
    wanted.extend(file_sha1(&home::ca_cert()));
    wanted.extend(in_keychain.iter().filter(|c| c.old_name).map(|c| c.sha1.clone()));
    wanted.sort();
    wanted.dedup();
    let mut trust_left = has_trust_settings();
    for c in in_keychain.iter().filter(|c| wanted.contains(&c.sha1)) {
        let short = &c.sha1[..8.min(c.sha1.len())];
        if trust_left {
            let tmp = std::env::temp_dir().join(format!("wiretell-untrust-{}.pem", std::process::id()));
            std::fs::write(&tmp, &c.pem)?;
            let st = Command::new(SECURITY).arg("remove-trusted-cert").arg(&tmp).stderr(std::process::Stdio::null()).status();
            let _ = std::fs::remove_file(&tmp);
            if matches!(st, Ok(s) if s.success()) {
                did.push(format!("removed the trust setting for the wiretell CA {short}"));
            }
            trust_left = has_trust_settings();
        }
        let st = Command::new(SECURITY).args(["delete-certificate", "-Z", &c.sha1]).arg(login_keychain()).status()?;
        if st.success() {
            did.push(format!("deleted the wiretell CA {short} from the login keychain"));
        } else {
            bail!("security delete-certificate -Z {} failed", c.sha1);
        }
    }
    let others: Vec<&KeychainCert> = in_keychain.iter().filter(|c| !wanted.contains(&c.sha1)).collect();
    if !others.is_empty() {
        did.push(format!(
            "left {} wiretell CA(s) of another WIRETELL_HOME in the keychain: {}",
            others.len(),
            others.iter().map(|c| c.sha1.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    if undo::changes().iter().any(|e| e["kind"].as_str() == Some("trust")) {
        undo::update(|c| c.retain(|e| e["kind"].as_str() != Some("trust")))?;
    }
    Ok(did)
}

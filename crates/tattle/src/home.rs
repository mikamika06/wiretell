use std::path::PathBuf;

pub fn home() -> PathBuf {
    for k in ["WIRETELL_HOME", "TATTLE_HOME"] {
        if let Ok(h) = std::env::var(k) {
            if !h.is_empty() {
                return PathBuf::from(h);
            }
        }
    }
    user_home().join(".wiretell")
}

pub fn user_home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn ca_dir() -> PathBuf {
    home().join("ca")
}

pub fn ca_cert() -> PathBuf {
    ca_dir().join("wiretell-ca.pem")
}

pub fn ca_key() -> PathBuf {
    ca_dir().join("wiretell-ca.key")
}

pub fn system_ca_cert() -> PathBuf {
    ca_dir().join("wiretell-system-ca.pem")
}

pub fn system_ca_key() -> PathBuf {
    ca_dir().join("wiretell-system-ca.key")
}

pub fn ca_bundle() -> PathBuf {
    ca_dir().join("bundle.pem")
}

pub fn db() -> PathBuf {
    home().join("flows.db")
}

pub fn state() -> PathBuf {
    home().join("state.json")
}

pub fn run_dir() -> PathBuf {
    home().join("run")
}

pub fn tilde(p: &std::path::Path) -> String {
    let h = user_home();
    match p.strip_prefix(&h) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => p.display().to_string(),
    }
}

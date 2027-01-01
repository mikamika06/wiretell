use crate::{home, sysproxy, trust};
use anyhow::Result;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

fn lock_file() -> Result<fs::File> {
    fs::create_dir_all(home::home())?;
    let f = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(home::home().join("state.lock"))?;
    unsafe {
        libc::flock(f.as_raw_fd(), libc::LOCK_EX);
    }
    Ok(f)
}

pub fn load() -> Value {
    fs::read_to_string(home::state())
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(|v| v.get("changes").map(|c| c.is_array()).unwrap_or(false))
        .unwrap_or_else(|| json!({"version": 1, "changes": []}))
}

fn save(v: &Value) -> Result<()> {
    let path = home::state();
    let changes_empty = v["changes"].as_array().map(|a| a.is_empty()).unwrap_or(true);
    if changes_empty {
        let _ = fs::remove_file(&path);
        return Ok(());
    }
    let tmp = path.with_extension("json.tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(serde_json::to_string_pretty(v)?.as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn update<T>(f: impl FnOnce(&mut Vec<Value>) -> T) -> Result<T> {
    let _lock = lock_file()?;
    let mut v = load();
    let mut changes = v["changes"].as_array().cloned().unwrap_or_default();
    let out = f(&mut changes);
    v["changes"] = Value::Array(changes);
    save(&v)?;
    Ok(out)
}

pub fn changes() -> Vec<Value> {
    load()["changes"].as_array().cloned().unwrap_or_default()
}

pub fn add_change(mut entry: Value) -> Result<String> {
    let id = format!(
        "{}-{}-{}",
        entry["kind"].as_str().unwrap_or("change"),
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    );
    entry["id"] = json!(id);
    entry["at"] = json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    update(|c| c.push(entry))?;
    Ok(id)
}

pub fn remove_change(id: &str) -> Result<()> {
    update(|c| c.retain(|e| e["id"].as_str() != Some(id)))
}

pub fn pid_alive(pid: i32) -> bool {
    pid > 0 && (unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

pub fn pid_args(pid: i32) -> Option<String> {
    let out = std::process::Command::new("/bin/ps").args(["-ww", "-o", "args=", "-p", &pid.to_string()]).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn is_wiretell(pid: i32) -> bool {
    match pid_args(pid) {
        Some(a) => {
            let exe = a.split_whitespace().next().unwrap_or("");
            Path::new(exe).file_name().map(|n| n.to_string_lossy().starts_with("wiretell") || n.to_string_lossy().starts_with("tattle")).unwrap_or(false)
        }
        None => false,
    }
}

fn stop_pid(pid: i32, wait: Duration) -> bool {
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let start = Instant::now();
    while start.elapsed() < wait {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    std::thread::sleep(Duration::from_millis(200));
    !pid_alive(pid)
}

pub struct ProxyFile {
    pub path: std::path::PathBuf,
    pub v: Value,
}

pub fn proxy_files() -> Vec<ProxyFile> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(home::run_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if !name.starts_with("proxy-") || !name.ends_with(".json") {
                continue;
            }
            if let Some(v) = fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
                out.push(ProxyFile { path: p, v });
            }
        }
    }
    out
}

pub fn undo(purge: bool) -> Result<i32> {
    let mut did: Vec<String> = Vec::new();
    let mut failed = false;
    for pf in proxy_files() {
        let pid = pf.v["pid"].as_i64().unwrap_or(0) as i32;
        let port = pf.v["port"].as_i64().unwrap_or(0);
        let app = pf.v["app"].as_str().or(pf.v["app_id"].as_str()).unwrap_or("?").to_string();
        let session = pf.v["session"].as_i64().unwrap_or(0);
        if pid_alive(pid) && is_wiretell(pid) {
            if stop_pid(pid, Duration::from_secs(8)) {
                did.push(format!("stopped wiretell proxy pid {pid} ({app}, port {port}, session {session})"));
            } else {
                did.push(format!("could not stop wiretell proxy pid {pid}"));
                failed = true;
            }
        } else {
            did.push(format!("removed stale pid file for port {port} ({app})"));
        }
        let _ = fs::remove_file(&pf.path);
        if pf.v["method"].as_str() == Some("chromium") {
            let app_pid = pf.v["app_pid"].as_i64().unwrap_or(0) as i32;
            let marker = pf.v["marker"].as_str().unwrap_or("");
            if app_pid > 0 && !marker.is_empty() && pid_alive(app_pid) && pid_args(app_pid).map(|a| a.contains(marker)).unwrap_or(false) {
                if stop_pid(app_pid, Duration::from_secs(15)) {
                    did.push(format!("quit {app} (pid {app_pid}): it was started through the wiretell proxy and has no network without it"));
                } else {
                    did.push(format!("could not quit {app} (pid {app_pid}); quit it yourself, it points at a stopped proxy"));
                    failed = true;
                }
            }
        }
    }
    for e in changes() {
        let kind = e["kind"].as_str().unwrap_or("");
        let id = e["id"].as_str().unwrap_or("").to_string();
        if kind == "autoproxy" {
            let owner = e["owner_pid"].as_i64().unwrap_or(0) as i32;
            if pid_alive(owner) && is_wiretell(owner) {
                stop_pid(owner, Duration::from_secs(8));
            }
            if !changes().iter().any(|x| x["id"].as_str() == Some(id.as_str())) {
                continue;
            }
            match sysproxy::restore(&e, sysproxy::pick_elevation(false).unwrap_or(sysproxy::Elevation::None)) {
                Ok(msg) => {
                    did.push(msg);
                    let _ = remove_change(&id);
                }
                Err(err) => {
                    did.push(format!("could not restore the system proxy on {}: {err:#}", e["service"].as_str().unwrap_or("?")));
                    failed = true;
                }
            }
        }
    }
    match trust::untrust_all() {
        Ok(lines) => did.extend(lines),
        Err(err) => {
            did.push(format!("could not remove the wiretell CA from the keychain: {err:#}"));
            failed = true;
        }
    }
    let ca_dir = home::ca_dir();
    if ca_dir.exists() {
        fs::remove_dir_all(&ca_dir)?;
        did.push(format!("deleted the CA files in {}", home::tilde(&ca_dir)));
    }
    if purge {
        let db = home::db();
        let mut removed = false;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let p = std::path::PathBuf::from(format!("{}{}", db.display(), suffix));
            if p.exists() {
                fs::remove_file(&p)?;
                removed = true;
            }
        }
        if removed {
            did.push(format!("deleted the captured data {}", home::tilde(&db)));
        }
    }
    if let Ok(rd) = fs::read_dir(home::run_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            let n = p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            if n.ends_with(".log") || n.starts_with("ready-") {
                let _ = fs::remove_file(&p);
            }
        }
    }
    if changes().is_empty() {
        let _ = fs::remove_file(home::state());
        let _ = fs::remove_file(home::home().join("state.lock"));
    }
    let _ = fs::remove_dir(home::run_dir());
    if purge {
        if fs::remove_dir(home::home()).is_ok() {
            did.push(format!("removed {}", home::tilde(&home::home())));
        }
    }
    if did.is_empty() {
        println!("nothing to undo");
    } else {
        for d in &did {
            println!("{d}");
        }
    }
    println!("system proxy now: {}", sysproxy::describe_current());
    Ok(if failed { 1 } else { 0 })
}

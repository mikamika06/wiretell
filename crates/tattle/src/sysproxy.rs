use crate::undo;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const NETWORKSETUP: &str = "/usr/sbin/networksetup";

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("could not run {cmd}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() || text.contains("** Error") {
        bail!("{cmd} {}: {}", args.join(" "), text.trim());
    }
    Ok(text)
}

pub fn primary_service() -> Result<String> {
    let route = run("/sbin/route", &["-n", "get", "default"])?;
    let iface = route
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:").map(|s| s.trim().to_string()))
        .context("no default route")?;
    let order = run(NETWORKSETUP, &["-listnetworkserviceorder"])?;
    let mut current: Option<String> = None;
    for line in order.lines() {
        let l = line.trim();
        if l.starts_with("(Hardware Port:") {
            if l.contains(&format!("Device: {iface})")) {
                if let Some(name) = current.take() {
                    return Ok(name);
                }
            }
        } else if l.starts_with('(') {
            if let Some((num, name)) = l[1..].split_once(") ") {
                if num.chars().all(|c| c.is_ascii_digit()) {
                    current = Some(name.to_string());
                } else {
                    current = None;
                }
            }
        }
    }
    bail!("no enabled network service uses {iface} (the default route)")
}

pub struct AutoProxy {
    pub url: Option<String>,
    pub enabled: bool,
}

pub fn get_auto(service: &str) -> Result<AutoProxy> {
    let out = run(NETWORKSETUP, &["-getautoproxyurl", service])?;
    let mut url = None;
    let mut enabled = false;
    for l in out.lines() {
        if let Some(u) = l.strip_prefix("URL:") {
            let u = u.trim();
            if u != "(null)" && !u.is_empty() {
                url = Some(u.to_string());
            }
        } else if let Some(e) = l.strip_prefix("Enabled:") {
            enabled = e.trim().eq_ignore_ascii_case("yes");
        }
    }
    Ok(AutoProxy { url, enabled })
}

pub fn live_autoproxy_owner() -> Option<Value> {
    undo::changes()
        .into_iter()
        .find(|e| e["kind"].as_str() == Some("autoproxy") && undo::pid_alive(e["owner_pid"].as_i64().unwrap_or(0) as i32))
}

pub fn restore_stale(elevation: Elevation) -> Vec<String> {
    let mut did = Vec::new();
    for e in undo::changes() {
        if e["kind"].as_str() != Some("autoproxy") {
            continue;
        }
        if undo::pid_alive(e["owner_pid"].as_i64().unwrap_or(0) as i32) {
            continue;
        }
        match restore(&e, elevation) {
            Ok(msg) => {
                did.push(msg);
                let _ = undo::remove_change(e["id"].as_str().unwrap_or(""));
            }
            Err(err) => did.push(format!("{err:#}")),
        }
    }
    did
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Elevation {
    None,
    Sudo,
    Dialog,
}

pub fn needs_admin() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return false;
    }
    let out = Command::new("/usr/bin/security")
        .args(["authorizationdb", "read", "system.services.systemconfiguration.network"])
        .stderr(std::process::Stdio::null())
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).contains("authenticate-admin"),
        Err(_) => true,
    }
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

const GUARD: &str = r#"S="$1"; URL="$2"; PREV="$3"; PREVON="$4"; W="$5"; DONE="$6"
N=/usr/sbin/networksetup
restore() {
  CUR=$($N -getautoproxyurl "$S" | sed -n 's/^URL: //p')
  if [ "$CUR" = "$URL" ]; then
    if [ -n "$PREV" ]; then $N -setautoproxyurl "$S" "$PREV"; [ "$PREVON" = 1 ] || $N -setautoproxystate "$S" off
    else $N -setautoproxystate "$S" off; fi
  fi
}
trap 'restore; exit 0' TERM INT HUP
$N -setautoproxyurl "$S" "$URL" || exit 1
while kill -0 "$W" 2>/dev/null && [ ! -e "$DONE" ]; do sleep 1; done
restore"#;

fn guard_command(service: &str, url: &str, prev: &AutoProxy, watch_pid: i32) -> String {
    format!(
        "/bin/sh -c {} wiretell-guard {} {} {} {} {} {}",
        sh_quote(GUARD),
        sh_quote(service),
        sh_quote(url),
        sh_quote(prev.url.as_deref().unwrap_or("")),
        if prev.enabled { "1" } else { "0" },
        watch_pid,
        sh_quote(&guard_done_path(watch_pid).display().to_string())
    )
}

pub fn guard_done_path(pid: i32) -> std::path::PathBuf {
    crate::home::run_dir().join(format!("guard-done-{pid}"))
}

fn restore_command(service: &str, prev_url: Option<&str>, prev_enabled: bool) -> String {
    let n = NETWORKSETUP;
    match prev_url {
        Some(u) if prev_enabled => format!("{n} -setautoproxyurl {} {}", sh_quote(service), sh_quote(u)),
        Some(u) => format!("{n} -setautoproxyurl {s} {} && {n} -setautoproxystate {s} off", sh_quote(u), s = sh_quote(service)),
        None => format!("{n} -setautoproxystate {} off", sh_quote(service)),
    }
}

fn applescript_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn run_elevated(shell: &str, elevation: Elevation, background: bool) -> Result<()> {
    match elevation {
        Elevation::None => {
            let st = Command::new("/bin/sh").arg("-c").arg(if background { format!("{shell} >/dev/null 2>&1 &") } else { shell.to_string() }).status()?;
            if !st.success() {
                bail!("{shell} failed");
            }
        }
        Elevation::Sudo => {
            let mut c = Command::new("/usr/bin/sudo");
            if background {
                c.arg("-b");
            }
            let st = c.args(["/bin/sh", "-c"]).arg(if background { format!("exec >/dev/null 2>&1; {shell}") } else { shell.to_string() }).status()?;
            if !st.success() {
                bail!("sudo was refused or failed");
            }
        }
        Elevation::Dialog => {
            let inner = if background { format!("{shell} >/dev/null 2>&1 &") } else { shell.to_string() };
            let script = format!(
                "do shell script {} with prompt {} with administrator privileges",
                applescript_string(&inner),
                applescript_string("wiretell changes the proxy setting for one app capture and puts it back when the app quits.")
            );
            let st = Command::new("/usr/bin/osascript").arg("-e").arg(script).status()?;
            if !st.success() {
                bail!("the administrator prompt was cancelled or failed");
            }
        }
    }
    Ok(())
}

pub fn pick_elevation(dialog_allowed: bool) -> Option<Elevation> {
    use std::io::IsTerminal;
    if !needs_admin() {
        Some(Elevation::None)
    } else if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        Some(Elevation::Sudo)
    } else if dialog_allowed {
        Some(Elevation::Dialog)
    } else {
        None
    }
}

pub fn apply_pac(service: &str, url: &str, app: &str, watch_pid: i32, elevation: Option<Elevation>) -> Result<String> {
    let prev = get_auto(service)?;
    let guard = guard_command(service, url, &prev, watch_pid);
    let Some(elevation) = elevation else {
        bail!(
            "changing the proxy setting on this Mac needs an administrator password, and there is no terminal to ask in. Run wiretell open in a terminal, or pass --admin-prompt for a macOS password dialog."
        );
    };
    let id = undo::add_change(json!({
        "kind": "autoproxy",
        "service": service,
        "prev_url": prev.url,
        "prev_enabled": prev.enabled,
        "url": url,
        "owner_pid": watch_pid,
        "app": app,
        "elevated": elevation != Elevation::None,
    }))?;
    if elevation == Elevation::Sudo {
        eprintln!("wiretell: {app} follows the macOS proxy setting; changing it needs your administrator password (asked once, it is put back when {app} quits).");
    }
    if let Err(e) = run_elevated(&guard, elevation, true) {
        let _ = undo::remove_change(&id);
        return Err(e);
    }
    let start = Instant::now();
    loop {
        let now = get_auto(service)?;
        if now.url.as_deref() == Some(url) && now.enabled {
            return Ok(id);
        }
        if start.elapsed() > Duration::from_secs(15) {
            let _ = undo::remove_change(&id);
            bail!("the proxy setting on {service} did not change");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub fn wait_restored(e: &Value, max: Duration) -> bool {
    let Some(service) = e["service"].as_str() else { return true };
    let ours = e["url"].as_str().unwrap_or("");
    let start = Instant::now();
    loop {
        match get_auto(service) {
            Ok(cur) if cur.url.as_deref() != Some(ours) || !cur.enabled => return true,
            Err(_) => return false,
            _ => {}
        }
        if start.elapsed() > max {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn restore(e: &Value, elevation: Elevation) -> Result<String> {
    let service = e["service"].as_str().context("no service in state entry")?;
    let ours = e["url"].as_str().unwrap_or("");
    let prev_url = e["prev_url"].as_str().filter(|s| !s.is_empty());
    let prev_enabled = e["prev_enabled"].as_bool().unwrap_or(false);
    let cur = get_auto(service)?;
    if cur.url.as_deref() != Some(ours) || !cur.enabled {
        return Ok(format!("system proxy on {service}: already back (automatic proxy {})", if cur.enabled { "on" } else { "off" }));
    }
    let cmd = restore_command(service, prev_url, prev_enabled);
    let elevation = if needs_admin() { elevation } else { Elevation::None };
    if elevation == Elevation::None && needs_admin() {
        bail!("the system proxy on {service} still points at wiretell; restoring it needs an administrator password. Run: sudo /bin/sh -c {}", sh_quote(&cmd));
    }
    run_elevated(&cmd, elevation, false)?;
    let after = get_auto(service)?;
    Ok(format!(
        "restored the system proxy on {service}: automatic proxy {}{}",
        if after.enabled { "on " } else { "off" },
        if after.enabled { after.url.unwrap_or_default() } else { String::new() }
    ))
}

pub fn describe_current() -> String {
    let out = match Command::new("/usr/sbin/scutil").arg("--proxy").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return "unknown".into(),
    };
    let mut on = Vec::new();
    let mut pac = None;
    for l in out.lines() {
        let l = l.trim();
        if let Some((k, v)) = l.split_once(" : ") {
            match (k, v) {
                ("HTTPEnable", "1") => on.push("http"),
                ("HTTPSEnable", "1") => on.push("https"),
                ("SOCKSEnable", "1") => on.push("socks"),
                ("ProxyAutoConfigEnable", "1") => on.push("pac"),
                ("ProxyAutoDiscoveryEnable", "1") => on.push("wpad"),
                ("ProxyAutoConfigURLString", u) => pac = Some(u.to_string()),
                _ => {}
            }
        }
    }
    if on.is_empty() {
        "no proxy (scutil --proxy)".into()
    } else {
        format!("{} {}", on.join(","), if on.contains(&"pac") { pac.unwrap_or_default() } else { String::new() }).trim().to_string()
    }
}

pub fn pac_script(proxy_port: u16, hosts: &[String]) -> String {
    let list = hosts.iter().map(|h| format!("\"{}\"", h.trim_start_matches('.'))).collect::<Vec<_>>().join(",");
    format!(
        "function FindProxyForURL(url, host) {{\n  host = host.toLowerCase();\n  if (isPlainHostName(host) || host == \"localhost\" || shExpMatch(host, \"127.*\") || shExpMatch(host, \"10.*\") || shExpMatch(host, \"192.168.*\") || shExpMatch(host, \"169.254.*\") || shExpMatch(host, \"*.local\") || host == \"::1\") return \"DIRECT\";\n  var hosts = [{list}];\n  if (hosts.length == 0) return \"PROXY 127.0.0.1:{proxy_port}; DIRECT\";\n  for (var i = 0; i < hosts.length; i++) {{\n    if (host == hosts[i] || dnsDomainIs(host, \".\" + hosts[i])) return \"PROXY 127.0.0.1:{proxy_port}; DIRECT\";\n  }}\n  return \"DIRECT\";\n}}\n"
    )
}

pub async fn serve_pac(listener: tokio::net::TcpListener, body: String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((mut sock, _)) = listener.accept().await else { continue };
        let body = body.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut got = 0;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while got < buf.len() {
                let n = match tokio::time::timeout_at(deadline, sock.read(&mut buf[got..])).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => break,
                };
                got += n;
                if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            if !buf[..got].starts_with(b"HEAD") {
                let _ = sock.write_all(body.as_bytes()).await;
            }
            let _ = sock.shutdown().await;
        });
    }
}

#[cfg(target_os = "macos")]
const SOCKET_FDINFO_SIZE: usize = 792;
#[cfg(target_os = "macos")]
const OFF_FAMILY: usize = 184;
#[cfg(target_os = "macos")]
const OFF_KIND: usize = 256;
#[cfg(target_os = "macos")]
const OFF_FPORT: usize = 264;
#[cfg(target_os = "macos")]
const OFF_LPORT: usize = 268;
#[cfg(target_os = "macos")]
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;

#[cfg(target_os = "macos")]
fn all_pids() -> Vec<i32> {
    let mut buf = vec![0i32; 16384];
    let n = unsafe { libc::proc_listallpids(buf.as_mut_ptr() as *mut libc::c_void, (buf.len() * 4) as libc::c_int) };
    if n <= 0 {
        return Vec::new();
    }
    buf.truncate(n as usize);
    buf.retain(|p| *p > 0);
    buf
}

#[cfg(target_os = "macos")]
pub fn pid_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(String::from_utf8_lossy(&buf).to_string())
}

#[cfg(target_os = "macos")]
type RespFn = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;

#[cfg(target_os = "macos")]
fn responsible(pid: i32) -> i32 {
    static F: std::sync::OnceLock<Option<RespFn>> = std::sync::OnceLock::new();
    let f = F.get_or_init(|| {
        let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_get_pid_responsible_for_pid".as_ptr()) };
        if p.is_null() { None } else { Some(unsafe { std::mem::transmute::<*mut libc::c_void, RespFn>(p) }) }
    });
    match f {
        Some(f) => unsafe { f(pid) },
        None => pid,
    }
}

#[cfg(target_os = "macos")]
fn read_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[cfg(target_os = "macos")]
fn has_socket(pid: i32, lport: u16, fport: u16) -> bool {
    let need = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return false;
    }
    let cap = need as usize / std::mem::size_of::<libc::proc_fdinfo>() + 64;
    let mut fds: Vec<libc::proc_fdinfo> = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; cap];
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr() as *mut libc::c_void,
            (cap * std::mem::size_of::<libc::proc_fdinfo>()) as libc::c_int,
        )
    };
    if got <= 0 {
        return false;
    }
    let count = got as usize / std::mem::size_of::<libc::proc_fdinfo>();
    let mut buf = [0u8; SOCKET_FDINFO_SIZE];
    for fd in &fds[..count] {
        if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let r = unsafe {
            libc::proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr() as *mut libc::c_void, SOCKET_FDINFO_SIZE as libc::c_int)
        };
        if r < SOCKET_FDINFO_SIZE as libc::c_int {
            continue;
        }
        let family = read_i32(&buf, OFF_FAMILY);
        let kind = read_i32(&buf, OFF_KIND);
        if (family != libc::AF_INET && family != libc::AF_INET6) || (kind != 1 && kind != 2) {
            continue;
        }
        let fp = u16::from_be(read_i32(&buf, OFF_FPORT) as u16);
        let lp = u16::from_be(read_i32(&buf, OFF_LPORT) as u16);
        if lp == lport && fp == fport {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
fn all_pids() -> Vec<i32> {
    Vec::new()
}

#[cfg(not(target_os = "macos"))]
pub fn pid_path(_pid: i32) -> Option<String> {
    None
}

#[cfg(not(target_os = "macos"))]
fn responsible(pid: i32) -> i32 {
    pid
}

#[cfg(not(target_os = "macos"))]
fn has_socket(_pid: i32, _lport: u16, _fport: u16) -> bool {
    false
}

pub struct AppProcs {
    prefix: String,
    proxy_port: u16,
    cache: Mutex<(Option<Instant>, Vec<i32>)>,
    verdicts: Mutex<std::collections::HashMap<u16, (bool, Instant)>>,
}

impl AppProcs {
    pub fn new(bundle: &Path, proxy_port: u16) -> AppProcs {
        let mut prefix = bundle.display().to_string();
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        AppProcs { prefix, proxy_port, cache: Mutex::new((None, Vec::new())), verdicts: Mutex::new(Default::default()) }
    }

    pub fn scan(&self) -> Vec<i32> {
        let all = all_pids();
        let mut set: Vec<i32> = all.iter().copied().filter(|p| pid_path(*p).map(|x| x.starts_with(&self.prefix)).unwrap_or(false)).collect();
        let mut more = Vec::new();
        for p in &all {
            if set.contains(p) {
                continue;
            }
            let r = responsible(*p);
            if r != *p && set.contains(&r) {
                more.push(*p);
            }
        }
        set.extend(more);
        set
    }

    fn pids(&self, force: bool) -> (Vec<i32>, bool) {
        let mut c = self.cache.lock().unwrap();
        let stale = c.0.map(|t| t.elapsed() > Duration::from_millis(if force { 300 } else { 5000 })).unwrap_or(true);
        if stale {
            c.1 = self.scan();
            c.0 = Some(Instant::now());
            return (c.1.clone(), true);
        }
        (c.1.clone(), false)
    }

    pub fn owns(&self, client: SocketAddr) -> bool {
        let lport = client.port();
        if let Some((v, t)) = self.verdicts.lock().unwrap().get(&lport) {
            if t.elapsed() < Duration::from_secs(2) {
                return *v;
            }
        }
        let (pids, fresh) = self.pids(false);
        let mut v = pids.iter().any(|p| has_socket(*p, lport, self.proxy_port));
        if !v && !fresh {
            let (again, rescanned) = self.pids(true);
            if rescanned {
                v = again.iter().filter(|p| !pids.contains(p)).any(|p| has_socket(*p, lport, self.proxy_port));
            }
        }
        let mut m = self.verdicts.lock().unwrap();
        if m.len() > 4096 {
            m.clear();
        }
        m.insert(lport, (v, Instant::now()));
        v
    }
}

pub fn hosts_for(app_id: &str) -> Vec<String> {
    let common = [
        "sentry.io", "datadoghq.com", "datadoghq.eu", "statsig.com", "statsigapi.net", "featuregates.org", "featureassets.org",
        "prodregistryv2.org", "segment.io", "segment.com", "amplitude.com", "mixpanel.com", "launchdarkly.com", "intercom.io",
        "intercomcdn.com", "livekit.cloud", "crashlytics.com", "app-measurement.com", "firebaseio.com", "firebaselogging-pa.googleapis.com",
        "appsflyer.com", "branch.io", "braze.com", "bugsnag.com", "posthog.com", "honeycomb.io", "newrelic.com", "growthbook.io",
    ];
    let own: &[&str] = match app_id {
        "chatgpt" | "chatgpt-classic" => &["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "openaiapi-site.azureedge.net", "workos.com", "auth0.com"],
        "claude-desktop" => &["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "growthbook.io"],
        "gemini-desktop" => &[
            "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "google-analytics.com", "googletagmanager.com",
            "doubleclick.net", "gvt1.com", "gvt2.com", "ggpht.com",
        ],
        "cursor" => &["cursor.sh", "cursor.com", "cursorapi.com"],
        _ => &[],
    };
    if own.is_empty() {
        return Vec::new();
    }
    own.iter().chain(common.iter()).map(|s| s.to_string()).collect()
}

use crate::writer::{Writer, WriterCfg};
use crate::{ca, home, proxy, run, store, sysproxy, trust, undo};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Method {
    Chromium,
    System,
}

impl Method {
    fn as_str(&self) -> &'static str {
        match self {
            Method::Chromium => "chromium",
            Method::System => "system",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CertSwitch {
    Spki,
    IgnoreAll,
    None,
}

pub struct Target {
    pub id: String,
    pub name: String,
    pub bundle: PathBuf,
    pub exe: PathBuf,
    pub bundle_id: String,
    pub method: Method,
    pub cert: CertSwitch,
}

impl Target {
    fn needs_trust(&self) -> bool {
        self.method == Method::System || self.cert == CertSwitch::None
    }
}

const KNOWN: &[(&str, &str, &str)] = &[
    ("chatgpt", "ChatGPT.app", "chatgpt"),
    ("chatgpt-classic", "ChatGPT Classic.app", "chatgpt-classic"),
    ("classic", "ChatGPT Classic.app", "chatgpt-classic"),
    ("claude", "Claude.app", "claude-desktop"),
    ("claude-desktop", "Claude.app", "claude-desktop"),
    ("gemini", "Gemini.app", "gemini-desktop"),
    ("gemini-desktop", "Gemini.app", "gemini-desktop"),
    ("cursor", "Cursor.app", "cursor"),
];

fn plist_value(bundle: &Path, key: &str) -> Option<String> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(bundle.join("Contents/Info.plist"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn is_chromium(bundle: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(bundle.join("Contents/Frameworks")) else { return false };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().map(|x| x == "framework").unwrap_or(false) {
            for sub in ["Resources/resources.pak", "Versions/Current/Resources/resources.pak", "Versions/A/Resources/resources.pak"] {
                if p.join(sub).exists() {
                    return true;
                }
            }
        }
    }
    false
}

fn ids_for(bundle_id: &str) -> Option<(&'static str, &'static str)> {
    Some(match bundle_id {
        "com.openai.codex" => ("chatgpt", "ChatGPT"),
        "com.openai.chat" => ("chatgpt-classic", "ChatGPT Classic"),
        "com.anthropic.claudefordesktop" => ("claude-desktop", "Claude"),
        "com.google.GeminiMacOS" => ("gemini-desktop", "Gemini"),
        "com.todesktop.230313mzl4w4u92" => ("cursor", "Cursor"),
        _ => return None,
    })
}

fn cert_switch_for(app_id: &str) -> CertSwitch {
    match app_id {
        "claude-desktop" => CertSwitch::None,
        _ => CertSwitch::Spki,
    }
}

pub fn resolve(arg: &str) -> Result<Target> {
    let key = arg.trim().to_ascii_lowercase().replace(' ', "-");
    let key = key.trim_end_matches(".app").to_string();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if arg.contains('/') {
        candidates.push(PathBuf::from(arg));
    } else {
        let file = KNOWN.iter().find(|k| k.0 == key).map(|k| k.1.to_string()).unwrap_or_else(|| format!("{}.app", arg.trim().trim_end_matches(".app")));
        candidates.push(Path::new("/Applications").join(&file));
        candidates.push(home::user_home().join("Applications").join(&file));
        if let Ok(rd) = std::fs::read_dir("/Applications") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.to_ascii_lowercase().trim_end_matches(".app").replace(' ', "-") == key {
                    candidates.push(e.path());
                }
            }
        }
    }
    let bundle = candidates
        .into_iter()
        .find(|p| p.join("Contents/Info.plist").exists())
        .with_context(|| format!("no app called {arg:?} (try chatgpt, chatgpt-classic, claude, gemini, cursor, or a path to an .app)"))?;
    let bundle = bundle.canonicalize().unwrap_or(bundle);
    let exe_name = plist_value(&bundle, "CFBundleExecutable").context("the app has no CFBundleExecutable")?;
    let bundle_id = plist_value(&bundle, "CFBundleIdentifier").unwrap_or_default();
    let (id, name) = match ids_for(&bundle_id) {
        Some((i, n)) => (i.to_string(), n.to_string()),
        None => (
            "other".to_string(),
            plist_value(&bundle, "CFBundleName").unwrap_or_else(|| bundle.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()),
        ),
    };
    let method = if is_chromium(&bundle) { Method::Chromium } else { Method::System };
    Ok(Target { cert: cert_switch_for(&id), id, name, exe: bundle.join("Contents/MacOS").join(exe_name), bundle, bundle_id, method })
}

pub fn processes() -> Vec<(i32, String)> {
    let out = match Command::new("/bin/ps").args(["-axww", "-o", "pid=,args="]).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let (pid, args) = l.split_once(' ')?;
            Some((pid.parse().ok()?, args.trim_start().to_string()))
        })
        .collect()
}

fn instances(exe: &Path) -> Vec<(i32, String)> {
    let exe_s = exe.display().to_string();
    processes()
        .into_iter()
        .filter(|(pid, args)| {
            (args == &exe_s || args.starts_with(&format!("{exe_s} "))) && sysproxy::pid_path(*pid).map(|p| p == exe_s).unwrap_or(true)
        })
        .collect()
}

fn marker_for(method: Method, port: u16) -> String {
    match method {
        Method::Chromium => format!("--proxy-server=http://127.0.0.1:{port}"),
        Method::System => String::new(),
    }
}

fn captured_by_tattle(args: &str) -> Option<Value> {
    undo::proxy_files().into_iter().map(|p| p.v).find(|v| {
        let m = v["marker"].as_str().unwrap_or("");
        !m.is_empty() && args.contains(m) && undo::pid_alive(v["pid"].as_i64().unwrap_or(0) as i32)
    })
}

fn ask(q: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("{q} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn quit_pid(pid: i32, wait: Duration) -> bool {
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let start = Instant::now();
    while start.elapsed() < wait {
        if !undo::pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

pub struct OpenOpts {
    pub app: String,
    pub project: Option<PathBuf>,
    pub restart: bool,
    pub background: bool,
    pub all_hosts: bool,
    pub ignore_cert_errors: bool,
}

pub fn open(o: OpenOpts) -> Result<i32> {
    if !cfg!(target_os = "macos") {
        bail!("tattle open works on macOS only; on Linux use `tattle run` or `tattle proxy`");
    }
    let t = resolve(&o.app)?;
    ca::ensure()?;
    for msg in sysproxy::restore_stale() {
        eprintln!("tattle: {msg} (left over from a capture that did not finish)");
    }
    let project = run::project_for(o.project.as_deref());
    let running = instances(&t.exe);
    let mut attach_pid: Option<i32> = None;
    if let Some((pid, args)) = running.first() {
        if let Some(v) = captured_by_tattle(args) {
            println!(
                "{} is already captured by tattle: session {} on 127.0.0.1:{} (pid {pid})",
                t.name,
                v["session"].as_i64().unwrap_or(0),
                v["port"].as_i64().unwrap_or(0)
            );
            return Ok(0);
        }
        let restart = o.restart || ask(&format!("{} is running (pid {pid}). Quit it and reopen it through tattle?", t.name));
        if restart {
            eprintln!("tattle: quitting {} (pid {pid})", t.name);
            if !quit_pid(*pid, Duration::from_secs(20)) {
                bail!("{} (pid {pid}) did not quit within 20 s; quit it yourself and run this again", t.name);
            }
            std::thread::sleep(Duration::from_millis(800));
        } else if t.method == Method::System {
            attach_pid = Some(*pid);
            eprintln!(
                "tattle: {} is already running (pid {pid}); capturing its new connections only. Use --restart to see its startup traffic.",
                t.name
            );
        } else {
            bail!(
                "{} is running (pid {pid}) and must be restarted for tattle to see its traffic. Quit it first, or run: tattle open {} --restart",
                t.name,
                o.app
            );
        }
    }
    if t.method == Method::System {
        if let Some(e) = sysproxy::live_autoproxy_owner() {
            bail!(
                "another capture ({}) already uses the system proxy; stop it first (quit that app or run tattle undo)",
                e["app"].as_str().unwrap_or("?")
            );
        }
    }
    std::fs::create_dir_all(home::run_dir())?;
    let nonce = format!("{}-{}", std::process::id(), chrono::Local::now().format("%H%M%S%3f"));
    let ready = home::run_dir().join(format!("ready-{nonce}.json"));
    let log = home::run_dir().join(format!("{}-{nonce}.log", t.id));
    let logf = std::fs::File::create(&log)?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("app-proxy")
        .arg("--bundle")
        .arg(&t.bundle)
        .arg("--ready")
        .arg(&ready);
    if let Some(p) = &project {
        cmd.arg("--project").arg(p);
    }
    if let Some(p) = attach_pid {
        cmd.arg("--app-pid").arg(p.to_string());
    }
    if o.all_hosts {
        cmd.arg("--all-hosts");
    }
    cmd.stdin(Stdio::null()).stdout(logf.try_clone()?).stderr(logf);
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("could not start the tattle proxy")?;
    let start = Instant::now();
    let info: Value = loop {
        if let Some(v) = std::fs::read_to_string(&ready).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
            break v;
        }
        if let Ok(Some(st)) = child.try_wait() {
            let tail = std::fs::read_to_string(&log).unwrap_or_default();
            bail!("the tattle proxy exited ({st}) before it was ready: {}", tail.trim());
        }
        if start.elapsed() > Duration::from_secs(20) {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            bail!("the tattle proxy did not start within 20 s (log: {})", log.display());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = std::fs::remove_file(&ready);
    if let Some(err) = info["error"].as_str() {
        let _ = child.wait();
        bail!("{err}");
    }
    let port = info["port"].as_u64().unwrap_or(0) as u16;
    let session = info["session"].as_i64().unwrap_or(0);
    let proxy_pid = child.id() as i32;
    if attach_pid.is_none() {
        let mut open = Command::new("/usr/bin/open");
        if o.background {
            open.args(["-g", "-j"]);
        }
        open.arg("-n").arg("-a").arg(&t.bundle);
        let mut args: Vec<String> = Vec::new();
        if t.method == Method::Chromium {
            for (k, v) in run::proxy_env(port) {
                open.arg("--env").arg(format!("{k}={v}"));
            }
            args.push(marker_for(Method::Chromium, port));
            match (o.ignore_cert_errors, t.cert) {
                (_, CertSwitch::None) => {}
                (true, _) | (_, CertSwitch::IgnoreAll) => args.push("--ignore-certificate-errors".into()),
                (false, CertSwitch::Spki) => args.push(format!("--ignore-certificate-errors-spki-list={}", trust::spki_sha256_b64()?)),
            }
        }
        if !args.is_empty() {
            open.arg("--args").args(&args);
        }
        let st = open.status().context("could not run open")?;
        if !st.success() {
            unsafe {
                libc::kill(proxy_pid, libc::SIGTERM);
            }
            bail!("open -a {} failed ({st})", t.bundle.display());
        }
    }
    let pidfile = home::run_dir().join(format!("proxy-{port}.json"));
    let mut app_pid = attach_pid.map(|p| p as i64);
    let start = Instant::now();
    while app_pid.is_none() && start.elapsed() < Duration::from_secs(30) {
        app_pid = std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v["app_pid"].as_i64());
        if app_pid.is_none() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    println!("tattle: capturing {} through 127.0.0.1:{port} (session {session})", t.name);
    match app_pid {
        Some(p) => println!("  app pid  {p}"),
        None => println!("  app      not seen yet; the proxy waits up to 90 s for it to start"),
    }
    match t.method {
        Method::Chromium => println!(
            "  method   Chromium switches ({}), no system changes",
            match (o.ignore_cert_errors, t.cert) {
                (_, CertSwitch::None) => "--proxy-server only; the app refuses certificate switches",
                (true, _) | (_, CertSwitch::IgnoreAll) => "--ignore-certificate-errors",
                (false, CertSwitch::Spki) => "certificate check limited to the tattle CA",
            }
        ),
        Method::System => println!(
            "  method   temporary system proxy (PAC on {}), only {} processes are decrypted; restored when it quits",
            info["service"].as_str().unwrap_or("?"),
            t.name
        ),
    }
    if t.needs_trust() && !info["trusted"].as_bool().unwrap_or(false) {
        println!("  note     the tattle CA is not trusted yet, so tattle lists hosts only and passes content through. Run `tattle trust` once to see content.");
    }
    if let Some(p) = &project {
        println!("  project  {}", home::tilde(p));
    }
    println!("  watch    tattle log --session {session}");
    println!("  stop     quit {}, or run tattle undo", t.name);
    Ok(0)
}

pub struct ServeOpts {
    pub bundle: PathBuf,
    pub ready: PathBuf,
    pub project: Option<PathBuf>,
    pub app_pid: Option<i32>,
    pub all_hosts: bool,
}

fn write_json(path: &Path, v: &Value) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, v.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

pub fn serve(o: ServeOpts) -> Result<()> {
    let ready = o.ready.clone();
    match serve_inner(o) {
        Ok(()) => Ok(()),
        Err(e) => {
            if !ready.exists() {
                write_json(&ready, &json!({"error": format!("{e:#}")}));
            }
            Err(e)
        }
    }
}

fn serve_inner(o: ServeOpts) -> Result<()> {
    let t = resolve(&o.bundle.display().to_string())?;
    ca::ensure()?;
    let db = home::db();
    let conn = store::open(&db)?;
    let project_s = o.project.as_ref().map(|p| p.display().to_string());
    let command = format!("tattle open {} [{}]", t.bundle.display(), t.method.as_str());
    let sid = store::create_session(
        &conn,
        &store::NewSession {
            app_id: &t.id,
            app: &t.name,
            mode: "open",
            command: Some(&command),
            project: project_s.as_deref(),
            pid: None,
            proxy_port: None,
        },
    )?;
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let writer = Writer::spawn(WriterCfg { db: db.clone(), session_id: sid, app_id: t.id.clone(), project: o.project.clone() })?;
    proxy::tls_watch::install(writer.sender());
    let listener = rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
    let port = listener.local_addr()?.port();
    let mut change_id: Option<String> = None;
    let mut service = String::new();
    let mut trusted = false;
    let mut pac_port = 0u16;
    if t.needs_trust() {
        trusted = trust::is_trusted();
    }
    let running = if t.needs_trust() {
        let procs = if t.method == Method::System { Some(Arc::new(sysproxy::AppProcs::new(&t.bundle, port))) } else { None };
        let tx = std::sync::Mutex::new(writer.sender());
        let seen = std::sync::Mutex::new(std::collections::HashMap::<String, Instant>::new());
        let gate_trusted = trusted;
        let gate: proxy::Gate = Arc::new(move |client, authority| {
            if let Some(procs) = &procs {
                if !procs.owns(client) {
                    return false;
                }
            }
            if authority.is_empty() || gate_trusted {
                return true;
            }
            let (host, p) = match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
                None => (authority.to_string(), 443),
            };
            let mut s = seen.lock().unwrap();
            if s.get(&host).map(|t| t.elapsed() > Duration::from_secs(30)).unwrap_or(true) {
                s.insert(host.clone(), Instant::now());
                let _ = tx.lock().unwrap().send(crate::writer::Msg::TlsFail {
                    ts: store::now(),
                    host,
                    port: p,
                    error: "not decrypted: the tattle CA is not trusted on this Mac (run `tattle trust`); host seen, content passed through".into(),
                });
            }
            false
        });
        let r = rt.block_on(proxy::start_gated(listener, writer.sender(), if trusted && t.method == Method::Chromium { None } else { Some(gate) }))?;
        if t.method == Method::Chromium {
            r
        } else {
        let pac_listener = rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        pac_port = pac_listener.local_addr()?.port();
        let hosts = if o.all_hosts { Vec::new() } else { sysproxy::hosts_for(&t.id) };
        rt.spawn(sysproxy::serve_pac(pac_listener, sysproxy::pac_script(port, &hosts)));
        service = sysproxy::primary_service()?;
        let url = format!("http://127.0.0.1:{pac_port}/tattle-{sid}.pac");
        change_id = Some(sysproxy::apply_pac(&service, &url, &t.name)?);
        println!("system proxy: PAC {url} on {service}");
        r
        }
    } else {
        rt.block_on(proxy::start(listener, writer.sender()))?
    };
    store::update_session_port(&conn, sid, port as i64, None)?;
    std::fs::create_dir_all(home::run_dir())?;
    let pidfile = home::run_dir().join(format!("proxy-{port}.json"));
    let marker = marker_for(t.method, port);
    let mut pf = json!({
        "pid": std::process::id(),
        "port": port,
        "app_id": t.id,
        "app": t.name,
        "session": sid,
        "mode": "open",
        "method": t.method.as_str(),
        "bundle": t.bundle.display().to_string(),
        "bundle_id": t.bundle_id,
        "marker": marker,
        "pac_port": pac_port,
        "app_pid": o.app_pid,
    });
    write_json(&pidfile, &pf);
    write_json(&o.ready, &json!({"port": port, "session": sid, "service": service, "trusted": trusted}));
    println!("tattle proxy for {} on 127.0.0.1:{port} (session {sid})", t.name);
    let exe_s = t.exe.display().to_string();
    let app_pid = o.app_pid;
    let outcome = rt.block_on(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).expect("signal");
        let mut app_pid = app_pid;
        let started = Instant::now();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break "interrupted",
                _ = term.recv() => break "stopped",
                _ = hup.recv() => break "stopped",
                _ = tokio::time::sleep(Duration::from_millis(1000)) => {
                    match app_pid {
                        None => {
                            let found = instances(Path::new(&exe_s)).into_iter().find(|(_, a)| marker.is_empty() || a.contains(&marker));
                            if let Some((pid, _)) = found {
                                app_pid = Some(pid);
                                pf["app_pid"] = json!(pid);
                                write_json(&pidfile, &pf);
                                let _ = store::update_session_port(&conn, sid, port as i64, Some(pid as i64));
                                println!("app pid {pid}");
                            } else if started.elapsed() > Duration::from_secs(90) {
                                break "app never started";
                            }
                        }
                        Some(pid) => {
                            if !undo::pid_alive(pid) {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                break "app quit";
                            }
                        }
                    }
                }
            }
        }
    });
    println!("ending: {outcome}");
    if let Some(id) = &change_id {
        if let Some(e) = undo::changes().into_iter().find(|x| x["id"].as_str() == Some(id.as_str())) {
            match sysproxy::restore(&e) {
                Ok(msg) => {
                    println!("{msg}");
                    let _ = undo::remove_change(id);
                }
                Err(err) => eprintln!("tattle: could not restore the system proxy: {err:#} (run tattle undo)"),
            }
        }
    }
    rt.block_on(async {
        running.drain(Duration::from_secs(3)).await;
        running.stop().await;
    });
    writer.flush();
    store::end_session(&conn, sid, None)?;
    writer.stop();
    let _ = std::fs::remove_file(&pidfile);
    rt.shutdown_timeout(Duration::from_millis(500));
    Ok(())
}

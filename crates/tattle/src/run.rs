use crate::writer::{Writer, WriterCfg};
use crate::{upstream, ca, home, optout, proxy, store, views};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

pub struct AppInfo {
    pub id: &'static str,
    pub name: String,
}

pub fn app_for_command(cmd: &[String]) -> AppInfo {
    let mut idx = 0;
    while idx < cmd.len() {
        let base = Path::new(&cmd[idx]).file_name().and_then(|s| s.to_str()).unwrap_or(&cmd[idx]).to_string();
        if matches!(base.as_str(), "env" | "npx" | "bunx" | "pnpx" | "node" | "bun" | "sudo" | "nice" | "time") || base.contains('=') || base.starts_with('-') {
            idx += 1;
            continue;
        }
        let lower = base.to_ascii_lowercase();
        let (id, name) = if lower == "claude" || lower.contains("claude-code") {
            ("claude-code", "Claude Code")
        } else if lower == "codex" || lower.contains("codex") {
            ("codex", "Codex")
        } else if lower == "gemini" || lower.contains("gemini-cli") {
            ("gemini-cli", "Gemini CLI")
        } else if lower == "opencode" || lower.contains("opencode") {
            ("opencode", "OpenCode")
        } else if lower == "cursor-agent" || lower == "cursor" {
            ("cursor", "Cursor")
        } else {
            return AppInfo { id: "other", name: base };
        };
        return AppInfo { id, name: name.to_string() };
    }
    AppInfo { id: "other", name: cmd.first().cloned().unwrap_or_default() }
}

pub fn proxy_env(port: u16) -> Vec<(String, String)> {
    let url = format!("http://127.0.0.1:{port}");
    let ca = home::ca_cert().display().to_string();
    let bundle = home::ca_bundle().display().to_string();
    let mut no_proxy = "localhost,127.0.0.1,::1".to_string();
    if let Ok(existing) = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")) {
        if !existing.is_empty() {
            no_proxy = format!("{no_proxy},{existing}");
        }
    }
    let mut v = Vec::new();
    for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        v.push((k.to_string(), url.clone()));
    }
    v.push(("NO_PROXY".into(), no_proxy.clone()));
    v.push(("no_proxy".into(), no_proxy));
    v.push(("NODE_EXTRA_CA_CERTS".into(), ca.clone()));
    v.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
    for k in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE", "AWS_CA_BUNDLE", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "DENO_CERT"] {
        v.push((k.to_string(), bundle.clone()));
    }
    v
}

pub fn project_for(arg: Option<&Path>) -> Option<PathBuf> {
    let p = match arg {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().ok()?,
    };
    let p = p.canonicalize().ok()?;
    let h = home::user_home().canonicalize().unwrap_or_else(|_| home::user_home());
    if p == h || p == Path::new("/") || p.parent().is_none() {
        return None;
    }
    Some(p)
}

pub struct RunOpts {
    pub cmd: Vec<String>,
    pub app: Option<String>,
    pub project: Option<PathBuf>,
    pub quiet: bool,
    pub off: bool,
}

pub fn run(o: RunOpts) -> Result<i32> {
    if o.cmd.is_empty() {
        bail!("usage: wiretell run <command> [args…]");
    }
    ca::ensure()?;
    let info = app_for_command(&o.cmd);
    let app_id: String = o.app.clone().unwrap_or_else(|| info.id.to_string());
    let project = project_for(o.project.as_deref());
    let db = home::db();
    let conn = store::open(&db)?;
    let command = o.cmd.join(" ");
    let project_s = project.as_ref().map(|p| p.display().to_string());
    let sid = store::create_session(
        &conn,
        &store::NewSession {
            app_id: &app_id,
            app: &info.name,
            mode: "run",
            command: Some(&command),
            project: project_s.as_deref(),
            pid: Some(std::process::id() as i64),
            proxy_port: None,
        },
    )?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("wiretell-proxy")
        .build()?;
    let writer = Writer::spawn(WriterCfg { db: db.clone(), session_id: sid, app_id: app_id.clone(), project: project.clone() })?;
    proxy::tls_watch::install(writer.sender());
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let running = rt.block_on(proxy::start(listener, writer.sender()))?;
    store::update_session_port(&conn, sid, running.port as i64, None)?;
    let mut argv = o.cmd.clone();
    if app_id == "opencode" && !argv.iter().any(|a| a == "--standalone" || a == "--server" || a.starts_with("--server=")) {
        let pos = argv.iter().position(|a| Path::new(a).file_name().and_then(|s| s.to_str()).map(|s| s.starts_with("opencode")).unwrap_or(false)).map(|i| i + 1).unwrap_or(1);
        argv.insert(pos, "--standalone".into());
    }
    let mut extra_env: Vec<(String, String)> = Vec::new();
    let mut off_note: Option<&'static str> = None;
    if o.off {
        let sw = optout::off_switches(&app_id);
        for (k, v) in &sw.env {
            extra_env.push((k.to_string(), v.to_string()));
        }
        if !sw.args.is_empty() {
            let pos = argv.iter().position(|a| !a.contains('=') && Path::new(a).file_name().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase().contains("codex")).unwrap_or(false)).map(|i| i + 1).unwrap_or(1);
            for (i, a) in sw.args.iter().enumerate() {
                argv.insert(pos + i, a.to_string());
            }
        }
        off_note = sw.missing;
        if app_id == "gemini-cli" {
            if let Some(kv) = optout::gemini_off_settings() {
                extra_env.push(kv);
            }
        }
    }
    let switches = optout::detect(&app_id, &argv, &extra_env);
    store::set_optout(&conn, sid, &switches)?;
    let mut command = std::process::Command::new(&argv[0]);
    command.args(&argv[1..]);
    command.envs(proxy_env(running.port));
    command.envs(extra_env.iter().map(|(a, b)| (a.as_str(), b.as_str())));
    command.env("WIRETELL_SESSION", sid.to_string());
    if !o.quiet {
        let p = views::Paint::stderr();
        let proj = project.as_deref().map(|x| format!(" · files matched against {}", home::tilde(x))).unwrap_or_default();
        eprintln!("{}", p.dim(&format!("wiretell: recording {} (session {sid}{proj}) · details after it exits", info.name)));
        if !switches.is_empty() {
            eprintln!("{}", p.dim(&format!("wiretell: analytics off ({}): anything sent anyway will be marked", switches.join(", "))));
        }
        if let Some(n) = off_note {
            eprintln!("{}", p.dim(&format!("wiretell: {n}")));
        }
        if let Some(n) = upstream::notice(Some(running.port)) {
            eprintln!("{}", p.dim(&format!("wiretell: {n}")));
        }
    }
    let mut child = command.spawn().with_context(|| format!("could not start {}", o.cmd[0]))?;
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
    let status = child.wait()?;
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGQUIT, libc::SIG_DFL);
    }
    let code = status.code().unwrap_or_else(|| {
        use std::os::unix::process::ExitStatusExt;
        128 + status.signal().unwrap_or(0)
    });
    rt.block_on(async {
        running.drain(std::time::Duration::from_secs(3)).await;
        running.stop().await;
    });
    writer.flush();
    store::end_session(&conn, sid, Some(code))?;
    writer.stop();
    rt.shutdown_timeout(std::time::Duration::from_millis(500));
    if !o.quiet {
        let ro = store::open(&db)?;
        views::print_session_summary(&ro, sid, &mut std::io::stderr())?;
    }
    Ok(code)
}

pub fn serve(port: u16, app_id: &str, app_name: &str, project: Option<PathBuf>, mode: &str, exit_with_pid: Option<i32>) -> Result<()> {
    ca::ensure()?;
    let db = home::db();
    let conn = store::open(&db)?;
    let project_s = project.as_ref().map(|p| p.display().to_string());
    let sid = store::create_session(
        &conn,
        &store::NewSession {
            app_id,
            app: app_name,
            mode,
            command: None,
            project: project_s.as_deref(),
            pid: Some(std::process::id() as i64),
            proxy_port: None,
        },
    )?;
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let writer = Writer::spawn(WriterCfg { db: db.clone(), session_id: sid, app_id: app_id.to_string(), project })?;
    proxy::tls_watch::install(writer.sender());
    let listener = rt
        .block_on(tokio::net::TcpListener::bind(("127.0.0.1", port)))
        .with_context(|| format!("port {port} is busy"))?;
    let kind = if mode == "system" { proxy::CaKind::System } else { proxy::CaKind::Run };
    let running = rt.block_on(proxy::start_scoped(listener, writer.sender(), None, kind))?;
    let port = running.port;
    store::update_session_port(&conn, sid, port as i64, None)?;
    std::fs::create_dir_all(home::run_dir())?;
    let pidfile = home::run_dir().join(format!("proxy-{port}.json"));
    std::fs::write(
        &pidfile,
        serde_json::json!({"pid": std::process::id(), "port": port, "app_id": app_id, "session": sid}).to_string(),
    )?;
    println!("wiretell proxy on 127.0.0.1:{port} (session {sid})");
    if let Some(n) = upstream::notice(Some(port)) {
        println!("wiretell: {n}");
    }
    rt.block_on(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = term.recv() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                    if let Some(pid) = exit_with_pid {
                        if unsafe { libc::kill(pid, 0) } != 0 {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            break;
                        }
                    }
                }
            }
        }
        running.drain(std::time::Duration::from_secs(3)).await;
        running.stop().await;
    });
    writer.flush();
    store::end_session(&conn, sid, None)?;
    writer.stop();
    let _ = std::fs::remove_file(&pidfile);
    Ok(())
}

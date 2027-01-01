mod ca;
mod capture;
mod decode;
mod detect;
mod home;
mod open;
mod optout;
mod proxy;
mod redecode;
mod report;
mod rules;
mod run;
mod scan;
mod store;
mod sysproxy;
mod trust;
mod undo;
mod upstream;
mod views;
mod writer;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "wiretell", version, about = "See what AI apps send from your computer", disable_help_subcommand = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(about = "Look back: read local caches, logs and transcripts and say what already left this Mac (no network, no certificate)")]
    Scan {
        #[arg(long, default_value_t = 30, help = "Transcripts modified in the last N days")]
        days: u32,
        #[arg(long, help = "All transcripts, any age")]
        all: bool,
        #[arg(long, help = "JSON for machines")]
        json: bool,
        #[arg(long, help = "Print the chat titles found in beacons")]
        show_titles: bool,
    },
    #[command(about = "Run a CLI agent through wiretell and print what it sent when it exits", trailing_var_arg = true)]
    Run {
        #[arg(long, help = "App id to record under (default: guessed from the command)")]
        app: Option<String>,
        #[arg(long, help = "Project folder to match sent files against (default: current folder)")]
        project: Option<PathBuf>,
        #[arg(short, long, help = "Do not print the summary")]
        quiet: bool,
        #[arg(long, help = "Turn on every documented analytics off switch for this agent, to check that it sends nothing extra")]
        off: bool,
        #[arg(required = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    #[command(about = "Run a recording proxy in the foreground")]
    Proxy {
        #[arg(short, long, default_value_t = 7337)]
        port: u16,
        #[arg(long, default_value = "other")]
        app: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long, hide = true)]
        exit_with_pid: Option<i32>,
        #[arg(long, hide = true, default_value = "proxy")]
        mode: String,
    },
    #[command(about = "Print shell exports that route a shell through a running `wiretell proxy`")]
    Env {
        #[arg(short, long, default_value_t = 7337)]
        port: u16,
    },
    #[command(about = "List captured requests")]
    Log {
        #[arg(short, long)]
        session: Option<i64>,
        #[arg(short, long, help = "Only the last session")]
        last: bool,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: i64,
        #[arg(short, long, help = "Only requests with findings")]
        findings: bool,
        #[arg(short, long, help = "Only this kind: model, telemetry, auth, files, update, other, tls_fail")]
        kind: Option<String>,
    },
    #[command(about = "Follow new requests live (Ctrl-C to stop)")]
    Watch {
        #[arg(short, long, help = "Only requests with findings")]
        findings: bool,
    },
    #[command(about = "Write a Markdown or HTML report of a session")]
    Report {
        #[arg(short, long)]
        session: Option<i64>,
        #[arg(long)]
        html: bool,
        #[arg(short, long, help = "Write to this file instead of stdout")]
        out: Option<PathBuf>,
    },
    #[command(about = "List sessions")]
    Sessions {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: i64,
    },
    #[command(about = "Show one captured request: what was sent, with findings highlighted")]
    Show {
        id: i64,
        #[arg(long, help = "Headers and the body as sent")]
        raw: bool,
        #[arg(long, help = "The response body")]
        response: bool,
        #[arg(long, help = "Show secrets unmasked")]
        reveal: bool,
    },
    #[command(about = "Summary of a session")]
    Summary {
        #[arg(short, long)]
        session: Option<i64>,
    },
    #[command(about = "The local certificate authority")]
    Ca {
        #[arg(long)]
        path: bool,
        #[arg(long, help = "The CA that `wiretell trust` adds to the keychain: it can only sign for a short list of AI vendor hosts")]
        system: bool,
        #[arg(long, help = "Sign test certificates for listed and unlisted names and show which ones the OS accepts")]
        check: bool,
    },
    #[command(about = "Where wiretell keeps its files")]
    Where,
    #[command(hide = true)]
    Redecode {
        #[arg(short, long)]
        session: Option<i64>,
        #[arg(long)]
        flow: Option<i64>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value = "")]
        host: String,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long, default_value = "POST")]
        method: String,
        #[arg(long)]
        content_type: Option<String>,
    },
    #[command(about = "Launch a GUI app (ChatGPT, ChatGPT Classic, Claude, Gemini, Cursor, or a path to an .app) through wiretell")]
    Open {
        #[arg(help = "chatgpt | chatgpt-classic | claude | gemini | cursor | /path/to/App.app")]
        app: String,
        #[arg(long, help = "Project folder to match sent files against")]
        project: Option<PathBuf>,
        #[arg(long, help = "Quit the app first if it is already running")]
        restart: bool,
        #[arg(long, help = "Open the app hidden, without bringing it to the front")]
        background: bool,
        #[arg(long, help = "Native apps: route every host through wiretell, not just the app's known hosts")]
        all_hosts: bool,
        #[arg(long, help = "Chromium apps: accept any certificate instead of only the wiretell CA")]
        ignore_certificate_errors: bool,
        #[arg(long, help = "Native apps: ask for the administrator password in a macOS dialog instead of the terminal")]
        admin_prompt: bool,
    },
    #[command(name = "app-proxy", hide = true)]
    AppProxy {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        ready: PathBuf,
        #[arg(long)]
        log: Option<PathBuf>,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        app_pid: Option<i32>,
        #[arg(long)]
        all_hosts: bool,
    },
    #[command(about = "Trust the wiretell CA in the login keychain (asks for your password; needed for native apps)")]
    Trust,
    #[command(about = "Remove the wiretell CA and its trust from the login keychain")]
    Untrust,
    #[command(about = "Stop wiretell proxies, restore proxy settings, remove trust and the CA (--purge: also the captured data)")]
    Undo {
        #[arg(long)]
        purge: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    match real_main(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("wiretell: {e:#}");
            std::process::exit(1);
        }
    }
}

fn real_main(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Scan { days, all, json, show_titles } => scan::run(scan::Opts { days, all, json, show_titles }),
        Cmd::Run { app, project, quiet, off, cmd } => run::run(run::RunOpts { cmd, app, project, quiet, off }),
        Cmd::Proxy { port, app, name, project, exit_with_pid, mode } => {
            let name = name.unwrap_or_else(|| app.clone());
            run::serve(port, &app, &name, project, &mode, exit_with_pid)?;
            Ok(0)
        }
        Cmd::Env { port } => {
            ca::ensure()?;
            for (k, v) in run::proxy_env(port) {
                println!("export {k}='{v}'");
            }
            Ok(0)
        }
        Cmd::Log { session, last, limit, findings, kind } => {
            let conn = store::open(&home::db())?;
            let sid = views::resolve_session(&conn, session, last)?;
            views::print_log(&conn, sid, limit, findings, kind.as_deref())?;
            Ok(0)
        }
        Cmd::Watch { findings } => {
            let conn = store::open(&home::db())?;
            views::watch(&conn, findings)?;
            Ok(0)
        }
        Cmd::Report { session, html, out } => {
            let conn = store::open(&home::db())?;
            let sid = match session {
                Some(s) => s,
                None => store::last_session_id(&conn)?.ok_or_else(|| anyhow::anyhow!("no sessions yet"))?,
            };
            let r = report::build(&conn, sid)?;
            let text = if html { report::html(&r) } else { report::markdown(&r) };
            match out {
                Some(p) => {
                    std::fs::write(&p, text)?;
                    eprintln!("wrote {}", p.display());
                }
                None => print!("{text}"),
            }
            Ok(0)
        }
        Cmd::Sessions { limit } => {
            let conn = store::open(&home::db())?;
            let mut st = conn.prepare(
                "SELECT s.id, s.app, s.mode, COALESCE(s.command,''), COALESCE(s.project,''), s.started_at, (SELECT COUNT(*) FROM flows f WHERE f.session_id = s.id), (SELECT COALESCE(SUM((COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END)),0) FROM flows f WHERE f.session_id = s.id), (SELECT COUNT(*) FROM findings x WHERE x.session_id = s.id AND x.severity = 3) FROM sessions s ORDER BY s.id DESC LIMIT ?1",
            )?;
            let rows = st.query_map([limit], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, f64>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?))
            })?;
            for r in rows {
                let (id, app, mode, cmd, proj, ts, n, bytes, secrets) = r?;
                let t = chrono::DateTime::from_timestamp(ts as i64, 0)
                    .map(|d| d.with_timezone(&chrono::Local).format("%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                let proj = if proj.is_empty() { String::new() } else { home::tilde(std::path::Path::new(&proj)) };
                println!(
                    "{id:>5} {t} {:<12} {:<5} {:>5} req {:>9} {} {} {}",
                    app,
                    mode,
                    n,
                    decode::human_bytes(bytes as u64),
                    if secrets > 0 { format!("{secrets} secrets") } else { String::new() },
                    proj,
                    cmd.chars().take(50).collect::<String>()
                );
            }
            Ok(0)
        }
        Cmd::Show { id, raw, response, reveal } => {
            let conn = store::open(&home::db())?;
            views::show(&conn, id, raw, response, reveal)?;
            Ok(0)
        }
        Cmd::Summary { session } => {
            let conn = store::open(&home::db())?;
            let sid = match session {
                Some(s) => s,
                None => store::last_session_id(&conn)?.ok_or_else(|| anyhow::anyhow!("no sessions yet"))?,
            };
            views::print_session_summary(&conn, sid, &mut std::io::stdout())?;
            Ok(0)
        }
        Cmd::Ca { check: true, .. } => ca::check(),
        Cmd::Ca { path, system, .. } => {
            let (created, file) = if system { (ca::ensure_system()?, home::system_ca_cert()) } else { (ca::ensure()?, home::ca_cert()) };
            if path {
                println!("{}", file.display());
            } else {
                println!("{}{}", file.display(), if created { " (created)" } else { "" });
                if let Some(fp) = ca::sha256_fingerprint_of(&file) {
                    println!("SHA-256 {fp}");
                }
                if system {
                    println!("expires {}", ca::expiry_label(&file));
                    println!("{}", ca::trust_warning());
                }
            }
            Ok(0)
        }
        Cmd::Open { app, project, restart, background, all_hosts, ignore_certificate_errors, admin_prompt } => open::open(open::OpenOpts {
            app,
            project,
            restart,
            background,
            all_hosts,
            ignore_cert_errors: ignore_certificate_errors,
            admin_prompt,
        }),
        Cmd::AppProxy { bundle, ready, log, project, app_pid, all_hosts } => {
            open::serve(open::ServeOpts { bundle, ready, log, project, app_pid, all_hosts })?;
            Ok(0)
        }
        Cmd::Trust => trust::trust(),
        Cmd::Untrust => trust::untrust(),
        Cmd::Undo { purge } => undo::undo(purge),
        Cmd::Redecode { session, flow, file, host, path, method, content_type } => redecode::run(redecode::Opts { session, flow, file, host, path, method, content_type }),
        Cmd::Where => {
            println!("home     {}", home::home().display());
            println!("database {}", home::db().display());
            println!("ca       {}", home::ca_cert().display());
            Ok(0)
        }
    }
}

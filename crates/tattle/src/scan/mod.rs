mod chatgpt;
mod chatgpt_classic;
mod claude_code;
mod claude_desktop;
mod codex;
mod cursor;
mod gemini_cli;
mod gemini_desktop;
mod json;
mod leveldb;
mod opencode;
mod util;
#[cfg(test)]
mod tests;

use crate::home;
use crate::store;
use crate::views::Paint;
use anyhow::Result;
use rusqlite::params;
use serde_json::{Value, json};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const APPS: &[(&str, &str)] = &[
    ("claude-desktop", "Claude.app"),
    ("chatgpt", "ChatGPT.app (Codex)"),
    ("chatgpt-classic", "ChatGPT Classic.app"),
    ("gemini-desktop", "Gemini.app"),
    ("claude-code", "Claude Code"),
    ("codex", "codex CLI"),
    ("gemini-cli", "gemini CLI"),
    ("opencode", "opencode"),
    ("cursor", "Cursor"),
];

pub const AMBER_KINDS: &[&str] = &["access", "setting", "flag"];
pub const INSIDE_KINDS: &[&str] = &["secret", "file"];

#[derive(Clone, Debug, Default)]
pub struct Item {
    pub app_id: &'static str,
    pub app: &'static str,
    pub asked: bool,
    pub kind: &'static str,
    pub title: String,
    pub detail: Option<String>,
    pub count: Option<u64>,
    pub first_seen: Option<f64>,
    pub last_seen: Option<f64>,
    pub receiver: Option<String>,
    pub severity: u8,
    pub found: bool,
    pub evidence: Option<String>,
    pub titles: Vec<String>,
    pub tone_override: Option<&'static str>,
    pub can_do: Option<String>,
    pub behind: Option<&'static str>,
}

impl Item {
    pub fn new(app_id: &'static str, kind: &'static str, title: impl Into<String>) -> Item {
        let app = APPS.iter().find(|a| a.0 == app_id).map(|a| a.1).unwrap_or(app_id);
        Item { app_id, app, kind, title: title.into(), ..Item::default() }
    }
    pub fn found(mut self, sev: u8) -> Item {
        self.found = true;
        self.severity = sev;
        self
    }
    pub fn asked(mut self) -> Item {
        self.asked = true;
        self
    }
    pub fn detail(mut self, d: impl Into<String>) -> Item {
        let d = d.into();
        self.detail = (!d.is_empty()).then_some(d);
        self
    }
    pub fn count(mut self, n: u64) -> Item {
        self.count = Some(n);
        self
    }
    pub fn seen(mut self, first: Option<f64>, last: Option<f64>) -> Item {
        self.first_seen = first;
        self.last_seen = last;
        self
    }
    pub fn to(mut self, r: impl Into<String>) -> Item {
        self.receiver = Some(r.into());
        self
    }
    pub fn from(mut self, e: impl Into<String>) -> Item {
        let e = e.into();
        self.evidence = (!e.is_empty()).then_some(e);
        self
    }
    pub fn amber(mut self) -> Item {
        self.tone_override = Some("amber");
        self
    }
    pub fn behind(mut self, kind: &'static str) -> Item {
        self.behind = Some(kind);
        self
    }
    pub fn can(mut self, what: impl Into<String>) -> Item {
        self.can_do = Some(what.into());
        self
    }
    pub fn tone(&self) -> &'static str {
        if !self.found {
            return "clean";
        }
        if self.kind == "info" || self.severity == 0 || (self.asked && !INSIDE_KINDS.contains(&self.kind)) {
            return "grey";
        }
        if self.asked {
            return "red";
        }
        if let Some(t) = self.tone_override {
            return t;
        }
        if AMBER_KINDS.contains(&self.kind) { "amber" } else { "red" }
    }
    pub fn counts(&self) -> bool {
        self.tone() == "red" && !self.asked
    }
    pub fn inside(&self) -> bool {
        self.tone() == "red" && self.asked
    }
}

#[derive(Default)]
pub struct Progress {
    pub label: Mutex<String>,
    pub done: AtomicU64,
    pub total: AtomicU64,
}

pub struct Ctx {
    pub home: PathBuf,
    pub since: Option<f64>,
    pub show_titles: bool,
    pub tmp: PathBuf,
    pub copies: AtomicUsize,
    pub progress: Progress,
    pub apps: Vec<PathBuf>,
    pub path: Vec<PathBuf>,
    pub db: Option<PathBuf>,
    pub system: PathBuf,
    pub env: Vec<(String, String)>,
}

impl Ctx {
    pub fn new(home: PathBuf, since: Option<f64>, show_titles: bool, tmp: PathBuf) -> Ctx {
        let apps = vec![home.join("Applications")];
        let path = vec![home.join("bin")];
        let system = home.join("system-root");
        Ctx { home, since, show_titles, tmp, copies: AtomicUsize::new(0), progress: Progress::default(), apps, path, db: None, system, env: Vec::new() }
    }
    pub fn p(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
    pub fn sys(&self, abs: &str) -> PathBuf {
        self.system.join(abs.trim_start_matches('/'))
    }
    pub fn var(&self, name: &str) -> Option<&str> {
        self.env.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn tilde(&self, p: &Path) -> String {
        match p.strip_prefix(&self.home) {
            Ok(r) if r.as_os_str().is_empty() => "~".to_string(),
            Ok(r) => format!("~/{}", r.display()),
            Err(_) => p.display().to_string(),
        }
    }
    pub fn in_window(&self, mtime: f64) -> bool {
        self.since.is_none_or(|s| mtime >= s)
    }
    pub fn window_words(&self) -> String {
        match self.since {
            None => "all time".to_string(),
            Some(s) => {
                let days = ((store::now() - s) / 86400.0).round() as u64;
                format!("last {}", util::plural(days, "day", "days"))
            }
        }
    }
}

pub struct Opts {
    pub days: u32,
    pub all: bool,
    pub json: bool,
    pub show_titles: bool,
}

pub fn collect(ctx: &Ctx) -> Vec<Item> {
    type Scanner = fn(&Ctx) -> Vec<Item>;
    let scanners: [(&str, Scanner); 9] = [
        ("claude-desktop", claude_desktop::scan),
        ("chatgpt", chatgpt::scan),
        ("chatgpt-classic", chatgpt_classic::scan),
        ("gemini-desktop", gemini_desktop::scan),
        ("claude-code", claude_code::scan),
        ("codex", codex::scan),
        ("gemini-cli", gemini_cli::scan),
        ("opencode", opencode::scan),
        ("cursor", cursor::scan),
    ];
    let results: Vec<Vec<Item>> = std::thread::scope(|s| {
        let handles: Vec<_> = scanners
            .iter()
            .map(|(id, f)| {
                let id = *id;
                let f = *f;
                s.spawn(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(ctx)))
                        .unwrap_or_else(|_| vec![Item::new(id, "flag", "could not be read (scanner error)").detail("the scan of this app stopped early; other apps are unaffected")])
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    let mut items: Vec<Item> = results.into_iter().flatten().collect();
    for it in items.iter_mut() {
        if let Some(a) = APPS.iter().find(|a| a.0 == it.app_id) {
            it.app = a.1;
        }
    }
    let red: std::collections::HashSet<(&str, &str)> = items.iter().filter(|i| i.tone() == "red").map(|i| (i.app_id, i.kind)).collect();
    for it in items.iter_mut() {
        if let Some(k) = it.behind
            && it.tone() == "amber"
            && red.contains(&(it.app_id, k))
        {
            it.tone_override = Some("grey");
        }
    }
    items
}

pub fn answer(items: &[Item]) -> bool {
    items.iter().any(|i| i.counts())
}

fn short_name(app: &str) -> &str {
    app.strip_suffix(" (Codex)").unwrap_or(app)
}

pub fn apps_sent(items: &[Item]) -> Vec<&'static str> {
    APPS.iter().filter(|(id, _)| items.iter().any(|i| i.app_id == *id && i.counts())).map(|(_, name)| *name).collect()
}

pub fn apps_can_do(items: &[Item]) -> Vec<(&'static str, String)> {
    APPS.iter()
        .filter_map(|(id, name)| {
            let what: Vec<String> = items
                .iter()
                .filter(|i| i.app_id == *id && i.tone() == "amber")
                .map(|i| i.can_do.clone().unwrap_or_else(|| i.title.to_lowercase()))
                .collect();
            (!what.is_empty()).then(|| (*name, what.join(" · ")))
        })
        .collect()
}

pub fn can_do_line(items: &[Item]) -> Option<String> {
    let can = apps_can_do(items);
    if can.is_empty() {
        return None;
    }
    let list: Vec<String> = can.iter().map(|(app, what)| format!("{} ({what})", short_name(app))).collect();
    Some(format!("{} can do more than you asked: {}", util::plural(can.len() as u64, "app", "apps"), list.join(", ")))
}

pub fn key_like(items: &[Item]) -> u64 {
    items.iter().filter(|i| i.kind == "secret" && i.tone() == "red").filter_map(|i| i.count).sum()
}

pub fn possible_keys(items: &[Item]) -> u64 {
    items.iter().filter(|i| i.kind == "secret" && i.found && i.tone() == "grey").filter_map(|i| i.count).sum()
}

pub fn inside(items: &[Item]) -> (u64, u64) {
    let keys = items.iter().filter(|i| i.inside() && i.kind == "secret").filter_map(|i| i.count).sum();
    let files = items.iter().filter(|i| i.inside() && i.kind == "file").filter_map(|i| i.count).sum();
    (keys, files)
}

pub fn inside_clause(items: &[Item]) -> Option<String> {
    let (keys, files) = inside(items);
    let mut parts = Vec::new();
    if keys > 0 {
        parts.push(util::plural(keys, "key", "keys"));
    }
    if files > 0 {
        parts.push(util::plural(files, "secret-looking file", "secret-looking files"));
    }
    (!parts.is_empty()).then(|| format!("{} inside what you asked for", parts.join(" and ")))
}

pub fn answer_line(items: &[Item]) -> (bool, String) {
    let sent = apps_sent(items);
    let mut line = if sent.is_empty() {
        format!("No: nothing you didn't ask for was found in {} apps", APPS.len())
    } else {
        let names: Vec<&str> = sent.iter().map(|n| short_name(n)).collect();
        format!("Yes: {} of {} apps sent things you didn't ask for ({})", sent.len(), APPS.len(), names.join(", "))
    };
    if let Some(c) = inside_clause(items) {
        line.push_str(&format!(" · {c}"));
    }
    (!sent.is_empty(), line)
}

pub fn versions(ctx: &Ctx) -> Vec<(&'static str, Option<String>)> {
    APPS.iter()
        .map(|(id, _)| {
            let v = match *id {
                "claude-desktop" => util::app_version(ctx, "Claude.app"),
                "chatgpt" => util::app_version(ctx, "ChatGPT.app"),
                "chatgpt-classic" => util::app_version(ctx, "ChatGPT Classic.app"),
                "gemini-desktop" => util::app_version(ctx, "Gemini.app"),
                "cursor" => util::app_version(ctx, "Cursor.app"),
                "claude-code" => util::claude_code_version(ctx),
                "codex" => util::cli_version(ctx, "codex", &["@openai/codex"]),
                "gemini-cli" => util::cli_version(ctx, "gemini", &["@google/gemini-cli"]),
                "opencode" => util::cli_version(ctx, "opencode", &["@opencode/cli", "opencode-ai", "opencode"]),
                _ => None,
            };
            (*id, v)
        })
        .collect()
}

pub fn run(opts: Opts) -> Result<i32> {
    let t0 = Instant::now();
    let started_at = store::now();
    let since = (!opts.all).then(|| started_at - opts.days as f64 * 86400.0);
    let tmp = std::env::temp_dir().join(format!("wiretell-scan-{}", std::process::id()));
    home::private_dir(&tmp)?;
    let mut ctx = Ctx::new(home::user_home(), since, opts.show_titles, tmp.clone());
    ctx.apps = vec![PathBuf::from("/Applications"), ctx.p("Applications")];
    ctx.path = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    ctx.db = Some(home::db());
    ctx.system = PathBuf::from("/");
    ctx.env = std::env::vars().filter(|(k, _)| util::WATCHED_ENV.contains(&k.as_str())).collect();
    let done = AtomicBool::new(false);
    let items = std::thread::scope(|s| {
        let show = std::io::stderr().is_terminal();
        let ctx_ref = &ctx;
        let done_ref = &done;
        s.spawn(move || {
            let mut shown = false;
            while !done_ref.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                if !show || t0.elapsed() < Duration::from_secs(2) || done_ref.load(Ordering::Relaxed) {
                    continue;
                }
                let label = ctx_ref.progress.label.lock().map(|l| l.clone()).unwrap_or_default();
                let total = ctx_ref.progress.total.load(Ordering::Relaxed);
                let d = ctx_ref.progress.done.load(Ordering::Relaxed).min(total);
                if total > 0 {
                    eprint!("\r\x1b[2Kwiretell scan · {label} {} of {} · {:.0} s", util::gb(d), util::gb(total), t0.elapsed().as_secs_f64());
                    shown = true;
                }
            }
            if shown {
                eprint!("\r\x1b[2K");
            }
        });
        let items = collect(ctx_ref);
        done.store(true, Ordering::Relaxed);
        items
    });
    let vers = versions(&ctx);
    let _ = std::fs::remove_dir_all(&tmp);
    let secs = t0.elapsed().as_secs_f64();
    let ended_at = store::now();
    let saved = save(&home::db(), started_at, ended_at, &items);
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&to_json(&items, secs, &ctx, opts.show_titles, &vers))?);
    } else {
        print_human(&items, secs, &ctx, &vers);
    }
    if let Err(e) = saved {
        eprintln!("wiretell: scan not saved: {e:#}");
    }
    Ok(0)
}

pub fn save(db: &Path, started_at: f64, ended_at: f64, items: &[Item]) -> Result<i64> {
    let mut conn = store::open(db)?;
    let tx = conn.transaction()?;
    tx.execute("INSERT INTO scans (started_at, ended_at, version) VALUES (?1, ?2, ?3)", params![started_at, ended_at, env!("CARGO_PKG_VERSION")])?;
    let id = tx.last_insert_rowid();
    {
        let mut st = tx.prepare(
            "INSERT INTO scan_items (scan_id, app_id, app, asked, kind, title, detail, count, first_seen, last_seen, receiver, severity, found, evidence, tone) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for i in items {
            st.execute(params![
                id,
                i.app_id,
                i.app,
                i.asked as i64,
                i.kind,
                i.title,
                i.detail,
                i.count.map(|c| c as i64),
                i.first_seen,
                i.last_seen,
                i.receiver,
                i.severity as i64,
                i.found as i64,
                i.evidence,
                i.tone()
            ])?;
        }
    }
    tx.commit()?;
    Ok(id)
}

fn to_json(items: &[Item], secs: f64, ctx: &Ctx, show_titles: bool, vers: &[(&str, Option<String>)]) -> Value {
    let rows: Vec<Value> = items
        .iter()
        .map(|i| {
            let mut v = json!({
                "app_id": i.app_id, "app": i.app, "asked": i.asked, "kind": i.kind, "title": i.title,
                "detail": i.detail, "count": i.count, "first_seen": i.first_seen, "last_seen": i.last_seen,
                "receiver": i.receiver, "severity": i.severity, "found": i.found, "evidence": i.evidence, "tone": i.tone(),
            });
            if show_titles && !i.titles.is_empty() {
                v["titles"] = json!(i.titles);
            }
            v
        })
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "seconds": (secs * 10.0).round() / 10.0,
        "window": ctx.window_words(),
        "sent_unasked": answer(items),
        "answer": answer_line(items).1,
        "apps_sent_unasked": apps_sent(items),
        "can_do": can_do_line(items),
        "apps_can_do": apps_can_do(items).iter().map(|(app, what)| json!({"app": app, "what": what})).collect::<Vec<_>>(),
        "key_like_strings": key_like(items),
        "possible_key_like_strings": possible_keys(items),
        "inside_asked": {"keys": inside(items).0, "files": inside(items).1},
        "versions": vers.iter().filter_map(|(id, v)| v.as_ref().map(|v| (id.to_string(), json!(v)))).collect::<serde_json::Map<String, Value>>(),
        "items": rows,
    })
}

fn print_human(items: &[Item], secs: f64, ctx: &Ctx, vers: &[(&str, Option<String>)]) {
    let p = Paint::stdout();
    println!("wiretell scan · read-only, no network, no certificate · {secs:.1} s");
    println!();
    let (yes, line) = answer_line(items);
    let (head, rest) = match line.split_once(':') {
        Some((h, r)) => (h, format!(":{r}")),
        None => (line.as_str(), String::new()),
    };
    println!("Did your AI apps send anything you didn't ask for? {}{rest}", if yes { p.red(head) } else { p.bold(head) });
    let amber_on = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let amber = |s: &str| if amber_on { format!("\x1b[38;5;172m{s}\x1b[0m") } else { s.to_string() };
    if let Some(l) = can_do_line(items) {
        println!("{}", amber(&l));
    }
    println!("{}", p.dim(&format!("Transcripts: {} (--days N, --all). Caches and logs: everything on disk.", ctx.window_words())));
    for (id, name) in APPS {
        let mine: Vec<&Item> = items.iter().filter(|i| i.app_id == *id).collect();
        if mine.is_empty() {
            continue;
        }
        println!();
        let ver = vers.iter().find(|v| v.0 == *id).and_then(|v| v.1.clone());
        match ver {
            Some(v) => println!("{} {}", p.bold(name), p.dim(&v)),
            None => println!("{}", p.bold(name)),
        }
        let mut found: Vec<&&Item> = mine.iter().filter(|i| i.found).collect();
        let rank = |t: &str| match t {
            "red" => 0,
            "amber" => 1,
            _ => 2,
        };
        found.sort_by_key(|i| (rank(i.tone()), std::cmp::Reverse(i.severity)));
        for i in found {
            let tone = i.tone();
            let mut head = i.title.clone();
            let mut tail = Vec::new();
            if let Some(c) = i.count
                && !i.title.contains(&util::num(c))
            {
                tail.push(util::num(c));
            }
            let range = util::fmt_range(i.first_seen, i.last_seen);
            if !range.is_empty() {
                tail.push(range);
            }
            if !tail.is_empty() {
                head = format!("{head} · {}", tail.join(" · "));
            }
            let mut second = Vec::new();
            if let Some(d) = &i.detail {
                second.push(d.clone());
            }
            if let Some(r) = &i.receiver {
                second.push(format!("to {r}"));
            }
            let second = second.join(" · ");
            if tone == "red" {
                println!("  {}", p.red(&format!("● {head}")));
                if !second.is_empty() {
                    println!("    {second}");
                }
            } else if tone == "amber" {
                println!("  {}", amber(&format!("◐ {head}")));
                if !second.is_empty() {
                    println!("    {second}");
                }
            } else {
                println!("  {}", p.grey(&format!("○ {head}")));
                if !second.is_empty() {
                    println!("    {}", p.grey(&second));
                }
            }
            if ctx.show_titles {
                for t in &i.titles {
                    println!("      {}", p.dim(&format!("“{t}”")));
                }
            }
            if let Some(e) = &i.evidence {
                println!("    {}", p.dim(&format!("read from {e}")));
            }
        }
        let clean: Vec<String> = mine
            .iter()
            .filter(|i| !i.found)
            .map(|i| match &i.detail {
                Some(d) => format!("{} ({d})", i.title),
                None => i.title.clone(),
            })
            .collect();
        if !clean.is_empty() {
            println!("  checked, nothing found: {}", clean.join("; "));
        }
    }
    println!();
    println!("{}", p.dim(&format!("Saved to {} · wiretell only read files on this Mac.", ctx.tilde(&home::db()))));
}

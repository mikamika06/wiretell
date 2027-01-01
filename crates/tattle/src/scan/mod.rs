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
    fn not_asked_hit(&self) -> bool {
        self.found && self.severity > 0 && (!self.asked || self.kind == "secret")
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
}

impl Ctx {
    pub fn new(home: PathBuf, since: Option<f64>, show_titles: bool, tmp: PathBuf) -> Ctx {
        Ctx { home, since, show_titles, tmp, copies: AtomicUsize::new(0), progress: Progress::default() }
    }
    pub fn p(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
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
    items
}

pub fn answer(items: &[Item]) -> bool {
    items.iter().any(|i| i.not_asked_hit())
}

pub fn run(opts: Opts) -> Result<i32> {
    let t0 = Instant::now();
    let started_at = store::now();
    let since = (!opts.all).then(|| started_at - opts.days as f64 * 86400.0);
    let tmp = std::env::temp_dir().join(format!("wiretell-scan-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let ctx = Ctx::new(home::user_home(), since, opts.show_titles, tmp.clone());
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
    let _ = std::fs::remove_dir_all(&tmp);
    let secs = t0.elapsed().as_secs_f64();
    let ended_at = store::now();
    let saved = save(&home::db(), started_at, ended_at, &items);
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&to_json(&items, secs, &ctx, opts.show_titles))?);
    } else {
        print_human(&items, secs, &ctx);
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
            "INSERT INTO scan_items (scan_id, app_id, app, asked, kind, title, detail, count, first_seen, last_seen, receiver, severity, found, evidence) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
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
                i.evidence
            ])?;
        }
    }
    tx.commit()?;
    Ok(id)
}

fn to_json(items: &[Item], secs: f64, ctx: &Ctx, show_titles: bool) -> Value {
    let rows: Vec<Value> = items
        .iter()
        .map(|i| {
            let mut v = json!({
                "app_id": i.app_id, "app": i.app, "asked": i.asked, "kind": i.kind, "title": i.title,
                "detail": i.detail, "count": i.count, "first_seen": i.first_seen, "last_seen": i.last_seen,
                "receiver": i.receiver, "severity": i.severity, "found": i.found, "evidence": i.evidence,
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
        "items": rows,
    })
}

fn print_human(items: &[Item], secs: f64, ctx: &Ctx) {
    let p = Paint::stdout();
    println!("wiretell scan · read-only, no network, no certificate · {secs:.1} s");
    let yes = answer(items);
    println!();
    println!(
        "Did your AI apps send anything you didn't ask for? {}",
        if yes { p.red("Yes") } else { p.bold("No, nothing found") }
    );
    println!("{}", p.dim(&format!("Transcripts: {} (--days N, --all). Caches and logs: everything on disk.", ctx.window_words())));
    for (id, name) in APPS {
        let mine: Vec<&Item> = items.iter().filter(|i| i.app_id == *id).collect();
        if mine.is_empty() {
            continue;
        }
        println!();
        println!("{}", p.bold(name));
        let mut found: Vec<&&Item> = mine.iter().filter(|i| i.found).collect();
        found.sort_by_key(|i| (i.asked && i.kind != "secret", std::cmp::Reverse(i.severity)));
        for i in found {
            let red = i.not_asked_hit();
            let mark = if red { p.red("●") } else { p.grey("○") };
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
            println!("  {mark} {}", if red { head } else { p.grey(&head) });
            let mut second = Vec::new();
            if let Some(d) = &i.detail {
                second.push(d.clone());
            }
            if let Some(r) = &i.receiver {
                second.push(format!("to {r}"));
            }
            if !second.is_empty() {
                println!("    {}", second.join(" · "));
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
        let clean: Vec<String> = mine.iter().filter(|i| !i.found).map(|i| match &i.detail {
            Some(d) => format!("{} ({d})", i.title),
            None => i.title.clone(),
        }).collect();
        if !clean.is_empty() {
            println!("  {}", p.dim(&format!("checked, nothing found: {}", clean.join("; "))));
        }
    }
    println!();
    println!("{}", p.dim(&format!("Saved to {} · wiretell only read files on this Mac.", ctx.tilde(&home::db()))));
}

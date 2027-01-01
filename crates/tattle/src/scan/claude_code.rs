use super::util::{self, Secrets, num, plural};
use super::{Ctx, Item, json};
use memchr::memmem::Finder;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const APP: &str = "claude-code";
const CHUNK: usize = 4 << 20;
const SHARDS: usize = 64;

pub struct Seen {
    shards: Vec<Mutex<HashSet<u64>>>,
}

impl Seen {
    pub fn new() -> Seen {
        Seen { shards: (0..SHARDS).map(|_| Mutex::new(HashSet::new())).collect() }
    }
    pub fn insert(&self, h: u64) -> bool {
        self.shards[(h >> 58) as usize % SHARDS].lock().map(|mut s| s.insert(h)).unwrap_or(true)
    }
}

struct Finders {
    tool_result: Finder<'static>,
    request: Finder<'static>,
    ts: Finder<'static>,
    blob: Finder<'static>,
}

impl Finders {
    fn new() -> Finders {
        Finders {
            tool_result: Finder::new(b"\"tool_result\""),
            request: Finder::new(b"\"requestId\":\""),
            ts: Finder::new(b"\"timestamp\":\""),
            blob: Finder::new(b"\"type\":\"api-request-blob\""),
        }
    }
}

#[derive(Default)]
struct Local {
    requests: HashSet<u64>,
    tool_results: u64,
    tool_bytes: u64,
    secrets: Secrets,
    reads: HashMap<String, (u64, &'static str)>,
    demo_reads: HashSet<String>,
    first: Option<f64>,
}

impl Local {
    fn file(&mut self, idx: usize, path: &Path, seen: &Seen, fi: &Finders, ctx: &Ctx) {
        let Ok(mut f) = std::fs::File::open(path) else { return };
        let mut buf: Vec<u8> = Vec::with_capacity(CHUNK * 2);
        let mut ts_done = false;
        loop {
            let old = buf.len();
            buf.resize(old + CHUNK, 0);
            let n = loop {
                match f.read(&mut buf[old..]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break 0,
                }
            };
            buf.truncate(old + n);
            ctx.progress.done.fetch_add(n as u64, Ordering::Relaxed);
            if n == 0 {
                if !buf.is_empty() {
                    self.line(&buf, idx, seen, fi, &mut ts_done);
                }
                break;
            }
            let mut start = 0;
            let mut from = old;
            while let Some(k) = memchr::memchr(b'\n', &buf[from..]) {
                let end = from + k;
                self.line(&buf[start..end], idx, seen, fi, &mut ts_done);
                start = end + 1;
                from = start;
            }
            buf.drain(..start);
        }
    }

    fn line(&mut self, l: &[u8], idx: usize, seen: &Seen, fi: &Finders, ts_done: &mut bool) {
        if !*ts_done
            && let Some(i) = fi.ts.find(l)
        {
            let s = i + 13;
            if let Some(e) = memchr::memchr(b'"', &l[s..])
                && let Some(t) = std::str::from_utf8(&l[s..s + e]).ok().and_then(util::iso_ts)
            {
                self.first = Some(self.first.map_or(t, |f: f64| f.min(t)));
                *ts_done = true;
            }
        }
        if let Some(i) = fi.request.find(l) {
            let s = i + 13;
            if let Some(e) = memchr::memchr(b'"', &l[s..]) {
                self.requests.insert(util::fxhash(&l[s..s + e]));
            }
        }
        if fi.tool_result.find(l).is_none() {
            return;
        }
        if fi.blob.find(&l[..l.len().min(64)]).is_some() {
            return;
        }
        let Some(msg) = json::get(l, 0, b"message") else { return };
        let Some(content) = json::get(&l[..msg.1], msg.0, b"content") else { return };
        let mut ids: Vec<u64> = Vec::new();
        json::items(&l[..content.1], content.0, |s, e| {
            let mut ty: Option<&[u8]> = None;
            let mut body = None;
            let mut id = None;
            json::fields(&l[..e], s, |k, vs, ve| {
                match k {
                    b"type" => ty = json::raw_str_at(l, (vs, ve)),
                    b"content" => body = Some((vs, ve)),
                    b"tool_use_id" => id = json::raw_str_at(l, (vs, ve)),
                    _ => {}
                }
                true
            });
            if ty != Some(&b"tool_result"[..]) {
                return;
            }
            if let Some(id) = id {
                ids.push(util::fxhash(id) ^ 0x5bd1_e995);
            }
            let Some(body) = body else { return };
            if !seen.insert(util::fxhash(&l[body.0..body.1])) {
                return;
            }
            let mut texts = Vec::new();
            json::texts(l, body, &mut texts);
            self.tool_results += 1;
            for t in texts {
                self.tool_bytes += t.len() as u64;
                self.secrets.scan(&t, idx);
            }
        });
        if ids.len() == 1 && seen.insert(ids[0]) {
            self.file_read(l);
        }
    }

    fn file_read(&mut self, l: &[u8]) {
        let Some(res) = json::get(l, 0, b"toolUseResult") else { return };
        let Some(file) = json::get(&l[..res.1], res.0, b"file") else { return };
        let lim = &l[..file.1];
        let Some(p) = json::get(lim, file.0, b"filePath").and_then(|sp| json::str_at(l, sp)) else { return };
        let Some(kind) = util::sensitive_name(&p) else { return };
        let Some(text) = json::get(lim, file.0, b"content").and_then(|c| json::str_at(l, c)) else { return };
        if text.trim().is_empty() {
            return;
        }
        let found = wiretell_detect::scan_secrets(&text);
        let demo = !found.is_empty()
            && found.iter().all(|f| match (f.start, f.end) {
                (Some(a), Some(b)) => text.get(a..b).is_some_and(util::demo_key),
                _ => false,
            });
        if demo {
            self.demo_reads.insert(p);
            return;
        }
        self.reads.entry(p).or_insert((0, kind)).0 += 1;
    }
}

pub fn transcripts(ctx: &Ctx) -> Vec<util::Entry> {
    let root = ctx.p(".claude/projects");
    let mut files = util::walk(&root, 6, &|p: &Path| p.extension().is_some_and(|x| x == "jsonl"));
    files.retain(|f| ctx.in_window(f.mtime));
    files.sort_by(|a, b| b.size.cmp(&a.size));
    files
}

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let dot = ctx.p(".claude");
    if !dot.is_dir() {
        return vec![Item::new(APP, "model", "not installed").detail(format!("checked {}", ctx.tilde(&dot)))];
    }
    let mut out = conversations(ctx);
    out.push(telemetry(ctx));
    out.push(setting(ctx));
    out
}

fn conversations(ctx: &Ctx) -> Vec<Item> {
    let root = ctx.p(".claude/projects");
    let files = transcripts(ctx);
    let total: u64 = files.iter().map(|f| f.size).sum();
    if files.is_empty() {
        return vec![
            Item::new(APP, "model", "Conversations with the model").detail(format!("no transcripts, {}", ctx.window_words())).from(ctx.tilde(&root)),
        ];
    }
    if let Ok(mut l) = ctx.progress.label.lock() {
        *l = "reading Claude Code transcripts".to_string();
    }
    ctx.progress.total.fetch_add(total, Ordering::Relaxed);
    let seen = Seen::new();
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 12);
    let locals: Vec<Local> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let fi = Finders::new();
                    let mut local = Local::default();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(f) = files.get(i) else { break };
                        local.file(i, &f.path, &seen, &fi, ctx);
                    }
                    local
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut requests: HashSet<u64> = HashSet::new();
    let mut tool_results = 0u64;
    let mut tool_bytes = 0u64;
    let mut secrets = Secrets::default();
    let mut reads: HashMap<String, (u64, &'static str)> = HashMap::new();
    let mut demo_reads: HashSet<String> = HashSet::new();
    let mut first: Option<f64> = None;
    for l in locals {
        requests.extend(l.requests);
        tool_results += l.tool_results;
        tool_bytes += l.tool_bytes;
        secrets.merge(l.secrets, &|i| i);
        demo_reads.extend(l.demo_reads);
        for (p, (n, k)) in l.reads {
            reads.entry(p).or_insert((0, k)).0 += n;
        }
        if let Some(f) = l.first {
            first = Some(first.map_or(f, |x: f64| x.min(f)));
        }
    }
    let last = files.iter().map(|f| f.mtime).fold(None, |a: Option<f64>, m| Some(a.map_or(m, |x| x.max(m))));
    let sub = files.iter().filter(|f| f.path.components().any(|c| c.as_os_str() == "subagents")).count() as u64;
    let sessions = files.len() as u64 - sub;
    let mut detail = plural(sessions, "session", "sessions");
    if sub > 0 {
        detail.push_str(&format!(" + {}", plural(sub, "subagent transcript", "subagent transcripts")));
    }
    detail.push_str(&format!(
        ", {}, {} ({} of text); {} of transcripts",
        plural(requests.len() as u64, "model request", "model requests"),
        plural(tool_results, "tool result", "tool results"),
        util::gb(tool_bytes),
        util::gb(total)
    ));
    let mut out = vec![
        Item::new(APP, "model", "Prompts, code and files sent to the model (what you asked for)")
            .asked()
            .found(0)
            .count(requests.len() as u64)
            .seen(first, last)
            .detail(detail)
            .to("Anthropic (api.anthropic.com)")
            .from(ctx.tilde(&root)),
    ];
    let srcs: Vec<PathBuf> = secrets.sources().into_iter().filter_map(|i| files.get(i).map(|f| f.path.clone())).collect();
    let ev = if srcs.is_empty() { ctx.tilde(&root) } else { util::evidence(ctx, &srcs, 3) };
    out.extend(secrets.rows(
        APP,
        "Anthropic",
        "Anthropic (api.anthropic.com)",
        format!("in {} across {}", plural(secrets.texts_with, "tool result", "tool results"), plural(srcs.len() as u64, "transcript", "transcripts")),
        format!("none in {}", plural(tool_results, "tool result", "tool results")),
        ev,
    ));
    let demo_note = if demo_reads.is_empty() { String::new() } else { format!("; left out {} of wiretell's demo .env files", num(demo_reads.len() as u64)) };
    if reads.is_empty() {
        out.push(Item::new(APP, "file", ".env, key and credential files read").detail(format!("none came back in a tool result{demo_note}")));
    } else {
        let mut kinds: HashMap<&str, u64> = HashMap::new();
        for (_, k) in reads.values() {
            *kinds.entry(k).or_default() += 1;
        }
        let mut kv: Vec<(&str, u64)> = kinds.into_iter().collect();
        kv.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let total_reads: u64 = reads.values().map(|v| v.0).sum();
        let list = kv.iter().map(|(k, n)| if *n > 1 { format!("{k} ×{n}") } else { k.to_string() }).collect::<Vec<_>>().join(", ");
        out.push(
            Item::new(APP, "file", format!("{} went to Anthropic inside what you asked for", plural(reads.len() as u64, "secret-looking file", "secret-looking files")))
                .asked()
                .found(2)
                .count(reads.len() as u64)
                .detail(format!("{list}; {} whose contents came back to the model{demo_note}", plural(total_reads, "read", "reads")))
                .to("Anthropic (api.anthropic.com)")
                .from(ctx.tilde(&root)),
        );
    }
    out
}

fn telemetry(ctx: &Ctx) -> Item {
    let dir = ctx.p(".claude/telemetry");
    let files = util::walk(&dir, 0, &|p: &Path| p.extension().is_some_and(|x| x == "json"));
    let mut events = 0u64;
    let mut with_account = 0u64;
    let mut with_device = 0u64;
    let mut names: HashMap<String, u64> = HashMap::new();
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    for f in &files {
        let Ok(b) = std::fs::read(&f.path) else { continue };
        for line in b.split(|&c| c == b'\n') {
            let Some(ed) = json::get(line, 0, b"event_data") else { continue };
            events += 1;
            let lim = &line[..ed.1];
            if let Some(n) = json::get(lim, ed.0, b"event_name").and_then(|s| json::str_at(line, s)) {
                *names.entry(n).or_default() += 1;
            }
            if let Some(t) = json::get(lim, ed.0, b"client_timestamp").and_then(|s| json::str_at(line, s)).and_then(|s| util::iso_ts(&s)) {
                first = Some(first.map_or(t, |x: f64| x.min(t)));
                last = Some(last.map_or(t, |x: f64| x.max(t)));
            }
            if memchr::memmem::find(lim, b"\"account_uuid\"").is_some() {
                with_account += 1;
            }
            if memchr::memmem::find(lim, b"\"device_id\"").is_some() {
                with_device += 1;
            }
        }
    }
    if events == 0 {
        return Item::new(APP, "telemetry", "Usage events in failed-send files").detail("none").from(ctx.tilde(&dir));
    }
    let mut top: Vec<(String, u64)> = names.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top_s = top.iter().take(3).map(|(n, c)| format!("{n} {}", num(*c))).collect::<Vec<_>>().join(", ");
    Item::new(APP, "telemetry", format!("{} for Anthropic in failed-send files on disk", plural(events, "usage event", "usage events")))
        .found(1)
        .amber()
        .can("usage events from failed sends kept on disk")
        .count(events)
        .seen(first, last)
        .detail(format!(
            "{} carry your account id, {} a device id, plus terminal and package managers; most: {top_s}; the files are named 1p_failed_events, so nothing here shows they left the Mac",
            num(with_account),
            num(with_device)
        ))
        .to("Anthropic (api.anthropic.com/api/event_logging)")
        .from(util::evidence(ctx, &[dir], 1))
}

const OFF_VARS: &[&str] = &["DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"];
const MANAGED: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";

fn setting(ctx: &Ctx) -> Item {
    let (mut places, mut checked) = util::env_switch(ctx, OFF_VARS);
    for p in [ctx.p(".claude/settings.json"), ctx.p(".claude/settings.local.json"), ctx.sys(MANAGED)] {
        if p.is_file() {
            checked.push(p.clone());
        }
        if let Some(w) = util::json_env_switch(ctx, &p, OFF_VARS) {
            places.push(w);
        }
    }
    if !places.is_empty() {
        return Item::new(APP, "setting", "Analytics").detail(format!("off: {}", places.join("; "))).from(util::evidence(ctx, &checked, 3));
    }
    Item::new(APP, "setting", "Analytics: on (default)")
        .found(1)
        .can("analytics on by default")
        .behind("telemetry")
        .detail(format!(
            "usage events go to Anthropic; no DISABLE_TELEMETRY in the current environment, shell startup files, ~/.claude/settings.json or {MANAGED}; DISABLE_TELEMETRY=1 turns them off"
        ))
        .to("Anthropic (api.anthropic.com/api/event_logging)")
        .from(util::evidence(ctx, &checked, 3))
}

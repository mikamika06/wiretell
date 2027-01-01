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
    tool_use: Finder<'static>,
    file_path: Finder<'static>,
    request: Finder<'static>,
    ts: Finder<'static>,
    blob: Finder<'static>,
}

impl Finders {
    fn new() -> Finders {
        Finders {
            tool_result: Finder::new(b"\"tool_result\""),
            tool_use: Finder::new(b"\"tool_use\""),
            file_path: Finder::new(b"\"file_path\""),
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
        let tr = fi.tool_result.find(l).is_some();
        let tu = !tr && fi.file_path.find(l).is_some() && fi.tool_use.find(l).is_some();
        if !tr && !tu {
            return;
        }
        if fi.blob.find(&l[..l.len().min(64)]).is_some() {
            return;
        }
        let Some(msg) = json::get(l, 0, b"message") else { return };
        let Some(content) = json::get(&l[..msg.1], msg.0, b"content") else { return };
        json::items(&l[..content.1], content.0, |s, e| {
            let mut ty: Option<&[u8]> = None;
            let mut body = None;
            let mut name: Option<&[u8]> = None;
            let mut input = None;
            json::fields(&l[..e], s, |k, vs, ve| {
                match k {
                    b"type" => ty = json::raw_str_at(l, (vs, ve)),
                    b"content" => body = Some((vs, ve)),
                    b"name" => name = json::raw_str_at(l, (vs, ve)),
                    b"input" => input = Some((vs, ve)),
                    _ => {}
                }
                true
            });
            match ty {
                Some(b"tool_result") => {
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
                }
                Some(b"tool_use") => {
                    if name != Some(&b"Read"[..]) {
                        return;
                    }
                    let Some(input) = input else { return };
                    if !seen.insert(util::fxhash(&l[s..e]) ^ 0x5bd1_e995) {
                        return;
                    }
                    let Some(p) = json::get(&l[..input.1], input.0, b"file_path").and_then(|sp| json::str_at(l, sp)) else { return };
                    if let Some(kind) = util::sensitive_name(&p) {
                        self.reads.entry(p).or_insert((0, kind)).0 += 1;
                    }
                }
                _ => {}
            }
        });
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
    let mut first: Option<f64> = None;
    for l in locals {
        requests.extend(l.requests);
        tool_results += l.tool_results;
        tool_bytes += l.tool_bytes;
        secrets.merge(l.secrets, &|i| i);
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
    if secrets.unique() > 0 {
        let srcs: Vec<PathBuf> = secrets.sources().into_iter().filter_map(|i| files.get(i).map(|f| f.path.clone())).collect();
        out.push(
            Item::new(APP, "secret", format!("{} went to Anthropic inside what Claude Code read", plural(secrets.unique(), "string that looks like a key", "strings that look like keys")))
                .found(secrets.max_severity().max(2))
                .count(secrets.unique())
                .detail(secrets.with_own(format!("{}; in {} across {}", secrets.labels(), plural(secrets.texts_with, "tool result", "tool results"), plural(srcs.len() as u64, "transcript", "transcripts"))))
                .to("Anthropic (api.anthropic.com)")
                .from(util::evidence(ctx, &srcs, 3)),
        );
    } else {
        out.push(Item::new(APP, "secret", "Key-like strings in what it read").detail(secrets.with_own(format!("none in {}", plural(tool_results, "tool result", "tool results")))));
    }
    if reads.is_empty() {
        out.push(Item::new(APP, "file", ".env, key and credential files read").detail("none"));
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
            Item::new(APP, "file", format!("Read {} and sent the contents to Anthropic", plural(reads.len() as u64, "secret-looking file", "secret-looking files")))
                .found(2)
                .count(reads.len() as u64)
                .detail(format!("{list}; {}", plural(total_reads, "read", "reads")))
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
        return Item::new(APP, "telemetry", "Usage events waiting on disk").detail("none").from(ctx.tilde(&dir));
    }
    let mut top: Vec<(String, u64)> = names.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top_s = top.iter().take(3).map(|(n, c)| format!("{n} {}", num(*c))).collect::<Vec<_>>().join(", ");
    Item::new(APP, "telemetry", format!("{} for Anthropic kept on disk after a failed send (retried later)", plural(events, "usage event", "usage events")))
        .found(1)
        .count(events)
        .seen(first, last)
        .detail(format!("{} carry your account id, {} a device id, plus terminal and package managers; most: {top_s}", num(with_account), num(with_device)))
        .to("Anthropic (api.anthropic.com/api/event_logging)")
        .from(util::evidence(ctx, &[dir], 1))
}

fn env_flag(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::String(s)) => !s.is_empty() && s != "0" && !s.eq_ignore_ascii_case("false"),
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_i64() != Some(0),
        _ => false,
    }
}

fn setting(ctx: &Ctx) -> Item {
    let keys = ["DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"];
    let mut off_by: Option<(String, PathBuf)> = None;
    let mut checked = Vec::new();
    for rel in [".claude/settings.json", ".claude/settings.local.json"] {
        let p = ctx.p(rel);
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        checked.push(p.clone());
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        for k in keys {
            if env_flag(v.get("env").and_then(|e| e.get(k))) && off_by.is_none() {
                off_by = Some((k.to_string(), p.clone()));
            }
        }
    }
    match off_by {
        Some((k, p)) => Item::new(APP, "setting", "Analytics").detail(format!("off ({k} in {})", ctx.tilde(&p))).from(ctx.tilde(&p)),
        None => Item::new(APP, "setting", "Analytics: on (default)")
            .found(1)
            .can("analytics on by default")
            .behind("telemetry")
            .detail("usage events go to Anthropic; DISABLE_TELEMETRY=1 in the env block of ~/.claude/settings.json turns them off")
            .to("Anthropic (api.anthropic.com/api/event_logging)")
            .from(util::evidence(ctx, &checked, 2)),
    }
}

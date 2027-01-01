use super::util::{self, Secrets, plural};
use super::{Ctx, Item, leveldb};
use memchr::memmem;
use std::path::{Path, PathBuf};

const APP: &str = "chatgpt";
const DIFF_GATE: &str = "586515394";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let base = ctx.p("Library/Application Support/Codex");
    if !base.is_dir() {
        return vec![Item::new(APP, "diff", "not installed").detail(format!("checked {}", ctx.tilde(&base)))];
    }
    let logs = util::walk(&ctx.p("Library/Logs/com.openai.codex"), 5, &|p: &Path| p.extension().is_some_and(|x| x == "log"));
    let log_bytes: Vec<(PathBuf, Vec<u8>)> = logs.iter().filter_map(|e| std::fs::read(&e.path).ok().map(|b| (e.path.clone(), b))).collect();
    vec![gate(ctx, &base), diffs(ctx, &log_bytes), import_scan(ctx, &log_bytes)]
}

pub struct Gate {
    pub value: Option<bool>,
    pub received: Option<f64>,
    pub rule: Option<String>,
}

pub fn statsig_gate(entries: &[(Vec<u8>, Vec<u8>)], gate: &str) -> Option<Gate> {
    let mut best: Option<Gate> = None;
    for (k, v) in entries {
        let Some((_, key)) = leveldb::local_storage_key(k) else { continue };
        if !key.starts_with("statsig.cached.evaluations.") {
            continue;
        }
        let Some(text) = leveldb::local_storage_text(v) else { continue };
        let Ok(outer) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let inner = match outer.get("data") {
            Some(serde_json::Value::String(s)) => serde_json::from_str::<serde_json::Value>(s).ok(),
            Some(o @ serde_json::Value::Object(_)) => Some(o.clone()),
            _ => None,
        };
        let Some(inner) = inner else { continue };
        let received = outer.get("receivedAt").and_then(|x| x.as_f64()).map(|ms| ms / 1000.0);
        let g = inner.get("feature_gates").and_then(|g| g.get(gate));
        let value = g.and_then(|g| g.get("value")).and_then(|x| x.as_bool());
        let rule = g.and_then(|g| g.get("rule_id")).and_then(|x| x.as_str()).map(|s| s.to_string());
        let cand = Gate { value, received, rule };
        let better = match &best {
            None => true,
            Some(b) => (cand.value.is_some(), cand.received.unwrap_or(0.0)) > (b.value.is_some(), b.received.unwrap_or(0.0)),
        };
        if better {
            best = Some(cand);
        }
    }
    best
}

pub fn gate_in_body(body: &[u8], gate: &str) -> Option<bool> {
    for start in memmem::find_iter(body, gate.as_bytes()) {
        let end = start + gate.len();
        if (start > 0 && body[start - 1].is_ascii_digit()) || body.get(end).is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        let window: Vec<u8> = body[end..body.len().min(end + 4096)].iter().copied().filter(|&c| c != b'\\').collect();
        let Some(v) = memmem::find(&window, b"\"value\":") else { continue };
        if memmem::find_iter(&window[..v], b"\"id_type\"").count() > 1 || memmem::find(&window[..v], b"}}").is_some() {
            continue;
        }
        let rest = &window[v + 8..];
        let rest = &rest[rest.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(0)..];
        if rest.starts_with(b"true") {
            return Some(true);
        }
        if rest.starts_with(b"false") {
            return Some(false);
        }
    }
    None
}

pub fn live_gate(ctx: &Ctx, gate: &str) -> Option<(f64, bool)> {
    let db = ctx.db.as_ref()?;
    if !db.is_file() {
        return None;
    }
    let conn = crate::store::open_ro(db).ok()?;
    let mut st = conn
        .prepare("SELECT ts, res_body FROM flows WHERE path LIKE '%/wham/statsig/bootstrap%' AND res_body IS NOT NULL AND instr(CAST(res_body AS BLOB), CAST(?1 AS BLOB)) > 0 ORDER BY ts DESC LIMIT 20")
        .ok()?;
    let rows = st.query_map([gate], |r| Ok((r.get::<_, f64>(0)?, r.get::<_, Vec<u8>>(1)?))).ok()?;
    rows.flatten().find_map(|(ts, body)| gate_in_body(&body, gate).map(|v| (ts, v)))
}

fn gate(ctx: &Ctx, base: &Path) -> Item {
    let dir = base.join("Default/Local Storage/leveldb");
    let title = format!("Code-diff upload switch (Statsig gate {DIFF_GATE})");
    let entries = leveldb::read_dir(&dir);
    let live = live_gate(ctx, DIFF_GATE);
    let note = match live {
        Some((ts, v)) => format!(" · live value recorded by wiretell on {}: {}", util::fmt_range(Some(ts), None), if v { "on" } else { "off" }),
        None => " · run `wiretell open ChatGPT` to see today's value".to_string(),
    };
    let mut item = gate_row(ctx, &dir, &title, &entries);
    item.detail = Some(format!("{}{note}", item.detail.unwrap_or_default()));
    if item.found
        && let Some((ts, v)) = live
    {
        item.title = format!("{} (live value on {}: {})", item.title, util::fmt_range(Some(ts), None), if v { "on" } else { "off" });
    }
    item
}

fn gate_row(ctx: &Ctx, dir: &Path, title: &str, entries: &[(Vec<u8>, Vec<u8>)]) -> Item {
    let dir = dir.to_path_buf();
    let title = title.to_string();
    match statsig_gate(entries, DIFF_GATE) {
        Some(Gate { value: Some(true), received, rule }) => {
            let when = received.map(|r| format!(" cached on {}", util::fmt_range(Some(r), None))).unwrap_or_default();
            let rule = rule.map(|r| format!(", rule \"{r}\"")).unwrap_or_default();
            Item::new(APP, "flag", format!("Code-diff upload switch was on in flags{}", if when.is_empty() { " the app cached".to_string() } else { when.clone() }))
                .found(2)
                .can(format!("diff upload switch on in flags{when}"))
                .behind("diff")
                .seen(received, received)
                .detail(format!("Statsig gate {DIFF_GATE}{rule}; while on, turn diffs of your repos can go out as analytics events (issue #71902)"))
                .to("OpenAI (chatgpt.com/backend-api/wham/analytics-events)")
                .from(ctx.tilde(&dir))
        }
        Some(Gate { value: Some(false), received, .. }) => {
            let when = received.map(|r| format!(" (flags fetched {})", util::fmt_range(Some(r), None))).unwrap_or_default();
            Item::new(APP, "flag", title).detail(format!("off in the cached flags{when}")).from(ctx.tilde(&dir))
        }
        Some(_) => Item::new(APP, "flag", title).detail("not in the cached flags").from(ctx.tilde(&dir)),
        None => Item::new(APP, "flag", title).detail("no cached Statsig flags").from(ctx.tilde(&dir)),
    }
}

fn diffs(ctx: &Ctx, logs: &[(PathBuf, Vec<u8>)]) -> Item {
    let snap = ctx.p(".codex/turn-diff-snapshots");
    let files = util::walk(&snap, 4, &|_: &Path| true);
    let mut event_lines = 0u64;
    let mut log_paths = Vec::new();
    for (p, b) in logs {
        let n = memmem::find_iter(b, b"codex_turn_diff_event").count() as u64 + memmem::find_iter(b, b"wham/analytics-events").count() as u64;
        if n > 0 {
            event_lines += n;
            log_paths.push(p.clone());
        }
    }
    if files.is_empty() && event_lines == 0 {
        return Item::new(APP, "diff", "Code diffs staged or sent for upload").detail("no ~/.codex/turn-diff-snapshots, no codex_turn_diff_event in the app logs");
    }
    let mut secrets = Secrets::default();
    let mut bytes = 0u64;
    for (i, f) in files.iter().enumerate() {
        bytes += f.size;
        if f.size <= 8 << 20
            && let Ok(b) = std::fs::read(&f.path)
        {
            secrets.scan(&String::from_utf8_lossy(&b), i);
        }
    }
    let first = files.iter().map(|f| f.mtime).reduce(f64::min);
    let last = files.iter().map(|f| f.mtime).reduce(f64::max);
    let mut parts = Vec::new();
    if !files.is_empty() {
        parts.push(format!("{} ({})", plural(files.len() as u64, "snapshot file", "snapshot files"), util::gb(bytes)));
    }
    if secrets.strong() > 0 {
        parts.push(format!("{} inside: {}", plural(secrets.strong(), "key", "keys"), secrets.labels(true)));
    }
    if secrets.possible() > 0 {
        parts.push(format!("{} not counted", plural(secrets.possible(), "other key-like string", "other key-like strings")));
    }
    parts.extend(secrets.notes());
    if event_lines > 0 {
        parts.push(format!("{} in the app logs", plural(event_lines, "diff-upload log line", "diff-upload log lines")));
    }
    let mut ev = Vec::new();
    if !files.is_empty() {
        ev.push(snap.clone());
    }
    ev.extend(log_paths);
    Item::new(APP, "diff", format!("Code diffs staged for upload to OpenAI{}", if event_lines > 0 { " and upload events logged" } else { "" }))
        .found(if secrets.strong() > 0 { 3 } else { 2 })
        .count(files.len() as u64)
        .seen(first, last)
        .detail(parts.join("; "))
        .to("OpenAI (chatgpt.com/backend-api/wham/analytics-events)")
        .from(util::evidence(ctx, &ev, 3))
}

fn kv_num(line: &str, key: &str) -> Option<u64> {
    let i = line.find(&format!(" {key}="))? + key.len() + 2;
    line[i..].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

fn import_scan(ctx: &Ctx, logs: &[(PathBuf, Vec<u8>)]) -> Item {
    let title = "Looked through Claude Code's sessions at launch (import check)";
    let mut n = 0u64;
    let mut sessions = 0u64;
    let mut items = 0u64;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    let mut paths = Vec::new();
    for (p, b) in logs {
        let mut hit = false;
        for line in b.split(|&c| c == b'\n') {
            if memmem::find(line, b"external_agent_import_provider_stage_finished").is_none() || memmem::find(line, b"providerId=claude-code").is_none() {
                continue;
            }
            let s = String::from_utf8_lossy(line);
            n += 1;
            hit = true;
            sessions = sessions.max(kv_num(&s, "sessionCount").unwrap_or(0));
            items = items.max(kv_num(&s, "claudeCodeItemCount").unwrap_or(0));
            if let Some(t) = s.split_whitespace().next().and_then(util::iso_ts) {
                first = Some(first.map_or(t, |x: f64| x.min(t)));
                last = Some(last.map_or(t, |x: f64| x.max(t)));
            }
        }
        if hit {
            paths.push(p.clone());
        }
    }
    if n == 0 {
        return Item::new(APP, "file", "Claude Code import check").detail("not in the app logs").from(ctx.tilde(&ctx.p("Library/Logs/com.openai.codex")));
    }
    Item::new(APP, "file", title)
        .found(0)
        .count(n)
        .seen(first, last)
        .detail(format!("read locally, up to {} and {}; only the counts are written to its log", plural(sessions, "session", "sessions"), plural(items, "setting item", "setting items")))
        .from(util::evidence(ctx, &paths, 2))
}



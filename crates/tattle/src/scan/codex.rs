use super::util::{self, Secrets, num, plural};
use super::{Ctx, Item, json};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

const APP: &str = "codex";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let dot = ctx.p(".codex");
    if !dot.is_dir() {
        return vec![Item::new(APP, "model", "not installed").detail(format!("checked {}", ctx.tilde(&dot)))];
    }
    let mut out = sessions(ctx);
    out.push(analytics_posts(ctx));
    out.push(setting(ctx));
    out
}

fn output_texts(b: &[u8], span: (usize, usize), out: &mut Vec<String>) {
    let mut raw = Vec::new();
    json::texts(b, span, &mut raw);
    for t in raw {
        let tb = t.trim_start().as_bytes();
        if tb.first() == Some(&b'{')
            && let Some(sp) = json::get(tb, 0, b"output")
        {
            json::texts(tb, sp, out);
            continue;
        }
        out.push(t);
    }
}

fn sessions(ctx: &Ctx) -> Vec<Item> {
    let mut files = Vec::new();
    for rel in [".codex/sessions", ".codex/archived_sessions"] {
        files.extend(util::walk(&ctx.p(rel), 5, &|p: &Path| {
            p.file_name().map(|n| n.to_string_lossy().into_owned()).is_some_and(|n| n.starts_with("rollout-") && n.ends_with(".jsonl"))
        }));
    }
    files.retain(|f| ctx.in_window(f.mtime));
    let root = ctx.p(".codex/sessions");
    if files.is_empty() {
        return vec![
            Item::new(APP, "model", "Conversations with the model").detail(format!("no sessions, {}", ctx.window_words())).from(ctx.tilde(&root)),
            Item::new(APP, "secret", "Key-like strings in tool output").detail("nothing to check"),
        ];
    }
    let mut origins: BTreeMap<String, u64> = BTreeMap::new();
    let mut turns = 0u64;
    let mut outputs = 0u64;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut secrets = Secrets::default();
    let mut first: Option<f64> = None;
    let mut bytes = 0u64;
    for (idx, f) in files.iter().enumerate() {
        let Ok(b) = std::fs::read(&f.path) else { continue };
        bytes += b.len() as u64;
        for line in b.split(|&c| c == b'\n') {
            let Some(ty) = json::get(line, 0, b"type").and_then(|s| json::raw_str_at(line, s)) else { continue };
            let Some(payload) = json::get(line, 0, b"payload") else { continue };
            let pl = &line[..payload.1];
            match ty {
                b"session_meta" => {
                    let o = json::get(pl, payload.0, b"originator").and_then(|s| json::str_at(line, s)).unwrap_or_else(|| "unknown".to_string());
                    *origins.entry(o).or_default() += 1;
                    if let Some(t) = json::get(pl, payload.0, b"timestamp").and_then(|s| json::str_at(line, s)).and_then(|s| util::iso_ts(&s)) {
                        first = Some(first.map_or(t, |x: f64| x.min(t)));
                    }
                }
                b"event_msg" => {
                    if json::get(pl, payload.0, b"type").and_then(|s| json::raw_str_at(line, s)) == Some(&b"task_started"[..]) {
                        turns += 1;
                    }
                }
                b"response_item" => {
                    let pty = json::get(pl, payload.0, b"type").and_then(|s| json::raw_str_at(line, s)).unwrap_or(b"");
                    if !pty.ends_with(b"_output") {
                        continue;
                    }
                    let Some(o) = json::get(pl, payload.0, b"output") else { continue };
                    if !seen.insert(util::fxhash(&line[o.0..o.1])) {
                        continue;
                    }
                    outputs += 1;
                    let mut texts = Vec::new();
                    output_texts(line, o, &mut texts);
                    for t in texts {
                        secrets.scan(&t, idx);
                    }
                }
                _ => {}
            }
        }
    }
    let last = files.iter().map(|f| f.mtime).fold(None, |a: Option<f64>, m| Some(a.map_or(m, |x| x.max(m))));
    let by: Vec<String> = origins.iter().map(|(o, n)| format!("{} {o}", num(*n))).collect();
    let mut out = vec![
        Item::new(APP, "model", "Prompts, code and command output sent to the model (what you asked for)")
            .asked()
            .found(0)
            .count(files.len() as u64)
            .seen(first, last)
            .detail(format!(
                "{} ({}), {}, {}; {}",
                plural(files.len() as u64, "session", "sessions"),
                by.join(", "),
                plural(turns, "turn", "turns"),
                plural(outputs, "tool output", "tool outputs"),
                util::gb(bytes)
            ))
            .to("OpenAI (chatgpt.com)")
            .from(ctx.tilde(&root)),
    ];
    let srcs: Vec<PathBuf> = secrets.sources().into_iter().filter_map(|i| files.get(i).map(|f| f.path.clone())).collect();
    let ev = if srcs.is_empty() { ctx.tilde(&root) } else { util::evidence(ctx, &srcs, 3) };
    out.extend(secrets.rows(
        APP,
        "OpenAI",
        "OpenAI (chatgpt.com)",
        format!("in {}", plural(secrets.texts_with, "tool output", "tool outputs")),
        format!("none in {}", plural(outputs, "tool output", "tool outputs")),
        ev,
    ));
    out
}

fn analytics_posts(ctx: &Ctx) -> Item {
    let db = ctx.p(".codex/logs_2.sqlite");
    let title = "Analytics posts to OpenAI in codex's own log";
    let mut n = 0u64;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    let mut dbs: Vec<PathBuf> = Vec::new();
    let mut candidates = vec![db];
    if let Ok(rd) = std::fs::read_dir(ctx.p(".codex")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("logs_") && name.ends_with(".sqlite") && !candidates.contains(&e.path()) {
                candidates.push(e.path());
            }
        }
    }
    for p in candidates {
        let Some(conn) = util::open_copy(ctx, &p) else { continue };
        dbs.push(p.clone());
        let Ok(mut st) = conn.prepare("SELECT ts, feedback_log_body FROM logs WHERE feedback_log_body LIKE 'Request completed%' AND feedback_log_body LIKE '%analytics-events%'") else {
            continue;
        };
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)));
        if let Ok(rows) = rows {
            for (ts, _) in rows.flatten() {
                n += 1;
                let t = ts as f64;
                first = Some(first.map_or(t, |x: f64| x.min(t)));
                last = Some(last.map_or(t, |x: f64| x.max(t)));
            }
        }
    }
    for f in util::walk(&ctx.p(".codex/log"), 1, &|p: &Path| p.extension().is_some_and(|x| x == "log")) {
        let Ok(b) = std::fs::read(&f.path) else { continue };
        let k = b.split(|&c| c == b'\n').filter(|l| memchr::memmem::find(l, b"analytics-events").is_some()).count() as u64;
        if k > 0 {
            n += k;
            last = Some(last.map_or(f.mtime, |x: f64| x.max(f.mtime)));
        }
        dbs.push(f.path);
    }
    if dbs.is_empty() {
        return Item::new(APP, "telemetry", title).detail("no codex logs").from(ctx.tilde(&ctx.p(".codex")));
    }
    if n == 0 {
        return Item::new(APP, "telemetry", title).detail("none logged").from(util::evidence(ctx, &dbs, 2));
    }
    Item::new(APP, "telemetry", format!("{} to OpenAI logged by codex", plural(n, "analytics post", "analytics posts")))
        .found(1)
        .count(n)
        .seen(first, last)
        .detail("POST chatgpt.com/backend-api/codex/analytics-events/events; the log keeps recent days only (codex CLI and the ChatGPT app's codex engine share it)")
        .to("OpenAI (chatgpt.com)")
        .from(util::evidence(ctx, &dbs, 2))
}

pub fn toml_bool(text: &str, section: &str, key: &str) -> Option<bool> {
    let mut current = String::new();
    let mut found = None;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            current = line.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        let full = if current.is_empty() { k.to_string() } else { format!("{current}.{k}") };
        if full == format!("{section}.{key}") {
            found = match v.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => found,
            };
        }
    }
    found
}

fn setting(ctx: &Ctx) -> Item {
    let user = match ctx.var("CODEX_HOME") {
        Some(h) if !h.is_empty() => PathBuf::from(h).join("config.toml"),
        _ => ctx.p(".codex/config.toml"),
    };
    let layers = [ctx.sys("/etc/codex/managed_config.toml"), user.clone(), ctx.sys("/etc/codex/config.toml")];
    let mut checked = Vec::new();
    let mut decided: Option<(bool, PathBuf)> = None;
    for p in &layers {
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        checked.push(p.clone());
        if decided.is_none()
            && let Some(v) = toml_bool(&text, "analytics", "enabled")
        {
            decided = Some((v, p.clone()));
        }
    }
    match decided {
        Some((false, p)) => Item::new(APP, "setting", "Analytics").detail(format!("off: [analytics] enabled = false in {}", ctx.tilde(&p))).from(ctx.tilde(&p)),
        v => {
            let explicit = v.as_ref().map(|(_, p)| format!(" ([analytics] enabled = true in {})", ctx.tilde(p))).unwrap_or_default();
            Item::new(APP, "setting", if v.is_some() { "Analytics: on" } else { "Analytics: on (default)" })
                .found(1)
                .can(if v.is_some() { "analytics on" } else { "analytics on by default" })
                .behind("telemetry")
                .detail(format!(
                    "thread, turn, command and file-change events go to OpenAI{explicit}; checked ~/.codex/config.toml, /etc/codex/config.toml and /etc/codex/managed_config.toml; [analytics] enabled = false turns them off for the CLI"
                ))
                .to("OpenAI (chatgpt.com)")
                .from(util::evidence(ctx, if checked.is_empty() { std::slice::from_ref(&user) } else { &checked }, 3))
        }
    }
}

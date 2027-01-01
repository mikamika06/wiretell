use super::util::{self, Secrets, plural};
use super::{Ctx, Item, json};
use std::path::{Path, PathBuf};

const APP: &str = "gemini-cli";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let dot = ctx.p(".gemini");
    if !dot.join("settings.json").is_file() && !dot.join("installation_id").is_file() && !dot.join("tmp").is_dir() {
        return vec![Item::new(APP, "model", "not installed").detail(format!("checked {}", ctx.tilde(&dot)))];
    }
    let mut out = chats(ctx, &dot);
    out.push(setting(ctx, &dot));
    out
}

fn chats(ctx: &Ctx, dot: &Path) -> Vec<Item> {
    let tmp = dot.join("tmp");
    let mut files = util::walk(&tmp, 4, &|p: &Path| {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let in_chats = p.parent().and_then(|d| d.file_name()).is_some_and(|n| n == "chats");
        (in_chats && (name.ends_with(".json") || name.ends_with(".jsonl"))) || name == "logs.json"
    });
    files.retain(|f| ctx.in_window(f.mtime));
    if files.is_empty() {
        return vec![Item::new(APP, "model", "Conversations with the model").detail(format!("no saved chats, {}", ctx.window_words())).from(ctx.tilde(&tmp))];
    }
    let mut secrets = Secrets::default();
    let mut sessions = 0u64;
    let mut bytes = 0u64;
    for (i, f) in files.iter().enumerate() {
        let Ok(b) = std::fs::read(&f.path) else { continue };
        bytes += b.len() as u64;
        if f.path.parent().and_then(|d| d.file_name()).is_some_and(|n| n == "chats") {
            sessions += 1;
        }
        let mut texts = Vec::new();
        for line in b.split(|&c| c == b'\n') {
            let s = json::ws(line, 0);
            if let Some(e) = json::value_end(line, s) {
                json::all_strings(line, (s, e), 16, &mut texts);
            }
        }
        for t in texts {
            secrets.scan(&t, i);
        }
    }
    let first = files.iter().map(|f| f.mtime).reduce(f64::min);
    let last = files.iter().map(|f| f.mtime).reduce(f64::max);
    let mut out = vec![
        Item::new(APP, "model", "Prompts, code and tool output sent to the model (what you asked for)")
            .asked()
            .found(0)
            .count(sessions)
            .seen(first, last)
            .detail(format!("{}; {}", plural(sessions, "saved chat", "saved chats"), util::gb(bytes)))
            .to("Google (generativelanguage / cloudcode-pa.googleapis.com)")
            .from(ctx.tilde(&tmp)),
    ];
    let srcs: Vec<PathBuf> = secrets.sources().into_iter().filter_map(|i| files.get(i).map(|f| f.path.clone())).collect();
    let ev = if srcs.is_empty() { ctx.tilde(&tmp) } else { util::evidence(ctx, &srcs, 3) };
    out.extend(secrets.rows(
        APP,
        "Google",
        "Google",
        format!("in {}", plural(srcs.len() as u64, "saved chat", "saved chats")),
        "none".to_string(),
        ev,
    ));
    out
}

fn usage_flag(p: &Path) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()?;
    v.get("privacy").and_then(|x| x.get("usageStatisticsEnabled")).or_else(|| v.get("usageStatisticsEnabled")).and_then(|x| x.as_bool())
}

fn setting(ctx: &Ctx, dot: &Path) -> Item {
    let p = dot.join("settings.json");
    let pick = |var: &str, default: &str| match ctx.var(var) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => ctx.sys(default),
    };
    let system = pick("GEMINI_CLI_SYSTEM_SETTINGS_PATH", "/Library/Application Support/GeminiCli/settings.json");
    let defaults = pick("GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "/Library/Application Support/GeminiCli/system-defaults.json");
    let decided = [system, p.clone(), defaults].into_iter().find_map(|f| usage_flag(&f).map(|v| (v, f)));
    let flag = decided.as_ref().map(|d| d.0);
    if let Some((false, f)) = &decided {
        return Item::new(APP, "setting", "Usage statistics").detail(format!("off: usageStatisticsEnabled false in {}", ctx.tilde(f))).from(ctx.tilde(f));
    }
    let logged_in = dot.join("oauth_creds.json").is_file() || dot.join("google_accounts.json").is_file();
    let mut detail = match util::mtime(&dot.join("installation_id")) {
        Some(t) => format!("it has run here (installation id since {}); ", util::fmt_range(Some(t), None)),
        None => String::new(),
    };
    detail.push_str("events carry an installation id, CPU, RAM, GPU and MCP server names");
    if logged_in {
        detail.push_str(", and your Google email");
    }
    if let Some((true, f)) = &decided {
        detail.push_str(&format!("; usageStatisticsEnabled true in {}", ctx.tilde(f)));
    }
    detail.push_str("; checked ~/.gemini/settings.json and the system settings and defaults in /Library/Application Support/GeminiCli; \"usageStatisticsEnabled\": false under \"privacy\" turns them off");
    Item::new(APP, "setting", if flag == Some(true) { "Usage statistics: on" } else { "Usage statistics: on (default)" })
        .found(1)
        .can(if flag == Some(true) { "usage statistics on" } else { "usage statistics on by default" })
        .behind("telemetry")
        .detail(detail)
        .to("Google (play.googleapis.com/log)")
        .from(ctx.tilde(&p))
}

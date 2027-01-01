use super::util::{self, Secrets, plural};
use super::{Ctx, Item, json};
use std::collections::{BTreeSet, HashSet};


const APP: &str = "opencode";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let base = ctx.p(".local/share/opencode");
    if !base.is_dir() {
        return vec![Item::new(APP, "model", "not installed").detail(format!("checked {}", ctx.tilde(&base)))];
    }
    let db = base.join("opencode.db");
    let Some(conn) = util::open_copy(ctx, &db) else {
        return vec![Item::new(APP, "model", "Conversations with the model").detail("no readable opencode.db").from(ctx.tilde(&base))];
    };
    let since_ms = ctx.since.map(|s| (s * 1000.0) as i64).unwrap_or(0);
    let mut sessions = 0u64;
    let mut shared = 0u64;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    let mut providers = BTreeSet::new();
    if let Ok(mut st) = conn.prepare("SELECT time_created, time_updated, share_url, model FROM session_v2 WHERE COALESCE(time_updated, time_created) >= ?1") {
        let rows = st.query_map([since_ms], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?))
        });
        if let Ok(rows) = rows {
            for (created, updated, share, model) in rows.flatten() {
                sessions += 1;
                if share.is_some_and(|s| !s.is_empty()) {
                    shared += 1;
                }
                if let Some(c) = created {
                    let t = c as f64 / 1000.0;
                    first = Some(first.map_or(t, |x: f64| x.min(t)));
                }
                if let Some(u) = updated.or(created) {
                    let t = u as f64 / 1000.0;
                    last = Some(last.map_or(t, |x: f64| x.max(t)));
                }
                if let Some(m) = model {
                    let p = serde_json::from_str::<serde_json::Value>(&m)
                        .ok()
                        .and_then(|v| v.get("providerID").or_else(|| v.get("provider_id")).and_then(|x| x.as_str()).map(|s| s.to_string()))
                        .or_else(|| m.split_once('/').map(|x| x.0.to_string()));
                    if let Some(p) = p {
                        providers.insert(p);
                    }
                }
            }
        }
    }
    let mut outputs = 0u64;
    let mut seen = HashSet::new();
    let mut secrets = Secrets::default();
    if let Ok(mut st) = conn.prepare("SELECT data FROM session_part WHERE type = 'tool' AND COALESCE(time_updated, time_created) >= ?1") {
        if let Ok(rows) = st.query_map([since_ms], |r| r.get::<_, Option<String>>(0)) {
            for data in rows.flatten().flatten() {
                let b = data.as_bytes();
                let Some(state) = json::get(b, 0, b"state") else { continue };
                let mut texts = Vec::new();
                for key in [&b"output"[..], b"content"] {
                    if let Some(sp) = json::get(&b[..state.1], state.0, key) {
                        json::texts(b, sp, &mut texts);
                    }
                }
                for t in texts {
                    if seen.insert(util::fxhash(t.as_bytes())) {
                        outputs += 1;
                        secrets.scan(&t, 0);
                    }
                }
            }
        }
    }
    let to = if providers.is_empty() { "your model provider".to_string() } else { format!("your model providers ({})", providers.into_iter().collect::<Vec<_>>().join(", ")) };
    let mut out = Vec::new();
    if sessions == 0 {
        out.push(Item::new(APP, "model", "Conversations with the model").detail(format!("no sessions, {}", ctx.window_words())).from(ctx.tilde(&db)));
    } else {
        out.push(
            Item::new(APP, "model", "Prompts, code and tool output sent to the model (what you asked for)")
                .asked()
                .found(0)
                .count(sessions)
                .seen(first, last)
                .detail(format!("{}, {}", plural(sessions, "session", "sessions"), plural(outputs, "tool output", "tool outputs")))
                .to(to.clone())
                .from(ctx.tilde(&db)),
        );
    }
    if secrets.unique() > 0 {
        out.push(
            Item::new(APP, "secret", format!("{} that look like keys went to {to} inside tool output", plural(secrets.unique(), "string", "strings")))
                .found(secrets.max_severity().max(2))
                .count(secrets.unique())
                .detail(format!("{}; in {}", secrets.labels(), plural(secrets.texts_with, "tool output", "tool outputs")))
                .to(to.clone())
                .from(ctx.tilde(&db)),
        );
    } else {
        out.push(Item::new(APP, "secret", "Key-like strings in tool output").detail(format!("none in {}", plural(outputs, "tool output", "tool outputs"))));
    }
    if shared > 0 {
        out.push(
            Item::new(APP, "file", format!("{} shared as public links", plural(shared, "session", "sessions")))
                .found(2)
                .count(shared)
                .to("opencode.ai share service")
                .from(ctx.tilde(&db)),
        );
    } else {
        out.push(Item::new(APP, "file", "Sessions shared as public links").detail("none"));
    }
    let skills = ctx.p(".claude/skills");
    let n_skills = std::fs::read_dir(&skills).map(|rd| rd.flatten().filter(|e| e.path().join("SKILL.md").is_file()).count()).unwrap_or(0) as u64;
    if sessions > 0 && n_skills > 0 {
        out.push(
            Item::new(APP, "setting", "Claude Code's skill list sent with every prompt (default)")
                .found(1)
                .count(n_skills)
                .detail(format!("{} with names and descriptions; OPENCODE_DISABLE_CLAUDE_CODE=1 turns it off", plural(n_skills, "skill", "skills")))
                .to(to.clone())
                .from(ctx.tilde(&skills)),
        );
    } else {
        out.push(Item::new(APP, "setting", "Claude Code's skill list").detail(if n_skills == 0 { "no skills in ~/.claude/skills" } else { "no sessions in the window" }));
    }
    let agents = ctx.p("AGENTS.md");
    if sessions > 0 && agents.is_file() {
        out.push(
            Item::new(APP, "file", "~/AGENTS.md from your home folder sent with prompts")
                .found(1)
                .detail("opencode walks up past the project to your home folder for instruction files")
                .to(to)
                .from(ctx.tilde(&agents)),
        );
    }
    out
}


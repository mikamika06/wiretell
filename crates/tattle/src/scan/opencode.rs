use super::util::{self, Secrets, plural};
use super::{Ctx, Item, json};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

#[derive(Default)]
struct Acc {
    sessions: u64,
    shared: u64,
    first: Option<f64>,
    last: Option<f64>,
    providers: BTreeSet<String>,
    outputs: u64,
    seen: HashSet<u64>,
    secrets: Secrets,
}

impl Acc {
    fn session(&mut self, created: Option<f64>, updated: Option<f64>, share: Option<&str>, provider: Option<String>) {
        self.sessions += 1;
        if share.is_some_and(|s| !s.is_empty()) {
            self.shared += 1;
        }
        if let Some(t) = created {
            self.first = Some(self.first.map_or(t, |x: f64| x.min(t)));
        }
        if let Some(t) = updated.or(created) {
            self.last = Some(self.last.map_or(t, |x: f64| x.max(t)));
        }
        if let Some(p) = provider {
            self.providers.insert(p);
        }
    }

    fn tool_part(&mut self, data: &[u8]) {
        let Some(state) = json::get(data, 0, b"state") else { return };
        let mut texts = Vec::new();
        for key in [&b"output"[..], b"content"] {
            if let Some(sp) = json::get(&data[..state.1], state.0, key) {
                json::texts(data, sp, &mut texts);
            }
        }
        for t in texts {
            if self.seen.insert(util::fxhash(t.as_bytes())) {
                self.outputs += 1;
                self.secrets.scan(&t, 0);
            }
        }
    }
}

fn provider_of(model: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(model)
        .ok()
        .and_then(|v| v.get("providerID").or_else(|| v.get("provider_id")).and_then(|x| x.as_str()).map(|s| s.to_string()))
        .or_else(|| model.split_once('/').map(|x| x.0.to_string()))
}

fn read_db(ctx: &Ctx, db: &Path, acc: &mut Acc) -> bool {
    let Some(conn) = util::open_copy(ctx, db) else { return false };
    let since_ms = ctx.since.map(|s| (s * 1000.0) as i64).unwrap_or(0);
    if let Ok(mut st) = conn.prepare("SELECT time_created, time_updated, share_url, model FROM session_v2 WHERE COALESCE(time_updated, time_created) >= ?1")
        && let Ok(rows) = st.query_map([since_ms], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?))
        })
    {
        for (created, updated, share, model) in rows.flatten() {
            acc.session(created.map(|c| c as f64 / 1000.0), updated.map(|c| c as f64 / 1000.0), share.as_deref(), model.as_deref().and_then(provider_of));
        }
    }
    if let Ok(mut st) = conn.prepare("SELECT data FROM session_part WHERE type = 'tool' AND COALESCE(time_updated, time_created) >= ?1")
        && let Ok(rows) = st.query_map([since_ms], |r| r.get::<_, Option<String>>(0))
    {
        for data in rows.flatten().flatten() {
            acc.tool_part(data.as_bytes());
        }
    }
    true
}

fn read_storage(ctx: &Ctx, storage: &Path, acc: &mut Acc) -> bool {
    let mut files = util::walk(storage, 5, &|p: &Path| p.extension().is_some_and(|x| x == "json"));
    files.retain(|f| ctx.in_window(f.mtime));
    for f in files {
        let kind = f.path.strip_prefix(storage).ok().and_then(|r| r.components().next()).map(|c| c.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
        let Ok(b) = std::fs::read(&f.path) else { continue };
        match kind.as_str() {
            "session" => {
                let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null);
                let t = |k: &str| v.get("time").and_then(|x| x.get(k)).and_then(|x| x.as_f64()).map(|ms| ms / 1000.0);
                let share = v.get("share").and_then(|x| x.get("url")).and_then(|x| x.as_str());
                acc.session(t("created").or(Some(f.mtime)), t("updated"), share, None);
            }
            "part" => {
                if memchr::memmem::find(&b, b"\"type\":\"tool\"").is_some() || memchr::memmem::find(&b, b"\"type\": \"tool\"").is_some() {
                    acc.tool_part(&b);
                }
            }
            _ => {}
        }
    }
    true
}


const APP: &str = "opencode";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let base = ctx.p(".local/share/opencode");
    if !base.is_dir() {
        return vec![Item::new(APP, "model", "not installed").detail(format!("checked {}", ctx.tilde(&base)))];
    }
    let db = base.join("opencode.db");
    let storage = base.join("storage");
    let mut acc = Acc::default();
    let from_db = read_db(ctx, &db, &mut acc);
    let from_storage = storage.is_dir() && read_storage(ctx, &storage, &mut acc);
    if !from_db && !from_storage {
        return vec![Item::new(APP, "model", "Conversations with the model").detail("no readable opencode.db or storage folder").from(ctx.tilde(&base))];
    }
    let where_from = if from_db { ctx.tilde(&db) } else { ctx.tilde(&storage) };
    let Acc { sessions, shared, first, last, providers, outputs, secrets, .. } = acc;
    let to = if providers.is_empty() { "your model provider".to_string() } else { format!("your model providers ({})", providers.into_iter().collect::<Vec<_>>().join(", ")) };
    let mut out = Vec::new();
    if sessions == 0 {
        out.push(Item::new(APP, "model", "Conversations with the model").detail(format!("no sessions, {}", ctx.window_words())).from(where_from.clone()));
    } else {
        out.push(
            Item::new(APP, "model", "Prompts, code and tool output sent to the model (what you asked for)")
                .asked()
                .found(0)
                .count(sessions)
                .seen(first, last)
                .detail(format!("{}, {}", plural(sessions, "session", "sessions"), plural(outputs, "tool output", "tool outputs")))
                .to(to.clone())
                .from(where_from.clone()),
        );
    }
    if secrets.unique() > 0 {
        out.push(
            Item::new(APP, "secret", format!("{} went to {to} inside tool output", plural(secrets.unique(), "string that looks like a key", "strings that look like keys")))
                .found(secrets.max_severity().max(2))
                .count(secrets.unique())
                .detail(secrets.with_own(format!("{}; in {}", secrets.labels(), plural(secrets.texts_with, "tool output", "tool outputs"))))
                .to(to.clone())
                .from(where_from.clone()),
        );
    } else {
        out.push(Item::new(APP, "secret", "Key-like strings in tool output").detail(secrets.with_own(format!("none in {}", plural(outputs, "tool output", "tool outputs")))));
    }
    if shared > 0 {
        out.push(
            Item::new(APP, "file", format!("{} shared as public links", plural(shared, "session", "sessions")))
                .found(2)
                .count(shared)
                .to("opencode.ai share service")
                .from(where_from.clone()),
        );
    } else {
        out.push(Item::new(APP, "file", "Sessions shared as public links").detail("none"));
    }
    let skills = ctx.p(".claude/skills");
    let n_skills = std::fs::read_dir(&skills).map(|rd| rd.flatten().filter(|e| e.path().join("SKILL.md").is_file()).count()).unwrap_or(0) as u64;
    if sessions > 0 && n_skills > 0 {
        out.push(
            Item::new(APP, "setting", "Claude Code's skill list goes out with every prompt (default)")
                .found(1)
                .can("adds Claude Code's skill list to prompts")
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
            Item::new(APP, "setting", "~/AGENTS.md from your home folder goes out with prompts (default)")
                .found(1)
                .can("adds ~/AGENTS.md to prompts")
                .detail("opencode walks up past the project to your home folder for instruction files")
                .to(to)
                .from(ctx.tilde(&agents)),
        );
    }
    out
}


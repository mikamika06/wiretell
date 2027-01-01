use super::util::{self, plural};
use super::{Ctx, Item};
use std::collections::BTreeSet;
use std::path::Path;

const APP: &str = "chatgpt-classic";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let base = ctx.p("Library/Application Support/com.openai.chat");
    if !base.is_dir() {
        return vec![Item::new(APP, "telemetry", "not installed").detail(format!("checked {}", ctx.tilde(&base)))];
    }
    vec![pairing(ctx, &base), sentry(ctx, &base), Item::new(APP, "telemetry", "Analytics (Statsig, Segment, Datadog)").detail("leave no trace on disk; the app pins its certificates, so a live capture shows hosts only")]
}

fn pairing(ctx: &Ctx, base: &Path) -> Item {
    let dir = base.join("app_pairing_extensions");
    let files = util::walk(&dir, 0, &|_: &Path| true);
    if files.is_empty() {
        return Item::new(APP, "setting", "Work with Apps").detail("no paired apps").from(ctx.tilde(&dir));
    }
    let mut apps = BTreeSet::new();
    let mut workspaces = BTreeSet::new();
    for f in &files {
        let Ok(text) = std::fs::read_to_string(&f.path) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        if let Some(a) = v.get("appName").and_then(|x| x.as_str()) {
            apps.insert(a.to_string());
        }
        if let Some(w) = v.get("workspaceName").and_then(|x| x.as_str()) {
            workspaces.insert(w.to_string());
        }
    }
    let first = files.iter().map(|f| f.mtime).reduce(f64::min);
    let last = files.iter().map(|f| f.mtime).reduce(f64::max);
    let names: Vec<String> = apps.into_iter().collect();
    Item::new(APP, "setting", format!("Work with Apps paired with {}", if names.is_empty() { "an app".to_string() } else { names.join(", ") }))
        .asked()
        .found(0)
        .count(files.len() as u64)
        .seen(first, last)
        .detail(format!("{} from {}; ChatGPT reads the open editor when you use it", plural(files.len() as u64, "registration", "registrations"), plural(workspaces.len() as u64, "workspace", "workspaces")))
        .to("OpenAI (chatgpt.com)")
        .from(ctx.tilde(&dir))
}

fn sentry(ctx: &Ctx, base: &Path) -> Item {
    let dir = base.join("io.sentry");
    let envs = util::walk(&dir, 4, &|p: &Path| p.parent().and_then(|d| d.file_name()).is_some_and(|n| n == "envelopes"));
    let crashes = util::walk(&dir.join("SentryCrash"), 4, &|p: &Path| p.parent().and_then(|d| d.file_name()).is_some_and(|n| n == "Reports"));
    let n = (envs.len() + crashes.len()) as u64;
    if n == 0 {
        return Item::new(APP, "telemetry", "Crash and error reports waiting to go to Sentry").detail("none").from(ctx.tilde(&dir));
    }
    let first = envs.iter().chain(crashes.iter()).map(|f| f.mtime).reduce(f64::min);
    let last = envs.iter().chain(crashes.iter()).map(|f| f.mtime).reduce(f64::max);
    Item::new(APP, "telemetry", format!("{} waiting to go to Sentry", plural(n, "crash or error report", "crash or error reports")))
        .found(1)
        .count(n)
        .seen(first, last)
        .detail("sent on the next launch")
        .to("Sentry (o33249.ingest.us.sentry.io)")
        .from(ctx.tilde(&dir))
}

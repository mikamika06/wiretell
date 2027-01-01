use super::util::{self, num, plural};
use super::{Ctx, Item};
use memchr::memmem;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const APP: &str = "gemini-desktop";

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let caches = ctx.p("Library/Caches/com.google.GeminiMacOS");
    let support = ctx.p("Library/Application Support/com.google.GeminiMacOS");
    if !caches.is_dir() && !support.is_dir() {
        return vec![Item::new(APP, "telemetry", "not installed").detail(format!("checked {}", ctx.tilde(&support)))];
    }
    let logs: Vec<(PathBuf, Vec<u8>)> = util::walk(&caches.join("Logs"), 1, &|p: &Path| p.extension().is_some_and(|x| x == "log"))
        .into_iter()
        .filter_map(|e| std::fs::read(&e.path).ok().map(|b| (e.path, b)))
        .collect();
    vec![remote(ctx, &caches, &logs), clearcut(ctx, &caches, &logs), scopes(ctx, &caches, &logs)]
}

fn line_ts(line: &[u8]) -> Option<f64> {
    let s = std::str::from_utf8(line.get(..19)?).ok()?;
    util::local_ts(s, "%Y%m%d-%H%M%S%.3f")
}

fn lines<'a>(logs: &'a [(PathBuf, Vec<u8>)], pat: &'a [u8]) -> (u64, Option<f64>, Option<f64>, Vec<PathBuf>) {
    let mut n = 0;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    let mut paths = Vec::new();
    for (p, b) in logs {
        let mut hit = false;
        for line in b.split(|&c| c == b'\n') {
            if memmem::find(line, pat).is_none() {
                continue;
            }
            n += 1;
            hit = true;
            if let Some(t) = line_ts(line) {
                first = Some(first.map_or(t, |x: f64| x.min(t)));
                last = Some(last.map_or(t, |x: f64| x.max(t)));
            }
        }
        if hit {
            paths.push(p.clone());
        }
    }
    (n, first, last, paths)
}

fn remote(ctx: &Ctx, caches: &Path, logs: &[(PathBuf, Vec<u8>)]) -> Item {
    let (n, first, last, paths) = lines(logs, b"[RemoteControl] Device registered");
    if n == 0 {
        return Item::new(APP, "access", "Remote control registration").detail("not in the app logs").from(ctx.tilde(&caches.join("Logs")));
    }
    let (tools, folders, offers) = offered(logs);
    let with = if offers == 0 {
        String::new()
    } else if tools == 0 && folders == 0 {
        ", with 0 tools and 0 folders".to_string()
    } else {
        format!(", with up to {} and {}", plural(tools, "tool", "tools"), plural(folders, "folder", "folders"))
    };
    let detail = if offers == 0 {
        "the log does not say which tools or folders it offered".to_string()
    } else {
        format!("every one of {} says \"Registering with {tools} tools, {folders} folders\"", plural(offers, "registration line", "registration lines"))
    };
    Item::new(APP, "access", format!("Registered this Mac as a remote-control device {}{with}", plural(n, "time", "times")))
        .found(1)
        .can(if tools == 0 && folders == 0 && offers > 0 { "remote-control device, 0 tools".to_string() } else { "remote-control device".to_string() })
        .count(n)
        .seen(first, last)
        .detail(if tools == 0 && folders == 0 { detail } else { format!("{detail}; up to {tools} tools and {folders} folders") })
        .to("Google (robinfrontend-pa.googleapis.com)")
        .from(util::evidence(ctx, &paths, 2))
}

fn offered(logs: &[(PathBuf, Vec<u8>)]) -> (u64, u64, u64) {
    let pat = b"Registering with ";
    let (mut tools, mut folders, mut n) = (0u64, 0u64, 0u64);
    for (_, b) in logs {
        for i in memmem::find_iter(b, pat) {
            let rest = &b[i + pat.len()..b.len().min(i + pat.len() + 64)];
            let s = String::from_utf8_lossy(rest);
            let mut words = s.split_whitespace();
            let (Some(t), Some("tools,"), Some(f), Some(w)) = (words.next(), words.next(), words.next(), words.next()) else { continue };
            if !w.starts_with("folders") {
                continue;
            }
            let (Ok(t), Ok(f)) = (t.parse::<u64>(), f.parse::<u64>()) else { continue };
            n += 1;
            tools = tools.max(t);
            folders = folders.max(f);
        }
    }
    (tools, folders, n)
}

fn clearcut(ctx: &Ctx, caches: &Path, logs: &[(PathBuf, Vec<u8>)]) -> Item {
    let (failed, first, last, paths) = lines(logs, b"Clearcut upload failed");
    let perf = util::walk(&caches.join("PerformanceLogs"), 0, &|p: &Path| p.extension().is_some_and(|x| x == "json"));
    if failed == 0 {
        let (n, _, _, _) = lines(logs, b"ClearcutServiceImpl");
        let d = if n == 0 { "not in the app logs" } else { "no upload attempts in the app logs" };
        return Item::new(APP, "telemetry", "Usage logging to Google (Clearcut)").detail(d).from(ctx.tilde(&caches.join("Logs")));
    }
    let (reached, _, _, _) = lines(logs, b"domain=com.google.HTTPStatus");
    let mut detail = "the app logs only failures, so nothing here shows an upload that worked".to_string();
    if reached > 0 {
        detail.push_str(&format!("; {} reached Google and got an error back", num(reached)));
    }
    if !perf.is_empty() {
        detail.push_str(&format!("; {} kept on disk", plural(perf.len() as u64, "performance report", "performance reports")));
    }
    Item::new(APP, "telemetry", format!("Usage logging to Google (Clearcut): {}, all failed", plural(failed, "upload attempt", "upload attempts")))
        .found(1)
        .amber()
        .count(failed)
        .seen(first, last)
        .detail(detail)
        .to("Google (play.googleapis.com/log)")
        .from(util::evidence(ctx, &paths, 2))
        .can("tries to log usage to Google")
}

fn scopes(ctx: &Ctx, caches: &Path, logs: &[(PathBuf, Vec<u8>)]) -> Item {
    let prefix = b"https://www.googleapis.com/auth/";
    let mut set = BTreeSet::new();
    for (_, b) in logs {
        for i in memmem::find_iter(b, prefix) {
            let s = i + prefix.len();
            let e = b[s..].iter().position(|c| !(c.is_ascii_alphanumeric() || *c == b'.' || *c == b'_')).map(|x| s + x).unwrap_or(b.len());
            if e > s {
                set.insert(String::from_utf8_lossy(&b[s..e]).into_owned());
            }
        }
    }
    if set.is_empty() {
        return Item::new(APP, "access", "Google account access").detail("no token scopes in the app logs").from(ctx.tilde(&caches.join("Logs")));
    }
    let wide: Vec<&str> = ["drive", "calendar", "photos.image.readonly", "cloud-platform", "cclog"].into_iter().filter(|w| set.contains(*w)).collect();
    let mut names = Vec::new();
    if set.contains("drive") {
        names.push("Drive");
    }
    if set.contains("calendar") {
        names.push("Calendar");
    }
    if set.iter().any(|s| s.starts_with("photos")) {
        names.push("Photos");
    }
    let title = if names.is_empty() { "Signed in to Google".to_string() } else { format!("Signed in with access to your Google {}", names.join(", ")) };
    let it = Item::new(APP, "access", title);
    let it = if names.is_empty() { it.asked().found(0) } else { it.found(1).can(format!("{} scopes", names.join(", "))) };
    it
        .count(set.len() as u64)
        .detail(format!("{} incl. {}", plural(set.len() as u64, "token scope", "token scopes"), wide.join(", ")))
        .to("Google")
        .from(ctx.tilde(&caches.join("Logs")))
}

use super::util::{self, num, plural};
use super::{Ctx, Item, leveldb};
use memchr::memmem;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

const APP: &str = "claude-desktop";
const SIMPLE_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
const FCACHE_MAGIC: &[u8] = b"CLF\x03\x00\x9a\xb7\xe2";
const UMBER_FLAG: &str = "4002574122";
const BRIDGE: &str = "[remote-tools-device] connecting DO bridge with:";
const SERVED: &str = "[remote-tools-device] served ";
const GENERIC_TITLES: &[&str] = &[
    "", "claude", "new chat", "new conversation", "untitled", "settings", "projects", "recents", "chats", "artifacts", "login", "log in",
    "claude.ai", "home", "search", "code", "cowork", "library",
];

pub fn scan(ctx: &Ctx) -> Vec<Item> {
    let base = ctx.p("Library/Application Support/Claude");
    if !base.is_dir() {
        return vec![Item::new(APP, "beacon", "not installed").detail(format!("checked {}", ctx.tilde(&base)))];
    }
    let logs = read_logs(&ctx.p("Library/Logs/Claude"));
    vec![sift(ctx, &base), device_check(ctx, &base, &logs), bridge(ctx, &logs), served(ctx, &logs)]
}

pub struct CacheEntry {
    pub url: String,
    pub date: Option<f64>,
}

pub fn cache_entry(bytes: &[u8]) -> Option<CacheEntry> {
    if bytes.len() < 24 || u64::from_le_bytes(bytes[..8].try_into().ok()?) != SIMPLE_MAGIC {
        return None;
    }
    let klen = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
    let key = std::str::from_utf8(bytes.get(24..24 + klen)?).ok()?;
    let url = key.rsplit(' ').next()?.to_string();
    let rest = &bytes[24 + klen..];
    let date = [&b"\0date:"[..], b"\0Date:"].iter().find_map(|pat| {
        let i = memmem::find(rest, pat)? + pat.len();
        let end = memchr::memchr(0, &rest[i..]).map(|e| i + e).unwrap_or(rest.len().min(i + 64));
        util::http_date(&String::from_utf8_lossy(&rest[i..end]))
    });
    Some(CacheEntry { url, date })
}

pub fn cache_dirs(base: &Path) -> Vec<PathBuf> {
    let mut v = vec![base.join("Cache/Cache_Data"), base.join("Cache.noindex/Cache_Data")];
    if let Ok(rd) = std::fs::read_dir(base.join("Partitions")) {
        for e in rd.flatten() {
            v.push(e.path().join("Cache/Cache_Data"));
        }
    }
    let mut seen = HashSet::new();
    v.into_iter().filter(|d| d.is_dir() && std::fs::canonicalize(d).map(|c| seen.insert(c)).unwrap_or(false)).collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(c) => {
                        out.push(c);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

pub fn chat_title(t: &str) -> Option<String> {
    let d = pct_decode(t);
    let trimmed = d.trim();
    let core = trimmed.strip_suffix(" - Claude").or_else(|| trimmed.strip_suffix(" | Claude")).unwrap_or(trimmed).trim();
    let lower = core.to_lowercase();
    (!GENERIC_TITLES.contains(&lower.as_str())).then(|| core.to_string())
}

fn sift(ctx: &Ctx, base: &Path) -> Item {
    let dirs = cache_dirs(base);
    let mut entries = 0u64;
    let mut beacons = 0u64;
    let mut with_ui = 0u64;
    let mut with_title = 0u64;
    let mut script = false;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    let mut titles: Vec<String> = Vec::new();
    let mut evidence: Vec<PathBuf> = Vec::new();
    for d in &dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        let mut hit_here = false;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.ends_with("_0") {
                continue;
            }
            let Ok(bytes) = std::fs::read(e.path()) else { continue };
            let Some(entry) = cache_entry(&bytes) else { continue };
            entries += 1;
            let url = entry.url.as_str();
            if url.contains("s-cdn.anthropic.com/s") && url.ends_with(".js") {
                script = true;
            }
            if !url.contains("s-cdn.anthropic.com/images/") {
                continue;
            }
            beacons += 1;
            hit_here = true;
            let query = url.split_once('?').map(|x| x.1).unwrap_or("");
            if param(query, "ui").is_some_and(|v| !v.is_empty()) {
                with_ui += 1;
            }
            if let Some(t) = param(query, "t").and_then(chat_title) {
                with_title += 1;
                if !titles.contains(&t) {
                    titles.push(t);
                }
            }
            let when = entry.date.or_else(|| util::mtime(&e.path()));
            if let Some(w) = when {
                first = Some(first.map_or(w, |f: f64| f.min(w)));
                last = Some(last.map_or(w, |l: f64| l.max(w)));
            }
        }
        if hit_here {
            evidence.push(d.clone());
        }
    }
    let title = if with_ui > 0 { "Sift fraud beacon with your account id" } else { "Sift fraud beacon" };
    if beacons == 0 {
        let mut d = format!("no beacon in the web cache ({} checked)", plural(entries, "entry", "entries"));
        if script {
            d.push_str("; the Sift script itself is cached");
        }
        return Item::new(APP, "beacon", title).detail(d).from(util::evidence(ctx, &dirs, 3));
    }
    let mut detail = format!("{} of {} carried your account UUID; {} a chat title", num(with_ui), num(beacons), num(with_title));
    if with_title > 0 && !ctx.show_titles {
        detail.push_str(" (titles hidden, --show-titles)");
    }
    detail.push_str("; each also carries ~75 device fingerprint fields");
    let sev = if with_title > 0 || with_ui > 0 { 2 } else { 1 };
    let mut it = Item::new(APP, "beacon", title)
        .found(sev)
        .count(beacons)
        .seen(first, last)
        .detail(detail)
        .to("Sift Science (s-cdn.anthropic.com)")
        .from(util::evidence(ctx, &evidence, 3));
    it.titles = titles;
    it
}

pub fn read_fcache(bytes: &[u8]) -> Option<serde_json::Value> {
    let body = bytes.strip_prefix(FCACHE_MAGIC)?;
    let mut s = String::new();
    flate2::read::MultiGzDecoder::new(body).read_to_string(&mut s).ok()?;
    serde_json::from_str(&s).ok()
}

struct Logs {
    files: Vec<(PathBuf, Vec<u8>)>,
}

fn read_logs(dir: &Path) -> Logs {
    let mut files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "log")
                && let Ok(b) = std::fs::read(&p)
            {
                files.push((p, b));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Logs { files }
}

impl Logs {
    fn lines_with<'a>(&'a self, pat: &'a str) -> impl Iterator<Item = (&'a Path, &'a [u8])> + 'a {
        let finder = memmem::Finder::new(pat.as_bytes());
        self.files.iter().flat_map(move |(p, b)| {
            let finder = finder.clone();
            let mut out = Vec::new();
            let mut at = 0;
            while let Some(i) = finder.find(&b[at..]) {
                let hit = at + i;
                let start = memchr::memrchr(b'\n', &b[..hit]).map(|x| x + 1).unwrap_or(0);
                let end = memchr::memchr(b'\n', &b[hit..]).map(|x| hit + x).unwrap_or(b.len());
                out.push((p.as_path(), &b[start..end]));
                at = end;
            }
            out
        })
    }
}

fn line_ts(line: &[u8]) -> Option<f64> {
    let s = std::str::from_utf8(line.get(..19)?).ok()?;
    util::local_ts(s, "%Y-%m-%d %H:%M:%S")
}

fn device_check(ctx: &Ctx, base: &Path, logs: &Logs) -> Item {
    let title = "Device check (Umber Finch)";
    let mut parts_found = Vec::new();
    let mut parts_clean = Vec::new();
    let mut evidence: Vec<PathBuf> = Vec::new();
    let fpath = base.join("fcache");
    match std::fs::read(&fpath).ok().as_deref().and_then(read_fcache) {
        Some(v) => {
            let feats = v.get("features").and_then(|f| f.as_object());
            let n = feats.map(|f| f.len()).unwrap_or(0) as u64;
            let flag = feats.and_then(|f| f.get(UMBER_FLAG));
            let on = flag.is_some_and(|f| f.get("on").and_then(|x| x.as_bool()).unwrap_or(false) || f.get("value").is_some_and(|x| x.as_bool() == Some(true)));
            if on {
                parts_found.push(format!("flag {UMBER_FLAG} on in {} cached flags", num(n)));
                evidence.push(fpath.clone());
            } else if flag.is_some() {
                parts_clean.push(format!("flag {UMBER_FLAG} off in {} cached flags", num(n)));
            } else {
                parts_clean.push(format!("flag {UMBER_FLAG} not among {} cached flags", num(n)));
            }
        }
        None => parts_clean.push("no readable flag cache".to_string()),
    }
    let files = util::walk(base, 3, &|p: &Path| {
        p.file_name().map(|n| n.to_string_lossy().to_lowercase()).is_some_and(|n| n.starts_with("umber-finch") && n.ends_with(".json"))
    });
    if files.is_empty() {
        parts_clean.push("no umber-finch files".to_string());
    } else {
        parts_found.push(plural(files.len() as u64, "umber-finch file", "umber-finch files"));
        evidence.extend(files.iter().map(|f| f.path.clone()));
    }
    let mut first = None;
    let mut last = None;
    let mut n_lines = 0u64;
    let mut log_paths: Vec<PathBuf> = Vec::new();
    for (p, line) in logs.lines_with("[umber-finch]") {
        n_lines += 1;
        if let Some(t) = line_ts(line) {
            first = Some(first.map_or(t, |f: f64| f.min(t)));
            last = Some(last.map_or(t, |l: f64| l.max(t)));
        }
        if !log_paths.iter().any(|x| x == p) {
            log_paths.push(p.to_path_buf());
        }
    }
    if n_lines > 0 {
        parts_found.push(plural(n_lines, "[umber-finch] log line", "[umber-finch] log lines"));
        evidence.extend(log_paths);
    } else {
        parts_clean.push("no [umber-finch] log lines".to_string());
    }
    let token_in_logs = logs.lines_with("device_check_token").count() as u64;
    let token_in_storage = leveldb::read_dir(&base.join("Local Storage/leveldb"))
        .iter()
        .filter(|(k, v)| memmem::find(k, b"device_check").is_some() || memmem::find(v, b"device_check_token").is_some())
        .count() as u64;
    if token_in_logs + token_in_storage > 0 {
        parts_found.push(format!("device_check_token in {} places", num(token_in_logs + token_in_storage)));
    } else {
        parts_clean.push("no device_check_token".to_string());
    }
    if parts_found.is_empty() {
        return Item::new(APP, "flag", title).detail(parts_clean.join(", ")).from(ctx.tilde(&fpath));
    }
    Item::new(APP, "flag", title)
        .found(2)
        .can("device check traces")
        .seen(first, last)
        .detail(parts_found.join("; "))
        .to("Anthropic")
        .from(util::evidence(ctx, &evidence, 3))
}

fn bridge(ctx: &Ctx, logs: &Logs) -> Item {
    let title = "Remote device bridge offered this Mac's file tools to claude.ai";
    let mut n = 0u64;
    let mut first = None;
    let mut last = None;
    let mut tools: Vec<String> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    for (p, line) in logs.lines_with(BRIDGE) {
        n += 1;
        if let Some(t) = line_ts(line) {
            first = Some(first.map_or(t, |f: f64| f.min(t)));
            last = Some(last.map_or(t, |l: f64| l.max(t)));
        }
        let s = String::from_utf8_lossy(line);
        if let Some((_, list)) = s.split_once(BRIDGE) {
            tools = list.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
        }
        if !paths.iter().any(|x| x == p) {
            paths.push(p.to_path_buf());
        }
    }
    if n == 0 {
        return Item::new(APP, "access", "Remote device bridge").detail("no bridge connections in the app logs").from(ctx.tilde(&ctx.p("Library/Logs/Claude")));
    }
    let named: Vec<&str> = tools.iter().map(|s| s.as_str()).filter(|t| t.starts_with("device_")).take(4).collect();
    let mut detail = format!("connected {}; {}", plural(n, "time", "times"), plural(tools.len() as u64, "tool", "tools"));
    if !named.is_empty() {
        detail.push_str(&format!(" incl. {}", named.join(", ")));
    }
    Item::new(APP, "access", title)
        .found(1)
        .can(format!("offers {} on this Mac to the cloud", plural(tools.len() as u64, "tool", "tools")))
        .count(n)
        .seen(first, last)
        .detail(detail)
        .to("Anthropic (claude.ai)")
        .from(util::evidence(ctx, &paths, 3))
}

fn served(ctx: &Ctx, logs: &Logs) -> Item {
    let mut by: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut first = None;
    let mut last = None;
    let mut paths: Vec<PathBuf> = Vec::new();
    for (p, line) in logs.lines_with(SERVED) {
        let s = String::from_utf8_lossy(line);
        let Some((_, rest)) = s.split_once(SERVED) else { continue };
        let tool: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        if tool.is_empty() {
            continue;
        }
        *by.entry(tool).or_default() += 1;
        if let Some(t) = line_ts(line) {
            first = Some(first.map_or(t, |f: f64| f.min(t)));
            last = Some(last.map_or(t, |l: f64| l.max(t)));
        }
        if !paths.iter().any(|x| x == p) {
            paths.push(p.to_path_buf());
        }
    }
    let total: u64 = by.values().sum();
    if total == 0 {
        return Item::new(APP, "capability", "Tools the cloud ran on this Mac").detail("no served tool calls in the app logs").from(ctx.tilde(&ctx.p("Library/Logs/Claude")));
    }
    let mut list: Vec<(&String, &u64)> = by.iter().collect();
    list.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let counts = list.iter().map(|(t, n)| format!("{t} {}", num(**n))).collect::<Vec<_>>().join(", ");
    let info = by.get("get_device_info").copied().unwrap_or(0);
    let other = total - info;
    let (title, sev) = if other == 0 {
        (
            format!("The cloud asked for this Mac's device info {} (device name, connected folders, home folder names); it called no file, shell or computer tools", plural(info, "time", "times")),
            2,
        )
    } else {
        (format!("The cloud ran tools on this Mac {}", plural(total, "time", "times")), 3)
    };
    Item::new(APP, "capability", title)
        .found(sev)
        .count(total)
        .seen(first, last)
        .detail(format!("served calls by tool: {counts}"))
        .to("Anthropic (bridge.claudeusercontent.com)")
        .from(util::evidence(ctx, &paths, 3))
}

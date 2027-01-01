use super::{Ctx, Item};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub fn mtime(p: &Path) -> Option<f64> {
    let m = std::fs::metadata(p).ok()?.modified().ok()?;
    Some(m.duration_since(UNIX_EPOCH).ok()?.as_secs_f64())
}

pub struct Entry {
    pub path: PathBuf,
    pub size: u64,
    pub mtime: f64,
}

pub fn walk(root: &Path, max_depth: usize, keep: &dyn Fn(&Path) -> bool) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() && keep(&p) {
                let Ok(md) = e.metadata() else { continue };
                let mt = md.modified().ok().and_then(|m| m.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs_f64()).unwrap_or(0.0);
                out.push(Entry { path: p, size: md.len(), mtime: mt });
            }
        }
    }
    out
}

pub fn fxhash(b: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h: u64 = b.len() as u64;
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
        h = (h.rotate_left(5) ^ w).wrapping_mul(K);
    }
    for &c in chunks.remainder() {
        h = (h.rotate_left(5) ^ c as u64).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ (h >> 33)
}

pub fn copy_sqlite(ctx: &Ctx, src: &Path) -> Option<PathBuf> {
    if !src.is_file() {
        return None;
    }
    let n = ctx.copies.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = ctx.tmp.join(format!("db{n}"));
    std::fs::create_dir_all(&dir).ok()?;
    let name = src.file_name()?.to_string_lossy().into_owned();
    let dst = dir.join(&name);
    std::fs::copy(src, &dst).ok()?;
    for suffix in ["-wal", "-journal"] {
        let s = PathBuf::from(format!("{}{suffix}", src.display()));
        if s.is_file() {
            let _ = std::fs::copy(&s, dir.join(format!("{name}{suffix}")));
        }
    }
    Some(dst)
}

pub fn open_copy(ctx: &Ctx, src: &Path) -> Option<rusqlite::Connection> {
    let p = copy_sqlite(ctx, src)?;
    let c = rusqlite::Connection::open(&p).ok()?;
    c.execute_batch("PRAGMA query_only=1;").ok()?;
    Some(c)
}

pub fn iso_ts(s: &str) -> Option<f64> {
    let d = chrono::DateTime::parse_from_rfc3339(s).ok()?;
    Some(d.timestamp_millis() as f64 / 1000.0)
}

pub fn local_ts(s: &str, fmt: &str) -> Option<f64> {
    use chrono::TimeZone;
    let n = chrono::NaiveDateTime::parse_from_str(s, fmt).ok()?;
    let d = chrono::Local.from_local_datetime(&n).earliest()?;
    Some(d.timestamp_millis() as f64 / 1000.0)
}

pub fn http_date(s: &str) -> Option<f64> {
    let s = s.trim();
    let body = s.split_once(", ").map(|x| x.1).unwrap_or(s);
    let body = body.trim_end_matches(" GMT").trim_end_matches(" UTC").trim_end_matches(" +0000");
    let n = chrono::NaiveDateTime::parse_from_str(body, "%d %b %Y %H:%M:%S").ok()?;
    Some(n.and_utc().timestamp() as f64)
}

fn day(t: f64) -> Option<chrono::DateTime<chrono::Local>> {
    let d = chrono::DateTime::from_timestamp(t as i64, 0)?;
    Some(d.with_timezone(&chrono::Local))
}

pub fn fmt_range(first: Option<f64>, last: Option<f64>) -> String {
    let (Some(a), Some(b)) = (first.and_then(day), last.and_then(day)) else {
        return first.or(last).and_then(day).map(|d| d.format("%-d %b %Y").to_string()).unwrap_or_default();
    };
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if a.date_naive() == b.date_naive() {
        b.format("%-d %b %Y").to_string()
    } else if a.format("%Y").to_string() == b.format("%Y").to_string() {
        format!("{} – {}", a.format("%-d %b"), b.format("%-d %b %Y"))
    } else {
        format!("{} – {}", a.format("%-d %b %Y"), b.format("%-d %b %Y"))
    }
}

pub fn num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", num(n), if n == 1 { one } else { many })
}

pub fn gb(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GB", bytes as f64 / (1u64 << 30) as f64)
    } else {
        crate::decode::human_bytes(bytes)
    }
}

pub fn sensitive_name(path: &str) -> Option<&'static str> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || (lower.starts_with(".env.") && !["example", "sample", "template", "dist", "defaults"].iter().any(|s| lower.ends_with(s))) {
        return Some(".env");
    }
    if lower.ends_with(".pem") || lower.ends_with(".key") || lower.ends_with(".p12") || lower.ends_with(".pfx") {
        return Some("key file");
    }
    if lower.starts_with("id_") && !lower.contains('.') {
        return Some("SSH key");
    }
    if ["credentials", "credentials.json", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "auth.json", "secrets.json", "secrets.yaml", "secrets.yml"].contains(&lower.as_str()) {
        return Some("credentials file");
    }
    None
}

pub struct Hit {
    pub label: String,
    pub severity: u8,
    pub count: u64,
    pub sources: BTreeSet<usize>,
    pub strong: bool,
}

pub const DEMO_KEYS: &[&str] = &[
    "sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2Jl",
    "sk_test_51TattleDemoFakeKey0000000000000000000000000000Zq",
    "hunter2-demo-pass",
    "sk-test-FAKETATTLECANARYenv0000000000000000000000",
    "sk-ant-test-FAKETATTLECANARYenv11111111111111",
    "FAKE_TATTLE_DB_PASSWORD",
    "ghp_FAKETATTLECANARYdiff000000000000000000",
];

pub const DEMO_PREFIXES: &[&str] = &["sk-proj-FAKEdemo", "ghp_FAKEdemo", "sk_test_FAKEdemo", "FAKEpw-"];

pub fn demo_key(v: &str) -> bool {
    DEMO_KEYS.iter().any(|k| *k == v || (v.len() >= 20 && k.starts_with(v))) || DEMO_PREFIXES.iter().any(|p| v.starts_with(p))
}

pub fn example_key(v: &str) -> bool {
    v.contains("EXAMPLE")
}

fn strong_name(name: &str) -> bool {
    let n: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    ["password", "passwd", "apikey", "secret"].iter().any(|w| n.contains(w))
}

fn field_name(label: &str) -> &str {
    label.split('`').nth(1).unwrap_or(label)
}

fn window(text: &str, start: usize, back: usize) -> &str {
    let mut a = start.saturating_sub(back);
    while a > 0 && !text.is_char_boundary(a) {
        a -= 1;
    }
    text.get(a..start).unwrap_or("")
}

fn gemini_call(text: &str, start: usize) -> bool {
    let w = window(text, start, 600);
    ["generativelanguage.googleapis.com", "aiplatform.googleapis.com", "x-goog-api-key", "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"]
        .iter()
        .any(|m| w.contains(m))
}

const TEST_CONST_WORDS: &[&str] = &[
    "const ", "static ", "let ", "var ", "r#\"", "= r\"", "\"\"\"", "'''", "test", "fixture", "mock", "sample", "example", "dummy", "fake",
];

fn test_const(text: &str, start: usize) -> bool {
    let before = text.get(..start).unwrap_or("");
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let mut ctx = before[line_start..].to_string();
    let bare = ctx.trim().trim_matches(|c: char| c.is_ascii_digit() || c.is_whitespace() || "\"'`#r\u{2192}(".contains(c)).is_empty();
    if bare && line_start > 0 {
        let prev = &before[..line_start - 1];
        let prev_start = prev.rfind('\n').map_or(0, |i| i + 1);
        ctx = format!("{}\n{ctx}", &prev[prev_start..]);
    }
    let l = ctx.to_ascii_lowercase();
    TEST_CONST_WORDS.iter().any(|w| l.contains(w))
}

pub fn counted(rule: &str, label: &str, value: &str, text: &str, start: usize) -> bool {
    match rule {
        "jwt" | "bearer-token" | "stripe-test-key" | "stripe-publishable-key" => false,
        "google-api-key" => gemini_call(text, start),
        "private-key" | "gcp-service-account-key" => !test_const(text, start),
        "url-password" | "basic-auth" | "connection-string-password" | "aws-secret-access-key" | "azure-storage-key" => true,
        r if r.starts_with("generic-") => strong_name(field_name(label)),
        r => wiretell_detect::prefixed_rule(r, value) || strong_name(r),
    }
}

#[derive(Default)]
pub struct Secrets {
    pub hits: HashMap<u64, Hit>,
    pub texts_with: u64,
    pub own: HashSet<u64>,
    pub example: HashSet<u64>,
}

impl Secrets {
    pub fn scan(&mut self, text: &str, source: usize) {
        let found = wiretell_detect::scan_secrets(text);
        let mut counted_text = false;
        for f in found {
            let value = match (f.start, f.end) {
                (Some(a), Some(b)) => text.get(a..b).unwrap_or(&f.detail),
                _ => &f.detail,
            };
            let h = fxhash(value.as_bytes());
            if demo_key(value) {
                self.own.insert(h);
                continue;
            }
            if example_key(value) {
                self.example.insert(h);
                continue;
            }
            let strong = counted(&f.rule, &f.label, value, text, f.start.unwrap_or(0));
            if strong && !counted_text {
                self.texts_with += 1;
                counted_text = true;
            }
            let hit = self.hits.entry(h).or_insert_with(|| Hit { label: f.label.clone(), severity: f.severity, count: 0, sources: BTreeSet::new(), strong: false });
            hit.count += 1;
            hit.strong |= strong;
            hit.sources.insert(source);
        }
    }

    pub fn merge(&mut self, other: Secrets, remap: &dyn Fn(usize) -> usize) {
        self.texts_with += other.texts_with;
        self.own.extend(other.own);
        self.example.extend(other.example);
        for (h, o) in other.hits {
            let hit = self.hits.entry(h).or_insert_with(|| Hit { label: o.label.clone(), severity: o.severity, count: 0, sources: BTreeSet::new(), strong: false });
            hit.count += o.count;
            hit.strong |= o.strong;
            hit.sources.extend(o.sources.into_iter().map(remap));
        }
    }

    pub fn strong(&self) -> u64 {
        self.hits.values().filter(|h| h.strong).count() as u64
    }

    pub fn possible(&self) -> u64 {
        self.hits.values().filter(|h| !h.strong).count() as u64
    }

    pub fn max_severity(&self) -> u8 {
        self.hits.values().filter(|h| h.strong).map(|h| h.severity).max().unwrap_or(0)
    }

    pub fn notes(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.own.is_empty() {
            v.push(format!("left out {} of wiretell's demo keys", num(self.own.len() as u64)));
        }
        if !self.example.is_empty() {
            v.push(format!("left out {} (AWS docs style)", plural(self.example.len() as u64, "example key", "example keys")));
        }
        v
    }

    pub fn with_notes(&self, detail: String) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !detail.is_empty() {
            parts.push(detail);
        }
        parts.extend(self.notes());
        parts.join("; ")
    }

    pub fn labels(&self, strong: bool) -> String {
        let mut by: HashMap<&str, u64> = HashMap::new();
        for h in self.hits.values().filter(|h| h.strong == strong) {
            let l = h.label.as_str();
            let short = l.strip_prefix("value of an ").or_else(|| l.strip_prefix("value of a ")).unwrap_or(l);
            *by.entry(short).or_default() += 1;
        }
        let mut v: Vec<(&str, u64)> = by.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let mut parts: Vec<String> = v.iter().take(4).map(|(l, n)| if *n > 1 { format!("{l} ×{n}") } else { l.to_string() }).collect();
        if v.len() > 4 {
            parts.push(format!("{} more kinds", v.len() - 4));
        }
        parts.join(", ")
    }

    pub fn sources(&self) -> BTreeSet<usize> {
        self.hits.values().filter(|h| h.strong).flat_map(|h| h.sources.iter().copied()).collect()
    }

    pub fn rows(&self, app: &'static str, vendor: &str, to: &str, place: String, none: String, evidence: String) -> Vec<Item> {
        let mut out = Vec::new();
        let strong = self.strong();
        if strong > 0 {
            out.push(
                Item::new(app, "secret", format!("{} went to {vendor} inside what you asked for", plural(strong, "key", "keys")))
                    .asked()
                    .found(self.max_severity().max(2))
                    .count(strong)
                    .detail(self.with_notes(format!("{}; {place}", self.labels(true))))
                    .to(to)
                    .from(evidence.clone()),
            );
        } else {
            out.push(Item::new(app, "secret", "Keys inside what you asked for").detail(self.with_notes(none)));
        }
        let possible = self.possible();
        if possible > 0 {
            out.push(
                Item::new(app, "secret", format!("{} that may not be keys (not counted)", plural(possible, "other key-like string", "other key-like strings")))
                    .asked()
                    .found(0)
                    .count(possible)
                    .detail(format!("{}; counted are only vendor-prefixed keys, private keys, passwords, API keys and secrets", self.labels(false)))
                    .to(to)
                    .from(evidence),
            );
        }
        out
    }
}

pub const WATCHED_ENV: &[&str] = &[
    "DISABLE_TELEMETRY",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "CODEX_HOME",
    "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
    "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
];

pub const SHELL_FILES: &[&str] = &[".zshenv", ".zprofile", ".zshrc", ".bash_profile", ".bashrc", ".profile", ".config/fish/config.fish"];

pub fn truthy(v: &str) -> bool {
    let v = v.trim().trim_end_matches(';').trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    matches!(v.as_str(), "1" | "true" | "yes" | "on")
}

fn shell_assignments(line: &str) -> Vec<(String, Option<String>)> {
    let line = line.split(" #").next().unwrap_or("").trim();
    if line.starts_with('#') {
        return Vec::new();
    }
    let mut words = line.split_whitespace();
    match words.next() {
        Some("export" | "typeset" | "declare") => words
            .filter(|w| !w.starts_with('-'))
            .filter_map(|w| w.split_once('='))
            .map(|(k, v)| (k.to_string(), Some(v.to_string())))
            .collect(),
        Some("unset") => words.map(|w| (w.trim_end_matches(';').to_string(), None)).collect(),
        Some("set") => {
            let rest: Vec<&str> = words.collect();
            if !rest.iter().any(|w| w.starts_with('-') && w.contains('x')) {
                return Vec::new();
            }
            let pos: Vec<&str> = rest.into_iter().filter(|w| !w.starts_with('-')).collect();
            match pos.as_slice() {
                [k, v, ..] => vec![(k.to_string(), Some(v.to_string()))],
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

pub fn env_switch(ctx: &Ctx, names: &[&str]) -> (Vec<String>, Vec<PathBuf>) {
    let mut places = Vec::new();
    let mut checked = Vec::new();
    for n in names {
        if let Some(v) = ctx.var(n).filter(|v| truthy(v)) {
            places.push(format!("{n}={v} in the current environment"));
        }
    }
    for rel in SHELL_FILES {
        let p = ctx.p(rel);
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        checked.push(p.clone());
        let mut last: HashMap<String, (Option<String>, usize)> = HashMap::new();
        for (i, line) in text.lines().enumerate() {
            for (k, v) in shell_assignments(line) {
                if names.contains(&k.as_str()) {
                    last.insert(k, (v.filter(|v| truthy(v)), i + 1));
                }
            }
        }
        for n in names {
            if let Some((Some(v), line)) = last.get(*n) {
                places.push(format!("export {n}={} in {} line {line}", v.trim_end_matches(';'), ctx.tilde(&p)));
            }
        }
    }
    (places, checked)
}

pub fn json_env_switch(ctx: &Ctx, path: &Path, names: &[&str]) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let env = v.get("env")?;
    let on = |x: &serde_json::Value| match x {
        serde_json::Value::String(s) => truthy(s),
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_i64() == Some(1),
        _ => false,
    };
    names.iter().find(|n| env.get(**n).is_some_and(on)).map(|n| format!("{n} in the env block of {}", ctx.tilde(path)))
}

pub fn evidence(ctx: &Ctx, paths: &[PathBuf], max: usize) -> String {
    let mut v: Vec<String> = paths.iter().take(max).map(|p| ctx.tilde(p)).collect();
    if paths.len() > max {
        v.push(format!("+{} more", paths.len() - max));
    }
    v.join("; ")
}

fn be(s: &[u8]) -> u64 {
    s.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
}

fn bplist_len(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    let m = *b.get(pos)?;
    let low = (m & 0x0f) as usize;
    if low != 0x0f {
        return Some((low, pos + 1));
    }
    let im = *b.get(pos + 1)?;
    if im >> 4 != 1 {
        return None;
    }
    let n = 1usize << (im & 0x0f);
    Some((be(b.get(pos + 2..pos + 2 + n)?) as usize, pos + 2 + n))
}

fn bplist_str(b: &[u8], pos: usize) -> Option<String> {
    let m = *b.get(pos)? >> 4;
    let (len, start) = bplist_len(b, pos)?;
    match m {
        5 => Some(String::from_utf8_lossy(b.get(start..start + len)?).into_owned()),
        6 => {
            let raw = b.get(start..start + 2 * len)?;
            let u: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            Some(String::from_utf16_lossy(&u))
        }
        _ => None,
    }
}

fn bplist_string(b: &[u8], key: &str) -> Option<String> {
    let t = b.get(b.len().checked_sub(32)?..)?;
    let (osz, rsz) = (t[6] as usize, t[7] as usize);
    let (num, top, table) = (be(&t[8..16]) as usize, be(&t[16..24]) as usize, be(&t[24..32]) as usize);
    if osz == 0 || rsz == 0 || top >= num {
        return None;
    }
    let off = |i: usize| -> Option<usize> {
        let s = table + i * osz;
        Some(be(b.get(s..s + osz)?) as usize)
    };
    let root = off(top)?;
    if *b.get(root)? >> 4 != 0xd {
        return None;
    }
    let (count, start) = bplist_len(b, root)?;
    for k in 0..count {
        let kr = be(b.get(start + k * rsz..start + (k + 1) * rsz)?) as usize;
        if bplist_str(b, off(kr)?).as_deref() == Some(key) {
            let vr = be(b.get(start + (count + k) * rsz..start + (count + k + 1) * rsz)?) as usize;
            return bplist_str(b, off(vr)?);
        }
    }
    None
}

pub fn plist_string(bytes: &[u8], key: &str) -> Option<String> {
    if bytes.starts_with(b"bplist00") {
        return bplist_string(bytes, key);
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let k = format!("<key>{key}</key>");
    let rest = &text[text.find(&k)? + k.len()..];
    let s = rest.find("<string>")? + 8;
    if rest[..s].contains("<key>") {
        return None;
    }
    let e = rest[s..].find("</string>")? + s;
    Some(rest[s..e].trim().to_string())
}

pub fn app_version(ctx: &Ctx, bundle: &str) -> Option<String> {
    ctx.apps.iter().find_map(|d| {
        let b = std::fs::read(d.join(bundle).join("Contents/Info.plist")).ok()?;
        plist_string(&b, "CFBundleShortVersionString")
    })
}

fn looks_like_version(s: &str) -> bool {
    s.contains('.') && s.chars().next().is_some_and(|c| c.is_ascii_digit()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn package_version(p: &Path, names: &[&str]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).ok()?).ok()?;
    let name = v.get("name")?.as_str()?;
    names.contains(&name).then(|| v.get("version")?.as_str().map(|s| s.to_string()))?
}

pub fn cli_version(ctx: &Ctx, bin: &str, pkgs: &[&str]) -> Option<String> {
    for d in &ctx.path {
        let p = d.join(bin);
        if !p.exists() {
            continue;
        }
        let Ok(real) = std::fs::canonicalize(&p) else { continue };
        let comps: Vec<String> = real.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
        if let Some(i) = comps.iter().position(|c| c == "Cellar")
            && let Some(v) = comps.get(i + 2)
            && looks_like_version(v)
        {
            return Some(v.clone());
        }
        let mut cur = real.parent();
        for _ in 0..5 {
            let Some(a) = cur else { break };
            let mut cands = vec![a.join("package.json")];
            for pkg in pkgs {
                cands.push(a.join("lib/node_modules").join(pkg).join("package.json"));
                cands.push(a.join("libexec/lib/node_modules").join(pkg).join("package.json"));
            }
            if let Some(v) = cands.iter().find_map(|c| package_version(c, pkgs)) {
                return Some(v);
            }
            cur = a.parent();
        }
    }
    None
}

pub fn claude_code_version(ctx: &Ctx) -> Option<String> {
    if let Ok(t) = std::fs::read_link(ctx.p(".local/bin/claude"))
        && let Some(n) = t.file_name().map(|n| n.to_string_lossy().into_owned())
        && looks_like_version(&n)
    {
        return Some(n);
    }
    let mut vs: Vec<(f64, String)> = std::fs::read_dir(ctx.p(".local/share/claude/versions"))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    looks_like_version(&n).then(|| (mtime(&e.path()).unwrap_or(0.0), n))
                })
                .collect()
        })
        .unwrap_or_default();
    vs.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    vs.into_iter().next().map(|v| v.1).or_else(|| cli_version(ctx, "claude", &["@anthropic-ai/claude-code"]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_and_xml_plists() {
        let key = b"CFBundleShortVersionString";
        let val = b"1.2026.118";
        let mut b = b"bplist00".to_vec();
        let o0 = b.len();
        b.extend_from_slice(&[0xd1, 1, 2]);
        let o1 = b.len();
        b.extend_from_slice(&[0x5f, 0x10, key.len() as u8]);
        b.extend_from_slice(key);
        let o2 = b.len();
        b.push(0x50 | val.len() as u8);
        b.extend_from_slice(val);
        let table = b.len();
        b.extend_from_slice(&[o0 as u8, o1 as u8, o2 as u8]);
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]);
        b.extend_from_slice(&3u64.to_be_bytes());
        b.extend_from_slice(&0u64.to_be_bytes());
        b.extend_from_slice(&(table as u64).to_be_bytes());
        assert_eq!(plist_string(&b, "CFBundleShortVersionString").as_deref(), Some("1.2026.118"));
        assert_eq!(plist_string(&b, "Other"), None);
        let xml = b"<plist><dict><key>CFBundleName</key><string>X</string><key>CFBundleShortVersionString</key>\n<string>20.1.0</string></dict></plist>";
        assert_eq!(plist_string(xml, "CFBundleShortVersionString").as_deref(), Some("20.1.0"));
        assert!(demo_key("sk_test_51TattleDemoFakeKey0000000000000000000000000000Zq"));
        assert!(demo_key("sk_test_51TattleDemoFakeKey00"));
        assert!(!demo_key("sk_test_51Tat"));
        assert!(!demo_key("AKIAIOSFODNN7EXAMPLE"));
        assert!(example_key("AKIAIOSFODNN7EXAMPLE"));
        let mut sec = Secrets::default();
        for (h, l) in [(1u64, "value of a `password` field"), (2, "value of a `password` field"), (3, "value of an `instance_api_key` field"), (4, "AWS access key ID"), (5, "JSON Web Token")] {
            sec.hits.insert(h, Hit { label: l.to_string(), severity: 2, count: 1, sources: BTreeSet::new(), strong: h != 5 });
        }
        assert_eq!(sec.labels(true), "`password` field ×2, AWS access key ID, `instance_api_key` field");
        assert_eq!(sec.labels(false), "JSON Web Token");
        sec.own.insert(9);
        sec.example.insert(8);
        assert_eq!(sec.with_notes("x".to_string()), "x; left out 1 of wiretell's demo keys; left out 1 example key (AWS docs style)");
    }

    #[test]
    fn names_and_numbers() {
        assert_eq!(sensitive_name("/x/y/.env"), Some(".env"));
        assert_eq!(sensitive_name("/x/.env.local"), Some(".env"));
        assert_eq!(sensitive_name("/x/.env.example"), None);
        assert_eq!(sensitive_name("/home/u/.ssh/id_ed25519"), Some("SSH key"));
        assert_eq!(sensitive_name("/home/u/.ssh/id_ed25519.pub"), None);
        assert_eq!(sensitive_name("server.pem"), Some("key file"));
        assert_eq!(sensitive_name("main.rs"), None);
        assert_eq!(num(1234567), "1,234,567");
        assert_eq!(num(12), "12");
        assert_ne!(fxhash(b"abcdefghij"), fxhash(b"abcdefghik"));
        assert!(http_date("Thu, 11 Sep 2026 20:46:34 GMT").is_some());
        assert!(iso_ts("2026-12-08T10:00:00.000Z").is_some());
    }
}

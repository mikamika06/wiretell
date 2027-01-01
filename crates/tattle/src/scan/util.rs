use super::Ctx;
use std::collections::{BTreeSet, HashMap};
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
}

#[derive(Default)]
pub struct Secrets {
    pub hits: HashMap<u64, Hit>,
    pub texts_with: u64,
}

impl Secrets {
    pub fn scan(&mut self, text: &str, source: usize) {
        let found = wiretell_detect::scan_secrets(text);
        if found.is_empty() {
            return;
        }
        self.texts_with += 1;
        for f in found {
            let value = match (f.start, f.end) {
                (Some(a), Some(b)) => text.get(a..b).unwrap_or(&f.detail),
                _ => &f.detail,
            };
            let h = fxhash(value.as_bytes());
            let hit = self.hits.entry(h).or_insert_with(|| Hit { label: f.label.clone(), severity: f.severity, count: 0, sources: BTreeSet::new() });
            hit.count += 1;
            hit.sources.insert(source);
        }
    }

    pub fn merge(&mut self, other: Secrets, remap: &dyn Fn(usize) -> usize) {
        self.texts_with += other.texts_with;
        for (h, o) in other.hits {
            let hit = self.hits.entry(h).or_insert_with(|| Hit { label: o.label.clone(), severity: o.severity, count: 0, sources: BTreeSet::new() });
            hit.count += o.count;
            hit.sources.extend(o.sources.into_iter().map(remap));
        }
    }

    pub fn unique(&self) -> u64 {
        self.hits.len() as u64
    }

    pub fn max_severity(&self) -> u8 {
        self.hits.values().map(|h| h.severity).max().unwrap_or(0)
    }

    pub fn labels(&self) -> String {
        let mut by: HashMap<&str, u64> = HashMap::new();
        for h in self.hits.values() {
            *by.entry(h.label.as_str()).or_default() += 1;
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
        self.hits.values().flat_map(|h| h.sources.iter().copied()).collect()
    }
}

pub fn evidence(ctx: &Ctx, paths: &[PathBuf], max: usize) -> String {
    let mut v: Vec<String> = paths.iter().take(max).map(|p| ctx.tilde(p)).collect();
    if paths.len() > max {
        v.push(format!("+{} more", paths.len() - max));
    }
    v.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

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

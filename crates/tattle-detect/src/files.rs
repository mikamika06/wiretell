use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use memchr::{memchr, memchr_iter, memmem};

use crate::norm::{hash_norm, norm_line, unescape_json_like};
use crate::{Finding, Kind};

#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ b as u64;
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

type IdMap<V> = HashMap<u64, V, BuildHasherDefault<IdHasher>>;

const MAX_FILES: usize = 20_000;
const MAX_FILE_BYTES: u64 = 1 << 20;
const MAX_ENTRIES: usize = 400_000;
const MAX_KNOWN: usize = 200_000;
const MAX_DEPTH: usize = 48;
const MULTI: u32 = 1 << 30;
const DROPPED: u32 = u32::MAX;
const MAX_SHARED_FILES: usize = 3;

const SKIP_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", ".jj", "node_modules", "target", "dist", "build", ".venv", "venv", "__pycache__",
    ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", ".gradle", ".idea", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".terraform", "DerivedData", ".build", ".swiftpm", ".dart_tool",
    "bower_components", "Pods", "vendor", ".bundle", "coverage", ".nyc_output", "site-packages", ".eggs", ".yarn",
    ".pnpm-store", "elm-stuff", ".angular", ".expo", ".docusaurus", ".vercel", ".netlify", ".serverless",
    ".aws-sam", ".stack-work", "_build", ".direnv", ".devenv", ".gradle-cache", ".m2", ".ipynb_checkpoints",
    ".sass-cache", "jspm_packages", ".output", ".vite", ".wrangler", ".zig-cache", "zig-out",
];

const LOCKFILES: &[&str] = &[
    "package-lock.json", "npm-shrinkwrap.json", "Cargo.lock", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Gemfile.lock", "composer.lock", "go.sum", "Pipfile.lock", "bun.lockb", "bun.lock", "uv.lock", "flake.lock",
    "Podfile.lock", "packages.lock.json", "mix.lock", "pubspec.lock", "Package.resolved", "gradle.lockfile",
    "conda-lock.yml", "pdm.lock", "deno.lock",
];

const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "bmp", "tif", "tiff", "heic", "avif", "psd", "ai", "sketch",
    "fig", "pdf", "zip", "gz", "tgz", "xz", "bz2", "zst", "7z", "rar", "tar", "jar", "war", "class", "o", "a", "so",
    "dylib", "dll", "exe", "bin", "wasm", "mp3", "mp4", "m4a", "mov", "avi", "mkv", "webm", "wav", "flac", "ogg",
    "aac", "ttf", "otf", "woff", "woff2", "eot", "db", "sqlite", "sqlite3", "pyc", "pyo", "map", "dmg", "iso", "npy",
    "npz", "pt", "pth", "onnx", "safetensors", "gguf", "parquet", "arrow", "feather", "pkl", "pickle", "h5", "hdf5",
    "xlsx", "xls", "docx", "doc", "pptx", "ppt", "key", "numbers", "pages", "rlib", "rmeta", "lockb", "car", "nib",
];

struct IndexedFile {
    rel: String,
    indexed: u32,
    sensitive: bool,
}

#[derive(Clone, Copy)]
struct Multi {
    n: u8,
    ids: [u32; MAX_SHARED_FILES],
}

pub struct FileIndex {
    root: PathBuf,
    files: Vec<IndexedFile>,
    lines: IdMap<u32>,
    multi: Vec<Multi>,
    known: HashSet<Box<str>>,
}

struct Candidate {
    abs: PathBuf,
    rel: String,
    sensitive: bool,
}

struct IgnoreRule {
    pat: Vec<u8>,
    neg: bool,
    dir_only: bool,
    anchored: bool,
}

struct IgnoreFile {
    base: String,
    rules: Vec<IgnoreRule>,
}

impl IgnoreFile {
    fn parse(text: &str, base: &str) -> IgnoreFile {
        let mut rules = Vec::new();
        for raw in text.lines() {
            let mut line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut neg = false;
            if let Some(rest) = line.strip_prefix('!') {
                neg = true;
                line = rest;
            } else if let Some(rest) = line.strip_prefix('\\') {
                line = rest;
            }
            let mut dir_only = false;
            if let Some(rest) = line.strip_suffix('/') {
                dir_only = true;
                line = rest;
            }
            let mut anchored = line.contains('/');
            if let Some(rest) = line.strip_prefix('/') {
                anchored = true;
                line = rest;
            }
            if line.is_empty() {
                continue;
            }
            rules.push(IgnoreRule { pat: line.as_bytes().to_vec(), neg, dir_only, anchored });
        }
        IgnoreFile { base: base.to_string(), rules }
    }
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if p.starts_with(b"**") {
        let mut rest = &p[2..];
        if rest.first() == Some(&b'/') {
            rest = &rest[1..];
        }
        if rest.is_empty() {
            return true;
        }
        for i in 0..=s.len() {
            if (i == 0 || s[i - 1] == b'/') && glob(rest, &s[i..]) {
                return true;
            }
        }
        return false;
    }
    match p[0] {
        b'*' => {
            let rest = &p[1..];
            for i in 0..=s.len() {
                if glob(rest, &s[i..]) {
                    return true;
                }
                if i < s.len() && s[i] == b'/' {
                    break;
                }
            }
            false
        }
        b'?' => !s.is_empty() && s[0] != b'/' && glob(&p[1..], &s[1..]),
        b'[' => {
            if s.is_empty() || s[0] == b'/' {
                return false;
            }
            match class_match(p, s[0]) {
                Some((ok, used)) => ok && glob(&p[used..], &s[1..]),
                None => s[0] == b'[' && glob(&p[1..], &s[1..]),
            }
        }
        b'\\' if p.len() > 1 => !s.is_empty() && s[0] == p[1] && glob(&p[2..], &s[1..]),
        c => !s.is_empty() && s[0] == c && glob(&p[1..], &s[1..]),
    }
}

fn class_match(p: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let mut negate = false;
    if i < p.len() && (p[i] == b'!' || p[i] == b'^') {
        negate = true;
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == b']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if p[i] <= c && c <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn is_ignored(ignores: &[IgnoreFile], rel: &str, name: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for ig in ignores {
        let sub = if ig.base.is_empty() {
            rel
        } else if let Some(rest) = rel.strip_prefix(ig.base.as_str()).and_then(|r| r.strip_prefix('/')) {
            rest
        } else {
            continue;
        };
        for r in &ig.rules {
            if r.dir_only && !is_dir {
                continue;
            }
            let hit = if r.anchored { glob(&r.pat, sub.as_bytes()) } else { glob(&r.pat, name.as_bytes()) };
            if hit {
                ignored = !r.neg;
            }
        }
    }
    ignored
}

fn is_sensitive(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if l.starts_with(".env") {
        return !matches!(
            l.as_str(),
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | ".env.defaults" | ".envrc.example"
        );
    }
    if l.ends_with(".pem") || l.ends_with(".key") || l.ends_with(".p12") || l.ends_with(".pfx") {
        return true;
    }
    if l.starts_with("id_") && !l.contains('.') {
        return true;
    }
    if l.starts_with("credentials") || l.starts_with("secrets.") {
        return true;
    }
    matches!(l.as_str(), ".npmrc" | ".pypirc" | ".netrc" | ".git-credentials" | ".pgpass" | ".dockercfg")
}

fn binary_ext(name: &str) -> bool {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => {
            let e = ext.to_ascii_lowercase();
            if e == "key" {
                return false;
            }
            BINARY_EXTS.contains(&e.as_str())
        }
        _ => false,
    }
}

struct Walker {
    cands: Vec<Candidate>,
    known: HashSet<Box<str>>,
    visited: usize,
    ignores: Vec<IgnoreFile>,
}

impl Walker {
    fn walk(&mut self, dir: &Path, rel: &str, depth: usize) {
        if depth > MAX_DEPTH || self.visited > MAX_ENTRIES {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<(String, fs::FileType)> = Vec::new();
        for e in rd.flatten() {
            let Ok(name) = e.file_name().into_string() else { continue };
            let Ok(ft) = e.file_type() else { continue };
            entries.push((name, ft));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        if depth > 0 && entries.iter().any(|(n, _)| n == "pyvenv.cfg") {
            return;
        }
        let pushed = match fs::read_to_string(dir.join(".gitignore")) {
            Ok(text) => {
                self.ignores.push(IgnoreFile::parse(&text, rel));
                true
            }
            Err(_) => false,
        };
        for (name, ft) in entries {
            self.visited += 1;
            if self.visited > MAX_ENTRIES {
                break;
            }
            if ft.is_symlink() {
                continue;
            }
            let child_rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) || name.ends_with(".egg-info") {
                    continue;
                }
                if is_ignored(&self.ignores, &child_rel, &name, true) {
                    continue;
                }
                self.walk(&dir.join(&name), &child_rel, depth + 1);
            } else if ft.is_file() {
                if self.known.len() < MAX_KNOWN {
                    self.known.insert(child_rel.clone().into_boxed_str());
                }
                if name == ".DS_Store" || LOCKFILES.contains(&name.as_str()) || binary_ext(&name) {
                    continue;
                }
                let sensitive = is_sensitive(&name);
                if !sensitive && is_ignored(&self.ignores, &child_rel, &name, false) {
                    continue;
                }
                if self.cands.len() >= MAX_FILES {
                    continue;
                }
                self.cands.push(Candidate { abs: dir.join(&name), rel: child_rel, sensitive });
            }
        }
        if pushed {
            self.ignores.pop();
        }
    }
}

fn read_capped(path: &Path) -> Option<Vec<u8>> {
    let f = File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    let head = &buf[..buf.len().min(8192)];
    if memchr(0, head).is_some() {
        return None;
    }
    Some(buf)
}

fn file_hashes(bytes: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut start = 0;
    for nl in memchr_iter(b'\n', bytes) {
        if let Some(h) = hash_norm(norm_line(&bytes[start..nl])) {
            out.push(h);
        }
        start = nl + 1;
    }
    if start < bytes.len()
        && let Some(h) = hash_norm(norm_line(&bytes[start..]))
    {
        out.push(h);
    }
    out.sort_unstable();
    out.dedup();
    out
}

struct Hit {
    file: u32,
    hash: u64,
    start: usize,
    end: usize,
}

impl FileIndex {
    pub fn build(root: &Path) -> FileIndex {
        let root = fs::canonicalize(root).unwrap_or_else(|_| {
            if root.is_absolute() {
                root.to_path_buf()
            } else {
                std::env::current_dir().map(|d| d.join(root)).unwrap_or_else(|_| root.to_path_buf())
            }
        });
        let mut walker = Walker { cands: Vec::new(), known: HashSet::new(), visited: 0, ignores: Vec::new() };
        if root.is_dir() {
            walker.walk(&root, "", 0);
        }
        let Walker { cands, known, .. } = walker;

        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8);
        let next = AtomicUsize::new(0);
        let mut per_file: Vec<(usize, Vec<u64>)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let mut out = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            if i >= cands.len() {
                                break;
                            }
                            if let Some(bytes) = read_capped(&cands[i].abs) {
                                out.push((i, file_hashes(&bytes)));
                            }
                        }
                        out
                    })
                })
                .collect();
            handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
        });
        per_file.sort_by_key(|(i, _)| *i);

        let total: usize = per_file.iter().map(|(_, h)| h.len()).sum();
        let mut lines: IdMap<u32> = IdMap::with_capacity_and_hasher(total, Default::default());
        let mut multi: Vec<Multi> = Vec::new();
        let mut files: Vec<IndexedFile> = Vec::with_capacity(per_file.len());
        for (fid, (ci, hashes)) in per_file.iter().enumerate() {
            let fid = fid as u32;
            let c = &cands[*ci];
            files.push(IndexedFile { rel: c.rel.clone(), indexed: 0, sensitive: c.sensitive });
            for &h in hashes {
                match lines.get_mut(&h) {
                    None => {
                        lines.insert(h, fid);
                    }
                    Some(v) if *v == DROPPED => {}
                    Some(v) if *v < MULTI => {
                        let mut ids = [0u32; MAX_SHARED_FILES];
                        ids[0] = *v;
                        ids[1] = fid;
                        multi.push(Multi { n: 2, ids });
                        *v = MULTI + (multi.len() as u32 - 1);
                    }
                    Some(v) => {
                        let m = &mut multi[(*v - MULTI) as usize];
                        if (m.n as usize) < MAX_SHARED_FILES {
                            m.ids[m.n as usize] = fid;
                            m.n += 1;
                        } else {
                            *v = DROPPED;
                        }
                    }
                }
            }
        }
        for (fid, (_, hashes)) in per_file.iter().enumerate() {
            let n = hashes.iter().filter(|h| lines.get(h).is_some_and(|v| *v != DROPPED)).count();
            files[fid].indexed = n as u32;
        }
        lines.retain(|_, v| *v != DROPPED);
        lines.shrink_to_fit();

        FileIndex { root, files, lines, multi, known }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub(crate) fn resolve(&self, path: &str) -> Option<PathBuf> {
        let p = path.trim_start_matches("./");
        if let Some(rest) = Path::new(p).strip_prefix(&self.root).ok().and_then(|r| r.to_str())
            && self.known.contains(rest)
        {
            return Some(self.root.join(rest));
        }
        let mut cur = p;
        loop {
            if self.known.contains(cur) {
                return Some(self.root.join(cur));
            }
            match cur.find('/') {
                Some(i) => cur = &cur[i + 1..],
                None => return None,
            }
        }
    }

    fn lookup(&self, h: u64, mut f: impl FnMut(u32)) -> bool {
        match self.lines.get(&h) {
            None => false,
            Some(&v) if v < MULTI => {
                f(v);
                true
            }
            Some(&v) => {
                let m = self.multi[(v - MULTI) as usize];
                for &id in &m.ids[..m.n as usize] {
                    f(id);
                }
                true
            }
        }
    }

    fn probe(&self, line: &[u8], start: usize, end: usize, hits: &mut Vec<Hit>) {
        let n = norm_line(line);
        let mut push = |h: u64| {
            self.lookup(h, |file| hits.push(Hit { file, hash: h, start, end }))
        };
        if let Some(h) = hash_norm(n)
            && push(h)
        {
            return;
        }
        if n.len() > 1 && (n[0] == b'+' || n[0] == b'-') && n[1] != n[0] {
            let rest = n[1..].trim_ascii_start();
            if let Some(h) = hash_norm(rest) {
                push(h);
            }
        }
    }

    pub fn match_text(&self, text: &str) -> Vec<Finding> {
        if self.lines.is_empty() || text.is_empty() {
            return Vec::new();
        }
        let bytes = text.as_bytes();
        let mut hits: Vec<Hit> = Vec::new();
        let finder = memmem::Finder::new(b"\\n");
        let handle = |s: usize, e: usize, hits: &mut Vec<Hit>| {
            let line = &bytes[s..e];
            self.probe(line, s, e, hits);
            if line.len() >= 32 && finder.find(line).is_some() {
                let un = unescape_json_like(line);
                let mut ps = 0;
                for nl in memchr_iter(b'\n', &un) {
                    self.probe(&un[ps..nl], s, e, hits);
                    ps = nl + 1;
                }
                if ps < un.len() {
                    self.probe(&un[ps..], s, e, hits);
                }
            }
        };
        let mut start = 0;
        for nl in memchr_iter(b'\n', bytes) {
            handle(start, nl, &mut hits);
            start = nl + 1;
        }
        if start < bytes.len() {
            handle(start, bytes.len(), &mut hits);
        }
        if hits.is_empty() {
            return Vec::new();
        }
        hits.sort_unstable_by(|a, b| a.file.cmp(&b.file).then(a.hash.cmp(&b.hash)));
        let mut out = Vec::new();
        let mut i = 0;
        while i < hits.len() {
            let file = hits[i].file;
            let mut j = i;
            let mut distinct = 0usize;
            let mut first = usize::MAX;
            let mut last = 0usize;
            let mut prev_hash = None;
            while j < hits.len() && hits[j].file == file {
                if prev_hash != Some(hits[j].hash) {
                    distinct += 1;
                    prev_hash = Some(hits[j].hash);
                }
                first = first.min(hits[j].start);
                last = last.max(hits[j].end);
                j += 1;
            }
            i = j;
            let f = &self.files[file as usize];
            let n = f.indexed as usize;
            let sent = if n == 0 {
                false
            } else if n <= 2 {
                distinct >= n
            } else {
                distinct >= 3 && (distinct * 10 >= n * 3 || distinct >= 8)
            };
            if !sent {
                continue;
            }
            out.push(Finding {
                kind: Kind::File,
                severity: if f.sensitive { 3 } else { 2 },
                rule: "project-file".to_string(),
                label: f.rel.clone(),
                detail: format!("{} of {} lines", distinct.min(n), n),
                file_path: Some(self.root.join(&f.rel)),
                start: Some(first),
                end: Some(last),
            });
        }
        out.sort_by_key(|f| (f.start, f.end));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob(b"*.log", b"app.log"));
        assert!(!glob(b"*.log", b"dir/app.log"));
        assert!(glob(b"**/*.log", b"dir/app.log"));
        assert!(glob(b"**/*.log", b"app.log"));
        assert!(glob(b"a/**/b", b"a/x/y/b"));
        assert!(glob(b"a/**/b", b"a/b"));
        assert!(glob(b"build-[0-9]", b"build-7"));
        assert!(!glob(b"build-[!0-9]", b"build-7"));
        assert!(glob(b"logs/**", b"logs/a/b.txt"));
    }

    #[test]
    fn ignore_rules() {
        let ig = vec![IgnoreFile::parse("*.log\n/out/\n!keep.log\nsecret/**\n", "")];
        assert!(is_ignored(&ig, "a/b.log", "b.log", false));
        assert!(!is_ignored(&ig, "keep.log", "keep.log", false));
        assert!(is_ignored(&ig, "out", "out", true));
        assert!(!is_ignored(&ig, "x/out", "out", true));
        assert!(is_ignored(&ig, "secret/a.txt", "a.txt", false));
    }

    #[test]
    fn sensitive_names() {
        assert!(is_sensitive(".env"));
        assert!(is_sensitive(".env.local"));
        assert!(!is_sensitive(".env.example"));
        assert!(is_sensitive("server.pem"));
        assert!(is_sensitive("id_ed25519"));
        assert!(!is_sensitive("id_generator.py"));
        assert!(is_sensitive("credentials.json"));
        assert!(!is_sensitive("main.rs"));
    }
}

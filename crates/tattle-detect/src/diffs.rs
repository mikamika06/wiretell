use std::collections::HashSet;

use memchr::{memchr_iter, memmem};

use crate::files::FileIndex;
use crate::{Finding, Kind};

struct Line<'a> {
    s: &'a str,
    start: usize,
    end: usize,
}

struct Section {
    rule: &'static str,
    path: String,
    start: usize,
    end: usize,
    added: usize,
    removed: usize,
}

fn split_lines(text: &str) -> Vec<Line<'_>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    for nl in memchr_iter(b'\n', b) {
        let mut e = nl;
        if e > start && b[e - 1] == b'\r' {
            e -= 1;
        }
        out.push(Line { s: &text[start..e], start, end: e });
        start = nl + 1;
    }
    if start < b.len() {
        out.push(Line { s: &text[start..], start, end: b.len() });
    }
    out
}

fn parse_range(s: &str) -> Option<usize> {
    let s = s.trim();
    match s.split_once(',') {
        Some((a, b)) => {
            a.parse::<usize>().ok()?;
            b.parse::<usize>().ok()
        }
        None => {
            s.parse::<usize>().ok()?;
            Some(1)
        }
    }
}

fn parse_hunk_header(s: &str) -> Option<(usize, usize)> {
    let rest = s.strip_prefix("@@ -")?;
    let (old, rest) = rest.split_once(" +")?;
    let (new, _) = rest.split_once(" @@")?;
    Some((parse_range(old)?, parse_range(new)?))
}

fn consume_hunks(lines: &[Line], mut i: usize) -> (usize, usize, usize) {
    let mut added = 0;
    let mut removed = 0;
    while i < lines.len() && lines[i].s.starts_with("@@ -") {
        let header = parse_hunk_header(lines[i].s);
        i += 1;
        match header {
            Some((mut old, mut new)) => {
                while i < lines.len() && (old > 0 || new > 0) {
                    let l = lines[i].s;
                    match l.as_bytes().first() {
                        Some(b'+') => {
                            added += 1;
                            new = new.saturating_sub(1);
                        }
                        Some(b'-') => {
                            removed += 1;
                            old = old.saturating_sub(1);
                        }
                        Some(b' ') | None => {
                            old = old.saturating_sub(1);
                            new = new.saturating_sub(1);
                        }
                        Some(b'\\') => {}
                        _ => break,
                    }
                    i += 1;
                }
            }
            None => {
                while i < lines.len() {
                    let l = lines[i].s;
                    match l.as_bytes().first() {
                        Some(b'+') if !l.starts_with("+++ ") => added += 1,
                        Some(b'-') if !l.starts_with("--- ") => removed += 1,
                        Some(b' ') | Some(b'\\') => {}
                        _ => break,
                    }
                    i += 1;
                }
            }
        }
        while i < lines.len() && lines[i].s.starts_with('\\') {
            i += 1;
        }
    }
    (added, removed, i)
}

fn clean_path(p: &str) -> String {
    let p = p.split('\t').next().unwrap_or(p).trim();
    let p = p.trim_matches('"');
    p.to_string()
}

fn strip_ab(p: &str) -> String {
    let p = clean_path(p);
    if let Some(rest) = p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")) {
        rest.to_string()
    } else {
        p
    }
}

fn git_header_path(rest: &str) -> Option<String> {
    let rest = rest.trim();
    if rest.starts_with('"') {
        let parts: Vec<&str> = rest.split('"').filter(|s| !s.trim().is_empty()).collect();
        return parts.last().map(|p| strip_ab(p));
    }
    if let Some(body) = rest.strip_prefix("a/") {
        for (i, _) in body.match_indices(" b/") {
            if body[..i] == body[i + 3..] {
                return Some(body[i + 3..].to_string());
            }
        }
        if let Some(i) = body.find(" b/") {
            return Some(body[i + 3..].to_string());
        }
    }
    let half = rest.len() / 2;
    if rest.len() % 2 == 1 && rest.as_bytes().get(half) == Some(&b' ') && rest[..half] == rest[half + 1..] {
        return Some(rest[..half].to_string());
    }
    rest.split_whitespace().last().map(|s| s.to_string())
}

fn is_ext_header(s: &str) -> bool {
    const P: &[&str] = &[
        "index ",
        "new file mode",
        "deleted file mode",
        "old mode",
        "new mode",
        "similarity index",
        "dissimilarity index",
        "rename from",
        "rename to",
        "copy from",
        "copy to",
        "Binary files",
        "GIT binary patch",
    ];
    P.iter().any(|p| s.starts_with(p))
}

fn parse_sections(lines: &[Line]) -> Vec<Section> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].s;
        if let Some(rest) = l.strip_prefix("diff --git ") {
            let start_line = i;
            let mut path = git_header_path(rest);
            i += 1;
            while i < lines.len() && is_ext_header(lines[i].s) {
                if let Some(p) = lines[i].s.strip_prefix("rename to ") {
                    path = Some(clean_path(p));
                }
                i += 1;
            }
            if i + 1 < lines.len() && lines[i].s.starts_with("--- ") && lines[i + 1].s.starts_with("+++ ") {
                let old = &lines[i].s[4..];
                let new = &lines[i + 1].s[4..];
                let chosen = if clean_path(new) == "/dev/null" { old } else { new };
                path = Some(strip_ab(chosen));
                i += 2;
            }
            let (added, removed, ni) = consume_hunks(lines, i);
            i = ni;
            let end_line = i.saturating_sub(1).max(start_line);
            if let Some(p) = path.filter(|p| !p.is_empty()) {
                out.push(Section {
                    rule: "git-diff",
                    path: p,
                    start: lines[start_line].start,
                    end: lines[end_line].end,
                    added,
                    removed,
                });
            }
            continue;
        }
        if l.starts_with("--- ")
            && i + 2 < lines.len()
            && lines[i + 1].s.starts_with("+++ ")
            && lines[i + 2].s.starts_with("@@ -")
            && parse_hunk_header(lines[i + 2].s).is_some()
        {
            let start_line = i;
            let old = clean_path(&l[4..]);
            let new = clean_path(&lines[i + 1].s[4..]);
            let both_git = old.starts_with("a/") && new.starts_with("b/");
            let chosen = if new == "/dev/null" { old } else { new };
            let path = if both_git || chosen.starts_with("a/") || chosen.starts_with("b/") {
                strip_ab(&chosen)
            } else {
                chosen
            };
            let (added, removed, ni) = consume_hunks(lines, i + 2);
            i = ni;
            let end_line = i.saturating_sub(1).max(start_line);
            if !path.is_empty() {
                out.push(Section {
                    rule: "git-diff",
                    path,
                    start: lines[start_line].start,
                    end: lines[end_line].end,
                    added,
                    removed,
                });
            }
            continue;
        }
        if l.trim() == "*** Begin Patch" {
            i += 1;
            while i < lines.len() {
                let h = lines[i].s;
                if h.trim() == "*** End Patch" {
                    i += 1;
                    break;
                }
                let path = h
                    .strip_prefix("*** Update File: ")
                    .or_else(|| h.strip_prefix("*** Add File: "))
                    .or_else(|| h.strip_prefix("*** Delete File: "));
                let Some(path) = path else {
                    i += 1;
                    continue;
                };
                let start_line = i;
                let mut path = path.trim().to_string();
                let mut added = 0;
                let mut removed = 0;
                i += 1;
                while i < lines.len() {
                    let s = lines[i].s;
                    if let Some(p) = s.strip_prefix("*** Move to: ") {
                        path = p.trim().to_string();
                        i += 1;
                        continue;
                    }
                    if s.starts_with("*** ") {
                        break;
                    }
                    match s.as_bytes().first() {
                        Some(b'+') => added += 1,
                        Some(b'-') => removed += 1,
                        _ => {}
                    }
                    i += 1;
                }
                let end_line = i.saturating_sub(1).max(start_line);
                if !path.is_empty() {
                    out.push(Section {
                        rule: "apply-patch",
                        path,
                        start: lines[start_line].start,
                        end: lines[end_line].end,
                        added,
                        removed,
                    });
                }
            }
            continue;
        }
        i += 1;
    }
    out
}

pub fn scan_diffs(text: &str, project: Option<&FileIndex>) -> Vec<Finding> {
    let b = text.as_bytes();
    let likely = memmem::find(b, b"diff --git ").is_some()
        || memmem::find(b, b"\n@@ -").is_some()
        || memmem::find(b, b"*** Begin Patch").is_some();
    if !likely {
        return Vec::new();
    }
    let lines = split_lines(text);
    let sections = parse_sections(&lines);
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();
    let mut out = Vec::new();
    for s in sections {
        if !seen.insert((s.rule, s.path.clone())) {
            continue;
        }
        let file_path = project.and_then(|p| p.resolve(&s.path));
        out.push(Finding {
            kind: Kind::Diff,
            severity: 2,
            rule: s.rule.to_string(),
            label: s.path,
            detail: format!("+{} \u{2212}{} lines", s.added, s.removed),
            file_path,
            start: Some(s.start),
            end: Some(s.end),
        });
    }
    out
}

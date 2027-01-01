use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use wiretell_detect::scan_secrets;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>, depth: usize) {
    if depth > 30 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let p = e.path();
        if ft.is_dir() {
            let n = e.file_name();
            let n = n.to_string_lossy();
            if n == ".git" || n == "target" || n == "node_modules" {
                continue;
            }
            walk(&p, out, depth + 1);
        } else if ft.is_file() {
            out.push(p);
        }
    }
}

#[test]
#[ignore]
fn false_positive_scan() {
    let Ok(dirs) = std::env::var("WIRETELL_FP_DIRS") else {
        println!("set WIRETELL_FP_DIRS");
        return;
    };
    let show: usize = std::env::var("WIRETELL_FP_SHOW").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
    for root in dirs.split(':').filter(|s| !s.is_empty()) {
        let mut files = Vec::new();
        walk(Path::new(root), &mut files, 0);
        let mut bytes = 0usize;
        let mut scanned = 0usize;
        let mut per_rule: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let t = Instant::now();
        for f in &files {
            let Ok(meta) = std::fs::metadata(f) else { continue };
            if meta.len() > 1 << 20 {
                continue;
            }
            let Ok(data) = std::fs::read(f) else { continue };
            if data[..data.len().min(8192)].contains(&0) {
                continue;
            }
            let Ok(text) = String::from_utf8(data) else { continue };
            scanned += 1;
            bytes += text.len();
            for x in scan_secrets(&text) {
                let s = x.start.unwrap();
                let e = x.end.unwrap();
                let ls = text[..s].rfind('\n').map(|i| i + 1).unwrap_or(0);
                let le = text[e..].find('\n').map(|i| e + i).unwrap_or(text.len());
                let line_no = text[..s].matches('\n').count() + 1;
                let mut pre = &text[ls..s];
                if pre.len() > 70 {
                    let mut c = pre.len() - 70;
                    while !pre.is_char_boundary(c) {
                        c += 1;
                    }
                    pre = &pre[c..];
                }
                let mut post = &text[e..le];
                if post.len() > 40 {
                    let mut c = 40;
                    while !post.is_char_boundary(c) {
                        c -= 1;
                    }
                    post = &post[..c];
                }
                let rel = f.strip_prefix(root).unwrap_or(f).display().to_string();
                if std::env::var("WIRETELL_FP_RAW").is_ok() && matches!(x.rule.as_str(), "url-password" | "connection-string-password" | "basic-auth" | "generic-password") {
                    println!("RAW {} {:?} <- {}:{line_no}", x.rule, &text[s..e], rel);
                }
                per_rule
                    .entry(x.rule.clone())
                    .or_default()
                    .push(format!("{rel}:{line_no}: sev{} {}[{}]{}", x.severity, pre.trim_start(), x.detail, post));
            }
        }
        let total: usize = per_rule.values().map(|v| v.len()).sum();
        println!(
            "== {root}: {scanned} files, {} MiB, {:.1}s, {total} secret findings",
            bytes >> 20,
            t.elapsed().as_secs_f64()
        );
        for (rule, v) in &per_rule {
            println!("  {rule}: {}", v.len());
            for line in v.iter().take(show) {
                println!("      {line}");
            }
        }
    }
}

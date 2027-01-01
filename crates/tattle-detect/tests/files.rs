mod support;

use support::*;
use wiretell_detect::{FileIndex, Kind};

fn code_lines(r: &mut Rng, n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("let {}_{i} = {}::{}(\"{}\", {});", r.word(), r.word(), r.word(), r.pick(ALNUM, 10), r.below(999)))
        .collect()
}

struct Project {
    dir: TempDir,
    main: Vec<String>,
    util: Vec<String>,
    env_line: String,
    ignored: Vec<String>,
    a_txt: Vec<String>,
}

fn project() -> Project {
    let mut r = Rng::new(101);
    let dir = TempDir::new("files");
    let main = code_lines(&mut r, 20);
    let util = code_lines(&mut r, 12);
    dir.write("src/main.rs", format!("fn main() {{\n{}\n}}\n", main.iter().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n")).as_bytes());
    dir.write("src/util.rs", util.join("\n").as_bytes());
    let env_line = format!("OPENAI_API_KEY=sk-proj-{}", r.pick(URL64, 60));
    dir.write(".env", format!("{env_line}\n").as_bytes());
    dir.write(".gitignore", b".env\nignored/\n*.log\n");
    let ignored = code_lines(&mut r, 10);
    dir.write("ignored/data.rs", ignored.join("\n").as_bytes());
    dir.write("app.log", ignored.join("\n").as_bytes());
    dir.write("node_modules/pkg/index.js", ignored.join("\n").as_bytes());
    dir.write("target/debug/out.rs", ignored.join("\n").as_bytes());
    dir.write("Cargo.lock", ignored.join("\n").as_bytes());
    let mut big = String::new();
    while big.len() < (1 << 20) + 10 {
        big.push_str(&ignored.join("\n"));
        big.push('\n');
    }
    dir.write("big.txt", big.as_bytes());
    let mut bin = ignored.join("\n").into_bytes();
    bin.insert(10, 0);
    dir.write("blob.dat", &bin);
    let common = "use std::collections::HashMap;".to_string();
    let mut a_txt = Vec::new();
    for name in ["a", "b", "c", "d"] {
        let mut lines = vec![common.clone()];
        lines.extend(code_lines(&mut r, 3));
        dir.write(&format!("shared/{name}.rs"), lines.join("\n").as_bytes());
        if name == "a" {
            a_txt = lines;
        }
    }
    Project { dir, main, util, env_line, ignored, a_txt }
}

fn claude_read(lines: &[String]) -> String {
    lines.iter().enumerate().map(|(i, l)| format!("{:>6}\u{2192}{l}", i + 1)).collect::<Vec<_>>().join("\n")
}

#[test]
fn index_and_match() {
    let p = project();
    let idx = FileIndex::build(p.dir.path());
    let root = std::fs::canonicalize(p.dir.path()).unwrap();
    assert_eq!(idx.root(), root.as_path());
    assert_eq!(idx.file_count(), 8);

    let mut main_full = vec!["fn main() {".to_string()];
    main_full.extend(p.main.iter().map(|l| format!("    {l}")));
    main_full.push("}".to_string());
    let text = format!("tool_result:\n{}\nthat was the file\n", claude_read(&main_full));
    let f = idx.match_text(&text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].kind, Kind::File);
    assert_eq!(f[0].rule, "project-file");
    assert_eq!(f[0].label, "src/main.rs");
    assert_eq!(f[0].detail, "20 of 20 lines");
    assert_eq!(f[0].severity, 2);
    assert_eq!(f[0].file_path.as_deref(), Some(root.join("src/main.rs").as_path()));
    let span = &text[f[0].start.unwrap()..f[0].end.unwrap()];
    assert!(span.contains(&p.main[0]) && span.contains(&p.main[19]));

    let text = format!("please check why this fails:\n{}\n", p.env_line);
    let f = idx.match_text(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].label, ".env");
    assert_eq!(f[0].severity, 3);
    assert_eq!(f[0].detail, "1 of 1 lines");
}

#[test]
fn partial_and_ignored_content_is_not_reported() {
    let p = project();
    let idx = FileIndex::build(p.dir.path());
    let text = format!("{}\n{}\n", p.main[3], p.main[9]);
    assert!(idx.match_text(&text).is_empty());
    let text = p.ignored.join("\n");
    assert!(idx.match_text(&text).is_empty());
}

#[test]
fn shared_lines_are_dropped() {
    let p = project();
    let idx = FileIndex::build(p.dir.path());
    let text = p.a_txt.join("\n");
    let f = idx.match_text(&text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].label, "shared/a.rs");
    assert_eq!(f[0].detail, "3 of 3 lines");
    let f = idx.match_text(&p.a_txt[0]);
    assert!(f.is_empty());
}

#[test]
fn json_escaped_and_diff_forms() {
    let p = project();
    let idx = FileIndex::build(p.dir.path());
    let escaped = p.util.join("\n").replace('"', "\\\"").replace('\n', "\\n");
    let text = format!("{{\"content\": \"{escaped}\"}}");
    let f = idx.match_text(&text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].label, "src/util.rs");

    let diff = p.util.iter().map(|l| format!("+{l}")).collect::<Vec<_>>().join("\n");
    let f = idx.match_text(&diff);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].label, "src/util.rs");

    let numbered = p.util.iter().enumerate().map(|(i, l)| format!("L{}: {l}", i + 1)).collect::<Vec<_>>().join("\n");
    assert_eq!(idx.match_text(&numbered).len(), 1);
    let catn = p.util.iter().enumerate().map(|(i, l)| format!("{:>6}\t{l}", i + 1)).collect::<Vec<_>>().join("\n");
    assert_eq!(idx.match_text(&catn).len(), 1);
}

#[test]
fn missing_root_is_empty() {
    let idx = FileIndex::build(std::path::Path::new("/nonexistent/tattle/detect/root"));
    assert_eq!(idx.file_count(), 0);
    assert!(idx.match_text("anything at all goes here\n").is_empty());
}

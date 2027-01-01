mod support;

use support::*;
use wiretell_detect::{FileIndex, Kind, MachineFacts, scan_all, scan_diffs, scan_identifiers};

const GIT_DIFF: &str = r#"Here is the diff:
diff --git a/src/app.rs b/src/app.rs
index 83db48f..bf269f4 100644
--- a/src/app.rs
+++ b/src/app.rs
@@ -1,3 +1,4 @@
 fn main() {
-    println!("old");
+    println!("new");
+    run();
 }
diff --git a/README.md b/README.md
new file mode 100644
index 0000000..e69de29
--- /dev/null
+++ b/README.md
@@ -0,0 +1,2 @@
+# Title
+text
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-gone
That is all.
"#;

#[test]
fn git_diff_sections() {
    let f = scan_diffs(GIT_DIFF, None);
    let got: Vec<(&str, &str)> = f.iter().map(|x| (x.label.as_str(), x.detail.as_str())).collect();
    assert_eq!(
        got,
        vec![
            ("src/app.rs", "+2 \u{2212}1 lines"),
            ("README.md", "+2 \u{2212}0 lines"),
            ("old.txt", "+0 \u{2212}1 lines")
        ]
    );
    assert!(f.iter().all(|x| x.kind == Kind::Diff && x.rule == "git-diff" && x.severity == 2));
    let s = &GIT_DIFF[f[0].start.unwrap()..f[0].end.unwrap()];
    assert!(s.starts_with("diff --git a/src/app.rs"));
    assert!(s.ends_with(" }"));
    let s = &GIT_DIFF[f[2].start.unwrap()..f[2].end.unwrap()];
    assert!(s.ends_with("-gone"));
}

#[test]
fn diff_paths_resolve_in_project() {
    let dir = TempDir::new("diffs");
    dir.write("src/app.rs", b"fn main() {\n    println!(\"new\");\n}\n");
    let idx = FileIndex::build(dir.path());
    let f = scan_diffs(GIT_DIFF, Some(&idx));
    let root = std::fs::canonicalize(dir.path()).unwrap();
    assert_eq!(f[0].file_path.as_deref(), Some(root.join("src/app.rs").as_path()));
    assert_eq!(f[1].file_path, None);
}

#[test]
fn plain_unified_and_apply_patch() {
    let text = "--- a.txt\t2026-12-01 10:00:00\n+++ b.txt\t2026-12-01 10:05:00\n@@ -1 +1 @@\n-x\n+y\n";
    let f = scan_diffs(text, None);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].label, "b.txt");
    assert_eq!(f[0].detail, "+1 \u{2212}1 lines");

    let text = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn x\n-old line\n+new line\n+another\n*** Add File: docs/new.md\n+hello\n*** End Patch\n";
    let f = scan_diffs(text, None);
    let got: Vec<(&str, &str, &str)> = f.iter().map(|x| (x.rule.as_str(), x.label.as_str(), x.detail.as_str())).collect();
    assert_eq!(
        got,
        vec![("apply-patch", "src/lib.rs", "+2 \u{2212}1 lines"), ("apply-patch", "docs/new.md", "+1 \u{2212}0 lines")]
    );
}

#[test]
fn non_diffs_are_quiet() {
    assert!(scan_diffs("# Title\n---\nSome text\n+++ not a diff\n", None).is_empty());
    assert!(scan_diffs("plain words only", None).is_empty());
}

#[test]
fn identifiers() {
    let facts = MachineFacts::synthetic();
    let text = "cwd: /Users/janeroe/projects/demo\n\
                file /Users/janeroe/.zshrc and /Users/janeroe\n\
                author janeroe wrote this\n\
                serial c02zt3stx9qk\n\
                mac A4:83:E7:1F:2B:3C\n\
                uuid 5d3e8c1a-77b2-4f0e-9a61-2c4b8e0f1d93\n\
                ip 192.168.77.23 not 192.168.77.230\n\
                host jane-roe-laptop.local\n\
                git Jane Q. Roe <jane.roe@example.org>\n\
                not janeroe2 nor /Users/janeroes\n";
    let f = scan_identifiers(text, &facts);
    let get = |rule: &str| f.iter().find(|x| x.rule == rule).unwrap_or_else(|| panic!("missing {rule}: {f:?}"));
    assert_eq!(get("home-path").detail, "appears 3 times");
    assert_eq!(get("home-path").label, "home folder path");
    assert_eq!(get("user-name").detail, "appears once");
    assert_eq!(get("serial-number").severity, 2);
    assert_eq!(get("hardware-uuid").severity, 2);
    assert_eq!(get("mac-address").detail, "appears once");
    assert_eq!(get("local-ip").detail, "appears once");
    assert_eq!(get("hostname").detail, "appears once");
    assert_eq!(get("git-email").severity, 2);
    assert_eq!(get("git-email").label, "your git email");
    assert_eq!(get("git-name").label, "your git name");
    assert!(f.iter().all(|x| x.kind == Kind::Identifier));
    let h = get("home-path");
    assert_eq!(&text[h.start.unwrap()..h.end.unwrap()], "/Users/janeroe");
}

#[test]
fn short_or_generic_names_are_skipped() {
    let facts = MachineFacts {
        user: Some("bob".to_string()),
        hostname: Some("MacBook-Pro.local".to_string()),
        ..Default::default()
    };
    let f = scan_identifiers("bob uses MacBook-Pro.local and MacBook-Pro", &facts);
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn collect_never_fails() {
    let t = std::time::Instant::now();
    let facts = MachineFacts::collect();
    println!("MachineFacts::collect took {:.1} ms", t.elapsed().as_secs_f64() * 1000.0);
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        assert!(facts.home.is_some());
    }
    let _ = scan_identifiers("nothing here", &facts);
}

#[test]
fn scan_all_is_sorted() {
    let mut r = Rng::new(43);
    let key = format!("ghp_{}", r.pick(ALNUM, 36));
    let facts = MachineFacts::synthetic();
    let text = format!("{GIT_DIFF}\nsecret {key}\nin /Users/janeroe/x\n");
    let f = scan_all(&text, None, &facts);
    assert!(f.len() >= 5);
    let starts: Vec<usize> = f.iter().map(|x| x.start.unwrap()).collect();
    let mut sorted = starts.clone();
    sorted.sort();
    assert_eq!(starts, sorted);
    assert!(f.iter().any(|x| x.rule == "github-pat"));
    assert!(f.iter().any(|x| x.rule == "home-path"));
    assert!(f.iter().any(|x| x.rule == "git-diff"));
}

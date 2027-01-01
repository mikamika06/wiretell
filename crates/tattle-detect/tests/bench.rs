mod support;

use std::time::Instant;

use support::*;
use wiretell_detect::{FileIndex, MachineFacts, scan_all, scan_diffs, scan_identifiers, scan_secrets};

fn make_project(n: usize, seed: u64) -> (TempDir, Vec<String>) {
    let mut r = Rng::new(seed);
    let dir = TempDir::new("bench");
    let mut samples = Vec::new();
    for i in 0..n {
        let lines = 40 + r.below(60);
        let mut body = String::new();
        body.push_str("use std::collections::HashMap;\nuse crate::prelude::*;\n\n");
        for j in 0..lines {
            body.push_str(&format!(
                "    let {}_{j} = {}::{}(&{}, \"{}\", {});\n",
                r.word(),
                r.word(),
                r.word(),
                r.word(),
                r.pick(ALNUM, 8),
                r.below(100_000)
            ));
            if j % 7 == 0 {
                body.push_str("    }\n\n");
            }
        }
        let rel = format!("src/m{}/sub{}/file_{i}.rs", i % 50, i % 7);
        dir.write(&rel, body.as_bytes());
        if i % 250 == 0 {
            samples.push(body);
        }
    }
    (dir, samples)
}

fn run(n: usize) {
    let t = Instant::now();
    let (dir, samples) = make_project(n, n as u64);
    let gen_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let idx = FileIndex::build(dir.path());
    let build_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let idx2 = FileIndex::build(dir.path());
    let build2_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(idx.file_count(), idx2.file_count());

    let mut r = Rng::new(99);
    let mut text = String::new();
    let mut k = 0;
    while text.len() < 1 << 20 {
        if k < samples.len() && r.below(4) == 0 {
            for (i, l) in samples[k].lines().enumerate() {
                text.push_str(&format!("{:>6}\u{2192}{l}\n", i + 1));
            }
            k += 1;
        } else {
            text.push_str(&format!("assistant: {} {} {} {}\n", r.word(), r.word(), r.pick(ALNUM, 20), r.word()));
        }
    }
    let t = Instant::now();
    let f = idx.match_text(&text);
    let match_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let s = scan_secrets(&text);
    let sec_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let d = scan_diffs(&text, Some(&idx));
    let diff_ms = t.elapsed().as_secs_f64() * 1000.0;
    let facts = MachineFacts::synthetic();
    let t = Instant::now();
    let i = scan_identifiers(&text, &facts);
    let id_ms = t.elapsed().as_secs_f64() * 1000.0;
    let t = Instant::now();
    let all = scan_all(&text, Some(&idx), &facts);
    let all_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!(
        "files={n} indexed={} gen={gen_ms:.0}ms build={build_ms:.0}ms build(warm)={build2_ms:.0}ms | text={}KiB files_sent={} (expected {k}) match={match_ms:.1}ms secrets={sec_ms:.1}ms ({}) diffs={diff_ms:.1}ms ({}) ident={id_ms:.1}ms ({}) scan_all={all_ms:.1}ms ({})",
        idx.file_count(),
        text.len() >> 10,
        f.len(),
        s.len(),
        d.len(),
        i.len(),
        all.len()
    );
    assert_eq!(f.len(), k);
}

#[test]
#[ignore]
fn bench_5000_files() {
    run(5000);
}

#[test]
#[ignore]
fn bench_10000_files() {
    run(10000);
}

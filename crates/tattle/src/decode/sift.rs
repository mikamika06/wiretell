use super::render::{labeled_line, query_pairs, render_string};
use super::{Decoded, Input, path_only, query_of, vendor_of};

const KEYS: &[(&str, &str)] = &[
    ("ui", "account id"),
    ("uu", "__ssid cookie"),
    ("S", "md5 of the session id"),
    ("t", "page title"),
    ("u", "page URL"),
    ("rf", "referrer"),
    ("cf", "canvas fingerprint"),
    ("fad", "audio fingerprint"),
    ("fvch", "WebGL fingerprint"),
    ("inc", "incognito mode"),
    ("ab", "ad blocker"),
    ("wd", "webdriver"),
    ("ua", "user agent"),
    ("bk", "beacon key"),
    ("v", "script version"),
];

pub fn label_of(k: &str) -> Option<&'static str> {
    KEYS.iter().find(|(key, _)| *key == k).map(|(_, l)| *l)
}

pub fn is_beacon(host: &str, path: &str) -> bool {
    let p = path_only(path);
    let gif = p.contains("/images/") && p.ends_with(".gif");
    if !gif {
        return false;
    }
    if vendor_of(host) == "sift" {
        return true;
    }
    let pairs = query_pairs(query_of(path));
    pairs.len() >= 30 && pairs.iter().any(|(k, _)| k == "bk") && pairs.iter().any(|(k, _)| k == "v")
}

pub fn decode(inp: &Input) -> Option<Decoded> {
    if !is_beacon(inp.host, inp.path) {
        return None;
    }
    let pairs = query_pairs(query_of(inp.path));
    let mut view = format!("Sift fraud beacon: {} fields in the URL\n", pairs.len());
    view.push_str("\n── known fields ──\n");
    for (k, l) in KEYS {
        for (_, v) in pairs.iter().filter(|(key, _)| key == k) {
            render_string(v, &format!("{k} ({l})"), &mut view, 1);
        }
    }
    view.push_str("\n── other fingerprint fields ──\n");
    for (k, v) in &pairs {
        if label_of(k).is_none() {
            labeled_line(&mut view, k, v);
        }
    }
    let mut parts = vec!["Sift fraud beacon".to_string()];
    if pairs.iter().any(|(k, v)| k == "ui" && !v.is_empty()) {
        parts.push("account id".into());
    }
    if let Some((_, t)) = pairs.iter().find(|(k, v)| k == "t" && !v.is_empty()) {
        let short: String = t.chars().take(40).collect();
        parts.push(format!("title \"{short}\""));
    }
    parts.push(format!("{} fields", pairs.len()));
    let mut d = Decoded::new("sift", "telemetry", "Sift fraud beacon", Some(parts.join(" · ")), view);
    d.own_query = true;
    Some(d)
}

use crate::detect::Finding;

fn find(view: &str, needle: &str) -> Option<(usize, usize)> {
    view.find(needle).map(|s| (s, s + needle.len()))
}

pub fn request(host: &str, path: &str, view: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let p = path.split('?').next().unwrap_or("");
    if p.contains("analytics-events") && view.contains("codex_turn_diff_event") {
        let span = find(view, "codex_turn_diff_event");
        out.push(Finding {
            kind: "diff".into(),
            severity: 3,
            rule: "codex-turn-diff-event".into(),
            label: "git diff sent to analytics (codex_turn_diff_event)".into(),
            detail: "openai/codex#71902".into(),
            file_path: None,
            start: span.map(|x| x.0),
            end: span.map(|x| x.1),
        });
    }
    if p.contains("devicecheck") && view.contains("device_token") {
        let span = find(view, "device_token");
        out.push(Finding {
            kind: "identifier".into(),
            severity: 1,
            rule: "apple-devicecheck".into(),
            label: "Apple DeviceCheck token".into(),
            detail: format!("sent to {host}"),
            file_path: None,
            start: span.map(|x| x.0),
            end: span.map(|x| x.1),
        });
    }
    out
}

pub fn response_note(path: &str, res_body: &[u8]) -> Option<String> {
    let p = path.split('?').next().unwrap_or("");
    if p.contains("statsig/bootstrap") || p.contains("/initialize") {
        let v: serde_json::Value = serde_json::from_slice(res_body).ok()?;
        let gate = find_key(&v, "586515394", 0)?;
        let on = gate.get("value").and_then(|x| x.as_bool()).unwrap_or(false);
        return Some(format!(
            "ChatGPT turn-diff upload gate 586515394 is {}",
            if on { "ON: git diffs of your repos may go to analytics" } else { "off" }
        ));
    }
    None
}

fn find_key<'a>(v: &'a serde_json::Value, key: &str, depth: usize) -> Option<&'a serde_json::Value> {
    if depth > 8 {
        return None;
    }
    match v {
        serde_json::Value::Object(m) => {
            if let Some(x) = m.get(key) {
                return Some(x);
            }
            m.values().find_map(|x| find_key(x, key, depth + 1))
        }
        serde_json::Value::Array(a) => a.iter().find_map(|x| find_key(x, key, depth + 1)),
        _ => None,
    }
}

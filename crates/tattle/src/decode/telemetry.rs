use super::render::render_value;
use super::{Decoded, Input, count_names, is_telemetry_path};
use serde_json::Value;

fn event_name(e: &Value) -> Option<String> {
    for k in ["event_name", "eventName", "event", "name", "message", "type", "event_type"] {
        if let Some(s) = e.get(k).and_then(|x| x.as_str()) {
            if !s.is_empty() && s.len() < 120 {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn events_array(v: &Value) -> Option<Vec<Value>> {
    if let Some(a) = v.as_array() {
        return Some(a.clone());
    }
    for k in ["events", "batch", "logs", "data", "entries", "records", "items"] {
        if let Some(a) = v.get(k).and_then(|x| x.as_array()) {
            return Some(a.clone());
        }
    }
    None
}

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    if !is_telemetry_path(inp.host, inp.path) {
        return None;
    }
    let vendor = super::vendor_of(inp.host).to_string();
    if json.is_none() {
        if let Ok(s) = std::str::from_utf8(inp.body) {
            if inp.host.contains("sentry") || inp.path.contains("/envelope") {
                return Some(sentry(s, vendor));
            }
        }
        return None;
    }
    let v = json?;
    if v.get("resourceSpans").is_some() || v.get("resourceLogs").is_some() || v.get("resourceMetrics").is_some() {
        return Some(otlp(v, vendor));
    }
    let mut out = String::new();
    let mut names = Vec::new();
    match events_array(v) {
        Some(evs) if !evs.is_empty() => {
            for (i, e) in evs.iter().enumerate() {
                let name = event_name(e).unwrap_or_else(|| "event".into());
                out.push_str(&format!("\n── event {i}: {name} ──\n"));
                render_value(e, "", &mut out, 1);
                names.push(name);
            }
            if let Some(o) = v.as_object() {
                for (k, val) in o {
                    if !matches!(k.as_str(), "events" | "batch" | "logs" | "data" | "entries" | "records" | "items") {
                        render_value(val, k, &mut out, 1);
                    }
                }
            }
        }
        _ => {
            if let Some(n) = event_name(v) {
                names.push(n);
            }
            render_value(v, "", &mut out, 0);
        }
    }
    let summary = if names.is_empty() {
        None
    } else {
        Some(format!("{} event{}: {}", names.len(), if names.len() == 1 { "" } else { "s" }, count_names(&names, 4)))
    };
    Some(Decoded {
        vendor,
        kind: "telemetry".into(),
        event: Some(short_event_label(inp)),
        summary,
        view: out,
    })
}

fn short_event_label(inp: &Input) -> String {
    let p = inp.path.split('?').next().unwrap_or("");
    let last = p.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let h = inp.host.split('.').next().unwrap_or(inp.host);
    if last.is_empty() { h.to_string() } else { format!("{h} {last}") }
}

fn otlp(v: &Value, vendor: String) -> Decoded {
    let mut names = Vec::new();
    let mut out = String::new();
    render_value(v, "", &mut out, 0);
    for line in out.lines() {
        if line.contains(".name: ") && (line.contains("spans[") || line.contains("logRecords[") || line.contains("metrics[")) {
            if let Some((_, n)) = line.split_once(": ") {
                names.push(n.to_string());
            }
        }
    }
    Decoded {
        vendor,
        kind: "telemetry".into(),
        event: Some("otlp".into()),
        summary: Some(format!("{} items: {}", names.len(), count_names(&names, 4))),
        view: out,
    }
}

fn sentry(s: &str, vendor: String) -> Decoded {
    let mut out = String::new();
    let mut names = Vec::new();
    for (i, line) in s.lines().enumerate() {
        match serde_json::from_str::<Value>(line) {
            Ok(v) => {
                if let Some(t) = v.get("type").and_then(|t| t.as_str()) {
                    names.push(t.to_string());
                }
                render_value(&v, &format!("[{i}]"), &mut out, 0);
            }
            Err(_) => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    Decoded {
        vendor,
        kind: "telemetry".into(),
        event: Some("sentry envelope".into()),
        summary: Some(format!("sentry: {}", count_names(&names, 4))),
        view: out,
    }
}

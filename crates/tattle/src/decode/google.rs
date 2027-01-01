use super::render::render_value;
use super::{Decoded, Input, count_names, human_bytes};
use serde_json::Value;

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let host = inp.host.to_ascii_lowercase();
    if !(host.ends_with("googleapis.com") || host.ends_with("google.com")) {
        return None;
    }
    let path = inp.path.split('?').next().unwrap_or("");
    let v = json?;
    if path.contains("generateContent") || path.contains("countTokens") || path.contains(":streamGenerateContent") {
        let req = v.get("request").unwrap_or(v);
        return Some(generate(inp, v, req, path));
    }
    if host == "play.googleapis.com" || path.ends_with("/log") || path.contains("/log/batch") {
        return Some(clearcut(v));
    }
    None
}

fn generate(inp: &Input, outer: &Value, req: &Value, path: &str) -> Decoded {
    let model = outer
        .get("model")
        .and_then(|m| m.as_str())
        .map(String::from)
        .or_else(|| path.split("/models/").nth(1).map(|s| s.split(':').next().unwrap_or(s).to_string()))
        .unwrap_or_else(|| "?".into());
    let mut out = format!("model: {model}\n");
    for k in ["project", "user_prompt_id", "session_id"] {
        if let Some(x) = outer.get(k) {
            render_value(x, k, &mut out, 1);
        }
    }
    if let Some(tools) = req.get("tools").and_then(|t| t.as_array()) {
        let mut names = Vec::new();
        for t in tools {
            if let Some(fd) = t.get("functionDeclarations").and_then(|f| f.as_array()) {
                for f in fd {
                    if let Some(n) = f.get("name").and_then(|n| n.as_str()) {
                        names.push(n.to_string());
                    }
                }
            }
        }
        out.push_str(&format!("tools ({}): {}\n", names.len(), names.join(", ")));
    }
    if let Some(si) = req.get("systemInstruction").or_else(|| req.get("system_instruction")) {
        out.push_str("\n── system ──\n");
        parts_text(si.get("parts").unwrap_or(si), &mut out, &mut Vec::new(), &mut 0);
    }
    let contents = req.get("contents").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    let mut calls = Vec::new();
    let mut results = 0usize;
    for c in &contents {
        let role = c.get("role").and_then(|r| r.as_str()).unwrap_or("?");
        out.push_str(&format!("\n── {role} ──\n"));
        if let Some(p) = c.get("parts") {
            parts_text(p, &mut out, &mut calls, &mut results);
        }
    }
    let event = if path.contains("countTokens") { "countTokens" } else { "generateContent" };
    let mut parts = vec![model, format!("{} turns", contents.len())];
    if results > 0 {
        parts.push(format!("{results} tool results"));
    }
    if !calls.is_empty() {
        parts.push(format!("calls: {}", count_names(&calls, 4)));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded {
        vendor: "google".into(),
        kind: "model".into(),
        event: Some(event.into()),
        summary: Some(parts.join(" · ")),
        view: out,
    }
}

fn parts_text(p: &Value, out: &mut String, calls: &mut Vec<String>, results: &mut usize) {
    let arr = match p.as_array() {
        Some(a) => a.clone(),
        None => vec![p.clone()],
    };
    for part in arr {
        if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
            out.push_str(t);
            out.push('\n');
        } else if let Some(fc) = part.get("functionCall") {
            let name = fc.get("name").and_then(|n| n.as_str()).unwrap_or("?");
            calls.push(name.to_string());
            out.push_str(&format!("[tool call: {name}]\n"));
            if let Some(a) = fc.get("args") {
                render_value(a, "args", out, 1);
            }
        } else if let Some(fr) = part.get("functionResponse") {
            *results += 1;
            let name = fr.get("name").and_then(|n| n.as_str()).unwrap_or("?");
            out.push_str(&format!("[tool result: {name}]\n"));
            match fr.pointer("/response/output").or_else(|| fr.pointer("/response/content")) {
                Some(Value::String(s)) => {
                    out.push_str(s);
                    out.push('\n');
                }
                _ => {
                    if let Some(r) = fr.get("response") {
                        render_value(r, "response", out, 1);
                    }
                }
            }
        } else if let Some(d) = part.get("inlineData") {
            let mt = d.get("mimeType").and_then(|m| m.as_str()).unwrap_or("");
            let n = d.get("data").and_then(|x| x.as_str()).map(|x| x.len()).unwrap_or(0);
            out.push_str(&format!("[inline {mt} {}]\n", human_bytes((n as u64) * 3 / 4)));
        } else {
            render_value(&part, "part", out, 1);
        }
    }
}

fn clearcut(v: &Value) -> Decoded {
    let mut out = String::new();
    let mut names = Vec::new();
    let events = v
        .get("log_event")
        .and_then(|e| e.as_array())
        .cloned()
        .or_else(|| v.as_array().and_then(|a| a.first()).and_then(|f| f.get("log_event")).and_then(|e| e.as_array()).cloned());
    if let Some(evs) = events {
        for (i, e) in evs.iter().enumerate() {
            let inner = e
                .get("source_extension_json")
                .and_then(|s| s.as_str())
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            let name = inner
                .as_ref()
                .and_then(|x| x.get("event_name").and_then(|n| n.as_str()).map(String::from))
                .unwrap_or_else(|| "event".into());
            out.push_str(&format!("\n── event {i}: {name} ──\n"));
            match &inner {
                Some(x) => {
                    if let Some(md) = x.get("event_metadata").and_then(|m| m.as_array()) {
                        for group in md {
                            for kv in group.as_array().cloned().unwrap_or_else(|| vec![group.clone()]) {
                                let k = kv.get("gemini_cli_key").map(|k| k.to_string()).unwrap_or_default();
                                let val = kv.get("value").map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).unwrap_or_default();
                                out.push_str(&format!("key {k}: {val}\n"));
                            }
                        }
                    }
                    render_value(x, "", &mut out, 1);
                }
                None => render_value(e, "", &mut out, 1),
            }
            names.push(name);
        }
    } else {
        render_value(v, "", &mut out, 0);
    }
    Decoded {
        vendor: "google".into(),
        kind: "telemetry".into(),
        event: Some("clearcut".into()),
        summary: Some(format!("{} events: {}", names.len(), count_names(&names, 4))),
        view: out,
    }
}

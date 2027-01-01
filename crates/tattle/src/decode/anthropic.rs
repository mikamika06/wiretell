use super::render::{render_string, render_value};
use super::{Decoded, Input, count_names, human_bytes};
use serde_json::Value;

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let host = inp.host.to_ascii_lowercase();
    if !(host.ends_with("anthropic.com") || host.ends_with("claude.ai") || host.ends_with("claude.com")) {
        return None;
    }
    let path = inp.path.split('?').next().unwrap_or("");
    let v = json?;
    if path.ends_with("/v1/messages") || path.ends_with("/v1/messages/count_tokens") || path.contains("/completion") {
        return Some(messages(inp, v, path));
    }
    if path.contains("event_logging") {
        return Some(event_logging(v));
    }
    None
}

fn block_text(b: &Value) -> Option<&str> {
    b.get("text").and_then(|t| t.as_str())
}

fn render_content(c: &Value, out: &mut String, tool_results: &mut usize, tool_uses: &mut Vec<String>, images: &mut usize) {
    match c {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(blocks) => {
            for b in blocks {
                let ty = b.get("type").and_then(|t| t.as_str()).unwrap_or("");
                match ty {
                    "text" => {
                        if let Some(t) = block_text(b) {
                            out.push_str(t);
                            out.push('\n');
                        }
                    }
                    "tool_use" | "server_tool_use" => {
                        let name = b.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                        tool_uses.push(name.to_string());
                        out.push_str(&format!("[tool call: {name}]\n"));
                        if let Some(i) = b.get("input") {
                            render_value(i, "input", out, 1);
                        }
                    }
                    "tool_result" => {
                        *tool_results += 1;
                        out.push_str("[tool result]\n");
                        match b.get("content") {
                            Some(Value::String(s)) => {
                                out.push_str(s);
                                out.push('\n');
                            }
                            Some(inner @ Value::Array(_)) => render_content(inner, out, tool_results, tool_uses, images),
                            _ => {}
                        }
                    }
                    "image" | "document" => {
                        *images += 1;
                        let src = b.get("source");
                        let mt = src.and_then(|s| s.get("media_type")).and_then(|m| m.as_str()).unwrap_or("");
                        let data_len = src.and_then(|s| s.get("data")).and_then(|d| d.as_str()).map(|d| d.len()).unwrap_or(0);
                        out.push_str(&format!("[{ty} {mt} {}]\n", human_bytes((data_len as u64) * 3 / 4)));
                        if ty == "document" {
                            if let Some(Value::String(d)) = src.and_then(|s| s.get("data")) {
                                if src.and_then(|s| s.get("type")).and_then(|t| t.as_str()) == Some("text") {
                                    out.push_str(d);
                                    out.push('\n');
                                }
                            }
                        }
                    }
                    "thinking" | "redacted_thinking" => {
                        out.push_str("[thinking]\n");
                        if let Some(t) = b.get("thinking").and_then(|t| t.as_str()) {
                            out.push_str(t);
                            out.push('\n');
                        }
                    }
                    "tool_addition" => {
                        let name = b.pointer("/tool/definition/name").and_then(|n| n.as_str()).unwrap_or("?");
                        out.push_str(&format!("[tool added: {name}]\n"));
                    }
                    _ => {
                        render_value(b, ty, out, 1);
                    }
                }
            }
        }
        other => render_value(other, "", out, 1),
    }
}

fn messages(inp: &Input, v: &Value, path: &str) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = String::new();
    let msgs = v.get("messages").and_then(|m| m.as_array());
    let n = msgs.map(|m| m.len()).unwrap_or(0);
    let tools = v.get("tools").and_then(|t| t.as_array()).map(|t| t.len()).unwrap_or(0);
    let thread = v.pointer("/thread/type").and_then(|t| t.as_str());
    out.push_str(&format!("model: {model}\n"));
    if let Some(t) = thread {
        out.push_str(&format!("thread: {t}\n"));
    }
    if tools > 0 {
        let names: Vec<String> = v
            .get("tools")
            .and_then(|t| t.as_array())
            .map(|a| a.iter().filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(String::from)).collect())
            .unwrap_or_default();
        out.push_str(&format!("tools ({tools}): {}\n", names.join(", ")));
    }
    let mut tool_results = 0usize;
    let mut tool_uses = Vec::new();
    let mut images = 0usize;
    if let Some(sys) = v.get("system") {
        out.push_str("\n── system ──\n");
        match sys {
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            other => render_content(other, &mut out, &mut tool_results, &mut tool_uses, &mut images),
        }
    }
    if let Some(msgs) = msgs {
        for m in msgs {
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("?");
            out.push_str(&format!("\n── {role} ──\n"));
            if let Some(c) = m.get("content") {
                render_content(c, &mut out, &mut tool_results, &mut tool_uses, &mut images);
            }
        }
    }
    out.push_str("\n── request metadata ──\n");
    for (k, val) in v.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "model" | "messages" | "system" | "tools" | "thread") {
            continue;
        }
        render_string_or_value(val, k, &mut out);
    }
    let event = if path.ends_with("count_tokens") { "count_tokens" } else { "messages" };
    let mut parts = vec![short_model(&model)];
    if thread == Some("continue") {
        parts.push("continues thread".into());
    }
    parts.push(format!("{n} message{}", if n == 1 { "" } else { "s" }));
    if tool_results > 0 {
        parts.push(format!("{tool_results} tool result{}", if tool_results == 1 { "" } else { "s" }));
    }
    if !tool_uses.is_empty() {
        parts.push(format!("calls: {}", count_names(&tool_uses, 4)));
    }
    if images > 0 {
        parts.push(format!("{images} attachment{}", if images == 1 { "" } else { "s" }));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded {
        vendor: "anthropic".into(),
        kind: "model".into(),
        event: Some(event.into()),
        summary: Some(parts.join(" · ")),
        view: out,
    }
}

fn render_string_or_value(v: &Value, k: &str, out: &mut String) {
    match v {
        Value::String(s) => render_string(s, k, out, 1),
        other => render_value(other, k, out, 1),
    }
}

pub fn short_model(m: &str) -> String {
    m.trim_start_matches("claude-").to_string()
}

fn event_logging(v: &Value) -> Decoded {
    let events = v.get("events").and_then(|e| e.as_array());
    let mut names = Vec::new();
    let mut out = String::new();
    if let Some(evs) = events {
        for (i, e) in evs.iter().enumerate() {
            let name = e
                .pointer("/event_data/event_name")
                .and_then(|n| n.as_str())
                .or_else(|| e.get("event_type").and_then(|n| n.as_str()))
                .unwrap_or("?")
                .to_string();
            out.push_str(&format!("\n── event {i}: {name} ──\n"));
            render_value(e, "", &mut out, 1);
            names.push(name);
        }
    } else {
        render_value(v, "", &mut out, 0);
    }
    Decoded {
        vendor: "anthropic".into(),
        kind: "telemetry".into(),
        event: Some("event_logging".into()),
        summary: Some(format!("{} events: {}", names.len(), count_names(&names, 4))),
        view: out,
    }
}

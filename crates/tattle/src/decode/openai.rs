use super::render::{render_string, render_value};
use super::{Decoded, Input, count_names, human_bytes};
use serde_json::Value;

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let host = inp.host.to_ascii_lowercase();
    let is_openai = host.ends_with("openai.com") || host.ends_with("chatgpt.com");
    let v = json?;
    let path = inp.path.split('?').next().unwrap_or("");
    let has_input = v.get("input").map(|i| i.is_array() || i.is_string()).unwrap_or(false);
    if (is_openai && (path.ends_with("/responses") || path.contains("/codex/responses"))) || (has_input && v.get("model").is_some() && (is_openai || path.ends_with("/responses"))) {
        return Some(responses(inp, v));
    }
    if path.ends_with("/chat/completions") || (v.get("messages").map(|m| m.is_array()).unwrap_or(false) && v.get("model").is_some() && !host.ends_with("anthropic.com")) {
        return Some(chat(inp, v));
    }
    if is_openai && (path.contains("/conversation") && v.get("messages").is_some()) {
        return Some(chatgpt_conversation(inp, v));
    }
    None
}

fn content_text(c: &Value, out: &mut String, images: &mut usize) {
    match c {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(parts) => {
            for p in parts {
                let ty = p.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                    out.push_str(t);
                    out.push('\n');
                } else if ty.contains("image") || ty.contains("file") {
                    *images += 1;
                    let name = p.get("filename").and_then(|f| f.as_str()).unwrap_or("");
                    let data_len = p.get("file_data").or_else(|| p.get("image_url")).and_then(|d| d.as_str()).map(|d| d.len()).unwrap_or(0);
                    out.push_str(&format!("[{ty} {name} {}]\n", human_bytes((data_len as u64) * 3 / 4)));
                } else {
                    render_value(p, ty, out, 1);
                }
            }
        }
        other => render_value(other, "", out, 1),
    }
}

fn responses(inp: &Input, v: &Value) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = format!("model: {model}\n");
    let mut calls = Vec::new();
    let mut outputs = 0usize;
    let mut images = 0usize;
    let mut msgs = 0usize;
    for k in ["prompt_cache_key", "previous_response_id", "store", "client_metadata", "metadata", "user"] {
        if let Some(x) = v.get(k) {
            render_value(x, k, &mut out, 1);
        }
    }
    if let Some(tools) = v.get("tools").and_then(|t| t.as_array()) {
        let names: Vec<String> = tools
            .iter()
            .map(|t| t.get("name").and_then(|n| n.as_str()).or_else(|| t.get("type").and_then(|n| n.as_str())).unwrap_or("?").to_string())
            .collect();
        out.push_str(&format!("tools ({}): {}\n", names.len(), names.join(", ")));
    }
    if let Some(ins) = v.get("instructions").and_then(|i| i.as_str()) {
        out.push_str("\n── instructions ──\n");
        out.push_str(ins);
        out.push('\n');
    }
    match v.get("input") {
        Some(Value::String(s)) => {
            out.push_str("\n── user ──\n");
            out.push_str(s);
            out.push('\n');
            msgs += 1;
        }
        Some(Value::Array(items)) => {
            for it in items {
                let ty = it.get("type").and_then(|t| t.as_str()).unwrap_or("message");
                match ty {
                    "message" => {
                        msgs += 1;
                        let role = it.get("role").and_then(|r| r.as_str()).unwrap_or("?");
                        out.push_str(&format!("\n── {role} ──\n"));
                        if let Some(c) = it.get("content") {
                            content_text(c, &mut out, &mut images);
                        }
                    }
                    "function_call" | "custom_tool_call" | "local_shell_call" | "tool_search_call" | "web_search_call" => {
                        let name = it.get("name").and_then(|n| n.as_str()).unwrap_or(ty).to_string();
                        out.push_str(&format!("\n[tool call: {name}]\n"));
                        for k in ["arguments", "input", "action"] {
                            if let Some(a) = it.get(k) {
                                match a {
                                    Value::String(s) => render_string(s, k, &mut out, 1),
                                    other => render_value(other, k, &mut out, 1),
                                }
                            }
                        }
                        calls.push(name);
                    }
                    "function_call_output" | "custom_tool_call_output" | "local_shell_call_output" | "tool_search_output" => {
                        outputs += 1;
                        out.push_str("\n[tool result]\n");
                        match it.get("output") {
                            Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
                                Ok(Value::Object(o)) if o.contains_key("output") => {
                                    if let Some(Value::String(t)) = o.get("output") {
                                        out.push_str(t);
                                        out.push('\n');
                                    }
                                    for (k, val) in &o {
                                        if k != "output" {
                                            render_value(val, k, &mut out, 1);
                                        }
                                    }
                                }
                                _ => {
                                    out.push_str(s);
                                    out.push('\n');
                                }
                            },
                            Some(other) => content_text(other, &mut out, &mut images),
                            None => {}
                        }
                    }
                    "reasoning" => {
                        out.push_str("\n[reasoning]\n");
                        if let Some(s) = it.get("summary") {
                            content_text(s, &mut out, &mut images);
                        }
                        if let Some(e) = it.get("encrypted_content").and_then(|e| e.as_str()) {
                            out.push_str(&format!("[encrypted reasoning {}]\n", human_bytes(e.len() as u64)));
                        }
                    }
                    _ => {
                        out.push('\n');
                        render_value(it, ty, &mut out, 1);
                    }
                }
            }
        }
        _ => {}
    }
    let mut parts = vec![model.clone(), format!("{msgs} message{}", if msgs == 1 { "" } else { "s" })];
    if outputs > 0 {
        parts.push(format!("{outputs} tool result{}", if outputs == 1 { "" } else { "s" }));
    }
    if !calls.is_empty() {
        parts.push(format!("calls: {}", count_names(&calls, 4)));
    }
    if images > 0 {
        parts.push(format!("{images} attachment{}", if images == 1 { "" } else { "s" }));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded {
        vendor: "openai".into(),
        kind: "model".into(),
        event: Some("responses".into()),
        summary: Some(parts.join(" · ")),
        view: out,
    }
}

fn chat(inp: &Input, v: &Value) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = format!("model: {model}\n");
    let mut images = 0usize;
    let msgs = v.get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let mut tool_results = 0;
    for m in &msgs {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("?");
        if role == "tool" {
            tool_results += 1;
        }
        out.push_str(&format!("\n── {role} ──\n"));
        if let Some(c) = m.get("content") {
            content_text(c, &mut out, &mut images);
        }
        if let Some(tc) = m.get("tool_calls") {
            render_value(tc, "tool_calls", &mut out, 1);
        }
    }
    let vendor = super::vendor_of(inp.host).to_string();
    let mut parts = vec![model, format!("{} messages", msgs.len())];
    if tool_results > 0 {
        parts.push(format!("{tool_results} tool results"));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded {
        vendor,
        kind: "model".into(),
        event: Some("chat.completions".into()),
        summary: Some(parts.join(" · ")),
        view: out,
    }
}

fn chatgpt_conversation(inp: &Input, v: &Value) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = format!("model: {model}\n");
    for k in ["action", "conversation_id", "parent_message_id", "conversation_mode", "system_hints", "client_contextual_info", "supports_buffering", "paragen_cot_summary_display_override"] {
        if let Some(x) = v.get(k) {
            render_value(x, k, &mut out, 1);
        }
    }
    let msgs = v.get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let mut attachments = 0;
    for m in &msgs {
        let role = m.pointer("/author/role").and_then(|r| r.as_str()).unwrap_or("?");
        out.push_str(&format!("\n── {role} ──\n"));
        if let Some(parts) = m.pointer("/content/parts").and_then(|p| p.as_array()) {
            for p in parts {
                match p {
                    Value::String(s) => {
                        out.push_str(s);
                        out.push('\n');
                    }
                    other => render_value(other, "part", &mut out, 1),
                }
            }
        }
        if let Some(meta) = m.get("metadata") {
            if let Some(a) = meta.get("attachments").and_then(|a| a.as_array()) {
                attachments += a.len();
            }
            render_value(meta, "metadata", &mut out, 1);
        }
    }
    let mut parts = vec![model, format!("{} message{}", msgs.len(), if msgs.len() == 1 { "" } else { "s" })];
    if attachments > 0 {
        parts.push(format!("{attachments} attachments"));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded {
        vendor: "openai".into(),
        kind: "model".into(),
        event: Some("conversation".into()),
        summary: Some(parts.join(" · ")),
        view: out,
    }
}

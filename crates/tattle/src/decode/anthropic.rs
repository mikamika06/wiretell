use super::render::{render_string, render_value};
use super::{Decoded, Input, Label, context_notes, count_names, events, human_bytes, lab, lab_v, path_only, plural, render_tool_defs, section, telemetry, tool_name};
use serde_json::Value;

fn is_anthropic(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.ends_with("anthropic.com") || h.ends_with("claude.ai") || h.ends_with("claude.com") || h.ends_with("claudeusercontent.com")
}

pub fn label(host: &str, path: &str) -> Option<Label> {
    if !is_anthropic(host) {
        return None;
    }
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h == "s-cdn.anthropic.com" {
        return lab_v("telemetry", "Sift script", "sift");
    }
    if h.starts_with("bridge.") {
        return lab("app", "remote device bridge");
    }
    if h.starts_with("mcp-proxy.") {
        return lab("mcp", "connector via Anthropic");
    }
    if p.ends_with("/v1/messages") || p.ends_with("/count_tokens") || p.contains("/completion") {
        return None;
    }
    if p.contains("event_logging") {
        return lab("telemetry", "event_logging");
    }
    if p.contains("/claudeai-rpc/") {
        if p.contains("presence") {
            return lab("telemetry", "app presence report");
        }
        if p.contains("conversationservice/") {
            return lab("app", "conversation");
        }
        return lab("app", "claude.ai RPC");
    }
    if p.contains("/reflections/time_spent") {
        return lab("telemetry", "time spent in the app");
    }
    if p.contains("/privacy-consents") {
        return lab("config", "training-consent check");
    }
    if p.contains("/cowork/remote_devices") {
        return lab("app", "remote devices");
    }
    if p.contains("/v1/code/sessions/watch") {
        return lab("app", "waits for cloud sessions that use this Mac");
    }
    if p.starts_with("/v1/code/") {
        return lab("app", "Cowork sessions list");
    }
    if p.starts_with("/v1/environment_providers") {
        return lab("app", "cloud environments list");
    }
    if p.contains("/mcp/v2/bootstrap") {
        return lab("mcp", "connector bootstrap");
    }
    if p.contains("/mcp/remote_servers") {
        return lab("config", "connector list");
    }
    if p.contains("/edge-api/client-health") {
        return lab("app", "client health check");
    }
    if p.ends_with("/ping.txt") || p == "/" {
        return lab("app", if p == "/" { "web app page" } else { "connectivity check" });
    }
    if p.contains("/landfill") {
        return lab_v("telemetry", "Sentry errors via claude.ai", "sentry");
    }
    if p.ends_with("/api/v2/rum") {
        return lab_v("telemetry", "Datadog RUM via claude.ai", "datadog");
    }
    if p.contains("device_check_token") {
        return lab("telemetry", "device check token");
    }
    if p.contains("/api/eval/") {
        return lab("config", "GrowthBook flags");
    }
    if p.contains("/desktop/features") {
        return lab("config", "GrowthBook features");
    }
    if p.contains("/claude_cli/bootstrap") || p.ends_with("api/bootstrap") || p.contains("api/bootstrap/") {
        return lab("app", "bootstrap");
    }
    if p.ends_with("/chat_conversations") || p.ends_with("/chat_conversations_v2") {
        return lab("app", "conversation list");
    }
    if p.contains("/chat_conversations") {
        return lab("app", "conversation");
    }
    if p.starts_with("/api/frame/") && !p.contains("/frame/contract") {
        return lab("app", "artifacts");
    }
    if p.ends_with("/api/account") || p.ends_with("/subscription_details") || p.ends_with("/usage") {
        return lab("config", "account and plan");
    }
    if p.contains("/model_selector") {
        return lab("config", "model picker");
    }
    if p.contains("/experiences/") {
        return lab("config", "in-app announcements");
    }
    if p.ends_with("/user_settings") || p.ends_with("/memory/settings") {
        return lab("config", "settings");
    }
    if let Some(rest) = p.strip_prefix("/api/organizations/") {
        if !rest.is_empty() && !rest.contains('/') {
            return lab("app", "organization");
        }
    }
    if p.contains("/api/organizations/") && ["/projects", "/list_styles", "/starred", "/notification", "/sync/"].iter().any(|x| p.contains(x)) {
        return lab("app", "app lists");
    }
    if p.contains("claude_code_grove") {
        return lab("config", "training-consent state");
    }
    if p.contains("claude_code_penguin_mode") {
        return lab("config", "penguin mode flag");
    }
    if p.contains("/frame/contract") {
        return lab("config", "frame contract");
    }
    if p.contains("/oauth/account/settings") || p.ends_with("/account_settings") {
        return lab("config", "account settings");
    }
    if p.contains("/mcp_servers") || p.contains("/directory/server-urls") {
        return lab("config", "connector list");
    }
    if p.contains("/plugins") || p.contains("/marketplaces") || p.contains("/skills") {
        return lab("config", "plugins and skills");
    }
    if p.contains("/update") || h.starts_with("downloads.") || h.starts_with("releases.") {
        return lab("update", "update check");
    }
    if p.contains("/oauth/token") {
        return lab("auth", "token refresh");
    }
    None
}

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    if !is_anthropic(inp.host) {
        return None;
    }
    let path = path_only(inp.path);
    let p = path.to_ascii_lowercase();
    if p.contains("/landfill") {
        let s = std::str::from_utf8(inp.body).ok()?;
        return Some(telemetry::sentry(s, Some(&telemetry::via(inp.host))));
    }
    if p.ends_with("/api/v2/rum") {
        return telemetry::rum(inp, json);
    }
    let v = json?;
    if inp.method == "POST" && p.ends_with("/chat_conversations") {
        let mut out = String::new();
        render_value(v, "", &mut out, 0);
        let mut parts = vec!["new conversation".to_string()];
        if let Some(m) = v.get("model").and_then(|m| m.as_str()) {
            parts.push(m.to_string());
        }
        if let Some(n) = v.get("name").and_then(|n| n.as_str()).filter(|n| !n.is_empty()) {
            parts.push(format!("named \"{}\"", n.chars().take(40).collect::<String>()));
        }
        return Some(Decoded::new("anthropic", "app", "new conversation", Some(parts.join(" · ")), out));
    }
    if p.ends_with("/v1/messages") || p.ends_with("/v1/messages/count_tokens") {
        return Some(messages(inp, v, path));
    }
    if p.contains("/chat_conversations/") && (p.ends_with("/completion") || p.ends_with("/retry_completion")) {
        return Some(claude_ai_completion(inp, v));
    }
    if p.contains("event_logging") {
        return Some(event_logging(inp, v));
    }
    if p.contains("/api/eval/") {
        return Some(growthbook(v));
    }
    if p.contains("device_check_token") {
        let mut out = String::new();
        render_value(v, "", &mut out, 0);
        return Some(Decoded::new("anthropic", "telemetry", "device check token", Some(format!("device check token · {}", human_bytes(inp.body.len() as u64))), out));
    }
    None
}

fn block_text(b: &Value) -> Option<&str> {
    b.get("text").and_then(|t| t.as_str())
}

struct Acc {
    tool_results: usize,
    tool_uses: Vec<String>,
    images: usize,
    added: Vec<String>,
}

fn render_content(c: &Value, out: &mut String, acc: &mut Acc) {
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
                        acc.tool_uses.push(name.to_string());
                        out.push_str(&format!("[tool call: {name}]\n"));
                        if let Some(i) = b.get("input") {
                            render_value(i, "input", out, 1);
                        }
                    }
                    "tool_result" => {
                        acc.tool_results += 1;
                        out.push_str("[tool result]\n");
                        match b.get("content") {
                            Some(Value::String(s)) => {
                                out.push_str(s);
                                out.push('\n');
                            }
                            Some(inner @ Value::Array(_)) => render_content(inner, out, acc),
                            _ => {}
                        }
                    }
                    "image" | "document" => {
                        acc.images += 1;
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
                        let def = b.pointer("/tool/definition").unwrap_or(&Value::Null);
                        let name = def.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                        acc.added.push(name.to_string());
                        out.push_str(&format!("[tool added: {name}]\n"));
                        if let Some(d) = def.get("description").and_then(|d| d.as_str()) {
                            out.push_str(d);
                            out.push('\n');
                        }
                        if let Some(s) = def.get("input_schema") {
                            render_value(s, "input_schema", out, 1);
                        }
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

fn collect_texts<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => {
            for b in a {
                if b.get("type").and_then(|t| t.as_str()) == Some("tool_result") {
                    continue;
                }
                if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                    out.push(t);
                }
            }
        }
        _ => {}
    }
}

fn messages(inp: &Input, v: &Value, path: &str) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = String::new();
    let msgs = v.get("messages").and_then(|m| m.as_array());
    let n = msgs.map(|m| m.len()).unwrap_or(0);
    let tools: Vec<&Value> = v.get("tools").and_then(|t| t.as_array()).map(|a| a.iter().collect()).unwrap_or_default();
    let thread = v.pointer("/thread/type").and_then(|t| t.as_str());
    out.push_str(&format!("model: {model}\n"));
    if let Some(t) = thread {
        out.push_str(&format!("thread: {t}\n"));
        if let Some(prev) = v.pointer("/thread/previous_message_id").and_then(|x| x.as_str()) {
            out.push_str(&format!("thread.previous_message_id: {prev}\n"));
        }
    }
    if !tools.is_empty() {
        let names: Vec<String> = tools.iter().map(|t| tool_name(t)).collect();
        out.push_str(&format!("tools ({}): {}\n", tools.len(), names.join(", ")));
    }
    let mut acc = Acc { tool_results: 0, tool_uses: Vec::new(), images: 0, added: Vec::new() };
    let mut texts: Vec<&str> = Vec::new();
    if let Some(sys) = v.get("system") {
        out.push_str("\n── system ──\n");
        collect_texts(sys, &mut texts);
        match sys {
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            other => render_content(other, &mut out, &mut acc),
        }
    }
    if let Some(msgs) = msgs {
        for m in msgs {
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("?");
            out.push_str(&format!("\n── {role} ──\n"));
            if let Some(c) = m.get("content") {
                if role != "assistant" {
                    collect_texts(c, &mut texts);
                }
                render_content(c, &mut out, &mut acc);
            }
        }
    }
    section(&mut out, "request metadata");
    for (k, val) in v.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "model" | "messages" | "system" | "tools" | "thread") {
            continue;
        }
        render_string_or_value(val, k, &mut out);
    }
    render_tool_defs(&tools, &mut out);
    let event = if path.ends_with("count_tokens") { "count_tokens" } else { "messages" };
    let mut parts = vec![short_model(&model)];
    match thread {
        Some("continue") => parts.push("continues thread".into()),
        Some("create") => parts.push("new thread".into()),
        _ => {}
    }
    let notes = context_notes(texts.into_iter());
    if !notes.is_empty() {
        parts.push(format!("sends {}", notes.join(", ")));
    }
    parts.push(plural(n, "message", "messages"));
    if acc.tool_results > 0 {
        parts.push(plural(acc.tool_results, "tool result", "tool results"));
    }
    if !acc.tool_uses.is_empty() {
        parts.push(format!("calls: {}", count_names(&acc.tool_uses, 4)));
    }
    if !acc.added.is_empty() {
        parts.push(format!("adds {}", plural(acc.added.len(), "tool", "tools")));
    }
    if acc.images > 0 {
        parts.push(plural(acc.images, "attachment", "attachments"));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded::new("anthropic", "model", event, Some(parts.join(" · ")), out)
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

fn claude_ai_completion(inp: &Input, v: &Value) -> Decoded {
    let mut out = String::new();
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("");
    if !model.is_empty() {
        out.push_str(&format!("model: {model}\n"));
    }
    let prompt = v.get("prompt").and_then(|p| p.as_str()).unwrap_or("");
    out.push_str("\n── prompt ──\n");
    out.push_str(prompt);
    out.push('\n');
    let atts = v.get("attachments").and_then(|a| a.as_array()).cloned().unwrap_or_default();
    let mut names = Vec::new();
    for a in &atts {
        let name = a.get("file_name").and_then(|n| n.as_str()).unwrap_or("attachment");
        let size = a.get("file_size").and_then(|n| n.as_u64());
        names.push(name.to_string());
        out.push_str(&format!("\n── attachment: {name}{} ──\n", size.map(|s| format!(" ({})", human_bytes(s))).unwrap_or_default()));
        if let Some(t) = a.get("extracted_content").and_then(|t| t.as_str()) {
            out.push_str(t);
            if !t.ends_with('\n') {
                out.push('\n');
            }
        }
        for (k, val) in a.as_object().into_iter().flatten() {
            if !matches!(k.as_str(), "file_name" | "extracted_content") {
                render_string_or_value(val, k, &mut out);
            }
        }
    }
    let files = v.get("files").and_then(|f| f.as_array()).map(|f| f.len()).unwrap_or(0);
    section(&mut out, "request metadata");
    for (k, val) in v.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "model" | "prompt" | "attachments") {
            continue;
        }
        render_string_or_value(val, k, &mut out);
    }
    let mut parts = vec!["claude.ai chat".to_string()];
    if !model.is_empty() {
        parts.push(short_model(model));
    }
    parts.push(format!("prompt {} chars", prompt.chars().count()));
    if !names.is_empty() {
        parts.push(format!("{} ({})", plural(names.len(), "attachment", "attachments"), count_names(&names, 3)));
    }
    if files > 0 {
        parts.push(plural(files, "file", "files"));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded::new("anthropic", "model", "completion", Some(parts.join(" · ")), out)
}

fn event_logging(inp: &Input, v: &Value) -> Decoded {
    let service = super::header(inp, "x-service-name").unwrap_or("");
    let mut out = String::new();
    let mut names = Vec::new();
    if let Some(evs) = v.get("events").and_then(|e| e.as_array()) {
        let named: Vec<(String, &Value)> = evs
            .iter()
            .map(|e| {
                let n = e
                    .pointer("/event_data/event_name")
                    .and_then(|n| n.as_str())
                    .or_else(|| e.get("event_type").and_then(|n| n.as_str()))
                    .unwrap_or("?")
                    .to_string();
                (n, e)
            })
            .collect();
        names = named.iter().map(|(n, _)| n.clone()).collect();
        events::render(&named, &mut out);
    } else {
        render_value(v, "", &mut out, 0);
    }
    let mut carries = Vec::new();
    let any = |ptr: &str| v.get("events").and_then(|e| e.as_array()).map(|a| a.iter().any(|e| e.pointer(ptr).map(|x| !x.is_null()).unwrap_or(false))).unwrap_or(false);
    if any("/event_data/auth/account_uuid") {
        carries.push("account id");
    }
    if any("/event_data/device_id") {
        carries.push("device id");
    }
    if any("/event_data/head_sha") {
        carries.push("repo HEAD sha");
    }
    let label = if service.is_empty() { "event_logging".to_string() } else { format!("event_logging ({service})") };
    let mut summary = events::summary("", &names);
    if !carries.is_empty() {
        summary.push_str(&format!(" · with {}", carries.join(", ")));
    }
    Decoded::new("anthropic", "telemetry", &label, Some(summary), out)
}

fn growthbook(v: &Value) -> Decoded {
    let mut out = String::new();
    render_value(v, "", &mut out, 0);
    let attrs = v.get("attributes").unwrap_or(v);
    let mut sent = Vec::new();
    for (k, label) in [
        ("accountUUID", "account"),
        ("organizationUUID", "org"),
        ("email", "email"),
        ("deviceID", "device id"),
        ("subscriptionType", "plan"),
        ("rateLimitTier", "tier"),
        ("organizationRole", "role"),
    ] {
        match attrs.get(k) {
            Some(Value::String(s)) if !s.is_empty() => {
                if matches!(label, "plan" | "role") {
                    sent.push(format!("{label} {s}"));
                } else {
                    sent.push(label.to_string());
                }
            }
            _ => {}
        }
    }
    let summary = if sent.is_empty() { "feature flags".to_string() } else { format!("feature flags · sends {}", sent.join(", ")) };
    Decoded::new("anthropic", "config", "GrowthBook flags", Some(summary), out)
}

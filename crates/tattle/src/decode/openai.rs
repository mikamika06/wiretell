use super::render::{render_string, render_value};
use super::{Decoded, Input, Label, context_notes, count_names, events, folder_name, header, human_bytes, lab, lab_v, path_only, plural, receiver_name, render_tool_defs, section, telemetry, tool_name};
use serde_json::Value;

fn is_openai(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.ends_with("openai.com") || h.ends_with("chatgpt.com")
}

pub fn label(host: &str, path: &str) -> Option<Label> {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h.ends_with("oaistatic.com") && (p.contains("runtime") || p.ends_with(".tar.xz") || p.contains("appcast")) {
        return lab("update", "app update / runtime download");
    }
    if !is_openai(&h) {
        return None;
    }
    if h == "ab.chatgpt.com" {
        if p.contains("/initialize") {
            return lab_v("config", "Statsig initialize", "statsig");
        }
        return lab_v("telemetry", "Statsig metrics", "statsig");
    }
    if h.starts_with("bzr.") {
        return lab("telemetry", "consent sync (bzr obi)");
    }
    if h.starts_with("ws.") {
        return lab("app", "notifications socket");
    }
    if h.starts_with("learn.") && p.contains("/changelog") {
        return lab("app", "changelog");
    }
    if p.ends_with("/codex/responses") || p.ends_with("/v1/responses") || p.ends_with("/backend-api/conversation") || p.ends_with("/backend-api/f/conversation") {
        return None;
    }
    if p.contains("/ces/v1/rgstr") {
        return lab_v("telemetry", "Statsig events via chatgpt.com", "statsig");
    }
    if p.contains("/ces/statsc") {
        return lab_v("telemetry", "Statsig counters via chatgpt.com", "statsig");
    }
    if p.contains("/ces/v1/telemetry/intake") {
        return lab_v("telemetry", "Datadog logs via chatgpt.com", "datadog");
    }
    if p.contains("/codex/analytics-events") {
        return lab("telemetry", "Codex analytics");
    }
    if p.contains("/wham/analytics-events") {
        return lab("telemetry", "ChatGPT app analytics");
    }
    if p.contains("/devicecheck") {
        return lab("telemetry", "Apple DeviceCheck");
    }
    if p.contains("/sentinel/") {
        return lab("telemetry", "sentinel (anti-abuse check)");
    }
    if h.starts_with("auth.") || h.starts_with("auth0.") {
        return lab("auth", "OpenAI sign-in");
    }
    if p.contains("/obi/") {
        return lab("telemetry", "consent sync token (obi)");
    }
    if p.contains("/statsig/bootstrap") {
        return lab("config", "Statsig flags");
    }
    if p.contains("/codex/models") || p.ends_with("/backend-api/models") {
        return lab("config", "model list");
    }
    if p.contains("/beacons") {
        return lab("config", "in-app announcements");
    }
    if p.contains("/ps/apps/batch") || p.contains("/plugins") || p.contains("/ps/plugins") {
        return lab("config", "plugins and apps");
    }
    if p.contains("/eligibility") {
        return lab("config", "eligibility check");
    }
    if p.contains("/notifications/subscription") || p.contains("/notification/subscriptions") {
        return lab("app", "push notification registration");
    }
    if p.contains("/settings") || p.contains("/accounts/") || p.ends_with("/me") || p.contains("/profiles/me") || p.contains("/wham/usage") || p.contains("/onboarding/") {
        return lab("config", "account and settings");
    }
    if p.contains("/ps/mcp") {
        return lab("mcp", "connector via OpenAI");
    }
    if p.contains("/conversations") {
        return lab("app", "conversation list");
    }
    if p.contains("/celsius/ws/") {
        return lab("app", "notifications socket address");
    }
    if p.contains("/amphora/notifications") {
        return lab("app", "notification inbox");
    }
    if p.contains("/automations") {
        return lab("app", "scheduled tasks list");
    }
    if p.contains("/files") || p.contains("/upload") {
        return lab("files", "file upload");
    }
    None
}

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let host = inp.host.to_ascii_lowercase();
    let is_oa = is_openai(&host);
    let path = path_only(inp.path);
    let p = path.to_ascii_lowercase();
    if is_oa && p.ends_with("/codex/responses") && inp.method == "GET" {
        return socket_open(inp);
    }
    if is_oa && p.contains("/ces/v1/telemetry/intake") {
        return telemetry::datadog(inp, json);
    }
    if is_oa && host.starts_with("bzr.") {
        return Some(obi(inp, json));
    }
    let v = json?;
    if host == "ab.chatgpt.com" && p.contains("otlp") {
        return Some(telemetry::otlp(v, "statsig", "Statsig metrics via ab.chatgpt.com"));
    }
    if p.contains("/rgstr") && (is_oa || host.contains("statsig") || host.contains("featureassets") || host.contains("prodregistryv2")) {
        return Some(statsig_events(inp, v));
    }
    if is_oa && p.contains("/ces/statsc") {
        return Some(statsig_counters(inp, v));
    }
    if is_oa && p.contains("analytics-events/events") {
        return Some(analytics(inp, v, p.contains("/wham/")));
    }
    if is_oa && p.contains("/devicecheck") {
        return Some(devicecheck(inp, v));
    }
    if is_oa && host == "ab.chatgpt.com" && p.contains("/initialize") {
        let mut out = String::new();
        render_value(v, "", &mut out, 0);
        let mut d = Decoded::new("statsig", "config", "Statsig initialize", Some(format!("Statsig initialize · {}", user_fields(v.get("user").unwrap_or(v)).join(", "))), out);
        if d.summary.as_deref() == Some("Statsig initialize · ") {
            d.summary = Some("Statsig initialize".into());
        }
        return Some(d);
    }
    let has_input = v.get("input").map(|i| i.is_array() || i.is_string()).unwrap_or(false);
    if (is_oa && (path.ends_with("/responses") || path.contains("/codex/responses"))) || (has_input && v.get("model").is_some() && (is_oa || path.ends_with("/responses"))) {
        return Some(responses(inp, v));
    }
    if path.ends_with("/chat/completions") || (v.get("messages").map(|m| m.is_array()).unwrap_or(false) && v.get("model").is_some() && !host.ends_with("anthropic.com")) {
        return Some(chat(inp, v));
    }
    if is_oa && (path.contains("/conversation") && v.get("messages").is_some()) {
        return Some(chatgpt_conversation(inp, v));
    }
    None
}

fn turn_meta(v: &Value) -> Option<Value> {
    match v {
        Value::String(s) => serde_json::from_str(s).ok(),
        Value::Object(_) => Some(v.clone()),
        _ => None,
    }
}

fn turn_meta_notes(m: &Value) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(ws) = m.get("workspaces").and_then(|w| w.as_object()) {
        for (path, w) in ws {
            let mut s = format!("workspace {}", folder_name(path));
            if let Some(sha) = w.get("latest_git_commit_hash").and_then(|x| x.as_str()) {
                s.push_str(&format!(" @ {}", sha.chars().take(7).collect::<String>()));
            }
            if w.get("has_changes").and_then(|x| x.as_bool()) == Some(true) {
                s.push_str(" (uncommitted changes)");
            }
            if w.get("associated_remote_urls").map(|r| !r.is_null() && r != &Value::Array(vec![])).unwrap_or(false) {
                s.push_str(" + remote URL");
            }
            notes.push(s);
        }
    }
    notes
}

fn socket_open(inp: &Input) -> Option<Decoded> {
    let meta = header(inp, "x-codex-turn-metadata").and_then(|h| turn_meta(&Value::String(h.to_string())));
    let mut parts = vec!["opens model socket".to_string()];
    if let Some(m) = &meta {
        if let Some(k) = m.get("request_kind").and_then(|x| x.as_str()) {
            parts.push(k.to_string());
        }
        parts.extend(turn_meta_notes(m));
    }
    Some(Decoded::new("openai", "model", "model socket", Some(parts.join(" · ")), String::new()))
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

fn texts_of<'a>(c: &'a Value, out: &mut Vec<&'a str>) {
    match c {
        Value::String(s) => out.push(s),
        Value::Array(parts) => {
            for p in parts {
                if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                    out.push(t);
                }
            }
        }
        _ => {}
    }
}

fn responses(inp: &Input, v: &Value) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = format!("model: {model}\n");
    let mut calls = Vec::new();
    let mut outputs = 0usize;
    let mut images = 0usize;
    let mut msgs = 0usize;
    let mut texts: Vec<&str> = Vec::new();
    for k in ["type", "prompt_cache_key", "previous_response_id", "store", "client_metadata", "metadata", "user"] {
        if let Some(x) = v.get(k) {
            render_value(x, k, &mut out, 1);
        }
    }
    let mut tools: Vec<&Value> = v.get("tools").and_then(|t| t.as_array()).map(|a| a.iter().collect()).unwrap_or_default();
    if let Some(ins) = v.get("instructions").and_then(|i| i.as_str()) {
        out.push_str("\n── instructions ──\n");
        out.push_str(ins);
        out.push('\n');
        texts.push(ins);
    }
    match v.get("input") {
        Some(Value::String(s)) => {
            out.push_str("\n── user ──\n");
            out.push_str(s);
            out.push('\n');
            msgs += 1;
            texts.push(s);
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
                            if role != "assistant" {
                                texts_of(c, &mut texts);
                            }
                            content_text(c, &mut out, &mut images);
                        }
                    }
                    "additional_tools" => {
                        if let Some(a) = it.get("tools").and_then(|t| t.as_array()) {
                            out.push_str(&format!("\n[tools added: {}]\n", a.iter().map(tool_name).collect::<Vec<_>>().join(", ")));
                            tools.extend(a.iter());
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
    section(&mut out, "request metadata");
    for (k, val) in v.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "model" | "input" | "instructions" | "tools" | "type" | "prompt_cache_key" | "previous_response_id" | "store" | "client_metadata" | "metadata" | "user") {
            continue;
        }
        match val {
            Value::String(s) => render_string(s, k, &mut out, 1),
            other => render_value(other, k, &mut out, 1),
        }
    }
    render_tool_defs(&tools, &mut out);
    let meta = v.pointer("/client_metadata/x-codex-turn-metadata").and_then(turn_meta);
    let mut parts = vec![model.clone()];
    if let Some(k) = meta.as_ref().and_then(|m| m.get("request_kind")).and_then(|x| x.as_str()) {
        parts.push(k.to_string());
    }
    if v.get("previous_response_id").map(|x| x.is_string()).unwrap_or(false) {
        parts.push("continues".into());
    }
    let mut notes = context_notes(texts.into_iter());
    if let Some(m) = &meta {
        notes.extend(turn_meta_notes(m));
    }
    if !notes.is_empty() {
        parts.push(format!("sends {}", notes.join(", ")));
    }
    parts.push(plural(msgs, "message", "messages"));
    if outputs > 0 {
        parts.push(plural(outputs, "tool result", "tool results"));
    }
    if !calls.is_empty() {
        parts.push(format!("calls: {}", count_names(&calls, 4)));
    }
    if images > 0 {
        parts.push(plural(images, "attachment", "attachments"));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    let vendor = if is_openai(inp.host) { "openai".to_string() } else { receiver_name(inp.host) };
    Decoded::new(&vendor, "model", "responses", Some(parts.join(" · ")), out)
}

fn chat(inp: &Input, v: &Value) -> Decoded {
    let model = v.get("model").and_then(|m| m.as_str()).unwrap_or("?").to_string();
    let mut out = format!("model: {model}\n");
    let mut images = 0usize;
    let msgs = v.get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let mut tool_results = 0;
    let mut texts: Vec<String> = Vec::new();
    for m in &msgs {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("?");
        if role == "tool" {
            tool_results += 1;
        }
        out.push_str(&format!("\n── {role} ──\n"));
        if let Some(c) = m.get("content") {
            if role == "system" || role == "user" || role == "developer" {
                let mut t = Vec::new();
                texts_of(c, &mut t);
                texts.extend(t.into_iter().map(String::from));
            }
            content_text(c, &mut out, &mut images);
        }
        if let Some(r) = m.get("reasoning_content").and_then(|r| r.as_str()) {
            out.push_str("[reasoning]\n");
            out.push_str(r);
            out.push('\n');
        }
        if let Some(tc) = m.get("tool_calls") {
            render_value(tc, "tool_calls", &mut out, 1);
        }
    }
    section(&mut out, "request metadata");
    for (k, val) in v.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "model" | "messages" | "tools") {
            continue;
        }
        render_value(val, k, &mut out, 1);
    }
    let tools: Vec<&Value> = v.get("tools").and_then(|t| t.as_array()).map(|a| a.iter().collect()).unwrap_or_default();
    render_tool_defs(&tools, &mut out);
    let title = texts.iter().any(|t| t.starts_with("Here is the first message of the conversation"))
        || texts.iter().any(|t| t.contains("You name conversations") || t.contains("Generate a title") || t.contains("generate a short title"));
    let vendor = if super::vendor_of(inp.host) == "other" { receiver_name(inp.host) } else { super::vendor_of(inp.host).to_string() };
    let mut parts = vec![model];
    if title {
        parts.push("title generation: sends your first message".into());
    } else {
        let notes = context_notes(texts.iter().map(|s| s.as_str()));
        if !notes.is_empty() {
            parts.push(format!("sends {}", notes.join(", ")));
        }
    }
    parts.push(plural(msgs.len(), "message", "messages"));
    if tool_results > 0 {
        parts.push(plural(tool_results, "tool result", "tool results"));
    }
    if images > 0 {
        parts.push(plural(images, "attachment", "attachments"));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded::new(&vendor, "model", if title { "title generation" } else { "chat.completions" }, Some(parts.join(" · ")), out)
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
    let mut attachments = Vec::new();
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
                for x in a {
                    attachments.push(x.get("name").and_then(|n| n.as_str()).unwrap_or("file").to_string());
                }
            }
            render_value(meta, "metadata", &mut out, 1);
        }
    }
    section(&mut out, "request metadata");
    for (k, val) in v.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "model" | "messages" | "action" | "conversation_id" | "parent_message_id" | "conversation_mode" | "system_hints" | "client_contextual_info" | "supports_buffering" | "paragen_cot_summary_display_override") {
            continue;
        }
        render_value(val, k, &mut out, 1);
    }
    let mut parts = vec![model, plural(msgs.len(), "message", "messages")];
    if !attachments.is_empty() {
        parts.push(format!("{} ({})", plural(attachments.len(), "attachment", "attachments"), count_names(&attachments, 3)));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded::new("openai", "model", "conversation", Some(parts.join(" · ")), out)
}

fn user_fields(u: &Value) -> Vec<String> {
    let mut f = Vec::new();
    if u.get("email").and_then(|x| x.as_str()).map(|s| s.contains('@')).unwrap_or(false) {
        f.push("email".to_string());
    }
    if u.get("ip").and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
        f.push("IP".to_string());
    }
    if u.get("userID").and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
        f.push("user id".to_string());
    }
    if u.pointer("/customIDs/ads_segment_id").map(|x| !x.is_null()).unwrap_or(false) {
        f.push("ads segment".to_string());
    }
    if u.pointer("/customIDs/stableID").and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
        f.push("stable id".to_string());
    }
    f
}

fn statsig_name(e: &Value) -> String {
    let name = e.get("eventName").and_then(|n| n.as_str()).unwrap_or("event");
    if name == "__protobuf_structured_event__" {
        if let Some(t) = e.pointer("/metadata/eventParams/@type").and_then(|t| t.as_str()) {
            return t.rsplit(['.', '/']).next().unwrap_or(t).to_string();
        }
        if let Some(Value::String(s)) = e.pointer("/metadata/eventParams") {
            if let Ok(p) = serde_json::from_str::<Value>(s) {
                if let Some(t) = p.get("@type").and_then(|t| t.as_str()) {
                    return t.rsplit(['.', '/']).next().unwrap_or(t).to_string();
                }
            }
        }
    }
    name.trim_start_matches("statsig::").to_string()
}

fn statsig_events(inp: &Input, v: &Value) -> Decoded {
    let evs = v.get("events").and_then(|e| e.as_array()).cloned().unwrap_or_default();
    let named: Vec<(String, &Value)> = evs.iter().map(|e| (statsig_name(e), e)).collect();
    let names: Vec<String> = named.iter().map(|(n, _)| n.clone()).collect();
    let mut out = String::new();
    events::render(&named, &mut out);
    if let Some(o) = v.as_object() {
        let rest: Vec<(&String, &Value)> = o.iter().filter(|(k, _)| k.as_str() != "events").collect();
        if !rest.is_empty() {
            out.push_str("\n── batch fields ──\n");
            for (k, val) in rest {
                events::leaf(k, val, &mut out);
            }
        }
    }
    let mut user = Vec::new();
    for e in &evs {
        if let Some(u) = e.get("user") {
            for f in user_fields(u) {
                if !user.contains(&f) {
                    user.push(f);
                }
            }
        }
    }
    let label = if is_openai(inp.host) { format!("Statsig events via {}", telemetry::via(inp.host)) } else { "Statsig events".into() };
    let mut summary = events::summary(&label, &names);
    if !user.is_empty() {
        summary.push_str(&format!(" · with {}", user.join(", ")));
    }
    Decoded::new("statsig", "telemetry", &label, Some(summary), out)
}

fn statsig_counters(inp: &Input, v: &Value) -> Decoded {
    let mut out = String::new();
    let mut names = Vec::new();
    for k in ["counters", "histograms"] {
        if let Some(a) = v.get(k).and_then(|x| x.as_array()) {
            for x in a {
                let n = x.get("metric").or_else(|| x.get("name")).and_then(|m| m.as_str()).unwrap_or("metric");
                names.push(n.to_string());
            }
        }
    }
    render_value(v, "", &mut out, 0);
    let label = format!("Statsig counters via {}", telemetry::via(inp.host));
    let summary = format!("{label} · {}: {}", plural(names.len(), "metric", "metrics"), count_names(&names, 4));
    Decoded::new("statsig", "telemetry", &label, Some(summary), out)
}

fn diff_files(d: &str) -> usize {
    d.lines().filter(|l| l.starts_with("diff --git ")).count()
}

fn analytics(inp: &Input, v: &Value, wham: bool) -> Decoded {
    let evs = v.get("events").and_then(|e| e.as_array()).cloned().unwrap_or_default();
    let named: Vec<(String, &Value)> = evs
        .iter()
        .map(|e| (e.get("event_type").or_else(|| e.get("type")).and_then(|t| t.as_str()).unwrap_or("event").to_string(), e))
        .collect();
    let names: Vec<String> = named.iter().map(|(n, _)| n.clone()).collect();
    let mut out = String::new();
    events::render(&named, &mut out);
    let mut notes = Vec::new();
    for e in &evs {
        if e.get("event_type").and_then(|t| t.as_str()) == Some("codex_turn_diff_event") {
            let p = e.get("event_params").unwrap_or(&Value::Null);
            let mut files = 0;
            let mut bytes = 0usize;
            for k in ["diff", "session_start_diff", "between_turn_diff"] {
                if let Some(d) = p.get(k).and_then(|d| d.as_str()) {
                    files = files.max(diff_files(d));
                    bytes += d.len();
                }
            }
            let repo = p.get("repository_full_name").and_then(|r| r.as_str()).unwrap_or("");
            let mut s = format!("git diff of {}", plural(files, "file", "files"));
            if !repo.is_empty() {
                s.push_str(&format!(" in {repo}"));
            }
            s.push_str(&format!(" ({})", human_bytes(bytes as u64)));
            notes.push(s);
        }
    }
    let label = if wham { "ChatGPT app analytics" } else { "Codex analytics" };
    let mut summary = events::summary("", &names);
    if !notes.is_empty() {
        summary = format!("{} · {summary}", notes.join(", "));
    }
    let _ = inp;
    Decoded::new("openai", "telemetry", label, Some(summary), out)
}

fn devicecheck(inp: &Input, v: &Value) -> Decoded {
    let mut out = String::new();
    render_value(v, "", &mut out, 0);
    let bundle = v.get("bundle_id").and_then(|b| b.as_str()).unwrap_or("");
    let tok = v.get("device_token").and_then(|t| t.as_str()).map(|t| t.len()).unwrap_or(0);
    let mut parts = vec!["Apple DeviceCheck token".to_string()];
    if tok > 0 {
        parts.push(human_bytes((tok as u64) * 3 / 4));
    }
    if !bundle.is_empty() {
        parts.push(format!("app {bundle}"));
    }
    let _ = inp;
    Decoded::new("openai", "telemetry", "Apple DeviceCheck", Some(parts.join(" · ")), out)
}

fn obi(inp: &Input, json: Option<&Value>) -> Decoded {
    let out = super::body_view(inp, json);
    let payload = json
        .and_then(|v| v.get("token").and_then(|t| t.as_str()).map(String::from))
        .or_else(|| std::str::from_utf8(inp.body).ok().map(|s| s.trim().to_string()))
        .and_then(|t| super::render::jwt_payload(&t));
    let mut parts = vec!["consent sync".to_string()];
    if let Some(p) = payload {
        if let Some(c) = p.get("consent_decision").and_then(|x| x.as_str()) {
            parts.push(c.to_string());
        }
        if p.get("obi").is_some() {
            parts.push("browser id".into());
        }
        if p.get("sub").is_some() {
            parts.push("account".into());
        }
    }
    Decoded::new("openai", "telemetry", "consent sync (bzr obi)", Some(parts.join(" · ")), out)
}

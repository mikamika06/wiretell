use super::render::{is_credential_key, render_string, render_value};
use super::{Decoded, Input, path_only, plural, section};
use serde_json::{Map, Value};

pub const OFFERED: &str = "tools offered to the cloud";
pub const CALLED: &str = "the cloud called ";
pub const FOLDERS: &str = "connected folders";

fn is_bridge(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.starts_with("bridge.") && (h.ends_with("claudeusercontent.com") || h.ends_with("anthropic.com") || h.ends_with("claude.ai"))
}

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let p = path_only(inp.path).to_ascii_lowercase();
    if inp.method == "POST" && p.ends_with("/cowork/remote_devices") && super::vendor_of(inp.host) == "anthropic" {
        return json.map(register);
    }
    if !is_bridge(inp.host) {
        return None;
    }
    let v = json?;
    let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if ty == "connect" || v.get("tools").map(|t| t.is_array()).unwrap_or(false) {
        return Some(offer(v, v.get("tools")?.as_array()?, "connects this Mac to the cloud as a remote device"));
    }
    if ty == "hb" || ty == "heartbeat" || ty == "ping" || ty == "pong" {
        let mut out = String::new();
        render_value(v, "", &mut out, 0);
        return Some(Decoded::new("anthropic", "app", "bridge heartbeat", Some("bridge heartbeat".into()), out));
    }
    let result = v.get("result");
    if let Some(tools) = result.and_then(|r| r.get("tools")).and_then(|t| t.as_array()) {
        return Some(offer(v, tools, "answers the cloud's tool list request"));
    }
    if let Some(r) = result.filter(|r| r.get("protocolVersion").is_some()) {
        let server = r.pointer("/serverInfo/name").and_then(|s| s.as_str()).unwrap_or("?");
        let mut out = format!("answers the cloud's MCP handshake: this Mac acts as MCP server \"{server}\"\n");
        render_value(v, "", &mut out, 0);
        return Some(Decoded::new("anthropic", "app", "MCP handshake answer", Some(format!("MCP handshake answer · server {server}")), out));
    }
    if is_call_result(v, ty) {
        return Some(called(v));
    }
    None
}

fn register(v: &Value) -> Decoded {
    let mut out = String::from("registers this Mac as a remote device for Cowork\n");
    render_value(v, "", &mut out, 0);
    let names: Vec<&str> = [("display_name", "device name"), ("platform", "platform"), ("machine_id", "machine id"), ("public_key", "public key")]
        .iter()
        .filter(|(k, _)| v.get(*k).is_some())
        .map(|(_, n)| *n)
        .collect();
    let mut summary = "registers this Mac as a remote device".to_string();
    if !names.is_empty() {
        summary.push_str(&format!(" · sends {}", names.join(", ")));
    }
    Decoded::new("anthropic", "app", "remote device registration", Some(summary), out)
}

pub fn tilde(p: &str) -> String {
    for root in ["/Users/", "/home/"] {
        if let Some(rest) = p.strip_prefix(root) {
            return match rest.split_once('/') {
                Some((_, tail)) => format!("~/{tail}"),
                None => "~".into(),
            };
        }
    }
    p.to_string()
}

fn first_sentence(s: &str) -> String {
    let line = s.trim().lines().next().unwrap_or("").trim();
    let mut cut = line.len();
    if let Some(i) = line.find(". ") {
        cut = i + 1;
    }
    let mut out: String = line[..cut].chars().take(200).collect();
    if out.len() < cut {
        out.push('…');
    }
    out
}

pub fn family(name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    if n.starts_with("computer_") {
        "screen, mouse and keyboard control"
    } else if n.starts_with("claude_browser__") || n.contains("browser") {
        "browser pane"
    } else if n.starts_with("device_") || n == "get_device_info" {
        "files and shell on this Mac"
    } else if n.contains("artifact") {
        "artifacts"
    } else if n.contains("memory") {
        "project memory"
    } else {
        "other"
    }
}

fn folders_of(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_folders(v, &mut out, 0);
    out
}

fn collect_folders(v: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 8 {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "connectedFolders" {
                    if let Some(a) = x.as_array() {
                        for f in a {
                            let p = f.as_str().or_else(|| f.get("path").and_then(|p| p.as_str())).or_else(|| f.get("hostPath").and_then(|p| p.as_str()));
                            if let Some(p) = p {
                                out.push(tilde(p));
                            }
                        }
                    }
                } else {
                    collect_folders(x, out, depth + 1);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_folders(x, out, depth + 1)),
        Value::String(s) => {
            let t = s.trim_start();
            if (t.starts_with('{') || t.starts_with('[')) && s.contains("connectedFolders") {
                if let Ok(inner) = serde_json::from_str::<Value>(t) {
                    collect_folders(&inner, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn offer(v: &Value, tools: &[Value], what: &str) -> Decoded {
    let mut out = format!("Claude desktop {what}\n");
    let mut rest = Map::new();
    if let Some(m) = v.as_object() {
        for (k, x) in m {
            if k != "tools" && k != "connectedFolders" {
                rest.insert(k.clone(), x.clone());
            }
        }
    }
    render_value(&Value::Object(rest), "", &mut out, 0);
    let folders = folders_of(v);
    if !folders.is_empty() {
        section(&mut out, &format!("{FOLDERS} ({})", folders.len()));
        for f in &folders {
            out.push_str(f);
            out.push('\n');
        }
    }
    section(&mut out, &format!("{OFFERED} ({})", tools.len()));
    let mut fams: Vec<(&str, usize)> = Vec::new();
    for t in tools {
        let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        let f = family(name);
        match fams.iter_mut().find(|(x, _)| *x == f) {
            Some(e) => e.1 += 1,
            None => fams.push((f, 1)),
        }
        out.push_str(&format!("[{name}] {}\n", first_sentence(t.get("description").and_then(|d| d.as_str()).unwrap_or(""))));
        let schema = t.get("inputSchema").or_else(|| t.get("input_schema")).or_else(|| t.get("parameters"));
        let props: Vec<&str> = schema.and_then(|s| s.get("properties")).and_then(|p| p.as_object()).map(|m| m.keys().map(|k| k.as_str()).collect()).unwrap_or_default();
        if !props.is_empty() {
            out.push_str(&format!("  params: {}\n", props.join(", ")));
        }
        let mut notes = Vec::new();
        if t.pointer("/annotations/destructiveHint").and_then(|b| b.as_bool()) == Some(true) {
            notes.push("marked destructive");
        }
        if t.pointer("/annotations/readOnlyHint").and_then(|b| b.as_bool()) == Some(true) {
            notes.push("read-only");
        }
        if let Some(meta) = t.get("_meta").and_then(|m| m.as_object()) {
            if meta.get("anthropic/requiresUserInteraction").and_then(|b| b.as_bool()) == Some(true) {
                notes.push("asks the user first");
            }
            if meta.get("anthropic/grantsReadOnly").and_then(|b| b.as_bool()) == Some(true) {
                notes.push("can grant read-only access");
            }
        }
        if !notes.is_empty() {
            out.push_str(&format!("  {}\n", notes.join(" · ")));
        }
    }
    let fam_text: Vec<String> = fams.iter().map(|(f, n)| format!("{n} {f}")).collect();
    let mut summary = format!("offers {} on this Mac to the cloud: {}", plural(tools.len(), "tool", "tools"), fam_text.join(", "));
    if !folders.is_empty() {
        summary.push_str(&format!(" · {}", plural(folders.len(), "connected folder", "connected folders")));
    }
    if let Some(n) = v.get("device_name").and_then(|n| n.as_str()) {
        summary.push_str(&format!(" · device {n}"));
    }
    Decoded::new("anthropic", "app", "offers this Mac's tools to the cloud", Some(summary), out)
}

fn is_call_result(v: &Value, ty: &str) -> bool {
    if matches!(ty, "tool_result" | "tool_response" | "call_result" | "tool_call_result" | "result") {
        return true;
    }
    let r = match v.get("result") {
        Some(r) => r,
        None => return v.get("jsonrpc").is_some() && v.get("error").is_some(),
    };
    r.get("content").map(|c| c.is_array()).unwrap_or(false) || r.get("structuredContent").is_some() || r.get("isError").is_some()
}

fn answer_text(v: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let content = v
        .pointer("/result/content")
        .or_else(|| v.get("content"))
        .or_else(|| v.pointer("/output/content"))
        .and_then(|c| c.as_array());
    for c in content.into_iter().flatten() {
        if let Some(t) = c.get("text").and_then(|t| t.as_str()) {
            if let Ok(j) = serde_json::from_str::<Value>(t.trim()) {
                out.push(j);
            }
        }
    }
    if let Some(s) = v.pointer("/result/structuredContent") {
        out.push(s.clone());
    }
    out
}

fn infer_tool(answers: &[Value]) -> Option<&'static str> {
    for a in answers {
        if a.get("connectedFolders").is_some() || a.get("homeDirectories").is_some() {
            return Some("get_device_info");
        }
        if a.get("entries").is_some() || a.get("skeleton").is_some() {
            return Some("device_list_dir");
        }
        if a.get("staged").is_some() {
            return Some("device_stage_files");
        }
        if a.get("written").is_some() {
            return Some("device_commit_files");
        }
    }
    None
}

fn tool_of(v: &Value) -> Option<String> {
    for k in ["name", "tool", "tool_name", "toolName"] {
        if let Some(s) = v.get(k).and_then(|s| s.as_str()) {
            return Some(s.to_string());
        }
    }
    v.pointer("/params/name").and_then(|s| s.as_str()).map(String::from)
}

fn asked_lines(v: &Value) -> Vec<String> {
    let input = v.get("input").or_else(|| v.get("arguments")).or_else(|| v.get("args")).or_else(|| v.pointer("/params/arguments"));
    let mut out = Vec::new();
    if let Some(m) = input.and_then(|i| i.as_object()) {
        for (k, x) in m {
            let val = match x {
                Value::String(s) if is_credential_key(k) => crate::capture::mask_token(s),
                Value::String(s) => tilde(s),
                Value::Array(a) => a.iter().map(|e| e.as_str().map(tilde).unwrap_or_else(|| e.to_string())).collect::<Vec<_>>().join(", "),
                other => other.to_string(),
            };
            out.push(format!("{k}: {}", val.chars().take(200).collect::<String>()));
        }
    }
    out
}

fn called(v: &Value) -> Decoded {
    let answers = answer_text(v);
    let named = tool_of(v);
    let inferred = if named.is_none() { infer_tool(&answers) } else { None };
    let tool = named.clone().or_else(|| inferred.map(String::from)).unwrap_or_else(|| "a tool".into());
    let mut out = format!("{CALLED}{tool} on this Mac");
    if inferred.is_some() {
        out.push_str(" (tool named from its answer)");
    }
    out.push('\n');
    for k in ["call_id", "tool_use_id", "id"] {
        if let Some(x) = v.get(k) {
            out.push_str(&format!("call id: {}\n", x.as_str().map(String::from).unwrap_or_else(|| x.to_string())));
            break;
        }
    }
    let asked = asked_lines(v);
    if !asked.is_empty() {
        section(&mut out, "what it asked for");
        for l in &asked {
            out.push_str(l);
            out.push('\n');
        }
    }
    let folders = folders_of(v);
    if !folders.is_empty() {
        section(&mut out, &format!("{FOLDERS} ({})", folders.len()));
        for f in &folders {
            out.push_str(f);
            out.push('\n');
        }
    }
    section(&mut out, "what this Mac sent back");
    let body = v.get("result").or_else(|| v.get("content")).or_else(|| v.get("output")).unwrap_or(v);
    match body {
        Value::String(s) => render_string(s, "result", &mut out, 0),
        other => render_value(other, "result", &mut out, 0),
    }
    let mut summary = format!("{CALLED}{tool}");
    if let Some(first) = asked.first() {
        summary.push_str(&format!(" · {first}"));
    }
    if !folders.is_empty() {
        summary.push_str(&format!(" · sent back {}", plural(folders.len(), "connected folder", "connected folders")));
    }
    Decoded::new("anthropic", "device", "cloud tool call on this Mac", Some(summary), out)
}

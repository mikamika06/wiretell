mod anthropic;
pub mod bridge;
mod cursor;
mod events;
mod google;
mod openai;
mod render;
mod sift;
mod telemetry;
#[cfg(test)]
mod tests;

pub use render::render_json;

use crate::capture::VIEW_CAP;
use serde_json::Value;

pub struct Input<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub content_type: Option<&'a str>,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Default)]
pub struct Decoded {
    pub vendor: String,
    pub kind: String,
    pub event: Option<String>,
    pub summary: Option<String>,
    pub view: String,
    own_query: bool,
}

impl Decoded {
    fn new(vendor: &str, kind: &str, event: &str, summary: Option<String>, view: String) -> Decoded {
        Decoded {
            vendor: vendor.to_string(),
            kind: kind.to_string(),
            event: if event.is_empty() { None } else { Some(event.to_string()) },
            summary,
            view,
            own_query: false,
        }
    }
}

pub struct Label {
    pub kind: &'static str,
    pub event: &'static str,
    pub vendor: Option<&'static str>,
}

fn lab(kind: &'static str, event: &'static str) -> Option<Label> {
    Some(Label { kind, event, vendor: None })
}

fn lab_v(kind: &'static str, event: &'static str, vendor: &'static str) -> Option<Label> {
    Some(Label { kind, event, vendor: Some(vendor) })
}

pub fn vendor_of(host: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    let ends = |s: &str| h == s || h.ends_with(&format!(".{s}"));
    if h == "s-cdn.anthropic.com" || ends("siftscience.com") || ends("sift.com") {
        "sift"
    } else if ends("anthropic.com") || ends("claude.ai") || ends("claude.com") || ends("claudeusercontent.com") {
        "anthropic"
    } else if ends("openai.com") || ends("chatgpt.com") || ends("oaiusercontent.com") || ends("oaistatic.com") || ends("openaiapi-site.azureedge.net") || ends("sora.com") {
        "openai"
    } else if ends("googleapis.com") || ends("google.com") || ends("gstatic.com") || ends("googleusercontent.com") || ends("app-measurement.com") || ends("gvt1.com") || ends("gvt2.com") || ends("doubleclick.net") || ends("google-analytics.com") || ends("googletagmanager.com") {
        "google"
    } else if ends("opencode.ai") || ends("models.dev") || ends("opencode.dev") {
        "opencode"
    } else if ends("github.com") || ends("githubusercontent.com") || ends("githubcopilot.com") {
        "github"
    } else if ends("datadoghq.com") || ends("datadoghq.eu") || ends("ddog-gov.com") || ends("browser-intake-datadoghq.com") {
        "datadog"
    } else if ends("sentry.io") || ends("ingest.sentry.io") {
        "sentry"
    } else if ends("statsig.com") || ends("statsigapi.net") || ends("featureassets.org") || ends("prodregistryv2.org") {
        "statsig"
    } else if ends("segment.io") || ends("segment.com") {
        "segment"
    } else if ends("amplitude.com") {
        "amplitude"
    } else if ends("mixpanel.com") {
        "mixpanel"
    } else if ends("posthog.com") {
        "posthog"
    } else if ends("growthbook.io") {
        "growthbook"
    } else if ends("intercom.io") || ends("intercomcdn.com") {
        "intercom"
    } else if ends("launchdarkly.com") {
        "launchdarkly"
    } else if ends("honeycomb.io") {
        "honeycomb"
    } else if ends("cursor.sh") || ends("cursor.com") || ends("cursorapi.com") || ends("cursor-cdn.com") || ends("cursorvm.com") {
        "cursor"
    } else if ends("openrouter.ai") {
        "openrouter"
    } else if ends("deepseek.com") {
        "deepseek"
    } else if ends("x.ai") {
        "xai"
    } else if ends("mistral.ai") {
        "mistral"
    } else if ends("groq.com") {
        "groq"
    } else if ends("together.xyz") || ends("together.ai") {
        "together"
    } else if ends("fireworks.ai") {
        "fireworks"
    } else if ends("moonshot.ai") || ends("moonshot.cn") {
        "moonshot"
    } else if ends("cloudflare.com") {
        "cloudflare"
    } else if ends("stripe.com") || ends("stripe.network") {
        "stripe"
    } else if ends("apple.com") || ends("icloud.com") {
        "apple"
    } else if ends("withpersona.com") {
        "persona"
    } else {
        "other"
    }
}

pub fn receiver_name(host: &str) -> String {
    let v = vendor_of(host);
    if v != "other" {
        return v.to_string();
    }
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 2 {
        format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        host.to_string()
    }
}

const TRACKERS: &[&str] = &["datadog", "sentry", "statsig", "segment", "amplitude", "mixpanel", "posthog", "honeycomb", "sift", "intercom", "launchdarkly"];

fn is_telemetry_path(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    let hits_host = [
        "datadoghq", "sentry.io", "statsig", "segment.io", "amplitude", "mixpanel", "posthog",
        "honeycomb", "app-measurement", "google-analytics", "firebaselogging", "crashlytics",
        "ab.chatgpt.com", "featureassets.org", "prodregistryv2.org", "intercom", "launchdarkly",
        "play.googleapis.com", "clientservices.googleapis.com", "browser-intake",
    ];
    if hits_host.iter().any(|x| h.contains(x)) {
        return true;
    }
    let hits_path = [
        "event_logging", "/log_event", "/rgstr", "/ces/", "/v1/traces", "/v1/logs", "/v1/metrics",
        "/telemetry", "/analytics", "/track", "/events", "/event", "/batch", "/collect", "/log?",
        "/log/", "/otlp", "/metrics", "/beacon", "/envelope", "/sift", "/ingest", "/landfill", "/rum",
    ];
    hits_path.iter().any(|x| p.contains(x))
}

fn is_auth_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    p.ends_with("/token") || p.contains("/oauth/token") || p.contains("/oauth2/") || p.contains("/auth/") || p.contains("/login") || p.ends_with("/session") || p.contains("/authorize") || p.contains("/refresh")
}

fn is_mcp(path: &str, body: &[u8]) -> bool {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    p.ends_with("/mcp") || p.contains("/mcp/") || p.ends_with("/sse") || (body.len() < 1_000_000 && body.windows(9).take(200).any(|w| w == b"\"jsonrpc\""))
}

fn is_config_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    p.contains("/eval/") || p.contains("/bootstrap") || p.contains("/initialize") || p.contains("feature") || p.contains("/flags") || p.contains("/settings") || p.contains("/experiments") || p.contains("/config")
}

fn is_update_path(host: &str, path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    p.contains("appcast") || p.contains("/update") || p.contains("releases") || p.ends_with(".zip") || p.ends_with(".dmg") || h.contains("downloads") || h.contains("update") || p.contains("claude-code-dist")
}

fn path_only(path: &str) -> &str {
    path.split('?').next().unwrap_or("")
}

fn query_of(path: &str) -> &str {
    path.split_once('?').map(|x| x.1).unwrap_or("")
}

fn parse_body(body: &[u8]) -> Option<Value> {
    if looks_json(body) {
        serde_json::from_slice(body).ok()
    } else {
        None
    }
}

pub fn decode(inp: &Input) -> Decoded {
    let json = parse_body(inp.body);
    let path = path_only(inp.path);
    let label = anthropic::label(inp.host, path)
        .or_else(|| openai::label(inp.host, path))
        .or_else(|| google::label(inp.host, path))
        .or_else(|| cursor::label(inp.host, path))
        .or_else(|| telemetry::label(inp.host, path))
        .or_else(|| misc_label(inp.host, path));
    let specific = sift::decode(inp)
        .or_else(|| cursor::decode(inp))
        .or_else(|| bridge::decode(inp, json.as_ref()))
        .or_else(|| anthropic::decode(inp, json.as_ref()))
        .or_else(|| openai::decode(inp, json.as_ref()))
        .or_else(|| google::decode(inp, json.as_ref()))
        .or_else(|| match &label {
            Some(l) if l.kind != "telemetry" => None,
            _ => telemetry::decode(inp, json.as_ref()),
        });
    let generic_used = specific.is_none();
    let mut d = specific.unwrap_or_else(|| generic(inp, json.as_ref()));
    if generic_used {
        if let Some(l) = label.as_ref().filter(|l| !l.event.is_empty()) {
            d.summary = Some(match d.summary.take() {
                Some(s) => format!("{} · {s}", l.event),
                None => l.event.to_string(),
            });
        }
    }
    if let Some(l) = &label {
        if d.kind.is_empty() {
            d.kind = l.kind.to_string();
        }
        if d.event.is_none() && !l.event.is_empty() {
            d.event = Some(l.event.to_string());
        }
        if d.vendor.is_empty() {
            if let Some(v) = l.vendor {
                d.vendor = v.to_string();
            }
        }
    }
    if d.vendor.is_empty() {
        d.vendor = vendor_of(inp.host).to_string();
    }
    if d.kind.is_empty() {
        d.kind = classify(inp);
    }
    if TRACKERS.contains(&d.vendor.as_str()) && matches!(d.kind.as_str(), "other" | "auth" | "model" | "app") {
        d.kind = "telemetry".into();
    }
    let query = query_of(inp.path);
    if !d.own_query && !query.is_empty() {
        section(&mut d.view, "query string");
        render::render_query(query, "", &mut d.view, 0);
        if d.summary.is_none() && inp.body.is_empty() && d.kind == "telemetry" {
            let n = render::query_pairs(query).len();
            d.summary = Some(format!("{n} field{} in the URL", if n == 1 { "" } else { "s" }));
        }
    }
    let hv = header_view(inp.headers);
    if !hv.is_empty() {
        section(&mut d.view, "headers that carry data");
        d.view.push_str(&hv);
    }
    if d.view.len() > VIEW_CAP {
        let mut cut = VIEW_CAP;
        while !d.view.is_char_boundary(cut) {
            cut -= 1;
        }
        d.view.truncate(cut);
        d.view.push_str("\n… (view truncated)\n");
    }
    d
}

fn misc_label(host: &str, path: &str) -> Option<Label> {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if (h == "github.com" || h.ends_with(".github.com")) && (p.ends_with("/info/refs") || p.ends_with("/git-upload-pack")) {
        return lab("update", "git fetch");
    }
    if h.starts_with("models.") && (h.ends_with("opencode.ai") || h.ends_with("models.dev")) {
        return lab("config", "model catalog");
    }
    if h.ends_with("opencode.ai") && (p.contains("/update") || p.ends_with("/cli.json")) {
        return lab("update", "update check");
    }
    if p.contains("/.well-known/oauth") || p.contains("/.well-known/openid") {
        if p.contains("mcp") || h.starts_with("mcp.") {
            return lab("mcp", "connector OAuth discovery");
        }
        return lab("auth", "OAuth discovery");
    }
    if h.ends_with("challenges.cloudflare.com") || p.contains("/cdn-cgi/challenge-platform") || p.contains("/turnstile/") {
        return lab_v("telemetry", "Cloudflare bot check (browser fingerprint)", "cloudflare");
    }
    if p.ends_with("/cdn-cgi/trace") {
        return lab("app", "network check (Cloudflare trace)");
    }
    if is_static_asset(&p) && !is_telemetry_path(host, &p) {
        return lab("app", if p.ends_with("favicon.ico") { "favicon" } else { "static asset" });
    }
    None
}

fn is_static_asset(p: &str) -> bool {
    const EXT: &[&str] = &[".ico", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".css", ".js", ".mjs", ".map", ".wasm"];
    let last = p.rsplit('/').next().unwrap_or("");
    EXT.iter().any(|e| last.ends_with(e))
}

fn mcp_summary(v: &Value) -> Option<(String, String)> {
    let first = match v {
        Value::Array(a) => a.first()?,
        other => other,
    };
    first.get("jsonrpc")?;
    let method = first.get("method").and_then(|m| m.as_str()).unwrap_or("response");
    let mut s = format!("MCP {method}");
    if let Some(n) = first.pointer("/params/name").and_then(|n| n.as_str()) {
        s.push_str(&format!(" {n}"));
    }
    if let Some(c) = first.pointer("/params/clientInfo/name").and_then(|n| n.as_str()) {
        s.push_str(&format!(" from {c}"));
    }
    Some((format!("mcp {method}"), s))
}

fn section(out: &mut String, title: &str) {
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
    }
    out.push_str(&format!("── {title} ──\n"));
}

const DATA_HEADERS: &[(&str, &str)] = &[
    ("x-codex-turn-metadata", ""),
    ("x-codex-installation-id", "installation id"),
    ("anthropic-device-id", "device id"),
    ("anthropic-client-", ""),
    ("x-opencode-project", "id of the repo's first commit"),
    ("x-opencode-", ""),
    ("x-gemini-api-privileged-user-id", "installation id, sent while usage statistics are on"),
    ("oai-device-id", "device id"),
    ("x-claude-code-session-id", ""),
    ("x-cursor-checksum", "timestamp + machine ids"),
    ("x-ghost-mode", "privacy mode"),
    ("x-cursor-", ""),
];

fn header_view(headers: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        let Some((_, note)) = DATA_HEADERS.iter().find(|(n, _)| if n.ends_with('-') { lk.starts_with(n) } else { lk == *n }) else {
            continue;
        };
        if ["key", "token", "secret", "auth", "cookie", "password", "signature"].iter().any(|x| lk.contains(x)) {
            continue;
        }
        let masked = crate::capture::mask_headers(&[(k.clone(), v.clone())]);
        if masked.first().map(|x| &x.1) != Some(v) {
            continue;
        }
        let name = if note.is_empty() { lk.clone() } else { format!("{lk} ({note})") };
        if lk == "x-cursor-checksum" {
            cursor::checksum_lines(&name, v, &mut out);
            continue;
        }
        let t = v.trim_start();
        if t.starts_with('{') || t.starts_with('[') {
            render::render_string(v, &name, &mut out, 0);
        } else {
            render::labeled_line(&mut out, &name, v);
        }
    }
    out
}

pub fn header<'a>(inp: &'a Input, name: &str) -> Option<&'a str> {
    inp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

pub fn classify(inp: &Input) -> String {
    if is_mcp(inp.path, inp.body) {
        "mcp".into()
    } else if is_telemetry_path(inp.host, inp.path) {
        "telemetry".into()
    } else if is_config_path(inp.path) {
        "config".into()
    } else if is_auth_path(inp.path) {
        "auth".into()
    } else if is_update_path(inp.host, inp.path) {
        "update".into()
    } else if inp.path.contains("/files") || inp.path.contains("/upload") {
        "files".into()
    } else {
        "other".into()
    }
}

pub fn looks_json(b: &[u8]) -> bool {
    let first = b.iter().find(|c| !c.is_ascii_whitespace());
    matches!(first, Some(b'{') | Some(b'['))
}

fn generic(inp: &Input, json: Option<&Value>) -> Decoded {
    let view = body_view(inp, json);
    let kb = human_bytes(inp.body.len() as u64);
    if let Some((event, s)) = json.and_then(mcp_summary) {
        return Decoded::new("", "", &event, Some(format!("{s} · {kb}")), view);
    }
    let summary = if inp.body.is_empty() {
        None
    } else {
        Some(format!("{} {}", content_label(inp, json), kb))
    };
    Decoded::new("", "", "", summary, view)
}

fn content_label(inp: &Input, json: Option<&Value>) -> &'static str {
    if json.is_some() {
        "JSON"
    } else if inp.content_type.map(|c| c.contains("form-urlencoded")).unwrap_or(false) {
        "form"
    } else if inp.content_type.map(|c| c.contains("multipart")).unwrap_or(false) {
        "multipart"
    } else if inp.content_type.map(|c| c.contains("protobuf") || c.contains("grpc")).unwrap_or(false) {
        "protobuf"
    } else if std::str::from_utf8(inp.body).is_ok() {
        "text"
    } else {
        "binary"
    }
}

pub fn body_view(inp: &Input, json: Option<&Value>) -> String {
    if inp.body.is_empty() {
        return String::new();
    }
    if let Some(v) = json {
        return render_json(v);
    }
    let ct = inp.content_type.unwrap_or("").to_ascii_lowercase();
    if ct.contains("multipart/") {
        if let Some(v) = render::multipart(inp.body, &ct) {
            return v;
        }
    }
    if let Ok(s) = std::str::from_utf8(inp.body) {
        if ct.contains("form-urlencoded") {
            return render::form(s);
        }
        if let Some(v) = render::ndjson(s) {
            return v;
        }
        if render::jwt_payload(s).is_some() {
            let mut out = String::new();
            render::render_string(s.trim(), "body", &mut out, 0);
            return out;
        }
        return s.to_string();
    }
    render::binary_strings(inp.body, &ct)
}

pub fn human_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / 1024.0 / 1024.0)
    }
}

pub fn count_names(names: &[String], max: usize) -> String {
    let mut order: Vec<(String, usize)> = Vec::new();
    for n in names {
        if let Some(e) = order.iter_mut().find(|(k, _)| k == n) {
            e.1 += 1;
        } else {
            order.push((n.clone(), 1));
        }
    }
    order.sort_by(|a, b| b.1.cmp(&a.1));
    let total = order.len();
    let mut parts: Vec<String> = order
        .into_iter()
        .take(max)
        .map(|(k, c)| if c > 1 { format!("{k} ×{c}") } else { k })
        .collect();
    if total > max {
        parts.push(format!("+{} more", total - max));
    }
    parts.join(", ")
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn folder_name(p: &str) -> String {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p).to_string()
}

pub fn context_notes<'a>(texts: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    let mut instr: Vec<String> = Vec::new();
    let mut outside = 0usize;
    let mut skills = 0usize;
    let mut listing: Option<usize> = None;
    let push = |notes: &mut Vec<String>, s: &str| {
        if !notes.iter().any(|n| n == s) {
            notes.push(s.to_string());
        }
    };
    let mut cwd: Option<String> = None;
    let all: Vec<&str> = texts.collect();
    for t in &all {
        for l in t.lines() {
            let l = l.trim();
            if let Some(i) = l.find("orking directory:") {
                let rest = l[i + "orking directory:".len()..].trim();
                if cwd.is_none() && rest.starts_with('/') {
                    cwd = Some(rest.to_string());
                }
            }
            if let Some(rest) = l.strip_prefix("<cwd>") {
                if cwd.is_none() {
                    cwd = Some(rest.trim_end_matches("</cwd>").trim().to_string());
                }
            }
        }
    }
    for t in &all {
        if t.contains("# gitStatus") || (t.contains("Current branch:") && t.contains("Status:")) {
            push(&mut notes, "git status");
        }
        if t.contains("# userEmail") || t.contains("user's email address is") {
            push(&mut notes, "email");
        }
        if t.contains("# AGENTS.md instructions") {
            push(&mut notes, "AGENTS.md");
        }
        if t.contains("<environment_context>") || t.contains("<env>") || t.contains("Primary working directory:") {
            push(&mut notes, "cwd");
        }
        if t.contains("<skills_instructions>") || t.contains("The following skills are available") {
            push(&mut notes, "skills list");
        }
        if t.contains("<session_context>") && t.contains("Directory Structure") {
            let n = t.lines().filter(|l| l.contains("├───") || l.contains("└───")).count();
            listing = Some(listing.unwrap_or(0).max(n));
        }
        if t.contains("<available_skills>") {
            skills += t.matches("<skill>").count();
        }
        for l in t.lines() {
            let l = l.trim();
            let p = l
                .strip_prefix("Instructions from: ")
                .or_else(|| l.strip_prefix("Contents of ").map(|r| r.split(" (").next().unwrap_or(r).trim_end_matches(':')));
            if let Some(p) = p {
                let p = p.trim().to_string();
                if (p.starts_with('/') || p.starts_with('~')) && !instr.contains(&p) {
                    if let Some(c) = &cwd {
                        if !p.starts_with(c.as_str()) {
                            outside += 1;
                        }
                    }
                    instr.push(p);
                }
            }
        }
    }
    if let Some(n) = listing {
        notes.insert(0, format!("directory listing ({n} entries)"));
    }
    if !instr.is_empty() {
        let mut s = plural(instr.len(), "instruction file", "instruction files");
        if outside > 0 {
            s.push_str(&format!(" ({outside} from outside the project)"));
        }
        notes.push(s);
    }
    if skills > 0 {
        notes.retain(|n| n != "skills list");
        notes.push(plural(skills, "skill", "skills"));
    }
    if let Some(c) = cwd {
        if let Some(i) = notes.iter().position(|n| n == "cwd") {
            notes[i] = format!("cwd {}", folder_name(&c));
        }
    }
    notes
}

pub fn render_tool_defs(tools: &[&Value], out: &mut String) {
    if tools.is_empty() {
        return;
    }
    section(out, &format!("tool definitions ({})", tools.len()));
    for t in tools {
        let f = t.get("function").unwrap_or(t);
        let def = f.get("definition").unwrap_or(f);
        let name = def.get("name").and_then(|n| n.as_str()).or_else(|| def.get("type").and_then(|n| n.as_str())).unwrap_or("?");
        out.push_str(&format!("[{name}]\n"));
        if let Some(d) = def.get("description").and_then(|d| d.as_str()) {
            out.push_str(d);
            if !d.ends_with('\n') {
                out.push('\n');
            }
        }
        for k in ["input_schema", "parameters", "parametersJsonSchema", "tools"] {
            if let Some(s) = def.get(k) {
                render::render_value(s, k, out, 1);
            }
        }
    }
}

pub fn tool_name(t: &Value) -> String {
    let f = t.get("function").unwrap_or(t);
    let def = f.get("definition").unwrap_or(f);
    def.get("name").and_then(|n| n.as_str()).or_else(|| def.get("type").and_then(|n| n.as_str())).unwrap_or("?").to_string()
}

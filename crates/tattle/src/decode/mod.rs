mod anthropic;
mod google;
mod openai;
mod render;
mod telemetry;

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
}

pub fn vendor_of(host: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    let ends = |s: &str| h == s || h.ends_with(&format!(".{s}"));
    if ends("anthropic.com") || ends("claude.ai") || ends("claude.com") || ends("claudeusercontent.com") {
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
    } else if ends("cursor.sh") || ends("cursor.com") || ends("cursorapi.com") {
        "cursor"
    } else if ends("openrouter.ai") {
        "openrouter"
    } else {
        "other"
    }
}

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
        "/log/", "/otlp", "/metrics", "/beacon", "/envelope", "/sift", "/ingest",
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

pub fn decode(inp: &Input) -> Decoded {
    let vendor = vendor_of(inp.host).to_string();
    let json: Option<Value> = if looks_json(inp.body) {
        serde_json::from_slice(inp.body).ok()
    } else {
        None
    };
    let mut d = anthropic::decode(inp, json.as_ref())
        .or_else(|| openai::decode(inp, json.as_ref()))
        .or_else(|| google::decode(inp, json.as_ref()))
        .or_else(|| telemetry::decode(inp, json.as_ref()))
        .unwrap_or_else(|| generic(inp, json.as_ref()));
    if d.vendor.is_empty() {
        d.vendor = vendor;
    }
    if d.kind.is_empty() {
        d.kind = classify(inp);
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
    let summary = if inp.body.is_empty() {
        None
    } else {
        Some(format!("{} {}", content_label(inp, json), kb))
    };
    Decoded {
        vendor: String::new(),
        kind: String::new(),
        event: None,
        summary,
        view,
    }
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

use super::render::{ndjson_values, render_value};
use super::{Decoded, Input, Label, events, is_telemetry_path, lab, path_only, query_of, vendor_of};
use serde_json::{Map, Value};

pub fn label(host: &str, path: &str) -> Option<Label> {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h.contains("datadoghq") || h.contains("browser-intake") {
        if p.contains("/rum") {
            return lab("telemetry", "Datadog RUM");
        }
        return lab("telemetry", "Datadog logs");
    }
    if h.contains("sentry.io") {
        return lab("telemetry", "Sentry");
    }
    if h.ends_with("statsigapi.net") || h.ends_with("featureassets.org") || h.ends_with("prodregistryv2.org") || h.ends_with("statsig.com") {
        if p.contains("/initialize") || p.contains("/download_config_specs") || p.contains("/get_id_lists") {
            return lab("config", "Statsig initialize");
        }
        if p.contains("sdk_exception") {
            return lab("telemetry", "Statsig SDK error report");
        }
        return lab("telemetry", "Statsig events");
    }
    if h.ends_with("segment.io") || h.ends_with("segment.com") {
        return lab("telemetry", "Segment events");
    }
    if h.ends_with("amplitude.com") {
        return lab("telemetry", "Amplitude events");
    }
    if h.ends_with("mixpanel.com") {
        return lab("telemetry", "Mixpanel events");
    }
    if h.ends_with("posthog.com") {
        return lab("telemetry", "PostHog events");
    }
    if h.contains("appattest.apple.com") || h.ends_with("devicecheck.apple.com") {
        return lab("telemetry", "Apple App Attest");
    }
    if h == "inquiry.withpersona.com" {
        return lab("other", "ID verification (Persona)");
    }
    if h == "cloudflare-dns.com" || p.contains("/dns-query") {
        return lab("other", "DNS over HTTPS");
    }
    None
}

fn event_name(e: &Value) -> Option<String> {
    for k in ["event_name", "eventName", "event_type", "event", "name", "message", "type"] {
        if let Some(s) = e.get(k).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return Some(short(s, 60));
            }
        }
    }
    None
}

pub fn short(s: &str, n: usize) -> String {
    let first = s.lines().next().unwrap_or("");
    if first.chars().count() > n || first.len() < s.len() {
        let t: String = first.chars().take(n).collect();
        format!("{t}…")
    } else {
        first.to_string()
    }
}

fn events_array(v: &Value) -> Option<(Option<&'static str>, Vec<Value>)> {
    if let Some(a) = v.as_array() {
        return Some((None, a.clone()));
    }
    for k in ["events", "batch", "logs", "data", "entries", "records", "items"] {
        if let Some(a) = v.get(k).and_then(|x| x.as_array()) {
            return Some((Some(k), a.clone()));
        }
    }
    None
}

pub fn via(host: &str) -> String {
    host.trim_start_matches("www.").to_string()
}

pub fn is_datadog(inp: &Input) -> bool {
    let h = inp.host.to_ascii_lowercase();
    let q = query_of(inp.path);
    h.contains("datadoghq") || h.contains("browser-intake") || q.contains("ddforward=") || q.starts_with("ddsource=") || q.contains("&ddsource=")
}

fn ddforward_target(inp: &Input) -> String {
    let q = query_of(inp.path);
    for (k, v) in super::render::query_pairs(q) {
        if k == "ddforward" {
            return v.split('?').next().unwrap_or("").to_string();
        }
    }
    path_only(inp.path).to_string()
}

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    if is_datadog(inp) {
        let target = ddforward_target(inp);
        if target.contains("/rum") {
            return rum(inp, json);
        }
        return datadog(inp, json);
    }
    let p = path_only(inp.path).to_ascii_lowercase();
    if p.ends_with("/api/v2/rum") {
        return rum(inp, json);
    }
    let text = std::str::from_utf8(inp.body).ok();
    if inp.host.contains("sentry") || p.contains("/envelope") || p.contains("/landfill") {
        if let Some(s) = text {
            let vendor = if vendor_of(inp.host) == "sentry" { None } else { Some(via(inp.host)) };
            return Some(sentry(s, vendor.as_deref()));
        }
    }
    if !is_telemetry_path(inp.host, inp.path) {
        return None;
    }
    let vendor = vendor_of(inp.host).to_string();
    let owned;
    let v = match json {
        Some(v) => v,
        None => {
            let vals = ndjson_values(text?)?;
            owned = Value::Array(vals);
            &owned
        }
    };
    if v.get("resourceSpans").is_some() || v.get("resourceLogs").is_some() || v.get("resourceMetrics").is_some() {
        return Some(otlp(v, &vendor, "otlp"));
    }
    let mut out = String::new();
    let mut names = Vec::new();
    match events_array(v) {
        Some((key, evs)) if !evs.is_empty() => {
            let named: Vec<(String, &Value)> = evs.iter().map(|e| (event_name(e).unwrap_or_else(|| "event".into()), e)).collect();
            names = named.iter().map(|(n, _)| n.clone()).collect();
            events::render(&named, &mut out);
            if let (Some(k), Some(o)) = (key, v.as_object()) {
                let rest: Vec<(&String, &Value)> = o.iter().filter(|(kk, _)| kk.as_str() != k).collect();
                if !rest.is_empty() {
                    out.push_str("\n── batch fields ──\n");
                    for (kk, val) in rest {
                        events::leaf(kk, val, &mut out);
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
    let named_label = label(inp.host, path_only(inp.path)).map(|l| l.event.to_string());
    let head = named_label.clone().unwrap_or_default();
    let summary = if names.is_empty() { None } else { Some(events::summary(&head, &names)) };
    let event = named_label.unwrap_or_else(|| short_event_label(inp));
    Some(Decoded::new(&vendor, "telemetry", &event, summary, out))
}

fn short_event_label(inp: &Input) -> String {
    let p = path_only(inp.path);
    let last = p.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let h = inp.host.split('.').next().unwrap_or(inp.host);
    if last.is_empty() { h.to_string() } else { format!("{h} {last}") }
}

fn split_tags(s: &str) -> Option<Value> {
    if !s.contains(':') || s.contains('\n') {
        return None;
    }
    let mut m = Map::new();
    for part in s.split(',') {
        let (k, v) = part.split_once(':')?;
        let key = if m.contains_key(k) { format!("{k}#{}", m.len()) } else { k.to_string() };
        m.insert(key, Value::String(v.to_string()));
    }
    Some(Value::Object(m))
}

fn with_tags(e: &Value) -> Value {
    let mut e = e.clone();
    if let Some(o) = e.as_object_mut() {
        if let Some(t) = o.get("ddtags").and_then(|t| t.as_str()).and_then(split_tags) {
            o.insert("ddtags".into(), t);
        }
    }
    e
}

fn datadog_name(e: &Value) -> String {
    if let Some(ev) = e.pointer("/ddtags/event").and_then(|x| x.as_str()) {
        return short(ev, 60);
    }
    for k in ["message", "event", "evt", "name"] {
        if let Some(s) = e.get(k).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return short(s, 60);
            }
        }
    }
    e.pointer("/logger/name").and_then(|x| x.as_str()).map(|s| short(s, 60)).unwrap_or_else(|| "log".into())
}

fn values_of(inp: &Input, json: Option<&Value>) -> Vec<Value> {
    match json {
        Some(Value::Array(a)) => a.clone(),
        Some(v) if v.get("events").and_then(|e| e.as_array()).is_some() => v["events"].as_array().cloned().unwrap_or_default(),
        Some(v) => vec![v.clone()],
        None => std::str::from_utf8(inp.body).ok().and_then(ndjson_values).unwrap_or_default(),
    }
}

fn receiver_note(inp: &Input, vendor: &str) -> String {
    if vendor_of(inp.host) == vendor { String::new() } else { format!(" via {}", via(inp.host)) }
}

pub fn datadog(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let vals = values_of(inp, json);
    if vals.is_empty() && !inp.body.is_empty() {
        return None;
    }
    let vals: Vec<Value> = vals.iter().map(with_tags).collect();
    let named: Vec<(String, &Value)> = vals.iter().map(|e| (datadog_name(e), e)).collect();
    let names: Vec<String> = named.iter().map(|(n, _)| n.clone()).collect();
    let mut out = String::new();
    events::render(&named, &mut out);
    let label = format!("Datadog logs{}", receiver_note(inp, "datadog"));
    Some(Decoded::new("datadog", "telemetry", &label, Some(events::summary(&label, &names)), out))
}

fn rum_name(e: &Value) -> String {
    let ty = e.get("type").and_then(|t| t.as_str()).unwrap_or("rum");
    let detail = match ty {
        "view" => e.pointer("/view/url").and_then(|x| x.as_str()).map(|u| {
            let p = u.split("://").nth(1).unwrap_or(u);
            p.split_once('/').map(|x| format!("/{}", x.1)).unwrap_or_default()
        }),
        "action" => e.pointer("/action/target/name").or_else(|| e.pointer("/action/type")).and_then(|x| x.as_str()).map(String::from),
        "error" => e.pointer("/error/message").and_then(|x| x.as_str()).map(String::from),
        "resource" => e.pointer("/resource/url").and_then(|x| x.as_str()).map(String::from),
        _ => None,
    };
    match detail {
        Some(d) if !d.is_empty() => format!("{ty} {}", short(&d, 50)),
        _ => ty.to_string(),
    }
}

pub fn rum(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    let vals = values_of(inp, json);
    if vals.is_empty() && !inp.body.is_empty() {
        return None;
    }
    let named: Vec<(String, &Value)> = vals.iter().map(|e| (rum_name(e), e)).collect();
    let names: Vec<String> = named.iter().map(|(n, _)| n.clone()).collect();
    let mut out = String::new();
    events::render(&named, &mut out);
    let label = format!("Datadog RUM{}", receiver_note(inp, "datadog"));
    Some(Decoded::new("datadog", "telemetry", &label, Some(events::summary(&label, &names)), out))
}

pub fn otlp(v: &Value, vendor: &str, label: &str) -> Decoded {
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
    let head = if label == "otlp" { String::new() } else { format!("{label} · ") };
    Decoded::new(vendor, "telemetry", label, Some(format!("{head}{}: {}", super::plural(names.len(), "item", "items"), super::count_names(&names, 4))), out)
}

pub fn sentry(s: &str, via_host: Option<&str>) -> Decoded {
    let mut out = String::new();
    let mut names = Vec::new();
    let mut expect_payload: Option<String> = None;
    for (i, line) in s.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(v) => {
                if i == 0 && (v.get("dsn").is_some() || v.get("sent_at").is_some() || v.get("event_id").is_some()) && v.get("exception").is_none() {
                    out.push_str("── envelope header ──\n");
                    render_value(&v, "", &mut out, 0);
                    continue;
                }
                if expect_payload.is_none() {
                    if let Some(t) = v.get("type").and_then(|t| t.as_str()) {
                        if v.as_object().map(|o| o.len() <= 6).unwrap_or(false) {
                            expect_payload = Some(t.to_string());
                            continue;
                        }
                    }
                }
                let ty = expect_payload.take().unwrap_or_else(|| "item".into());
                let detail = v
                    .pointer("/exception/values/0/value")
                    .or_else(|| v.pointer("/exception/values/0/type"))
                    .or_else(|| v.get("message"))
                    .or_else(|| v.pointer("/logentry/message"))
                    .or_else(|| v.get("transaction"))
                    .and_then(|x| x.as_str());
                let name = match detail {
                    Some(d) => format!("{ty}: {}", short(d, 50)),
                    None => ty,
                };
                out.push_str(&format!("\n── {name} ──\n"));
                render_value(&v, "", &mut out, 0);
                names.push(name);
            }
            Err(_) => {
                let ty = expect_payload.take().unwrap_or_else(|| "raw".into());
                out.push_str(&format!("\n── {ty} ──\n"));
                out.push_str(line);
                out.push('\n');
                names.push(ty);
            }
        }
    }
    let label = match via_host {
        Some(h) => format!("Sentry errors via {h}"),
        None => "Sentry envelope".to_string(),
    };
    Decoded::new("sentry", "telemetry", &label, Some(format!("{label} · {}", super::count_names(&names, 3))), out)
}

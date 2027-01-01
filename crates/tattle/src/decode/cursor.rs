use super::render::{binary_strings, labeled_line};
use super::{Decoded, Input, Label, human_bytes, lab, path_only, plural};
use base64::Engine;
use std::io::Read;

fn is_cursor(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.ends_with("cursor.sh") || h.ends_with("cursor.com") || h.ends_with("cursorapi.com") || h.ends_with("cursor-cdn.com") || h.ends_with("cursorvm.com")
}

fn method_of(path: &str) -> (&str, &str) {
    let p = path_only(path).trim_start_matches('/');
    let mut it = p.rsplitn(2, '/');
    let m = it.next().unwrap_or("");
    let svc = it.next().unwrap_or("");
    (svc, m)
}

pub fn label(host: &str, path: &str) -> Option<Label> {
    if !is_cursor(host) {
        return None;
    }
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h.starts_with("metrics.") {
        return lab("telemetry", "Cursor metrics");
    }
    if h.contains("authenticat") || p.contains("/oauth/token") {
        return lab("auth", "Cursor sign-in");
    }
    if h.starts_with("repo42.") {
        return lab("files", "codebase index upload");
    }
    if h.ends_with("cursorapi.com") || h.ends_with("cursor-cdn.com") || h.starts_with("downloads.") || p.contains("/update") {
        return lab("update", "Cursor update or marketplace");
    }
    if p.contains("aiserver.v1.") {
        let (_, m) = method_of(&p);
        if m.contains("chat") || m.contains("streamunified") || m.contains("compose") || m.contains("agent") || m.contains("streamcpp") || m.contains("cpp") || m.contains("edit") {
            return lab("model", "Cursor model call");
        }
        if m.contains("availablemodels") || m.contains("serverconfig") || m.contains("config") || m.contains("experiment") || m.contains("feature") {
            return lab("config", "Cursor config");
        }
        if m.contains("report") || m.contains("telemetry") || m.contains("analytics") || m.contains("log") || m.contains("metric") || m.contains("track") {
            return lab("telemetry", "Cursor telemetry");
        }
        if m.contains("embed") || m.contains("index") || m.contains("repository") || m.contains("upload") {
            return lab("files", "Cursor codebase index");
        }
        return lab("other", "Cursor RPC");
    }
    None
}

fn frames(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 <= body.len() {
        let flags = body[i];
        let len = u32::from_be_bytes([body[i + 1], body[i + 2], body[i + 3], body[i + 4]]) as usize;
        if flags & !0x03 != 0 || i + 5 + len > body.len() {
            return None;
        }
        let msg = &body[i + 5..i + 5 + len];
        if flags & 0x01 != 0 {
            let mut d = Vec::new();
            flate2::read::MultiGzDecoder::new(msg).take(16 * 1024 * 1024).read_to_end(&mut d).ok()?;
            out.push(d);
        } else {
            out.push(msg.to_vec());
        }
        i += 5 + len;
    }
    if i == body.len() && !out.is_empty() { Some(out) } else { None }
}

pub fn decode(inp: &Input) -> Option<Decoded> {
    if !is_cursor(inp.host) || inp.body.is_empty() {
        return None;
    }
    let ct = inp.content_type.unwrap_or("").to_ascii_lowercase();
    if !(ct.contains("proto") || ct.contains("grpc") || ct.contains("connect")) {
        return None;
    }
    let (_, m) = method_of(inp.path);
    let mut view = String::new();
    let (n, parts) = match frames(inp.body) {
        Some(fs) => {
            for (i, f) in fs.iter().enumerate() {
                view.push_str(&format!("── message {i} ({}) ──\n", human_bytes(f.len() as u64)));
                view.push_str(&binary_strings(f, "protobuf"));
            }
            let n = fs.len();
            (n, fs)
        }
        None => {
            view.push_str(&binary_strings(inp.body, "protobuf"));
            (1, vec![inp.body.to_vec()])
        }
    };
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let label = label(inp.host, inp.path);
    let kind = label.as_ref().map(|l| l.kind).unwrap_or("other");
    let event = if m.is_empty() { "Cursor RPC".to_string() } else { m.to_string() };
    let summary = format!("{event} · {} · {}", plural(n, "message", "messages"), human_bytes(total as u64));
    Some(Decoded::new("cursor", kind, &event, Some(summary), view))
}

fn hex_run(s: &str, from: usize) -> Option<(usize, &str)> {
    let b = s.as_bytes();
    let mut i = from;
    while i + 64 <= b.len() {
        if b[i..i + 64].iter().all(|c| c.is_ascii_hexdigit()) {
            return Some((i, &s[i..i + 64]));
        }
        i += 1;
    }
    None
}

pub fn checksum_time(prefix: &str) -> Option<String> {
    let raw = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(prefix.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(prefix.trim_end_matches('=')))
        .ok()?;
    if raw.len() != 6 {
        return None;
    }
    let mut key: u8 = 165;
    let mut orig = [0u8; 6];
    for (r, enc) in raw.iter().enumerate() {
        orig[r] = enc.wrapping_sub(r as u8) ^ key;
        key = *enc;
    }
    let mut ts: u64 = 0;
    for b in orig {
        ts = (ts << 8) | b as u64;
    }
    let ms = ts.checked_mul(1_000_000)?;
    let d = chrono::DateTime::from_timestamp_millis(ms as i64)?;
    Some(d.format("%Y-%m-%d %H:%M UTC").to_string())
}

pub fn checksum_lines(name: &str, v: &str, out: &mut String) {
    labeled_line(out, name, v);
    let Some((i, machine)) = hex_run(v, 0) else { return };
    if i > 0 {
        if let Some(t) = checksum_time(&v[..i]) {
            labeled_line(out, &format!("{name}.timestamp (decoded)"), &t);
        }
    }
    labeled_line(out, &format!("{name}.machineId"), machine);
    let rest = &v[i + 64..];
    if let Some(r) = rest.strip_prefix('/') {
        if let Some((0, mac)) = hex_run(r, 0) {
            labeled_line(out, &format!("{name}.macMachineId"), mac);
        }
    }
}

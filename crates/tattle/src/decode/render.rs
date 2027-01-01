use base64::Engine;
use serde_json::Value;

pub fn render_json(v: &Value) -> String {
    let mut out = String::new();
    render_value(v, "", &mut out, 0);
    out
}

pub fn render_value(v: &Value, path: &str, out: &mut String, depth: usize) {
    if depth > 64 {
        out.push_str(path);
        out.push_str(": …\n");
        return;
    }
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                line(out, path, "{}");
            }
            for (k, val) in m {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                render_value(val, &p, out, depth + 1);
            }
        }
        Value::Array(a) => {
            if a.is_empty() {
                line(out, path, "[]");
            }
            for (i, val) in a.iter().enumerate() {
                render_value(val, &format!("{path}[{i}]"), out, depth + 1);
            }
        }
        Value::String(s) => render_string(s, path, out, depth),
        Value::Null => line(out, path, "null"),
        Value::Bool(b) => line(out, path, if *b { "true" } else { "false" }),
        Value::Number(n) => line(out, path, &n.to_string()),
    }
}

fn line(out: &mut String, path: &str, val: &str) {
    if path.is_empty() {
        out.push_str(val);
    } else {
        out.push_str(path);
        out.push_str(": ");
        out.push_str(val);
    }
    out.push('\n');
}

pub fn render_string(s: &str, path: &str, out: &mut String, depth: usize) {
    let t = s.trim_start();
    if (t.starts_with('{') || t.starts_with('[')) && t.len() > 1 {
        if let Ok(inner) = serde_json::from_str::<Value>(t) {
            if inner.is_object() || inner.is_array() {
                render_value(&inner, &format!("{path}⟨json⟩"), out, depth + 1);
                return;
            }
        }
    }
    if let Some(inner) = base64_json(s) {
        render_value(&inner, &format!("{path}⟨base64⟩"), out, depth + 1);
        return;
    }
    if let Some(payload) = jwt_payload(s) {
        line(out, path, s);
        render_value(&payload, &format!("{path}⟨jwt payload⟩"), out, depth + 1);
        return;
    }
    if s.contains('\n') || s.len() > 160 {
        if !path.is_empty() {
            out.push_str(path);
            out.push_str(":\n");
        }
        out.push_str(s);
        if !s.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    } else {
        line(out, path, s);
    }
}

pub fn base64_json(s: &str) -> Option<Value> {
    if s.len() < 16 || s.len() > 4 * 1024 * 1024 {
        return None;
    }
    if !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=' || c == b'-' || c == b'_') {
        return None;
    }
    let trimmed = s.trim_end_matches('=');
    let dec = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .ok()?;
    let first = dec.iter().find(|c| !c.is_ascii_whitespace())?;
    if *first != b'{' && *first != b'[' {
        return None;
    }
    let v: Value = serde_json::from_slice(&dec).ok()?;
    if v.is_object() || v.is_array() { Some(v) } else { None }
}

pub fn jwt_payload(s: &str) -> Option<Value> {
    let t = s.trim();
    if !t.starts_with("eyJ") || t.len() > 256 * 1024 {
        return None;
    }
    let parts: Vec<&str> = t.split('.').collect();
    if parts.len() != 3 || !parts[1].starts_with("eyJ") {
        return None;
    }
    let ok = |x: &str| x.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'=');
    if !parts.iter().all(|p| ok(p)) {
        return None;
    }
    let dec = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1].trim_end_matches('=')).ok()?;
    let v: Value = serde_json::from_slice(&dec).ok()?;
    if v.is_object() { Some(v) } else { None }
}

const CREDENTIAL_KEYS: &[&str] = &[
    "key", "api_key", "apikey", "api-key", "dd-api-key", "sentry_key", "access_token", "token", "id_token", "refresh_token",
    "sig", "signature", "client_secret", "password", "secret", "verify", "code", "auth", "x-goog-api-key", "statsig-api-key",
];

pub fn is_credential_key(k: &str) -> bool {
    let l = k.to_ascii_lowercase();
    CREDENTIAL_KEYS.contains(&l.as_str())
}

pub fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

pub fn render_query(q: &str, prefix: &str, out: &mut String, depth: usize) {
    for (k, v) in query_pairs(q) {
        let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
        if is_credential_key(&k) && !v.is_empty() {
            line(out, &p, &crate::capture::mask_token(&v));
            continue;
        }
        if depth < 3 && (v.starts_with('/') || v.starts_with("http")) {
            if let Some((base, inner)) = v.split_once('?') {
                line(out, &p, base);
                render_query(inner, &p, out, depth + 1);
                continue;
            }
        }
        render_string(&v, &p, out, depth + 1);
    }
}

pub fn labeled_line(out: &mut String, path: &str, val: &str) {
    line(out, path, val);
}

pub fn form(s: &str) -> String {
    let mut out = String::new();
    for kv in s.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let k = url_decode(k);
        let v = url_decode(v);
        render_string(&v, &k, &mut out, 0);
    }
    out
}

pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn ndjson(s: &str) -> Option<String> {
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 2 {
        return None;
    }
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        let v: Value = serde_json::from_str(l).ok()?;
        render_value(&v, &format!("[{i}]"), &mut out, 0);
    }
    Some(out)
}

pub fn ndjson_values(s: &str) -> Option<Vec<Value>> {
    let mut out = Vec::new();
    for l in s.lines() {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(l).ok()?;
        out.push(v);
    }
    if out.is_empty() { None } else { Some(out) }
}

pub fn multipart(body: &[u8], ct: &str) -> Option<String> {
    let boundary = ct.split(';').find_map(|p| {
        let p = p.trim();
        p.strip_prefix("boundary=").map(|b| b.trim_matches('"').to_string())
    })?;
    let delim = format!("--{boundary}");
    let text = String::from_utf8_lossy(body);
    let mut out = String::new();
    for part in text.split(delim.as_str()) {
        let part = part.trim_start_matches("\r\n");
        if part.starts_with("--") || part.trim().is_empty() {
            continue;
        }
        let (head, content) = match part.split_once("\r\n\r\n") {
            Some(x) => x,
            None => match part.split_once("\n\n") {
                Some(x) => x,
                None => continue,
            },
        };
        let content = content.strip_suffix("\r\n").unwrap_or(content);
        out.push_str("── part ");
        out.push_str(&head.replace("\r\n", " · "));
        out.push_str(" ──\n");
        let printable = content.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t').count();
        if content.contains('\u{FFFD}') || printable * 10 < content.chars().count() * 9 {
            out.push_str(&format!("[binary {} bytes]\n", content.len()));
            out.push_str(&binary_strings(content.as_bytes(), ""));
        } else if let Ok(v) = serde_json::from_str::<Value>(content) {
            render_value(&v, "", &mut out, 0);
        } else {
            out.push_str(content);
            out.push('\n');
        }
        out.push('\n');
    }
    Some(out)
}

pub fn binary_strings(b: &[u8], ct: &str) -> String {
    let mut out = format!("[{} bytes {}; readable strings below]\n", b.len(), if ct.is_empty() { "binary" } else { ct });
    let mut cur: Vec<u8> = Vec::new();
    let flush = |cur: &mut Vec<u8>, out: &mut String| {
        if cur.len() >= 6 {
            if let Ok(s) = std::str::from_utf8(cur) {
                out.push_str(s);
                out.push('\n');
            }
        }
        cur.clear();
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\n' || c == b'\t' || (0x20..0x7f).contains(&c) {
            cur.push(c);
            i += 1;
        } else if c >= 0xc2 {
            let len = if c >= 0xf0 { 4 } else if c >= 0xe0 { 3 } else { 2 };
            if i + len <= b.len() && std::str::from_utf8(&b[i..i + len]).is_ok() {
                cur.extend_from_slice(&b[i..i + len]);
                i += len;
            } else {
                flush(&mut cur, &mut out);
                i += 1;
            }
        } else {
            flush(&mut cur, &mut out);
            i += 1;
        }
    }
    flush(&mut cur, &mut out);
    out
}

use bytes::Bytes;
use std::io::Read;

pub const REQ_CAP: usize = 16 * 1024 * 1024;
pub const RES_CAP: usize = 2 * 1024 * 1024;
pub const VIEW_CAP: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct FlowRecord {
    pub ts: f64,
    pub duration_ms: f64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub http_version: String,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub req_headers: Vec<(String, String)>,
    pub req_body: Bytes,
    pub res_headers: Vec<(String, String)>,
    pub res_body: Vec<u8>,
    pub res_wire_bytes: u64,
    pub res_truncated: bool,
    pub kind_override: Option<&'static str>,
}

impl FlowRecord {
    pub fn req_header(&self, name: &str) -> Option<&str> {
        header(&self.req_headers, name)
    }
    pub fn res_header(&self, name: &str) -> Option<&str> {
        header(&self.res_headers, name)
    }
}

pub fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn decompress(data: &[u8], encoding: Option<&str>, cap: usize) -> (Vec<u8>, bool) {
    let mut enc = encoding.unwrap_or("").trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" {
        if data.starts_with(&[0x1f, 0x8b]) {
            enc = "gzip".into();
        } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            enc = "zstd".into();
        }
    }
    let mut out = Vec::new();
    let res: std::io::Result<()> = match enc.as_str() {
        "gzip" | "x-gzip" => {
            let mut d = flate2::read::MultiGzDecoder::new(data).take(cap as u64 + 1);
            d.read_to_end(&mut out).map(|_| ())
        }
        "deflate" => {
            let mut d = flate2::read::ZlibDecoder::new(data).take(cap as u64 + 1);
            match d.read_to_end(&mut out) {
                Ok(_) => Ok(()),
                Err(_) => {
                    out.clear();
                    let mut d = flate2::read::DeflateDecoder::new(data).take(cap as u64 + 1);
                    d.read_to_end(&mut out).map(|_| ())
                }
            }
        }
        "br" => {
            let mut d = brotli::Decompressor::new(data, 64 * 1024).take(cap as u64 + 1);
            d.read_to_end(&mut out).map(|_| ())
        }
        "zstd" => match zstd::stream::read::Decoder::new(data) {
            Ok(d) => {
                let mut d = d.take(cap as u64 + 1);
                d.read_to_end(&mut out).map(|_| ())
            }
            Err(e) => Err(e),
        },
        _ => {
            out.extend_from_slice(&data[..data.len().min(cap + 1)]);
            Ok(())
        }
    };
    if res.is_err() && out.is_empty() {
        out.extend_from_slice(&data[..data.len().min(cap + 1)]);
    }
    let truncated = out.len() > cap;
    out.truncate(cap);
    (out, truncated)
}

const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-auth-token",
    "x-access-token",
    "chatgpt-account-id",
    "openai-sentinel-token",
    "openai-sentinel-chat-requirements-token",
    "openai-sentinel-proof-token",
    "x-csrf-token",
    "dd-api-key",
    "x-amz-security-token",
];

pub fn mask_token(v: &str) -> String {
    let (prefix, tok) = match v.split_once(' ') {
        Some((a, b)) if a.len() < 12 && !b.is_empty() => (format!("{a} "), b),
        _ => (String::new(), v),
    };
    let n = tok.chars().count();
    if n <= 12 {
        return format!("{prefix}…");
    }
    let head: String = tok.chars().take(6).collect();
    let tail: String = tok.chars().skip(n - 4).collect();
    format!("{prefix}{head}…{tail} ({n} chars)")
}

fn mask_cookie(v: &str) -> String {
    v.split(';')
        .map(|part| {
            let part = part.trim();
            match part.split_once('=') {
                Some((k, val)) if val.len() > 8 => format!("{k}=…({})", val.len()),
                _ => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn mask_headers(h: &[(String, String)]) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| {
            let lk = k.to_ascii_lowercase();
            if lk == "cookie" || lk == "set-cookie" {
                (k.clone(), mask_cookie(v))
            } else if SECRET_HEADERS.contains(&lk.as_str()) {
                (k.clone(), mask_token(v))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

const SECRET_FIELDS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "password",
    "code_verifier",
    "session_token",
    "accessToken",
    "refreshToken",
    "idToken",
];

pub fn mask_json_secrets(v: &mut serde_json::Value) -> bool {
    let mut changed = false;
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                if SECRET_FIELDS.iter().any(|f| f == k) {
                    if let serde_json::Value::String(s) = val {
                        if s.len() > 8 {
                            *s = mask_token(s);
                            changed = true;
                        }
                    }
                } else if mask_json_secrets(val) {
                    changed = true;
                }
            }
        }
        serde_json::Value::Array(a) => {
            for val in a.iter_mut() {
                if mask_json_secrets(val) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

pub fn mask_auth_body(body: &[u8]) -> Option<Vec<u8>> {
    if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(body) {
        if mask_json_secrets(&mut v) {
            return serde_json::to_vec(&v).ok();
        }
        return None;
    }
    let s = std::str::from_utf8(body).ok()?;
    if s.contains('=') && !s.contains('\n') {
        let mut changed = false;
        let out: Vec<String> = s
            .split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, v)) if SECRET_FIELDS.contains(&k) || k == "code" => {
                    changed = true;
                    format!("{k}={}", mask_token(v))
                }
                _ => kv.to_string(),
            })
            .collect();
        if changed {
            return Some(out.join("&").into_bytes());
        }
    }
    None
}

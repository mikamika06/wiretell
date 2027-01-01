use memchr::{memchr, memchr2};

pub fn ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

pub fn str_end(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    loop {
        let k = memchr2(b'"', b'\\', b.get(j..)?)? + j;
        if b[k] == b'\\' {
            j = k + 2;
        } else {
            return Some(k + 1);
        }
    }
}

pub fn value_end(b: &[u8], i: usize) -> Option<usize> {
    match *b.get(i)? {
        b'"' => str_end(b, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'"' => {
                        j = str_end(b, j)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            None
        }
        _ => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') {
                j += 1;
            }
            (j > i).then_some(j)
        }
    }
}

pub fn fields<'a>(b: &'a [u8], i: usize, mut f: impl FnMut(&'a [u8], usize, usize) -> bool) -> Option<usize> {
    let mut j = ws(b, i);
    if b.get(j) != Some(&b'{') {
        return None;
    }
    j = ws(b, j + 1);
    if b.get(j) == Some(&b'}') {
        return Some(j + 1);
    }
    loop {
        if b.get(j) != Some(&b'"') {
            return None;
        }
        let ke = str_end(b, j)?;
        let key = &b[j + 1..ke - 1];
        j = ws(b, ke);
        if b.get(j) != Some(&b':') {
            return None;
        }
        j = ws(b, j + 1);
        let ve = value_end(b, j)?;
        if !f(key, j, ve) {
            return Some(ve);
        }
        j = ws(b, ve);
        match b.get(j) {
            Some(b',') => j = ws(b, j + 1),
            Some(b'}') => return Some(j + 1),
            _ => return None,
        }
    }
}

pub fn items(b: &[u8], i: usize, mut f: impl FnMut(usize, usize)) -> Option<usize> {
    let mut j = ws(b, i);
    if b.get(j) != Some(&b'[') {
        return None;
    }
    j = ws(b, j + 1);
    if b.get(j) == Some(&b']') {
        return Some(j + 1);
    }
    loop {
        let ve = value_end(b, j)?;
        f(j, ve);
        j = ws(b, ve);
        match b.get(j) {
            Some(b',') => j = ws(b, j + 1),
            Some(b']') => return Some(j + 1),
            _ => return None,
        }
    }
}

pub fn get(b: &[u8], i: usize, key: &[u8]) -> Option<(usize, usize)> {
    let mut hit = None;
    fields(b, i, |k, s, e| {
        if k == key {
            hit = Some((s, e));
            false
        } else {
            true
        }
    })?;
    hit
}

#[cfg(test)]
pub fn path(b: &[u8], mut span: (usize, usize), keys: &[&[u8]]) -> Option<(usize, usize)> {
    for k in keys {
        span = get(&b[..span.1], span.0, k)?;
    }
    Some(span)
}

pub fn str_at(b: &[u8], span: (usize, usize)) -> Option<String> {
    let (s, e) = span;
    (b.get(s) == Some(&b'"') && e >= s + 2).then(|| decode(&b[s + 1..e - 1]))
}

pub fn raw_str_at(b: &[u8], span: (usize, usize)) -> Option<&[u8]> {
    let (s, e) = span;
    (b.get(s) == Some(&b'"') && e >= s + 2).then(|| &b[s + 1..e - 1])
}

pub fn texts(b: &[u8], span: (usize, usize), out: &mut Vec<String>) {
    let (s, e) = span;
    match b.get(s) {
        Some(b'"') => {
            if let Some(t) = str_at(b, span) {
                out.push(t);
            }
        }
        Some(b'[') => {
            items(&b[..e], s, |is, ie| texts_item(b, (is, ie), out));
        }
        Some(b'{') => texts_item(b, span, out),
        _ => {}
    }
}

fn texts_item(b: &[u8], span: (usize, usize), out: &mut Vec<String>) {
    match b.get(span.0) {
        Some(b'"') => {
            if let Some(t) = str_at(b, span) {
                out.push(t);
            }
        }
        Some(b'{') => {
            fields(&b[..span.1], span.0, |k, s, e| {
                if k == b"text" || k == b"content" || k == b"output" {
                    texts(b, (s, e), out);
                }
                true
            });
        }
        _ => {}
    }
}

pub fn all_strings(b: &[u8], span: (usize, usize), min_len: usize, out: &mut Vec<String>) {
    let (s, e) = span;
    match b.get(s) {
        Some(b'"') => {
            if e - s >= min_len + 2
                && let Some(t) = str_at(b, span)
            {
                out.push(t);
            }
        }
        Some(b'[') => {
            items(&b[..e], s, |is, ie| all_strings(b, (is, ie), min_len, out));
        }
        Some(b'{') => {
            fields(&b[..e], s, |_, vs, ve| {
                all_strings(b, (vs, ve), min_len, out);
                true
            });
        }
        _ => {}
    }
}

fn hex4(b: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(b.get(..4)?).ok()?;
    u32::from_str_radix(s, 16).ok()
}

pub fn decode(raw: &[u8]) -> String {
    if memchr(b'\\', raw).is_none() {
        return String::from_utf8_lossy(raw).into_owned();
    }
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let Some(k) = memchr(b'\\', &raw[i..]) else {
            out.extend_from_slice(&raw[i..]);
            break;
        };
        out.extend_from_slice(&raw[i..i + k]);
        i += k + 1;
        let Some(&c) = raw.get(i) else { break };
        i += 1;
        match c {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'u' => {
                let Some(mut cp) = hex4(&raw[i..]) else {
                    out.extend_from_slice(b"\\u");
                    continue;
                };
                i += 4;
                if (0xD800..0xDC00).contains(&cp)
                    && raw.get(i..i + 2) == Some(b"\\u")
                    && let Some(lo) = hex4(&raw[i + 2..])
                    && (0xDC00..0xE000).contains(&lo)
                {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 6;
                }
                let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            other => out.push(other),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_and_decodes() {
        let b = br#"{"a":1,"message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"x\ny \"q\" \u00e9 \ud83d\ude00"},{"type":"tool_result","content":[{"type":"text","text":"two"}]}]},"z":[1,{"k":"}"}]}"#;
        let top = (0, b.len());
        let content = path(b, top, &[b"message", b"content"]).unwrap();
        let mut got = Vec::new();
        items(b, content.0, |s, e| {
            let ty = get(&b[..e], s, b"type").and_then(|sp| str_at(b, sp));
            assert_eq!(ty.as_deref(), Some("tool_result"));
            let c = get(&b[..e], s, b"content").unwrap();
            texts(b, c, &mut got);
        })
        .unwrap();
        assert_eq!(got, vec!["x\ny \"q\" \u{e9} \u{1F600}".to_string(), "two".to_string()]);
        assert!(get(b, 0, b"z").is_some());
        assert!(get(b, 0, b"missing").is_none());
        let mut all = Vec::new();
        all_strings(b, top, 3, &mut all);
        assert!(all.contains(&"user".to_string()));
        assert!(!all.contains(&"t1".to_string()));
    }

    #[test]
    fn broken_input_is_none() {
        assert!(get(br#"{"a":"unterminated"#, 0, b"b").is_none());
        assert!(value_end(br#"[1,2"#, 0).is_none());
        assert_eq!(decode(br"a\u12"), "a\\u12");
    }
}

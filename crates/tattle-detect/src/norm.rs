const K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
fn mix(h: u64, c: u8) -> u64 {
    (h.rotate_left(5) ^ c as u64).wrapping_mul(K)
}

#[inline]
fn fmix(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

fn strip_number_once(b: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    if b.first() == Some(&b'L') {
        i = 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() && i - ds < 7 {
        i += 1;
    }
    let nd = i - ds;
    if nd == 0 || nd > 6 {
        return None;
    }
    let rest = &b[i..];
    if rest.starts_with("\u{2192}".as_bytes()) {
        return Some(rest[3..].trim_ascii_start());
    }
    match rest {
        [b'\t', ..] => Some(rest[1..].trim_ascii_start()),
        [b':', b' ' | b'\t', ..] => Some(rest[2..].trim_ascii_start()),
        [b' ', b'|', ..] => Some(rest[2..].trim_ascii_start()),
        _ => None,
    }
}

pub(crate) fn norm_line(line: &[u8]) -> &[u8] {
    let mut b = line.trim_ascii();
    for _ in 0..2 {
        match strip_number_once(b) {
            Some(r) => b = r,
            None => break,
        }
    }
    b
}

pub(crate) fn hash_norm(b: &[u8]) -> Option<u64> {
    if b.len() < 16 {
        return None;
    }
    let mut h: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut len = 0usize;
    let mut alnum = 0u32;
    let mut wide = 0u32;
    let mut mask = 0u64;
    let mut prev_ws = false;
    for &c in b {
        if matches!(c, b' ' | b'\t' | b'\r' | 0x0b | 0x0c) {
            if prev_ws {
                continue;
            }
            prev_ws = true;
            h = mix(h, b' ');
            len += 1;
            continue;
        }
        prev_ws = false;
        h = mix(h, c);
        len += 1;
        if c.is_ascii_alphanumeric() {
            alnum += 1;
            let bit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'z' => c - b'a' + 10,
                _ => c - b'A' + 36,
            };
            mask |= 1u64 << bit;
        } else if c >= 0xc0 {
            wide += 1;
        }
    }
    if len < 16 {
        return None;
    }
    let wordy = (alnum >= 8 && mask.count_ones() >= 4) || wide >= 6;
    if !wordy {
        return None;
    }
    Some(fmix(h ^ (len as u64).wrapping_mul(K)))
}

pub(crate) fn unescape_json_like(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c == b'\\' && i + 1 < s.len() {
            let n = s[i + 1];
            match n {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'"' | b'\\' | b'/' | b'\'' => out.push(n),
                b'u' if i + 5 < s.len() => {
                    let hex = &s[i + 2..i + 6];
                    let cp = std::str::from_utf8(hex)
                        .ok()
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .and_then(char::from_u32);
                    match cp {
                        Some(ch) => {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            i += 6;
                            continue;
                        }
                        None => {
                            out.push(c);
                            i += 1;
                            continue;
                        }
                    }
                }
                _ => {
                    out.push(c);
                    i += 1;
                    continue;
                }
            }
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_line_numbers() {
        assert_eq!(norm_line("     12\u{2192}let x = compute();".as_bytes()), b"let x = compute();");
        assert_eq!(norm_line(b"    7\tfn main() {}"), b"fn main() {}");
        assert_eq!(norm_line(b"L42: return value;"), b"return value;");
        assert_eq!(norm_line(b"42 | return value;"), b"return value;");
        assert_eq!(norm_line(b"2024 was a year"), b"2024 was a year");
    }

    #[test]
    fn whitespace_collapses() {
        let a = hash_norm(b"let   total =  a + b + c;");
        let b = hash_norm(b"let total = a + b + c;");
        assert!(a.is_some());
        assert_eq!(a, b);
    }

    #[test]
    fn punctuation_rejected() {
        assert!(hash_norm(b"// -----------------------------------").is_none());
        assert!(hash_norm(b"</div></div></div></div>").is_none());
        assert!(hash_norm(b"short").is_none());
    }
}

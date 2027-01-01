use std::collections::HashMap;
use std::path::Path;

const TABLE_MAGIC: u64 = 0xdb4775248b80fb57;
const LOG_BLOCK: usize = 32768;

pub fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let c = *b.get(*i)?;
        *i += 1;
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

pub fn snappy(src: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    let len = varint(src, &mut i)? as usize;
    if len > 256 << 20 {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(len);
    while i < src.len() {
        let tag = src[i];
        i += 1;
        match tag & 3 {
            0 => {
                let mut n = (tag >> 2) as usize;
                if n >= 60 {
                    let extra = n - 59;
                    let bytes = src.get(i..i + extra)?;
                    n = bytes.iter().rev().fold(0usize, |a, &x| (a << 8) | x as usize);
                    i += extra;
                }
                n += 1;
                out.extend_from_slice(src.get(i..i + n)?);
                i += n;
            }
            kind => {
                let (n, off) = match kind {
                    1 => {
                        let n = ((tag >> 2) & 7) as usize + 4;
                        let off = (((tag >> 5) as usize) << 8) | *src.get(i)? as usize;
                        i += 1;
                        (n, off)
                    }
                    2 => {
                        let b = src.get(i..i + 2)?;
                        i += 2;
                        ((tag >> 2) as usize + 1, u16::from_le_bytes([b[0], b[1]]) as usize)
                    }
                    _ => {
                        let b = src.get(i..i + 4)?;
                        i += 4;
                        ((tag >> 2) as usize + 1, u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                    }
                };
                if off == 0 || off > out.len() {
                    return None;
                }
                let start = out.len() - off;
                for k in 0..n {
                    let c = out[start + k];
                    out.push(c);
                }
            }
        }
        if out.len() > len {
            return None;
        }
    }
    (out.len() == len).then_some(out)
}

fn block_contents(file: &[u8], off: u64, size: u64) -> Option<Vec<u8>> {
    let (off, size) = (off as usize, size as usize);
    let data = file.get(off..off.checked_add(size)?)?;
    match *file.get(off + size)? {
        0 => Some(data.to_vec()),
        1 => snappy(data),
        _ => None,
    }
}

fn block_entries(block: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Option<()> {
    if block.len() < 4 {
        return None;
    }
    let n = u32::from_le_bytes(block[block.len() - 4..].try_into().ok()?) as usize;
    let end = block.len().checked_sub(4 + 4 * n)?;
    let mut i = 0;
    let mut key: Vec<u8> = Vec::new();
    while i < end {
        let shared = varint(block, &mut i)? as usize;
        let non_shared = varint(block, &mut i)? as usize;
        let vlen = varint(block, &mut i)? as usize;
        if shared > key.len() {
            return None;
        }
        key.truncate(shared);
        key.extend_from_slice(block.get(i..i + non_shared)?);
        i += non_shared;
        let v = block.get(i..i + vlen)?;
        i += vlen;
        f(&key, v);
    }
    Some(())
}

type Latest = HashMap<Vec<u8>, (u64, Option<Vec<u8>>)>;

fn put(map: &mut Latest, key: &[u8], seq: u64, value: Option<&[u8]>) {
    match map.get(key) {
        Some((s, _)) if *s > seq => {}
        _ => {
            map.insert(key.to_vec(), (seq, value.map(|v| v.to_vec())));
        }
    }
}

fn read_table(file: &[u8], map: &mut Latest) -> Option<()> {
    if file.len() < 48 {
        return None;
    }
    let footer = &file[file.len() - 48..];
    if u64::from_le_bytes(footer[40..48].try_into().ok()?) != TABLE_MAGIC {
        return None;
    }
    let mut i = 0;
    varint(footer, &mut i)?;
    varint(footer, &mut i)?;
    let io = varint(footer, &mut i)?;
    let is = varint(footer, &mut i)?;
    let index = block_contents(file, io, is)?;
    let mut handles = Vec::new();
    block_entries(&index, |_, v| {
        let mut j = 0;
        if let (Some(o), Some(s)) = (varint(v, &mut j), varint(v, &mut j)) {
            handles.push((o, s));
        }
    })?;
    for (o, s) in handles {
        let Some(block) = block_contents(file, o, s) else { continue };
        block_entries(&block, |k, v| {
            if k.len() >= 8 {
                let (uk, trailer) = k.split_at(k.len() - 8);
                let t = u64::from_le_bytes(trailer.try_into().unwrap_or([0; 8]));
                let seq = t >> 8;
                put(map, uk, seq, (t & 0xff == 1).then_some(v));
            }
        });
    }
    Some(())
}

fn read_batch(rec: &[u8], map: &mut Latest) -> Option<()> {
    let mut seq = u64::from_le_bytes(rec.get(..8)?.try_into().ok()?);
    let count = u32::from_le_bytes(rec.get(8..12)?.try_into().ok()?);
    let mut i = 12;
    for _ in 0..count {
        let tag = *rec.get(i)?;
        i += 1;
        let kl = varint(rec, &mut i)? as usize;
        let key = rec.get(i..i + kl)?;
        i += kl;
        if tag == 1 {
            let vl = varint(rec, &mut i)? as usize;
            let v = rec.get(i..i + vl)?;
            i += vl;
            put(map, key, seq, Some(v));
        } else {
            put(map, key, seq, None);
        }
        seq += 1;
    }
    Some(())
}

fn read_log(file: &[u8], map: &mut Latest) {
    let mut rec: Vec<u8> = Vec::new();
    let mut block = 0;
    while block < file.len() {
        let end = (block + LOG_BLOCK).min(file.len());
        let mut i = block;
        while i + 7 <= end {
            let len = u16::from_le_bytes([file[i + 4], file[i + 5]]) as usize;
            let ty = file[i + 6];
            let Some(data) = file.get(i + 7..i + 7 + len) else { break };
            i += 7 + len;
            match ty {
                1 => {
                    let _ = read_batch(data, map);
                    rec.clear();
                }
                2 => {
                    rec.clear();
                    rec.extend_from_slice(data);
                }
                3 => rec.extend_from_slice(data),
                4 => {
                    rec.extend_from_slice(data);
                    let _ = read_batch(&rec, map);
                    rec.clear();
                }
                _ => break,
            }
        }
        block += LOG_BLOCK;
    }
}

pub fn read_dir(dir: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut map: Latest = HashMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(bytes) = std::fs::read(&p) else { continue };
        if name.ends_with(".ldb") || name.ends_with(".sst") {
            let _ = read_table(&bytes, &mut map);
        } else if name.ends_with(".log") {
            read_log(&bytes, &mut map);
        }
    }
    map.into_iter().filter_map(|(k, (_, v))| v.map(|v| (k, v))).collect()
}

pub fn local_storage_text(v: &[u8]) -> Option<String> {
    match v.first()? {
        0 => {
            let u: Vec<u16> = v[1..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            Some(String::from_utf16_lossy(&u))
        }
        1 => Some(v[1..].iter().map(|&c| c as char).collect()),
        _ => None,
    }
}

pub fn local_storage_key(k: &[u8]) -> Option<(String, String)> {
    let rest = k.strip_prefix(b"_")?;
    let z = memchr::memchr(0, rest)?;
    let origin = String::from_utf8_lossy(&rest[..z]).into_owned();
    let key = local_storage_text(&rest[z + 1..])?;
    Some((origin, key))
}

#[cfg(test)]
pub mod testing {
    pub fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    pub fn snappy_literal(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        varint(&mut out, data.len() as u64);
        for chunk in data.chunks(60) {
            out.push(((chunk.len() - 1) as u8) << 2);
            out.extend_from_slice(chunk);
        }
        out
    }

    pub fn block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, v) in entries {
            varint(&mut out, 0);
            varint(&mut out, k.len() as u64);
            varint(&mut out, v.len() as u64);
            out.extend_from_slice(k);
            out.extend_from_slice(v);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out
    }

    pub fn table(entries: &[(Vec<u8>, Vec<u8>)], seq: u64) -> Vec<u8> {
        let internal: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|(k, v)| {
                let mut ik = k.clone();
                ik.extend_from_slice(&((seq << 8) | 1).to_le_bytes());
                (ik, v.clone())
            })
            .collect();
        let data = snappy_literal(&block(&internal));
        let mut file = Vec::new();
        file.extend_from_slice(&data);
        file.push(1);
        file.extend_from_slice(&[0; 4]);
        let mut handle = Vec::new();
        varint(&mut handle, 0);
        varint(&mut handle, data.len() as u64);
        let index = block(&[(internal.last().map(|e| e.0.clone()).unwrap_or_default(), handle)]);
        let io = file.len();
        file.extend_from_slice(&index);
        file.push(0);
        file.extend_from_slice(&[0; 4]);
        let mut footer = Vec::new();
        varint(&mut footer, 0);
        varint(&mut footer, 0);
        varint(&mut footer, io as u64);
        varint(&mut footer, index.len() as u64);
        footer.resize(40, 0);
        footer.extend_from_slice(&super::TABLE_MAGIC.to_le_bytes());
        file.extend_from_slice(&footer);
        file
    }

    pub fn log(entries: &[(Vec<u8>, Vec<u8>)], seq: u64) -> Vec<u8> {
        let mut batch = Vec::new();
        batch.extend_from_slice(&seq.to_le_bytes());
        batch.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (k, v) in entries {
            batch.push(1);
            varint(&mut batch, k.len() as u64);
            batch.extend_from_slice(k);
            varint(&mut batch, v.len() as u64);
            batch.extend_from_slice(v);
        }
        let mut out = Vec::new();
        let mut rest: &[u8] = &batch;
        let mut first = true;
        while !rest.is_empty() || first {
            let room = super::LOG_BLOCK - (out.len() % super::LOG_BLOCK);
            if room < 7 {
                out.resize(out.len() + room, 0);
                continue;
            }
            let n = rest.len().min(room - 7);
            let last = n == rest.len();
            let ty = match (first, last) {
                (true, true) => 1,
                (true, false) => 2,
                (false, false) => 3,
                (false, true) => 4,
            };
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&(n as u16).to_le_bytes());
            out.push(ty);
            out.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            first = false;
        }
        out
    }

    pub fn ls_key(origin: &str, key: &str) -> Vec<u8> {
        let mut k = vec![b'_'];
        k.extend_from_slice(origin.as_bytes());
        k.push(0);
        k.push(1);
        k.extend_from_slice(key.as_bytes());
        k
    }

    pub fn ls_utf16(text: &str) -> Vec<u8> {
        let mut v = vec![0u8];
        for u in text.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn snappy_copies() {
        let mut c = Vec::new();
        testing::varint(&mut c, 10);
        c.push(1 << 2);
        c.extend_from_slice(b"ab");
        c.push(1 | ((8 - 4) << 2));
        c.push(2);
        assert_eq!(snappy(&c).unwrap(), b"ababababab");
        assert!(snappy(&[5, 0]).is_none());
    }

    #[test]
    fn table_and_log_newest_wins() {
        let dir = std::env::temp_dir().join(format!("wt-ldb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let k = ls_key("app://-", "statsig.x");
        let big = "v".repeat(70_000);
        std::fs::write(dir.join("000005.ldb"), table(&[(k.clone(), ls_utf16("old"))], 3)).unwrap();
        std::fs::write(dir.join("000007.log"), log(&[(k.clone(), ls_utf16("new")), (ls_key("app://-", "big"), ls_utf16(&big))], 9)).unwrap();
        let got = read_dir(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let mut seen = 0;
        for (key, v) in got {
            let (origin, name) = local_storage_key(&key).unwrap();
            assert_eq!(origin, "app://-");
            let text = local_storage_text(&v).unwrap();
            match name.as_str() {
                "statsig.x" => assert_eq!(text, "new"),
                "big" => assert_eq!(text.len(), 70_000),
                _ => panic!(),
            }
            seen += 1;
        }
        assert_eq!(seen, 2);
    }
}

use super::render::{base64_json, render_string, render_value};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

fn leaves(v: &Value, path: String, out: &mut Vec<(String, Value)>, depth: usize) {
    match v {
        Value::Object(m) if !m.is_empty() && depth < 48 => {
            for (k, x) in m {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                leaves(x, p, out, depth + 1);
            }
        }
        Value::Array(a) if !a.is_empty() && depth < 48 => {
            for (i, x) in a.iter().enumerate() {
                leaves(x, format!("{path}[{i}]"), out, depth + 1);
            }
        }
        Value::String(s) if depth < 48 && !path.is_empty() => {
            let t = s.trim_start();
            if (t.starts_with('{') || t.starts_with('[')) && t.len() > 1 {
                if let Ok(inner) = serde_json::from_str::<Value>(t) {
                    if inner.is_object() || inner.is_array() {
                        leaves(&inner, format!("{path}⟨json⟩"), out, depth + 1);
                        return;
                    }
                }
            }
            if let Some(inner) = base64_json(s) {
                leaves(&inner, format!("{path}⟨base64⟩"), out, depth + 1);
                return;
            }
            out.push((path, v.clone()));
        }
        _ => out.push((path, v.clone())),
    }
}

pub fn leaf(path: &str, v: &Value, out: &mut String) {
    match v {
        Value::String(s) => render_string(s, path, out, 1),
        other => render_value(other, path, out, 1),
    }
}

pub fn render(events: &[(String, &Value)], out: &mut String) {
    let n = events.len();
    if n == 0 {
        return;
    }
    let flat: Vec<Vec<(String, Value)>> = events
        .iter()
        .map(|(_, v)| {
            let mut o = Vec::new();
            leaves(v, String::new(), &mut o, 0);
            o
        })
        .collect();
    let mut common: HashSet<&str> = HashSet::new();
    if n >= 2 {
        let maps: Vec<HashMap<&str, &Value>> = flat.iter().skip(1).map(|f| f.iter().map(|(p, v)| (p.as_str(), v)).collect()).collect();
        for (p, v) in &flat[0] {
            if p.is_empty() {
                continue;
            }
            if maps.iter().all(|m| m.get(p.as_str()).copied() == Some(v)) {
                common.insert(p.as_str());
            }
        }
    }
    if !common.is_empty() {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&format!("── same in all {n} events ──\n"));
        for (p, v) in &flat[0] {
            if common.contains(p.as_str()) {
                leaf(p, v, out);
            }
        }
    }
    for (i, ((name, _), f)) in events.iter().zip(&flat).enumerate() {
        out.push_str(&format!("\n── event {i}: {name} ──\n"));
        for (p, v) in f {
            if !common.contains(p.as_str()) {
                leaf(p, v, out);
            }
        }
    }
}

pub fn summary(label: &str, names: &[String]) -> String {
    let n = names.len();
    let list = super::count_names(names, 4);
    let head = if label.is_empty() { String::new() } else { format!("{label} · ") };
    format!("{head}{n} event{}: {list}", if n == 1 { "" } else { "s" })
}

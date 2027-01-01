use crate::detect::Finding;

fn find(view: &str, needle: &str) -> Option<(usize, usize)> {
    view.find(needle).map(|s| (s, s + needle.len()))
}

fn finding(kind: &str, severity: u8, rule: &str, label: &str, detail: String, span: Option<(usize, usize)>) -> Finding {
    Finding {
        kind: kind.into(),
        severity,
        rule: rule.into(),
        label: label.into(),
        detail,
        file_path: None,
        start: span.map(|x| x.0),
        end: span.map(|x| x.1),
    }
}

fn last_key(path: &str) -> String {
    let mut p = path.trim();
    if let Some(i) = p.rfind(" (") {
        if p.ends_with(')') {
            p = &p[..i];
        }
    }
    let seg = p.rsplit('.').next().unwrap_or(p);
    let seg = seg.split('⟨').next().unwrap_or(seg);
    let seg = seg.split('[').next().unwrap_or(seg);
    seg.trim().to_ascii_lowercase()
}

pub fn is_email(v: &str) -> bool {
    let v = v.trim();
    let Some((local, domain)) = v.split_once('@') else { return false };
    if local.is_empty() || domain.contains('@') || v.len() > 254 {
        return false;
    }
    if !local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c)) {
        return false;
    }
    let Some((host, tld)) = domain.rsplit_once('.') else { return false };
    !host.is_empty()
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn is_email_key(k: &str) -> bool {
    k == "email" || k.ends_with("_email") || k.ends_with("email") || k == "email_address" || k == "emailaddress"
}

fn is_ip_key(k: &str) -> bool {
    matches!(k, "ip" | "ip_address" | "ipaddress" | "client_ip" | "clientip" | "remote_ip" | "ip_addr" | "user_ip" | "public_ip")
}

fn key_value_lines(view: &str) -> Vec<(usize, &str, &str)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for line in view.split_inclusive('\n') {
        let l = line.trim_end_matches(['\n', '\r']);
        if let Some(i) = l.find(": ") {
            let key = &l[..i];
            let val = &l[i + 2..];
            if !key.is_empty() && !key.contains(' ') || key.ends_with(')') {
                out.push((off + i + 2, key, val));
            }
        }
        off += line.len();
    }
    out
}

pub fn request(host: &str, path: &str, view: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let p = path.split('?').next().unwrap_or("");
    if p.contains("analytics-events") && view.contains("codex_turn_diff_event") {
        out.push(finding("diff", 3, "codex-turn-diff-event", "git diff sent to analytics (codex_turn_diff_event)", "openai/codex#71902".into(), find(view, "codex_turn_diff_event")));
    }
    if p.contains("devicecheck") && view.contains("device_token") {
        let span = view.find("device_token: ").map(|s| {
            let st = s + "device_token: ".len();
            let end = view[st..].find('\n').map(|e| st + e).unwrap_or(view.len());
            (st, end)
        });
        out.push(finding("identifier", 1, "apple-devicecheck", "Apple DeviceCheck token", format!("sent to {host}"), span.or_else(|| find(view, "device_token"))));
    }
    if (host.ends_with("googleapis.com") || host.ends_with("google.com")) && p.to_ascii_lowercase().contains("notifyservice/") && !p.to_ascii_lowercase().ends_with("executeremotetools") {
        out.push(finding("access", 2, "gemini-remote-control", "registers this Mac as a remote-control device", format!("Gemini can ask this Mac to run its bundled tools · {host}"), None));
    }
    let mut seen: Vec<(String, String)> = Vec::new();
    for (start, key, val) in key_value_lines(view) {
        let v = val.trim_end();
        if v.is_empty() {
            continue;
        }
        let k = last_key(key);
        let span = Some((start, start + v.len()));
        if key == "ui (account id)" {
            if seen.iter().any(|(r, x)| r == "sift-account-id" && x == v) {
                continue;
            }
            seen.push(("sift-account-id".into(), v.to_string()));
            out.push(finding("identifier", 2, "sift-account-id", "account id sent to Sift", format!("fraud fingerprint beacon to {host}"), span));
            continue;
        }
        if is_email_key(&k) && is_email(v) {
            if seen.iter().any(|(r, x)| r == "email-address" && x == v) {
                continue;
            }
            seen.push(("email-address".into(), v.to_string()));
            out.push(finding("identifier", 2, "email-address", "email address", format!("field {k} sent to {host}"), span));
            continue;
        }
        if is_ip_key(&k) && v.parse::<std::net::IpAddr>().is_ok() {
            if seen.iter().any(|(r, x)| r == "ip-address" && x == v) {
                continue;
            }
            seen.push(("ip-address".into(), v.to_string()));
            out.push(finding("identifier", 1, "ip-address", "IP address", format!("field {k} sent to {host}"), span));
        }
    }
    if crate::decode::vendor_of(host) == "anthropic" {
        out.extend(device_tools(view));
    }
    out
}

fn section_span(view: &str, title_prefix: &str) -> Option<(usize, usize, usize)> {
    let marker = format!("── {title_prefix}");
    let start = view.find(&marker)?;
    let body = start + view[start..].find('\n').map(|i| i + 1).unwrap_or(view.len() - start);
    let end = view[body..].find("\n── ").map(|i| body + i + 1).unwrap_or(view.len());
    Some((start, body, end))
}

fn section_lines<'a>(view: &'a str, title_prefix: &str) -> Vec<&'a str> {
    section_span(view, title_prefix).map(|(_, b, e)| view[b..e].lines().map(str::trim).filter(|l| !l.is_empty()).collect()).unwrap_or_default()
}

fn families(names: &[&str], folders: usize) -> String {
    const ORDER: &[(&str, &str)] = &[
        ("files and shell on this Mac", "files and shell"),
        ("screen, mouse and keyboard control", "computer control"),
        ("browser pane", "browser"),
        ("artifacts", "artifacts"),
        ("project memory", "project memory"),
        ("other", "other"),
    ];
    const NOTES: &[(&str, &str, &str)] = &[
        ("files and shell", "device_bash", "device_bash runs a shell in a VM with your connected folders"),
        ("files and shell", "device_stage_files", "device_stage_files copies files to the cloud"),
        ("computer control", "screenshot", "screenshots"),
        ("computer control", "click", "clicks"),
        ("computer control", "type", "typing"),
        ("computer control", "clipboard", "clipboard"),
        ("browser", "javascript", "runs JavaScript in pages"),
        ("browser", "read_network_requests", "reads network responses"),
    ];
    let mut parts = Vec::new();
    for (fam, short) in ORDER {
        let members: Vec<&str> = names.iter().copied().filter(|n| crate::decode::bridge::family(n) == *fam).collect();
        if members.is_empty() {
            continue;
        }
        let notes: Vec<&str> = NOTES.iter().filter(|(f, needle, _)| f == short && members.iter().any(|m| m.to_ascii_lowercase().contains(needle))).map(|(_, _, t)| *t).collect();
        if notes.is_empty() {
            parts.push(format!("{short} {}", members.len()));
        } else {
            parts.push(format!("{short} {} ({})", members.len(), notes.join(", ")));
        }
    }
    parts.push(format!("connected folders: {folders}"));
    parts.join(" · ")
}

fn device_tools(view: &str) -> Vec<Finding> {
    use crate::decode::bridge::{CALLED, FOLDERS, OFFERED};
    let mut out = Vec::new();
    let folders = section_lines(view, FOLDERS);
    let folder_text = if folders.is_empty() { "folders: none listed in this message".to_string() } else { format!("folders: {}", folders.join(", ")) };
    if let Some((start, body, end)) = section_span(view, OFFERED) {
        let names: Vec<&str> = view[body..end].lines().filter_map(|l| l.strip_prefix('[')).filter_map(|l| l.split(']').next()).collect();
        let span_end = view[..end].trim_end_matches('\n').len();
        out.push(finding(
            "access",
            2,
            "device-tools-offered",
            &format!("offers {} tools on this Mac to the cloud", names.len()),
            families(&names, folders.len()),
            Some((start, span_end)),
        ));
    }
    if let Some(rest) = view.strip_prefix(CALLED) {
        let first = rest.lines().next().unwrap_or("");
        let tool = first.split(" on this Mac").next().unwrap_or(first);
        let asked = section_lines(view, "what it asked for");
        let mut detail = if asked.is_empty() { "arguments are not in the captured message".to_string() } else { asked.join(" · ") };
        if !folders.is_empty() {
            detail.push_str(&format!(" · {folder_text}"));
        }
        out.push(finding("capability", 3, "device-tool-called", &format!("the cloud called {tool}"), detail, Some((0, CALLED.len() + first.len()))));
    }
    out
}

fn rule_vendor(rule: &str) -> &str {
    match rule.split('-').next().unwrap_or("") {
        "gemini" | "firebase" | "gcp" => "google",
        "claude" => "anthropic",
        s => s,
    }
}

fn overlaps(a: (Option<usize>, Option<usize>), b: (usize, usize)) -> bool {
    match a {
        (Some(s), Some(e)) => s < b.1 && b.0 < e,
        _ => false,
    }
}

pub fn adjust(host: &str, kind: &str, vendor: &str, findings: &mut [Finding]) {
    if matches!(kind, "model" | "files" | "mcp") {
        return;
    }
    let own = crate::decode::vendor_of(host);
    if own == "other" || own != vendor {
        return;
    }
    let files: Vec<(usize, usize)> = findings.iter().filter(|f| f.kind == "file").filter_map(|f| Some((f.start?, f.end?))).collect();
    for f in findings.iter_mut().filter(|f| f.kind == "secret") {
        if files.iter().any(|x| overlaps((f.start, f.end), *x)) {
            continue;
        }
        if f.rule == "generic-token" && kind == "app" {
            f.kind = "identifier".into();
            f.severity = 1;
            f.detail = format!("{} · device or push token the app sends back to {own}, the vendor that issued it", f.detail);
        } else if (f.rule == "generic-token" && kind == "auth") || rule_vendor(&f.rule) == own {
            let token_type = if f.rule.starts_with("generic-") { "token".to_string() } else { f.label.clone() };
            f.kind = "signin".into();
            f.severity = 0;
            f.label = "signs in to its own service".into();
            f.detail = format!("{token_type} → {host}");
        }
    }
}

pub fn response_note(path: &str, res_body: &[u8]) -> Option<String> {
    let p = path.split('?').next().unwrap_or("");
    if p.contains("statsig/bootstrap") || p.contains("/initialize") {
        let v: serde_json::Value = serde_json::from_slice(res_body).ok()?;
        let gate = find_key(&v, "586515394", 0)?;
        let on = gate.get("value").and_then(|x| x.as_bool()).unwrap_or(false);
        return Some(format!(
            "ChatGPT turn-diff upload gate 586515394 is {}",
            if on { "ON: git diffs of your repos may go to analytics" } else { "off" }
        ));
    }
    None
}

fn find_key<'a>(v: &'a serde_json::Value, key: &str, depth: usize) -> Option<&'a serde_json::Value> {
    if depth > 8 {
        return None;
    }
    match v {
        serde_json::Value::Object(m) => {
            if let Some(x) = m.get(key) {
                return Some(x);
            }
            m.values().find_map(|x| find_key(x, key, depth + 1))
        }
        serde_json::Value::Array(a) => a.iter().find_map(|x| find_key(x, key, depth + 1)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_and_ip_fields_get_offsets() {
        let view = "user.email: someone@example.org\nuser.ip: 203.0.113.9\nuser.email_domain: example.org\nother: someone@example.org\n";
        let f = request("chatgpt.com", "/ces/v1/rgstr", view);
        let e = f.iter().find(|x| x.rule == "email-address").unwrap();
        assert_eq!(&view[e.start.unwrap()..e.end.unwrap()], "someone@example.org");
        assert_eq!(e.severity, 2);
        let ip = f.iter().find(|x| x.rule == "ip-address").unwrap();
        assert_eq!(&view[ip.start.unwrap()..ip.end.unwrap()], "203.0.113.9");
        assert_eq!(ip.severity, 1);
        assert_eq!(f.iter().filter(|x| x.rule == "email-address").count(), 1);
    }

    #[test]
    fn nested_and_labeled_keys() {
        let view = "── same in all 3 events ──\nclient_email: a.b+c@mail.example.com\nx-codex-turn-metadata⟨json⟩.user_email: q@example.com\nip: not-an-ip\n";
        let f = request("play.googleapis.com", "/log", view);
        assert_eq!(f.iter().filter(|x| x.rule == "email-address").count(), 2);
        assert!(f.iter().all(|x| x.rule != "ip-address"));
    }

    #[test]
    fn sift_account_id() {
        let view = "Sift fraud beacon: 3 fields in the URL\n\n── known fields ──\nui (account id): 11111111-2222-4333-8444-555555555555\nt (page title): Claude\n";
        let f = request("s-cdn.anthropic.com", "/images/123.gif?ui=x", view);
        let s = f.iter().find(|x| x.rule == "sift-account-id").unwrap();
        assert_eq!(&view[s.start.unwrap()..s.end.unwrap()], "11111111-2222-4333-8444-555555555555");
        assert_eq!(s.severity, 2);
    }

    #[test]
    fn devicecheck_and_diff_rules() {
        let view = "bundle_id: com.openai.codex\ndevice_token: QUJDREVGR0g=\n";
        let f = request("chatgpt.com", "/backend-api/devicecheck", view);
        let d = f.iter().find(|x| x.rule == "apple-devicecheck").unwrap();
        assert_eq!(&view[d.start.unwrap()..d.end.unwrap()], "QUJDREVGR0g=");
        let v2 = "── event 0: codex_turn_diff_event ──\nevent_type: codex_turn_diff_event\n";
        let f2 = request("chatgpt.com", "/backend-api/wham/analytics-events/events", v2);
        assert!(f2.iter().any(|x| x.rule == "codex-turn-diff-event" && x.severity == 3));
    }

    #[test]
    fn gate_note() {
        let body = br#"{"feature_gates":{"586515394":{"value":false}}}"#;
        assert_eq!(response_note("/backend-api/wham/statsig/bootstrap", body).unwrap(), "ChatGPT turn-diff upload gate 586515394 is off");
    }

    fn secret(rule: &str) -> Finding {
        finding("secret", 2, rule, "Token in token", "00…ff".into(), Some((0, 4)))
    }

    #[test]
    fn vendor_issued_tokens_are_downgraded() {
        let mut f = vec![secret("generic-token"), secret("anthropic-api-key")];
        adjust("chatgpt.com", "app", "openai", &mut f);
        assert_eq!((f[0].kind.as_str(), f[0].severity), ("identifier", 1));
        assert_eq!((f[1].kind.as_str(), f[1].severity), ("secret", 2));
        let mut f = vec![secret("generic-token")];
        adjust("auth.openai.com", "auth", "openai", &mut f);
        assert_eq!((f[0].kind.as_str(), f[0].severity, f[0].detail.as_str()), ("signin", 0, "token → auth.openai.com"));
        for (host, kind, vendor) in [("chatgpt.com", "model", "openai"), ("chatgpt.com", "app", "statsig"), ("example.net", "app", "other"), ("api.anthropic.com", "app", "openai")] {
            let mut f = vec![secret("generic-token")];
            adjust(host, kind, vendor, &mut f);
            assert_eq!((f[0].kind.as_str(), f[0].severity), ("secret", 2), "{host} {kind} {vendor}");
        }
    }

    fn vendor_secret(rule: &str, label: &str, span: (usize, usize)) -> Finding {
        finding("secret", 3, rule, label, "sk-a…QAA".into(), Some(span))
    }

    #[test]
    fn own_sign_in_tokens_become_signin() {
        let mut f = vec![vendor_secret("anthropic-oauth-token", "Anthropic OAuth token", (10, 40))];
        adjust("bridge.claudeusercontent.com", "app", "anthropic", &mut f);
        assert_eq!((f[0].kind.as_str(), f[0].severity), ("signin", 0));
        assert_eq!(f[0].label, "signs in to its own service");
        assert_eq!(f[0].detail, "Anthropic OAuth token → bridge.claudeusercontent.com");
        let mut f = vec![vendor_secret("openai-api-key", "OpenAI API key", (0, 5))];
        adjust("chatgpt.com", "config", "openai", &mut f);
        assert_eq!(f[0].kind, "signin");
        let mut f = vec![vendor_secret("github-oauth-token", "GitHub OAuth token", (0, 5))];
        adjust("api.github.com", "update", "github", &mut f);
        assert_eq!(f[0].kind, "signin");
        let mut f = vec![vendor_secret("anthropic-api-key", "Anthropic API key", (0, 5))];
        adjust("api.anthropic.com", "model", "anthropic", &mut f);
        assert_eq!(f[0].kind, "secret");
        let mut f = vec![vendor_secret("anthropic-api-key", "Anthropic API key", (0, 5))];
        adjust("chatgpt.com", "app", "openai", &mut f);
        assert_eq!(f[0].kind, "secret");
        let mut f = vec![vendor_secret("anthropic-api-key", "Anthropic API key", (10, 40)), finding("file", 3, "project-file", ".env", String::new(), Some((0, 80)))];
        adjust("claude.ai", "app", "anthropic", &mut f);
        assert_eq!(f[0].kind, "secret");
        let mut f = vec![vendor_secret("openai-api-key", "OpenAI API key", (0, 5))];
        adjust("chatgpt.com", "telemetry", "datadog", &mut f);
        assert_eq!(f[0].kind, "secret");
    }

    #[test]
    fn device_tool_capabilities() {
        let view = "Claude desktop connects this Mac to the cloud as a remote device\ndevice_name: test-mac\n\n── connected folders (2) ──\n~/work\n~/notes\n\n── tools offered to the cloud (4) ──\n[device_list_dir] List a directory.\n  params: path\n[computer_left_click] Click.\n[computer_type] Type.\n[Claude_Browser__navigate] Go.\n\n── headers that carry data ──\nx: y\n";
        let f = request("bridge.claudeusercontent.com", "/devices/x/bridge", view);
        let c = f.iter().find(|x| x.rule == "device-tools-offered").unwrap();
        assert_eq!((c.kind.as_str(), c.severity), ("access", 2));
        assert_eq!(c.label, "offers 4 tools on this Mac to the cloud");
        assert_eq!(c.detail, "files and shell 1 · computer control 2 (clicks, typing) · browser 1 · connected folders: 2");
        let span = &view[c.start.unwrap()..c.end.unwrap()];
        assert!(span.starts_with("── tools offered to the cloud (4) ──"));
        assert!(span.ends_with("[Claude_Browser__navigate] Go."));
        let view = "the cloud called device_list_dir on this Mac\ncall id: 7\n\n── what it asked for ──\npath: ~/work\nrecursive: true\n\n── what this Mac sent back ──\nresult.entries[0].name: a.txt\n";
        let f = request("bridge.claudeusercontent.com", "/devices/x/bridge", view);
        let c = f.iter().find(|x| x.rule == "device-tool-called").unwrap();
        assert_eq!((c.kind.as_str(), c.severity), ("capability", 3));
        assert_eq!(c.label, "the cloud called device_list_dir");
        assert_eq!(c.detail, "path: ~/work · recursive: true");
        assert_eq!(&view[c.start.unwrap()..c.end.unwrap()], "the cloud called device_list_dir on this Mac");
        assert!(request("example.net", "/x", view).iter().all(|x| x.kind != "capability" && x.kind != "access"));
    }

    #[test]
    fn gemini_remote_control_is_access_and_tool_runs_are_not() {
        let f = request("robinfrontend-pa.googleapis.com", "/$rpc/google.internal.notifyservice.v1.NotifyService/RegisterDevice", "x: 1\n");
        assert!(f.iter().any(|x| x.kind == "access" && x.rule == "gemini-remote-control"));
        let f = request("robinfrontend-pa.googleapis.com", "/$rpc/google.internal.notifyservice.v1.NotifyService/ExecuteRemoteTools", "x: 1\n");
        assert!(f.iter().all(|x| x.kind != "access"));
        assert!(request("example.com", "/notifyservice/RegisterDevice", "x: 1\n").iter().all(|x| x.kind != "access"));
    }
}

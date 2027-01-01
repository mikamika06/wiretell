use crate::home;
use serde_json::Value;

pub struct OffSwitches {
    pub env: Vec<(&'static str, &'static str)>,
    pub args: Vec<&'static str>,
    pub missing: Option<&'static str>,
}

pub fn off_switches(app_id: &str) -> OffSwitches {
    match app_id {
        "claude-code" => OffSwitches {
            env: vec![("DISABLE_TELEMETRY", "1"), ("DISABLE_ERROR_REPORTING", "1"), ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"), ("DO_NOT_TRACK", "1")],
            args: vec![],
            missing: None,
        },
        "codex" => OffSwitches { env: vec![("DO_NOT_TRACK", "1")], args: vec!["-c", "analytics.enabled=false"], missing: None },
        "gemini-cli" => OffSwitches { env: vec![("DO_NOT_TRACK", "1"), ("GEMINI_TELEMETRY_ENABLED", "false")], args: vec![], missing: None },
        "opencode" => OffSwitches {
            env: vec![("OPENCODE_DISABLE_MODELS_FETCH", "1"), ("OPENCODE_DISABLE_AUTOUPDATE", "1"), ("DO_NOT_TRACK", "1")],
            args: vec![],
            missing: Some("opencode has no analytics switch; wiretell turned off the model list fetch and the update check"),
        },
        _ => OffSwitches { env: vec![("DO_NOT_TRACK", "1")], args: vec![], missing: None },
    }
}

fn gemini_system_settings_path() -> std::path::PathBuf {
    match std::env::var("GEMINI_CLI_SYSTEM_SETTINGS_PATH") {
        Ok(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ if cfg!(target_os = "macos") => std::path::PathBuf::from("/Library/Application Support/GeminiCli/settings.json"),
        _ => std::path::PathBuf::from("/etc/gemini-cli/settings.json"),
    }
}

pub fn gemini_off_settings() -> Option<(String, String)> {
    let mut v = json_file(&gemini_system_settings_path()).filter(|v| v.is_object()).unwrap_or_else(|| serde_json::json!({}));
    let obj = v.as_object_mut()?;
    let privacy = obj.entry("privacy").or_insert_with(|| serde_json::json!({}));
    if !privacy.is_object() {
        *privacy = serde_json::json!({});
    }
    privacy.as_object_mut()?.insert("usageStatisticsEnabled".into(), Value::Bool(false));
    let path = home::home().join("gemini-off-settings.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&v).ok()?).ok()?;
    Some(("GEMINI_CLI_SYSTEM_SETTINGS_PATH".into(), path.to_string_lossy().into_owned()))
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

fn json_file(path: &std::path::Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

pub fn detect(app_id: &str, argv: &[String], env: &[(String, String)]) -> Vec<String> {
    let get = |k: &str| -> Option<String> { env.iter().rev().find(|(a, _)| a == k).map(|(_, b)| b.clone()).or_else(|| std::env::var(k).ok()) };
    let mut out = Vec::new();
    if get("DO_NOT_TRACK").map(|v| truthy(&v)).unwrap_or(false) {
        out.push("DO_NOT_TRACK=1".to_string());
    }
    match app_id {
        "claude-code" => {
            let settings = json_file(&home::user_home().join(".claude/settings.json"));
            for k in ["DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] {
                if get(k).map(|v| truthy(&v)).unwrap_or(false) {
                    out.push(format!("{k}=1"));
                } else if let Some(v) = settings.as_ref().and_then(|s| s.get("env")).and_then(|e| e.get(k)) {
                    let on = match v {
                        Value::String(s) => truthy(s),
                        Value::Bool(b) => *b,
                        Value::Number(n) => n.as_i64() == Some(1),
                        _ => false,
                    };
                    if on {
                        out.push(format!("{k}=1 in ~/.claude/settings.json"));
                    }
                }
            }
        }
        "codex" => {
            if argv.windows(2).any(|w| w[0] == "-c" && w[1].replace(' ', "") == "analytics.enabled=false") || argv.iter().any(|a| a.replace(' ', "") == "--config=analytics.enabled=false") {
                out.push("-c analytics.enabled=false".to_string());
            } else if let Ok(t) = std::fs::read_to_string(home::user_home().join(".codex/config.toml")) {
                let mut section = String::new();
                for line in t.lines() {
                    let l = line.trim();
                    if l.starts_with('[') {
                        section = l.trim_matches(|c| c == '[' || c == ']').trim().to_string();
                        continue;
                    }
                    let flat = l.replace(' ', "");
                    if (section == "analytics" && flat.starts_with("enabled=false")) || (section.is_empty() && flat.starts_with("analytics.enabled=false")) {
                        out.push("analytics disabled in ~/.codex/config.toml".to_string());
                    }
                }
            }
        }
        "gemini-cli" => {
            let off_in = |p: &std::path::Path| {
                json_file(p)
                    .as_ref()
                    .and_then(|s| s.pointer("/privacy/usageStatisticsEnabled").or_else(|| s.get("usageStatisticsEnabled")).and_then(|v| v.as_bool()))
                    .map(|b| !b)
                    .unwrap_or(false)
            };
            let system = get("GEMINI_CLI_SYSTEM_SETTINGS_PATH").filter(|p| !p.is_empty()).map(std::path::PathBuf::from).unwrap_or_else(gemini_system_settings_path);
            if off_in(&system) {
                if system.starts_with(home::home()) {
                    out.push("usageStatisticsEnabled=false (wiretell's system-level settings file for this run)".to_string());
                } else {
                    out.push(format!("usageStatisticsEnabled=false in {}", home::tilde(&system)));
                }
            } else if off_in(&home::user_home().join(".gemini/settings.json")) {
                out.push("usageStatisticsEnabled=false in ~/.gemini/settings.json".to_string());
            }
        }
        _ => {}
    }
    out
}

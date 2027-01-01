use super::render::render_value;
use super::{Decoded, Input, Label, context_notes, count_names, events, human_bytes, lab, path_only, plural, render_tool_defs, section};
use serde_json::{Map, Value};

fn is_google(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.ends_with("googleapis.com") || h.ends_with("google.com") || h.ends_with("gvt1.com") || h.ends_with("gstatic.com")
}

pub fn label(host: &str, path: &str) -> Option<Label> {
    if !is_google(host) {
        return None;
    }
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h == "play.googleapis.com" && p.starts_with("/log") {
        return lab("telemetry", "Clearcut usage statistics");
    }
    if p.contains("/$rpc/") {
        let method = p.rsplit('/').next().unwrap_or("");
        if p.contains("robinservice/") {
            return match method {
                "processquery" | "processfile" | "processsession" => lab("model", "Gemini prompt"),
                "reportclientpresence" => lab("telemetry", "Gemini presence report"),
                "createsharedconversation" | "exportmessage" => lab("files", "Gemini share or export"),
                _ => lab("app", "Gemini app RPC"),
            };
        }
        if p.contains("notifyservice/") {
            if method == "executeremotetools" {
                return lab("device", "Gemini remote tools on this Mac");
            }
            return lab("app", "Gemini device registration");
        }
    }
    if h == "www.google.com" && p.starts_with("/async/folae") {
        return lab("other", "Chromium's own request");
    }
    if h.starts_with("speechs3proto2-pa.") {
        return lab("model", "Gemini voice");
    }
    if h.starts_with("feedback-pa.") {
        return lab("other", "feedback report");
    }
    if h.starts_with("iamcredentials.") || h.starts_with("accountlinking-pa.") {
        return lab("auth", "Google credentials");
    }
    if h.starts_with("cloudcode-pa.") {
        if p.contains("generatecontent") || p.contains("counttokens") {
            return None;
        }
        if p.contains("recordcodeassistmetrics") {
            return lab("telemetry", "Code Assist metrics");
        }
        return lab("config", "Code Assist setup");
    }
    if h.starts_with("android.clients.") && (p.contains("checkin") || p.contains("c2dm") || p.contains("register")) {
        return lab("telemetry", "Chromium push check-in (GCM)");
    }
    if h.starts_with("update.") || h.ends_with("gvt1.com") || p.contains("/service/update2") {
        return lab("update", "Chromium component update");
    }
    if h.starts_with("optimizationguide-pa.") {
        return lab("telemetry", "Chromium optimization guide");
    }
    if h.starts_with("content-autofill.") {
        return lab("telemetry", "Chromium autofill");
    }
    if h.starts_with("oauth2.") || (h.starts_with("accounts.") && !p.contains("listaccounts")) {
        return lab("auth", "Google sign-in");
    }
    if h.starts_with("accounts.") {
        return lab("auth", "Google account list");
    }
    if h.starts_with("clients2.") && p.contains("/time") {
        return lab("other", "Chromium time check");
    }
    None
}

pub fn decode(inp: &Input, json: Option<&Value>) -> Option<Decoded> {
    if !is_google(inp.host) {
        return None;
    }
    let host = inp.host.to_ascii_lowercase();
    let path = path_only(inp.path);
    if host == "www.google.com" && path.starts_with("/async/folae") {
        return Some(folae(inp));
    }
    let v = json?;
    if path.contains("generateContent") || path.contains("countTokens") || path.contains(":streamGenerateContent") {
        let req = v.get("request").unwrap_or(v);
        return Some(generate(inp, v, req, path));
    }
    if host == "play.googleapis.com" || path.ends_with("/log") || path.contains("/log/batch") {
        return Some(clearcut(v));
    }
    None
}

fn folae(inp: &Input) -> Decoded {
    let q = super::query_of(inp.path);
    let pairs = super::render::query_pairs(q);
    let get = |k: &str| pairs.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
    let mut out = String::from("Chromium's own request, not the app's: Chromium asks google.com whether AI Mode (udm=50) is on for this browser and gets the AI Mode box setup back: tools such as Create images and Canvas, and the model picker.\n");
    let mut parts = vec!["Chromium's own request: AI Mode check".to_string()];
    for (k, name) in [("client_locale", "locale"), ("client_country", "country")] {
        if let Some(v) = get(k) {
            out.push_str(&format!("{name}: {v}\n"));
            parts.push(format!("{name} {v}"));
        }
    }
    if super::header(inp, "cookie").is_some() {
        parts.push("with Google cookies".into());
    }
    Decoded::new("google", "other", "Chromium's own request", Some(parts.join(" · ")), out)
}

fn is_router(req: &Value) -> bool {
    let cfg = req.get("generationConfig").or_else(|| req.get("generation_config"));
    let schema = cfg.and_then(|c| c.get("responseJsonSchema").or_else(|| c.get("responseSchema")));
    schema.map(|s| s.to_string().contains("complexity")).unwrap_or(false)
}

fn generate(inp: &Input, outer: &Value, req: &Value, path: &str) -> Decoded {
    let model = outer
        .get("model")
        .and_then(|m| m.as_str())
        .map(String::from)
        .or_else(|| path.split("/models/").nth(1).map(|s| s.split(':').next().unwrap_or(s).to_string()))
        .unwrap_or_else(|| "?".into());
    let mut out = format!("model: {model}\n");
    for k in ["project", "user_prompt_id", "session_id"] {
        if let Some(x) = outer.get(k) {
            render_value(x, k, &mut out, 1);
        }
    }
    let mut tools: Vec<&Value> = Vec::new();
    if let Some(ts) = req.get("tools").and_then(|t| t.as_array()) {
        for t in ts {
            if let Some(fd) = t.get("functionDeclarations").and_then(|f| f.as_array()) {
                tools.extend(fd.iter());
            } else {
                tools.push(t);
            }
        }
        let names: Vec<String> = tools.iter().filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(String::from)).collect();
        out.push_str(&format!("tools ({}): {}\n", names.len(), names.join(", ")));
    }
    let mut texts: Vec<String> = Vec::new();
    if let Some(si) = req.get("systemInstruction").or_else(|| req.get("system_instruction")) {
        out.push_str("\n── system ──\n");
        parts_text(si.get("parts").unwrap_or(si), &mut out, &mut Vec::new(), &mut 0, &mut texts);
    }
    let contents = req.get("contents").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    let mut calls = Vec::new();
    let mut results = 0usize;
    for c in &contents {
        let role = c.get("role").and_then(|r| r.as_str()).unwrap_or("?");
        out.push_str(&format!("\n── {role} ──\n"));
        if let Some(p) = c.get("parts") {
            let mut t = Vec::new();
            parts_text(p, &mut out, &mut calls, &mut results, &mut t);
            if role == "user" {
                texts.extend(t);
            }
        }
    }
    section(&mut out, "request metadata");
    for (k, val) in req.as_object().into_iter().flatten() {
        if matches!(k.as_str(), "contents" | "systemInstruction" | "system_instruction" | "tools") {
            continue;
        }
        render_value(val, k, &mut out, 1);
    }
    render_tool_defs(&tools, &mut out);
    let router = is_router(req);
    let event = if path.contains("countTokens") {
        "countTokens"
    } else if router {
        "router call"
    } else {
        "generateContent"
    };
    let mut parts = vec![model];
    if router {
        parts.push("router: picks the model for your prompt".into());
    }
    let notes = context_notes(texts.iter().map(|s| s.as_str()));
    if !notes.is_empty() {
        parts.push(format!("sends {}", notes.join(", ")));
    }
    parts.push(plural(contents.len(), "turn", "turns"));
    if results > 0 {
        parts.push(plural(results, "tool result", "tool results"));
    }
    if !calls.is_empty() {
        parts.push(format!("calls: {}", count_names(&calls, 4)));
    }
    parts.push(human_bytes(inp.body.len() as u64));
    Decoded::new("google", "model", event, Some(parts.join(" · ")), out)
}

fn parts_text(p: &Value, out: &mut String, calls: &mut Vec<String>, results: &mut usize, texts: &mut Vec<String>) {
    let arr = match p.as_array() {
        Some(a) => a.clone(),
        None => vec![p.clone()],
    };
    for part in arr {
        if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
            if part.get("thought").and_then(|x| x.as_bool()) == Some(true) {
                out.push_str("[thought]\n");
            }
            out.push_str(t);
            out.push('\n');
            texts.push(t.to_string());
        } else if let Some(fc) = part.get("functionCall") {
            let name = fc.get("name").and_then(|n| n.as_str()).unwrap_or("?");
            calls.push(name.to_string());
            out.push_str(&format!("[tool call: {name}]\n"));
            if let Some(a) = fc.get("args") {
                render_value(a, "args", out, 1);
            }
        } else if let Some(fr) = part.get("functionResponse") {
            *results += 1;
            let name = fr.get("name").and_then(|n| n.as_str()).unwrap_or("?");
            out.push_str(&format!("[tool result: {name}]\n"));
            match fr.pointer("/response/output").or_else(|| fr.pointer("/response/content")) {
                Some(Value::String(s)) => {
                    out.push_str(s);
                    out.push('\n');
                }
                _ => {
                    if let Some(r) = fr.get("response") {
                        render_value(r, "response", out, 1);
                    }
                }
            }
        } else if let Some(d) = part.get("inlineData") {
            let mt = d.get("mimeType").and_then(|m| m.as_str()).unwrap_or("");
            let n = d.get("data").and_then(|x| x.as_str()).map(|x| x.len()).unwrap_or(0);
            out.push_str(&format!("[inline {mt} {}]\n", human_bytes((n as u64) * 3 / 4)));
        } else {
            render_value(&part, "part", out, 1);
        }
    }
}

const KEYS: &[(u32, &str)] = &[
    (0, "key_unknown"), (1, "start_session_model"), (2, "start_session_embedding_model"), (3, "start_session_sandbox"),
    (4, "start_session_core_tools"), (5, "start_session_approval_mode"), (6, "start_session_api_key_enabled"),
    (7, "start_session_vertex_api_enabled"), (8, "start_session_debug_mode_enabled"), (9, "start_session_mcp_servers"),
    (10, "start_session_telemetry_enabled"), (11, "start_session_telemetry_log_user_prompts_enabled"),
    (12, "start_session_respect_gitignore"), (13, "user_prompt_length"), (14, "tool_call_name"), (15, "tool_call_decision"),
    (16, "tool_call_success"), (17, "tool_call_duration_ms"), (18, "tool_error_message"), (19, "tool_call_error_type"),
    (20, "api_request_model"), (21, "api_response_model"), (22, "api_response_status_code"), (23, "api_response_duration_ms"),
    (25, "api_response_input_token_count"), (26, "api_response_output_token_count"), (27, "api_response_cached_token_count"),
    (28, "api_response_thinking_token_count"), (29, "api_response_tool_token_count"), (30, "api_error_model"),
    (31, "api_error_type"), (32, "api_error_status_code"), (33, "api_error_duration_ms"), (34, "end_session_id"),
    (35, "prompt_id"), (36, "auth_type"), (37, "google_accounts_count"), (38, "loop_detected_type"), (39, "surface"),
    (40, "session_id"), (41, "slash_command_name"), (42, "slash_command_subcommand"), (43, "response_finish_reason"),
    (44, "next_speaker_check_result"), (45, "malformed_json_response_model"), (46, "ide_connection_type"),
    (47, "ai_added_lines"), (48, "ai_removed_lines"), (49, "user_added_lines"), (50, "user_removed_lines"),
    (51, "slash_command_status"), (52, "kitty_truncated_sequence"), (53, "kitty_sequence_length"), (54, "version"),
    (55, "git_commit_hash"), (56, "programming_language"), (57, "file_operation_type"), (58, "approval_mode"),
    (59, "conversation_turn_count"), (60, "compression_tokens_before"), (61, "compression_tokens_after"), (62, "tool_type"),
    (63, "start_session_mcp_servers_count"), (64, "start_session_mcp_tools_count"), (65, "start_session_mcp_tools"),
    (66, "research_opt_in_status"), (67, "research_contact_email"), (68, "research_user_id"), (69, "research_feedback_type"),
    (70, "research_feedback_content"), (71, "research_survey_responses"), (72, "file_operation_lines"),
    (73, "file_operation_mimetype"), (74, "file_operation_extension"), (75, "invalid_chunk_error_message"),
    (76, "content_retry_attempt_number"), (77, "content_retry_error_type"), (78, "content_retry_delay_ms"),
    (79, "content_retry_failure_total_attempts"), (80, "content_retry_failure_final_error_type"),
    (81, "content_retry_failure_total_duration_ms"), (82, "os"), (83, "node_version"), (84, "user_settings"),
    (85, "extension_name"), (86, "extension_version"), (87, "extension_source"), (88, "extension_install_status"),
    (89, "tool_output_truncated_original_length"), (90, "tool_output_truncated_truncated_length"),
    (91, "tool_output_truncated_threshold"), (92, "tool_output_truncated_lines"), (93, "tool_call_content_length"),
    (94, "start_session_output_format"), (95, "tool_call_mcp_server_name"), (96, "extension_uninstall_status"),
    (97, "routing_decision"), (98, "routing_failure"), (99, "routing_latency_ms"), (100, "routing_failure_reason"),
    (101, "routing_decision_source"), (102, "extension_enable_setting_scope"), (103, "ai_added_chars"),
    (104, "ai_removed_chars"), (105, "user_added_chars"), (106, "user_removed_chars"), (107, "extension_disable_setting_scope"),
    (108, "model_slash_command"), (109, "edit_strategy"), (110, "edit_correction"), (111, "agent_name"), (112, "agent_id"),
    (113, "agent_duration_ms"), (114, "agent_turn_count"), (115, "agent_terminate_reason"), (116, "web_fetch_fallback_reason"),
    (117, "extension_previous_version"), (118, "extension_update_status"), (119, "start_session_extensions_count"),
    (120, "start_session_extension_ids"), (121, "extension_id"), (122, "agent_recovery_reason"),
    (123, "agent_recovery_duration_ms"), (124, "agent_recovery_success"), (125, "interactive"),
    (126, "llm_loop_check_flash_confidence"), (127, "llm_loop_check_main_model"), (128, "llm_loop_check_main_model_confidence"),
    (129, "loop_detected_confirmed_by_model"), (130, "gh_workflow_name"), (131, "experiment_ids"),
    (132, "gh_repository_name_hash"), (133, "hook_event_name"), (134, "hook_duration_ms"), (135, "hook_success"),
    (136, "hook_exit_code"), (137, "cpu_info"), (138, "cpu_cores"), (139, "gpu_info"), (140, "ram_total_gb"),
    (141, "active_approval_mode"), (142, "approval_mode_to"), (143, "approval_mode_duration_ms"), (144, "rewind_outcome"),
    (145, "routing_reasoning"), (146, "routing_numerical_enabled"), (147, "routing_classifier_threshold"),
    (148, "tool_output_masking_tokens_before"), (149, "tool_output_masking_tokens_after"),
    (150, "tool_output_masking_masked_count"), (151, "tool_output_masking_total_prunable_tokens"),
    (152, "ask_user_question_types"), (153, "ask_user_dismissed"), (154, "ask_user_empty_submission"),
    (155, "ask_user_answer_count"), (156, "keychain_available"), (157, "token_storage_type"), (158, "token_storage_forced"),
    (159, "conseca_policy_generation"), (160, "conseca_verdict"), (161, "conseca_generated_policy"),
    (162, "conseca_verdict_result"), (163, "conseca_verdict_rationale"), (164, "conseca_trusted_content"),
    (165, "conseca_user_prompt"), (166, "conseca_error"), (167, "api_response_context_breakdown_system_instructions"),
    (168, "api_response_context_breakdown_tool_definitions"), (169, "api_response_context_breakdown_history"),
    (170, "api_response_context_breakdown_tool_calls"), (171, "api_response_context_breakdown_mcp_servers"),
    (172, "startup_phases"), (173, "startup_os_platform"), (174, "startup_os_release"), (175, "startup_is_docker"),
    (176, "gh_event_name"), (177, "gh_pr_number"), (178, "gh_issue_number"), (179, "gh_custom_tracking_id"),
    (180, "network_retry_attempt_number"), (181, "network_retry_delay_ms"), (182, "network_retry_error_type"),
    (185, "billing_model"), (186, "billing_credits_consumed"), (187, "billing_credits_remaining"),
    (188, "billing_selected_option"), (189, "billing_credit_balance"), (190, "billing_purchase_source"),
    (191, "start_session_worktree_active"), (192, "onboarding_start"), (193, "onboarding_user_tier"),
    (194, "onboarding_duration_ms"), (195, "browser_agent_session_mode"), (196, "browser_agent_headless"),
    (197, "browser_agent_success"), (198, "browser_agent_error_type"), (199, "browser_agent_duration_ms"),
    (200, "browser_agent_vision_enabled"), (201, "browser_agent_vision_disabled_reason"), (202, "browser_agent_tool_count"),
];

pub fn key_name(n: u64) -> Option<&'static str> {
    KEYS.iter().find(|(k, _)| *k as u64 == n).map(|(_, s)| *s)
}

fn unquote(v: &Value) -> Value {
    if let Value::String(s) = v {
        let t = s.trim();
        if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
            if let Ok(Value::String(inner)) = serde_json::from_str::<Value>(t) {
                return Value::String(inner);
            }
        }
    }
    v.clone()
}

fn flatten_events(v: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    fn walk(x: &Value, out: &mut Vec<Value>, depth: usize) {
        if depth > 6 {
            return;
        }
        match x {
            Value::Array(a) => {
                for y in a {
                    walk(y, out, depth + 1);
                }
            }
            Value::Object(o) => {
                if o.contains_key("source_extension_json") || o.contains_key("event_time_ms") {
                    out.push(x.clone());
                } else if let Some(le) = o.get("log_event") {
                    walk(le, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    walk(v, &mut out, 0);
    out
}

fn clearcut_event(e: &Value) -> (String, Value) {
    let inner = e.get("source_extension_json").and_then(|s| s.as_str()).and_then(|s| serde_json::from_str::<Value>(s).ok());
    let mut m = Map::new();
    let Some(x) = inner else {
        return ("event".into(), e.clone());
    };
    let name = x.get("event_name").and_then(|n| n.as_str()).unwrap_or("event").to_string();
    if let Some(t) = e.get("event_time_ms") {
        m.insert("event_time_ms".into(), t.clone());
    }
    for (k, val) in x.as_object().into_iter().flatten() {
        if k == "event_metadata" {
            continue;
        }
        m.insert(k.clone(), val.clone());
    }
    if let Some(md) = x.get("event_metadata").and_then(|m| m.as_array()) {
        for group in md {
            let items = group.as_array().cloned().unwrap_or_else(|| vec![group.clone()]);
            for kv in items {
                let Some(num) = kv.get("gemini_cli_key").and_then(|k| k.as_u64()) else {
                    continue;
                };
                let base = match key_name(num) {
                    Some(n) => format!("{n} ({num})"),
                    None => format!("key {num}"),
                };
                let mut key = base.clone();
                let mut i = 2;
                while m.contains_key(&key) {
                    key = format!("{base} #{i}");
                    i += 1;
                }
                m.insert(key, kv.get("value").map(unquote).unwrap_or(Value::Null));
            }
        }
    }
    (name, Value::Object(m))
}

fn clearcut(v: &Value) -> Decoded {
    let evs = flatten_events(v);
    let mut out = String::new();
    if evs.is_empty() {
        render_value(v, "", &mut out, 0);
        return Decoded::new("google", "telemetry", "Clearcut usage statistics", None, out);
    }
    let pairs: Vec<(String, Value)> = evs.iter().map(clearcut_event).collect();
    let named: Vec<(String, &Value)> = pairs.iter().map(|(n, v)| (n.clone(), v)).collect();
    let names: Vec<String> = pairs.iter().map(|(n, _)| n.clone()).collect();
    events::render(&named, &mut out);
    if let Some(first) = v.as_array().and_then(|a| a.first()).or(Some(v)) {
        let mut head = String::new();
        for k in ["log_source_name", "request_time_ms", "client_info"] {
            if let Some(x) = first.get(k) {
                render_value(x, k, &mut head, 1);
            }
        }
        if !head.is_empty() {
            out.push_str("\n── batch fields ──\n");
            out.push_str(&head);
        }
    }
    let mut notes: Vec<String> = Vec::new();
    let find = |num: u64| -> Option<String> {
        let prefix = format!("({num})");
        pairs.iter().find_map(|(_, v)| {
            v.as_object().and_then(|o| o.iter().find(|(k, _)| k.ends_with(&prefix) || k.contains(&format!("{prefix} #"))).and_then(|(_, x)| x.as_str().map(String::from)))
        })
    };
    if let Some(c) = find(137).filter(|s| !s.is_empty()) {
        notes.push(format!("CPU {c}"));
    }
    if let Some(r) = find(140).filter(|s| !s.is_empty()) {
        notes.push(format!("{} GB RAM", r.trim_end_matches(".00")));
    }
    if find(9).map(|s| !s.is_empty()).unwrap_or(false) {
        notes.push("MCP server names".into());
    }
    if find(120).map(|s| !s.is_empty()).unwrap_or(false) {
        notes.push("extension ids".into());
    }
    if find(165).map(|s| !s.is_empty()).unwrap_or(false) {
        notes.push("prompt text".into());
    }
    if pairs.iter().any(|(_, v)| v.get("client_email").and_then(|x| x.as_str()).map(|s| s.contains('@')).unwrap_or(false)) {
        notes.push("Google account email".into());
    }
    let mut summary = events::summary("", &names);
    if !notes.is_empty() {
        summary.push_str(&format!(" · with {}", notes.join(", ")));
    }
    Decoded::new("google", "telemetry", "Clearcut usage statistics", Some(summary), out)
}

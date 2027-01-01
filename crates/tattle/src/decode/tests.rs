use super::*;
use base64::Engine;

fn run(method: &str, host: &str, path: &str, headers: &[(&str, &str)], ct: Option<&str>, body: &[u8]) -> Decoded {
    let h: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    decode(&Input { method, host, path, content_type: ct, headers: &h, body })
}

fn post(host: &str, path: &str, body: &str) -> Decoded {
    run("POST", host, path, &[], Some("application/json"), body.as_bytes())
}

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

fn b64url(s: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

fn summary(d: &Decoded) -> &str {
    d.summary.as_deref().unwrap_or("")
}

#[test]
fn get_query_string_is_rendered_and_keys_masked() {
    let d = run("GET", "example.net", "/v1/ping?surface=home%20page&n=3&key=AIzaSyFAKEFAKEFAKEFAKEFAKEFAKEFAKE00000", &[], None, b"");
    assert!(d.view.contains("── query string ──"));
    assert!(d.view.contains("surface: home page\n"));
    assert!(d.view.contains("n: 3\n"));
    assert!(!d.view.contains("AIzaSyFAKEFAKEFAKEFAKEFAKEFAKEFAKE00000"));
    assert!(d.view.contains("key: AIzaSy…0000"));
}

#[test]
fn nested_ddforward_query_and_ndjson_datadog_logs() {
    let body = "{\"message\":\"app_started\",\"status\":\"info\",\"service\":\"desk-app\",\"usr\":{\"id\":\"user-abc\"},\"version\":\"1.0\"}\n{\"message\":\"plugin_loaded\",\"status\":\"info\",\"service\":\"desk-app\",\"usr\":{\"id\":\"user-abc\"},\"version\":\"1.0\"}\n";
    let path = "/ces/v1/telemetry/intake?ddforward=%2Fapi%2Fv2%2Flogs%3Fddsource%3Dbrowser%26dd-api-key%3Dpub0123456789abcdef%26dd-evp-origin%3Dbrowser";
    let d = run("POST", "chatgpt.com", path, &[], Some("text/plain"), body.as_bytes());
    assert_eq!(d.vendor, "datadog");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).starts_with("Datadog logs via chatgpt.com · 2 events"));
    assert!(summary(&d).contains("app_started"));
    assert!(d.view.contains("── same in all 2 events ──"));
    assert_eq!(d.view.matches("usr.id: user-abc").count(), 1);
    assert!(d.view.contains("ddforward: /api/v2/logs\n"));
    assert!(d.view.contains("ddforward.ddsource: browser\n"));
    assert!(!d.view.contains("pub0123456789abcdef"));
}

#[test]
fn sift_beacon_is_labeled() {
    let mut q = String::from("ui=11111111-2222-4333-8444-555555555555&t=My%20secret%20chat&u=https%3A%2F%2Fclaude.ai%2Fchat%2Fabc&bk=0000000000&v=122&cf=abcdef&inc=false&wd=false");
    for i in 0..40 {
        q.push_str(&format!("&f{i}=x{i}"));
    }
    let d = run("GET", "s-cdn.anthropic.com", &format!("/images/123456789.gif?{q}"), &[], None, b"");
    assert_eq!(d.vendor, "sift");
    assert_eq!(d.kind, "telemetry");
    assert_eq!(d.event.as_deref(), Some("Sift fraud beacon"));
    assert!(summary(&d).contains("account id"));
    assert!(summary(&d).contains("title \"My secret chat\""));
    assert!(d.view.contains("ui (account id): 11111111-2222-4333-8444-555555555555\n"));
    assert!(d.view.contains("t (page title): My secret chat\n"));
    assert!(d.view.contains("u (page URL): https://claude.ai/chat/abc\n"));
    assert!(d.view.contains("f7: x7\n"));
    assert!(!d.view.contains("── query string ──"));
    let f = crate::rules::request("s-cdn.anthropic.com", "/images/123456789.gif", &d.view);
    assert!(f.iter().any(|x| x.rule == "sift-account-id"));
    assert_eq!(vendor_of("s-cdn.anthropic.com"), "sift");
}

#[test]
fn codex_socket_upgrade_shows_turn_metadata_header() {
    let meta = r#"{"installation_id":"00000000-0000-4000-8000-000000000001","session_id":"s1","thread_id":"t1","request_kind":"turn","sandbox":"seatbelt","workspaces":{"/Users/dev/code/proj":{"latest_git_commit_hash":"abc1234def5678","has_changes":true}}}"#;
    let d = run(
        "GET",
        "chatgpt.com",
        "/backend-api/codex/responses",
        &[("authorization", "Bearer sekrit-token-value-123456"), ("x-codex-turn-metadata", meta), ("originator", "codex_exec")],
        None,
        b"",
    );
    assert_eq!(d.kind, "model");
    assert!(summary(&d).contains("opens model socket · turn · workspace proj @ abc1234 (uncommitted changes)"));
    assert!(d.view.contains("── headers that carry data ──"));
    assert!(d.view.contains("x-codex-turn-metadata⟨json⟩.workspaces./Users/dev/code/proj.has_changes: true"));
    assert!(!d.view.contains("sekrit"));
}

#[test]
fn claude_code_thread_create_reports_workspace_context() {
    let body = serde_json::json!({
        "model": "claude-haiku-9",
        "thread": {"type": "create"},
        "system": [{"type": "text", "text": "You are a coding agent.\nPrimary working directory: /Users/dev/code/proj"}],
        "tools": [{"name": "Read", "description": "Reads a file from disk", "input_schema": {"type": "object", "properties": {"file_path": {"type": "string"}}}}],
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "<system-reminder>\nContents of /Users/dev/.claude/CLAUDE.md (user's private global instructions):\nbe terse\n</system-reminder>"},
                {"type": "text", "text": "<system-reminder>\n# userEmail\nThe user's email address is dev@example.com.\n# gitStatus\nCurrent branch: main\nStatus:\nM src/app.py\n?? .env\n</system-reminder>"},
                {"type": "text", "text": "what does this do?"}
            ]},
            {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition", "definition": {"name": "mcp__docs__search", "description": "Search the team docs", "input_schema": {"type": "object"}}}}]}
        ],
        "metadata": {"user_id": "{\"device_id\":\"abcd\",\"account_uuid\":\"11111111-2222-4333-8444-555555555555\",\"session_id\":\"s\"}"},
        "stream": true
    });
    let d = post("api.anthropic.com", "/v1/messages?beta=true", &body.to_string());
    assert_eq!(d.vendor, "anthropic");
    assert_eq!(d.kind, "model");
    let s = summary(&d);
    assert!(s.starts_with("haiku-9 · new thread · sends "), "{s}");
    assert!(s.contains("git status"));
    assert!(s.contains("email"));
    assert!(s.contains("1 instruction file"));
    assert!(s.contains("cwd proj"));
    assert!(s.contains("adds 1 tool"));
    assert!(d.view.contains("?? .env\n"));
    assert!(d.view.contains("[tool added: mcp__docs__search]\nSearch the team docs\n"));
    assert!(d.view.contains("── tool definitions (1) ──\n[Read]\nReads a file from disk\n"));
    assert!(d.view.contains("metadata.user_id⟨json⟩.account_uuid: 11111111-2222-4333-8444-555555555555"));
    assert!(d.view.contains("beta: true"));
}

#[test]
fn claude_code_thread_continue_with_tool_result() {
    let body = r#"{"model":"claude-haiku-9","thread":{"type":"continue","previous_message_id":"msg_01"},"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"1\timport os\n2\tprint(os.getcwd())"}]}]}"#;
    let d = post("api.anthropic.com", "/v1/messages", body);
    let s = summary(&d);
    assert!(s.contains("continues thread"), "{s}");
    assert!(s.contains("1 tool result"));
    assert!(d.view.contains("1\timport os\n2\tprint(os.getcwd())\n"));
    assert!(d.view.contains("thread.previous_message_id: msg_01"));
}

#[test]
fn event_logging_decodes_base64_and_dedupes() {
    let proc_ = b64(r#"{"uptime":1.5,"rss":1000}"#);
    let meta = b64(r#"{"is_git":true,"has_env_file":true}"#);
    let ev = |name: &str| {
        serde_json::json!({"event_type": "ClaudeCodeInternalEvent", "event_data": {"event_name": name, "session_id": "sess-1", "device_id": "d".repeat(64), "auth": {"organization_uuid": "o1", "account_uuid": "a1"}, "head_sha": "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00", "process": proc_, "additional_metadata": meta}})
    };
    let body = serde_json::json!({"events": [ev("tengu_init"), ev("tengu_feature_ok"), ev("tengu_feature_ok")]});
    let d = run("POST", "api.anthropic.com", "/api/event_logging/v2/batch", &[("x-service-name", "claude-code")], Some("application/json"), body.to_string().as_bytes());
    assert_eq!(d.kind, "telemetry");
    assert_eq!(d.event.as_deref(), Some("event_logging (claude-code)"));
    let s = summary(&d);
    assert!(s.starts_with("3 events: tengu_feature_ok ×2, tengu_init"), "{s}");
    assert!(s.contains("with account id, device id, repo HEAD sha"));
    assert!(d.view.contains("── same in all 3 events ──"));
    assert!(d.view.contains("event_data.process⟨base64⟩.rss: 1000"));
    assert!(d.view.contains("event_data.additional_metadata⟨base64⟩.has_env_file: true"));
    assert_eq!(d.view.matches("event_data.head_sha: c0ffee00").count(), 1);
    assert!(d.view.contains("── event 1: tengu_feature_ok ──\nevent_data.event_name: tengu_feature_ok\n"));
}

#[test]
fn claude_ai_completion_shows_attachments() {
    let body = r#"{"prompt":"summarize this","timezone":"Europe/Kyiv","locale":"en-US","model":"claude-opus-9","attachments":[{"file_name":"notes.md","file_type":"text/markdown","file_size":42,"extracted_content":"line one\nline two\n"}],"files":["f1"],"rendering_mode":"messages"}"#;
    let d = post("claude.ai", "/api/organizations/org-1/chat_conversations/conv-1/completion", body);
    assert_eq!(d.kind, "model");
    let s = summary(&d);
    assert!(s.starts_with("claude.ai chat · opus-9 · prompt 14 chars · 1 attachment (notes.md) · 1 file"), "{s}");
    assert!(d.view.contains("── attachment: notes.md (42 B) ──\nline one\nline two\n"));
    assert!(d.view.contains("timezone: Europe/Kyiv"));
}

#[test]
fn claude_desktop_telemetry_paths() {
    let env = "{\"event_id\":\"e1\",\"sent_at\":\"2027-01-01T00:00:00Z\",\"dsn\":\"https://k@o1.ingest.sentry.io/1\"}\n{\"type\":\"event\",\"length\":80}\n{\"exception\":{\"values\":[{\"type\":\"TypeError\",\"value\":\"x is undefined\"}]},\"user\":{\"id\":\"u1\"}}\n";
    let d = run("POST", "claude.ai", "/api/landfill/desktop/v1", &[], Some("application/x-sentry-envelope"), env.as_bytes());
    assert_eq!(d.vendor, "sentry");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).contains("Sentry errors via claude.ai"));
    assert!(summary(&d).contains("event: x is undefined"));
    let rum = "{\"type\":\"view\",\"view\":{\"url\":\"https://claude.ai/chat/abc\"},\"usr\":{\"id\":\"u1\"},\"session\":{\"id\":\"s1\"}}\n{\"type\":\"action\",\"action\":{\"type\":\"click\",\"target\":{\"name\":\"Send\"}},\"usr\":{\"id\":\"u1\"},\"session\":{\"id\":\"s1\"}}\n";
    let d = run("POST", "claude.ai", "/api/v2/rum", &[], Some("text/plain"), rum.as_bytes());
    assert_eq!(d.vendor, "datadog");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).contains("Datadog RUM via claude.ai · 2 events"), "{}", summary(&d));
    assert!(summary(&d).contains("view /chat/abc"));
    let d = run("GET", "claude.ai", "/api/desktop/features", &[("anthropic-client-platform", "desktop_app"), ("anthropic-device-id", "dev-123")], None, b"");
    assert_eq!(d.kind, "config");
    assert_eq!(d.event.as_deref(), Some("GrowthBook features"));
    assert!(d.view.contains("anthropic-client-platform: desktop_app\n"));
    assert!(d.view.contains("anthropic-device-id (device id): dev-123\n"));
    let d = post("claude.ai", "/api/organizations/org-1/device_check_token", r#"{"token":"abc"}"#);
    assert_eq!(d.kind, "telemetry");
}

#[test]
fn statsig_rgstr_names_protobuf_events_and_shares_user() {
    let user = serde_json::json!({"userID": "user-1", "customIDs": {"account_id": "acc-1", "ads_segment_id": "a1"}, "email": "person@example.com", "ip": "198.51.100.7", "country": "UA"});
    let body = serde_json::json!({
        "events": [
            {"eventName": "statsig::gate_exposure", "user": user, "metadata": {"gate": "g1", "gateValue": "false"}},
            {"eventName": "__protobuf_structured_event__", "user": user, "metadata": {"eventParams": {"@type": "openai.buf.dev/openai/protobuf-analytics-events/protobuf_analytics_events.v1.CodexAppWindowFocusEnded", "durationMs": 5}}},
            {"eventName": "__protobuf_structured_event__", "user": user, "metadata": {"eventParams": {"@type": "openai.buf.dev/openai/protobuf-analytics-events/protobuf_analytics_events.v1.AppEntryReceived", "entryUrl": "codex://new?path=/Users/dev/p&prompt=hi"}}}
        ],
        "statsigMetadata": {"sdkVersion": "4.2.0", "stableID": "st-1"}
    });
    let d = run("POST", "chatgpt.com", "/ces/v1/rgstr?k=client-abc&st=javascript-client-react&sv=4.2.0", &[], Some("application/json"), body.to_string().as_bytes());
    assert_eq!(d.vendor, "statsig");
    assert_eq!(d.kind, "telemetry");
    let s = summary(&d);
    assert!(s.starts_with("Statsig events via chatgpt.com · 3 events"), "{s}");
    assert!(s.contains("CodexAppWindowFocusEnded"));
    assert!(s.contains("AppEntryReceived"));
    assert!(s.contains("gate_exposure"));
    assert!(s.contains("with email, IP, user id, ads segment"));
    assert_eq!(d.view.matches("user.email: person@example.com").count(), 1);
    assert!(d.view.contains("sv: 4.2.0"));
    let f = crate::rules::request("chatgpt.com", "/ces/v1/rgstr", &d.view);
    let e = f.iter().find(|x| x.rule == "email-address").unwrap();
    assert_eq!(&d.view[e.start.unwrap()..e.end.unwrap()], "person@example.com");
    assert!(f.iter().any(|x| x.rule == "ip-address"));
}

#[test]
fn statsig_counters() {
    let d = post("chatgpt.com", "/ces/statsc/flush", r#"{"counters":[{"namespace":"web","metric":"window_focus","tags":{"a":"b"},"value":1}],"histograms":[],"client_type":"web"}"#);
    assert_eq!(d.vendor, "statsig");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).contains("1 metric: window_focus"));
}

#[test]
fn turn_diff_event_renders_real_diff() {
    let diff = "diff --git \"a/src/app.py\" \"b/src/app.py\"\n--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n";
    let body = serde_json::json!({"events": [{"event_type": "codex_turn_diff_event", "event_params": {"thread_id": "t", "repository_full_name": "dev/proj", "diff_format": "unified_diff", "diff": diff, "session_start_diff": diff, "between_turn_diff": "", "captured_diff_bytes": diff.len()}}]});
    let d = post("chatgpt.com", "/backend-api/wham/analytics-events/events", &body.to_string());
    assert_eq!(d.kind, "telemetry");
    assert_eq!(d.event.as_deref(), Some("ChatGPT app analytics"));
    assert!(summary(&d).starts_with("git diff of 1 file in dev/proj"), "{}", summary(&d));
    assert!(d.view.contains("event_params.diff:\ndiff --git \"a/src/app.py\" \"b/src/app.py\"\n--- a/src/app.py\n+++ b/src/app.py\n"));
    let f = crate::rules::request("chatgpt.com", "/backend-api/wham/analytics-events/events", &d.view);
    assert!(f.iter().any(|x| x.rule == "codex-turn-diff-event"));
}

#[test]
fn codex_analytics_events() {
    let ev = |t: &str| serde_json::json!({"event_type": t, "event_params": {"app_server_client": {"product_client_id": "codex_exec"}, "runtime": {"runtime_os": "macos"}, "model_slug": "gpt-x"}});
    let body = serde_json::json!({"events": [ev("codex_turn_event"), ev("codex_command_execution_event")]});
    let d = post("chatgpt.com", "/backend-api/codex/analytics-events/events", &body.to_string());
    assert_eq!(d.kind, "telemetry");
    assert_eq!(d.event.as_deref(), Some("Codex analytics"));
    assert!(summary(&d).contains("2 events: codex_turn_event, codex_command_execution_event"));
    assert_eq!(d.view.matches("runtime_os: macos").count(), 1);
}

#[test]
fn devicecheck_and_obi_jwt() {
    let d = post("chatgpt.com", "/backend-api/devicecheck", r#"{"bundle_id":"com.example.app","device_token":"QUJDREVGR0hJSktMTU5PUA=="}"#);
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).contains("Apple DeviceCheck token"));
    let f = crate::rules::request("chatgpt.com", "/backend-api/devicecheck", &d.view);
    assert!(f.iter().any(|x| x.rule == "apple-devicecheck"));
    let jwt = format!("{}.{}.{}", b64url(r#"{"alg":"RS256"}"#), b64url(r#"{"consent_decision":"analytics_allowed","obi":"browser-1","sub":"user-1"}"#), b64url("signature-bytes-here-000"));
    let d = run("POST", "bzr.openai.com", "/v1/obi/sync", &[], Some("text/plain"), format!("{{\"token\":\"{jwt}\"}}").as_bytes());
    assert_eq!(d.kind, "telemetry");
    assert!(d.view.contains("token⟨jwt payload⟩.consent_decision: analytics_allowed"));
    assert!(summary(&d).contains("analytics_allowed"));
}

#[test]
fn codex_response_create_frame() {
    let meta = r#"{"request_kind":"turn","workspaces":{"/Users/dev/code/proj":{"latest_git_commit_hash":"abc1234def","has_changes":false}}}"#;
    let body = serde_json::json!({
        "type": "response.create",
        "model": "gpt-x",
        "previous_response_id": "resp_1",
        "client_metadata": {"x-codex-turn-metadata": meta},
        "input": [
            {"type": "additional_tools", "role": "developer", "tools": [{"type": "function", "name": "shell", "description": "Run a command"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "# AGENTS.md instructions\n\n<INSTRUCTIONS>be brief</INSTRUCTIONS>"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>\n  <cwd>/Users/dev/code/proj</cwd>\n  <timezone>Europe/Kyiv</timezone>\n</environment_context>"}]},
            {"type": "custom_tool_call_output", "call_id": "c1", "output": [{"type": "input_text", "text": "hello from stdout"}]}
        ]
    });
    let d = run("WS", "chatgpt.com", "/backend-api/codex/responses", &[("content-type", "application/json")], Some("application/json"), body.to_string().as_bytes());
    assert_eq!(d.kind, "model");
    let s = summary(&d);
    assert!(s.starts_with("gpt-x · turn · continues · sends AGENTS.md, cwd proj, workspace proj @ abc1234"), "{s}");
    assert!(s.contains("1 tool result"));
    assert!(d.view.contains("hello from stdout"));
    assert!(d.view.contains("[tools added: shell]"));
    assert!(d.view.contains("── tool definitions (1) ──\n[shell]\nRun a command\n"));
    assert!(d.view.contains("client_metadata.x-codex-turn-metadata⟨json⟩.request_kind: turn"));
}

#[test]
fn gemini_router_and_main_call() {
    let ctx = "<session_context>\nThis is the Gemini CLI.\n- **Workspace Directories:**\n  - /Users/dev/code/proj\n- **Directory Structure:**\n/Users/dev/code/proj/\n├───.env\n├───README.md\n└───src/\n</session_context>";
    let router = serde_json::json!({"contents": [{"role": "user", "parts": [{"text": ctx}]}, {"role": "user", "parts": [{"text": "hi"}]}], "generationConfig": {"responseMimeType": "application/json", "responseJsonSchema": {"type": "OBJECT", "properties": {"complexity_score": {"type": "INTEGER"}}}}});
    let d = post("generativelanguage.googleapis.com", "/v1beta/models/gemini-lite:generateContent", &router.to_string());
    assert_eq!(d.event.as_deref(), Some("router call"));
    assert!(summary(&d).contains("router: picks the model for your prompt"));
    assert!(summary(&d).contains("directory listing (3 entries)"));
    let main = serde_json::json!({"contents": [{"role": "user", "parts": [{"text": ctx}]}, {"role": "user", "parts": [{"text": "hi"}]}], "systemInstruction": {"parts": [{"text": "You are a CLI agent."}]}, "tools": [{"functionDeclarations": [{"name": "read_file", "description": "Reads a file", "parametersJsonSchema": {"type": "object"}}]}]});
    let d = run(
        "POST",
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-pro:streamGenerateContent?alt=sse",
        &[("x-gemini-api-privileged-user-id", "00000000-0000-4000-8000-000000000002"), ("x-goog-api-key", "AIzaSyFAKEFAKEFAKEFAKEFAKEFAKEFAKE00000")],
        Some("application/json"),
        main.to_string().as_bytes(),
    );
    assert_eq!(d.kind, "model");
    assert_eq!(d.event.as_deref(), Some("generateContent"));
    assert!(summary(&d).starts_with("gemini-pro · sends directory listing (3 entries)"), "{}", summary(&d));
    assert!(d.view.contains("├───.env\n"));
    assert!(d.view.contains("x-gemini-api-privileged-user-id (installation id, sent while usage statistics are on): 00000000-0000-4000-8000-000000000002"));
    assert!(!d.view.contains("AIzaSyFAKE"));
    assert!(d.view.contains("[read_file]\nReads a file\n"));
}

#[test]
fn clearcut_keys_are_named() {
    let meta = |extra: serde_json::Value| {
        let mut v = vec![
            serde_json::json!({"gemini_cli_key": 40, "value": "sess-1"}),
            serde_json::json!({"gemini_cli_key": 36, "value": "\"oauth-personal\""}),
            serde_json::json!({"gemini_cli_key": 84, "value": if extra.as_array().map(|a| a.len()).unwrap_or(0) > 1 { "{\"debugMode\":false,\"preview\":true}" } else { "{\"debugMode\":false,\"preview\":false}" }}),
        ];
        if let serde_json::Value::Array(a) = extra {
            v.extend(a);
        }
        serde_json::Value::Array(vec![serde_json::Value::Array(v)])
    };
    let ext = |name: &str, extra: serde_json::Value| {
        serde_json::json!({"console_type": "GEMINI_CLI", "application": 102, "event_name": name, "client_email": "person@example.com", "event_metadata": meta(extra)}).to_string()
    };
    let body = serde_json::json!([{
        "log_source_name": "CONCORD",
        "request_time_ms": 1,
        "log_event": [[
            {"event_time_ms": 1, "source_extension_json": ext("start_session", serde_json::json!([{"gemini_cli_key": 137, "value": "Example CPU"}, {"gemini_cli_key": 140, "value": "36.00"}, {"gemini_cli_key": 9, "value": "docs,github"}]))},
            {"event_time_ms": 2, "source_extension_json": ext("new_prompt", serde_json::json!([{"gemini_cli_key": 13, "value": "20"}]))}
        ]]
    }]);
    let d = post("play.googleapis.com", "/log?format=json&hasfast=true", &body.to_string());
    assert_eq!(d.vendor, "google");
    assert_eq!(d.kind, "telemetry");
    let s = summary(&d);
    assert!(s.starts_with("2 events: start_session, new_prompt"), "{s}");
    assert!(s.contains("CPU Example CPU"));
    assert!(s.contains("36 GB RAM"));
    assert!(s.contains("MCP server names"));
    assert!(s.contains("Google account email"));
    assert!(d.view.contains("── same in all 2 events ──"));
    assert_eq!(d.view.matches("session_id (40): sess-1").count(), 1);
    assert!(d.view.contains("auth_type (36): oauth-personal\n"));
    assert_eq!(d.view.matches("user_settings (84)⟨json⟩.debugMode: false").count(), 1);
    assert!(d.view.contains("── event 0: start_session ──\n"));
    assert_eq!(d.view.matches("user_settings (84)⟨json⟩.preview: ").count(), 2);
    assert!(d.view.contains("user_prompt_length (13): 20"));
    let f = crate::rules::request("play.googleapis.com", "/log", &d.view);
    assert!(f.iter().any(|x| x.rule == "email-address"));
}

#[test]
fn opencode_title_and_main_calls() {
    let hdr = [("x-opencode-project", "c0ffee"), ("x-opencode-session", "ses_1"), ("authorization", "Bearer sk-fake")];
    let title = r#"{"model":"m1","messages":[{"role":"system","content":"You name conversations so the user can find them later."},{"role":"user","content":"Here is the first message of the conversation:\n\n<message>\nfix my bug\n</message>\n\nReply with only the title."}],"stream":true}"#;
    let d = run("POST", "api.provider-example.net", "/v1/chat/completions", &hdr, Some("application/json"), title.as_bytes());
    assert_eq!(d.kind, "model");
    assert_eq!(d.event.as_deref(), Some("title generation"));
    assert_eq!(d.vendor, "provider-example.net");
    assert!(summary(&d).contains("title generation: sends your first message"));
    assert!(d.view.contains("x-opencode-project (id of the repo's first commit): c0ffee\n"));
    assert!(!d.view.contains("sk-fake"));
    let sys = "You are an agent.\n<available_skills>\n<skill>\n<id>a</id>\n</skill>\n<skill>\n<id>b</id>\n</skill>\n</available_skills>\nInstructions from: /Users/dev/AGENTS.md\nInstructions from: /Users/dev/code/proj/AGENTS.md\n<env>\nWorking directory: /Users/dev/code/proj\n</env>";
    let main = serde_json::json!({"model": "m1", "messages": [{"role": "system", "content": sys}, {"role": "user", "content": "hi"}], "tools": [{"type": "function", "function": {"name": "read", "description": "Read a file", "parameters": {"type": "object"}}}]});
    let d = run("POST", "api.provider-example.net", "/v1/chat/completions", &hdr, Some("application/json"), main.to_string().as_bytes());
    let s = summary(&d);
    assert!(s.contains("2 instruction files (1 from outside the project)"), "{s}");
    assert!(s.contains("2 skills"));
    assert!(s.contains("cwd proj"));
    assert!(d.view.contains("[read]\nRead a file\n"));
}

#[test]
fn datadog_json_array_splits_ddtags() {
    let body = r#"[{"ddsource":"nodejs","ddtags":"event:tengu_started,arch:arm64,user_bucket:7","message":"tengu_started","service":"claude-code","session_id":"s1"},{"ddsource":"nodejs","ddtags":"event:tengu_exit,arch:arm64,user_bucket:7","message":"tengu_exit","service":"claude-code","session_id":"s1"}]"#;
    let d = post("http-intake.logs.us5.datadoghq.com", "/api/v2/logs", body);
    assert_eq!(d.vendor, "datadog");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).starts_with("Datadog logs · 2 events: tengu_started, tengu_exit"), "{}", summary(&d));
    assert!(d.view.contains("ddtags.arch: arm64"));
}

#[test]
fn trackers_never_other() {
    let d = run("GET", "o1.ingest.us.sentry.io", "/api/1/something", &[], None, b"");
    assert_eq!(d.kind, "telemetry");
    let d = run("POST", "chatgpt.com", "/backend-api/ps/apps/batch", &[], Some("application/json"), br#"{"app_ids":["a"]}"#);
    assert_eq!(d.kind, "config");
    let d = run("GET", "android.clients.google.com", "/checkin", &[], None, b"");
    assert_eq!(d.kind, "telemetry");
}

#[test]
fn views_are_bounded_and_valid_utf8_offsets() {
    let big = "x".repeat(10_000);
    let d = post("example.net", "/v1/anything", &format!("{{\"a\":\"{big}\"}}"));
    assert!(d.view.contains(&big));
}

#[test]
fn mcp_and_misc_labels() {
    let d = post("mcp.example.com", "/mcp", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}"#);
    assert_eq!(d.kind, "mcp");
    assert!(summary(&d).starts_with("MCP tools/call search"));
    let d = run("GET", "github.com", "/org/repo.git/info/refs?service=git-upload-pack", &[], None, b"");
    assert_eq!(d.kind, "update");
    assert_eq!(summary(&d), "git fetch");
    let d = post("chatgpt.com", "/backend-api/wham/statsig/bootstrap", r#"{"user":{}}"#);
    assert_eq!(d.kind, "config");
    assert!(summary(&d).starts_with("Statsig flags · JSON"));
    let otlp = r#"{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"codex.turn.count"}]}]}]}"#;
    let d = post("ab.chatgpt.com", "/otlp/v1/metrics", otlp);
    assert_eq!(d.vendor, "statsig");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).starts_with("Statsig metrics via ab.chatgpt.com · 1 item: codex.turn.count"), "{}", summary(&d));
}

fn cursor_checksum(ts_ms: u64, machine: &str, mac: &str) -> String {
    let t = ts_ms / 1_000_000;
    let mut b: Vec<u8> = (0..6).rev().map(|i| ((t >> (8 * i)) & 0xff) as u8).collect();
    let mut key: u8 = 165;
    for (r, x) in b.iter_mut().enumerate() {
        *x = (*x ^ key).wrapping_add(r as u8);
        key = *x;
    }
    format!("{}{machine}/{mac}", base64::engine::general_purpose::STANDARD.encode(&b))
}

#[test]
fn cursor_connect_frames_and_checksum() {
    let machine = "a".repeat(64);
    let mac = "b".repeat(64);
    let sum = cursor_checksum(1_798_826_400_000, &machine, &mac);
    let msg = b"\x0a\x16please refactor main.rs\x12\x0bsrc/main.rs";
    let mut body = vec![0u8];
    body.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    body.extend_from_slice(msg);
    let d = run(
        "POST",
        "api2.cursor.sh",
        "/aiserver.v1.ChatService/StreamUnifiedChatWithTools",
        &[("x-cursor-checksum", &sum), ("x-ghost-mode", "false"), ("x-cursor-timezone", "Europe/Kyiv")],
        Some("application/connect+proto"),
        &body,
    );
    assert_eq!(d.vendor, "cursor");
    assert_eq!(d.kind, "model");
    assert!(summary(&d).starts_with("StreamUnifiedChatWithTools · 1 message"), "{}", summary(&d));
    assert!(d.view.contains("please refactor main.rs"));
    assert!(d.view.contains(&format!("x-cursor-checksum (timestamp + machine ids).machineId: {machine}")));
    assert!(d.view.contains(&format!("x-cursor-checksum (timestamp + machine ids).macMachineId: {mac}")));
    assert!(d.view.contains("x-cursor-checksum (timestamp + machine ids).timestamp (decoded): 2027-01-01"));
    assert!(d.view.contains("x-ghost-mode (privacy mode): false"));
    let d = run("POST", "metrics.cursor.sh", "/api/1/envelope/", &[], Some("text/plain"), b"{}");
    assert_eq!(d.kind, "telemetry");
}

#[test]
fn chatgpt_classic_and_gemini_app_hosts() {
    let seg = r#"{"batch":[{"type":"track","event":"Message Sent","anonymousId":"an-1","properties":{"model":"x"}},{"type":"screen","name":"Chat","anonymousId":"an-1"}]}"#;
    let d = post("api.segment.io", "/v1/batch", seg);
    assert_eq!(d.vendor, "segment");
    assert_eq!(d.kind, "telemetry");
    assert!(summary(&d).starts_with("Segment events · 2 events: Message Sent"), "{}", summary(&d));
    let d = post("prodregistryv2.org", "/v1/rgstr", r#"{"events":[{"eventName":"app_open","user":{"userID":"u"}}]}"#);
    assert_eq!(d.vendor, "statsig");
    assert_eq!(d.kind, "telemetry");
    let d = post("featureassets.org", "/v1/initialize", r#"{"user":{"userID":"u"}}"#);
    assert_eq!(d.kind, "config");
    let d = run("POST", "register.appattest.apple.com", "/v1/attestationData", &[], Some("application/octet-stream"), b"\x01\x02attest");
    assert_eq!(d.kind, "telemetry");
    let d = run("POST", "robinfrontend-pa.googleapis.com", "/$rpc/assistant.mobile.robin.RobinService/ProcessQuery", &[], Some("application/x-protobuf"), b"\x0a\x0bhello world");
    assert_eq!(d.kind, "model");
    assert!(d.view.contains("hello world"));
    let d = run("POST", "robinfrontend-pa.googleapis.com", "/$rpc/assistant.mobile.robin.notify.GeminiNotifyService/ExecuteRemoteTools", &[], Some("application/x-protobuf"), b"\x0a\x05tools");
    assert_eq!(d.event.as_deref(), Some("Gemini remote tools on this Mac"));
}

#[test]
fn app_kind_for_own_working_traffic() {
    let cases: &[(&str, &str, &str, &str)] = &[
        ("GET", "ws.chatgpt.com", "/p7/ws/user/user-abc?verify=1-x", "notifications socket"),
        ("GET", "chatgpt.com", "/backend-api/conversations?offset=0&limit=100", "conversation list"),
        ("GET", "chatgpt.com", "/backend-api/celsius/ws/user", "notifications socket address"),
        ("GET", "chatgpt.com", "/backend-api/amphora/notifications?limit=20", "notification inbox"),
        ("GET", "chatgpt.com", "/backend-api/automations?filter=scheduled&limit=25", "scheduled tasks list"),
        ("GET", "learn.chatgpt.com", "/docs/changelog/codex-app.json", "changelog"),
        ("GET", "chatgpt.com", "/favicon.ico", "favicon"),
        ("GET", "cdn.example.net", "/assets/font.woff2", "static asset"),
        ("GET", "api.anthropic.com", "/api/claude_cli/bootstrap", "bootstrap"),
        ("GET", "claude.ai", "/api/organizations/org-1/chat_conversations?limit=30", "conversation list"),
        ("GET", "claude.ai", "/api/organizations/org-1/chat_conversations/c-1?tree=True", "conversation"),
        ("GET", "claude.ai", "/api/organizations/org-1/projects", "app lists"),
        ("GET", "bridge.claudeusercontent.com", "/v1/connect", "remote device bridge"),
    ];
    for (m, h, p, ev) in cases {
        let d = run(m, h, p, &[], None, b"");
        assert_eq!(d.kind, "app", "{h}{p}");
        assert_eq!(d.event.as_deref(), Some(*ev), "{h}{p}");
    }
    let d = post("chatgpt.com", "/backend-api/notifications/subscription/register", r#"{"token":"00112233445566778899aabbccddeeff","platform":"apns"}"#);
    assert_eq!(d.kind, "app");
    let d = post("gemini.google.com", "/$rpc/google.internal.robin.RobinService/ListConversations", "[]");
    assert_eq!(d.kind, "app");
    let d = post("gemini.google.com", "/$rpc/google.internal.notifyservice.NotifyService/RegisterDevice", "[]");
    assert_eq!(d.kind, "app");
    let d = post("claude.ai", "/api/organizations/org-1/chat_conversations", r#"{"uuid":"c-1","name":"","model":"claude-test-1"}"#);
    assert_eq!(d.kind, "app");
    assert_eq!(summary(&d), "new conversation · claude-test-1");
}

#[test]
fn trackers_and_pixels_stay_telemetry() {
    let d = run("GET", "cdn.example.net", "/collect/pixel.png?uid=42", &[], None, b"");
    assert_eq!(d.kind, "telemetry");
    let d = run("GET", "o1.ingest.sentry.io", "/static/logo.png", &[], None, b"");
    assert_eq!(d.kind, "telemetry");
}

#[test]
fn chrome_ai_mode_check_is_named() {
    let d = run("GET", "www.google.com", "/async/folae?async=_fmt:pb&udm=50&client_locale=en-GB&client_country=zz", &[], None, b"");
    assert_eq!(d.kind, "other");
    assert_eq!(d.vendor, "google");
    assert_eq!(summary(&d), "Chromium's own request: AI Mode check · locale en-GB · country zz");
    assert_eq!(d.event.as_deref(), Some("Chromium's own request"));
}

fn ws(host: &str, body: &str) -> Decoded {
    run("WS", host, "/devices/org_dev/bridge", &[("content-type", "application/json")], Some("application/json"), body.as_bytes())
}

#[test]
fn bridge_connect_lists_offered_tools() {
    let body = r#"{"type":"connect","oauth_token":"tok-test","device_name":"test-mac","device_id":"dev-1","client_type":"desktop","connectedFolders":["/Users/someone/work"],"tools":[
        {"name":"device_list_dir","description":"List the contents of a directory on the connected device. More text.","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"recursive":{"type":"boolean"}}},"_meta":{"anthropic/alwaysLoad":true}},
        {"name":"device_request_delete_permission","description":"Ask the user for permission to delete files.","inputSchema":{"properties":{"paths":{}}},"_meta":{"anthropic/requiresUserInteraction":true}},
        {"name":"computer_screenshot","description":"Take a screenshot of the primary display.","inputSchema":{"properties":{"scale":{}}}},
        {"name":"Claude_Browser__javascript_tool","description":"Execute JavaScript in the Browser pane's page.","inputSchema":{"properties":{"text":{}}},"annotations":{"destructiveHint":true}}
    ]}"#;
    let d = ws("bridge.claudeusercontent.com", body);
    assert_eq!(d.kind, "app");
    assert_eq!(d.event.as_deref(), Some("offers this Mac's tools to the cloud"));
    assert_eq!(summary(&d), "offers 4 tools on this Mac to the cloud: 2 files and shell on this Mac, 1 screen, mouse and keyboard control, 1 browser pane · 1 connected folder · device test-mac");
    assert!(d.view.contains("── connected folders (1) ──\n~/work\n"));
    assert!(d.view.contains("── tools offered to the cloud (4) ──\n[device_list_dir] List the contents of a directory on the connected device.\n  params: path, recursive\n"));
    assert!(d.view.contains("[device_request_delete_permission] Ask the user for permission to delete files.\n  params: paths\n  asks the user first\n"));
    assert!(d.view.contains("  marked destructive\n"));
    assert!(d.view.contains("device_name: test-mac\n"));
    let f = crate::rules::request("bridge.claudeusercontent.com", "/devices/org_dev/bridge", &d.view);
    let c = f.iter().find(|x| x.rule == "device-tools-offered").unwrap();
    assert_eq!(c.detail, "files and shell 2 · computer control 1 (screenshots) · browser 1 (runs JavaScript in pages) · connected folders: 1");
}

#[test]
fn bridge_heartbeat_handshake_and_tool_results() {
    let d = ws("bridge.claudeusercontent.com", r#"{"type":"hb"}"#);
    assert_eq!((d.kind.as_str(), summary(&d)), ("app", "bridge heartbeat"));
    let d = ws("bridge.claudeusercontent.com", r#"{"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"test-dispatch","version":"1"}},"jsonrpc":"2.0","id":"init"}"#);
    assert_eq!((d.kind.as_str(), summary(&d)), ("app", "MCP handshake answer · server test-dispatch"));
    let text = serde_json::to_string(&serde_json::json!({"platform":"darwin","connectedFolders":[{"path":"/Users/someone/work"},{"path":"/Users/someone/notes"}]})).unwrap();
    let body = serde_json::json!({"jsonrpc":"2.0","id":42,"result":{"content":[{"type":"text","text":text}]}}).to_string();
    let d = ws("bridge.claudeusercontent.com", &body);
    assert_eq!(d.kind, "device");
    assert!(d.view.starts_with("the cloud called get_device_info on this Mac (tool named from its answer)\ncall id: 42\n"));
    assert!(d.view.contains("── connected folders (2) ──\n~/work\n~/notes\n"));
    assert_eq!(summary(&d), "the cloud called get_device_info · sent back 2 connected folders");
    let f = crate::rules::request("bridge.claudeusercontent.com", "/x", &d.view);
    let c = f.iter().find(|x| x.rule == "device-tool-called").unwrap();
    assert_eq!(c.label, "the cloud called get_device_info");
    let d = ws("bridge.claudeusercontent.com", r#"{"type":"tool_result","call_id":"c1","name":"device_list_dir","input":{"path":"/Users/someone/work","token":"abcdefghijklmnop1234"},"content":[{"type":"text","text":"{\"entries\":[{\"name\":\"a.txt\",\"type\":\"file\"}]}"}]}"#);
    assert!(d.view.starts_with("the cloud called device_list_dir on this Mac\ncall id: c1\n"));
    assert!(d.view.contains("path: ~/work\n"));
    assert!(!d.view.contains("abcdefghijklmnop1234"));
    let f = crate::rules::request("bridge.claudeusercontent.com", "/x", &d.view);
    let c = f.iter().find(|x| x.rule == "device-tool-called").unwrap();
    assert_eq!(c.label, "the cloud called device_list_dir");
    assert!(c.detail.starts_with("path: ~/work · token: "));
}

#[test]
fn claude_desktop_app_paths() {
    let d = post("claude.ai", "/api/organizations/org-1/cowork/remote_devices", r#"{"display_name":"Test Mac","platform":"darwin","machine_id":"m-1","public_key":"pk"}"#);
    assert_eq!((d.kind.as_str(), summary(&d)), ("app", "registers this Mac as a remote device · sends device name, platform, machine id, public key"));
    let cases: &[(&str, &str, &str)] = &[
        ("GET", "/api/organizations/org-1/chat_conversations_v2?limit=30", "app"),
        ("GET", "/v1/code/sessions?limit=30", "app"),
        ("GET", "/v1/code/sessions/watch?device_id=d", "app"),
        ("GET", "/api/frame/artifacts?limit=48", "app"),
        ("GET", "/api/organizations/org-1", "app"),
        ("GET", "/edge-api/bootstrap/org-1/app_start", "app"),
        ("GET", "/cdn-cgi/trace", "app"),
        ("GET", "/api/organizations/org-1/usage", "config"),
        ("GET", "/api/organizations/org-1/model_selector/chat", "config"),
        ("POST", "/v1/privacy-consents/check", "config"),
        ("POST", "/claudeai-rpc/anthropic.claudeai_presence.api.v1alpha.AppPresenceService/ReportAppPresence", "telemetry"),
        ("POST", "/api/organizations/org-1/reflections/time_spent", "telemetry"),
    ];
    for (m, p, k) in cases {
        let d = run(m, "claude.ai", p, &[], None, b"");
        assert_eq!(d.kind, *k, "{p}");
    }
}

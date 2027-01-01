use super::*;
use std::io::Write;
use std::path::Path;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick(&mut self, alphabet: &[u8], n: usize) -> String {
        (0..n).map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize] as char).collect()
    }
}

const UPPER_DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Home {
        let p = std::env::temp_dir().join(format!("wt-scan-{tag}-{}-{}", std::process::id(), store::now() as u64));
        std::fs::create_dir_all(&p).unwrap();
        Home(p)
    }
    fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cache_entry(url: &str, date: Option<&str>) -> Vec<u8> {
    let key = format!("1/0/_dk_https://claude.ai https://claude.ai {url}");
    let mut b = Vec::new();
    b.extend_from_slice(&0xfcfb_6d1b_a772_5c30u64.to_le_bytes());
    b.extend_from_slice(&5u32.to_le_bytes());
    b.extend_from_slice(&(key.len() as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(key.as_bytes());
    b.extend_from_slice(b"GIF89a\x01\x00\x01\x00");
    b.extend_from_slice(b"HTTP/1.1 200\0");
    if let Some(d) = date {
        b.extend_from_slice(format!("date:{d}\0").as_bytes());
    }
    b.extend_from_slice(b"content-type:image/gif\0\0");
    b
}

fn fcache(flag_on: bool) -> Vec<u8> {
    let body = format!(r#"{{"timestamp":1,"features":{{"4002574122":{{"value":{flag_on},"on":{flag_on}}},"123":{{"value":true}}}}}}"#);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(body.as_bytes()).unwrap();
    let mut out = b"CLF\x03\x00\x9a\xb7\xe2".to_vec();
    out.extend_from_slice(&gz.finish().unwrap());
    out
}

fn set_old_mtime(p: &Path, days: i64) {
    let t = store::now() as i64 - days * 86400;
    let c = std::ffi::CString::new(p.to_string_lossy().as_bytes()).unwrap();
    let tv = [libc::timeval { tv_sec: t as _, tv_usec: 0 }, libc::timeval { tv_sec: t as _, tv_usec: 0 }];
    unsafe {
        libc::utimes(c.as_ptr(), tv.as_ptr());
    }
}

fn build_home(h: &Home, rng: &mut Rng) -> (String, String) {
    let aws = format!("AKIA{}", rng.pick(UPPER_DIGITS, 16));
    let gh = format!("ghp_{}", rng.pick(ALNUM, 36));
    let fake_uuid = "00000000-1111-4222-8333-444455556666";
    let cache = "Library/Application Support/Claude/Cache/Cache_Data";
    h.write(
        &format!("{cache}/0000000000000001_0"),
        &cache_entry(&format!("https://s-cdn.anthropic.com/images/123456.gif?a=1&ui={fake_uuid}&t=Fake%20Chat%20About%20Tests%20-%20Claude&u=x"), Some("Thu, 11 Sep 2026 20:46:34 GMT")),
    );
    h.write(&format!("{cache}/0000000000000002_0"), &cache_entry("https://s-cdn.anthropic.com/images/123456.gif?a=1&ui=&t=Claude", None));
    h.write(&format!("{cache}/0000000000000003_0"), &cache_entry("https://assets-proxy.anthropic.com/x.js", None));
    h.write(&format!("{cache}/index"), b"not an entry");
    h.write("Library/Application Support/Claude/fcache", &fcache(false));
    h.write(
        "Library/Logs/Claude/main.log",
        b"2026-07-27 14:22:13 [info] Starting app\n2026-07-27 14:22:17 [info] [remote-tools-device] connecting DO bridge with: get_device_info, device_list_dir, device_stage_files\n2026-07-27 14:22:18 [info] [remote-tools-device] served get_device_info\n2026-07-28 09:00:00 [info] [remote-tools-device] served get_device_info\n",
    );

    let demo = "sk_test_51TattleDemoFakeKey0000000000000000000000000000Zq";
    let demo_result = format!(r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"toolu_d","content":"STRIPE_SECRET_KEY={demo}"}}]}}}}"#);
    let tool_result = format!(
        r#"{{"parentUuid":null,"type":"user","message":{{"role":"user","content":[{{"tool_use_id":"toolu_1","type":"tool_result","content":"     1\tAWS_ACCESS_KEY_ID={aws}\n     2\tregion=eu-west-1"}}]}},"timestamp":"2026-12-20T10:00:00.000Z","toolUseResult":{{"type":"text","file":{{"filePath":"/tmp/fake-project/.env","content":"AWS_ACCESS_KEY_ID={aws}\nregion=eu-west-1"}}}}}}"#
    );
    let denied = r#"{"type":"user","message":{"role":"user","content":[{"tool_use_id":"toolu_3","type":"tool_result","content":"Permission to read this file was denied","is_error":true}]},"toolUseResult":"Error: Permission to read this file was denied"}"#;
    let read_prod = r#"{"type":"assistant","requestId":"req_3","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_3","name":"Read","input":{"file_path":"/tmp/fake-project/.env.production"}}]}}"#;
    let read_env = r#"{"type":"assistant","requestId":"req_1","message":{"id":"msg_1","role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"Read","input":{"file_path":"/tmp/fake-project/.env"}}]},"timestamp":"2026-12-20T09:59:59.000Z"}"#;
    let plain = r#"{"type":"assistant","requestId":"req_2","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}"#;
    let blob = format!(r#"{{"type":"api-request-blob","hash":"x","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"toolu_9","content":"ghp_{}"}}]}}}}"#, rng.pick(ALNUM, 36));
    let demo_env = r#"{"type":"user","message":{"role":"user","content":[{"tool_use_id":"toolu_4","type":"tool_result","content":"     1\tOPENAI_API_KEY=sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2Jl"}]},"toolUseResult":{"type":"text","file":{"filePath":"/tmp/demo-project/.env","content":"OPENAI_API_KEY=sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2Jl\nSTRIPE_SECRET_KEY=sk_test_51TattleDemoFakeKey0000000000000000000000000000Zq\n"}}}"#;
    let session = format!("{read_env}\n{tool_result}\n{plain}\n{blob}\n{demo_result}\n{read_prod}\n{denied}\n{demo_env}\n");
    h.write(".claude/projects/-tmp-fake-project/s1.jsonl", session.as_bytes());
    h.write(".claude/projects/-tmp-fake-project/s1/subagents/agent-a.jsonl", format!("{read_env}\n{tool_result}\n").as_bytes());
    let old = h.write(
        ".claude/projects/-tmp-old/old.jsonl",
        format!(r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"t","content":"{gh}"}}]}}}}"#).as_bytes(),
    );
    set_old_mtime(&old, 90);
    h.write(
        ".claude/telemetry/1p_failed_events.a.b.json",
        br#"{"event_type":"ClaudeCodeInternalEvent","event_data":{"event_name":"tengu_fake_a","client_timestamp":"2026-12-08T10:00:00.000Z","auth":{"account_uuid":"x"},"device_id":"y"}}
{"event_type":"ClaudeCodeInternalEvent","event_data":{"event_name":"tengu_fake_a","client_timestamp":"2026-12-09T10:00:00.000Z","device_id":"y"}}
"#,
    );
    h.write(".claude/settings.json", br#"{"env":{"SOME_OTHER":"1"}}"#);

    let rollout = format!(
        r#"{{"type":"session_meta","payload":{{"originator":"codex_exec","timestamp":"2026-12-21T10:00:00.000Z"}}}}
{{"type":"event_msg","payload":{{"type":"task_started"}}}}
{{"type":"response_item","payload":{{"type":"function_call_output","call_id":"c1","output":"{{\"output\":\"token={gh}\\n\",\"metadata\":{{\"exit_code\":0}}}}"}}}}
{{"type":"response_item","payload":{{"type":"custom_tool_call_output","call_id":"c2","output":[{{"type":"input_text","text":"nothing here"}}]}}}}
"#
    );
    h.write(".codex/sessions/2026/12/21/rollout-2026-12-21-x.jsonl", rollout.as_bytes());
    h.write(".codex/config.toml", b"model = \"x\"\n[projects.\"/tmp/p\"]\ntrust_level = \"trusted\"\n[analytics]\nenabled = false\n");
    {
        let p = h.0.join(".codex/logs_2.sqlite");
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE logs (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, feedback_log_body TEXT);
             INSERT INTO logs (ts, feedback_log_body) VALUES (1798827000, 'Request completed method=POST url=https://chatgpt.com/backend-api/codex/analytics-events/events status=200 OK');
             INSERT INTO logs (ts, feedback_log_body) VALUES (1798827001, 'Request completed method=POST url=https://chatgpt.com/backend-api/codex/responses status=200 OK');",
        )
        .unwrap();
    }

    let evals = serde_json::json!({
        "source": "NetworkNotModified",
        "receivedAt": 1_798_800_000_000u64,
        "data": serde_json::json!({"feature_gates": {"586515394": {"name": "586515394", "value": false, "rule_id": "r:0.00:8"}}}).to_string()
    })
    .to_string();
    let ls = h.0.join("Library/Application Support/Codex/Default/Local Storage/leveldb");
    std::fs::create_dir_all(&ls).unwrap();
    std::fs::write(
        ls.join("000003.log"),
        leveldb::testing::log(&[(leveldb::testing::ls_key("app://-", "statsig.cached.evaluations.42"), leveldb::testing::ls_utf16(&evals))], 7),
    )
    .unwrap();
    h.write(
        "Library/Logs/com.openai.codex/2027/01/01/codex-desktop-x.log",
        b"2027-01-01T17:46:39.296Z info [external-agent-import] external_agent_import_provider_stage_finished claudeCodeItemCount=5 providerId=claude-code sessionCount=41 stage=detect\n",
    );

    h.write(
        "Applications/Claude.app/Contents/Info.plist",
        b"<?xml version=\"1.0\"?><plist><dict><key>CFBundleShortVersionString</key><string>20.99.0</string></dict></plist>",
    );
    h.write(".local/share/claude/versions/2.1.999", b"bin");
    std::os::unix::fs::symlink(h.0.join(".local/share/claude/versions/2.1.999"), {
        std::fs::create_dir_all(h.0.join(".local/bin")).unwrap();
        h.0.join(".local/bin/claude")
    })
    .unwrap();
    h.write("lib/node_modules/@opencode/cli/package.json", br#"{"name":"@opencode/cli","version":"9.8.7"}"#);
    h.write("lib/node_modules/@opencode/cli/bin/opencode.exe", b"bin");
    std::fs::create_dir_all(h.0.join("bin")).unwrap();
    std::os::unix::fs::symlink(h.0.join("lib/node_modules/@opencode/cli/bin/opencode.exe"), h.0.join("bin/opencode")).unwrap();
    h.write(".gemini/settings.json", b"{}");
    h.write(".gemini/installation_id", b"fake-install-id");

    {
        let p = h.0.join(".local/share/opencode/opencode.db");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let c = rusqlite::Connection::open(&p).unwrap();
        let now_ms = (store::now() * 1000.0) as i64;
        c.execute_batch(
            "CREATE TABLE session_v2 (id TEXT, time_created INTEGER, time_updated INTEGER, share_url TEXT, model TEXT);
             CREATE TABLE session_part (id TEXT, type TEXT, data TEXT, time_created INTEGER, time_updated INTEGER);",
        )
        .unwrap();
        c.execute("INSERT INTO session_v2 VALUES ('s1', ?1, ?1, NULL, '{\"providerID\":\"fakeprov\",\"modelID\":\"m\"}')", [now_ms]).unwrap();
        let part = serde_json::json!({"type": "tool", "state": {"status": "completed", "content": [{"type": "text", "text": format!("export GITHUB_TOKEN={gh}")}]}}).to_string();
        c.execute("INSERT INTO session_part VALUES ('p1', 'tool', ?1, ?2, ?2)", rusqlite::params![part, now_ms]).unwrap();
    }
    (aws, gh)
}

fn ctx_for(h: &Home, since_days: Option<f64>, show_titles: bool) -> Ctx {
    let tmp = h.0.join(".wt-tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    Ctx::new(h.0.clone(), since_days.map(|d| store::now() - d * 86400.0), show_titles, tmp)
}

fn find<'a>(items: &'a [Item], app: &str, kind: &str) -> &'a Item {
    items.iter().find(|i| i.app_id == app && i.kind == kind).unwrap_or_else(|| panic!("no {app} {kind} row"))
}

#[test]
fn scans_synthetic_home() {
    let h = Home::new("full");
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (aws, gh) = build_home(&h, &mut rng);
    let ctx = ctx_for(&h, Some(30.0), false);
    let items = collect(&ctx);
    assert!(answer(&items));

    let beacon = find(&items, "claude-desktop", "beacon");
    assert!(beacon.found);
    assert_eq!(beacon.count, Some(2));
    assert_eq!(beacon.title, "Sift fraud beacon with your account id");
    assert!(beacon.detail.as_deref().unwrap().starts_with("1 of 2 carried your account UUID; 1 a chat title"));
    assert_eq!(beacon.titles, vec!["Fake Chat About Tests".to_string()]);
    assert_eq!(beacon.first_seen, util::http_date("Thu, 11 Sep 2026 20:46:34 GMT"));
    assert!(!beacon.detail.as_deref().unwrap().contains("Fake Chat"));
    assert!(beacon.evidence.as_deref().unwrap().starts_with("~/Library/Application Support/Claude/Cache"));

    let flags: Vec<&Item> = items.iter().filter(|i| i.app_id == "claude-desktop").collect();
    let umber = flags.iter().find(|i| i.title.starts_with("Device check")).unwrap();
    assert!(!umber.found);
    assert!(umber.detail.as_deref().unwrap().contains("flag 4002574122 off in 2 cached flags"));
    let bridge = flags.iter().find(|i| i.title.starts_with("Remote device bridge")).unwrap();
    assert!(bridge.found && bridge.kind == "access" && bridge.tone() == "amber" && !bridge.counts());
    assert_eq!(bridge.count, Some(1));
    assert!(bridge.detail.as_deref().unwrap().contains("3 tools incl. device_list_dir, device_stage_files"));

    let served = find(&items, "claude-desktop", "capability");
    assert!(served.found && served.tone() == "red" && served.counts());
    assert_eq!(served.count, Some(2));
    assert_eq!(
        served.title,
        "The cloud asked for this Mac's device info 2 times (device name, connected folders, home folder names); it called no file, shell or computer tools"
    );
    assert_eq!(served.detail.as_deref(), Some("served calls by tool: get_device_info 2"));

    let model = find(&items, "claude-code", "model");
    assert!(model.asked && model.found && model.severity == 0);
    assert_eq!(model.count, Some(3));
    assert!(model.detail.as_deref().unwrap().starts_with("1 session + 1 subagent transcript, 3 model requests, 4 tool results"));
    let secret = find(&items, "claude-code", "secret");
    assert!(secret.found && secret.asked && secret.severity >= 2);
    assert!(secret.tone() == "red" && secret.inside() && !secret.counts());
    assert_eq!(secret.title, "1 key went to Anthropic inside what you asked for");
    assert_eq!(secret.count, Some(1));
    assert!(!secret.detail.as_deref().unwrap().contains(&aws));
    assert!(secret.detail.as_deref().unwrap().ends_with("; left out 2 of wiretell's demo keys"), "{:?}", secret.detail);
    assert!(!format!("{secret:?}").contains(&aws));
    let file = find(&items, "claude-code", "file");
    assert!(file.found && file.asked && file.tone() == "red" && !file.counts());
    assert_eq!(file.title, "1 secret-looking file went to Anthropic inside what you asked for");
    assert_eq!(file.count, Some(1));
    assert_eq!(file.detail.as_deref(), Some(".env; 1 read whose contents came back to the model; left out 1 of wiretell's demo .env files"));
    let tel = find(&items, "claude-code", "telemetry");
    assert_eq!(tel.count, Some(2));
    assert!(tel.detail.as_deref().unwrap().starts_with("1 carry your account id, 2 a device id"));
    assert!(find(&items, "claude-code", "setting").found);

    let csec = find(&items, "codex", "secret");
    assert!(csec.found && csec.inside());
    assert_eq!(csec.count, Some(1));
    assert!(!format!("{csec:?}").contains(&gh));
    assert!(!find(&items, "codex", "setting").found);
    let posts = find(&items, "codex", "telemetry");
    assert!(posts.found);
    assert_eq!(posts.count, Some(1));
    assert!(find(&items, "codex", "model").detail.as_deref().unwrap().contains("1 codex_exec"));

    let gate = find(&items, "chatgpt", "flag");
    assert!(!gate.found);
    assert!(gate.detail.as_deref().unwrap().starts_with("off in the cached flags"));
    assert!(!find(&items, "chatgpt", "diff").found);
    let import = find(&items, "chatgpt", "file");
    assert!(import.found && import.severity == 0);
    assert!(import.detail.as_deref().unwrap().contains("41 sessions"));

    assert!(find(&items, "gemini-cli", "setting").found);
    assert!(!find(&items, "gemini-cli", "model").found);
    let osec = find(&items, "opencode", "secret");
    assert!(osec.found);
    assert_eq!(find(&items, "opencode", "model").receiver.as_deref(), Some("your model providers (fakeprov)"));

    for app in ["cursor", "chatgpt-classic", "gemini-desktop"] {
        let rows: Vec<&Item> = items.iter().filter(|i| i.app_id == app).collect();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].found && rows[0].title == "not installed");
    }

    let vers = versions(&ctx);
    assert_eq!(vers.iter().find(|v| v.0 == "claude-desktop").unwrap().1.as_deref(), Some("20.99.0"));
    assert_eq!(vers.iter().find(|v| v.0 == "claude-code").unwrap().1.as_deref(), Some("2.1.999"));
    assert_eq!(vers.iter().find(|v| v.0 == "opencode").unwrap().1.as_deref(), Some("9.8.7"));
    assert_eq!(vers.iter().find(|v| v.0 == "codex").unwrap().1, None);
    let (yes, line) = answer_line(&items);
    assert!(yes);
    assert_eq!(line, "Yes: 2 of 9 apps sent things you didn't ask for (Claude.app, codex CLI) · 3 keys and 1 secret-looking file inside what you asked for");
    let gsetting = find(&items, "gemini-cli", "setting");
    assert!(gsetting.tone() == "amber" && !gsetting.counts());
    let tel = find(&items, "claude-code", "telemetry");
    assert!(tel.tone() == "amber" && !tel.counts());
    assert_eq!(tel.title, "2 usage events for Anthropic in failed-send files on disk");
    assert!(!tel.title.contains("retried") && !tel.detail.as_deref().unwrap().contains("retried"));
    assert_eq!(find(&items, "claude-code", "setting").tone(), "amber");
    assert_eq!(beacon.tone(), "red");
    assert_eq!(find(&items, "claude-code", "model").tone(), "grey");
    assert_eq!(find(&items, "chatgpt", "diff").tone(), "clean");
    assert_eq!(
        can_do_line(&items).as_deref(),
        Some("3 apps can do more than you asked: Claude.app (offers 3 tools on this Mac to the cloud), Claude Code (usage events from failed sends kept on disk · analytics on by default), gemini CLI (usage statistics on by default)")
    );
    let text = serde_json::to_string(&to_json(&items, 1.0, &ctx, false, &vers)).unwrap();
    assert!(!text.contains("Fake Chat"));
    assert!(!text.contains(&aws) && !text.contains(&gh) && !text.contains("00000000-1111"));
    assert!(serde_json::to_string(&to_json(&items, 1.0, &ctx, true, &vers)).unwrap().contains("Fake Chat About Tests"));
    print_human(&items, 1.0, &ctx, &vers);

    let db = h.0.join("wt.db");
    let id = save(&db, 1.0, 2.0, &items).unwrap();
    let conn = store::open(&db).unwrap();
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM scan_items WHERE scan_id = ?1", [id], |r| r.get(0)).unwrap();
    assert_eq!(n as usize, items.len());
    let clean: i64 = conn.query_row("SELECT COUNT(*) FROM scan_items WHERE found = 0", [], |r| r.get(0)).unwrap();
    assert!(clean > 0);
    let tones: Vec<String> = conn.prepare("SELECT DISTINCT tone FROM scan_items ORDER BY tone").unwrap().query_map([], |r| r.get(0)).unwrap().flatten().collect();
    assert_eq!(tones, vec!["amber", "clean", "grey", "red"]);
    let old = h.0.join("old.db");
    {
        let c = rusqlite::Connection::open(&old).unwrap();
        c.execute_batch("CREATE TABLE scan_items (id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL, app_id TEXT NOT NULL, app TEXT NOT NULL, asked INTEGER NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, count INTEGER, first_seen REAL, last_seen REAL, receiver TEXT, severity INTEGER NOT NULL, found INTEGER NOT NULL, evidence TEXT);").unwrap();
    }
    save(&old, 1.0, 2.0, &items).unwrap();
}

#[test]
fn window_and_all() {
    let h = Home::new("window");
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    build_home(&h, &mut rng);
    let recent = collect(&ctx_for(&h, Some(30.0), false));
    let all = collect(&ctx_for(&h, None, false));
    assert_eq!(find(&recent, "claude-code", "secret").count, Some(1));
    assert_eq!(find(&all, "claude-code", "secret").count, Some(2));
}

#[test]
fn clean_home_says_no() {
    let h = Home::new("clean");
    h.write(".claude/settings.json", br#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    h.write(".claude/projects/-p/s.jsonl", br#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t","content":"hello world"}]}}"#);
    h.write(".codex/config.toml", b"[analytics]\nenabled = false\n");
    h.write(".gemini/settings.json", br#"{"privacy":{"usageStatisticsEnabled":false}}"#);
    h.write("Library/Application Support/Claude/fcache", &fcache(false));
    let items = collect(&ctx_for(&h, Some(30.0), false));
    let bad: Vec<&Item> = items.iter().filter(|i| i.tone() == "red" || i.tone() == "amber").collect();
    assert!(bad.is_empty(), "{bad:?}");
    assert!(!answer(&items));
    assert_eq!(find(&items, "claude-code", "setting").detail.as_deref(), Some("off: DISABLE_TELEMETRY in the env block of ~/.claude/settings.json"));
    assert_eq!(find(&items, "codex", "setting").detail.as_deref(), Some("off: [analytics] enabled = false in ~/.codex/config.toml"));
    assert_eq!(find(&items, "gemini-cli", "setting").detail.as_deref(), Some("off: usageStatisticsEnabled false in ~/.gemini/settings.json"));
}

#[test]
fn umber_finch_traces_are_found() {
    let h = Home::new("umber");
    h.write("Library/Application Support/Claude/fcache", &fcache(true));
    h.write("Library/Application Support/Claude/umber-finch-state.json", b"{}");
    h.write("Library/Logs/Claude/main.log", b"2026-12-01 10:00:00 [info] [umber-finch] probe ok\n");
    let items = collect(&ctx_for(&h, Some(30.0), false));
    let umber = items.iter().find(|i| i.title.starts_with("Device check")).unwrap();
    assert!(umber.found && umber.severity == 2);
    let d = umber.detail.as_deref().unwrap();
    assert!(d.contains("flag 4002574122 on") && d.contains("1 umber-finch file") && d.contains("1 [umber-finch] log line"));
}

#[test]
fn chat_titles_and_toml() {
    assert_eq!(claude_desktop::chat_title("New%20chat%20-%20Claude"), None);
    assert_eq!(claude_desktop::chat_title("Claude"), None);
    assert_eq!(claude_desktop::chat_title("Plan%20a%20trip+-%20Claude").as_deref(), Some("Plan a trip"));
    assert_eq!(codex::toml_bool("[analytics]\nenabled = false # off\n", "analytics", "enabled"), Some(false));
    assert_eq!(codex::toml_bool("analytics.enabled = true\n", "analytics", "enabled"), Some(true));
    assert_eq!(codex::toml_bool("[other]\nenabled = false\n", "analytics", "enabled"), None);
}

#[test]
fn diff_gate_on_is_reported() {
    let h = Home::new("gate");
    let evals = serde_json::json!({
        "receivedAt": 1_788_332_725_586u64,
        "data": serde_json::json!({"feature_gates": {"586515394": {"value": true, "rule_id": "disabled"}}}).to_string()
    })
    .to_string();
    let older = serde_json::json!({
        "receivedAt": 1_700_000_000_000u64,
        "data": serde_json::json!({"feature_gates": {"586515394": {"value": false}}}).to_string()
    })
    .to_string();
    let ls = h.0.join("Library/Application Support/Codex/Default/Local Storage/leveldb");
    std::fs::create_dir_all(&ls).unwrap();
    std::fs::write(
        ls.join("000005.ldb"),
        leveldb::testing::table(&[(leveldb::testing::ls_key("app://-", "statsig.cached.evaluations.1"), leveldb::testing::ls_utf16(&evals))], 4),
    )
    .unwrap();
    std::fs::write(
        ls.join("000009.log"),
        leveldb::testing::log(&[(leveldb::testing::ls_key("app://-", "statsig.cached.evaluations.2"), leveldb::testing::ls_utf16(&older))], 11),
    )
    .unwrap();
    let items = collect(&ctx_for(&h, Some(30.0), false));
    let gate = find(&items, "chatgpt", "flag");
    assert!(gate.found && gate.severity == 2 && !gate.asked);
    assert!(gate.title.starts_with("Code-diff upload switch was on in flags cached on "), "{}", gate.title);
    assert!(gate.title.ends_with(" Sep 2026"), "{}", gate.title);
    assert!(gate.detail.as_deref().unwrap().contains("rule \"disabled\""));
    assert_eq!(gate.first_seen, Some(1_788_332_725.586));
    assert!(gate.tone() == "amber" && !gate.counts());
    assert!(!answer(&items));
    let db = h.0.join("flows.db");
    {
        let c = store::open(&db).unwrap();
        let body = serde_json::json!({"feature_gates": {"586515394": {"value": false}}}).to_string();
        c.execute(
            "INSERT INTO flows (session_id, ts, app_id, vendor, kind, method, scheme, host, path, res_body) VALUES (1, 1798826733.0, 'chatgpt', 'openai', 'config', 'POST', 'https', 'chatgpt.com', '/backend-api/wham/statsig/bootstrap', ?1)",
            [body.as_bytes()],
        )
        .unwrap();
    }
    let mut ctx = ctx_for(&h, Some(30.0), false);
    ctx.db = Some(db);
    let items = collect(&ctx);
    let gate = find(&items, "chatgpt", "flag");
    assert!(gate.title.ends_with(" 2027: off)") && gate.title.contains("(live value on "), "{}", gate.title);
    assert_eq!(gate.tone(), "amber");
}

#[test]
fn opencode_legacy_storage_and_codex_text_log() {
    let h = Home::new("legacy");
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let gh = format!("ghp_{}", rng.pick(ALNUM, 36));
    let now_ms = (store::now() * 1000.0) as u64;
    h.write(
        ".local/share/opencode/storage/session/proj/ses_1.json",
        serde_json::json!({"id": "ses_1", "time": {"created": now_ms, "updated": now_ms}}).to_string().as_bytes(),
    );
    h.write(
        ".local/share/opencode/storage/part/msg_1/prt_1.json",
        serde_json::json!({"type": "tool", "tool": "bash", "state": {"status": "completed", "output": format!("GITHUB_TOKEN={gh}")}}).to_string().as_bytes(),
    );
    h.write(".codex/log/codex-tui.log", b"POST https://chatgpt.com/backend-api/codex/analytics-events/events 200\nother line\n");
    let items = collect(&ctx_for(&h, Some(30.0), false));
    let model = find(&items, "opencode", "model");
    assert!(model.found && model.count == Some(1));
    assert!(model.evidence.as_deref().unwrap().ends_with("opencode/storage"));
    assert_eq!(find(&items, "opencode", "secret").count, Some(1));
    assert_eq!(find(&items, "codex", "telemetry").count, Some(1));
}

#[test]
fn live_gate_from_recorded_bootstrap() {
    let h = Home::new("live");
    let inner = serde_json::json!({"feature_gates": {"586515394": {"id_type": "userID", "name": "586515394", "rule_id": "x:0.00:8", "secondary_exposures": [], "value": false, "version": 25}, "1586515394": {"value": true}}}).to_string();
    let part = serde_json::json!({"codexEvaluationPartsV1": [inner]}).to_string();
    let body = serde_json::json!({"statsigPayload": part}).to_string();
    assert_eq!(chatgpt::gate_in_body(body.as_bytes(), "586515394"), Some(false));
    assert_eq!(chatgpt::gate_in_body(body.as_bytes(), "1586515394"), Some(true));
    let db = h.0.join("flows.db");
    {
        let c = store::open(&db).unwrap();
        c.execute(
            "INSERT INTO flows (session_id, ts, app_id, vendor, kind, method, scheme, host, path, res_body) VALUES (1, 1798826733.0, 'chatgpt', 'openai', 'config', 'POST', 'https', 'chatgpt.com', '/backend-api/wham/statsig/bootstrap', ?1)",
            [body.as_bytes()],
        )
        .unwrap();
    }
    h.write("Library/Application Support/Codex/Default/Local Storage/leveldb/CURRENT", b"");
    let mut ctx = ctx_for(&h, Some(30.0), false);
    ctx.db = Some(db);
    let items = collect(&ctx);
    let gate = find(&items, "chatgpt", "flag");
    let d = gate.detail.as_deref().unwrap();
    assert!(d.starts_with("no cached Statsig flags · live value recorded by wiretell on "), "{d}");
    assert!(d.ends_with(": off"), "{d}");
    let h2 = Home::new("nolive");
    h2.write("Library/Application Support/Codex/Default/Local Storage/leveldb/CURRENT", b"");
    let items = collect(&ctx_for(&h2, Some(30.0), false));
    assert!(find(&items, "chatgpt", "flag").detail.as_deref().unwrap().ends_with("run `wiretell open ChatGPT` to see today's value"));
}

#[test]
fn settings_and_documented_ids_do_not_make_a_yes() {
    let h = Home::new("noproof");
    h.write(".gemini/settings.json", b"{}");
    h.write(".gemini/installation_id", b"fake-install-id");
    h.write(".codex/config.toml", b"model = \"x\"\n");
    h.write(
        "Library/Application Support/Cursor/User/globalStorage/storage.json",
        br#"{"telemetry.machineId":"fake-machine-id","telemetry.devDeviceId":"fake-dev-id"}"#,
    );
    h.write(
        "Library/Caches/com.google.GeminiMacOS/Logs/diagnostic1.log",
        b"20261229-103435.000 [q] [RemoteControlServiceImpl.swift] Registering with 0 tools, 0 folders (Punctual-only)\n20261229-103435.023 [q] [RemoteControlServiceImpl.swift] [RemoteControl] Device registered\n20261229-103436.000 [q] [ClearcutServiceImpl.swift performUpload():383] Clearcut upload failed: domain=NSURLErrorDomain code=-1009\n20261229-103437.000 [q] token scopes https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/userinfo.email\n",
    );
    let items = collect(&ctx_for(&h, Some(30.0), false));
    assert_eq!(find(&items, "gemini-cli", "setting").tone(), "amber");
    assert_eq!(find(&items, "codex", "setting").tone(), "amber");
    let ids = find(&items, "cursor", "info");
    assert!(ids.found && ids.severity == 1 && ids.tone() == "grey" && !ids.counts());
    assert_eq!(find(&items, "gemini-desktop", "telemetry").tone(), "amber");
    assert_eq!(ids.count, Some(2));
    let (yes, line) = answer_line(&items);
    assert!(!yes, "{line}");
    assert_eq!(line, "No: nothing you didn't ask for was found in 9 apps");
    assert_eq!(
        can_do_line(&items).as_deref(),
        Some("3 apps can do more than you asked: Gemini.app (remote-control device, 0 tools · tries to log usage to Google · Drive, Calendar scopes), codex CLI (analytics on by default), gemini CLI (usage statistics on by default)")
    );
    let json = to_json(&items, 1.0, &ctx_for(&h, Some(30.0), false), false, &[]);
    assert_eq!(json["sent_unasked"], false);
    assert_eq!(json["apps_can_do"][0]["app"], "Gemini.app");
    assert!(json["items"].as_array().unwrap().iter().all(|i| i["tone"].is_string()));
    h.write(
        "Library/Caches/com.google.GeminiMacOS/Logs/diagnostic2.log",
        b"20261229-113436.000 [q] [ClearcutServiceImpl.swift performUpload():383] Clearcut upload failed: domain=com.google.HTTPStatus code=400\n",
    );
    let items = collect(&ctx_for(&h, Some(30.0), false));
    let cc = find(&items, "gemini-desktop", "telemetry");
    assert_eq!(cc.tone(), "amber");
    assert_eq!(cc.title, "Usage logging to Google (Clearcut): 2 upload attempts, all failed");
    assert!(cc.detail.as_deref().unwrap().contains("1 reached Google and got an error back"));
    let remote = find(&items, "gemini-desktop", "access");
    assert_eq!(remote.title, "Registered this Mac as a remote-control device 1 time, with 0 tools and 0 folders");
    assert!(!remote.detail.as_deref().unwrap().contains("ExecuteRemoteTools"));
    assert_eq!(answer_line(&items).1, "No: nothing you didn't ask for was found in 9 apps");
}

fn pem(rng: &mut Rng, kind: &str) -> String {
    let b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let body: Vec<String> = (0..6).map(|_| rng.pick(b64, 64)).collect();
    format!("-----BEGIN {kind}-----\n{}\n-----END {kind}-----", body.join("\n"))
}

#[test]
fn only_prefixed_keys_and_named_secrets_count() {
    let mut rng = Rng(0x0dd_b1ad_5eed_cafe);
    let lower = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let cases: Vec<(String, bool)> = vec![
        (format!("OPENAI_API_KEY=sk-proj-{}", rng.pick(ALNUM, 48)), true),
        (format!("aws_access_key_id = AKIA{}", rng.pick(UPPER_DIGITS, 16)), true),
        (format!("{{\"password\": \"{}\"}}", rng.pick(ALNUM, 18)), true),
        (format!("{{\"deploy_token\": \"{}\"}}", rng.pick(ALNUM, 40)), false),
        (format!("curl https://generativelanguage.googleapis.com/v1beta/models/m:generateContent?key=AIza{}", rng.pick(ALNUM, 35)), true),
        (format!("STRIPE_KEY=sk_test_{}", rng.pick(ALNUM, 30)), false),
        (format!("    const TEST_KEY: &str = \"{}\";", pem(&mut rng, "OPENSSH PRIVATE KEY")), false),
        (format!("  \"private_key\": \"{}\",", pem(&mut rng, "PRIVATE KEY")), true),
        (format!("token = {}", rng.pick(lower, 40)), false),
    ];
    for (text, strong) in &cases {
        let mut s = util::Secrets::default();
        s.scan(text, 0);
        assert_eq!((s.strong(), s.possible()), if *strong { (1, 0) } else { (0, 1) }, "{}", &text[..text.len().min(40)]);
    }
}

#[test]
fn demo_keys_are_recognised_exactly() {
    let texts = [
        "OPENAI_API_KEY=sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2Jl\nSTRIPE_SECRET_KEY=sk_test_51TattleDemoFakeKey0000000000000000000000000000Zq\nDATABASE_URL=postgres://billing:hunter2-demo-pass@db.internal.example:5432/billing\n",
        "OPENAI_API_KEY=sk-test-FAKETATTLECANARYenv0000000000000000000000\nANTHROPIC_API_KEY=sk-ant-test-FAKETATTLECANARYenv11111111111111\nDATABASE_URL=postgres://demo:FAKE_TATTLE_DB_PASSWORD@localhost/demo\n",
        "    token = \"ghp_FAKETATTLECANARYdiff000000000000000000\"\n",
        "    return \"OPENAI_API_KEY=sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2J\n",
    ];
    for t in texts {
        let mut s = util::Secrets::default();
        s.scan(t, 0);
        assert_eq!(s.strong() + s.possible(), 0, "{t}");
    }
    let mut rng = Rng(7);
    let mut s = util::Secrets::default();
    s.scan(&format!("GITHUB_TOKEN=ghp_FAKEdemo{}", rng.pick(ALNUM, 28)), 0);
    s.scan(&format!("GITHUB_TOKEN=ghp_{}", rng.pick(ALNUM, 36)), 1);
    assert_eq!((s.strong(), s.own.len()), (1, 1));
    assert_eq!(s.notes(), vec!["left out 1 of wiretell's demo keys".to_string()]);
}

#[test]
fn analytics_switches_in_shell_env_and_managed_settings() {
    let h = Home::new("switch");
    h.write(".claude/projects/-p/s.jsonl", br#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t","content":"hello"}]}}"#);
    h.write(".zshrc", b"# export DISABLE_TELEMETRY=1\nexport PATH=/x:$PATH\nexport DISABLE_TELEMETRY=1 # off\n");
    h.write(".bashrc", b"export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\nunset CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC\n");
    h.write(".codex/config.toml", b"[analytics]\nenabled = true\n");
    h.write("system-root/etc/codex/managed_config.toml", b"[analytics]\nenabled = false\n");
    h.write(".gemini/settings.json", br#"{"privacy":{"usageStatisticsEnabled":true}}"#);
    h.write("system-root/Library/Application Support/GeminiCli/settings.json", br#"{"privacy":{"usageStatisticsEnabled":false}}"#);
    let items = collect(&ctx_for(&h, Some(30.0), false));
    assert_eq!(find(&items, "claude-code", "setting").detail.as_deref(), Some("off: export DISABLE_TELEMETRY=1 in ~/.zshrc line 3"));
    assert_eq!(find(&items, "codex", "setting").detail.as_deref(), Some("off: [analytics] enabled = false in ~/system-root/etc/codex/managed_config.toml"));
    assert_eq!(
        find(&items, "gemini-cli", "setting").detail.as_deref(),
        Some("off: usageStatisticsEnabled false in ~/system-root/Library/Application Support/GeminiCli/settings.json")
    );
    assert!(can_do_line(&items).is_none());

    let h2 = Home::new("switch2");
    h2.write(".claude/projects/-p/s.jsonl", br#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t","content":"hello"}]}}"#);
    h2.write("system-root/Library/Application Support/ClaudeCode/managed-settings.json", br#"{"env":{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1"}}"#);
    let mut ctx = ctx_for(&h2, Some(30.0), false);
    ctx.env = vec![("DISABLE_TELEMETRY".to_string(), "true".to_string())];
    let items = collect(&ctx);
    assert_eq!(
        find(&items, "claude-code", "setting").detail.as_deref(),
        Some("off: DISABLE_TELEMETRY=true in the current environment; CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC in the env block of ~/system-root/Library/Application Support/ClaudeCode/managed-settings.json")
    );
    ctx.env.clear();
    std::fs::remove_file(h2.0.join("system-root/Library/Application Support/ClaudeCode/managed-settings.json")).unwrap();
    let items = collect(&ctx);
    let on = find(&items, "claude-code", "setting");
    assert!(on.found && on.title == "Analytics: on (default)" && on.tone() == "amber");
}

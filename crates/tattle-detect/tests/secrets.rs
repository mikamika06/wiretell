mod support;

use support::*;
use wiretell_detect::{Kind, mask_secret, scan_secrets};

fn jwt(r: &mut Rng) -> String {
    let h = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let p = b64url(format!(r#"{{"sub":"{}","iat":1767225600}}"#, r.pick(DIGITS, 10)).as_bytes());
    format!("{h}.{p}.{}", r.pick(URL64, 43))
}

fn pem(r: &mut Rng, kind: &str) -> String {
    let mut s = format!("-----BEGIN {kind}-----\n");
    for _ in 0..12 {
        s.push_str(&r.pick(B64, 64));
        s.push('\n');
    }
    s.push_str(&r.pick(B64, 20));
    s.push_str("==\n");
    s.push_str(&format!("-----END {kind}-----"));
    s
}

fn cases() -> Vec<(String, &'static str, u8)> {
    let mut r = Rng::new(7);
    let mut v = vec![
        (format!("AKIA{}", r.pick(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)), "aws-access-key-id", 3),
        (format!("ghp_{}", r.pick(ALNUM, 36)), "github-pat", 3),
        (format!("gho_{}", r.pick(ALNUM, 36)), "github-oauth-token", 3),
        (format!("ghu_{}", r.pick(ALNUM, 36)), "github-user-token", 3),
        (format!("ghs_{}", r.pick(ALNUM, 36)), "github-app-token", 3),
        (format!("ghr_{}", r.pick(ALNUM, 36)), "github-refresh-token", 3),
        (format!("github_pat_11{}_{}", r.pick(UPPERNUM, 20), r.pick(ALNUM, 59)), "github-fine-grained-pat", 3),
        (format!("glpat-{}", r.pick(ALNUM, 20)), "gitlab-pat", 3),
        (format!("xoxb-{}-{}-{}", r.pick(DIGITS, 12), r.pick(DIGITS, 13), r.pick(ALNUM, 24)), "slack-token", 3),
        (
            format!("https://hooks.slack.com/services/T{}/B{}/{}", r.pick(UPPERNUM, 8), r.pick(UPPERNUM, 10), r.pick(ALNUM, 24)),
            "slack-webhook",
            3,
        ),
        (format!("sk_live_{}", r.pick(ALNUM, 24)), "stripe-secret-key", 3),
        (format!("rk_live_{}", r.pick(ALNUM, 24)), "stripe-restricted-key", 3),
        (format!("sk_test_{}", r.pick(ALNUM, 24)), "stripe-test-key", 2),
        (format!("pk_live_{}", r.pick(ALNUM, 24)), "stripe-publishable-key", 1),
        (format!("sk-proj-{}T3BlbkFJ{}", r.pick(URL64, 74), r.pick(URL64, 74)), "openai-api-key", 3),
        (format!("sk-svcacct-{}", r.pick(URL64, 60)), "openai-service-account-key", 3),
        (format!("sk-admin-{}", r.pick(URL64, 60)), "openai-admin-key", 3),
        (format!("sk-{}T3BlbkFJ{}", r.pick(ALNUM, 20), r.pick(ALNUM, 20)), "openai-api-key", 3),
        (format!("sk-or-v1-{}", r.pick(HEX, 64)), "openrouter-api-key", 3),
        (format!("sk-ant-api03-{}AA", r.pick(URL64, 93)), "anthropic-api-key", 3),
        (format!("sk-ant-admin01-{}AA", r.pick(URL64, 93)), "anthropic-admin-key", 3),
        (format!("sk-ant-oat01-{}AA", r.pick(URL64, 93)), "anthropic-oauth-token", 3),
        (format!("sk-ant-ort01-{}AA", r.pick(URL64, 93)), "anthropic-refresh-token", 3),
        (format!("AIza{}", r.pick(URL64, 35)), "google-api-key", 3),
        (format!("GOCSPX-{}", r.pick(URL64, 28)), "google-oauth-client-secret", 3),
        (format!("ya29.{}", r.pick(URL64, 120)), "google-oauth-access-token", 3),
        (jwt(&mut r), "jwt", 2),
        (format!("npm_{}", r.pick(ALNUM, 36)), "npm-token", 3),
        (format!("pypi-AgEIcHlwaS5vcmc{}", r.pick(URL64, 70)), "pypi-token", 3),
        (format!("hf_{}", r.pick(LETTERS, 34)), "huggingface-token", 3),
        (format!("SG.{}.{}", r.pick(URL64, 22), r.pick(URL64, 43)), "sendgrid-api-key", 3),
        (format!("SK{}", r.pick(HEX, 32)), "twilio-api-key", 3),
        (format!("7{}:AA{}", r.pick(DIGITS, 9), r.pick(URL64, 33)), "telegram-bot-token", 3),
        (format!("M{}.{}.{}", r.pick(ALNUM, 25), r.pick(URL64, 6), r.pick(URL64, 27)), "discord-bot-token", 3),
        (format!("shpat_{}", r.pick(HEX, 32)), "shopify-token", 3),
        (format!("dop_v1_{}", r.pick(HEX, 64)), "digitalocean-token", 3),
        (format!("dapi{}", r.pick(HEX, 32)), "databricks-token", 3),
        (format!("gsk_{}", r.pick(ALNUM, 52)), "groq-api-key", 3),
        (format!("xai-{}", r.pick(ALNUM, 80)), "xai-api-key", 3),
        (format!("pplx-{}", r.pick(ALNUM, 48)), "perplexity-api-key", 3),
        (format!("r8_{}", r.pick(ALNUM, 37)), "replicate-api-token", 3),
        (format!("lin_api_{}", r.pick(ALNUM, 40)), "linear-api-key", 3),
        (format!("hvs.{}", r.pick(URL64, 95)), "vault-token", 3),
        (format!("sbp_{}", r.pick(HEX, 40)), "supabase-token", 3),
        (format!("figd_{}", r.pick(URL64, 40)), "figma-token", 3),
        (format!("NRAK-{}", r.pick(UPPERNUM, 27)), "newrelic-api-key", 3),
    ];
    v.push((pem(&mut r, "RSA PRIVATE KEY"), "private-key", 3));
    v.push((pem(&mut r, "OPENSSH PRIVATE KEY"), "private-key", 3));
    v
}

#[test]
fn every_specific_rule_fires_once_with_exact_span() {
    for (key, rule, sev) in cases() {
        let text = format!("Here is the config you asked about:\n  value = \"{key}\"\nthanks\n");
        let f = scan_secrets(&text);
        assert_eq!(f.len(), 1, "rule {rule}: {:?}", f.iter().map(|x| &x.rule).collect::<Vec<_>>());
        let f = &f[0];
        assert_eq!(f.rule, rule);
        assert_eq!(f.kind, Kind::Secret);
        assert_eq!(f.severity, sev, "rule {rule}");
        assert_eq!(&text[f.start.unwrap()..f.end.unwrap()], key, "rule {rule}");
        assert!(!f.detail.contains(&key[key.len() / 2..]), "detail leaks the secret for {rule}");
    }
}

#[test]
fn labels_are_human() {
    let mut r = Rng::new(11);
    let key = format!("sk-proj-{}", r.pick(URL64, 80));
    let f = scan_secrets(&key);
    assert_eq!(f[0].label, "OpenAI API key");
    assert_eq!(f[0].detail, format!("sk-proj-\u{2026}{}", &key[key.len() - 4..]));
}

#[test]
fn pem_labels() {
    let mut r = Rng::new(3);
    let text = format!("key:\n{}\n", pem(&mut r, "RSA PRIVATE KEY"));
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].label, "RSA private key");
    assert!(f[0].detail.starts_with("-----BEGIN RSA PRIVATE KEY-----\u{2026}"));
    assert!(text[f[0].start.unwrap()..f[0].end.unwrap()].ends_with("-----END RSA PRIVATE KEY-----"));
}

#[test]
fn gcp_service_account_json() {
    let mut r = Rng::new(5);
    let mut body = String::new();
    for _ in 0..10 {
        body.push_str(&r.pick(B64, 64));
        body.push_str("\\n");
    }
    let text = format!(
        r#"{{"type": "service_account", "project_id": "demo-proj", "private_key_id": "{}", "private_key": "-----BEGIN PRIVATE KEY-----\n{}-----END PRIVATE KEY-----\n", "client_email": "bot@demo-proj.iam.gserviceaccount.com"}}"#,
        r.pick(HEX, 40),
        body
    );
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].rule, "gcp-service-account-key");
    assert_eq!(f[0].label, "Google Cloud service account key");
}

#[test]
fn aws_secret_in_context() {
    let mut r = Rng::new(9);
    let id = format!("AKIA{}", r.pick(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16));
    let secret = r.pick(B64, 40);
    let text = format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n");
    let f = scan_secrets(&text);
    let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
    assert_eq!(rules, vec!["aws-access-key-id", "aws-secret-access-key"]);
    assert_eq!(&text[f[1].start.unwrap()..f[1].end.unwrap()], secret);
}

#[test]
fn specific_rule_beats_env_assignment() {
    let mut r = Rng::new(13);
    let key = format!("sk-ant-api03-{}AA", r.pick(URL64, 93));
    let text = format!("ANTHROPIC_API_KEY={key}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "anthropic-api-key");
    assert_eq!(f[0].severity, 3);
}

#[test]
fn generic_env_assignments() {
    let text = "DB_HOST=db.internal\nDB_PASSWORD=Tr0ub4dor&3zq\nLOG_LEVEL=debug\n";
    let f = scan_secrets(text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].rule, "generic-password");
    assert_eq!(f[0].severity, 2);
    assert_eq!(&text[f[0].start.unwrap()..f[0].end.unwrap()], "Tr0ub4dor&3zq");
    assert_eq!(f[0].label, "value of a `DB_PASSWORD` field");

    let mut r = Rng::new(17);
    let v = r.pick(ALNUM, 32);
    let text = format!("export MISTRAL_API_KEY=\"{v}\"\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "mistral-api-key");
    assert_eq!(f[0].label, "Mistral API key");
    assert_eq!(f[0].severity, 3);

    let v = r.pick(HEX, 40);
    let text = format!("settings:\n  client_secret: {v}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "generic-secret");

    let v = r.pick(ALNUM, 24);
    let text = format!("env.SERVICE_TOKEN: {v}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "generic-token");
}

#[test]
fn urls_with_passwords() {
    let mut r = Rng::new(19);
    let pass = r.pick(ALNUM, 18);
    let text = format!("DATABASE_URL=postgres://app_user:{pass}@db.internal:5432/app\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].rule, "connection-string-password");
    assert_eq!(&text[f[0].start.unwrap()..f[0].end.unwrap()], pass);
    assert!(f[0].detail.starts_with("postgres://app_user:"));
    assert!(f[0].detail.ends_with("@db.internal:5432"));
    assert!(!f[0].detail.contains(&pass));

    let text = format!("git clone https://deploy:{pass}@git.internal/team/repo.git\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "url-password");
    for host in ["git.example.net", "proxy.example.com:8080", "db.internal.example", "ci.test"] {
        let text = format!("https://deploy:{pass}@{host}/x and sftp://bob:{pass}@{host}/home");
        assert!(scan_secrets(&text).is_empty(), "{host}");
    }
    assert!(scan_secrets("export HTTPS_PROXY='http://user:p%40ssw0rd@proxy.corp.lan:8080'").is_empty());

    let text = format!("mongodb+srv://ops:{pass}@cluster0.abcde.mongodb.net/?retryWrites=true");
    assert_eq!(scan_secrets(&text)[0].rule, "connection-string-password");
    let text = format!("redis://:{pass}@cache.internal:6379/0");
    assert_eq!(scan_secrets(&text)[0].rule, "connection-string-password");
}

#[test]
fn header_credentials() {
    let mut r = Rng::new(23);
    let tok = r.pick(ALNUM, 40);
    let text = format!("curl -H \"Authorization: Bearer {tok}\" https://api.example.net/v1\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "bearer-token");
    assert_eq!(f[0].severity, 2);

    let basic = b64(format!("deploy:{}", r.pick(ALNUM, 16)).as_bytes());
    let text = format!("Authorization: Basic {basic}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "basic-auth");

    let j = jwt(&mut r);
    let text = format!("Authorization: Bearer {j}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "jwt");
}

#[test]
fn placeholders_and_code_are_quiet() {
    let texts = [
        "OPENAI_API_KEY=your_api_key_here",
        "export GITHUB_TOKEN=${GITHUB_TOKEN}",
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "token: process.env.TOKEN",
        "password: <password>",
        "SECRET_KEY=changeme",
        "PASSWORD=********",
        "api_key = \"sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"",
        "const cache_key = \"user_profile_v2\";",
        "max_tokens: 4096",
        "let token = lexer.next_token();",
        "password = getpass.getpass()",
        "DATABASE_URL=postgres://user:password@localhost:5432/db",
        "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----",
        "Authorization: Bearer YOUR_TOKEN",
        "key: value",
        "fn token(&self) -> Token { self.token }",
        "api_key: Option<String>,",
        "password: String,",
        "let secret = matches.value_of(\"secret\").unwrap();",
        "if token == \"expected-token-value-1\" {",
        "PWD=/Users/someone/projects/demo",
        "TOKEN_URL=https://auth.example.net/oauth/token",
        "The basic functionality is documented below",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        "sk-ant-api03-REPLACE_ME_REPLACE_ME_REPLACE_ME_REPLACE_ME_REPLACE_ME_REPLACE_ME_REPLACE_ME",
        "secret_key_name: app-signing-key-name",
        "\"input_tokens\": 12345, \"output_tokens\": 678",
        "http://localhost:8080/path",
        "user@example.com",
    ];
    for t in texts {
        let f = scan_secrets(t);
        assert!(f.is_empty(), "false positive on {t:?}: {f:?}");
    }
}

#[test]
fn repeated_secret_reported_once() {
    let mut r = Rng::new(29);
    let key = format!("ghp_{}", r.pick(ALNUM, 36));
    let text = format!("a {key}\nb {key}\nc {key}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].start, Some(2));
}

#[test]
fn utf8_offsets() {
    let mut r = Rng::new(31);
    let key = format!("ghp_{}", r.pick(ALNUM, 36));
    let text = format!("Ключ для деплою: {key} — не показуй нікому");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1);
    assert_eq!(&text[f[0].start.unwrap()..f[0].end.unwrap()], key);
}

#[test]
fn masking() {
    let mut r = Rng::new(37);
    let body = r.pick(URL64, 60);
    let key = format!("sk-ant-api03-{body}");
    assert_eq!(mask_secret(&key), format!("sk-ant-api03-\u{2026}{}", &body[body.len() - 4..]));
    assert_eq!(mask_secret("hunter2"), "****");
    let gh = format!("ghp_{}", r.pick(ALNUM, 36));
    assert!(mask_secret(&gh).starts_with("ghp_\u{2026}"));
    assert_eq!(mask_secret(&gh).chars().count(), 9);
    let generic = r.pick(ALNUM, 32);
    let m = mask_secret(&generic);
    assert_eq!(m.chars().count(), 7);
    assert!(m.starts_with(&generic[..2]));
    let bearer = format!("Bearer {gh}");
    assert!(mask_secret(&bearer).starts_with("Bearer ghp_\u{2026}"));
    assert!(mask_secret(&pem(&mut r, "EC PRIVATE KEY")).starts_with("-----BEGIN EC PRIVATE KEY-----\u{2026}"));
    let hook = format!("https://hooks.slack.com/services/T{}/B{}/{}", r.pick(UPPERNUM, 8), r.pick(UPPERNUM, 10), r.pick(ALNUM, 24));
    assert!(mask_secret(&hook).starts_with("https://hooks.slack.com/services/\u{2026}"));
    assert_eq!(mask_secret(""), "");
    assert_eq!(mask_secret("пароль-дуже-секретний-123"), "па\u{2026}-123");
}

#[test]
fn big_text_is_fast_enough() {
    let mut r = Rng::new(41);
    let mut text = String::new();
    while text.len() < 4 << 20 {
        text.push_str(&format!(
            "    let {} = {}.{}(\"{}\", {});\n",
            r.word(),
            r.word(),
            r.word(),
            r.pick(ALNUM, 12),
            r.below(1000)
        ));
    }
    let key = format!("ghp_{}", r.pick(ALNUM, 36));
    text.push_str(&key);
    let t = std::time::Instant::now();
    let f = scan_secrets(&text);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("scan_secrets on {} MiB: {ms:.1} ms, {} findings", text.len() >> 20, f.len());
    assert!(f.iter().any(|x| x.rule == "github-pat"));
}

#[test]
fn zero_runs_still_fire() {
    let demo = ["sk_test_51Tattle", "DemoFakeKey", "0000000000000000000000000000Zq"].concat();
    let text = format!("STRIPE_SECRET_KEY={demo}\n");
    let f = scan_secrets(&text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].rule, "stripe-test-key");
    assert_eq!(&text[f[0].start.unwrap()..f[0].end.unwrap()], demo);

    let text = "APP_SECRET_KEY=k9Qm2Xv7000000000000000000000000Lp\n";
    let f = scan_secrets(text);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].rule, "generic-key");
    assert_eq!(f[0].severity, 2);

    assert!(scan_secrets("STRIPE_SECRET_KEY=sk_test_000000000000000000000000").is_empty());
}

#[test]
fn url_password_detail_is_fully_masked() {
    let text = "postgres://billing:hunter2pass@db.internal.lan:5432/billing";
    let f = scan_secrets(text);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].detail, "postgres://billing:\u{2022}\u{2022}\u{2022}@db.internal.lan:5432");
}

fn jwt_with(r: &mut Rng, payload: &str) -> String {
    format!("{}.{}.{}", b64url(br#"{"alg":"HS256","typ":"JWT"}"#), b64url(payload.as_bytes()), r.pick(URL64, 43))
}

#[test]
fn links_tracking_and_public_keys_are_quiet() {
    let mut r = Rng::new(71);
    let link = jwt_with(&mut r, r#"{"url":"https://cdn.internal/a.png","scope":"read","iat":1767225600,"exp":1767229200}"#);
    let ad = jwt_with(&mut r, r#"{"exp":1767229200,"payload":"abc"}"#);
    let none = format!("{}.{}.{}", b64url(br#"{"alg":"none"}"#), b64url(br#"{"sub":"42"}"#), r.pick(URL64, 20));
    let anon = jwt_with(&mut r, r#"{"iss":"supabase","ref":"abcdefgh","role":"anon"}"#);
    let gkey = format!("AIza{}", r.pick(ALNUM, 35));
    let akia = format!("AKIA{}", r.pick(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16));
    let tok = r.pick(ALNUM, 64);
    let quiet = [
        format!("GET https://cdn.internal/i.png?token={link}"),
        format!("https://shop.internal/#primacyToken={ad}"),
        format!("Authorization: Bearer {none}"),
        format!("const SUPA = \"{anon}\";"),
        format!("GET 200 https://api.internal/list?aid=1&msToken={tok}"),
        format!("https://p16.cdn.internal/obj~tplv-noop.image?dr=18692&refresh_token={tok}"),
        format!("https://meet.internal/j/123?pwd={tok}"),
        format!("https://out.links.internal/?app_name=web&token={tok}"),
        format!("    advToken = {tok}"),
        format!("x-vercel-challenge-token: {tok}"),
        format!("publicKeyToken=\"{}\"", r.pick(HEX, 16)),
        format!("{{\"applicationServerKey\":\"{tok}\"}}"),
        format!("rudder: {{\"writeKey\":\"{tok}\"}}"),
        format!("    Retry Token: {tok}"),
        format!("POST xhr https://translate.googleapis.com/t?client=chrome&key={gkey}"),
        format!("55.3 POST optimizationguide-pa.googleapis.com /v1:GetModels?key={gkey} 1126 400"),
        "- login:password:email:email_password:2FA_key:backup".to_string(),
        format!("\"mapApi\":{{\"google\":{{\"apiKey\":\"{gkey}\"}}}}"),
        format!("https://bucket.s3.amazonaws.com/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={akia}%2F20261221%2Fus-east-1%2Fs3%2Faws4_request"),
        "    private var token: NSObjectProtocol?".to_string(),
        "format: login:pass:mail:mail_pass:cookie:uagent".to_string(),
        format!("pkcs11:model=ST-338;manufacturer=ACME;token={}", r.pick(ALNUM, 26)),
    ];
    for q in &quiet {
        assert!(scan_secrets(q).is_empty(), "{q}: {:?}", scan_secrets(q));
    }
    let user = jwt_with(&mut r, r#"{"sub":"u-42","roles":["admin"],"exp":1767229200}"#);
    let loud = [
        (format!("authorization: Bearer {user}"), "jwt"),
        (format!("https://api.internal/v1/me?access_token={tok}"), "generic-token"),
        (format!("GEMINI_API_KEY={gkey}"), "google-api-key"),
        (format!("https://generativelanguage.googleapis.com/v1beta/models?key={gkey}"), "google-api-key"),
        (format!("POST generativelanguage.googleapis.com /v1beta/models?key={gkey}"), "google-api-key"),
        (format!("aws_access_key_id = {akia}"), "aws-access-key-id"),
        (format!("\"refresh_token\": \"{tok}\""), "generic-token"),
    ];
    for (l, rule) in &loud {
        let f = scan_secrets(l);
        assert_eq!(f.len(), 1, "{l}: {f:?}");
        assert_eq!(f[0].rule, *rule, "{l}");
    }
}

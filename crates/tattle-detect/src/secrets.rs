use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memchr::memmem;
use regex::Regex;

use crate::{Finding, Kind};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    Plain,
    Random,
    Mixed,
    Jwt,
    Basic,
    UrlPass,
}

type Tail = Option<&'static [u8]>;

const B: Tail = Some(b"");
const U: Tail = Some(b"_-");
const N: Tail = None;

struct Rule {
    id: &'static str,
    label: &'static str,
    sev: u8,
    check: Check,
    tail: Tail,
    re: &'static str,
}

const fn rule(id: &'static str, label: &'static str, sev: u8, check: Check, tail: Tail, re: &'static str) -> Rule {
    Rule { id, label, sev, check, tail, re }
}

use Check::*;

static RULES: &[Rule] = &[
    rule("aws-access-key-id", "AWS access key ID", 3, Plain, B, r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}"),
    rule(
        "aws-secret-access-key",
        "AWS secret access key",
        3,
        Random,
        Some(b"/+="),
        r#"(?i)(?:aws[a-z0-9_\-. ]{0,20}secret|secret[_\-. ]?access[_\-. ]?key)[a-z0-9_\-. "']{0,25}?[ \t]*(?::=|=>|:|=)[ \t"']{0,4}([A-Za-z0-9/+]{40})"#,
    ),
    rule("github-pat", "GitHub personal access token", 3, Random, U, r"ghp_[A-Za-z0-9]{36,}"),
    rule("github-oauth-token", "GitHub OAuth token", 3, Random, U, r"gho_[A-Za-z0-9]{36,}"),
    rule("github-user-token", "GitHub user-to-server token", 3, Random, U, r"ghu_[A-Za-z0-9]{36,}"),
    rule("github-app-token", "GitHub app token", 3, Random, U, r"ghs_[A-Za-z0-9]{36,}"),
    rule("github-refresh-token", "GitHub refresh token", 3, Random, U, r"ghr_[A-Za-z0-9]{36,}"),
    rule("github-fine-grained-pat", "GitHub fine-grained token", 3, Random, U, r"github_pat_[A-Za-z0-9_]{70,}"),
    rule("gitlab-pat", "GitLab personal access token", 3, Random, U, r"glpat-[A-Za-z0-9_\-]{20,}(?:\.[A-Za-z0-9_\-]{2,}){0,2}"),
    rule("gitlab-token", "GitLab token", 3, Random, U, r"gl(?:dt|rt|ptt|ft|cbt|imt|oas|soat|wt|agent)-[A-Za-z0-9_\-]{20,}"),
    rule("slack-token", "Slack token", 3, Random, U, r"xox[abposr]-[0-9]{6,}(?:-[0-9A-Za-z]{4,}){1,4}"),
    rule("slack-token", "Slack token", 3, Random, U, r"xoxe(?:\.xox[bp])?-[0-9]-[A-Za-z0-9]{100,}"),
    rule("slack-app-token", "Slack app token", 3, Random, U, r"xapp-[0-9]-[A-Z0-9]{6,}-[0-9]{6,}-[a-z0-9]{32,}"),
    rule("slack-webhook", "Slack webhook URL", 3, Plain, N, r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/+\-]{20,}"),
    rule("stripe-secret-key", "Stripe secret key", 3, Random, U, r"sk_live_[0-9A-Za-z]{20,}"),
    rule("stripe-restricted-key", "Stripe restricted key", 3, Random, U, r"rk_live_[0-9A-Za-z]{20,}"),
    rule("stripe-test-key", "Stripe test key", 2, Random, U, r"[sr]k_test_[0-9A-Za-z]{20,}"),
    rule("stripe-publishable-key", "Stripe publishable key", 1, Random, U, r"pk_live_[0-9A-Za-z]{20,}"),
    rule("stripe-webhook-secret", "Stripe webhook secret", 3, Random, Some(b"+/="), r"whsec_[A-Za-z0-9+/=]{32,}"),
    rule("openai-api-key", "OpenAI API key", 3, Random, U, r"sk-proj-[A-Za-z0-9_\-]{40,}"),
    rule("openai-service-account-key", "OpenAI service account key", 3, Random, U, r"sk-svcacct-[A-Za-z0-9_\-]{40,}"),
    rule("openai-admin-key", "OpenAI admin key", 3, Random, U, r"sk-admin-[A-Za-z0-9_\-]{40,}"),
    rule("openai-api-key", "OpenAI API key", 3, Random, U, r"sk-[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,}"),
    rule("openrouter-api-key", "OpenRouter API key", 3, Random, U, r"sk-or-v1-[a-f0-9]{64}"),
    rule("anthropic-api-key", "Anthropic API key", 3, Random, U, r"sk-ant-api0[0-9]-[A-Za-z0-9_\-]{60,}"),
    rule("anthropic-admin-key", "Anthropic admin key", 3, Random, U, r"sk-ant-admin0[0-9]-[A-Za-z0-9_\-]{60,}"),
    rule("anthropic-oauth-token", "Anthropic OAuth token", 3, Random, U, r"sk-ant-oat0[0-9]-[A-Za-z0-9_\-]{60,}"),
    rule("anthropic-refresh-token", "Anthropic refresh token", 3, Random, U, r"sk-ant-ort0[0-9]-[A-Za-z0-9_\-]{60,}"),
    rule("anthropic-key", "Anthropic key", 3, Random, U, r"sk-ant-[a-z]{2,8}[0-9]{2}-[A-Za-z0-9_\-]{60,}"),
    rule("google-api-key", "Google API key", 3, Random, U, r"AIza[0-9A-Za-z_\-]{35}"),
    rule("google-oauth-client-secret", "Google OAuth client secret", 3, Random, U, r"GOCSPX-[A-Za-z0-9_\-]{28}"),
    rule("google-oauth-access-token", "Google OAuth access token", 3, Random, U, r"ya29\.[0-9A-Za-z_\-]{30,}"),
    rule("google-oauth-refresh-token", "Google OAuth refresh token", 3, Random, U, r"1//0[0-9A-Za-z_\-]{40,}"),
    rule("jwt", "JSON Web Token", 2, Jwt, U, r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{16,}"),
    rule("npm-token", "npm access token", 3, Random, U, r"npm_[A-Za-z0-9]{36}"),
    rule("pypi-token", "PyPI API token", 3, Random, U, r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}"),
    rule("pypi-token", "TestPyPI API token", 2, Random, U, r"pypi-AgENdGVzdC5weXBpLm9yZw[A-Za-z0-9_\-]{50,}"),
    rule("huggingface-token", "Hugging Face token", 3, Mixed, U, r"hf_[A-Za-z]{34}"),
    rule("huggingface-token", "Hugging Face org token", 3, Mixed, U, r"api_org_[A-Za-z]{34}"),
    rule("sendgrid-api-key", "SendGrid API key", 3, Random, U, r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    rule("twilio-api-key", "Twilio API key", 3, Random, B, r"SK[0-9a-f]{32}"),
    rule(
        "twilio-auth-token",
        "Twilio auth token",
        3,
        Random,
        B,
        r#"(?i)twilio[a-z0-9_\-. ]{0,20}(?:auth|token|secret)[a-z0-9_\-. "']{0,20}?[ \t]*(?::=|=>|:|=)[ \t"']{0,4}([0-9a-f]{32})"#,
    ),
    rule("telegram-bot-token", "Telegram bot token", 3, Random, U, r"[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}"),
    rule("discord-bot-token", "Discord bot token", 3, Mixed, U, r"[MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}"),
    rule(
        "discord-webhook",
        "Discord webhook URL",
        3,
        Plain,
        U,
        r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,68}",
    ),
    rule("shopify-token", "Shopify token", 3, Random, U, r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"),
    rule("digitalocean-token", "DigitalOcean token", 3, Random, U, r"do[opr]_v1_[a-f0-9]{64}"),
    rule("databricks-token", "Databricks token", 3, Random, U, r"dapi[a-f0-9]{32}(?:-[0-9]+)?"),
    rule("groq-api-key", "Groq API key", 3, Random, U, r"gsk_[A-Za-z0-9]{52}"),
    rule("xai-api-key", "xAI API key", 3, Random, U, r"xai-[A-Za-z0-9]{80}"),
    rule("perplexity-api-key", "Perplexity API key", 3, Random, U, r"pplx-[A-Za-z0-9]{48}"),
    rule("replicate-api-token", "Replicate API token", 3, Random, U, r"r8_[A-Za-z0-9]{37}"),
    rule("langsmith-api-key", "LangSmith API key", 3, Random, U, r"lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}"),
    rule("notion-token", "Notion integration token", 3, Random, U, r"ntn_[0-9]{11}[A-Za-z0-9]{32,36}"),
    rule("linear-api-key", "Linear API key", 3, Random, U, r"lin_api_[A-Za-z0-9]{40}"),
    rule("atlassian-api-token", "Atlassian API token", 3, Random, Some(b"_-="), r"ATATT3[A-Za-z0-9_\-=]{150,}"),
    rule("sentry-token", "Sentry auth token", 3, Random, Some(b"_+/="), r"sntrys_[A-Za-z0-9+/=_]{80,}"),
    rule("sentry-token", "Sentry auth token", 3, Random, U, r"sntryu_[a-f0-9]{64}"),
    rule("postman-api-key", "Postman API key", 3, Random, U, r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}"),
    rule("doppler-token", "Doppler token", 3, Random, U, r"dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,44}"),
    rule("pulumi-token", "Pulumi access token", 3, Random, U, r"pul-[a-f0-9]{40}"),
    rule("terraform-token", "Terraform Cloud token", 3, Random, Some(b"_-="), r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70}"),
    rule("vault-token", "HashiCorp Vault token", 3, Random, U, r"hv[sb]\.[A-Za-z0-9_\-]{90,}"),
    rule("square-token", "Square access token", 3, Random, U, r"sq0atp-[0-9A-Za-z_\-]{22}"),
    rule("square-secret", "Square OAuth secret", 3, Random, U, r"sq0csp-[0-9A-Za-z_\-]{43}"),
    rule("age-secret-key", "age secret key", 3, Plain, B, r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"),
    rule("supabase-token", "Supabase access token", 3, Random, U, r"sbp_[a-f0-9]{40}"),
    rule("supabase-secret-key", "Supabase secret key", 3, Random, U, r"sb_secret_[A-Za-z0-9_\-]{30,}"),
    rule("heroku-api-key", "Heroku API key", 3, Random, U, r"HRKU-[A-Za-z0-9_\-]{58,70}"),
    rule("grafana-token", "Grafana service account token", 3, Random, U, r"glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}"),
    rule("grafana-cloud-token", "Grafana Cloud token", 3, Random, Some(b"+/="), r"glc_[A-Za-z0-9+/]{32,}={0,2}"),
    rule("newrelic-api-key", "New Relic API key", 3, Random, U, r"NRAK-[A-Z0-9]{27}"),
    rule("figma-token", "Figma token", 3, Random, U, r"figd_[A-Za-z0-9_\-]{40,}"),
    rule("azure-storage-key", "Azure storage account key", 3, Random, Some(b"+/="), r"AccountKey=([A-Za-z0-9+/]{86}==)"),
    rule("azure-client-secret", "Azure client secret", 3, Random, Some(b"_~.-"), r"[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.\-]{31,34}"),
    rule("flyio-token", "Fly.io token", 3, Random, N, r"FlyV1 fm[12][ar]?_[A-Za-z0-9+/=_,\-]{100,}"),
    rule("mailchimp-api-key", "Mailchimp API key", 3, Random, U, r"[0-9a-f]{32}-us[0-9]{1,2}"),
    rule("facebook-token", "Facebook access token", 3, Mixed, U, r"EAA[BCDGIQ][A-Za-z0-9]{90,}"),
    rule(
        "connection-string-password",
        "Connection string with password",
        3,
        UrlPass,
        N,
        r#"(?i)(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb|couchdb|neo4j(?:\+s)?|bolt|ldaps?|s?ftp|smtps?|snowflake|jdbc:[a-z0-9]+)://(?P<user>[^\s:/@'"`<>\\]*):(?P<pass>[^\s@/'"`<>\\]+)@(?P<host>[^\s/'"`<>\\?#@,;]+)"#,
    ),
    rule(
        "url-password",
        "Password in URL",
        3,
        UrlPass,
        N,
        r#"(?i)(?P<scheme>https?)://(?P<user>[^\s:/@'"`<>\\]+):(?P<pass>[^\s@/'"`<>\\]+)@(?P<host>[A-Za-z0-9][A-Za-z0-9.\-]*)"#,
    ),
    rule("bearer-token", "Bearer token", 2, Random, Some(b"_-.~+/="), r"(?i)bearer[ \t]+([A-Za-z0-9_\-.~+/]{20,}=*)"),
    rule("basic-auth", "HTTP basic auth credentials", 3, Basic, Some(b"+/="), r"(?i)basic[ \t]+([A-Za-z0-9+/]{12,}={0,2})"),
];

const PRIO_SPECIFIC: u8 = 10;
const PRIO_URL: u8 = 6;
const PRIO_HEADER: u8 = 4;
const PRIO_VENDOR: u8 = 3;
const PRIO_GENERIC: u8 = 1;

fn rule_prio(r: &Rule) -> u8 {
    match (r.check, r.id) {
        (UrlPass, _) => PRIO_URL,
        (_, "bearer-token" | "basic-auth") => PRIO_HEADER,
        _ => PRIO_SPECIFIC,
    }
}

struct Compiled {
    re: Regex,
    has_group: bool,
}

fn compiled() -> &'static [Compiled] {
    static C: OnceLock<Vec<Compiled>> = OnceLock::new();
    C.get_or_init(|| {
        RULES
            .iter()
            .map(|r| {
                let re = Regex::new(r.re).unwrap_or_else(|e| panic!("rule {}: {e}", r.id));
                let has_group = re.captures_len() > 1;
                Compiled { re, has_group }
            })
            .collect()
    })
}

#[cfg(test)]
pub(crate) fn rule_count() -> usize {
    RULES.len() + 3
}

struct Cand {
    start: usize,
    end: usize,
    prio: u8,
    order: usize,
    rule: String,
    label: String,
    sev: u8,
    detail: String,
    value: String,
}

pub fn prefixed_rule(rule: &str, value: &str) -> bool {
    RULES.iter().zip(compiled()).any(|(r, c)| {
        r.id == rule && r.check != UrlPass && !c.has_group && c.re.find(value).is_some_and(|m| m.start() == 0 && m.end() == value.len())
    })
}

pub fn scan_secrets(text: &str) -> Vec<Finding> {
    let mut cands = Vec::new();
    let bytes = text.as_bytes();
    for (i, (r, c)) in RULES.iter().zip(compiled()).enumerate() {
        if r.check == UrlPass {
            scan_url_rule(text, i, r, c, &mut cands);
            continue;
        }
        for caps in c.re.captures_iter(text) {
            let m = if c.has_group { caps.get(1) } else { caps.get(0) };
            let Some(m) = m else { continue };
            let (s, e) = (m.start(), m.end());
            if !boundary_ok(bytes, s, e, r.tail) {
                continue;
            }
            let v = m.as_str();
            if v.len() > 1024 || is_placeholder(v) {
                continue;
            }
            let ok = match r.check {
                Plain => true,
                Random => looks_random(v),
                Mixed => mixed_case(v) && looks_random(v),
                Jwt => jwt_ok(v),
                Basic => basic_ok(v),
                UrlPass => false,
            };
            if !ok {
                continue;
            }
            cands.push(Cand {
                start: s,
                end: e,
                prio: rule_prio(r),
                order: i,
                rule: r.id.to_string(),
                label: r.label.to_string(),
                sev: r.sev,
                detail: mask_secret(v),
                value: v.to_string(),
            });
        }
    }
    scan_pem(text, &mut cands);
    scan_assignments(text, &mut cands);
    cands.retain(|c| !public_value(text, c.start, &c.value));
    resolve(cands)
}

const IDENTITY_CLAIMS: &[&str] = &[
    "sub", "email", "user_id", "userId", "uid", "user", "username", "preferred_username", "role", "roles", "scope",
    "scp", "client_id", "clientId", "azp", "account_id", "accountId", "oid", "tid", "appid", "sid", "session_id",
    "sessionId", "api_key", "apiKey", "key_id", "tenant_id", "org_id", "organization_id", "project_id", "team_id",
];

const LINK_CLAIMS: &[&str] = &["url", "path", "file", "page", "continue"];

fn public_value(text: &str, start: usize, v: &str) -> bool {
    let b = text.as_bytes();
    let pre = b[start.saturating_sub(160)..start].to_ascii_lowercase();
    if v.len() == 20 && (v.starts_with("AKIA") || v.starts_with("ASIA")) && pre.ends_with(b"credential=") {
        return true;
    }
    if v.starts_with("AIza") && google_public(b, start, &pre) {
        return true;
    }
    v.starts_with("eyJ") && jwt_public(v)
}

fn google_public(b: &[u8], start: usize, pre: &[u8]) -> bool {
    if let Some((at, url)) = url_before(b, start) {
        let host = if url.starts_with(b"/") {
            let head = &b[..at.saturating_sub(1)];
            let hs = head.iter().rposition(|c| c.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(0);
            String::from_utf8_lossy(&head[hs..]).to_ascii_lowercase()
        } else {
            url_host(url).to_ascii_lowercase()
        };
        return !(host == "generativelanguage.googleapis.com" || host.ends_with("aiplatform.googleapis.com"));
    }
    [&b"mapapi"[..], b"maps", b"firebase"].iter().any(|w| memchr::memmem::find(pre, w).is_some())
}

fn url_before(b: &[u8], at: usize) -> Option<(usize, &[u8])> {
    if at == 0 || !matches!(b[at - 1], b'=') {
        return None;
    }
    let mut i = at - 1;
    while i > 0 && is_name_byte(b[i - 1]) {
        i -= 1;
    }
    if i == 0 || !matches!(b[i - 1], b'?' | b'&' | b'#' | b';') {
        return None;
    }
    let mut j = i - 1;
    let lim = j.saturating_sub(4096);
    while j > lim && !matches!(b[j - 1], b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'(' | b')' | b'<' | b'>' | b'`' | b'[' | b']') {
        j -= 1;
    }
    let chunk = &b[j..i - 1];
    let has_scheme = memchr::memmem::find(chunk, b"://").is_some() || memchr::memmem::find(chunk, b":\\/\\/").is_some();
    (has_scheme || chunk.starts_with(b"pkcs11:") || chunk.starts_with(b"/")).then_some((j, chunk))
}

fn url_host(url: &[u8]) -> &str {
    let s = std::str::from_utf8(url).unwrap_or("");
    let rest = s.split_once("://").or_else(|| s.split_once(":\\/\\/")).map(|x| x.1).unwrap_or(s);
    rest.split(['/', '?', ':', '\\', '#']).next().unwrap_or("")
}

fn media_url(url: &[u8]) -> bool {
    let s = String::from_utf8_lossy(url).to_ascii_lowercase();
    let path = s.split(['?', '#']).next().unwrap_or("");
    const EXT: &[&str] = &[
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".heic", ".image", ".awebp", ".svg", ".ico", ".mp4",
        ".m3u8", ".webm", ".mov", ".mp3", ".m4a", ".ts", ".mpd",
    ];
    EXT.iter().any(|e| path.ends_with(e))
}

fn json_top_keys(b: &[u8]) -> Vec<String> {
    let mut keys = Vec::new();
    let mut depth = 0i32;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b'"' => {
                let st = i + 1;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                let en = i.min(b.len());
                let mut k = i + 1;
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if depth == 1 && k < b.len() && b[k] == b':' {
                    keys.push(String::from_utf8_lossy(&b[st..en]).into_owned());
                }
            }
            _ => {}
        }
        i += 1;
    }
    keys
}

fn jwt_public(v: &str) -> bool {
    let mut parts = v.split('.');
    let (Some(h), Some(p)) = (parts.next(), parts.next()) else { return false };
    let (Some(hb), Some(pb)) = (b64_decode(h, true), b64_decode(p, true)) else { return false };
    if hb.first() != Some(&b'{') || pb.first() != Some(&b'{') {
        return false;
    }
    let hs: String = String::from_utf8_lossy(&hb).chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    if hs.contains("\"alg\":\"none\"") {
        return true;
    }
    let ps: String = String::from_utf8_lossy(&pb).chars().filter(|c| !c.is_whitespace()).collect();
    if ps.contains("\"role\":\"anon\"") {
        return true;
    }
    let keys = json_top_keys(&pb);
    if keys.iter().any(|k| LINK_CLAIMS.contains(&k.as_str())) {
        return true;
    }
    !keys.iter().any(|k| IDENTITY_CLAIMS.contains(&k.as_str()))
}

const AUTH_PARAM: &[&str] = &[
    "access", "api", "apikey", "secret", "password", "passwd", "auth", "private", "client", "bearer", "refresh",
    "session", "accesstoken", "authtoken", "apitoken", "refreshtoken", "bearertoken", "clientsecret", "secretkey",
    "accesskey", "privatekey",
];

fn prev_word(b: &[u8], ns: usize) -> Option<String> {
    if ns < 2 || b[ns - 1] != b' ' {
        return None;
    }
    let mut i = ns - 1;
    while i > 0 && b[i - 1].is_ascii_alphabetic() && ns - 1 - i < 20 {
        i -= 1;
    }
    (i < ns - 1).then(|| String::from_utf8_lossy(&b[i..ns - 1]).to_ascii_lowercase())
}

fn boundary_ok(b: &[u8], s: usize, e: usize, tail: Tail) -> bool {
    if s > 0 && b[s].is_ascii_alphanumeric() && b[s - 1].is_ascii_alphanumeric() {
        return false;
    }
    if let Some(extra) = tail
        && e < b.len()
    {
        let n = b[e];
        if n.is_ascii_alphanumeric() || extra.contains(&n) {
            return false;
        }
    }
    true
}

fn scan_url_rule(text: &str, order: usize, r: &Rule, c: &Compiled, out: &mut Vec<Cand>) {
    for caps in c.re.captures_iter(text) {
        let (Some(scheme), Some(user), Some(pass), Some(host)) =
            (caps.name("scheme"), caps.name("user"), caps.name("pass"), caps.name("host"))
        else {
            continue;
        };
        if scheme.start() > 0 && text.as_bytes()[scheme.start() - 1].is_ascii_alphanumeric() && r.id == "url-password" {
            continue;
        }
        let (u, p, h) = (user.as_str(), pass.as_str(), host.as_str());
        if u.len() > 128 || p.len() > 256 || h.len() > 255 || example_host(h) {
            continue;
        }
        if !url_password_ok(u, p) {
            continue;
        }
        let host_trim = h.trim_end_matches(['.', ')', ']', '}']);
        out.push(Cand {
            start: pass.start(),
            end: pass.end(),
            prio: rule_prio(r),
            order,
            rule: r.id.to_string(),
            label: r.label.to_string(),
            sev: r.sev,
            detail: format!("{}://{}:\u{2022}\u{2022}\u{2022}@{}", scheme.as_str(), u, host_trim),
            value: p.to_string(),
        });
    }
}

fn example_host(h: &str) -> bool {
    let h = h.to_ascii_lowercase();
    let h = h.rsplit_once(':').filter(|(_, p)| p.bytes().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(&h);
    let h = h.trim_end_matches('.');
    ["example.com", "example.org", "example.net"].iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
        || [".example", ".test", ".invalid"].iter().any(|t| h.ends_with(t))
        || h == "example"
}

fn unleet(p: &str) -> String {
    let b = p.as_bytes();
    let mut d = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            d.push(u8::from_str_radix(&p[i + 1..i + 3], 16).unwrap_or(b'%'));
            i += 3;
        } else {
            d.push(b[i]);
            i += 1;
        }
    }
    d.iter()
        .map(|c| match c.to_ascii_lowercase() {
            b'@' | b'4' => 'a',
            b'0' => 'o',
            b'1' | b'!' => 'i',
            b'3' => 'e',
            b'$' | b'5' => 's',
            b'7' => 't',
            c => c as char,
        })
        .collect()
}

fn url_password_ok(user: &str, pass: &str) -> bool {
    if pass.len() < 3 || is_placeholder(pass) {
        return false;
    }
    if !user.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'%' | b'+' | b'-' | b'@')) {
        return false;
    }
    if !pass.bytes().all(|c| c.is_ascii_graphic()) || pass.bytes().any(|c| matches!(c, b'[' | b']' | b'{' | b'}' | b'^' | b'|' | b'`')) {
        return false;
    }
    let lp = pass.to_ascii_lowercase();
    if has_control_escape(&lp) {
        return false;
    }
    const WORDS: &[&str] = &["password", "passwd", "secret", "token", "sesame", "changeme", "example", "dummy"];
    let norm = unleet(pass);
    if WORDS.iter().any(|w| lp.contains(w) || norm.contains(w)) {
        return false;
    }
    if pass.len() < 8 && pass.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) && pass.bytes().filter(|c| c.is_ascii_digit()).count() <= 1 {
        return false;
    }
    if pass.starts_with('$') || pass.starts_with('%') || pass.starts_with(':') {
        return false;
    }
    if pass.bytes().all(|c| c.is_ascii_digit()) && pass.len() <= 5 {
        return false;
    }
    if pass.bytes().all(|c| c == b'*' || c == b'x' || c == b'X' || c == b'.') {
        return false;
    }
    if lp == user.to_ascii_lowercase() {
        return false;
    }
    const DEFAULTS: &[&str] = &[
        "pass", "password", "passwd", "pwd", "secret", "token", "changeme", "pw", "yourpassword", "mypassword",
        "your_password", "your-password", "password123", "pass123", "test", "testing", "admin", "root", "user",
        "guest", "demo", "foo", "bar", "baz", "dummy", "postgres", "mysql", "redis", "mongo", "rabbitmq",
        "example", "sample", "default", "apikey", "api_key", "token123", "secret123", "hunter2", "qwerty",
        "letmein", "abc123", "123456", "12345678", "username", "user123", "docker", "local", "dev", "development",
    ];
    if DEFAULTS.contains(&lp.as_str()) {
        return false;
    }
    if user.starts_with('$') || user.starts_with('{') {
        return false;
    }
    true
}

fn has_control_escape(lower: &str) -> bool {
    let b = lower.as_bytes();
    b.windows(3).any(|w| w[0] == b'%' && ((matches!(w[1], b'0' | b'1') && w[2].is_ascii_hexdigit()) || (w[1] == b'7' && w[2] == b'f')))
}

fn scan_pem(text: &str, out: &mut Vec<Cand>) {
    let b = text.as_bytes();
    for pos in memmem::find_iter(b, b"-----BEGIN ") {
        let after = pos + 11;
        let limit = (after + 64).min(b.len());
        let Some(close) = memmem::find(&b[after..limit], b"-----") else {
            continue;
        };
        let kind_bytes = &b[after..after + close];
        if !kind_bytes.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b' ') {
            continue;
        }
        let kind = std::str::from_utf8(kind_bytes).unwrap_or("");
        if !(kind.ends_with("PRIVATE KEY") || kind.ends_with("PRIVATE KEY BLOCK")) {
            continue;
        }
        let body_start = after + close + 5;
        let search_end = (body_start + 65536).min(b.len());
        let (body_end, span_end) = match memmem::find(&b[body_start..search_end], b"-----END ") {
            Some(e) => {
                let e_abs = body_start + e;
                let tail_end = (e_abs + 9 + 64).min(b.len());
                let span_end = memmem::find(&b[e_abs + 9..tail_end], b"-----").map(|c| e_abs + 9 + c + 5).unwrap_or(e_abs + 9);
                (e_abs, span_end)
            }
            None => {
                let mut i = body_start;
                while i < search_end {
                    let c = b[i];
                    if is_b64(c) || c.is_ascii_whitespace() {
                        i += 1;
                    } else if c == b'\\' && i + 1 < search_end && matches!(b[i + 1], b'n' | b'r') {
                        i += 2;
                    } else {
                        break;
                    }
                }
                (i, i)
            }
        };
        let body = &b[body_start..body_end];
        let mut b64 = 0usize;
        let mut other = 0usize;
        let mut last4: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < body.len() {
            let c = body[i];
            if c == b'\\' && i + 1 < body.len() && matches!(body[i + 1], b'n' | b'r') {
                i += 2;
                continue;
            }
            if is_b64(c) {
                b64 += 1;
                if c != b'=' {
                    last4.push(c);
                    if last4.len() > 4 {
                        last4.remove(0);
                    }
                }
            } else if !c.is_ascii_whitespace() {
                other += 1;
            }
            i += 1;
        }
        if b64 < 64 || other * 5 > b64 {
            continue;
        }
        let body_text = String::from_utf8_lossy(body);
        if is_placeholder_body(&body_text) {
            continue;
        }
        let header = format!("-----BEGIN {kind}-----");
        let window_start = pos.saturating_sub(400);
        let before = &b[window_start..pos];
        let wide_start = pos.saturating_sub(4000);
        let wide_end = (span_end + 4000).min(b.len());
        let wide = &b[wide_start..wide_end];
        let gcp = memmem::find(before, b"private_key").is_some()
            && (memmem::find(wide, b"service_account").is_some() || memmem::find(wide, b"gserviceaccount.com").is_some());
        let (rule, label) = if gcp {
            ("gcp-service-account-key".to_string(), "Google Cloud service account key".to_string())
        } else {
            ("private-key".to_string(), pem_label(kind))
        };
        let value: String = body.iter().filter(|c| is_b64(**c)).map(|c| *c as char).collect();
        out.push(Cand {
            start: pos,
            end: span_end,
            prio: PRIO_SPECIFIC,
            order: RULES.len(),
            rule,
            label,
            sev: 3,
            detail: format!("{header}\u{2026}{}", String::from_utf8_lossy(&last4)),
            value,
        });
    }
}

fn is_placeholder_body(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("...") || l.contains('\u{2026}') || l.contains("xxxxxxxx") || l.contains("example") || l.contains("redacted")
}

fn pem_label(kind: &str) -> String {
    let k = kind.trim_end_matches(" BLOCK").trim_end_matches("PRIVATE KEY").trim();
    match k {
        "" => "Private key".to_string(),
        "RSA" => "RSA private key".to_string(),
        "EC" => "EC private key".to_string(),
        "DSA" => "DSA private key".to_string(),
        "OPENSSH" => "OpenSSH private key".to_string(),
        "PGP" => "PGP private key".to_string(),
        "ENCRYPTED" => "Encrypted private key".to_string(),
        other => format!("{other} private key"),
    }
}

fn is_b64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'='
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SecretKind {
    Password,
    Secret,
    Token,
    Key,
    Credential,
}

impl SecretKind {
    fn slug(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::Secret => "secret",
            SecretKind::Token => "token",
            SecretKind::Key => "key",
            SecretKind::Credential => "credentials",
        }
    }
}

fn assign_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build([
                "password", "passwd", "passphrase", "passcode", "pass", "pwd", "secret", "token", "key", "credential",
                "creds", "auth",
            ])
            .expect("keyword automaton")
    })
}

fn is_name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.'
}

fn scan_assignments(text: &str, out: &mut Vec<Cand>) {
    let b = text.as_bytes();
    let mut last_end = 0usize;
    for m in assign_ac().find_iter(b) {
        if m.start() < last_end {
            continue;
        }
        let mut ns = m.start();
        while ns > 0 && is_name_byte(b[ns - 1]) && m.start() - ns < 120 {
            ns -= 1;
        }
        let mut ne = m.end();
        while ne < b.len() && is_name_byte(b[ne]) && ne - m.end() < 120 {
            ne += 1;
        }
        last_end = ne;
        while ns < ne && matches!(b[ns], b'.' | b'-') {
            ns += 1;
        }
        let mut name_end = ne;
        while name_end > ns && matches!(b[name_end - 1], b'.' | b'-') {
            name_end -= 1;
        }
        if name_end != ne || name_end <= ns {
            continue;
        }
        let Some((vs, ve)) = value_after(b, ne) else { continue };
        let name = &text[ns..ne];
        let segs = segments(name);
        let Some(kind) = classify(&segs, name) else { continue };
        if kind == SecretKind::Token && segs.len() == 1 && prev_word(b, ns).is_some_and(|w| TOKEN_DENY.contains(&w.as_str())) {
            continue;
        }
        if let Some((_, url)) = url_before(b, ne + 1).filter(|_| b.get(ne) == Some(&b'=')) {
            if media_url(url) || !segs.iter().any(|s| AUTH_PARAM.contains(&s.as_str())) {
                continue;
            }
        }
        let value = &text[vs..ve];
        if !generic_value_ok(value, kind) {
            continue;
        }
        let vendor = segs.iter().take(segs.len().saturating_sub(1)).find_map(|s| vendor_of(s));
        let shown = if name.len() > 60 { &name[name.len() - 60..] } else { name };
        let (rule, label, sev, prio) = match vendor {
            Some((slug, display)) => {
                let api = segs.iter().any(|s| s == "api" || s == "apikey");
                let (ks, kl) = match kind {
                    SecretKind::Key if api => ("api-key", "API key"),
                    SecretKind::Key => ("key", "key"),
                    SecretKind::Token => ("token", "token"),
                    SecretKind::Secret => ("secret", "secret"),
                    SecretKind::Password => ("password", "password"),
                    SecretKind::Credential => ("credentials", "credentials"),
                };
                (format!("{slug}-{ks}"), format!("{display} {kl}"), 3, PRIO_VENDOR)
            }
            None => (
                format!("generic-{}", kind.slug()),
                field_label(shown.trim_start_matches(['.', '_', '-'])),
                2,
                PRIO_GENERIC,
            ),
        };
        out.push(Cand {
            start: vs,
            end: ve,
            prio,
            order: RULES.len() + 1,
            rule,
            label,
            sev,
            detail: mask_secret(value),
            value: value.to_string(),
        });
    }
}

fn field_label(name: &str) -> String {
    let article = if name.chars().next().is_some_and(|c| "aeiouAEIOU".contains(c)) { "an" } else { "a" };
    format!("value of {article} `{name}` field")
}

fn value_after(b: &[u8], ne: usize) -> Option<(usize, usize)> {
    let len = b.len();
    let mut i = ne;
    if i < len && (b[i] == b'"' || b[i] == b'\'') {
        i += 1;
    }
    let mut n = 0;
    while i < len && (b[i] == b' ' || b[i] == b'\t') && n < 8 {
        i += 1;
        n += 1;
    }
    if i >= len {
        return None;
    }
    match b[i] {
        b'=' => {
            if i + 1 < len && b[i + 1] == b'=' {
                return None;
            }
            if i + 1 < len && b[i + 1] == b'>' {
                i += 2;
            } else {
                i += 1;
            }
        }
        b':' => {
            if i + 1 < len && b[i + 1] == b':' {
                return None;
            }
            if i + 1 < len && b[i + 1] == b'=' {
                i += 2;
            } else {
                i += 1;
            }
        }
        _ => return None,
    }
    let mut n = 0;
    while i < len && (b[i] == b' ' || b[i] == b'\t') && n < 8 {
        i += 1;
        n += 1;
    }
    if i >= len {
        return None;
    }
    let q = b[i];
    if q == b'"' || q == b'\'' || q == b'`' {
        let vs = i + 1;
        let lim = (vs + 512).min(len);
        let mut j = vs;
        while j < lim && b[j] != q && b[j] != b'\n' {
            j += 1;
        }
        if j >= lim || b[j] != q {
            return None;
        }
        return Some((vs, j));
    }
    let vs = i;
    let lim = (vs + 512).min(len);
    let mut j = vs;
    while j < lim {
        let c = b[j];
        if c.is_ascii_whitespace() || matches!(c, b',' | b';' | b'"' | b'\'' | b'`') {
            break;
        }
        j += 1;
    }
    if j == lim && lim < len {
        return None;
    }
    let mut k = j;
    while k < len && (b[k] == b' ' || b[k] == b'\t') {
        k += 1;
    }
    if k < len && !matches!(b[k], b'\n' | b'\r' | b'#') {
        return None;
    }
    while j > vs && b[j - 1] == b'.' {
        j -= 1;
    }
    if j <= vs {
        return None;
    }
    Some((vs, j))
}

fn segments(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut segs = Vec::new();
    let mut cur = String::new();
    for i in 0..chars.len() {
        let c = chars[i];
        if c == '_' || c == '-' || c == '.' {
            if !cur.is_empty() {
                segs.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if c.is_ascii_uppercase() && !cur.is_empty() {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower) {
                segs.push(std::mem::take(&mut cur));
            }
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs
}

const KEY_QUAL: &[&str] = &[
    "api", "secret", "access", "private", "client", "app", "master", "auth", "signing", "sign", "encryption", "encrypt",
    "crypto", "license", "licence", "account", "service", "admin", "subscription", "webhook", "consumer", "session",
    "jwt", "hmac", "cipher", "deploy", "ssh", "gpg", "pgp", "root", "bot", "sdk", "live", "prod", "production",
    "server", "integration", "developer", "dev", "personal", "user", "shared", "storage", "cookie",
];

const TOKEN_DENY: &[&str] = &[
    "max", "min", "page", "next", "prev", "previous", "continuation", "sync", "csrf", "xsrf", "cursor", "stop", "num",
    "total", "input", "output", "prompt", "completion", "cache", "cached", "reasoning", "thinking", "count", "limit",
    "budget", "cancellation", "cancel", "idempotency", "resume", "pagination", "end", "start", "bos", "eos", "pad",
    "unk", "sep", "cls", "mask", "special", "first", "last", "expected", "actual", "test", "mock", "fake", "dummy",
    "sample", "example", "type", "kind", "new", "old", "raw", "parsed", "lexer", "parser", "syntax", "ast", "lex",
    "current", "cur", "peek", "ident", "punct", "delim", "open", "close", "eof", "cancellation", "text", "word",
    "ms", "adv", "ad", "ads", "advert", "jsc", "chain", "recaptcha", "captcha", "challenge", "help", "retry", "device",
    "push", "sharing", "share",
];

const PASS_QUAL: &[&str] = &[
    "db", "database", "mysql", "postgres", "postgresql", "pg", "redis", "admin", "root", "user", "smtp", "mail",
    "email", "ftp", "sftp", "proxy", "ldap", "vnc", "rdp", "wifi", "sudo", "login", "account", "basic", "http", "auth",
    "app", "api", "service", "master", "keystore", "store", "truststore", "mongo", "mongodb", "rabbitmq", "amqp",
];

fn classify(segs: &[String], name: &str) -> Option<SecretKind> {
    let mut v: Vec<&str> = segs.iter().map(|s| s.as_str()).collect();
    while let Some(last) = v.last() {
        if last.bytes().all(|c| c.is_ascii_digit()) || *last == "value" || *last == "val" {
            v.pop();
        } else {
            break;
        }
    }
    let last = *v.last()?;
    if v.iter().any(|s| *s == "public" || *s == "publishable") || v.ends_with(&["application", "server", "key"]) {
        return None;
    }
    let prev = if v.len() >= 2 { Some(v[v.len() - 2]) } else { None };
    let is_vendor = |p: Option<&str>| p.is_some_and(|p| vendor_of(p).is_some());
    match last {
        "password" | "passwd" | "passphrase" | "passcode" | "pwd" => Some(SecretKind::Password),
        "pass" => match prev {
            None => Some(SecretKind::Password),
            Some(p) if PASS_QUAL.contains(&p) || vendor_of(p).is_some() => Some(SecretKind::Password),
            _ => None,
        },
        "secret" | "secrets" | "clientsecret" => Some(SecretKind::Secret),
        "token" | "tokens" | "accesstoken" | "authtoken" | "apitoken" | "refreshtoken" | "bearertoken" => match prev {
            Some(p) if TOKEN_DENY.contains(&p) => None,
            _ => Some(SecretKind::Token),
        },
        "key" | "keys" => match prev {
            Some(p) if KEY_QUAL.contains(&p) => Some(SecretKind::Key),
            p if is_vendor(p) => Some(SecretKind::Key),
            _ => None,
        },
        "apikey" | "secretkey" | "accesskey" | "privatekey" | "masterkey" | "signingkey" | "encryptionkey" => {
            Some(SecretKind::Key)
        }
        "credential" | "credentials" | "creds" => Some(SecretKind::Credential),
        "auth" if v.len() == 1 && name.starts_with('_') => Some(SecretKind::Credential),
        _ => None,
    }
}

static VENDORS: &[(&str, &str, &str)] = &[
    ("openai", "openai", "OpenAI"),
    ("anthropic", "anthropic", "Anthropic"),
    ("claude", "anthropic", "Anthropic"),
    ("mistral", "mistral", "Mistral"),
    ("cohere", "cohere", "Cohere"),
    ("together", "together", "Together AI"),
    ("togetherai", "together", "Together AI"),
    ("deepseek", "deepseek", "DeepSeek"),
    ("fireworks", "fireworks", "Fireworks AI"),
    ("groq", "groq", "Groq"),
    ("xai", "xai", "xAI"),
    ("grok", "xai", "xAI"),
    ("perplexity", "perplexity", "Perplexity"),
    ("pplx", "perplexity", "Perplexity"),
    ("replicate", "replicate", "Replicate"),
    ("huggingface", "huggingface", "Hugging Face"),
    ("hf", "huggingface", "Hugging Face"),
    ("gemini", "gemini", "Gemini"),
    ("google", "google", "Google"),
    ("gcp", "google", "Google Cloud"),
    ("azure", "azure", "Azure"),
    ("aws", "aws", "AWS"),
    ("voyage", "voyage", "Voyage AI"),
    ("jina", "jina", "Jina AI"),
    ("elevenlabs", "elevenlabs", "ElevenLabs"),
    ("assemblyai", "assemblyai", "AssemblyAI"),
    ("deepgram", "deepgram", "Deepgram"),
    ("cerebras", "cerebras", "Cerebras"),
    ("openrouter", "openrouter", "OpenRouter"),
    ("pinecone", "pinecone", "Pinecone"),
    ("weaviate", "weaviate", "Weaviate"),
    ("qdrant", "qdrant", "Qdrant"),
    ("tavily", "tavily", "Tavily"),
    ("serpapi", "serpapi", "SerpApi"),
    ("firecrawl", "firecrawl", "Firecrawl"),
    ("langfuse", "langfuse", "Langfuse"),
    ("langsmith", "langsmith", "LangSmith"),
    ("langchain", "langchain", "LangChain"),
    ("wandb", "wandb", "Weights & Biases"),
    ("stripe", "stripe", "Stripe"),
    ("github", "github", "GitHub"),
    ("gitlab", "gitlab", "GitLab"),
    ("slack", "slack", "Slack"),
    ("discord", "discord", "Discord"),
    ("telegram", "telegram", "Telegram"),
    ("twilio", "twilio", "Twilio"),
    ("sendgrid", "sendgrid", "SendGrid"),
    ("mailgun", "mailgun", "Mailgun"),
    ("postmark", "postmark", "Postmark"),
    ("resend", "resend", "Resend"),
    ("sentry", "sentry", "Sentry"),
    ("datadog", "datadog", "Datadog"),
    ("cloudflare", "cloudflare", "Cloudflare"),
    ("vercel", "vercel", "Vercel"),
    ("netlify", "netlify", "Netlify"),
    ("supabase", "supabase", "Supabase"),
    ("firebase", "firebase", "Firebase"),
    ("clerk", "clerk", "Clerk"),
    ("auth0", "auth0", "Auth0"),
    ("okta", "okta", "Okta"),
    ("shopify", "shopify", "Shopify"),
    ("notion", "notion", "Notion"),
    ("linear", "linear", "Linear"),
    ("figma", "figma", "Figma"),
    ("npm", "npm", "npm"),
    ("pypi", "pypi", "PyPI"),
    ("dockerhub", "dockerhub", "Docker Hub"),
    ("heroku", "heroku", "Heroku"),
    ("digitalocean", "digitalocean", "DigitalOcean"),
    ("algolia", "algolia", "Algolia"),
    ("mapbox", "mapbox", "Mapbox"),
    ("paypal", "paypal", "PayPal"),
    ("plaid", "plaid", "Plaid"),
    ("coinbase", "coinbase", "Coinbase"),
    ("binance", "binance", "Binance"),
    ("stability", "stability", "Stability AI"),
    ("airtable", "airtable", "Airtable"),
    ("hubspot", "hubspot", "HubSpot"),
    ("atlassian", "atlassian", "Atlassian"),
    ("jira", "atlassian", "Atlassian"),
    ("databricks", "databricks", "Databricks"),
    ("snowflake", "snowflake", "Snowflake"),
];

fn vendor_of(seg: &str) -> Option<(&'static str, &'static str)> {
    VENDORS.iter().find(|(k, _, _)| *k == seg).map(|(_, slug, display)| (*slug, *display))
}

fn generic_value_ok(v: &str, kind: SecretKind) -> bool {
    let b = v.as_bytes();
    let password = kind == SecretKind::Password;
    let min = if password { 8 } else { 12 };
    if b.len() < min || b.len() > 512 {
        return false;
    }
    if placeholder_check(v, false) {
        return false;
    }
    if let Some(core) = v.strip_suffix('?')
        && core.bytes().next().is_some_and(|c| c.is_ascii_alphabetic())
        && core.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return false;
    }
    if b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b':' | b'|'))
        && b.iter().any(|c| matches!(c, b':' | b'|'))
        && looks_like_words(v)
    {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if has_control_escape(&lower) {
        return false;
    }
    const CODEY: &[&str] = &[
        "secret", "password", "passwd", "token", "apikey", "api_key", "api-key", "private", "credential", "env.",
        "environ", "getenv", "config.", "settings.", "self.", "this.", "params", "args.", "props.", "option", "null",
        "none", "undefined", "function", "lambda", "return", "string", "value", "default", "bearer", "::", "->",
        "=>", "&&", "||", "http:", "https:", "file:",
    ];
    if CODEY.iter().any(|w| lower.contains(w)) {
        return false;
    }
    if b.iter().any(|c| matches!(c, b'(' | b')' | b'{' | b'}' | b'[' | b']' | b'<' | b'>' | b'\\')) {
        return false;
    }
    if matches!(b[0], b'/' | b'~' | b'$' | b'%' | b'@' | b'&' | b'*' | b'#' | b'!' | b'?' | b'.') {
        return false;
    }
    if !b.iter().all(|c| c.is_ascii_graphic()) {
        return false;
    }
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let upper = b.iter().filter(|c| c.is_ascii_uppercase()).count();
    let lower_n = b.iter().filter(|c| c.is_ascii_lowercase()).count();
    let other = b.len() - digits - upper - lower_n;
    let identish = b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
    if identish && digits == 0 {
        if upper == 0 || lower_n == 0 {
            return false;
        }
        let transitions = b.windows(2).filter(|w| w[0].is_ascii_lowercase() != w[1].is_ascii_lowercase()).count();
        if b.len() < 20 || transitions * 4 < b.len() {
            return false;
        }
    }
    if identish && looks_like_words(v) {
        return false;
    }
    let e = entropy(&collapse_runs(b));
    if password {
        let classes = [digits > 0, upper > 0, lower_n > 0, other > 0].iter().filter(|x| **x).count();
        e >= 2.5 && classes >= 2
    } else {
        e >= 3.2 && (digits > 0 || (upper > 0 && lower_n > 0))
    }
}

fn looks_like_words(v: &str) -> bool {
    let parts: Vec<&str> = v.split(['_', '.', '-', ':', '|']).filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return false;
    }
    let wordy = parts
        .iter()
        .filter(|p| {
            let letters = p.bytes().filter(|c| c.is_ascii_alphabetic()).count();
            let vowels = p.bytes().filter(|c| b"aeiouAEIOU".contains(c)).count();
            (letters >= p.len().saturating_sub(1) && vowels > 0 && p.len() <= 12) || (p.len() <= 3)
        })
        .count();
    wordy == parts.len()
}

pub(crate) fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn collapse_runs(b: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    for &c in b {
        if out.last() != Some(&c) {
            out.push(c);
        }
    }
    out
}

fn looks_random(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() < 8 {
        return false;
    }
    let c = collapse_runs(b);
    let e = entropy(&c);
    let min_e = if c.len() >= 20 { 3.0 } else { 2.5 };
    let digits = b.iter().any(|c| c.is_ascii_digit());
    e >= min_e && (digits || mixed_case(v))
}

fn mixed_case(v: &str) -> bool {
    v.bytes().any(|c| c.is_ascii_uppercase()) && v.bytes().any(|c| c.is_ascii_lowercase())
}

pub(crate) fn is_placeholder(s: &str) -> bool {
    placeholder_check(s, true)
}

fn placeholder_check(s: &str, strict_runs: bool) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example", "xxxx", "your_", "your-", "yourkey", "youraccess", "yoursecret", "yourtoken", "yourapi",
        "yourpass", "placeholder", "dummy", "changeme", "change_me", "change-me", "redacted", "replace_me",
        "replaceme", "replace-me", "insert_", "insert-", "insertyour", "sample", "foobar", "lorem", "****",
        "....", "\u{2026}", "${", "{{", "}}", "$(", "<", ">", "%s", "%(", "todo", "fixme", "notreal", "not_real",
        "not-real", "mytoken", "mysecret", "my_secret", "my-secret", "my_token", "my-token", "abcdefgh",
        "12345678",
    ];
    if WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    if b.len() >= 8 {
        let c = collapse_runs(b).len();
        if c <= 6 || (strict_runs && c < 16 && c * 2 < b.len()) {
            return true;
        }
        let mut run = 1;
        for w in b.windows(2) {
            if w[1] == w[0].wrapping_add(1) && w[0].is_ascii_alphanumeric() {
                run += 1;
                if run >= 7 {
                    return true;
                }
            } else {
                run = 1;
            }
        }
        for p in 1..=6 {
            if b.len() < 4 * p {
                break;
            }
            let total = b.len() - p;
            let same = (0..total).filter(|&i| b[i] == b[i + p]).count();
            if same * 100 >= total * 85 {
                return true;
            }
        }
    }
    false
}

fn b64_decode(s: &str, url: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' if !url => 62,
            b'/' if !url => 63,
            b'-' if url => 62,
            b'_' if url => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn jwt_ok(v: &str) -> bool {
    let mut parts = v.split('.');
    let (Some(h), Some(p)) = (parts.next(), parts.next()) else { return false };
    let Some(hb) = b64_decode(h, true) else { return false };
    let Some(pb) = b64_decode(p, true) else { return false };
    let hs = String::from_utf8_lossy(&hb);
    hs.trim_start().starts_with('{') && hs.contains("\"alg\"") && pb.first() == Some(&b'{')
}

fn basic_ok(v: &str) -> bool {
    let Some(d) = b64_decode(v, false) else { return false };
    let Ok(s) = std::str::from_utf8(&d) else { return false };
    if !s.bytes().all(|c| c.is_ascii_graphic() || c == b' ') {
        return false;
    }
    let Some((user, pass)) = s.split_once(':') else { return false };
    !user.is_empty() && pass.len() >= 3 && url_password_ok(user, pass)
}

fn resolve(mut cands: Vec<Cand>) -> Vec<Finding> {
    cands.sort_by(|a, b| {
        b.prio
            .cmp(&a.prio)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.order.cmp(&b.order))
            .then(a.start.cmp(&b.start))
    });
    let mut taken: BTreeMap<usize, usize> = BTreeMap::new();
    let mut kept: Vec<Cand> = Vec::new();
    for c in cands {
        if let Some((_, &e)) = taken.range(..c.end).next_back()
            && e > c.start
        {
            continue;
        }
        taken.insert(c.start, c.end);
        kept.push(c);
    }
    kept.sort_by_key(|c| (c.start, c.end));
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out = Vec::new();
    for c in kept {
        if !seen.insert((c.rule.clone(), c.value)) {
            continue;
        }
        out.push(Finding {
            kind: Kind::Secret,
            severity: c.sev,
            rule: c.rule,
            label: c.label,
            detail: c.detail,
            file_path: None,
            start: Some(c.start),
            end: Some(c.end),
        });
    }
    out
}

static KNOWN_PREFIXES: &[&str] = &[
    "https://hooks.slack.com/services/",
    "https://hooks.slack.com/workflows/",
    "https://hooks.slack.com/triggers/",
    "https://discord.com/api/webhooks/",
    "https://discordapp.com/api/webhooks/",
    "sk-ant-api03-",
    "sk-ant-admin01-",
    "sk-ant-oat01-",
    "sk-ant-ort01-",
    "sk-svcacct-",
    "sk-admin-",
    "sk-proj-",
    "sk-or-v1-",
    "sk-ant-",
    "github_pat_",
    "pypi-AgEIcHlwaS5vcmc",
    "AGE-SECRET-KEY-1",
    "sb_secret_",
    "lsv2_pt_",
    "lsv2_sk_",
    "lin_api_",
    "api_org_",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "pk_test_",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "sq0atp-",
    "sq0csp-",
    "sntrys_",
    "sntryu_",
    "GOCSPX-",
    "glpat-",
    "glrt-",
    "gldt-",
    "shpat_",
    "shpca_",
    "shppa_",
    "shpss_",
    "whsec_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxo-",
    "xoxs-",
    "xoxr-",
    "xoxe-",
    "xapp-",
    "ATATT3",
    "HRKU-",
    "NRAK-",
    "PMAK-",
    "figd_",
    "glsa_",
    "hvs.",
    "hvb.",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "npm_",
    "gsk_",
    "xai-",
    "pplx-",
    "ntn_",
    "sbp_",
    "pul-",
    "glc_",
    "dapi",
    "ya29.",
    "1//0",
    "AKIA",
    "ASIA",
    "AIza",
    "eyJ",
    "hf_",
    "r8_",
    "SG.",
    "sk-",
];

fn known_prefix(s: &str) -> Option<&'static str> {
    KNOWN_PREFIXES.iter().copied().filter(|p| s.starts_with(p)).max_by_key(|p| p.len())
}

fn tail_chars(body: &str, n_total: usize) -> String {
    let k = if n_total >= 12 {
        4
    } else if n_total >= 8 {
        2
    } else {
        0
    };
    let chars: Vec<char> = body.chars().collect();
    chars[chars.len().saturating_sub(k)..].iter().collect()
}

pub fn mask_secret(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.starts_with("-----BEGIN") {
        let header_end = s[10..].find("-----").map(|i| 10 + i + 5).unwrap_or(s.len().min(40));
        let header = &s[..header_end];
        let rest = &s[header_end..];
        let body_end = rest.find("-----END").unwrap_or(rest.len());
        let b64: Vec<char> = rest[..body_end].chars().filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/').collect();
        let last: String = b64[b64.len().saturating_sub(4)..].iter().collect();
        return format!("{header}\u{2026}{last}");
    }
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "] {
        if let Some(rest) = s.strip_prefix(scheme) {
            return format!("{scheme}{}", mask_secret(rest));
        }
    }
    if let Some(p) = known_prefix(s) {
        let body = &s[p.len()..];
        let n = body.chars().count();
        return format!("{p}\u{2026}{}", tail_chars(body, n));
    }
    if let Some(i) = s.find("://") {
        let after = &s[i + 3..];
        if let Some(j) = after.find('/') {
            let cut = i + 3 + j + 1;
            let body = &s[cut..];
            let n = body.chars().count();
            return format!("{}\u{2026}{}", &s[..cut], tail_chars(body, n));
        }
    }
    let bot = s.find(':').filter(|&i| (8..=10).contains(&i) && s[..i].bytes().all(|c| c.is_ascii_digit()));
    if let Some(i) = bot {
        let body = &s[i + 1..];
        let n = body.chars().count();
        return format!("{}\u{2026}{}", &s[..=i], tail_chars(body, n));
    }
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    if n >= 20 {
        let lead = chars.iter().position(|c| *c == '_' || *c == '-').filter(|&i| (2..=8).contains(&i));
        if let Some(i) = lead
            && chars[..i].iter().all(|c| c.is_ascii_lowercase())
        {
            let p: String = chars[..=i].iter().collect();
            let t: String = chars[n - 4..].iter().collect();
            return format!("{p}\u{2026}{t}");
        }
    }
    if n >= 16 {
        let h: String = chars[..2].iter().collect();
        let t: String = chars[n - 4..].iter().collect();
        format!("{h}\u{2026}{t}")
    } else if n >= 10 {
        let h: String = chars[..1].iter().collect();
        let t: String = chars[n - 2..].iter().collect();
        format!("{h}\u{2026}{t}")
    } else {
        "****".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_rules_compile() {
        assert_eq!(compiled().len(), RULES.len());
        println!("secret rules: {}", rule_count());
    }

    #[test]
    fn name_segments() {
        assert_eq!(segments("OPENAI_API_KEY"), vec!["openai", "api", "key"]);
        assert_eq!(segments("apiKey"), vec!["api", "key"]);
        assert_eq!(segments("APIKey"), vec!["api", "key"]);
        assert_eq!(segments("x-api-key"), vec!["x", "api", "key"]);
    }

    #[test]
    fn classify_names() {
        let c = |n: &str| classify(&segments(n), n);
        assert!(c("DB_PASSWORD") == Some(SecretKind::Password));
        assert!(c("MONKEY").is_none());
        assert!(c("cache_key").is_none());
        assert!(c("max_tokens").is_none());
        assert!(c("GITHUB_TOKEN") == Some(SecretKind::Token));
        assert!(c("STRIPE_KEY") == Some(SecretKind::Key));
        assert!(c("TOKEN_URL").is_none());
        assert!(c("secret_key") == Some(SecretKind::Key));
    }

    #[test]
    fn placeholders() {
        assert!(is_placeholder("ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));
        assert!(is_placeholder("AKIAIOSFODNN7EXAMPLE"));
        assert!(is_placeholder("your_api_key_here"));
        assert!(is_placeholder("${OPENAI_API_KEY}"));
        assert!(is_placeholder("sk-proj-abcdefghijklmnopqrstuvwxyz"));
        assert!(!is_placeholder("q8Fz2LmR7vKx9PwT4nYc"));
    }
}

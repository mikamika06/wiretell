use crate::decode::human_bytes;
use crate::home;
use anyhow::Result;
use rusqlite::{Connection, params};
use std::io::{IsTerminal, Write};

pub struct Paint {
    on: bool,
}

impl Paint {
    pub fn stderr() -> Paint {
        Paint { on: std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }
    pub fn stdout() -> Paint {
        Paint { on: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
    }
    fn wrap(&self, code: &str, s: &str) -> String {
        if self.on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    pub fn red(&self, s: &str) -> String {
        self.wrap("1;31", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn grey(&self, s: &str) -> String {
        self.wrap("90", s)
    }
    pub fn amber(&self, s: &str) -> String {
        self.wrap("38;5;172", s)
    }
    pub fn by_kind(&self, kind: &str, s: &str) -> String {
        match tone(kind) {
            Tone::Asked => self.grey(s),
            Tone::Neutral => s.to_string(),
            Tone::NotAsked => self.red(s),
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Asked,
    Neutral,
    NotAsked,
}

pub const ASKED_KINDS: &[&str] = &["model", "mcp", "files", "auth"];
pub const ASKED_SQL: &str = "('model','mcp','files','auth')";
pub const NEUTRAL_SQL: &str = "('config','update','passthrough','app')";

pub fn tone(kind: &str) -> Tone {
    if ASKED_KINDS.contains(&kind) {
        Tone::Asked
    } else if kind == "update" || kind == "passthrough" || kind == "config" || kind == "app" {
        Tone::Neutral
    } else {
        Tone::NotAsked
    }
}

pub fn mask_span(rule: &str, span: &str) -> String {
    if rule.contains("password") || rule.contains("basic-auth") {
        "•••".to_string()
    } else {
        wiretell_detect::mask_secret(span)
    }
}

pub fn asked(kind: &str) -> bool {
    tone(kind) == Tone::Asked
}

pub struct SessionRow {
    pub app: String,
    pub command: Option<String>,
    pub project: Option<String>,
    pub started_at: f64,
    pub ended_at: Option<f64>,
}

pub fn session(conn: &Connection, id: i64) -> Result<SessionRow> {
    Ok(conn.query_row(
        "SELECT id, app, app_id, mode, command, project, started_at, ended_at FROM sessions WHERE id = ?1",
        [id],
        |r| {
            Ok(SessionRow {
                app: r.get(1)?,
                command: r.get(4)?,
                project: r.get(5)?,
                started_at: r.get(6)?,
                ended_at: r.get(7)?,
            })
        },
    )?)
}

pub struct HostRow {
    pub host: String,
    pub n: i64,
    pub bytes: i64,
    pub kinds: String,
    pub asked: bool,
    pub neutral: bool,
    pub receivers: Vec<String>,
}

pub fn receiver_name(v: &str) -> String {
    match v {
        "sift" => "Sift".into(),
        "statsig" => "Statsig".into(),
        "datadog" => "Datadog".into(),
        "sentry" => "Sentry".into(),
        "cloudflare" => "Cloudflare".into(),
        "segment" => "Segment".into(),
        "growthbook" => "GrowthBook".into(),
        "amplitude" => "Amplitude".into(),
        "mixpanel" => "Mixpanel".into(),
        "posthog" => "PostHog".into(),
        "intercom" => "Intercom".into(),
        other => {
            let mut c = other.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
    }
}

fn hidden_receivers(host: &str, vendors: &str) -> Vec<String> {
    let h = host.to_ascii_lowercase();
    vendors
        .split(',')
        .map(|v| v.trim())
        .filter(|v| !v.is_empty() && *v != "other" && !h.contains(&v.to_ascii_lowercase()))
        .filter(|v| !matches!((*v, h.as_str()), ("openai", x) if x.ends_with("chatgpt.com") || x.ends_with("oaiusercontent.com")))
        .filter(|v| !matches!((*v, h.as_str()), ("anthropic", x) if x.ends_with("claude.ai") || x.ends_with("claudeusercontent.com")))
        .filter(|v| !matches!((*v, h.as_str()), ("google", x) if x.ends_with("gvt1.com") || x.ends_with("gstatic.com")))
        .map(receiver_name)
        .collect()
}

pub fn hosts(conn: &Connection, sid: i64) -> Result<Vec<HostRow>> {
    let sql = format!(
        "SELECT host, COUNT(*), COALESCE(SUM((COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END)),0), GROUP_CONCAT(kind), CASE WHEN kind IN {ASKED_SQL} THEN 0 WHEN kind IN {NEUTRAL_SQL} THEN 1 ELSE 2 END AS tone, GROUP_CONCAT(DISTINCT vendor) FROM flows WHERE session_id = ?1 AND kind NOT IN ('tls_fail','passthrough') GROUP BY host, tone ORDER BY tone, 3 DESC"
    );
    let mut st = conn.prepare(&sql)?;
    let rows = st
        .query_map([sid], |r| {
            let kinds: String = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            let t: i64 = r.get(4)?;
            let host: String = r.get(0)?;
            let vendors: String = r.get::<_, Option<String>>(5)?.unwrap_or_default();
            let receivers = hidden_receivers(&host, &vendors);
            Ok(HostRow { host, n: r.get(1)?, bytes: r.get(2)?, kinds, asked: t == 0, neutral: t == 1, receivers })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows
        .into_iter()
        .map(|mut h| {
            let names: Vec<String> = h.kinds.split(',').map(String::from).collect();
            h.kinds = crate::decode::count_names(&names, 4);
            h
        })
        .collect())
}

pub struct FindingAgg {
    pub kind: String,
    pub label: String,
    pub detail: String,
    pub flows: i64,
    pub first_flow: i64,
    pub unasked_flows: i64,
}

pub fn findings_agg(conn: &Connection, sid: i64) -> Result<Vec<FindingAgg>> {
    let sql = format!(
        "SELECT fi.kind, fi.label, MAX(COALESCE(fi.detail,'')), MAX(fi.severity), COUNT(DISTINCT fi.flow_id), MIN(fi.flow_id), COUNT(DISTINCT CASE WHEN f.kind NOT IN {ASKED_SQL} THEN fi.flow_id END) FROM findings fi JOIN flows f ON f.id = fi.flow_id WHERE fi.session_id = ?1 GROUP BY fi.kind, fi.label ORDER BY MAX(fi.severity) DESC, fi.kind, fi.label"
    );
    let mut st = conn.prepare(&sql)?;
    let rows = st
        .query_map([sid], |r| {
            Ok(FindingAgg {
                kind: r.get(0)?,
                label: r.get(1)?,
                detail: r.get(2)?,
                flows: r.get(4)?,
                first_flow: r.get(5)?,
                unasked_flows: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub struct Split {
    pub asked_n: i64,
    pub asked_bytes: i64,
    pub unasked_n: i64,
    pub unasked_bytes: i64,
    pub unasked_hosts: i64,
    pub tls: i64,
    pub pass: i64,
    pub secrets: i64,
}

pub fn split(conn: &Connection, sid: i64) -> Result<Split> {
    let sql = format!(
        "SELECT COALESCE(SUM(kind IN {ASKED_SQL}),0), COALESCE(SUM(CASE WHEN kind IN {ASKED_SQL} THEN (COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END) END),0), COALESCE(SUM(kind NOT IN {ASKED_SQL} AND kind NOT IN ('tls_fail','update','passthrough','config','app')),0), COALESCE(SUM(CASE WHEN kind NOT IN {ASKED_SQL} AND kind NOT IN ('tls_fail','update','passthrough','config','app') THEN (COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END) END),0), COUNT(DISTINCT CASE WHEN kind NOT IN {ASKED_SQL} AND kind NOT IN ('update','passthrough','config','app') THEN host END), COALESCE(SUM(kind='tls_fail'),0) FROM flows WHERE session_id = ?1"
    );
    let (asked_n, asked_bytes, unasked_n, unasked_bytes, unasked_hosts, tls) =
        conn.query_row(&sql, [sid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?;
    let secrets: i64 = conn.query_row("SELECT COUNT(DISTINCT label) FROM findings WHERE session_id = ?1 AND kind = 'secret'", [sid], |r| r.get(0))?;
    let pass: i64 = conn.query_row("SELECT COUNT(DISTINCT host) FROM flows WHERE session_id = ?1 AND kind = 'passthrough'", [sid], |r| r.get(0))?;
    Ok(Split { asked_n, asked_bytes, unasked_n, unasked_bytes, unasked_hosts, tls, pass, secrets })
}

fn plural(n: i64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn secs(a: f64, b: Option<f64>) -> String {
    match b {
        Some(b) if b > a => {
            let s = b - a;
            if s < 60.0 { format!("{s:.0} s") } else { format!("{:.0} min", s / 60.0) }
        }
        _ => "running".into(),
    }
}

pub fn print_session_summary(conn: &Connection, sid: i64, out: &mut dyn Write) -> Result<()> {
    let p = Paint::stderr();
    let s = session(conn, sid)?;
    let (n, sent, recv): (i64, i64, i64) = conn.query_row(
        "SELECT COALESCE(SUM(kind NOT IN ('tls_fail','passthrough')),0), COALESCE(SUM((COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END)),0), COALESCE(SUM(res_wire_bytes),0) FROM flows WHERE session_id = ?1",
        [sid],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let sp = split(conn, sid)?;
    let hs = hosts(conn, sid)?;
    let fa = findings_agg(conn, sid)?;
    let cmd = s.command.clone().unwrap_or_else(|| s.app.clone());
    let cmd = cmd.strip_prefix("wiretell ").map(String::from).unwrap_or(cmd);
    let cmd = match cmd.split_once(' ') {
        Some((first, rest)) if first.contains('/') => format!("{} {rest}", std::path::Path::new(first).file_name().and_then(|s| s.to_str()).unwrap_or(first)),
        _ => cmd,
    };
    let cmd_short: String = if cmd.chars().count() > 60 { format!("{}…", cmd.chars().take(59).collect::<String>()) } else { cmd };
    writeln!(out)?;
    writeln!(
        out,
        "{} {} · {} · sent {} · received {} · {}",
        p.bold("wiretell"),
        cmd_short,
        plural(n, "request", "requests"),
        human_bytes(sent as u64),
        human_bytes(recv as u64),
        secs(s.started_at, s.ended_at)
    )?;
    let yes = sp.unasked_n > 0 || sp.secrets > 0 || sp.tls > 0 || fa.iter().any(|f| f.kind == "capability");
    let num = |l: &str| l.split_whitespace().find_map(|w| w.parse::<i64>().ok()).unwrap_or(0);
    let mut why: Vec<String> = Vec::new();
    if sp.unasked_n > 0 {
        why.push(format!("{} ({}) to {}", plural(sp.unasked_n, "request", "requests"), human_bytes(sp.unasked_bytes as u64), plural(sp.unasked_hosts, "host", "hosts")));
    }
    if sp.secrets > 0 {
        let only_model = fa.iter().filter(|f| f.kind == "secret").all(|f| f.unasked_flows == 0);
        why.push(if only_model { format!("{} inside the model request", plural(sp.secrets, "secret", "secrets")) } else { plural(sp.secrets, "secret", "secrets") });
    }
    let called = fa.iter().filter(|f| f.kind == "capability").count();
    if called > 0 {
        why.push(format!("the cloud ran {} on this Mac", plural(called as i64, "tool", "tools")));
    }
    if sp.tls > 0 && sp.unasked_n == 0 {
        why.push(format!("{} it would not let wiretell read", plural(sp.tls, "connection", "connections")));
    }
    let answer = if yes {
        p.red(&format!("Yes: {}", why.join(" · ")))
    } else if n == 0 && sp.pass > 0 {
        format!("Can't tell: wiretell saw {} but could not read them (run `wiretell trust`)", plural(sp.pass, "host", "hosts"))
    } else {
        "No".to_string()
    };
    writeln!(out, "  Sent anything you didn't ask for? {answer}")?;
    let top_offer = fa.iter().filter(|f| f.kind == "access" && f.label.starts_with("offers")).max_by_key(|f| num(&f.label));
    let mut can: Vec<String> = Vec::new();
    if let Some(f) = top_offer {
        can.push(if called > 0 { f.label.clone() } else { format!("{} (none called)", f.label) });
    }
    for f in fa.iter().filter(|f| f.kind == "access" && !f.label.starts_with("offers")) {
        if !can.contains(&f.label) {
            can.push(f.label.clone());
        }
    }
    if !can.is_empty() {
        writeln!(out, "  {}", p.amber(&format!("Can do more than you asked: {}", can.join(" · "))))?;
    }
    let proj = s.project.as_deref().map(|x| home::tilde(std::path::Path::new(x))).unwrap_or_else(|| "the project".into());
    let w = hs.iter().map(|h| h.host.len()).max().unwrap_or(10).clamp(10, 40);
    let asked_hosts: Vec<&HostRow> = hs.iter().filter(|h| h.asked).collect();
    if !asked_hosts.is_empty() {
        writeln!(out, "  {}", p.grey(&format!("asked for: {} · {}", plural(sp.asked_n, "request", "requests"), human_bytes(sp.asked_bytes as u64))))?;
        for h in asked_hosts.iter().take(6) {
            writeln!(out, "    {}", p.grey(&format!("{:<w$}  {:>4} req  {:>9}  {}", h.host, h.n, human_bytes(h.bytes as u64), h.kinds, w = w)))?;
        }
        let files: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "file" && f.unasked_flows < f.flows).collect();
        if !files.is_empty() {
            let list: Vec<String> = files.iter().take(8).map(|f| format!("{} ({})", f.label, f.detail)).collect();
            let more = if files.len() > 8 { format!(", +{} more", files.len() - 8) } else { String::new() };
            writeln!(out, "    {}", p.grey(&format!("with {} from {proj}: {}{}", plural(files.len() as i64, "file", "files"), list.join(", "), more)))?;
        }
    }
    let unasked_hosts: Vec<&HostRow> = hs.iter().filter(|h| !h.asked && !h.neutral).collect();
    if !unasked_hosts.is_empty() || sp.tls > 0 {
        writeln!(out, "  {}", p.red(&format!("not asked for: {} · {}", plural(sp.unasked_n, "request", "requests"), human_bytes(sp.unasked_bytes as u64))))?;
        for h in unasked_hosts.iter().take(10) {
            let recv = if h.receivers.is_empty() { String::new() } else { format!(" · received by {}", h.receivers.join(", ")) };
            let line = format!("{:<w$}  {:>4} req  {:>9}  {}{recv}", h.host, h.n, human_bytes(h.bytes as u64), h.kinds, w = w);
            writeln!(out, "    {}", p.red(&line))?;
        }
        if unasked_hosts.len() > 10 {
            writeln!(out, "    {}", p.red(&format!("… {} more hosts", unasked_hosts.len() - 10)))?;
        }
        if sp.tls > 0 {
            let mut st = conn.prepare("SELECT DISTINCT host FROM flows WHERE session_id = ?1 AND kind = 'tls_fail'")?;
            let hosts: Vec<String> = st.query_map([sid], |r| r.get(0))?.collect::<Result<_, _>>()?;
            writeln!(out, "    {} {}", p.red("content not visible (refused wiretell's certificate):"), hosts.join(", "))?;
        }
        let files: Vec<&FindingAgg> = fa.iter().filter(|f| (f.kind == "file" || f.kind == "diff") && f.unasked_flows > 0).collect();
        if !files.is_empty() {
            let list: Vec<String> = files.iter().take(8).map(|f| format!("{} ({})", f.label, f.detail)).collect();
            writeln!(out, "    {}", p.red(&format!("with content of {} from {proj}: {}", plural(files.len() as i64, "file", "files"), list.join(", "))))?;
        }
        let ids: Vec<String> = fa.iter().filter(|f| f.kind == "identifier" && f.unasked_flows > 0).map(|f| f.label.trim_start_matches("your ").to_string()).collect();
        if !ids.is_empty() {
            writeln!(out, "    {}", p.red(&format!("with your {}", ids.join(", "))))?;
        }
    }
    let switches = crate::store::optout(conn, sid);
    if !switches.is_empty() {
        let (tn, tb, th): (i64, i64, Option<String>) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM((COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END)),0), GROUP_CONCAT(DISTINCT host) FROM flows WHERE session_id = ?1 AND kind = 'telemetry'",
            [sid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if tn > 0 {
            writeln!(out, "  {}", p.red(&format!("analytics were off ({}), still sent: {} ({}) to {}", switches.join(", "), plural(tn, "telemetry request", "telemetry requests"), human_bytes(tb as u64), th.unwrap_or_default())))?;
        } else {
            let model_n: i64 = conn.query_row("SELECT COUNT(*) FROM flows WHERE session_id = ?1 AND kind = 'model'", [sid], |r| r.get(0)).unwrap_or(0);
            if model_n > 0 {
                writeln!(out, "  off switch held: no telemetry requests with {}", switches.join(", "))?;
            } else {
                writeln!(out, "  {}", p.dim(&format!("analytics were off ({}); no model request was made, so this run doesn't show whether the switch holds", switches.join(", "))))?;
            }
        }
    }
    let neutral_hosts: Vec<&HostRow> = hs.iter().filter(|h| h.neutral).collect();
    if !neutral_hosts.is_empty() {
        let n: i64 = neutral_hosts.iter().map(|h| h.n).sum();
        let b: i64 = neutral_hosts.iter().map(|h| h.bytes).sum();
        let names: Vec<String> = neutral_hosts.iter().take(4).map(|h| h.host.clone()).collect();
        let more = if neutral_hosts.len() > 4 { format!(", +{}", neutral_hosts.len() - 4) } else { String::new() };
        writeln!(out, "  app settings, flags and updates: {} · {} · {}{}", plural(n, "request", "requests"), human_bytes(b as u64), names.join(", "), more)?;
    }
    let mut st = conn.prepare("SELECT DISTINCT host FROM flows WHERE session_id = ?1 AND kind = 'passthrough'")?;
    let pass: Vec<String> = st.query_map([sid], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if !pass.is_empty() {
        writeln!(out, "  not read, passed through untouched: {}", pass.join(", "))?;
    }
    let diffs: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "diff" && f.unasked_flows == 0).collect();
    if !diffs.is_empty() {
        let list: Vec<String> = diffs.iter().take(8).map(|f| format!("{} ({})", f.label, f.detail)).collect();
        writeln!(out, "  {}", p.grey(&format!("diffs in the model requests: {}", list.join(", "))))?;
    }
    let secrets: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "secret").collect();
    for f in secrets.iter().take(10) {
        let where_ = if f.unasked_flows == 0 { "inside the model request" } else if f.unasked_flows < f.flows { "in the model request and in requests you didn't ask for" } else { "in a request you didn't ask for" };
        writeln!(out, "  {} {} {}", p.red(&format!("secret: {} {}", f.label, f.detail)), p.red(&format!("({where_})")), p.dim(&format!("flow {}, {}", f.first_flow, plural(f.flows, "request", "requests"))))?;
    }
    if secrets.len() > 10 {
        writeln!(out, "  {}", p.red(&format!("… {} more secrets", secrets.len() - 10)))?;
    }
    let clip = |d: &str| if d.chars().count() > 140 { format!("{}…", d.chars().take(139).collect::<String>()) } else { d.to_string() };
    for f in fa.iter().filter(|f| f.kind == "capability").take(6) {
        writeln!(out, "  {}", p.red(&format!("{}: {}", f.label, clip(&f.detail))))?;
    }
    let top_label = top_offer.map(|f| f.label.clone());
    for f in fa.iter().filter(|f| f.kind == "access" && (!f.label.starts_with("offers") || Some(&f.label) == top_label.as_ref())).take(4) {
        writeln!(out, "  {}", p.amber(&format!("{}: {}", f.label, clip(&f.detail))))?;
    }
    let signins: Vec<String> = fa.iter().filter(|f| f.kind == "signin").map(|f| f.detail.clone()).collect();
    if !signins.is_empty() {
        writeln!(out, "  {}", p.grey(&format!("signs in to its own service: {}", signins.join(", "))))?;
    }
    let asked_ids: Vec<String> = fa.iter().filter(|f| f.kind == "identifier" && f.unasked_flows == 0).map(|f| f.label.trim_start_matches("your ").to_string()).collect();
    if !asked_ids.is_empty() {
        writeln!(out, "  {}", p.grey(&format!("in the model requests also: your {}", asked_ids.join(", "))))?;
    }
    writeln!(out, "  {}", p.dim(&format!("details: wiretell log -s {sid} · wiretell show <id> · wiretell report -s {sid}")))?;
    Ok(())
}

pub fn resolve_session(conn: &Connection, s: Option<i64>, last: bool) -> Result<Option<i64>> {
    if let Some(s) = s {
        return Ok(Some(s));
    }
    if last {
        return crate::store::last_session_id(conn);
    }
    Ok(None)
}

pub fn print_log(conn: &Connection, session: Option<i64>, limit: i64, only_findings: bool, kind: Option<&str>) -> Result<()> {
    print_log_after(conn, session, limit, only_findings, kind, None).map(|_| ())
}

pub fn print_log_after(conn: &Connection, session: Option<i64>, limit: i64, only_findings: bool, kind: Option<&str>, after: Option<i64>) -> Result<i64> {
    let p = Paint::stdout();
    let mut sql = String::from(
        "SELECT f.id, f.ts, s.app, f.kind, f.method, f.host, f.path, (COALESCE(LENGTH(f.req_body),0)+CASE WHEN INSTR(f.path,'?')>0 THEN LENGTH(f.path)-INSTR(f.path,'?') ELSE 0 END), f.status, COALESCE(f.summary, f.event, ''), f.finding_count, CASE WHEN EXISTS(SELECT 1 FROM findings x WHERE x.flow_id = f.id AND x.kind = 'access') AND NOT EXISTS(SELECT 1 FROM findings x WHERE x.flow_id = f.id AND x.kind NOT IN ('access','signin') AND x.severity > 0) THEN -1 ELSE f.max_severity END, f.error FROM flows f JOIN sessions s ON s.id = f.session_id WHERE 1=1",
    );
    if let Some(sid) = session {
        sql.push_str(&format!(" AND f.session_id = {sid}"));
    }
    if only_findings {
        sql.push_str(" AND f.finding_count > 0");
    }
    if let Some(a) = after {
        sql.push_str(&format!(" AND f.id > {a}"));
    }
    if let Some(k) = kind {
        sql.push_str(&format!(" AND f.kind = '{}'", k.replace('\'', "")));
    }
    sql.push_str(&format!(" ORDER BY f.id DESC LIMIT {limit}"));
    let mut st = conn.prepare(&sql)?;
    let mut rows: Vec<(i64, f64, String, String, String, String, String, Option<i64>, Option<i64>, String, i64, i64, Option<String>)> = st
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?))
        })?
        .collect::<Result<_, _>>()?;
    rows.reverse();
    let last = rows.last().map(|r| r.0).unwrap_or(after.unwrap_or(0));
    let mut out = std::io::stdout().lock();
    for (id, ts, app, kind, method, host, path, size, status, summary, nf, sev, err) in rows {
        let t = chrono::DateTime::from_timestamp(ts as i64, 0)
            .map(|d| d.with_timezone(&chrono::Local).format("%H:%M:%S").to_string())
            .unwrap_or_default();
        let path_short: String = path.split('?').next().unwrap_or("").chars().take(40).collect();
        let st = status.map(|s| s.to_string()).unwrap_or_else(|| if err.is_some() { "err".into() } else { "-".into() });
        let mark = match sev {
            0 => "  ".into(),
            -1 => p.amber(&format!("◐ {nf}")),
            3 => p.red(&format!("● {nf}")),
            _ if asked(&kind) => p.grey(&format!("● {nf}")),
            _ => p.red(&format!("● {nf}")),
        };
        let summ: String = summary.chars().take(70).collect();
        writeln!(
            out,
            "{:>6} {} {:<11} {} {:<5} {:<28} {:<40} {:>9} {:>3} {} {}",
            id,
            p.dim(&t),
            app.chars().take(11).collect::<String>(),
            p.by_kind(&kind, &format!("{kind:<9}")),
            method,
            host.chars().take(28).collect::<String>(),
            path_short,
            human_bytes(size.unwrap_or(0) as u64),
            st,
            mark,
            p.dim(&summ)
        )?;
    }
    out.flush()?;
    Ok(last)
}

pub fn watch(conn: &Connection, only_findings: bool) -> Result<()> {
    let mut last: i64 = conn.query_row("SELECT COALESCE(MAX(id),0) FROM flows", [], |r| r.get(0))?;
    last = print_log_after(conn, None, 20, only_findings, None, Some(last - 20).filter(|x| *x > 0).or(Some(0)))?.max(last);
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        last = print_log_after(conn, None, 500, only_findings, None, Some(last))?;
    }
}

pub struct FlowFinding {
    pub kind: String,
    pub rule: String,
    pub label: String,
    pub detail: Option<String>,
    pub start: Option<i64>,
    pub end: Option<i64>,
}

pub fn flow_findings(conn: &Connection, id: i64) -> Result<Vec<FlowFinding>> {
    let mut st = conn.prepare("SELECT kind, severity, rule, label, detail, start, end FROM findings WHERE flow_id = ?1 ORDER BY start")?;
    let rows = st
        .query_map([id], |r| {
            Ok(FlowFinding { kind: r.get(0)?, rule: r.get(2)?, label: r.get(3)?, detail: r.get(4)?, start: r.get(5)?, end: r.get(6)? })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn highlight(view: &str, fs: &[FlowFinding], p: &Paint, reveal: bool, asked_flow: bool) -> String {
    let spans: Vec<(usize, usize, &FlowFinding)> = fs
        .iter()
        .filter_map(|f| match (f.start, f.end) {
            (Some(s), Some(e)) if s >= 0 && (e as usize) <= view.len() && s < e && view.is_char_boundary(s as usize) && view.is_char_boundary(e as usize) => Some((s as usize, e as usize, f)),
            _ => None,
        })
        .collect();
    let mut cuts: Vec<usize> = vec![0, view.len()];
    for (s, e, _) in &spans {
        cuts.push(*s);
        cuts.push(*e);
    }
    cuts.sort_unstable();
    cuts.dedup();
    let rank = |k: &str| match k {
        "secret" | "signin" => 3,
        "identifier" => 1,
        _ => 2,
    };
    let mut out = String::with_capacity(view.len() + 64);
    let mut skip_until = 0usize;
    for w in cuts.windows(2) {
        let (a, b) = (w[0], w[1]);
        if b <= skip_until || a == b {
            continue;
        }
        let a = a.max(skip_until);
        let top = spans.iter().filter(|(s, e, _)| *s <= a && *e >= b).max_by_key(|(_, _, f)| rank(&f.kind));
        match top {
            Some((s, e, f)) if f.kind == "secret" || f.kind == "signin" => {
                let paint = |t: &str| if f.kind == "signin" { p.grey(t) } else { p.red(t) };
                if reveal {
                    out.push_str(&paint(&view[a..b]));
                } else {
                    if a == *s || a == skip_until {
                        out.push_str(&paint(&mask_span(&f.rule, &view[*s..*e])));
                    }
                    skip_until = *e;
                }
            }
            Some((_, _, f)) if f.kind == "access" => out.push_str(&p.amber(&view[a..b])),
            Some(_) if asked_flow => out.push_str(&p.grey(&view[a..b])),
            Some(_) => out.push_str(&p.red(&view[a..b])),
            None => out.push_str(&view[a..b]),
        }
    }
    out
}

pub fn show(conn: &Connection, id: i64, raw: bool, response: bool, reveal: bool) -> Result<()> {
    let p = Paint::stdout();
    let row = conn.query_row(
        "SELECT f.ts, s.app, f.vendor, f.kind, f.event, f.summary, f.method, f.scheme, f.host, f.path, f.status, f.error, f.req_headers, f.req_body, f.res_body, f.view, f.req_wire_bytes, f.res_wire_bytes, f.duration_ms FROM flows f JOIN sessions s ON s.id = f.session_id WHERE f.id = ?1",
        params![id],
        |r| {
            Ok((
                r.get::<_, f64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, Option<i64>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<String>>(12)?,
                r.get::<_, Option<Vec<u8>>>(13)?,
                r.get::<_, Option<Vec<u8>>>(14)?,
                r.get::<_, Option<String>>(15)?,
                r.get::<_, Option<i64>>(16)?,
                r.get::<_, Option<i64>>(17)?,
                r.get::<_, Option<f64>>(18)?,
            ))
        },
    )?;
    let (ts, app, vendor, kind, event, summary, method, scheme, host, path, status, error, headers, body, res, view, wire, rwire, dur) = row;
    let mut out = std::io::stdout().lock();
    let t = chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default();
    writeln!(out, "{} {} {}://{}{}", p.bold(&format!("#{id}")), method, scheme, host, path)?;
    let verdict = match tone(&kind) {
        Tone::Asked => p.grey(&format!("asked for: {kind}")),
        Tone::Neutral => format!("not asked for, expected: {kind}"),
        Tone::NotAsked => p.red(&format!("not asked for: {kind}")),
    };
    writeln!(out, "{verdict}")?;
    let access: Vec<String> = conn
        .prepare("SELECT DISTINCT label FROM findings WHERE flow_id = ?1 AND kind = 'access'")?
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if !access.is_empty() {
        writeln!(out, "{}", p.amber(&format!("can do more than you asked: {}", access.join(" · "))))?;
    }
    writeln!(
        out,
        "{}",
        p.dim(&format!(
            "{t} · {app} · received by {} · {kind}{} · status {} · sent {} ({} body on the wire) · received {} · {:.0} ms",
            receiver_name(&vendor),
            event.map(|e| format!(" · {e}")).unwrap_or_default(),
            status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
            human_bytes((body.as_ref().map(|b| b.len()).unwrap_or(0) + path.split_once('?').map(|(_, q)| q.len()).unwrap_or(0)) as u64),
            human_bytes(wire.unwrap_or(0) as u64),
            human_bytes(rwire.unwrap_or(0) as u64),
            dur.unwrap_or(0.0)
        ))
    )?;
    if let Some(s) = summary {
        writeln!(out, "{s}")?;
    }
    if let Some(e) = error {
        writeln!(out, "{} {e}", p.red("error:"))?;
    }
    let fs = flow_findings(conn, id)?;
    for f in &fs {
        let line = format!("{} {}: {} {}", f.kind, f.label, f.detail.clone().unwrap_or_default(), p.dim(&format!("[{}]", f.rule)));
        let painted = if f.kind == "signin" { p.grey(&line) } else if f.kind == "secret" || !asked(&kind) { p.red(&line) } else { p.grey(&line) };
        writeln!(out, "  {painted}")?;
    }
    writeln!(out)?;
    if response {
        if let Some(r) = res {
            out.write_all(&r)?;
            writeln!(out)?;
        }
        return Ok(());
    }
    if raw {
        if let Some(h) = headers {
            if let Ok(v) = serde_json::from_str::<Vec<(String, String)>>(&h) {
                for (k, val) in v {
                    writeln!(out, "{}", p.dim(&format!("{k}: {val}")))?;
                }
            }
        }
        writeln!(out)?;
        if let Some(b) = body {
            out.write_all(&b)?;
            writeln!(out)?;
        }
        return Ok(());
    }
    if let Some(v) = view {
        write!(out, "{}", highlight(&v, &fs, &p, reveal, asked(&kind)))?;
    }
    Ok(())
}

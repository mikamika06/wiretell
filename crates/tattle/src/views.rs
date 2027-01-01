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
    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub fn magenta(&self, s: &str) -> String {
        self.wrap("35", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
}

pub struct SessionRow {
    pub id: i64,
    pub app: String,
    pub app_id: String,
    pub mode: String,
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
                id: r.get(0)?,
                app: r.get(1)?,
                app_id: r.get(2)?,
                mode: r.get(3)?,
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
}

pub fn hosts(conn: &Connection, sid: i64) -> Result<Vec<HostRow>> {
    let mut st = conn.prepare(
        "SELECT host, COUNT(*), COALESCE(SUM(LENGTH(req_body)),0), GROUP_CONCAT(kind) FROM flows WHERE session_id = ?1 AND kind != 'tls_fail' GROUP BY host ORDER BY 3 DESC",
    )?;
    let rows = st
        .query_map([sid], |r| {
            let kinds: String = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            Ok(HostRow { host: r.get(0)?, n: r.get(1)?, bytes: r.get(2)?, kinds })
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
    pub severity: i64,
    pub flows: i64,
    pub first_flow: i64,
}

pub fn findings_agg(conn: &Connection, sid: i64) -> Result<Vec<FindingAgg>> {
    let mut st = conn.prepare(
        "SELECT kind, label, MAX(COALESCE(detail,'')), MAX(severity), COUNT(DISTINCT flow_id), MIN(flow_id) FROM findings WHERE session_id = ?1 GROUP BY kind, label ORDER BY MAX(severity) DESC, kind, label",
    )?;
    let rows = st
        .query_map([sid], |r| {
            Ok(FindingAgg {
                kind: r.get(0)?,
                label: r.get(1)?,
                detail: r.get(2)?,
                severity: r.get(3)?,
                flows: r.get(4)?,
                first_flow: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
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
    let (n, sent, recv, tls): (i64, i64, i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(LENGTH(req_body)),0), COALESCE(SUM(res_wire_bytes),0), COALESCE(SUM(kind='tls_fail'),0) FROM flows WHERE session_id = ?1",
        [sid],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let hs = hosts(conn, sid)?;
    let cmd = s.command.clone().unwrap_or_else(|| s.app.clone());
    let cmd_short: String = if cmd.chars().count() > 60 { format!("{}…", cmd.chars().take(59).collect::<String>()) } else { cmd };
    writeln!(out)?;
    writeln!(
        out,
        "{} {} · {} requests to {} hosts · sent {} · received {} · {}",
        p.bold("tattle"),
        cmd_short,
        n - tls,
        hs.len(),
        human_bytes(sent as u64),
        human_bytes(recv as u64),
        secs(s.started_at, s.ended_at)
    )?;
    let w = hs.iter().map(|h| h.host.len()).max().unwrap_or(10).min(44);
    for h in hs.iter().take(12) {
        writeln!(out, "  {:<w$}  {:>4} req  {:>9}  {}", h.host, h.n, human_bytes(h.bytes as u64), p.dim(&h.kinds), w = w)?;
    }
    if hs.len() > 12 {
        writeln!(out, "  … {} more hosts", hs.len() - 12)?;
    }
    if tls > 0 {
        let mut st = conn.prepare("SELECT DISTINCT host FROM flows WHERE session_id = ?1 AND kind = 'tls_fail'")?;
        let hosts: Vec<String> = st.query_map([sid], |r| r.get(0))?.collect::<Result<_, _>>()?;
        writeln!(out, "  {} {}", p.yellow("not visible (certificate refused):"), hosts.join(", "))?;
    }
    let fa = findings_agg(conn, sid)?;
    let proj = s.project.as_deref().map(|x| home::tilde(std::path::Path::new(x))).unwrap_or_else(|| "the project".into());
    let files: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "file").collect();
    if !files.is_empty() {
        let list: Vec<String> = files.iter().take(8).map(|f| format!("{} ({})", f.label, f.detail)).collect();
        let more = if files.len() > 8 { format!(", +{} more", files.len() - 8) } else { String::new() };
        writeln!(out, "  {} {}{}", p.yellow(&format!("sent {} file{} from {proj}:", files.len(), if files.len() == 1 { "" } else { "s" })), list.join(", "), more)?;
    }
    let diffs: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "diff").collect();
    if !diffs.is_empty() {
        let list: Vec<String> = diffs.iter().take(8).map(|f| format!("{} ({})", f.label, f.detail)).collect();
        writeln!(out, "  {} {}", p.yellow(&format!("sent diffs of {} file{}:", diffs.len(), if diffs.len() == 1 { "" } else { "s" })), list.join(", "))?;
    }
    let secrets: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "secret").collect();
    for f in secrets.iter().take(10) {
        writeln!(out, "  {} {} {} {}", p.red("secret:"), p.red(&f.label), f.detail, p.dim(&format!("(flow {}, {} request{})", f.first_flow, f.flows, if f.flows == 1 { "" } else { "s" })))?;
    }
    if secrets.len() > 10 {
        writeln!(out, "  {}", p.red(&format!("… {} more secrets", secrets.len() - 10)))?;
    }
    let ids: Vec<&FindingAgg> = fa.iter().filter(|f| f.kind == "identifier").collect();
    if !ids.is_empty() {
        let list: Vec<String> = ids.iter().map(|f| f.label.clone()).collect();
        writeln!(out, "  {} {}", p.magenta("identifiers:"), list.join(", "))?;
    }
    writeln!(out, "  {}", p.dim(&format!("details: tattle log -s {sid} · tattle show <id> · tattle report -s {sid}")))?;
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
        "SELECT f.id, f.ts, s.app, f.kind, f.method, f.host, f.path, LENGTH(f.req_body), f.status, COALESCE(f.summary, f.event, ''), f.finding_count, f.max_severity, f.error FROM flows f JOIN sessions s ON s.id = f.session_id WHERE 1=1",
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
            3 => p.red(&format!("● {nf}")),
            2 => p.yellow(&format!("● {nf}")),
            1 => p.magenta(&format!("● {nf}")),
            _ => "  ".into(),
        };
        let summ: String = summary.chars().take(70).collect();
        writeln!(
            out,
            "{:>6} {} {:<11} {:<9} {:<5} {:<28} {:<40} {:>9} {:>3} {} {}",
            id,
            p.dim(&t),
            app.chars().take(11).collect::<String>(),
            kind,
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
    pub severity: i64,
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
            Ok(FlowFinding { kind: r.get(0)?, severity: r.get(1)?, rule: r.get(2)?, label: r.get(3)?, detail: r.get(4)?, start: r.get(5)?, end: r.get(6)? })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn highlight(view: &str, fs: &[FlowFinding], p: &Paint, reveal: bool) -> String {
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
        "secret" => 3,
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
            Some((s, e, f)) if f.kind == "secret" => {
                if reveal {
                    out.push_str(&p.red(&view[a..b]));
                } else {
                    if a == *s || a == skip_until {
                        out.push_str(&p.red(&tattle_detect::mask_secret(&view[*s..*e])));
                    }
                    skip_until = *e;
                }
            }
            Some((_, _, f)) if f.kind == "identifier" => out.push_str(&p.magenta(&view[a..b])),
            Some(_) => out.push_str(&p.yellow(&view[a..b])),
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
    writeln!(
        out,
        "{}",
        p.dim(&format!(
            "{t} · {app} · {vendor}/{kind}{} · status {} · sent {} ({} on the wire) · received {} · {:.0} ms",
            event.map(|e| format!(" · {e}")).unwrap_or_default(),
            status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
            human_bytes(body.as_ref().map(|b| b.len()).unwrap_or(0) as u64),
            human_bytes(wire.unwrap_or(0) as u64),
            human_bytes(rwire.unwrap_or(0) as u64),
            dur.unwrap_or(0.0)
        ))
    )?;
    if let Some(s) = summary {
        writeln!(out, "{s}")?;
    }
    if let Some(e) = error {
        writeln!(out, "{} {e}", p.yellow("error:"))?;
    }
    let fs = flow_findings(conn, id)?;
    for f in &fs {
        let line = format!("{} {}: {} {}", f.kind, f.label, f.detail.clone().unwrap_or_default(), p.dim(&format!("[{}]", f.rule)));
        let painted = match f.severity {
            3 => p.red(&line),
            2 => p.yellow(&line),
            _ => p.magenta(&line),
        };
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
        write!(out, "{}", highlight(&v, &fs, &p, reveal))?;
    }
    Ok(())
}

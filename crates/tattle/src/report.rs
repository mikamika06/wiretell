use crate::decode::human_bytes;
use crate::home;
use crate::views::{self, FlowFinding};
use anyhow::Result;
use rusqlite::Connection;
use std::fmt::Write as _;

struct FlowRow {
    id: i64,
    ts: f64,
    kind: String,
    method: String,
    host: String,
    path: String,
    sent: i64,
    status: Option<i64>,
    summary: String,
    view: String,
}

fn flows(conn: &Connection, sid: i64) -> Result<Vec<FlowRow>> {
    let mut st = conn.prepare(
        "SELECT id, ts, kind, method, host, path, COALESCE(LENGTH(req_body),0), status, COALESCE(summary, event, ''), COALESCE(view,'') FROM flows WHERE session_id = ?1 ORDER BY id",
    )?;
    let rows = st
        .query_map([sid], |r| {
            Ok(FlowRow {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                method: r.get(3)?,
                host: r.get(4)?,
                path: r.get(5)?,
                sent: r.get(6)?,
                status: r.get(7)?,
                summary: r.get(8)?,
                view: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn clock(ts: f64, fmt: &str) -> String {
    chrono::DateTime::from_timestamp(ts as i64, 0)
        .map(|d| d.with_timezone(&chrono::Local).format(fmt).to_string())
        .unwrap_or_default()
}

fn excerpt(view: &str, f: &FlowFinding) -> Option<String> {
    let (s, e) = (f.start? as usize, f.end? as usize);
    if e > view.len() || s >= e || !view.is_char_boundary(s) || !view.is_char_boundary(e) {
        return None;
    }
    let line_start = view[..s].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = view[e..].find('\n').map(|i| e + i).unwrap_or(view.len());
    let mid = if f.kind == "secret" { f.detail.clone().unwrap_or_else(|| "•••".into()) } else { view[s..e].to_string() };
    let mut out = format!("{}{}{}", &view[line_start..s], mid, &view[e..line_end]);
    if out.chars().count() > 600 {
        out = out.chars().take(600).collect::<String>() + "…";
    }
    Some(out)
}

pub struct Report {
    pub title: String,
    pub headline: Vec<String>,
    pub hosts: Vec<(String, i64, i64, String)>,
    pub flows: Vec<(i64, String, String, String, String, String, String, String, i64)>,
    pub findings: Vec<(i64, String, String, i64, String, String, Option<String>)>,
}

pub fn build(conn: &Connection, sid: i64) -> Result<Report> {
    let s = views::session(conn, sid)?;
    let cmd = s.command.clone().unwrap_or_else(|| s.app.clone());
    let project = s.project.as_deref().map(|p| home::tilde(std::path::Path::new(p)));
    let (n, sent, recv): (i64, i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(LENGTH(req_body)),0), COALESCE(SUM(res_wire_bytes),0) FROM flows WHERE session_id = ?1 AND kind != 'tls_fail'",
        [sid],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let hs = views::hosts(conn, sid)?;
    let agg = views::findings_agg(conn, sid)?;
    let mut headline = vec![format!(
        "{} · session {} · {} · {}",
        s.app,
        sid,
        clock(s.started_at, "%Y-%m-%d %H:%M"),
        project.clone().map(|p| format!("project {p}")).unwrap_or_else(|| "no project folder".into())
    )];
    headline.push(format!("{n} requests to {} hosts · sent {} · received {}", hs.len(), human_bytes(sent as u64), human_bytes(recv as u64)));
    let files: Vec<String> = agg.iter().filter(|f| f.kind == "file").map(|f| format!("{} ({})", f.label, f.detail)).collect();
    if !files.is_empty() {
        headline.push(format!("Sent {} file{} from {}: {}", files.len(), if files.len() == 1 { "" } else { "s" }, project.clone().unwrap_or_default(), files.join(", ")));
    }
    let diffs: Vec<String> = agg.iter().filter(|f| f.kind == "diff").map(|f| format!("{} ({})", f.label, f.detail)).collect();
    if !diffs.is_empty() {
        headline.push(format!("Sent diffs of {} file{}: {}", diffs.len(), if diffs.len() == 1 { "" } else { "s" }, diffs.join(", ")));
    }
    let secrets: Vec<String> = agg.iter().filter(|f| f.kind == "secret").map(|f| format!("{} {}", f.label, f.detail)).collect();
    if !secrets.is_empty() {
        headline.push(format!("{} secret{} left the machine: {}", secrets.len(), if secrets.len() == 1 { "" } else { "s" }, secrets.join(", ")));
    }
    let ids: Vec<String> = agg.iter().filter(|f| f.kind == "identifier").map(|f| f.label.clone()).collect();
    if !ids.is_empty() {
        headline.push(format!("Identifiers of this machine: {}", ids.join(", ")));
    }
    let rows = flows(conn, sid)?;
    let mut fl = Vec::new();
    let mut fd = Vec::new();
    for r in &rows {
        let ff = views::flow_findings(conn, r.id)?;
        fl.push((
            r.id,
            clock(r.ts, "%H:%M:%S"),
            r.kind.clone(),
            r.method.clone(),
            format!("{}{}", r.host, r.path.split('?').next().unwrap_or("")),
            human_bytes(r.sent as u64),
            r.status.map(|x| x.to_string()).unwrap_or_else(|| "-".into()),
            r.summary.clone(),
            ff.len() as i64,
        ));
        for f in ff {
            let ex = excerpt(&r.view, &f);
            fd.push((r.id, f.kind.clone(), f.label.clone(), f.severity, f.detail.clone().unwrap_or_default(), f.rule.clone(), ex));
        }
    }
    Ok(Report {
        title: format!("tattle report: {}", if cmd.chars().count() > 80 { format!("{}…", cmd.chars().take(79).collect::<String>()) } else { cmd }),
        headline,
        hosts: hs.into_iter().map(|h| (h.host, h.n, h.bytes, h.kinds)).collect(),
        flows: fl,
        findings: fd,
    })
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub fn markdown(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# {}\n", md_cell(&r.title));
    for h in &r.headline {
        let _ = writeln!(o, "- {}", md_cell(h));
    }
    let _ = writeln!(o, "\n## Hosts\n\n| Host | Requests | Sent | Kinds |\n|---|---:|---:|---|");
    for (h, n, b, k) in &r.hosts {
        let _ = writeln!(o, "| {} | {} | {} | {} |", md_cell(h), n, human_bytes(*b as u64), md_cell(k));
    }
    if !r.findings.is_empty() {
        let _ = writeln!(o, "\n## Findings\n");
        for (id, kind, label, _sev, detail, rule, ex) in &r.findings {
            let _ = writeln!(o, "- **{}** {}: {} (request #{}, rule `{}`)", kind, md_cell(label), md_cell(detail), id, rule);
            if let Some(e) = ex {
                let _ = writeln!(o, "\n  ```\n  {}\n  ```", e.replace('\n', "\n  ").replace("```", "ˋˋˋ"));
            }
        }
    }
    let _ = writeln!(o, "\n## Requests\n\n| # | Time | Kind | Method | Where | Sent | Status | What | Findings |\n|---:|---|---|---|---|---:|---|---|---:|");
    for (id, t, k, m, w, s, st, summ, nf) in &r.flows {
        let _ = writeln!(o, "| {id} | {t} | {k} | {m} | {} | {s} | {st} | {} | {} |", md_cell(w), md_cell(summ), if *nf > 0 { nf.to_string() } else { String::new() });
    }
    let _ = writeln!(o, "\nMade by tattle on this computer. Secrets are masked. Full request bodies: `tattle show <#>`.");
    o
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn html(r: &Report) -> String {
    let mut o = String::new();
    let _ = write!(
        o,
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{}</title><style>\
        :root{{color-scheme:light dark}}\
        body{{font:13px -apple-system,BlinkMacSystemFont,\"Helvetica Neue\",sans-serif;margin:32px auto;max-width:1100px;padding:0 24px;color:CanvasText;background:Canvas}}\
        h1{{font-size:17px;font-weight:600;margin:0 0 12px}}h2{{font-size:13px;font-weight:600;margin:28px 0 8px;text-transform:uppercase;letter-spacing:.04em;color:GrayText}}\
        ul.head{{list-style:none;padding:0;margin:0}}ul.head li{{padding:3px 0}}\
        table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:4px 8px;border-bottom:1px solid color-mix(in srgb,CanvasText 10%,transparent);vertical-align:top}}\
        th{{font-weight:500;color:GrayText}}td.num{{text-align:right;font-variant-numeric:tabular-nums}}\
        .sev3{{color:#d70015}}.sev2{{color:#b25000}}.sev1{{color:#8944ab}}\
        pre{{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;background:color-mix(in srgb,CanvasText 5%,transparent);padding:8px 10px;border-radius:6px;white-space:pre-wrap;word-break:break-all;margin:4px 0 12px}}\
        footer{{margin-top:32px;color:GrayText}}</style></head><body>",
        esc(&r.title)
    );
    let _ = write!(o, "<h1>{}</h1><ul class=\"head\">", esc(&r.title));
    for (i, h) in r.headline.iter().enumerate() {
        let class = if h.contains("secret") { " class=\"sev3\"" } else if h.starts_with("Sent") { " class=\"sev2\"" } else { "" };
        let _ = write!(o, "<li{}>{}</li>", if i == 0 { "" } else { class }, esc(h));
    }
    let _ = write!(o, "</ul><h2>Hosts</h2><table><tr><th>Host</th><th>Requests</th><th>Sent</th><th>Kinds</th></tr>");
    for (h, n, b, k) in &r.hosts {
        let _ = write!(o, "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>", esc(h), n, human_bytes(*b as u64), esc(k));
    }
    let _ = write!(o, "</table>");
    if !r.findings.is_empty() {
        let _ = write!(o, "<h2>Findings</h2>");
        for (id, kind, label, sev, detail, rule, ex) in &r.findings {
            let _ = write!(o, "<div class=\"sev{sev}\"><b>{}</b> {}: {} <span style=\"color:GrayText\">request #{id} · {}</span></div>", esc(kind), esc(label), esc(detail), esc(rule));
            if let Some(e) = ex {
                let _ = write!(o, "<pre>{}</pre>", esc(e));
            }
        }
    }
    let _ = write!(o, "<h2>Requests</h2><table><tr><th>#</th><th>Time</th><th>Kind</th><th>Method</th><th>Where</th><th>Sent</th><th>Status</th><th>What</th><th></th></tr>");
    for (id, t, k, m, w, s, st, summ, nf) in &r.flows {
        let _ = write!(
            o,
            "<tr><td class=\"num\">{id}</td><td>{t}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{s}</td><td>{st}</td><td>{}</td><td class=\"num sev2\">{}</td></tr>",
            esc(k),
            esc(m),
            esc(w),
            esc(summ),
            if *nf > 0 { nf.to_string() } else { String::new() }
        );
    }
    let _ = write!(o, "</table><footer>Made by tattle on this computer. Secrets are masked. Nothing in this page was sent anywhere.</footer></body></html>");
    o
}

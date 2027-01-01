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
        "SELECT id, ts, kind, method, host, path, (COALESCE((COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END), status, COALESCE(summary, event, ''), COALESCE(view,'') FROM flows WHERE session_id = ?1 ORDER BY id",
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

fn masked(view: &str, a: usize, b: usize, secrets: &[(usize, usize, String)]) -> String {
    let mut out = String::new();
    let mut pos = a;
    for (s, e, rule) in secrets {
        let (s, e) = (*s, *e);
        if e <= pos || s >= b {
            continue;
        }
        let s2 = s.max(pos);
        out.push_str(&view[pos..s2]);
        out.push_str(&views::mask_span(rule, &view[s..e]));
        pos = e.min(b).max(s2);
    }
    if pos < b {
        out.push_str(&view[pos..b]);
    }
    out
}

fn excerpt(view: &str, f: &FlowFinding, secrets: &[(usize, usize, String)]) -> Option<String> {
    let (s, e) = (f.start? as usize, f.end? as usize);
    if e > view.len() || s >= e || !view.is_char_boundary(s) || !view.is_char_boundary(e) {
        return None;
    }
    let line_start = view[..s].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = view[e..].find('\n').map(|i| e + i).unwrap_or(view.len());
    let mut out = masked(view, line_start, line_end, secrets);
    if out.chars().count() > 600 {
        out = out.chars().take(600).collect::<String>() + "…";
    }
    Some(out)
}

pub struct Report {
    pub title: String,
    pub headline: Vec<(Shade, String)>,
    pub hosts: Vec<(String, i64, i64, String, Shade)>,
    pub flows: Vec<(i64, String, String, String, String, String, String, String, i64)>,
    pub findings: Vec<(i64, String, String, Shade, String, String, Option<String>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shade {
    Plain,
    Grey,
    Amber,
    Red,
}

impl Shade {
    fn class(self) -> &'static str {
        match self {
            Shade::Plain => "",
            Shade::Grey => "asked",
            Shade::Amber => "cando",
            Shade::Red => "unasked",
        }
    }
}

fn kind_shade(kind: &str) -> Shade {
    match views::tone(kind) {
        views::Tone::Asked => Shade::Grey,
        views::Tone::Neutral => Shade::Plain,
        views::Tone::NotAsked => Shade::Red,
    }
}

pub fn build(conn: &Connection, sid: i64) -> Result<Report> {
    let s = views::session(conn, sid)?;
    let cmd = s.command.clone().unwrap_or_else(|| s.app.clone());
    let project = s.project.as_deref().map(|p| home::tilde(std::path::Path::new(p)));
    let (n, sent, recv): (i64, i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM((COALESCE(LENGTH(req_body),0)+CASE WHEN INSTR(path,'?')>0 THEN LENGTH(path)-INSTR(path,'?') ELSE 0 END)),0), COALESCE(SUM(res_wire_bytes),0) FROM flows WHERE session_id = ?1 AND kind NOT IN ('tls_fail','passthrough')",
        [sid],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let hs = views::hosts(conn, sid)?;
    let agg = views::findings_agg(conn, sid)?;
    let sp = views::split(conn, sid)?;
    let mut headline = vec![(
        Shade::Plain,
        format!(
            "{} · session {} · {} · {}",
            s.app,
            sid,
            clock(s.started_at, "%Y-%m-%d %H:%M"),
            project.clone().map(|p| format!("project {p}")).unwrap_or_else(|| "no project folder".into())
        ),
    )];
    headline.push((Shade::Plain, format!("{n} requests · sent {} · received {}", human_bytes(sent as u64), human_bytes(recv as u64))));
    let called = agg.iter().filter(|f| f.kind == "capability").count();
    let yes = sp.unasked_n > 0 || sp.secrets > 0 || sp.tls > 0 || called > 0;
    let mut why: Vec<String> = Vec::new();
    if sp.unasked_n > 0 {
        why.push(format!("{} request{} ({}) to {} host{}", sp.unasked_n, if sp.unasked_n == 1 { "" } else { "s" }, human_bytes(sp.unasked_bytes as u64), sp.unasked_hosts, if sp.unasked_hosts == 1 { "" } else { "s" }));
    }
    if sp.secrets > 0 {
        why.push(format!("{} secret{}", sp.secrets, if sp.secrets == 1 { "" } else { "s" }));
    }
    if called > 0 {
        why.push(format!("the cloud ran {} tool{} on this Mac", called, if called == 1 { "" } else { "s" }));
    }
    if sp.tls > 0 {
        why.push(format!("{} connection{} it would not let wiretell read", sp.tls, if sp.tls == 1 { "" } else { "s" }));
    }
    headline.push(if yes {
        (Shade::Red, format!("Sent anything you didn't ask for? Yes: {}", why.join(" · ")))
    } else {
        (Shade::Plain, "Sent anything you didn't ask for? No".to_string())
    });
    let num = |l: &str| l.split_whitespace().find_map(|w| w.parse::<i64>().ok()).unwrap_or(0);
    let mut can: Vec<String> = Vec::new();
    if let Some(f) = agg.iter().filter(|f| f.kind == "access" && f.label.starts_with("offers")).max_by_key(|f| num(&f.label)) {
        can.push(if called > 0 { f.label.clone() } else { format!("{} (none called)", f.label) });
    }
    for f in agg.iter().filter(|f| f.kind == "access" && !f.label.starts_with("offers")) {
        if !can.contains(&f.label) {
            can.push(f.label.clone());
        }
    }
    if !can.is_empty() {
        headline.push((Shade::Amber, format!("Can do more than you asked: {}", can.join(" · "))));
    }
    headline.push((Shade::Grey, format!("Asked for: {} model and connector requests · {}", sp.asked_n, human_bytes(sp.asked_bytes as u64))));
    let proj = project.clone().unwrap_or_default();
    let files: Vec<String> = agg.iter().filter(|f| f.kind == "file" && f.unasked_flows < f.flows).map(|f| format!("{} ({})", f.label, f.detail)).collect();
    if !files.is_empty() {
        headline.push((Shade::Grey, format!("The model requests carried {} file{} from {proj}: {}", files.len(), if files.len() == 1 { "" } else { "s" }, files.join(", "))));
    }
    let unasked_files: Vec<String> = agg.iter().filter(|f| (f.kind == "file" || f.kind == "diff") && f.unasked_flows > 0).map(|f| format!("{} ({})", f.label, f.detail)).collect();
    if !unasked_files.is_empty() {
        headline.push((Shade::Red, format!("Requests you didn't ask for carried content of {} file{}: {}", unasked_files.len(), if unasked_files.len() == 1 { "" } else { "s" }, unasked_files.join(", "))));
    }
    let diffs: Vec<String> = agg.iter().filter(|f| f.kind == "diff" && f.unasked_flows == 0).map(|f| format!("{} ({})", f.label, f.detail)).collect();
    if !diffs.is_empty() {
        headline.push((Shade::Grey, format!("Diffs in the model requests: {}", diffs.join(", "))));
    }
    let secrets: Vec<String> = agg.iter().filter(|f| f.kind == "secret").map(|f| format!("{} {}", f.label, f.detail)).collect();
    if !secrets.is_empty() {
        headline.push((Shade::Red, format!("{} secret{} left the machine: {}", secrets.len(), if secrets.len() == 1 { "" } else { "s" }, secrets.join(", "))));
    }
    let ids: Vec<String> = agg.iter().filter(|f| f.kind == "identifier" && f.unasked_flows > 0).map(|f| f.label.trim_start_matches("your ").to_string()).collect();
    if !ids.is_empty() {
        headline.push((Shade::Red, format!("Your identifiers in requests you didn't ask for: {}", ids.join(", "))));
    }
    let asked_ids: Vec<String> = agg.iter().filter(|f| f.kind == "identifier" && f.unasked_flows == 0).map(|f| f.label.trim_start_matches("your ").to_string()).collect();
    if !asked_ids.is_empty() {
        headline.push((Shade::Grey, format!("Your identifiers in the model requests: {}", asked_ids.join(", "))));
    }
    let rows = flows(conn, sid)?;
    let mut fl = Vec::new();
    let mut fd = Vec::new();
    for r in &rows {
        let ff = views::flow_findings(conn, r.id)?;
        let mut secrets: Vec<(usize, usize, String)> = ff
            .iter()
            .filter(|f| f.kind == "secret" || f.kind == "signin")
            .filter_map(|f| match (f.start, f.end) {
                (Some(a), Some(b)) if a >= 0 && (b as usize) <= r.view.len() && a < b && r.view.is_char_boundary(a as usize) && r.view.is_char_boundary(b as usize) => Some((a as usize, b as usize, f.rule.clone())),
                _ => None,
            })
            .collect();
        secrets.sort_unstable();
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
            let ex = excerpt(&r.view, &f, &secrets);
            let sh = if f.kind == "signin" { Shade::Grey } else if f.kind == "access" { Shade::Amber } else if f.kind == "secret" || f.kind == "capability" || kind_shade(&r.kind) == Shade::Red { Shade::Red } else { Shade::Grey };
            fd.push((r.id, f.kind.clone(), f.label.clone(), sh, f.detail.clone().unwrap_or_default(), f.rule.clone(), ex));
        }
    }
    Ok(Report {
        title: format!("wiretell report: {}", if cmd.chars().count() > 80 { format!("{}…", cmd.chars().take(79).collect::<String>()) } else { cmd }),
        headline,
        hosts: hs.into_iter().map(|h| { let sh = if h.asked { Shade::Grey } else if h.neutral { Shade::Plain } else { Shade::Red }; (h.host, h.n, h.bytes, h.kinds, sh) }).collect(),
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
    for (sh, h) in &r.headline {
        match sh {
            Shade::Red => {
                let _ = writeln!(o, "- **{}**", md_cell(h));
            }
            _ => {
                let _ = writeln!(o, "- {}", md_cell(h));
            }
        }
    }
    let _ = writeln!(o, "\n## Hosts\n\n| Host | Requests | Sent | Kinds | |\n|---|---:|---:|---|---|");
    for (h, n, b, k, sh) in &r.hosts {
        let tag = match sh {
            Shade::Grey => "asked for",
            Shade::Amber => "can do more than asked",
            Shade::Red => "**not asked for**",
            Shade::Plain => "not asked for, expected",
        };
        let _ = writeln!(o, "| {} | {} | {} | {} | {tag} |", md_cell(h), n, human_bytes(*b as u64), md_cell(k));
    }
    if !r.findings.is_empty() {
        let _ = writeln!(o, "\n## Findings\n");
        for (id, kind, label, _sh, detail, rule, ex) in &r.findings {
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
    let _ = writeln!(o, "\nMade by wiretell on this computer. Secrets are masked. Full request bodies: `wiretell show <#>`.");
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
        .unasked{{color:#d70015}}.asked{{color:GrayText}}.cando{{color:#b25000}}@media(prefers-color-scheme:dark){{.cando{{color:#ff9f0a}}.unasked{{color:#ff453a}}}}\
        pre{{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;background:color-mix(in srgb,CanvasText 5%,transparent);padding:8px 10px;border-radius:6px;white-space:pre-wrap;word-break:break-all;margin:4px 0 12px}}\
        footer{{margin-top:32px;color:GrayText}}</style></head><body>",
        esc(&r.title)
    );
    let _ = write!(o, "<h1>{}</h1><ul class=\"head\">", esc(&r.title));
    for (sh, h) in &r.headline {
        let _ = write!(o, "<li class=\"{}\">{}</li>", sh.class(), esc(h));
    }
    let _ = write!(o, "</ul><h2>Hosts</h2><table><tr><th>Host</th><th>Requests</th><th>Sent</th><th>Kinds</th></tr>");
    for (h, n, b, k, sh) in &r.hosts {
        let _ = write!(o, "<tr class=\"{}\"><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>", sh.class(), esc(h), n, human_bytes(*b as u64), esc(k));
    }
    let _ = write!(o, "</table>");
    if !r.findings.is_empty() {
        let _ = write!(o, "<h2>Findings</h2>");
        for (id, kind, label, sh, detail, rule, ex) in &r.findings {
            let _ = write!(o, "<div class=\"{}\">", sh.class());
            let _ = write!(o, "<b>{}</b> {}: {} <span style=\"color:GrayText\">request #{id} · {}</span></div>", esc(kind), esc(label), esc(detail), esc(rule));
            if let Some(e) = ex {
                let _ = write!(o, "<pre>{}</pre>", esc(e));
            }
        }
    }
    let _ = write!(o, "<h2>Requests</h2><table><tr><th>#</th><th>Time</th><th>Kind</th><th>Method</th><th>Where</th><th>Sent</th><th>Status</th><th>What</th><th></th></tr>");
    for (id, t, k, m, w, s, st, summ, nf) in &r.flows {
        let _ = write!(
            o,
            "<tr class=\"{}\"><td class=\"num\">{id}</td><td>{t}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{s}</td><td>{st}</td><td>{}</td><td class=\"num\">{}</td></tr>",
            kind_shade(k).class(),
            esc(k),
            esc(m),
            esc(w),
            esc(summ),
            if *nf > 0 { nf.to_string() } else { String::new() }
        );
    }
    let _ = write!(o, "</table><footer>Made by wiretell on this computer. Secrets are masked. Nothing in this page was sent anywhere.</footer></body></html>");
    o
}

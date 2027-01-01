use crate::capture::FlowRecord;
use crate::detect::Detector;
use crate::{home, rules, store, writer};
use anyhow::Result;
use rusqlite::params;
use std::path::PathBuf;

pub struct Opts {
    pub session: Option<i64>,
    pub flow: Option<i64>,
    pub file: Option<PathBuf>,
    pub host: String,
    pub path: String,
    pub method: String,
    pub content_type: Option<String>,
}

pub fn run(o: Opts) -> Result<i32> {
    if let Some(f) = &o.file {
        return file(&o, f);
    }
    let conn = store::open(&home::db())?;
    let sid = match (o.session, o.flow) {
        (Some(s), _) => Some(s),
        (None, Some(f)) => Some(conn.query_row("SELECT session_id FROM flows WHERE id = ?1", [f], |r| r.get::<_, i64>(0))?),
        (None, None) => store::last_session_id(&conn)?,
    };
    let Some(sid) = sid else {
        anyhow::bail!("no sessions yet");
    };
    let project: Option<String> = conn.query_row("SELECT project FROM sessions WHERE id = ?1", [sid], |r| r.get(0)).unwrap_or(None);
    let detector = Detector::new(project.as_deref().map(std::path::Path::new));
    let mut st = conn.prepare(
        "SELECT id, method, host, path, COALESCE(req_headers,'[]'), req_body, res_body FROM flows WHERE session_id = ?1 AND kind NOT IN ('tls_fail','passthrough') AND method != 'CONNECT' AND (?2 IS NULL OR id = ?2) ORDER BY id",
    )?;
    type Row = (i64, String, String, String, String, Option<Vec<u8>>, Option<Vec<u8>>);
    let rows: Vec<Row> = st
        .query_map(params![sid, o.flow], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
        .collect::<Result<_, _>>()?;
    let mut n = 0usize;
    for (id, method, host, path, headers, body, res) in rows {
        let hs: Vec<(String, String)> = serde_json::from_str::<Vec<(String, String)>>(&headers)
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"))
            .collect();
        let rec = FlowRecord {
            method,
            host: host.clone(),
            path: path.clone(),
            req_headers: hs,
            req_body: bytes::Bytes::from(body.unwrap_or_default()),
            ..Default::default()
        };
        let (d, _, _, findings) = writer::process(&rec, &detector);
        let mut summary = d.summary.clone();
        if let Some(note) = res.as_deref().and_then(|r| rules::response_note(&path, r)) {
            summary = Some(match summary {
                Some(s) => format!("{s} · {note}"),
                None => note,
            });
        }
        let max_sev = findings.iter().map(|f| f.severity).max().unwrap_or(0);
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE flows SET vendor = ?2, kind = ?3, event = ?4, summary = ?5, view = ?6, finding_count = ?7, max_severity = ?8 WHERE id = ?1",
            params![id, d.vendor, d.kind, d.event, summary, d.view, findings.len() as i64, max_sev as i64],
        )?;
        tx.execute("DELETE FROM findings WHERE flow_id = ?1", [id])?;
        for f in &findings {
            tx.execute(
                "INSERT INTO findings(flow_id, session_id, kind, severity, rule, label, detail, file_path, start, end) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![id, sid, f.kind, f.severity, f.rule, f.label, f.detail, f.file_path, f.start.map(|x| x as i64), f.end.map(|x| x as i64)],
            )?;
        }
        tx.commit()?;
        n += 1;
    }
    eprintln!("re-decoded {n} flows in session {sid}");
    Ok(0)
}

fn file(o: &Opts, f: &PathBuf) -> Result<i32> {
    let body = std::fs::read(f)?;
    let mut hs = Vec::new();
    if let Some(ct) = &o.content_type {
        hs.push(("content-type".to_string(), ct.clone()));
    }
    let rec = FlowRecord {
        method: o.method.clone(),
        host: o.host.clone(),
        path: o.path.clone(),
        req_headers: hs,
        req_body: bytes::Bytes::from(body),
        ..Default::default()
    };
    let detector = Detector::new(None);
    let (d, _, _, findings) = writer::process(&rec, &detector);
    println!("vendor  {}\nkind    {}\nevent   {}\nsummary {}", d.vendor, d.kind, d.event.unwrap_or_default(), d.summary.unwrap_or_default());
    for x in &findings {
        println!("finding {} {} {} [{}] {:?}..{:?}", x.kind, x.severity, x.label, x.rule, x.start, x.end);
    }
    println!();
    print!("{}", d.view);
    Ok(0)
}

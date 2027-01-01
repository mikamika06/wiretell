use crate::capture::{self, FlowRecord, REQ_CAP, RES_CAP};
use crate::decode::{self, Input};
use crate::detect::{Detector, Finding};
use crate::store;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::Arc;
use std::thread::JoinHandle;

pub enum Msg {
    Flow(u64, Box<FlowRecord>),
    Response {
        key: u64,
        status: Option<u16>,
        res_body: Vec<u8>,
        res_wire_bytes: u64,
        res_truncated: bool,
        duration_ms: f64,
        error: Option<String>,
    },
    TlsFail { ts: f64, host: String, port: u16, error: String },
    Passthrough { ts: f64, host: String, port: u16, reason: Option<String> },
    Flush(SyncSender<()>),
    Stop,
}

pub struct WriterCfg {
    pub db: PathBuf,
    pub session_id: i64,
    pub app_id: String,
    pub project: Option<PathBuf>,
}

pub struct Writer {
    tx: Sender<Msg>,
    handle: Option<JoinHandle<()>>,
}

impl Writer {
    pub fn spawn(cfg: WriterCfg) -> anyhow::Result<Writer> {
        let (tx, rx) = channel();
        let conn = store::open(&cfg.db)?;
        let detector = Arc::new(Detector::new(cfg.project.as_deref()));
        let warm = detector.clone();
        std::thread::Builder::new().name("wiretell-index".into()).spawn(move || warm.warm())?;
        let handle = std::thread::Builder::new()
            .name("wiretell-writer".into())
            .spawn(move || run(conn, cfg, detector, rx))?;
        Ok(Writer { tx, handle: Some(handle) })
    }

    pub fn sender(&self) -> Sender<Msg> {
        self.tx.clone()
    }

    pub fn flush(&self) {
        let (tx, rx) = sync_channel(1);
        if self.tx.send(Msg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(30));
        }
    }

    pub fn stop(mut self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn run(conn: Connection, cfg: WriterCfg, detector: Arc<Detector>, rx: Receiver<Msg>) {
    let mut pending: HashMap<u64, i64> = HashMap::new();
    while let Ok(msg) = rx.recv() {
        match msg {
            Msg::Flow(key, rec) => match insert_flow(&conn, &cfg, &detector, &rec) {
                Ok(id) => {
                    pending.insert(key, id);
                }
                Err(e) => eprintln!("wiretell: could not store flow: {e}"),
            },
            Msg::Response { key, status, res_body, res_wire_bytes, res_truncated, duration_ms, error } => {
                if let Some(id) = pending.remove(&key) {
                    let _ = update_response(&conn, id, status, &res_body, res_wire_bytes, res_truncated, duration_ms, error.as_deref());
                }
            }
            Msg::TlsFail { ts, host, port, error } => {
                let _ = insert_tls_fail(&conn, &cfg, ts, &host, port, &error);
            }
            Msg::Passthrough { ts, host, port, reason } => {
                let _ = insert_passthrough(&conn, &cfg, ts, &host, port, reason.as_deref());
            }
            Msg::Flush(done) => {
                let _ = done.send(());
            }
            Msg::Stop => break,
        }
    }
}

fn headers_json(h: &[(String, String)]) -> String {
    let arr: Vec<[&str; 2]> = h.iter().map(|(k, v)| [k.as_str(), v.as_str()]).collect();
    serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into())
}

fn res_content_encoding(h: &[(String, String)]) -> Option<String> {
    capture::header(h, "content-encoding").map(String::from)
}

pub fn process(rec: &FlowRecord, detector: &Detector) -> (decode::Decoded, Vec<u8>, bool, Vec<Finding>) {
    let enc = rec.req_header("content-encoding").map(String::from);
    let (mut body, truncated) = capture::decompress(&rec.req_body, enc.as_deref(), REQ_CAP);
    let ct = rec.req_header("content-type").map(String::from);
    let mut d = decode::decode(&Input {
        method: &rec.method,
        host: &rec.host,
        path: &rec.path,
        content_type: ct.as_deref(),
        headers: &rec.req_headers,
        body: &body,
    });
    if d.kind == "auth" {
        if let Some(masked) = capture::mask_auth_body(&body) {
            body = masked;
            let d2 = decode::decode(&Input {
                method: &rec.method,
                host: &rec.host,
                path: &rec.path,
                content_type: ct.as_deref(),
                headers: &rec.req_headers,
                body: &body,
            });
            d.view = d2.view;
        }
    }
    let mut findings = if d.view.is_empty() { Vec::new() } else { detector.scan(&d.view) };
    findings.extend(crate::rules::request(&rec.host, &rec.path, &d.view));
    crate::rules::adjust(&rec.host, &d.kind, &d.vendor, &mut findings);
    findings.sort_by_key(|f| f.start.unwrap_or(usize::MAX));
    (d, body, truncated, findings)
}

fn insert_flow(conn: &Connection, cfg: &WriterCfg, detector: &Detector, rec: &FlowRecord) -> anyhow::Result<i64> {
    let (d, body, truncated, findings) = process(rec, detector);
    let res_enc = res_content_encoding(&rec.res_headers);
    let (mut res_body, _) = capture::decompress(&rec.res_body, res_enc.as_deref(), RES_CAP);
    if d.kind == "auth" {
        if let Some(m) = capture::mask_auth_body(&res_body) {
            res_body = m;
        }
    }
    let max_sev = findings.iter().map(|f| f.severity).max().unwrap_or(0);
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO flows(session_id, ts, duration_ms, app_id, vendor, kind, event, summary, method, scheme, host, port, path, http_version, status, error, req_headers, req_content_type, req_encoding, req_wire_bytes, req_body, req_body_truncated, res_headers, res_content_type, res_wire_bytes, res_body, view, finding_count, max_severity)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29)",
        params![
            cfg.session_id,
            rec.ts,
            if rec.duration_ms > 0.0 { Some(rec.duration_ms) } else { None },
            cfg.app_id,
            d.vendor,
            rec.kind_override.map(String::from).unwrap_or(d.kind.clone()),
            d.event,
            d.summary,
            rec.method,
            rec.scheme,
            rec.host,
            rec.port,
            rec.path,
            rec.http_version,
            rec.status,
            rec.error,
            headers_json(&capture::mask_headers(&rec.req_headers)),
            rec.req_header("content-type"),
            rec.req_header("content-encoding"),
            rec.req_body.len() as i64,
            body,
            truncated as i64,
            headers_json(&capture::mask_headers(&rec.res_headers)),
            capture::header(&rec.res_headers, "content-type"),
            rec.res_wire_bytes as i64,
            res_body,
            d.view,
            findings.len() as i64,
            max_sev as i64,
        ],
    )?;
    let id = tx.last_insert_rowid();
    for f in &findings {
        tx.execute(
            "INSERT INTO findings(flow_id, session_id, kind, severity, rule, label, detail, file_path, start, end) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![id, cfg.session_id, f.kind, f.severity, f.rule, f.label, f.detail, f.file_path, f.start.map(|x| x as i64), f.end.map(|x| x as i64)],
        )?;
    }
    tx.commit()?;
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
fn update_response(conn: &Connection, id: i64, status: Option<u16>, res_body: &[u8], wire: u64, _truncated: bool, duration_ms: f64, error: Option<&str>) -> anyhow::Result<()> {
    let enc: Option<String> = conn
        .query_row("SELECT res_headers FROM flows WHERE id = ?1", [id], |r| r.get::<_, Option<String>>(0))
        .ok()
        .flatten()
        .and_then(|h| serde_json::from_str::<Vec<(String, String)>>(&h).ok())
        .and_then(|h| capture::header(&h, "content-encoding").map(String::from));
    let kind: String = conn.query_row("SELECT kind FROM flows WHERE id = ?1", [id], |r| r.get(0)).unwrap_or_default();
    let (mut body, _) = capture::decompress(res_body, enc.as_deref(), RES_CAP);
    if kind == "auth" {
        if let Some(m) = capture::mask_auth_body(&body) {
            body = m;
        }
    }
    conn.execute(
        "UPDATE flows SET status = COALESCE(?2, status), res_body = ?3, res_wire_bytes = ?4, duration_ms = ?5, error = COALESCE(?6, error) WHERE id = ?1",
        params![id, status, body, wire as i64, duration_ms, error],
    )?;
    let path: String = conn.query_row("SELECT path FROM flows WHERE id = ?1", [id], |r| r.get(0)).unwrap_or_default();
    if let Some(note) = crate::rules::response_note(&path, &body) {
        conn.execute("UPDATE flows SET summary = COALESCE(summary || ' · ', '') || ?2 WHERE id = ?1", params![id, note])?;
    }
    Ok(())
}

fn insert_passthrough(conn: &Connection, cfg: &WriterCfg, ts: f64, host: &str, port: u16, reason: Option<&str>) -> anyhow::Result<()> {
    let vendor = decode::vendor_of(host);
    conn.execute(
        "INSERT INTO flows(session_id, ts, app_id, vendor, kind, event, summary, method, scheme, host, port, path) VALUES (?1,?2,?3,?4,'passthrough','not read',?5,'CONNECT','https',?6,?7,'')",
        params![cfg.session_id, ts, cfg.app_id, vendor, reason.unwrap_or("passed through unread: not an AI vendor's domain, so wiretell's certificate cannot sign for it"), host, port],
    )?;
    Ok(())
}

fn insert_tls_fail(conn: &Connection, cfg: &WriterCfg, ts: f64, host: &str, port: u16, error: &str) -> anyhow::Result<()> {
    let vendor = decode::vendor_of(host);
    conn.execute(
        "INSERT INTO flows(session_id, ts, app_id, vendor, kind, event, summary, method, scheme, host, port, path, error) VALUES (?1,?2,?3,?4,'tls_fail','tls refused',?5,'CONNECT','https',?6,?7,'',?8)",
        params![cfg.session_id, ts, cfg.app_id, vendor, "refused wiretell's certificate: content not visible (pinned or CA not trusted)", host, port, error],
    )?;
    Ok(())
}

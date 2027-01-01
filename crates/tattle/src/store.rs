use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use crate::home;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY,
  app_id TEXT NOT NULL,
  app TEXT NOT NULL,
  mode TEXT NOT NULL,
  command TEXT,
  project TEXT,
  pid INTEGER,
  proxy_port INTEGER,
  started_at REAL NOT NULL,
  ended_at REAL,
  exit_code INTEGER
);
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY,
  session_id INTEGER NOT NULL,
  ts REAL NOT NULL,
  duration_ms REAL,
  app_id TEXT NOT NULL,
  vendor TEXT NOT NULL,
  kind TEXT NOT NULL,
  event TEXT,
  summary TEXT,
  method TEXT NOT NULL,
  scheme TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER,
  path TEXT NOT NULL,
  http_version TEXT,
  status INTEGER,
  error TEXT,
  req_headers TEXT,
  req_content_type TEXT,
  req_encoding TEXT,
  req_wire_bytes INTEGER,
  req_body BLOB,
  req_body_truncated INTEGER NOT NULL DEFAULT 0,
  res_headers TEXT,
  res_content_type TEXT,
  res_wire_bytes INTEGER,
  res_body BLOB,
  view TEXT,
  finding_count INTEGER NOT NULL DEFAULT 0,
  max_severity INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  flow_id INTEGER NOT NULL,
  session_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  severity INTEGER NOT NULL,
  rule TEXT NOT NULL,
  label TEXT NOT NULL,
  detail TEXT,
  file_path TEXT,
  start INTEGER,
  end INTEGER
);
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL, version TEXT);
CREATE TABLE IF NOT EXISTS scan_items (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL,
  app_id TEXT NOT NULL,
  app TEXT NOT NULL,
  asked INTEGER NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  count INTEGER,
  first_seen REAL,
  last_seen REAL,
  receiver TEXT,
  severity INTEGER NOT NULL,
  found INTEGER NOT NULL,
  evidence TEXT
);
CREATE INDEX IF NOT EXISTS scan_items_scan ON scan_items(scan_id);
CREATE INDEX IF NOT EXISTS flows_session ON flows(session_id);
CREATE INDEX IF NOT EXISTS flows_ts ON flows(ts);
CREATE INDEX IF NOT EXISTS findings_flow ON findings(flow_id);
CREATE INDEX IF NOT EXISTS findings_session ON findings(session_id);
INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1');
"#;

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        home::private_dir(dir)?;
    }
    std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path)?;
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        home::set_mode(Path::new(&file), 0o600);
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.execute_batch(SCHEMA)?;
    add_column(&conn, "sessions", "optout", "TEXT")?;
    add_column(&conn, "scan_items", "tone", "TEXT")?;
    Ok(conn)
}

fn add_column(conn: &Connection, table: &str, col: &str, ty: &str) -> Result<()> {
    let has: bool = conn
        .prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?
        .exists([col])?;
    if !has {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {ty}"))?;
    }
    Ok(())
}

pub fn set_optout(conn: &Connection, sid: i64, switches: &[String]) -> Result<()> {
    let v = serde_json::to_string(switches)?;
    conn.execute("UPDATE sessions SET optout = ?1 WHERE id = ?2", rusqlite::params![v, sid])?;
    Ok(())
}

pub fn optout(conn: &Connection, sid: i64) -> Vec<String> {
    conn.query_row("SELECT optout FROM sessions WHERE id = ?1", [sid], |r| r.get::<_, Option<String>>(0))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn open_ro(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    Ok(conn)
}

pub struct NewSession<'a> {
    pub app_id: &'a str,
    pub app: &'a str,
    pub mode: &'a str,
    pub command: Option<&'a str>,
    pub project: Option<&'a str>,
    pub pid: Option<i64>,
    pub proxy_port: Option<i64>,
}

pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn create_session(conn: &Connection, s: &NewSession) -> Result<i64> {
    conn.execute(
        "INSERT INTO sessions(app_id, app, mode, command, project, pid, proxy_port, started_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![s.app_id, s.app, s.mode, s.command, s.project, s.pid, s.proxy_port, now()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn update_session_port(conn: &Connection, id: i64, port: i64, pid: Option<i64>) -> Result<()> {
    conn.execute(
        "UPDATE sessions SET proxy_port = ?2, pid = COALESCE(?3, pid) WHERE id = ?1",
        params![id, port, pid],
    )?;
    Ok(())
}

pub fn end_session(conn: &Connection, id: i64, exit_code: Option<i32>) -> Result<()> {
    conn.execute(
        "UPDATE sessions SET ended_at = ?2, exit_code = ?3 WHERE id = ?1",
        params![id, now(), exit_code],
    )?;
    Ok(())
}

pub fn last_session_id(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn
        .query_row("SELECT MAX(id) FROM sessions", [], |r| r.get::<_, Option<i64>>(0))
        .optional()?
        .flatten())
}

#[cfg(test)]
mod permission_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn chmod(p: &Path, m: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }

    #[test]
    fn data_dir_and_database_are_private() {
        let root = std::env::temp_dir().join(format!("wiretell-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let dir = root.join("home");
        let db = dir.join("flows.db");
        let wal = dir.join("flows.db-wal");
        let shm = dir.join("flows.db-shm");

        let first = super::open(&db).unwrap();
        assert_eq!(mode(&dir), 0o700);
        for f in [&db, &wal, &shm] {
            assert_eq!(mode(f), 0o600, "{}", f.display());
        }

        chmod(&dir, 0o755);
        for f in [&db, &wal, &shm] {
            chmod(f, 0o644);
        }
        let second = super::open(&db).unwrap();
        assert_eq!(mode(&dir), 0o700);
        for f in [&db, &wal, &shm] {
            assert_eq!(mode(f), 0o600, "{}", f.display());
        }

        drop((first, second));
    }
}

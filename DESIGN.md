# tattle — design

Status: living document. Owner of this file: the build lead. Helpers read it, and propose changes in their report instead of editing the contract sections (schema, crate interfaces).

## Shape

```
repo/
  Cargo.toml                  workspace
  rust-toolchain.toml         1.100.0
  crates/tattle-detect/       pure detectors: secrets, project files, diffs, machine identifiers
  crates/tattle/              the CLI and core: CA, MITM proxy, store, decoders, run/open/undo, report
  mac/                        SwiftPM package: menu-bar app "Tattle" (reads the SQLite store)
  packaging/                  Homebrew formula + cask, release scripts
```

SQLite is the bus. Every proxy process writes flows into one SQLite file (WAL, busy timeout 5 s). The menu-bar app only reads it (and starts `tattle open <App>` / `tattle proxy` as child processes when the user clicks). No daemon, no IPC protocol, no network listener other than the proxy on 127.0.0.1.

Each capture has its own proxy listener, so attribution is by listener, not by guessing the process:
- `tattle run <cmd…>`: an in-process proxy on 127.0.0.1:<ephemeral>, the child gets proxy + CA env vars. Session ends when the child exits.
- `tattle open <App>`: a detached `tattle proxy --app <id>` on its own port; the app is started with Chromium switches or (native apps) a temporary system proxy. The proxy exits when the app exits.
- `tattle proxy`: a foreground proxy on a fixed port for manual use.

## Data home

`$TATTLE_HOME`, default `~/.tattle` on macOS and Linux.

```
~/.tattle/ca/tattle-ca.pem      CA certificate (public)
~/.tattle/ca/tattle-ca.key      CA private key, mode 0600, never leaves the machine
~/.tattle/ca/bundle.pem         system roots + tattle CA (for SSL_CERT_FILE-style variables)
~/.tattle/flows.db              SQLite store
~/.tattle/state.json            what tattle changed on the system (system proxy, keychain trust), for `tattle undo`
~/.tattle/run/                  pid files of detached proxies
```

Agents testing on this Mac use `TATTLE_HOME=~/rattle-work/tattle-captures/home` (real traffic never goes into the repo).

## SQLite schema v1 (contract: the Swift app depends on it)

All times are unix seconds (REAL). Severity: 0 none, 1 info, 2 warn, 3 high.

```sql
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);            -- schema_version = '1'
CREATE TABLE sessions (
  id INTEGER PRIMARY KEY,
  app_id TEXT NOT NULL,        -- claude-code | codex | gemini-cli | opencode | chatgpt | chatgpt-classic | claude-desktop | gemini-desktop | cursor | other
  app TEXT NOT NULL,           -- display name: "Claude Code", "Codex", "Gemini CLI", "OpenCode", "ChatGPT", "ChatGPT Classic", "Claude", "Gemini"
  mode TEXT NOT NULL,          -- run | open | proxy
  command TEXT,                -- argv joined with spaces
  project TEXT,                -- absolute path of the project folder the file matcher indexed, or NULL
  pid INTEGER,
  proxy_port INTEGER,
  started_at REAL NOT NULL,
  ended_at REAL,
  exit_code INTEGER
);
CREATE TABLE flows (
  id INTEGER PRIMARY KEY,
  session_id INTEGER NOT NULL,
  ts REAL NOT NULL,            -- request start
  duration_ms REAL,
  app_id TEXT NOT NULL,
  vendor TEXT NOT NULL,        -- company that receives it: anthropic | openai | google | opencode | github | datadog | sentry | statsig | segment | … | other
  kind TEXT NOT NULL,          -- model | telemetry | config | mcp | files | auth | update | other | tls_fail  (WebSocket messages: method WS)
  event TEXT,                  -- short decoder label: "messages", "statsig tengu_startup", "responses"
  summary TEXT,                -- one line for lists: "claude-opus · 3 messages · 2 tool results"
  method TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER, path TEXT NOT NULL,
  http_version TEXT,
  status INTEGER,              -- NULL on error
  error TEXT,                  -- upstream error, or TLS rejection reason for kind=tls_fail
  req_headers TEXT,            -- JSON array of [name, value]; credential values masked
  req_content_type TEXT, req_encoding TEXT,
  req_wire_bytes INTEGER,      -- body bytes on the wire (compressed)
  req_body BLOB,               -- decompressed body, capped at 16 MiB
  req_body_truncated INTEGER NOT NULL DEFAULT 0,
  res_headers TEXT, res_content_type TEXT,
  res_wire_bytes INTEGER,
  res_body BLOB,               -- decompressed, capped at 2 MiB
  view TEXT,                   -- human-readable rendering of the request body; detectors ran on this text
  finding_count INTEGER NOT NULL DEFAULT 0,
  max_severity INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE findings (
  id INTEGER PRIMARY KEY,
  flow_id INTEGER NOT NULL,
  session_id INTEGER NOT NULL,
  kind TEXT NOT NULL,          -- secret | file | diff | identifier
  severity INTEGER NOT NULL,
  rule TEXT NOT NULL,          -- "openai-api-key", "project-file", "git-diff", "hardware-uuid"
  label TEXT NOT NULL,         -- "OpenAI API key", "src/config.ts", "Mac serial number"
  detail TEXT,                 -- masked secret "sk-proj-…a1B2", "42 of 57 lines"
  file_path TEXT,              -- absolute path for kind file/diff
  start INTEGER, end INTEGER   -- UTF-8 byte offsets into flows.view, NULL when not located
);
```

Indexes on flows(session_id), flows(ts), findings(flow_id), findings(session_id).

A flow row is inserted once, after the response has finished (or failed). Detectors and decoders run in the writer thread before the insert, so a reader never sees a flow without its findings. `kind = tls_fail` rows have method `CONNECT` and mean the client refused tattle's certificate (pinning or missing trust): tattle saw the host, not the content.

## Crate interface: tattle-detect (contract)

```rust
pub enum Kind { Secret, File, Diff, Identifier }
pub struct Finding {
    pub kind: Kind,
    pub severity: u8,            // 1..=3
    pub rule: String,
    pub label: String,
    pub detail: String,
    pub file_path: Option<std::path::PathBuf>,
    pub start: Option<usize>,    // byte offsets into the scanned text
    pub end: Option<usize>,
}
pub fn scan_secrets(text: &str) -> Vec<Finding>;
pub fn mask_secret(s: &str) -> String;
pub fn scan_diffs(text: &str, project: Option<&FileIndex>) -> Vec<Finding>;
pub struct MachineFacts { /* hostname, user, home, hardware uuid, serial, mac addresses … */ }
impl MachineFacts { pub fn collect() -> MachineFacts; }
pub fn scan_identifiers(text: &str, facts: &MachineFacts) -> Vec<Finding>;
pub struct FileIndex { /* … */ }
impl FileIndex {
    pub fn build(root: &std::path::Path) -> FileIndex;
    pub fn root(&self) -> &std::path::Path;
    pub fn file_count(&self) -> usize;
    pub fn match_text(&self, text: &str) -> Vec<Finding>;   // one Finding per project file whose content was sent
}
pub fn scan_all(text: &str, project: Option<&FileIndex>, facts: &MachineFacts) -> Vec<Finding>;
```

## Decoders

`crates/tattle/src/decode/` has one module per vendor. Input: host, path, headers, decompressed body. Output: vendor, kind, event, summary, view. The view puts every string the request carries on its own lines with real newlines (JSON strings unescaped), so line-based file matching and secret rules work on it. Unknown JSON falls back to a generic rendering: `path.to.key: value`.

## CLI

```
tattle run [--app ID] [--project DIR] <cmd…>   run a CLI agent through tattle, print a summary when it exits
tattle open <App> [--project DIR]               launch a GUI app through tattle
tattle proxy [--port N] [--app ID]              foreground proxy
tattle log [--session N|--last] [-n N]          list flows
tattle show <flow-id> [--raw]                   print one flow with highlights
tattle report [--session N|--last] [--html]     Markdown (default) or HTML report
tattle ca [--path|--trust|--untrust]            the local CA
tattle undo [--purge]                           remove proxy settings, trust, CA files (and with --purge the captured data)
```

## Decisions and measurements

(appended as they are made)

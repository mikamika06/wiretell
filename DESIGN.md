# wiretell — design

Status: living document. Owner of this file: the build lead. Helpers read it, and propose changes in their report instead of editing the contract sections (schema, crate interfaces).

## Shape

```
repo/
  Cargo.toml                  workspace
  rust-toolchain.toml         1.100.0
  crates/tattle-detect/       (package wiretell-detect) pure detectors: secrets, project files, diffs, machine identifiers
  crates/tattle/              (package wiretell, binary wiretell) the CLI and core: CA, MITM proxy, store, decoders, run/open/undo, report
  mac/                        SwiftPM package: menu-bar app "Wiretell" (bundle id dev.wiretell.app) (reads the SQLite store)
  packaging/                  Homebrew formula + cask, release scripts
```

SQLite is the bus. Every proxy process writes flows into one SQLite file (WAL, busy timeout 5 s). The menu-bar app only reads it (and starts `wiretell open <App>` / `wiretell proxy` as child processes when the user clicks). No daemon, no IPC protocol, no network listener other than the proxy on 127.0.0.1.

The product was called tattle until 01.01 evening; renamed because of the Mac App Store app "Tattles" and several tattle repos with the same pitch. Folder names in this repo (crates/tattle, crates/tattle-detect) move at the end of the first build.

Each capture has its own proxy listener, so attribution is by listener, not by guessing the process:
- `wiretell run <cmd…>`: an in-process proxy on 127.0.0.1:<ephemeral>, the child gets proxy + CA env vars. Session ends when the child exits.
- `wiretell open <App>`: a detached `wiretell proxy --app <id>` on its own port; the app is started with Chromium switches or (native apps) a temporary system proxy. The proxy exits when the app exits.
- `wiretell proxy`: a foreground proxy on a fixed port for manual use.

## Data home

`$WIRETELL_HOME`, default `~/.wiretell` on macOS and Linux (`TATTLE_HOME` is still read as a fallback during development).

```
~/.wiretell/ca/wiretell-ca.pem      CA certificate (public)
~/.wiretell/ca/wiretell-ca.key      CA private key, mode 0600, never leaves the machine
~/.wiretell/ca/bundle.pem         system roots + wiretell CA (for SSL_CERT_FILE-style variables)
~/.wiretell/flows.db              SQLite store
~/.wiretell/state.json            what wiretell changed on the system (system proxy, keychain trust), for `wiretell undo`
~/.wiretell/run/                  pid files of detached proxies
```

Agents testing on this Mac use `WIRETELL_HOME=~/rattle-work/tattle-captures/home` (real traffic never goes into the repo).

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
  kind TEXT NOT NULL,          -- model | telemetry | config | mcp | files | auth | update | app | other | passthrough | tls_fail  (WebSocket messages: method WS; app = the app's own working traffic that is neither the model call nor analytics: conversation lists, notification sockets, push registration, changelog, static assets; other = unknown or not the app's job)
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
  kind TEXT NOT NULL,          -- secret | file | diff | identifier | signin | capability  (signin = the app's own vendor token sent to that vendor outside model/files/mcp flows, severity 0; capability = what the app lets a remote side do on this Mac, e.g. device tools offered or called)
  severity INTEGER NOT NULL,
  rule TEXT NOT NULL,          -- "openai-api-key", "project-file", "git-diff", "hardware-uuid"
  label TEXT NOT NULL,         -- "OpenAI API key", "src/config.ts", "Mac serial number"
  detail TEXT,                 -- masked secret "sk-proj-…a1B2", "42 of 57 lines"
  file_path TEXT,              -- absolute path for kind file/diff
  start INTEGER, end INTEGER   -- UTF-8 byte offsets into flows.view, NULL when not located
);
CREATE TABLE scans (id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL, version TEXT);   -- one row per `wiretell scan`
CREATE TABLE scan_items (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL,
  app_id TEXT NOT NULL,        -- same ids as sessions.app_id
  app TEXT NOT NULL,           -- "Claude.app", "ChatGPT.app (Codex)", "ChatGPT Classic.app", "Gemini.app", "Claude Code", "codex CLI", "gemini CLI", "opencode", "Cursor"
  asked INTEGER NOT NULL,      -- 1 = inside what the user asked for (the model conversation, a pairing he set up): grey, or red for keys and secret-looking files, never counted in the Yes; 0 = not asked: red when found
  kind TEXT NOT NULL,          -- model | beacon | telemetry | diff | file | secret | identifier | access | capability | flag | setting | info
  title TEXT NOT NULL,         -- "Sift fraud beacon with your account id"; "not installed" when the app has no data on this Mac
  detail TEXT,                 -- "40 of 121 carried your account UUID; 45 a chat title"; counts only, never titles, ids or values
  count INTEGER,
  first_seen REAL, last_seen REAL,
  receiver TEXT,               -- "Sift Science (s-cdn.anthropic.com)"
  severity INTEGER NOT NULL,   -- 0 info or nothing found, 1, 2, 3 (secret)
  found INTEGER NOT NULL,      -- 1 found, 0 checked and not found (clean rows are kept as proof)
  evidence TEXT,               -- local paths it was read from, "~" for home, "; " between paths
  tone TEXT                    -- red | amber | grey | clean (added with ALTER TABLE on open when missing; NULL on scans saved before); the Swift app colours rows by it
);
```

Indexes on flows(session_id), flows(ts), findings(flow_id), findings(session_id), scan_items(scan_id).

`wiretell scan` reads only local files (caches, logs, transcripts, settings, Info.plist and package.json for versions): no network, no certificate, no proxy, nothing executed. It never writes to or locks the apps' files; SQLite databases (codex logs, opencode, Cursor) are copied to a temp folder first and opened there. Transcripts (Claude Code, codex, opencode, gemini CLI) are limited to files modified in the last 30 days (`--days N`, `--all`); caches, logs and settings are read whole. Claude Code transcripts are streamed on up to 12 threads and tool results are deduplicated by content hash (forked subagents repeat their parent's context: 18.7 GB of transcripts on the dev Mac hold 0.49 GB of distinct tool-result text). Tones (`scan_items.tone`, also `tone` on each `--json` item): `clean` = checked, nothing found (`found = 0`); `grey` = asked for (`asked = 1`, except keys and secret-looking files), `severity = 0`, or `kind = 'info'` (documented but not seen locally, e.g. Cursor's machine ids); `amber` = can do or has access, nothing seen sent: `kind` in `access` (the Claude.app device bridge offering its tools, Gemini.app remote-control registration with the tool and folder counts from its own log line, Google token scopes), `setting` ("Analytics: on (default)") or `flag` (the ChatGPT diff gate, titled with the date of the cached flags and the live value wiretell recorded), plus Gemini.app Clearcut, which logs only failed uploads ("25 upload attempts, all failed"), and Claude Code's `~/.claude/telemetry/1p_failed_events.*.json` events (files of failed sends; nothing in them shows the events left); a setting or flag row turns `grey` when the same app already has a red row of the kind it switches (codex's analytics switch next to its logged posts; the ChatGPT diff gate next to seen diffs). `red` = data that left: beacons, logged posts, diffs, and `kind = 'capability'` for tools the cloud ran on the Mac (Claude.app `[remote-tools-device] served <tool>` lines in main.log, counted per tool). Keys and secret-looking files inside the model conversation are red with `asked = 1`: they never count toward the Yes and get their own clause on the answer line ("· 51 keys and 1 secret-looking file inside what you asked for"). A secret-looking file counts only when the Read tool result carried its contents (`toolUseResult.file.content`), not for a tool call that merely names it. Only these key-like strings count: vendor-prefixed keys that match their rule in full (sk-ant-, sk-proj-, ghp_/gho_/github_pat_, AKIA/ASIA outside presigned URLs, xox…, sk_live_, …), Google API keys next to a generativelanguage / aiplatform call or a GEMINI_API_KEY / GOOGLE_API_KEY assignment, PEM private keys that are not string constants in code (`const`, `static`, `let`, raw or triple-quoted strings, test/fixture/mock/example names on the same or the previous line), passwords in URLs and connection strings, and values of fields whose name contains password, passwd, apikey or secret. Everything else (JWTs, bearer tokens, `token` fields, Stripe test and publishable keys, PEMs in code constants) is a grey "possible" row, not counted. wiretell's own demo keys are recognised by exact value (`util::DEMO_KEYS`: the values in demo/make-demo-project.sh and the fixture .env files, plus cut copies of at least 20 characters; `util::DEMO_PREFIXES` for the seeded values of mac/fixtures/make_demo_db.py) and reported as "left out N of wiretell's demo keys"; a `.env` read whose keys are all demo keys is left out the same way. Values containing `EXAMPLE` are reported as "left out N example keys (AWS docs style)". The answer line counts red rows that are not asked; a second line in amber (ANSI 38;5;172) lists the apps with amber rows and a short phrase each ("Claude.app (offers 79 tools on this Mac to the cloud)"); JSON: `sent_unasked`, `apps_sent_unasked`, `can_do`, `apps_can_do` ([{app, what}]), `key_like_strings` (counted keys), `possible_key_like_strings`, `inside_asked` ({keys, files}). "Analytics: on (default)" is off when the switch is set in any of: the current environment, an `export NAME=value` line (last assignment wins, `unset` clears) in ~/.zshenv, ~/.zprofile, ~/.zshrc, ~/.bash_profile, ~/.bashrc, ~/.profile or fish `set -x`; for Claude Code also the env block of ~/.claude/settings(.local).json and /Library/Application Support/ClaudeCode/managed-settings.json; for codex `[analytics] enabled` in /etc/codex/managed_config.toml, then ~/.codex/config.toml (or $CODEX_HOME), then /etc/codex/config.toml; for gemini CLI `usageStatisticsEnabled` in the system settings (/Library/Application Support/GeminiCli/settings.json or $GEMINI_CLI_SYSTEM_SETTINGS_PATH), then ~/.gemini/settings.json, then system-defaults.json. The row names the place that turned it off. The ChatGPT diff-gate row also shows the latest live value of gate 586515394 that wiretell recorded in `flows` (`/backend-api/wham/statsig/bootstrap` responses). Chat titles from beacons are printed only with `--show-titles` and never stored. Latest scan: `SELECT * FROM scan_items WHERE scan_id = (SELECT MAX(id) FROM scans)`.

Scan timing (release build, M4 Max 14 cores, 01.01.2027): 30-day window, 2,367 Claude Code transcripts / 18.7 GB, files in the page cache: 3.9–4.1 s. `--all` (adds 497 older transcripts, 1.28 GB, not read by wiretell before): 4.3 s on the first run, 4.1 s on the second. A cold run after a reboot was not measured (`purge` needs sudo).

A flow row is inserted when the response headers arrive (or the request fails); res_body, res_wire_bytes and duration_ms are updated when the response ends. Detectors and decoders run in the writer thread before the insert, so a reader never sees a flow without its findings. `kind = tls_fail` rows have method `CONNECT` and mean the client refused wiretell's certificate (pinning or missing trust): wiretell saw the host, not the content.

## Crate interface: wiretell-detect (contract)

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

`scan_secrets` leaves out values that are links or public client keys rather than credentials: JWTs with `alg: none`, `role: anon`, a link claim (`url`, `path`, `file`, `page`, `continue`) or no identity claim (`sub`, `email`, `user_id`, `role`, `scope`, `client_id` …); name-based values that are query parameters of a URL (absolute, escaped `https:\/\/`, path-only `/x?y=` or `pkcs11:`) unless the name says access/api/auth/secret/password/client/refresh/session, and every parameter of a media URL (`.jpeg`, `.image`, `.mp4` …); tracking and challenge fields (`msToken`, `advToken`, `jsc_token`, `tt_chain_token`, `recaptchaToken`, `x-vercel-challenge-token`, `Retry Token:`, `device_token`, `sharing_token`, any `public`/`publishable` name, `writeKey`, `applicationServerKey`); Google `AIza` keys in a URL outside `generativelanguage`/`aiplatform.googleapis.com` or under a maps/Firebase config; AWS key IDs after `Credential=` (presigned URLs and SigV4 headers carry the ID, not the secret); URL and connection-string passwords on example hosts (`example.com/.org/.net`, `.example`, `.test`, `.invalid`) or that read as "password" after percent-decoding and leetspeak; Swift/TS optional types (`NSObjectProtocol?`) and `login:pass:mail` format templates. On the dev Mac (30 days of Claude Code, codex, opencode, gemini CLI sessions) this took the key-like count from 166 to 63; a hand check of all 166 put noise at 102 before and 4 after (the rest: 49 real credentials, 10 test or example keys).

## Decoders

`crates/tattle/src/decode/` has one module per vendor. Input: host, path, headers, decompressed body. Output: vendor, kind, event, summary, view. The view puts every string the request carries on its own lines with real newlines (JSON strings unescaped), so line-based file matching and secret rules work on it. Unknown JSON falls back to a generic rendering: `path.to.key: value`.

## CLI

```
wiretell scan [--days N|--all] [--json]          look back: what already left this Mac, from local files only
wiretell run [--app ID] [--project DIR] [--off] <cmd…>   run a CLI agent through wiretell, print a summary when it exits; --off applies every documented analytics switch
wiretell open <App> [--project DIR]               launch a GUI app through wiretell
wiretell proxy [--port N] [--app ID]              foreground proxy
wiretell log [--session N|--last] [-n N]          list flows
wiretell show <flow-id> [--raw]                   print one flow with highlights
wiretell report [--session N|--last] [--html]     Markdown (default) or HTML report
wiretell ca [--path|--system]                     the local CAs (run CA; --system: the name-constrained CA for desktop apps)
wiretell trust | untrust                          add / remove the name-constrained CA in the login keychain
wiretell undo [--purge]                           remove proxy settings, trust, CA files (and with --purge the captured data)
```

## Decisions and measurements

**Grey and red (01.01, from the launch research, PITCH.md 1.5; revised after CRITIC-0101).** Every flow has a tone from its kind in one place (`views::tone`), and every flow has one bucket (`views::bucket_sql`). The CLI summary and `wiretell report` build their answer and bucket lines from the same two functions (`views::verdict`, `views::buckets`); the Swift app copies these rules:
- grey, asked for: `model`, `mcp`, `files`, `auth`. This is how the tools work; showing it red makes the tool look clueless ("of course your code is uploaded").
- plain: `config`, `update`, `app`, `passthrough` ("app settings, flags and updates"); `other` ("not classified", e.g. `www.google.com/async/folae`, labelled "Chromium's own request": the embedded Chromium, not the app's vendor); `tls_fail` ("couldn't read (the app pins its certificate)"). Neither `other` nor `tls_fail` is evidence of "not asked".
- red, not asked for: `telemetry` (including beacons such as Sift) and `device` (the cloud running a tool on this Mac).
- amber, can do more than you asked: any flow that carries an `access` finding, whatever its kind, goes to its own bucket, "offers tools to the cloud: N messages · size · hosts", and leaves the plain, grey and red buckets. Finding kind `access`: tools offered to the cloud (`device-tools-offered`, the Claude.app bridge), remote-control registration (`gemini-remote-control`), OAuth scopes. In the scan, `scan_items.tone = 'amber'` also covers settings and flags that are on with nothing seen sent. Reason: showing "offers 77 tools" in the same red as a beacon that carried the account id is an overclaim; the cloud called none of them.
- findings: `secret` is red in any flow; `file` and `diff` are grey inside asked flows and red elsewhere; `identifier` is red only inside red flows, grey inside asked flows, plain inside plain flows ("in the app's own requests"); `signin` (the app's own token to its own vendor) is grey and not counted as a secret; `access` is amber; `capability` (rule `device-tool-called`) is red, and its flow has kind `device`.
- the answer, "Sent anything you didn't ask for?": Yes when there is a red flow, a secret in a request that is not asked for, file or diff content outside asked flows, or a tool the cloud ran on this Mac. Secrets and files inside the model request the user started never make the Yes; secrets there get their own red line, "inside what you asked for: N secrets (labels)", and when that is the only red the answer is "No" plus that line. "Can't tell" when nothing red was seen but some connections were pinned (`tls_fail`) or only pass-through hosts were seen. Amber never makes the answer Yes; it gets its own line, "Can do more than you asked: …".
- off switches: the verdict names what was measured, "in this run (9 s, 11 requests): no telemetry request with DISABLE_TELEMETRY=1", never that the switch holds in general.

**Bytes sent** = request body + URL query string. The Sift beacon is a GET with 78 fields in the query; counting bodies only showed it as 0 B.

**Receivers.** `flows.vendor` is the company that receives the data, not the host's owner. Host lines print "received by Sift" when the receiver is not the host's own company (Sift behind s-cdn.anthropic.com, Statsig behind chatgpt.com, Datadog behind chat.openai.com, Sentry behind claude.ai/api/landfill).

**Off switches (`run --off`).** The owner's second wish is proof that the off switch works. `run` records in `sessions.optout` (JSON list) every analytics switch in effect (env, `~/.claude/settings.json` env block, `~/.codex/config.toml [analytics]`, `-c analytics.enabled=false`, `~/.gemini/settings.json privacy.usageStatisticsEnabled`, `DO_NOT_TRACK`); `--off` sets the documented ones for the agent. The summary then says "off switch held" or lists the telemetry still sent. gemini has no env or flag for usage statistics, but it merges a system settings file last (over the user's), and `GEMINI_CLI_SYSTEM_SETTINGS_PATH` moves it: `--off` writes `$WIRETELL_HOME/gemini-off-settings.json` (the existing system settings, if any, plus `privacy.usageStatisticsEnabled: false`) and points the variable at it for that run only. Measured 01.01: claude held (0 telemetry with DISABLE_TELEMETRY + CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC), codex held (0 analytics with -c analytics.enabled=false), gemini 0.42.0 held (2 Clearcut posts to play.googleapis.com without it, 0 with it). "Off switch held" is printed only when the run made at least one model request.

**Two CAs (01.01).** The run CA (`wiretell-ca.pem`) is only handed to child processes through env vars and is never trusted system-wide. Desktop apps need keychain trust, so `wiretell trust` adds a second CA (`wiretell-system-ca.pem`) with an X.509 name constraint that permits only the AI vendors' and their analytics providers' domains (`ca::SCOPE_DOMAINS`); verified with openssl and the macOS verifier that a leaf it signs for bank.example.com is rejected. GUI captures use this CA and pass other hosts through unread (`passthrough` rows). Reason: the launch readers' first fear is a root CA in the middle of TLS (Superfish).

**`open` has no default project.** The current folder of the terminal is rarely the app's project (it was ~/.claude/projects/… once); pass `--project` to match files.

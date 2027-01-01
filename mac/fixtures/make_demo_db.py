#!/usr/bin/env python3
import argparse
import gzip
import json
import os
import random
import sqlite3
import string
import time
import urllib.parse
import uuid

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE sessions (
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
CREATE TABLE flows (
  id INTEGER PRIMARY KEY,
  session_id INTEGER NOT NULL,
  ts REAL NOT NULL,
  duration_ms REAL,
  app_id TEXT NOT NULL,
  vendor TEXT NOT NULL,
  kind TEXT NOT NULL,
  event TEXT,
  summary TEXT,
  method TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER, path TEXT NOT NULL,
  http_version TEXT,
  status INTEGER,
  error TEXT,
  req_headers TEXT,
  req_content_type TEXT, req_encoding TEXT,
  req_wire_bytes INTEGER,
  req_body BLOB,
  req_body_truncated INTEGER NOT NULL DEFAULT 0,
  res_headers TEXT, res_content_type TEXT,
  res_wire_bytes INTEGER,
  res_body BLOB,
  view TEXT,
  finding_count INTEGER NOT NULL DEFAULT 0,
  max_severity INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE findings (
  id INTEGER PRIMARY KEY,
  flow_id INTEGER NOT NULL,
  session_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  severity INTEGER NOT NULL,
  rule TEXT NOT NULL,
  label TEXT NOT NULL,
  detail TEXT,
  file_path TEXT,
  start INTEGER, end INTEGER
);
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL, version TEXT);
CREATE TABLE IF NOT EXISTS scan_items (id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL, app_id TEXT NOT NULL, app TEXT NOT NULL, asked INTEGER NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, count INTEGER, first_seen REAL, last_seen REAL, receiver TEXT, severity INTEGER NOT NULL, found INTEGER NOT NULL, evidence TEXT);
CREATE INDEX flows_session ON flows(session_id);
CREATE INDEX flows_ts ON flows(ts);
CREATE INDEX findings_flow ON findings(flow_id);
CREATE INDEX findings_session ON findings(session_id);
"""

HOME = "/Users/demo"
PROJECT = HOME + "/demo-project"
HOSTNAME = "demo-mbp"

rng = random.Random(20270101)


def rand_chars(n, alphabet=string.ascii_letters + string.digits):
    return "".join(rng.choice(alphabet) for _ in range(n))


FAKE_OPENAI = "sk-proj-FAKEdemo" + rand_chars(40) + "T3BlbkFJ" + rand_chars(20)
FAKE_GITHUB = "ghp_FAKEdemo" + rand_chars(28)
FAKE_DB_PASS = "FAKEpw-" + rand_chars(14)
FAKE_STRIPE = "sk_test_FAKEdemo" + rand_chars(24)


def mask(secret):
    return secret[:8] + "\u2026" + secret[-4:]


INVOICE_TS = """import { Money } from "./money";
import { TaxTable } from "./tax";
import type { Customer, LineItem } from "../types";

export interface Invoice {
  id: string;
  customer: Customer;
  lines: LineItem[];
  issuedAt: Date;
  currency: "EUR" | "USD";
}

export function subtotal(invoice: Invoice): Money {
  return invoice.lines.reduce(
    (sum, line) => sum.add(line.unitPrice.times(line.quantity)),
    Money.zero(invoice.currency),
  );
}

export function tax(invoice: Invoice, table: TaxTable): Money {
  const rate = table.rateFor(invoice.customer.country);
  return subtotal(invoice).times(rate).round();
}

export function total(invoice: Invoice, table: TaxTable): Money {
  return subtotal(invoice).add(tax(invoice, table));
}

export function dueDate(invoice: Invoice, days = 30): Date {
  const due = new Date(invoice.issuedAt);
  due.setDate(due.getDate() + days);
  return due;
}

export function describe(invoice: Invoice): string {
  const count = invoice.lines.length;
  return `Invoice ${invoice.id} \u2014 ${count} line${count === 1 ? "" : "s"} for ${invoice.customer.name}`;
}
"""

MONEY_TS = """export class Money {
  private constructor(readonly cents: number, readonly currency: string) {}

  static zero(currency: string): Money {
    return new Money(0, currency);
  }

  static of(amount: number, currency: string): Money {
    return new Money(Math.round(amount * 100), currency);
  }

  add(other: Money): Money {
    if (other.currency !== this.currency) throw new Error("currency mismatch");
    return new Money(this.cents + other.cents, this.currency);
  }

  times(factor: number): Money {
    return new Money(this.cents * factor, this.currency);
  }

  round(): Money {
    return new Money(Math.round(this.cents), this.currency);
  }

  toString(): string {
    return `${(this.cents / 100).toFixed(2)} ${this.currency}`;
  }
}
"""

ENV_FILE = f"""NODE_ENV=development
PORT=3000
DATABASE_URL=postgres://demo:{FAKE_DB_PASS}@localhost:5432/demo
OPENAI_API_KEY={FAKE_OPENAI}
STRIPE_SECRET_KEY={FAKE_STRIPE}
LOG_LEVEL=debug
"""

SERVER_PY = """from flask import Flask, jsonify, request

from billing import invoices

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify(ok=True)


@app.post("/invoices")
def create_invoice():
    payload = request.get_json(force=True)
    invoice = invoices.create(payload["customer_id"], payload["lines"])
    return jsonify(invoice.to_dict()), 201


@app.get("/invoices/<invoice_id>")
def get_invoice(invoice_id):
    invoice = invoices.find(invoice_id)
    if invoice is None:
        return jsonify(error="not found"), 404
    return jsonify(invoice.to_dict())


if __name__ == "__main__":
    app.run(port=3000, debug=True)
"""

ARCH_MD = """# Architecture

The demo project is a small invoicing service.

- `src/billing` holds the pricing rules: money, tax tables and invoices.
- `src/server.py` exposes a JSON API on port 3000.
- Nightly jobs export paid invoices to the accounting system.

Invoices are immutable once issued; corrections are new invoices that reference the old one.
"""

GIT_DIFF = f"""diff --git a/src/config.ts b/src/config.ts
index 3f2a9c1..8be04d7 100644
--- a/src/config.ts
+++ b/src/config.ts
@@ -1,12 +1,15 @@
 export const config = {{
   port: Number(process.env.PORT ?? 3000),
-  currency: "EUR",
+  currency: process.env.CURRENCY ?? "EUR",
+  github: {{
+    token: "{FAKE_GITHUB}",
+    repo: "demo/demo-project",
+  }},
   tax: {{
     defaultRate: 0.2,
-    roundTo: 2,
+    roundTo: 0,
   }},
 }};
"""


def numbered(text):
    lines = text.rstrip("\n").split("\n")
    return "\n".join(f"{i + 1:>6}\t{line}" for i, line in enumerate(lines)) + "\n"


class View:
    def __init__(self):
        self.parts = []
        self.size = 0
        self.findings = []

    def add(self, text):
        start = self.size
        self.parts.append(text)
        self.size += len(text.encode("utf-8"))
        return start, self.size

    def text(self):
        return "".join(self.parts)

    def mark(self, start, end, **finding):
        finding["start"] = start
        finding["end"] = end
        self.findings.append(finding)

    def mark_sub(self, needle, base=0, **finding):
        data = self.text().encode("utf-8")
        i = data.find(needle.encode("utf-8"), base)
        if i < 0:
            raise ValueError("needle not in view: " + needle[:40])
        self.mark(i, i + len(needle.encode("utf-8")), **finding)
        return i


def secret_finding(view, value, rule, label, base=0):
    full = "password" in rule or "basic-auth" in rule
    view.mark_sub(value, base, kind="secret", severity=3, rule=rule, label=label,
                  detail="\u2022\u2022\u2022" if full else mask(value))


def file_finding(view, start, end, rel, detail, severity=2):
    view.mark(start, end, kind="file", severity=severity, rule="project-file", label=rel,
              detail=detail, file_path=PROJECT + "/" + rel)


def user_finding(view, base=0):
    view.mark_sub(HOME, base, kind="identifier", severity=1, rule="user-name", label="User name", detail="demo")


class DB:
    def __init__(self, path):
        if os.path.exists(path):
            os.remove(path)
        for suffix in ("-wal", "-shm"):
            if os.path.exists(path + suffix):
                os.remove(path + suffix)
        self.conn = sqlite3.connect(path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.execute("INSERT INTO meta VALUES ('schema_version', '1')")

    def session(self, **s):
        cols = ",".join(s.keys())
        q = ",".join("?" for _ in s)
        cur = self.conn.execute(f"INSERT INTO sessions ({cols}) VALUES ({q})", list(s.values()))
        return cur.lastrowid

    def flow(self, session_id, app_id, ts, view=None, findings=(), **f):
        row = dict(session_id=session_id, app_id=app_id, ts=ts)
        row.update(f)
        row["view"] = view
        row["finding_count"] = len(findings)
        row["max_severity"] = max([x["severity"] for x in findings], default=0)
        cols = ",".join(row.keys())
        q = ",".join("?" for _ in row)
        cur = self.conn.execute(f"INSERT INTO flows ({cols}) VALUES ({q})", list(row.values()))
        flow_id = cur.lastrowid
        for x in findings:
            self.conn.execute(
                "INSERT INTO findings (flow_id, session_id, kind, severity, rule, label, detail, file_path, start, end) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (flow_id, session_id, x["kind"], x["severity"], x["rule"], x["label"], x.get("detail"),
                 x.get("file_path"), x.get("start"), x.get("end")))
        return flow_id


def headers(pairs):
    return json.dumps(pairs)


def body_fields(body, encoding):
    raw = json.dumps(body, ensure_ascii=False, indent=None).encode("utf-8") if not isinstance(body, bytes) else body
    wire = len(gzip.compress(raw)) if encoding == "gzip" else len(raw)
    return raw, wire


def sse(text):
    events = [
        ("message_start", {"type": "message_start", "message": {"id": "msg_demo" + rand_chars(12), "role": "assistant"}}),
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("message_stop", {"type": "message_stop"}),
    ]
    return "".join(f"event: {e}\ndata: {json.dumps(d)}\n\n" for e, d in events).encode("utf-8")


def anthropic_req_headers(length):
    return headers([
        ["host", "api.anthropic.com"],
        ["user-agent", "claude-cli/2.1.358 (external, sdk-cli)"],
        ["content-type", "application/json"],
        ["authorization", "Bearer sk-ant-oat01-\u2026Dm0x"],
        ["anthropic-version", "2023-06-01"],
        ["anthropic-beta", "claude-code-20250219,interleaved-thinking-2025-05-14"],
        ["x-app", "cli"],
        ["x-claude-code-session-id", str(uuid.UUID(int=rng.getrandbits(128)))],
        ["content-length", str(length)],
    ])


def json_res_headers(length, ctype="application/json"):
    return headers([
        ["content-type", ctype],
        ["content-length", str(length)],
        ["date", "Fri, 01 Jan 2027 14:00:00 GMT"],
        ["server", "envoy"],
    ])


def claude_code(db, t0, ended=True):
    sid = db.session(app_id="claude-code", app="Claude Code", mode="run", command="claude", project=PROJECT,
                     pid=41200, proxy_port=53011, started_at=t0, ended_at=t0 + 18 * 60 if ended else None,
                     exit_code=0 if ended else None)
    t = t0 + 0.4

    raw, wire = body_fields(b"", None)
    db.flow(sid, "claude-code", t, vendor="anthropic", kind="auth", event="oauth profile",
            summary="account and organization", method="GET", scheme="https", host="api.anthropic.com", port=443,
            path="/api/oauth/profile", http_version="HTTP/2", status=200, duration_ms=182,
            req_headers=anthropic_req_headers(0), req_wire_bytes=0, req_body=None,
            res_headers=json_res_headers(412), res_content_type="application/json", res_wire_bytes=412,
            res_body=json.dumps({"account": {"uuid": str(uuid.UUID(int=rng.getrandbits(128))), "display_name": "Demo"},
                                 "organization": {"uuid": str(uuid.UUID(int=rng.getrandbits(128))), "name": "Demo Org"}}).encode(),
            view="")

    system = ("You are Claude Code, Anthropic's official CLI for Claude.\n"
              "You are an interactive CLI tool that helps users with software engineering tasks.")
    reminder = (f"<system-reminder>\nWorking directory: {PROJECT}\nIs directory a git repo: Yes\nPlatform: darwin\n"
                f"gitStatus: This is the git status at the start of the conversation.\nCurrent branch: fix/invoice-rounding\n"
                f"Git user: Demo User\nStatus:\nM src/billing/invoice.ts\n?? .env\n</system-reminder>\n")
    prompt = "The invoice total test fails after the rounding change. Find out why and fix it \u2192 keep the public API."

    conversation = []

    def messages_flow(ts, tail, summary, files=(), secrets=(), diff=None, big=None):
        v = View()
        v.add("model: claude-opus-4-5\nmax_tokens: 32000\nstream: true\n")
        v.add("system:\n" + system + "\n")
        v.add("messages[0].role: user\nmessages[0].content[0].text:\n")
        rs, _ = v.add(reminder)
        v.add(prompt + "\n")
        user_finding(v, rs)
        idx = 1
        body_messages = [{"role": "user", "content": [{"type": "text", "text": reminder}, {"type": "text", "text": prompt}]}]
        for kind, payload in conversation + tail:
            if kind == "tool_use":
                name, arg = payload
                v.add(f"messages[{idx}].role: assistant\nmessages[{idx}].content[0].type: tool_use\n"
                      f"messages[{idx}].content[0].name: {name}\nmessages[{idx}].content[0].input.file_path: {arg}\n")
                body_messages.append({"role": "assistant", "content": [{"type": "tool_use", "name": name, "input": {"file_path": arg}}]})
            else:
                rel, content = payload
                v.add(f"messages[{idx}].role: user\nmessages[{idx}].content[0].type: tool_result\n"
                      f"messages[{idx}].content[0].content:\n")
                s, e = v.add(content)
                body_messages.append({"role": "user", "content": [{"type": "tool_result", "content": content}]})
                if rel in files:
                    lines = content.rstrip("\n").count("\n") + 1
                    file_finding(v, s, e, rel, f"{lines} of {lines} lines", severity=2)
                if rel == ".env":
                    for value, rule, label in secrets:
                        secret_finding(v, value, rule, label, s)
                if rel == "build.log" and big:
                    secret_finding(v, big, "connection-string-password", "Database password", s)
            idx += 1
        if diff:
            v.add(f"messages[{idx}].role: assistant\nmessages[{idx}].content[0].type: tool_use\n"
                  f"messages[{idx}].content[0].name: Edit\nmessages[{idx}].content[0].input.diff:\n")
            s, e = v.add(diff)
            v.mark(s, e, kind="diff", severity=2, rule="git-diff", label="src/billing/invoice.ts",
                   detail="+2 \u22122 lines", file_path=PROJECT + "/src/billing/invoice.ts")
        body = {"model": "claude-opus-4-5", "max_tokens": 32000, "stream": True, "system": system,
                "messages": body_messages, "metadata": {"user_id": "user_" + rand_chars(32, "0123456789abcdef")}}
        raw, wire = body_fields(body, None)
        res = sse("Looking at the rounding in tax() now.")
        db.flow(sid, "claude-code", ts, v.text(), v.findings, vendor="anthropic", kind="model", event="messages",
                summary=summary, method="POST", scheme="https", host="api.anthropic.com", port=443,
                path="/v1/messages?beta=true", http_version="HTTP/2", status=200,
                duration_ms=rng.uniform(1800, 9000), req_headers=anthropic_req_headers(len(raw)),
                req_content_type="application/json", req_encoding=None, req_wire_bytes=wire, req_body=raw,
                res_headers=json_res_headers(len(res), "text/event-stream"), res_content_type="text/event-stream",
                res_wire_bytes=len(res), res_body=res)

    flags = {"features": {"tengu_" + rand_chars(8).lower(): {"value": True} for _ in range(12)}}
    fraw = json.dumps(flags).encode()
    db.flow(sid, "claude-code", t + 0.3, "attributes.deviceID: " + rand_chars(32, "0123456789abcdef") + "\nattributes.platform: darwin\n", [],
            vendor="anthropic", kind="config", event="growthbook eval", summary="12 feature flags", method="POST",
            scheme="https", host="api.anthropic.com", port=443, path="/api/eval/sdk-demo0000", http_version="HTTP/2",
            status=200, duration_ms=210, req_headers=anthropic_req_headers(120), req_content_type="application/json",
            req_wire_bytes=120, req_body=b'{"attributes":{"platform":"darwin"}}', res_headers=json_res_headers(len(fraw)),
            res_content_type="application/json", res_wire_bytes=len(fraw), res_body=fraw)
    t += 1.2
    messages_flow(t, [], "claude-opus-4-5 \u00b7 1 message")
    telemetry_times = []

    t += 14
    conversation.append(("tool_use", ("Read", PROJECT + "/src/billing/invoice.ts")))
    conversation.append(("tool_result", ("src/billing/invoice.ts", numbered(INVOICE_TS))))
    messages_flow(t, [], "claude-opus-4-5 \u00b7 3 messages \u00b7 1 tool result", files=("src/billing/invoice.ts",))

    t += 21
    conversation.append(("tool_use", ("Read", PROJECT + "/src/billing/money.ts")))
    conversation.append(("tool_result", ("src/billing/money.ts", numbered(MONEY_TS))))
    messages_flow(t, [], "claude-opus-4-5 \u00b7 5 messages \u00b7 2 tool results",
                  files=("src/billing/invoice.ts", "src/billing/money.ts"))

    t += 26
    conversation.append(("tool_use", ("Read", PROJECT + "/.env")))
    conversation.append(("tool_result", (".env", numbered(ENV_FILE))))
    env_secrets = ((FAKE_OPENAI, "openai-api-key", "OpenAI API key"),
                   (FAKE_STRIPE, "stripe-secret-key", "Stripe secret key"),
                   (FAKE_DB_PASS, "connection-string-password", "Database password"))
    all_files = ("src/billing/invoice.ts", "src/billing/money.ts", ".env")
    messages_flow(t, [], "claude-opus-4-5 \u00b7 7 messages \u00b7 3 tool results", files=all_files, secrets=env_secrets)
    env_flow_time = t

    diff = ("--- a/src/billing/invoice.ts\n+++ b/src/billing/invoice.ts\n@@ -21,4 +21,4 @@\n"
            " export function tax(invoice: Invoice, table: TaxTable): Money {\n"
            "   const rate = table.rateFor(invoice.customer.country);\n"
            "-  return subtotal(invoice).times(rate).round();\n"
            "+  return subtotal(invoice).times(rate).round(2);\n"
            " }\n")
    t += 48
    messages_flow(t, [], "claude-opus-4-5 \u00b7 8 messages \u00b7 1 edit", files=all_files, secrets=env_secrets, diff=diff)

    t += 95
    log_lines = []
    for i in range(32000):
        log_lines.append(f"[{i:06d}] PASS src/billing/__tests__/case_{i % 431:03d}.test.ts ({rng.randint(3, 90)} ms) "
                         f"total={rng.randint(100, 99999) / 100:.2f} EUR rounding=half-even\n")
    log_lines.insert(30500, f"[030500] WARN connecting with DATABASE_URL=postgres://demo:{FAKE_DB_PASS}@localhost:5432/demo\n")
    big_log = "".join(log_lines)
    conversation.append(("tool_use", ("Bash", "npm test -- --verbose")))
    conversation.append(("tool_result", ("build.log", big_log)))
    messages_flow(t, [], "claude-opus-4-5 \u00b7 10 messages \u00b7 4 tool results", files=all_files,
                  secrets=env_secrets, big=FAKE_DB_PASS)

    end = t0 + 17.5 * 60
    tt = t0 + 3
    n = 0
    while tt < end:
        n += 1
        events = [{"event_type": "ClaudeCodeInternalEvent",
                   "event_data": {"event_name": name, "session_id": "5e55" + rand_chars(28, "0123456789abcdef"),
                                  "model": "claude-opus-4-5", "head_sha": "c16855" + rand_chars(34, "0123456789abcdef"),
                                  "is_git_repo": True}}
                  for name in rng.sample(["tengu_init", "tengu_startup_telemetry", "tengu_tool_use_success",
                                          "tengu_api_success", "tengu_file_read", "tengu_input_prompt",
                                          "tengu_timer", "tengu_status_line_mount"], 4)]
        body = {"events": events}
        raw, wire = body_fields(body, "gzip")
        v = View()
        for i, e in enumerate(events):
            v.add(f"events[{i}].event_type: {e['event_type']}\n")
            for k, val in e["event_data"].items():
                v.add(f"events[{i}].event_data.{k}: {json.dumps(val) if not isinstance(val, str) else val}\n")
        names = ", ".join(e["event_data"]["event_name"] for e in events[:2])
        db.flow(sid, "claude-code", tt, v.text(), [], vendor="anthropic", kind="telemetry",
                event="event_logging " + events[0]["event_data"]["event_name"],
                summary=f"{len(events)} events \u00b7 {names}\u2026", method="POST", scheme="https",
                host="api.anthropic.com", port=443, path="/api/event_logging/v2/batch", http_version="HTTP/2",
                status=200, duration_ms=rng.uniform(90, 300),
                req_headers=headers([["content-type", "application/json"], ["content-encoding", "gzip"],
                                     ["x-service-name", "claude-code"]]),
                req_content_type="application/json", req_encoding="gzip", req_wire_bytes=wire, req_body=raw,
                res_headers=json_res_headers(2), res_content_type="application/json", res_wire_bytes=2, res_body=b"{}")
        if n % 2 == 0:
            logs = [{"ddsource": "nodejs", "ddtags": f"event:{e['event_data']['event_name']},arch:arm64,platform:darwin",
                     "message": e["event_data"]["event_name"], "service": "claude-code"} for e in events]
            raw, wire = body_fields(logs, "gzip")
            v = View()
            for i, e in enumerate(logs):
                for k, val in e.items():
                    v.add(f"[{i}].{k}: {val}\n")
            db.flow(sid, "claude-code", tt + 0.8, v.text(), [], vendor="datadog", kind="telemetry",
                    event="datadog logs", summary=f"{len(logs)} log events", method="POST", scheme="https",
                    host="http-intake.logs.us5.datadoghq.com", port=443, path="/api/v2/logs", http_version="HTTP/1.1",
                    status=202, duration_ms=rng.uniform(120, 400),
                    req_headers=headers([["content-type", "application/json"], ["content-encoding", "gzip"],
                                         ["dd-api-key", "pub\u2026a9f2"]]),
                    req_content_type="application/json", req_encoding="gzip", req_wire_bytes=wire, req_body=raw,
                    res_headers=json_res_headers(2), res_content_type="application/json", res_wire_bytes=2,
                    res_body=b"{}")
        tt += rng.uniform(24, 36)
    return sid, env_flow_time


def codex(db, t0):
    sid = db.session(app_id="codex", app="Codex", mode="run", command="codex", project=PROJECT,
                     pid=41877, proxy_port=53140, started_at=t0, ended_at=t0 + 11 * 60, exit_code=0)
    hdr = headers([["host", "chatgpt.com"], ["user-agent", "codex_cli_rs/0.150.0 (Mac OS 27.2.1; arm64)"],
                   ["authorization", "Bearer eyJhbGciOi\u2026Qw3c"], ["content-type", "application/json"],
                   ["originator", "codex_cli_rs"], ["session_id", str(uuid.UUID(int=rng.getrandbits(128)))]])
    t = t0 + 2
    for i, (summary, extra) in enumerate([
        ("gpt-5.2-codex \u00b7 4 input items", None),
        ("gpt-5.2-codex \u00b7 9 input items \u00b7 2 tool outputs", "server"),
        ("gpt-5.2-codex \u00b7 14 input items \u00b7 3 tool outputs", "diff"),
    ]):
        v = View()
        v.add("model: gpt-5.2-codex\ninstructions:\nYou are Codex, a coding agent running in a terminal.\n")
        v.add(f"input[0].content[0].text:\n<environment_context>\n  <cwd>")
        s, e = v.add(PROJECT)
        v.mark(s, s + len(HOME), kind="identifier", severity=1, rule="user-name", label="User name", detail="demo")
        v.add("</cwd>\n  <shell>zsh</shell>\n</environment_context>\n")
        v.add("input[1].content[0].text:\nAdd a GitHub token to the config so the release job can tag builds.\n")
        if extra in ("server", "diff"):
            v.add("input[2].type: function_call\ninput[2].name: shell\ninput[2].arguments: {\"command\":[\"cat\",\"src/server.py\"]}\n")
            v.add("input[3].type: function_call_output\ninput[3].output:\n")
            s, e = v.add(SERVER_PY)
            file_finding(v, s, e, "src/server.py", "27 of 27 lines")
        if extra == "diff":
            v.add("input[4].type: function_call\ninput[4].name: shell\ninput[4].arguments: {\"command\":[\"git\",\"diff\"]}\n")
            v.add("input[5].type: function_call_output\ninput[5].output:\n")
            s, e = v.add(GIT_DIFF)
            v.mark(s, e, kind="diff", severity=2, rule="git-diff", label="src/config.ts", detail="+5 \u22122 lines",
                   file_path=PROJECT + "/src/config.ts")
            secret_finding(v, FAKE_GITHUB, "github-token", "GitHub token", s)
        body = {"model": "gpt-5.2-codex", "stream": True, "input": v.text()}
        raw, wire = body_fields(body, None)
        res = ("event: response.created\ndata: {\"type\":\"response.created\"}\n\n"
               "event: response.output_text.delta\ndata: {\"delta\":\"Updating src/config.ts\"}\n\n"
               "event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n").encode()
        db.flow(sid, "codex", t, v.text(), v.findings, vendor="openai", kind="model", event="responses",
                summary=summary, method="POST", scheme="https", host="chatgpt.com", port=443,
                path="/backend-api/codex/responses", http_version="HTTP/2", status=200,
                duration_ms=rng.uniform(2000, 12000), req_headers=hdr, req_content_type="application/json",
                req_wire_bytes=wire, req_body=raw, res_headers=json_res_headers(len(res), "text/event-stream"),
                res_content_type="text/event-stream", res_wire_bytes=len(res), res_body=res)
        t += rng.uniform(70, 160)

    ws = "type: response.create\ninput[0].content[0].text:\nRun the tests again and show me the failures.\n"
    db.flow(sid, "codex", t, ws, [], vendor="openai", kind="model", event="response.create",
            summary="gpt-5.2-codex \u00b7 1 input item", method="WS", scheme="wss", host="chatgpt.com", port=443,
            path="/backend-api/codex/responses", http_version="websocket", status=None, duration_ms=None,
            req_headers=None, req_content_type="application/json", req_wire_bytes=len(ws), req_body=ws.encode())

    tt = t0 + 5
    k = 0
    while tt < t0 + 10.5 * 60:
        k += 1
        v = View()
        names = rng.sample(["codex_turn_started", "codex_tool_call", "codex_exec_command", "codex_turn_completed",
                            "codex_conversation_starts", "codex_user_prompt"], 3)
        findings = []
        for i, name in enumerate(names):
            v.add(f"events[{i}].eventName: {name}\nevents[{i}].metadata.originator: codex_cli_rs\n"
                  f"events[{i}].metadata.os: macOS 27.2.1\n")
        if k == 6:
            v.add("events[3].eventName: codex_git_snapshot\nevents[3].metadata.diff:\n")
            s, e = v.add(GIT_DIFF)
            v.mark(s, e, kind="diff", severity=2, rule="git-diff", label="src/config.ts", detail="+5 \u22122 lines",
                   file_path=PROJECT + "/src/config.ts")
            secret_finding(v, FAKE_GITHUB, "github-token", "GitHub token", s)
            names = names + ["codex_git_snapshot"]
        body = {"events": [{"eventName": n} for n in names], "statsigMetadata": {"sdkType": "rust"}}
        raw, wire = body_fields(body, "gzip")
        db.flow(sid, "codex", tt, v.text(), v.findings, vendor="openai", kind="telemetry",
                event="statsig " + names[-1], summary=f"{len(names)} events", method="POST", scheme="https",
                host="ab.chatgpt.com", port=443, path="/v1/rgstr", http_version="HTTP/2", status=202,
                duration_ms=rng.uniform(60, 240),
                req_headers=headers([["content-type", "application/json"], ["content-encoding", "gzip"],
                                     ["statsig-api-key", "client-\u2026k2Pq"]]),
                req_content_type="application/json", req_encoding="gzip", req_wire_bytes=wire, req_body=raw,
                res_headers=json_res_headers(16), res_content_type="application/json", res_wire_bytes=16,
                res_body=b'{"success":true}')
        tt += rng.uniform(40, 80)
    return sid


def chatgpt(db, t0):
    sid = db.session(app_id="chatgpt", app="ChatGPT", mode="open", command="/Applications/ChatGPT.app",
                     project=PROJECT, pid=42011, proxy_port=53201, started_at=t0)
    hdr = headers([["host", "chatgpt.com"], ["user-agent", "ChatGPT/26.825 (Macintosh; arm64)"],
                   ["authorization", "Bearer eyJhbGciOi\u2026Lm9a"], ["oai-device-id", "d3m0" + rand_chars(8).lower()]])
    t = t0 + 1.5
    db.flow(sid, "chatgpt", t, "", [], vendor="openai", kind="auth", event="me", summary="account",
            method="GET", scheme="https", host="chatgpt.com", port=443, path="/backend-api/me", http_version="HTTP/2",
            status=200, duration_ms=140, req_headers=hdr, req_wire_bytes=0,
            res_headers=json_res_headers(380), res_content_type="application/json", res_wire_bytes=380,
            res_body=json.dumps({"object": "user", "name": "Demo"}).encode())
    t += 30
    v = View()
    v.add("file.name: server.py\nfile.content:\n")
    s, e = v.add(SERVER_PY)
    file_finding(v, s, e, "src/server.py", "27 of 27 lines")
    raw = ("--demo\r\nContent-Disposition: form-data; name=\"file\"; filename=\"server.py\"\r\n"
           "Content-Type: text/x-python\r\n\r\n" + SERVER_PY + "\r\n--demo--\r\n").encode()
    db.flow(sid, "chatgpt", t, v.text(), v.findings, vendor="openai", kind="files", event="file upload",
            summary="server.py \u00b7 text/x-python", method="POST", scheme="https", host="chatgpt.com", port=443,
            path="/backend-api/files", http_version="HTTP/2", status=200, duration_ms=610, req_headers=hdr,
            req_content_type="multipart/form-data; boundary=demo", req_wire_bytes=len(raw), req_body=raw,
            res_headers=json_res_headers(64), res_content_type="application/json", res_wire_bytes=64,
            res_body=b'{"file_id":"file-demo0001","status":"uploaded"}')
    for j in range(3):
        t += rng.uniform(40, 120)
        v = View()
        v.add("model: gpt-5.2\naction: next\nmessages[0].author.role: user\nmessages[0].content.parts[0]:\n")
        v.add("Why does the POST /invoices route return 500 when lines is empty? The file is attached.\n")
        v.add("messages[0].metadata.attachments[0].name: server.py\n")
        if j == 2:
            v.add("messages[0].metadata.attachments[1].name: .env\nmessages[0].metadata.attachments[1].content:\n")
            s, e = v.add(ENV_FILE)
            file_finding(v, s, e, ".env", "6 of 6 lines")
            secret_finding(v, FAKE_OPENAI, "openai-api-key", "OpenAI API key", s)
            secret_finding(v, FAKE_STRIPE, "stripe-secret-key", "Stripe secret key", s)
        body = {"action": "next", "model": "gpt-5.2", "messages": [{"content": {"parts": [v.text()]}}]}
        raw, wire = body_fields(body, None)
        db.flow(sid, "chatgpt", t, v.text(), v.findings, vendor="openai", kind="model", event="conversation",
                summary="gpt-5.2 \u00b7 1 message \u00b7 %d attachment%s" % ((2, "s") if j == 2 else (1, "")),
                method="POST", scheme="https", host="chatgpt.com", port=443, path="/backend-api/f/conversation",
                http_version="HTTP/2", status=200, duration_ms=rng.uniform(3000, 14000), req_headers=hdr,
                req_content_type="application/json", req_wire_bytes=wire, req_body=raw,
                res_headers=json_res_headers(900, "text/event-stream"), res_content_type="text/event-stream",
                res_wire_bytes=900, res_body=b"data: {\"message\":{\"content\":{\"parts\":[\"The route assumes lines is non-empty.\"]}}}\n\ndata: [DONE]\n\n")
    db.flow(sid, "chatgpt", t0 + 2.2, "", [], vendor="openai", kind="config", event="statsig initialize",
            summary="feature gates and experiments", method="POST", scheme="https", host="ab.chatgpt.com", port=443,
            path="/v1/initialize", http_version="HTTP/2", status=200, duration_ms=180,
            req_headers=headers([["content-type", "application/json"]]), req_content_type="application/json",
            req_wire_bytes=240, req_body=b'{"user":{"userID":"demo"}}', res_headers=json_res_headers(48000),
            res_content_type="application/json", res_wire_bytes=48000, res_body=b'{"feature_gates":{}}')
    db.flow(sid, "chatgpt", t0 + 9, "event: app_start\n", [], vendor="sentry", kind="telemetry", event="sentry envelope",
            summary="session update", method="POST", scheme="https", host="o000000.ingest.sentry.io", port=443,
            path="/api/0/envelope/", http_version="HTTP/2", status=200, duration_ms=140,
            req_headers=headers([["content-type", "application/x-sentry-envelope"]]),
            req_content_type="application/x-sentry-envelope", req_wire_bytes=410, req_body=b'{"event":"app_start"}',
            res_headers=json_res_headers(2), res_content_type="application/json", res_wire_bytes=2, res_body=b"{}")
    tt = t0 + 4
    while tt < t0 + 23 * 60:
        v = View()
        v.add("events[0].eventName: chatgpt_app_foreground\nevents[0].metadata.app_version: 26.825\n")
        v.add("events[0].user.custom.device_name: ")
        s, e = v.add(HOSTNAME)
        v.mark(s, e, kind="identifier", severity=1, rule="computer-name", label="Computer name", detail=HOSTNAME)
        v.add("\nevents[1].eventName: chatgpt_composer_focus\n")
        raw, wire = body_fields({"events": [{"eventName": "chatgpt_app_foreground"}]}, "gzip")
        db.flow(sid, "chatgpt", tt, v.text(), v.findings, vendor="openai", kind="telemetry",
                event="statsig chatgpt_app_foreground", summary="2 events", method="POST", scheme="https",
                host="ab.chatgpt.com", port=443, path="/v1/rgstr", http_version="HTTP/2", status=202,
                duration_ms=rng.uniform(50, 200), req_headers=headers([["content-type", "application/json"]]),
                req_content_type="application/json", req_encoding="gzip", req_wire_bytes=wire, req_body=raw,
                res_headers=json_res_headers(16), res_content_type="application/json", res_wire_bytes=16,
                res_body=b'{"success":true}')
        v = View()
        v.add("type: track\nevent: composer_submitted\nproperties.surface: desktop\n")
        raw, wire = body_fields({"type": "track", "event": "composer_submitted"}, None)
        db.flow(sid, "chatgpt", tt + 2, v.text(), [], vendor="openai", kind="telemetry", event="ces track",
                summary="composer_submitted", method="POST", scheme="https", host="chatgpt.com", port=443,
                path="/ces/v1/t", http_version="HTTP/2", status=200, duration_ms=rng.uniform(40, 160),
                req_headers=headers([["content-type", "application/json"]]), req_content_type="application/json",
                req_wire_bytes=wire, req_body=raw, res_headers=json_res_headers(2), res_content_type="application/json",
                res_wire_bytes=2, res_body=b"{}")
        tt += rng.uniform(45, 90)
    for i, (path, summary) in enumerate([("/backend-api/conversations?offset=0&limit=28&order=updated", "conversation list"),
                                         ("/backend-api/settings/user", "user settings")]):
        body = json.dumps({"items": [], "total": 0}).encode()
        db.flow(sid, "chatgpt", t0 + 2.6 + i * 0.3, "", [], vendor="openai", kind="app", event="app data",
                summary=summary, method="GET", scheme="https", host="chatgpt.com", port=443, path=path,
                http_version="HTTP/2", status=200, duration_ms=120, req_headers=hdr, req_wire_bytes=0,
                res_headers=json_res_headers(len(body)), res_content_type="application/json",
                res_wire_bytes=len(body), res_body=body)
    db.flow(sid, "chatgpt", t0 + 3, None, [], vendor="other", kind="passthrough", event="not read",
            summary="passed through unread: not an AI vendor's domain, so wiretell's certificate cannot sign for it",
            method="CONNECT", scheme="https", host="cdn.demo-analytics.net", port=443, path="")
    db.flow(sid, "chatgpt", t0 + 5, "version: 1.2027.001\nplatform: darwin-arm64\n", [], vendor="openai", kind="update",
            event="update check", summary="up to date", method="GET", scheme="https", host="persistent.oaistatic.com",
            port=443, path="/sidekick/public/appcast.xml", http_version="HTTP/2", status=200, duration_ms=95,
            req_headers=headers([["user-agent", "ChatGPT/1.2027.001 Sparkle/2.6"]]), req_wire_bytes=0,
            res_headers=json_res_headers(1800), res_content_type="application/xml", res_wire_bytes=1800,
            res_body=b"<rss><channel><item><title>1.2027.001</title></item></channel></rss>")
    db.flow(sid, "chatgpt", t0 + 7, None, [], vendor="openai", kind="tls_fail", event="certificate refused",
            summary="the app refused Wiretell's certificate", method="CONNECT", scheme="https",
            host="ws.chatgpt.com", port=443, path="", status=None,
            error="client closed the TLS handshake after Wiretell's certificate (pinned?)", req_wire_bytes=0)
    return sid


BRIDGE_TOOLS = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "bridge_tools.txt"), encoding="utf-8").read()


def tool_blocks(text):
    blocks = []
    for line in text.splitlines(keepends=True):
        if line.startswith("["):
            blocks.append([line[1:line.index("]")], line])
        elif blocks:
            blocks[-1][1] += line
    return blocks


def tool_json(text):
    lines = text.splitlines()
    name = lines[0][1:lines[0].index("]")]
    params = []
    for line in lines[1:]:
        if line.strip().startswith("params:"):
            params = [x.strip() for x in line.split(":", 1)[1].split(",") if x.strip()]
    return {"name": name, "description": lines[0][lines[0].index("]") + 2:],
            "inputSchema": {"type": "object", "properties": {x: {"type": "string"} for x in params}}}


def bridge_family(name):
    n = name.lower()
    if n.startswith("computer_"):
        return "computer control"
    if n.startswith("claude_browser__") or "browser" in n:
        return "browser"
    if n.startswith("device_") or n == "get_device_info":
        return "files and shell"
    if "artifact" in n:
        return "artifacts"
    if "memory" in n:
        return "project memory"
    return "other"


def bridge_families(names, folders):
    notes = [("files and shell", "device_bash", "device_bash runs a shell in a VM with your connected folders"),
             ("files and shell", "device_stage_files", "device_stage_files copies files to the cloud"),
             ("computer control", "screenshot", "screenshots"), ("computer control", "click", "clicks"),
             ("computer control", "type", "typing"), ("computer control", "clipboard", "clipboard"),
             ("browser", "javascript", "runs JavaScript in pages"),
             ("browser", "read_network_requests", "reads network responses")]
    parts = []
    for fam in ["files and shell", "computer control", "browser", "artifacts", "project memory", "other"]:
        members = [n for n in names if bridge_family(n) == fam]
        if not members:
            continue
        hit = [t for f, needle, t in notes if f == fam and any(needle in m.lower() for m in members)]
        parts.append(f"{fam} {len(members)}" + (f" ({', '.join(hit)})" if hit else ""))
    parts.append(f"connected folders: {folders}")
    return " \u00b7 ".join(parts)


def bridge_summary(names):
    long_names = {"files and shell": "files and shell on this Mac", "computer control": "screen, mouse and keyboard control",
                  "browser": "browser pane", "artifacts": "artifacts", "project memory": "project memory"}
    counts = {}
    for n in names:
        f = bridge_family(n)
        counts[f] = counts.get(f, 0) + 1
    order = ["files and shell", "artifacts", "computer control", "browser", "project memory"]
    fams = ", ".join(f"{counts[f]} {long_names[f]}" for f in order if f in counts)
    return f"offers {len(names)} tools on this Mac to the cloud: {fams} \u00b7 device demo-mac"


def claude_desktop(db, t0):
    sid = db.session(app_id="claude-desktop", app="Claude", mode="open", command="/Applications/Claude.app",
                     project=PROJECT, pid=42230, proxy_port=53266, started_at=t0)
    org = str(uuid.UUID(int=rng.getrandbits(128)))
    conv = str(uuid.UUID(int=rng.getrandbits(128)))
    device = str(uuid.UUID(int=rng.getrandbits(128)))
    bridge_path = f"/devices/{device}_{uuid.UUID(int=rng.getrandbits(128))}/bridge"
    token = "sk-ant-oat01-" + rand_chars(95, string.ascii_letters + string.digits + "_-")
    hdr = headers([["host", "claude.ai"], ["user-agent", "Claude/20.9903.1 (Macintosh; arm64) Electron"],
                   ["cookie", "sessionKey=sk-ant-sid01-\u2026Zr8w"], ["content-type", "application/json"]])

    pending = []

    def row(off, kind, event, method, host, path, status=200, body=None, res=2, summary=None, view=None,
            findings=(), vendor="anthropic", ctype="application/json", scheme="https", http="HTTP/2"):
        raw = body.encode() if isinstance(body, str) else body
        pending.append((t0 + off, view, list(findings), dict(vendor=vendor, kind=kind, event=event,
                summary=summary or event, method=method, scheme=scheme, host=host, port=443, path=path,
                http_version=http, status=status, duration_ms=None if method == "WS" else rng.uniform(40, 260),
                req_headers=None if method == "WS" else hdr, req_content_type=ctype if raw else None,
                req_wire_bytes=len(raw) if raw else 0, req_body=raw,
                res_headers=None if method == "WS" else json_res_headers(res), res_content_type=None if method == "WS" else "application/json",
                res_wire_bytes=None if method == "WS" else res, res_body=None)))

    api = f"/api/organizations/{org}"
    gets = [
        (0.8, "app", "web app page", "claude.ai", "/", 304, 0),
        (0.8, "app", "connectivity check", "assets-proxy.anthropic.com", "/claude-ai/v2/ping.txt", 200, 1),
        (1.0, "app", "conversation list", "claude.ai", f"{api}/chat_conversations_v2?limit=30&offset=0&archived=false", 200, 5530),
        (1.1, "app", "app lists", "claude.ai", f"{api}/projects?limit=200&starred=true", 200, 469),
        (1.2, "app", "bootstrap", "claude.ai", f"/edge-api/bootstrap/{org}/app_start?statsig_hashing_algorithm=djb2&growthbook_format=sdk", 200, 41200),
        (1.7, "app", "organization", "claude.ai", api, 200, 1344),
        (1.7, "app", "Cowork sessions list", "claude.ai", "/v1/code/channels?scope=joined&include_members=true&limit=200", 200, 42),
        (1.9, "app", "artifacts", "claude.ai", f"/api/frame/folders?org={org}&counts=1", 200, 141),
        (1.9, "app", "cloud environments list", "claude.ai", f"/v1/environment_providers/private/organizations/{org}/environments?limit=1000", 200, 663),
        (2.0, "app", "network check (Cloudflare trace)", "claude.ai", "/cdn-cgi/trace", 200, 303),
        (2.1, "app", "waits for cloud sessions that use this Mac", "claude.ai", f"/v1/code/sessions/watch?device_id={device}&asks=tools%2Cnothing%2Cmcp", 200, 2),
        (3.2, "app", "remote devices", "claude.ai", f"{api}/cowork/remote_devices", 200, 503),
        (4.4, "app", "client health check", "claude.ai", "/edge-api/client-health/check?platform=web&locale=en-US", 200, 2),
        (0.8, "config", "GrowthBook features", "claude.ai", "/api/desktop/features", 200, 49043),
        (1.3, "config", "account and plan", "claude.ai", "/api/account", 200, 5307),
        (1.7, "config", "plugins and skills", "claude.ai", f"{api}/marketplaces/list-default-marketplaces", 200, 759),
        (1.7, "config", "settings", "claude.ai", f"/api/claude_code/organizations/{org}/user_settings", 200, 1104),
        (1.7, "config", "connector list", "claude.ai", f"{api}/mcp/remote_servers_with_connection", 200, 2),
        (1.7, "config", "in-app announcements", "claude.ai", f"{api}/experiences/claude_web?locale=en-US", 200, 6742),
        (8.7, "config", "model picker", "claude.ai", f"{api}/model_selector/chat", 200, 1859),
        (1.7, "mcp", "connector bootstrap", "claude.ai", f"{api}/mcp/v2/bootstrap", 200, 8725),
    ]
    repeats = {"conversation list": 3, "app lists": 3, "bootstrap": 6, "organization": 6, "Cowork sessions list": 7,
               "artifacts": 7, "waits for cloud sessions that use this Mac": 4, "remote devices": 2,
               "GrowthBook features": 4, "account and plan": 5, "plugins and skills": 8, "settings": 2}
    for off, kind, event, host, path, status, res in gets:
        for k in range(repeats.get(event, 1)):
            row(off + k * 0.05, kind, event, "GET", host, path, status=status, res=res)
    for k in range(10):
        row(3.9 + k * 0.03, "app", "static asset", "GET", "assets-proxy.anthropic.com",
            f"/claude-ai/v2/assets/v1/{rand_chars(9, string.hexdigits.lower())}-{rand_chars(8)}.js", res=9297)
    for off in (1.0, 8.0):
        row(off, "app", "conversation", "POST", "claude.ai",
            "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/GetNewConversationDefaults", res=90)
    consent = json.dumps({"consent_types": ["model_training"], "platform": "desktop"})
    row(1.7, "config", "training-consent check", "POST", "claude.ai", "/v1/privacy-consents/check", body=consent,
        res=346, summary=f"training-consent check \u00b7 JSON {len(consent)} B", view=f"consent_types[0]: model_training\nplatform: desktop\n")

    row(1.7, "telemetry", "Sift script", "GET", "s-cdn.anthropic.com", "/js/s-122.js", status=304, res=0, vendor="sift")
    account = str(uuid.UUID(int=rng.getrandbits(128)))
    ssid = str(uuid.UUID(int=rng.getrandbits(128)))
    known = [("ui", "account id", account), ("uu", "__ssid cookie", ssid), ("S", "md5 of the session id", rand_chars(32, "0123456789abcdef")),
             ("t", "page title", "Claude"), ("u", "page URL", "https://claude.ai/"), ("cf", "canvas fingerprint", rand_chars(40)),
             ("fad", "audio fingerprint", "124.04347" + rand_chars(8, string.digits)), ("fvch", "WebGL fingerprint", rand_chars(40)),
             ("inc", "incognito mode", "true"), ("ab", "ad blocker", "false"), ("wd", "webdriver", "false"),
             ("ua", "user agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/20.9903.1"),
             ("bk", "beacon key", rand_chars(10, "0123456789abcdef")), ("v", "script version", "122")]
    other = [("r", rand_chars(9, string.digits)), ("cs", "UTF-8"), ("h", "claude.ai"), ("l", "en-US"), ("nm", "2"),
             ("np", "5"), ("sh", "982"), ("sw", "1512"), ("cd", "30"), ("p", "MacIntel"), ("to", "-60"), ("d", "60"),
             ("ce", "true"), ("tp", "0"), ("ol", "true"), ("pr", "Gecko"), ("ps", "20030107"), ("vd", "Google Inc."), ("hc", "14")]
    while len(known) + len(other) < 78:
        other.append((rand_chars(2, string.ascii_lowercase) + str(len(other)), rand_chars(rng.randint(1, 12))))
    v = View()
    v.add(f"Sift fraud beacon: {len(known) + len(other)} fields in the URL\n\n\u2500\u2500 known fields \u2500\u2500\n")
    for key, label, value in known:
        v.add(f"{key} ({label}): ")
        s, e = v.add(value)
        if key == "ui":
            v.mark(s, e, kind="identifier", severity=2, rule="sift-account-id", label="account id sent to Sift",
                   detail="fraud fingerprint beacon to s-cdn.anthropic.com")
        v.add("\n")
    v.add("\n\u2500\u2500 other fingerprint fields \u2500\u2500\n")
    for key, value in other:
        v.add(f"{key}: {value}\n")
    q = "&".join(f"{k}={urllib.parse.quote(val, safe='')}" for k, _, val in known[-2:] + known[:-2]) + "&" + \
        "&".join(f"{k}={urllib.parse.quote(val, safe='')}" for k, val in other)
    row(2.0, "telemetry", "Sift fraud beacon", "GET", "s-cdn.anthropic.com", f"/images/{rand_chars(6, string.digits)}.gif?{q}",
        res=43, vendor="sift", view=v.text(), findings=v.findings,
        summary=f"Sift fraud beacon \u00b7 account id \u00b7 title \"Claude\" \u00b7 {len(known) + len(other)} fields")

    for off, n in ((1.9, 38), (6.0, 40), (9.1, 38), (11.3, 40)):
        row(off, "telemetry", "app presence report", "POST", "claude.ai",
            "/claudeai-rpc/anthropic.claudeai_presence.api.v1alpha.AppPresenceService/ReportAppPresence",
            body="$" + rand_chars(n - 1), ctype="application/connect+proto", summary=f"app presence report \u00b7 text {n} B")
    for off, ms in ((4.4, 3007), (93.1, 88412)):
        tb = json.dumps({"ms": ms, "date": "2027-01-01", "timezone": "UTC"})
        row(off, "telemetry", "time spent in the app", "POST", "claude.ai", f"{api}/reflections/time_spent", body=tb,
            res=137, summary=f"time spent in the app \u00b7 JSON {len(tb)} B", view=f"ms: {ms}\ndate: 2027-01-01\ntimezone: UTC\n")
    sentry = ("\u2500\u2500 envelope header \u2500\u2500\nsdk.name: sentry.javascript.electron\nsdk.version: 7.12.0\n\n"
              "\u2500\u2500 session \u2500\u2500\ninit: true\nstatus: exited\nerrors: 0\n"
              f"did: {uuid.UUID(int=rng.getrandbits(128))}\nduration: 92.96\nattrs.release: Claude@20.9903.1\n"
              "attrs.environment: production\n")
    row(93.3, "telemetry", "Sentry errors via claude.ai", "POST", "claude.ai",
        f"/api/landfill/desktop/v1?sentry_version=7&sentry_key={rand_chars(32, '0123456789abcdef')}&sentry_client=sentry.javascript.electron%2F7.12.0",
        body=sentry, res=2, vendor="sentry", ctype="application/x-sentry-envelope", view=sentry,
        summary="Sentry errors via claude.ai \u00b7 session")

    v = View()
    v.add("registers this Mac as a remote device for Cowork\ndisplay_name: ")
    s, e = v.add(HOSTNAME)
    v.mark(s, e, kind="identifier", severity=1, rule="computer-name", label="computer name", detail="appears once")
    v.add(f"\nplatform: darwin\nmachine_id: {rand_chars(44)}\npublic_key: {rand_chars(88)}\nis_hardware_backed: true\n")
    row(1.8, "app", "remote device registration", "POST", "claude.ai", f"{api}/cowork/remote_devices", status=201,
        body=json.dumps({"display_name": HOSTNAME, "platform": "darwin"}), res=612, view=v.text(), findings=v.findings,
        summary="registers this Mac as a remote device \u00b7 sends device name, platform, machine id, public key")

    blocks = tool_blocks(BRIDGE_TOOLS)
    full = [n for n, _ in blocks]
    small = [n for n in full if bridge_family(n) != "computer control"]
    for off in (2.0, 2.4, 3.0, 7.0):
        row(off - 0.2, "app", "remote device bridge", "GET", "bridge.claudeusercontent.com", bridge_path, status=101, res=0)
    for off, names in ((2.0, small), (2.4, small), (3.0, full), (7.0, full)):
        v = View()
        v.add("Claude desktop connects this Mac to the cloud as a remote device\ntype: connect\noauth_token: ")
        v.add(token)
        v.add(f"\ndevice_name: demo-mac\nrtb_protocol_version: 4\nrtb_instance: {rand_chars(16, '0123456789abcdef')}\n"
              f"rtb_dedupe_window_ms: 120000\nrtb_mcp_tasks: true\nhb_capable: true\ncancel_capable: true\n"
              f"client_type: desktop\ndevice_id: {device}\n\n")
        start, _ = v.add(f"\u2500\u2500 tools offered to the cloud ({len(names)}) \u2500\u2500\n")
        _, end = v.add("".join(text for n, text in blocks if n in names))
        v.mark_sub(token, kind="signin", severity=0, rule="anthropic-oauth-token", label="signs in to its own service",
                   detail="Anthropic OAuth token \u2192 bridge.claudeusercontent.com")
        v.mark(start, end - 1, kind="capability", severity=2, rule="device-tools-offered",
               label=f"offers {len(names)} tools on this Mac to the cloud", detail=bridge_families(names, 0))
        body = json.dumps({"type": "connect", "oauth_token": token, "device_name": "demo-mac", "device_id": device,
                           "tools": [tool_json(text) for n, text in blocks if n in names]})
        row(off, "app", "offers this Mac's tools to the cloud", "WS", "bridge.claudeusercontent.com", bridge_path,
            status=None, body=body, view=v.text(), findings=v.findings, summary=bridge_summary(names),
            scheme="wss", http="websocket")
    handshake = ('answers the cloud\'s MCP handshake: this Mac acts as MCP server "cowork-device-dispatch"\n'
                 "result.protocolVersion: 2024-11-05\nresult.capabilities.tools.listChanged: true\n"
                 "result.serverInfo.name: cowork-device-dispatch\nresult.serverInfo.version: 1.0.0\njsonrpc: 2.0\n")
    for off in (3.1, 7.1):
        row(off, "app", "MCP handshake answer", "WS", "bridge.claudeusercontent.com", bridge_path, status=None,
            body=json.dumps({"jsonrpc": "2.0", "id": "__synthetic_init__", "result": {"protocolVersion": "2024-11-05",
                             "serverInfo": {"name": "cowork-device-dispatch", "version": "1.0.0"}}}),
            view=handshake, summary="MCP handshake answer \u00b7 server cowork-device-dispatch", scheme="wss", http="websocket")
    for off in (3.3, 7.3, 17.3, 27.3, 37.3, 47.3, 57.3, 67.3, 77.3, 87.3):
        row(off, "app", "bridge heartbeat", "WS", "bridge.claudeusercontent.com", bridge_path, status=None,
            body='{"type":"hb"}', view="type: hb\n", summary="bridge heartbeat", scheme="wss", http="websocket")

    v = View()
    v.add("prompt:\nSummarize the architecture notes and suggest where the export job should live.\n")
    v.add("attachments[0].file_name: architecture.md\nattachments[0].extracted_content:\n")
    s, e = v.add(ARCH_MD)
    file_finding(v, s, e, "docs/architecture.md", "9 of 9 lines")
    body = {"prompt": "Summarize the architecture notes", "attachments": [{"file_name": "architecture.md",
                                                                          "extracted_content": ARCH_MD}]}
    raw, wire = body_fields(body, None)
    pending.append((t0 + 60, v.text(), v.findings, dict(
        vendor="anthropic", kind="model", event="completion",
        summary="claude-sonnet-4-5 \u00b7 1 message \u00b7 1 attachment", method="POST", scheme="https",
        host="claude.ai", port=443, path=f"{api}/chat_conversations/{conv}/completion",
        http_version="HTTP/2", status=200, duration_ms=8400, req_headers=hdr, req_content_type="application/json",
        req_wire_bytes=wire, req_body=raw, res_headers=json_res_headers(1400, "text/event-stream"),
        res_content_type="text/event-stream", res_wire_bytes=1400,
        res_body=sse("The export job fits best next to the invoice module."))))
    for ts, view, findings, fields in sorted(pending, key=lambda x: x[0]):
        db.flow(sid, "claude-desktop", ts, view, findings, **fields)
    return sid


def gemini(db, t0):
    sid = db.session(app_id="gemini-desktop", app="Gemini", mode="open", command="/Applications/Gemini.app",
                     project=None, pid=42391, proxy_port=53302, started_at=t0)
    t = t0 + 40
    v = View()
    v.add("f.req[0][0]:\nExplain half-even rounding with an example in EUR.\n")
    v.add("f.req[0][4]: ")
    s, e = v.add(HOSTNAME)
    v.mark(s, e, kind="identifier", severity=1, rule="computer-name", label="Computer name", detail=HOSTNAME)
    v.add("\n")
    raw = ("f.req=" + json.dumps([[None, "Explain half-even rounding with an example in EUR."]])).encode()
    db.flow(sid, "gemini-desktop", t, v.text(), v.findings, vendor="google", kind="model", event="StreamGenerate",
            summary="1 prompt", method="POST", scheme="https", host="gemini.google.com", port=443,
            path="/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate", http_version="HTTP/2",
            status=200, duration_ms=5200, req_headers=headers([["content-type", "application/x-www-form-urlencoded;charset=UTF-8"]]),
            req_content_type="application/x-www-form-urlencoded;charset=UTF-8", req_wire_bytes=len(raw), req_body=raw,
            res_headers=json_res_headers(2200, "application/json+protobuf"), res_content_type="application/json+protobuf",
            res_wire_bytes=2200, res_body=b")]}'\n[[\"wrb.fr\",null,\"[...]\"]]")
    tt = t0 + 2
    while tt < t0 + 14 * 60:
        v = View()
        n = rng.randint(6, 18)
        for i in range(n):
            v.add(f"log_event[{i}].event_code: {rng.choice(['APP_OPEN', 'SIDEBAR_SHOWN', 'PROMPT_SUBMIT', 'RESPONSE_SHOWN', 'IDLE'])}\n")
        raw, wire = body_fields(bytes(rng.getrandbits(8) for _ in range(300 + n * 40)), None)
        db.flow(sid, "gemini-desktop", tt, v.text(), [], vendor="google", kind="telemetry", event="clearcut log",
                summary=f"{n} events", method="POST", scheme="https", host="play.googleapis.com", port=443,
                path="/log?format=json&hasfast=true", http_version="HTTP/2", status=200,
                duration_ms=rng.uniform(80, 260), req_headers=headers([["content-type", "application/x-protobuf"]]),
                req_content_type="application/x-protobuf", req_wire_bytes=wire, req_body=raw,
                res_headers=json_res_headers(40), res_content_type="application/json", res_wire_bytes=40,
                res_body=b'{"next_request_wait_millis":"30000"}')
        tt += rng.uniform(30, 75)
    return sid


def cursor(db, t0):
    sid = db.session(app_id="cursor", app="Cursor", mode="open", command="/Applications/Cursor.app",
                     project=None, pid=None, proxy_port=53207, started_at=t0, ended_at=t0 + 240, exit_code=0)
    for i, host in enumerate(["api2.cursor.sh", "api3.cursor.sh", "marketplace.cursorapi.com"]):
        db.flow(sid, "cursor", t0 + 2 + i * 7, None, [], vendor="other", kind="passthrough", event="not read",
                summary="passed through unread: wiretell's certificate is not trusted yet", method="CONNECT",
                scheme="https", host=host, port=443, path="")
    return sid


SCAN_ITEMS = [
    ("claude-desktop", "Claude.app", 0, "beacon", "Sift fraud beacon with your account id",
     "6 of 6 carried your account UUID; 0 a chat title; each also carries ~75 device fingerprint fields",
     6, -0.9, -0.02, "Sift Science (s-cdn.anthropic.com)", 2, 1, "~/Library/Application Support/Claude/Cache/Cache_Data"),
    ("claude-desktop", "Claude.app", 0, "flag", "Device check (Umber Finch)",
     "flag 4002574122 off in 1,092 cached flags, no umber-finch files, no [umber-finch] log lines, no device_check_token",
     None, None, None, None, 0, 0, "~/Library/Application Support/Claude/fcache"),
    ("claude-desktop", "Claude.app", 0, "flag", "Remote device bridge offered this Mac's file tools to claude.ai",
     "connected 23 times; 79 tools incl. device_list_dir, device_stage_files, device_commit_files, device_request_folder_access",
     23, -38, -0.02, "Anthropic (claude.ai)", 1, 1, "~/Library/Logs/Claude/main.log"),
    ("chatgpt", "ChatGPT.app (Codex)", 0, "flag",
     "Code-diff upload switch was on in the app's cached flags (Statsig gate 586515394)",
     'cached {first}, rule "disabled"; while on, turn diffs of your repos can go out as analytics events (issue #71902)',
     None, -48.3, -48.3, "OpenAI (chatgpt.com/backend-api/wham/analytics-events)", 2, 1,
     "~/Library/Application Support/Codex/Default/Local Storage/leveldb"),
    ("chatgpt", "ChatGPT.app (Codex)", 0, "diff", "Code diffs staged or sent for upload",
     "no ~/.codex/turn-diff-snapshots, no codex_turn_diff_event in the app logs",
     None, None, None, None, 0, 0, None),
    ("gemini-desktop", "Gemini.app", 0, "flag", "Registered this Mac with Google as a remote-control device",
     "2,140 registrations; the Gemini backend can ask the Mac to run its bundled tools (ExecuteRemoteTools)",
     2140, -11.4, -0.03, "Google (robinfrontend-pa.googleapis.com)", 1, 1,
     "~/Library/Caches/com.google.GeminiMacOS/Logs/diagnostic20261221-101512-5C1E.log; "
     "~/Library/Caches/com.google.GeminiMacOS/Logs/diagnostic20261230-091204-A7F2.log; +2 more"),
    ("gemini-desktop", "Gemini.app", 0, "telemetry", "Usage logging to Google (Clearcut)",
     "14 Clearcut lines in its log, 12 of them failed uploads; 21 performance reports kept on disk",
     14, -6.2, -0.4, "Google (play.googleapis.com/log)", 1, 1,
     "~/Library/Caches/com.google.GeminiMacOS/Logs/diagnostic20261230-091204-A7F2.log"),
    ("claude-code", "Claude Code", 1, "model", "Prompts, code and files sent to the model (what you asked for)",
     "14 sessions + 38 subagent transcripts, 6,412 model requests, 5,980 tool results (21.4 MB of text); 410 MB of transcripts",
     6412, -29.5, -0.01, "Anthropic (api.anthropic.com)", 0, 1, "~/.claude/projects"),
    ("claude-code", "Claude Code", 0, "secret", "7 strings that look like keys went to Anthropic inside what Claude Code read",
     "Token in refresh_token \u00d72, OpenAI API key \u00d72, Stripe secret key, Connection string with password, 1 more kind; "
     "in 6 tool results across 4 transcripts",
     7, None, None, "Anthropic (api.anthropic.com)", 3, 1,
     "~/.claude/projects/-Users-demo-demo-project/0b7c9e2a-4d1f-4e8a-9c3b-5a6d7e8f9012.jsonl; "
     "~/.claude/projects/-Users-demo-demo-project/5e2f8a61-93c4-4b7d-8e10-2c4a6b8d0f13.jsonl; +2 more"),
    ("claude-code", "Claude Code", 0, "file", "Read 2 secret-looking files and sent the contents to Anthropic",
     ".env \u00d72; 3 reads", 2, None, None, "Anthropic (api.anthropic.com)", 2, 1, "~/.claude/projects"),
    ("claude-code", "Claude Code", 0, "setting", "Analytics: on (default)",
     "usage events go to Anthropic; DISABLE_TELEMETRY=1 in the env block of ~/.claude/settings.json turns them off",
     None, None, None, "Anthropic (api.anthropic.com/api/event_logging)", 1, 1, "~/.claude/settings.json"),
    ("codex", "codex CLI", 0, "telemetry", "9 analytics posts to OpenAI logged by codex",
     "POST chatgpt.com/backend-api/codex/analytics-events/events; the log keeps recent days only "
     "(codex CLI and the ChatGPT app's codex engine share it)",
     9, -0.3, -0.05, "OpenAI (chatgpt.com)", 1, 1, "~/.codex/logs_2.sqlite"),
    ("codex", "codex CLI", 0, "setting", "Analytics: on (default)",
     "thread, turn, command and file-change events go to OpenAI; [analytics] enabled = false in ~/.codex/config.toml "
     "turns them off for the CLI",
     None, None, None, "OpenAI (chatgpt.com)", 1, 1, "~/.codex/config.toml"),
    ("gemini-cli", "gemini CLI", 0, "model", "Conversations with the model", "no saved chats, last 7 days",
     None, None, None, None, 0, 0, "~/.gemini/tmp"),
    ("gemini-cli", "gemini CLI", 0, "setting", "Usage statistics: on (default)",
     'events carry an installation id, CPU, RAM, GPU and MCP server names; "usageStatisticsEnabled": false in '
     '~/.gemini/settings.json turns them off',
     None, None, None, "Google (play.googleapis.com/log)", 1, 1, "~/.gemini/settings.json"),
]


def add_scan(conn, started):
    cur = conn.execute("INSERT INTO scans (started_at, ended_at, version) VALUES (?, ?, ?)", (started, started + 3.4, "0.1.0"))
    sid = cur.lastrowid
    for (app_id, app, asked, kind, title, detail, count, first, last, receiver, sev, found, evidence) in SCAN_ITEMS:
        if detail and "{first}" in detail:
            t = time.localtime(started + first * 86400)
            detail = detail.replace("{first}", f"{t.tm_mday} {time.strftime('%b %Y', t)}")
        conn.execute(
            "INSERT INTO scan_items (scan_id, app_id, app, asked, kind, title, detail, count, first_seen, last_seen, "
            "receiver, severity, found, evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, app_id, app, asked, kind, title, detail, count,
             None if first is None else started + first * 86400, None if last is None else started + last * 86400,
             receiver, sev, found, evidence))


def finish(conn, path):
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.close()
    for suffix in ("-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo.db"))
    ap.add_argument("--now", type=float, default=time.time())
    ap.add_argument("--firstrun", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "firstrun.db"))
    a = ap.parse_args()
    now = a.now
    db = DB(a.out)
    claude_code(db, now - 27 * 3600)
    start = now - 52 * 60
    claude_code(db, start)
    codex(db, start + 19 * 60)
    chatgpt(db, start + 29 * 60)
    claude_desktop(db, start + 31 * 60)
    gemini(db, start + 37 * 60)
    cursor(db, start + 60)
    add_scan(db.conn, now - 6 * 60)
    db.conn.commit()
    flows = db.conn.execute("SELECT count(*), sum(length(view)) FROM flows").fetchone()
    findings = db.conn.execute("SELECT count(*) FROM findings").fetchone()[0]
    bad = 0
    for view, start_b, end_b, label in db.conn.execute(
            "SELECT f.view, x.start, x.end, x.label FROM findings x JOIN flows f ON f.id = x.flow_id"):
        data = view.encode("utf-8")
        try:
            data[start_b:end_b].decode("utf-8")
        except UnicodeDecodeError:
            bad += 1
    finish(db.conn, a.out)
    print(f"{a.out}: {flows[0]} flows, {findings} findings, {flows[1] / 1e6:.1f} MB of views, {bad} bad offsets")
    fr = DB(a.firstrun)
    add_scan(fr.conn, now - 2 * 60)
    fr.conn.commit()
    items = fr.conn.execute("SELECT count(*) FROM scan_items").fetchone()[0]
    finish(fr.conn, a.firstrun)
    print(f"{a.firstrun}: 1 scan, {items} items, no flows")


if __name__ == "__main__":
    main()

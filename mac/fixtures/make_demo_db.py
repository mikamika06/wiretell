#!/usr/bin/env python3
import argparse
import gzip
import json
import os
import random
import sqlite3
import string
import time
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
    view.mark_sub(value, base, kind="secret", severity=3, rule=rule, label=label, detail=mask(value))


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


def claude_desktop(db, t0):
    sid = db.session(app_id="claude-desktop", app="Claude", mode="open", command="/Applications/Claude.app",
                     project=PROJECT, pid=42230, proxy_port=53266, started_at=t0)
    org = str(uuid.UUID(int=rng.getrandbits(128)))
    conv = str(uuid.UUID(int=rng.getrandbits(128)))
    hdr = headers([["host", "claude.ai"], ["user-agent", "Claude/19.9903.1 (Macintosh; arm64) Electron"],
                   ["cookie", "sessionKey=sk-ant-sid01-\u2026Zr8w"], ["content-type", "application/json"]])
    t = t0 + 60
    v = View()
    v.add("prompt:\nSummarize the architecture notes and suggest where the export job should live.\n")
    v.add("attachments[0].file_name: architecture.md\nattachments[0].extracted_content:\n")
    s, e = v.add(ARCH_MD)
    file_finding(v, s, e, "docs/architecture.md", "9 of 9 lines")
    body = {"prompt": "Summarize the architecture notes", "attachments": [{"file_name": "architecture.md",
                                                                          "extracted_content": ARCH_MD}]}
    raw, wire = body_fields(body, None)
    db.flow(sid, "claude-desktop", t, v.text(), v.findings, vendor="anthropic", kind="model", event="completion",
            summary="claude-sonnet-4-5 \u00b7 1 message \u00b7 1 attachment", method="POST", scheme="https",
            host="claude.ai", port=443, path=f"/api/organizations/{org}/chat_conversations/{conv}/completion",
            http_version="HTTP/2", status=200, duration_ms=8400, req_headers=hdr, req_content_type="application/json",
            req_wire_bytes=wire, req_body=raw, res_headers=json_res_headers(1400, "text/event-stream"),
            res_content_type="text/event-stream", res_wire_bytes=1400,
            res_body=sse("The export job fits best next to the invoice module."))
    tt = t0 + 3
    while tt < t0 + 20 * 60:
        v = View()
        v.add("events[0].event_name: desktop_window_focus\nevents[0].app_version: 19.9903.1\n")
        v.add("events[1].event_name: conversation_view\n")
        raw, wire = body_fields({"events": [{"event_name": "desktop_window_focus"}]}, "gzip")
        db.flow(sid, "claude-desktop", tt, v.text(), [], vendor="anthropic", kind="telemetry",
                event="event_logging desktop_window_focus", summary="2 events", method="POST", scheme="https",
                host="claude.ai", port=443, path="/api/event_logging/batch", http_version="HTTP/2", status=200,
                duration_ms=rng.uniform(60, 220), req_headers=hdr, req_content_type="application/json",
                req_encoding="gzip", req_wire_bytes=wire, req_body=raw, res_headers=json_res_headers(2),
                res_content_type="application/json", res_wire_bytes=2, res_body=b"{}")
        if rng.random() < 0.5:
            v = View()
            v.add("events[0].eventName: statsig::diagnostics\nevents[0].metadata.context: initialize\n"
                  "user.customIDs.stableID: ")
            v.add(str(uuid.UUID(int=rng.getrandbits(128))) + "\n")
            raw, wire = body_fields({"events": [{"eventName": "statsig::diagnostics"}]}, "gzip")
            db.flow(sid, "claude-desktop", tt + 1.3, v.text(), [], vendor="anthropic", kind="telemetry",
                    event="statsig diagnostics", summary="1 event", method="POST", scheme="https",
                    host="statsig.anthropic.com", port=443, path="/v1/rgstr", http_version="HTTP/2", status=202,
                    duration_ms=rng.uniform(60, 220), req_headers=headers([["content-type", "application/json"]]),
                    req_content_type="application/json", req_encoding="gzip", req_wire_bytes=wire, req_body=raw,
                    res_headers=json_res_headers(16), res_content_type="application/json", res_wire_bytes=16,
                    res_body=b'{"success":true}')
        tt += rng.uniform(50, 100)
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo.db"))
    ap.add_argument("--now", type=float, default=time.time())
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
    db.conn.execute("PRAGMA journal_mode=DELETE")
    db.conn.close()
    for suffix in ("-wal", "-shm"):
        if os.path.exists(a.out + suffix):
            os.remove(a.out + suffix)
    print(f"{a.out}: {flows[0]} flows, {findings} findings, {flows[1] / 1e6:.1f} MB of views, {bad} bad offsets")


if __name__ == "__main__":
    main()

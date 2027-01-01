# wiretell

See what the AI apps on your computer send: which server, how much, and what is in each request.

<img src="docs/panel.png" width="380" alt="wiretell menu-bar panel: Claude Code telemetry, Claude.app Sift beacon with the account id, remote device bridge">

## Did your AI apps send anything you didn't ask for?

    wiretell scan

This reads only files that are already on your disk: app caches, logs and local session files. It installs no certificate, starts no proxy and opens no network connection. It answers yes or no for each app, in a few seconds.

On my Mac on 1 January 2027 (shortened):

```
wiretell scan · read-only, no network, no certificate · 4.0 s

Did your AI apps send anything you didn't ask for? Yes: 2 of 9 apps sent things you didn't ask for (Claude.app, codex CLI) · 51 keys inside what you asked for
6 apps can do more than you asked: Claude.app (offers 79 tools on this Mac to the cloud), ChatGPT.app (diff upload switch on in flags cached on 2 Sep 2026), Gemini.app (remote-control device, 0 tools · tries to log usage to Google · Drive, Calendar, Photos scopes), Claude Code (usage events from failed sends kept on disk · analytics on by default), gemini CLI (usage statistics on by default), opencode (adds Claude Code's skill list to prompts · adds ~/AGENTS.md to prompts)

Claude.app 20.12914.0
  ● Sift fraud beacon with your account id · 5 · 1 Jan 2027
    5 of 5 carried your account UUID; 0 a chat title; each also carries ~75 device fingerprint fields · to Sift Science (s-cdn.anthropic.com)
  ● The cloud asked for this Mac's device info 494 times (device name, connected folders, home folder names); it called no file, shell or computer tools · 27 Jul – 14 Dec 2026
  ◐ Remote device bridge offered this Mac's file tools to claude.ai · 51 · 27 Jul 2026 – 1 Jan 2027
    connected 51 times; 79 tools incl. device_list_dir, device_stage_files, device_commit_files, device_request_folder_access · to Anthropic (claude.ai)
ChatGPT.app (Codex) 26.1218.102019
  ◐ Code-diff upload switch was on in flags cached on 2 Sep 2026 (live value on 1 Jan 2027: off) · 2 Sep 2026
  checked, nothing found: Code diffs staged or sent for upload
Gemini.app 1.159.5.1849
  ◐ Registered this Mac as a remote-control device 3,906 times, with 0 tools and 0 folders · 22 Dec 2026 – 1 Jan 2027
  ◐ Usage logging to Google (Clearcut): 25 upload attempts, all failed · 23 Dec 2026 – 1 Jan 2027
Claude Code 2.1.358
  ● 29 keys went to Anthropic inside what you asked for
  ◐ 1,756 usage events for Anthropic in failed-send files on disk · 8 Dec – 26 Dec 2026
  ◐ Analytics: on (default)
  ○ Prompts, code and files sent to the model (what you asked for) · 180,872 · 6 Sep 2026 – 1 Jan 2027
codex CLI
  ● 12 analytics posts to OpenAI logged by codex · 1 Jan 2027
  ○ Analytics: on (default)
```

The model request is what you asked for. It carries your prompt and the files the agent read, because that is how these tools work. wiretell shows it in grey (○). What the app sends on its own, or what the cloud runs on your Mac, is red (●): analytics, telemetry, third-party hosts, device IDs, a tool the cloud called. What an app can do or has access to, with nothing seen sent, is amber (◐): tools it offers the cloud on your Mac, a remote-control registration, Google scopes, an analytics setting that is on, usage events that failed to send. Only red makes the answer a Yes. Keys inside what you asked for are red too, but they are counted on their own after the answer ("51 keys inside what you asked for") and never make it a Yes; strings that only look like keys are grey and not counted. Loading its settings and checking for updates stays plain.

## Why I made this

I use Claude Code for most of my work, and ChatGPT, Claude, Gemini and Codex all live on the same Mac. In the last week of December the Sift beacon thread and the ChatGPT Desktop one were both on the HN front page, and I realised I had no idea what any of these apps had sent from my machine. Most of the comments were guesses.

So I went through my own Mac. Claude's cache still had Sift beacons with my account id in them. ChatGPT's analytics carried my email and my IP. Some things were less scary than the threads made them sound: Claude's device bridge asked for basic info about my Mac a few hundred times and never touched a file. I wanted to see all of this in one place, with the actual content and not just host names, so I built wiretell.

## Watch it live

    wiretell run claude           # any CLI agent: claude, codex, gemini, opencode
    wiretell run --off claude     # the same with every documented analytics switch off: did it hold?
    wiretell open ChatGPT         # desktop apps: ChatGPT, Claude, Gemini
    wiretell undo                 # removes everything wiretell changed

When the agent exits you get one screen: requests you asked for (grey), requests you didn't (red) and who received them (Sift behind `s-cdn.anthropic.com`, Statsig and Datadog behind `chatgpt.com`), which files from your folder went out, lines that look like keys (masked), your identifiers, and with `--off`, whether anything was still sent after you turned analytics off. Measured on 1 January 2027: with `--off`, Claude Code, codex and gemini CLI sent no telemetry (gemini 0.42.0: 2 usage posts without it, 0 with it). `wiretell log`, `wiretell show <id>` and `wiretell report` show every request decoded, with the JSON, protobuf, gzip and zstd unpacked.

![wiretell window: a Sift beacon from Claude.app decoded into its 78 fields, with the account id marked](docs/window.png)

The menu-bar app shows the same thing: every request per app and session, what each one carried, and the raw request and response.

## The root certificate

To read HTTPS, wiretell has to sit between the app and the server. Two cases:

- **Terminal agents** (`wiretell run`): the certificate is given only to the process you start, through environment variables. Nothing is added to your system.
- **Desktop apps** (`wiretell open`): native apps only accept certificates from your Keychain, so `wiretell trust` adds one there, after your password. This certificate has X.509 name constraints: it can sign only for 12 AI-vendor hosts and their subdomains (claude.ai, api.anthropic.com, chatgpt.com, api.openai.com, gemini.google.com and seven more; `wiretell ca --system` prints the list), never for an IP address, and it expires after 14 days. It cannot sign a certificate for your bank, your mail or google.com. `wiretell ca --check` signs test certificates for listed and unlisted names and shows which ones your Mac accepts. Traffic to other hosts passes through untouched and unread. After 14 days `wiretell open` makes a new certificate and shows host names only until you run `wiretell trust` again.

The keys stay in `~/.wiretell/ca/`, readable only by you. `wiretell undo` removes the certificate and its trust, stops every capture and restores your proxy settings.

## What it can't see

- **Apps that pin their certificates.** They refuse wiretell's certificate. You see the server and the size, not the content. Today: ChatGPT Classic (32 pinned roots) and parts of Gemini.app.
- **Data the app encrypts itself before sending.** You see where it went and how many bytes, not what was inside.
- **What the company does with the data after it arrives.**

## wiretell sends nothing

No telemetry, no update check, no account. You can check this:

- `wiretell scan` under a sandbox that blocks all network access gives the same result: `sandbox-exec -p '(version 1)(allow default)(deny network*)' wiretell scan`.
- While a capture runs, `lsof -nP -i -a -c wiretell` shows only the local listener on 127.0.0.1 and the connections the captured app asked for.
- The code is small enough to read. Every listener binds 127.0.0.1, and the only outgoing connections are the ones the proxy in `crates/tattle/src/proxy.rs` forwards for the captured app.

## Apps

Tested on one Mac (macOS 27.2, arm64) on 1 January 2027. Same columns for every app. "Asked for" is the model request; "not asked for" is everything else.

| App | Version | How wiretell reads it | In the model request (asked for) | Not asked for, measured | Limits |
|---|---|---|---|---|---|
| ChatGPT | 26.825.32147 | `wiretell open ChatGPT`, no password | workspace path, HEAD commit, your AGENTS.md | in 75 s after launch, before typing: 45 requests, 2.1 MB, Statsig events with your email and public IP, Datadog logs, Sentry | the diff upload from openai/codex#71902 is in the app but its switch (gate 586515394) was off |
| ChatGPT Classic | 1.2026.118 | `wiretell open "ChatGPT Classic"`, admin password | not captured yet | not captured yet | pins 32 root certificates: hosts and sizes only |
| Claude | 20.12914.0 | `wiretell open Claude` after `wiretell trust` | not captured yet | at launch, before typing: a Sift fraud beacon with your account id and ~75 device fingerprint fields to `s-cdn.anthropic.com`; Sentry reports through `claude.ai/api/landfill`; and, in amber because nothing was called, it registers the Mac as a remote device and offers the cloud 77 tools on it (files, a shell in a VM, computer control, browser); no tool calls seen. A cache scan earlier the same day found 121 older beacons (31.05 to 14.12.2026), 40 with the account id and 45 with a chat title, before the app cleared its cache | the Umber Finch device check is not in this version |
| Gemini | 1.159.5.1849 | `wiretell open Gemini`, admin password | not captured yet | not captured yet | gRPC checks its own 21 roots: some hosts unreadable |
| claude (Claude Code) | 2.1.358 | `wiretell run claude` | git status, recent commits, your email, the files it read | event logging and feature-flag requests in every run, with account and device id | none found |
| codex | 0.150.0-alpha.12.2 | `wiretell run codex` | workspace path, HEAD commit, AGENTS.md, the files it read | 4 to 11 analytics posts per run (threads, turns, commands, file changes, no file content); none with `-c analytics.enabled=false` | none found |
| gemini | 0.42.0 | `wiretell run gemini` | a listing of your project folder, each prompt sent to two models | Clearcut events with CPU, RAM, GPU and MCP server names | none found |
| opencode | 2.5.1 | `wiretell run opencode` | your ~/AGENTS.md from outside the repo and the list of your Claude Code skills | a header with the id of the repo's first commit on every model request | none found |

## Install

    brew install --cask mikamika06/tap/wiretell    # the menu-bar app and the CLI (macOS 14+, arm64 and x86_64)
    brew install mikamika06/tap/wiretell           # CLI only (macOS, Linux)

Install one of the two, not both: they provide the same `wiretell` command. The app is not notarized yet. If macOS refuses to open it: `xattr -dr com.apple.quarantine /Applications/Wiretell.app`.

Without Homebrew: download the tarball for your system from Releases (macOS arm64 and x86_64, Linux x86_64 and aarch64) and check it against `SHA256SUMS`, or build from source with `cargo install --locked --git https://github.com/mikamika06/wiretell wiretell`. On Linux `wiretell run` and `wiretell scan` work; `wiretell open` is macOS only.

## Numbers

Measured on an M4 Max, 1 January 2027 (`packaging/MEASUREMENTS.md` has the method):

| | |
|---|---|
| CLI size | 13.4 MB (macOS arm64), 15.6 MB (Linux x86_64) |
| Menu-bar app | 1.7 MB native SwiftUI, 30.2 MB with the universal CLI inside; 13.6 MB download |
| App memory, idle | 17 MB footprint (86.6 MB RSS, most of it shared system frameworks), 0.08% of one core |
| Proxy memory | 11.7 MB idle, 22 MB under 500 parallel requests |
| Added latency | none measurable on a kept-alive connection (median −1.3 ms, noise) |
| `wiretell run` start-up | 8.5 ms |
| `wiretell scan`, 30 days | 3.9 s over 18.7 GB of Claude Code transcripts |

Large uploads raise memory: 20 uploads of 5 MB, 5 at a time, peaked at 150 MB.

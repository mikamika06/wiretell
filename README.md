# wiretell

See what the AI apps on your computer send: which server, how much, and what is in each request.

## Did your AI apps send anything you didn't ask for?

    wiretell scan

This reads only files that are already on your disk: app caches, logs and local session files. It installs no certificate, starts no proxy and opens no network connection. It answers yes or no for each app, in a few seconds.

SCAN_SAMPLE

The model request is what you asked for. It carries your prompt and the files the agent read, because that is how these tools work. wiretell shows it in grey. Everything else is red: analytics, telemetry, feature flags, third-party hosts, device IDs. Secrets are red wherever they appear.

OWNER: 3-4 sentences in your own words, true facts only (what you use every day, what you wanted to see, what you saw in your first week: measured numbers or nothing).

## Watch it live

    wiretell run claude           # any CLI agent: claude, codex, gemini, opencode
    wiretell open ChatGPT         # desktop apps: ChatGPT, Claude, Gemini
    wiretell undo                 # removes everything wiretell changed

When the agent exits you get one screen: requests you asked for (grey), requests you didn't (red), which files from your folder went out, lines that look like keys (masked), and your identifiers. `wiretell log`, `wiretell show <id>` and `wiretell report` show every request decoded, with the JSON, protobuf, gzip and zstd unpacked.

## The root certificate

To read HTTPS, wiretell has to sit between the app and the server. Two cases:

- **Terminal agents** (`wiretell run`): the certificate is given only to the process you start, through environment variables. Nothing is added to your system.
- **Desktop apps** (`wiretell open`): native apps only accept certificates from your Keychain, so `wiretell trust` adds one there, after your password. This certificate has an X.509 name constraint: it can sign only for the AI vendors' domains (anthropic.com, claude.ai, openai.com, chatgpt.com, google.com, googleapis.com and their analytics hosts; `wiretell ca --system` prints the list). It cannot sign a certificate for your bank. Traffic to other domains passes through untouched and unread.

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

VENDOR_TABLE

## Install

    brew install --cask wiretell     # the menu-bar app and the CLI (macOS, arm64 and x86_64)
    brew install wiretell            # CLI only

Linux (x86_64, arm64): download the tarball from Releases; `wiretell run` and `wiretell scan` work there, `wiretell open` is macOS only.

## Numbers

MEASUREMENTS

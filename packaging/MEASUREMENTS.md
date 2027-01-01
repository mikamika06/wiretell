# wiretell measurements

- Date: 2027-01-01 21:16
- Machine: Mac16,6, Apple M4 Max, 36 GB, macOS 27.2.1
- Code: wiretell 0.1.0, commit bd6abc4, release profile
- Reproduce: `packaging/build-macos.sh 0.1.0 && packaging/build-linux.sh 0.1.0 && packaging/measure.sh`
- Network numbers depend on the connection and on the endpoint at that moment; compare direct and proxied within one run only.

## Size

| What | Size (1 MB = 10^6 bytes) |
|---|---|
| CLI, macOS arm64 | 13.4 MB |
| CLI, macOS x86_64 | 15.0 MB |
| CLI, macOS universal | 28.5 MB |
| CLI, Linux x86_64 | 15.6 MB |
| CLI, Linux aarch64 | 13.5 MB |
| Wiretell.app, unpacked (universal, CLI inside) | 30.2 MB |
| Wiretell.app without the CLI | 1.7 MB |
| download: Wiretell-0.1.0-macos.zip | 13.6 MB |
| download: wiretell-0.1.0-linux-aarch64.tar.gz | 6.2 MB |
| download: wiretell-0.1.0-linux-x86_64.tar.gz | 6.6 MB |
| download: wiretell-0.1.0-macos-universal.tar.gz | 12.9 MB |

## Memory of `wiretell proxy`

Idle value is `ps -o rss` 5 s after start. Peaks are "maximum resident set size" from `/usr/bin/time -l`, one fresh proxy per row.

| Load | RSS |
|---|---|
| idle | 11.7 MB |
| peak: 400 latency requests, sequential | 18.3 MB |
| peak: 500 HTTPS GETs, 25 in parallel (500 ok, 1.4 s) | 22.4 MB (RSS right after: 22.3 MB) |
| peak: 20 uploads of 5.0 MB text, 5 in parallel (20 ok, 3.6 s, CPU 1.90 s) | 150.3 MB |
| peak: one 104 MB download | 30.0 MB |

macOS keeps freed large allocations in the proxy process, so the peak grows with each large request. One-off experiment on 2027-01-01 (local plain-HTTP upstream, 20 uploads of 5 MB one after another): 163 MB peak by default, 56 MB with `MallocLargeCache=0` in the proxy environment.

## Wiretell.app idle

Menu bar app, panel closed, reading the database left by the runs above.

| | value |
|---|---|
| RSS after 80 s | 86.6 MB |
| physical footprint (`footprint -p`) | 17 MB |
| CPU over 60 s idle | 0.08 % of one core |

## Added latency

`https://www.cloudflare.com/cdn-cgi/trace`, `/usr/bin/curl` `time_total`, milliseconds. Proxied means `curl -x http://127.0.0.1:PORT --cacert wiretell-ca.pem`.

New connection every time (200 direct and 200 proxied successful requests, interleaved, one curl process each). The client does a fresh handshake with wiretell on 127.0.0.1, while wiretell keeps its upstream connection pooled, so the proxied figure can be lower than direct: this row shows what a user feels, not the cost of the proxy hop. The keep-alive table isolates that cost.

| | direct | through wiretell | added |
|---|---|---|---|
| median | 72.6 | 32.4 | -40.2 |
| p95 | 158.7 | 108.3 | -50.3 |

Keep-alive (one curl process, first request dropped; 200 direct on 1 connection(s), 200 proxied on 1 connection(s)).

| | direct | through wiretell | added |
|---|---|---|---|
| median | 25.6 | 24.3 | -1.3 |
| p95 | 98.3 | 96.0 | -2.3 |

## Throughput

`https://fsn1-speed.hetzner.com/100MB.bin`, median of 3 runs each, alternating (Cloudflare 100 MB is tried first, then 50 MB, then a 105 MB file at Hetzner, whichever the endpoint accepts).

| | MB/s |
|---|---|
| direct | 1.9 |
| through wiretell | 2.3 |

The Hetzner link from this machine is the limit at that speed, so it says nothing about the proxy. An earlier run the same evening against Cloudflare (50 MB, before commit 181e72d): direct 31.4, through wiretell 33.9 MB/s.

wiretell CPU time (user + sys) per 104 MB download, including proxy start and stop: 0.76 s.

## Start-up

Wall time over 30 runs, milliseconds, CA already created.

| Command | median | p95 |
|---|---|---|
| `/usr/bin/true` | 2.0 | 2.5 |
| `wiretell --version` | 4.3 | 5.0 |
| `wiretell run --quiet /usr/bin/true` | 8.5 | 9.7 |

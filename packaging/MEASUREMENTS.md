# wiretell measurements

- Date: 2027-01-01 20:25
- Machine: Mac16,6, Apple M4 Max, 36 GB, macOS 27.2.1
- Code: wiretell 0.1.0, commit 6ec7a11 with uncommitted changes, release profile
- Reproduce: `packaging/build-macos.sh 0.1.0 && packaging/build-linux.sh 0.1.0 && packaging/measure.sh`
- Network numbers depend on the connection and on the endpoint at that moment; compare direct and proxied within one run only.

## Size

| What | Size (1 MB = 10^6 bytes) |
|---|---|
| CLI, macOS arm64 | 12.9 MB |
| CLI, macOS x86_64 | 14.3 MB |
| CLI, macOS universal | 27.3 MB |
| CLI, Linux x86_64 | 15.0 MB |
| CLI, Linux aarch64 | 13.0 MB |
| Wiretell.app (universal, unpacked) | 0.7 MB |
| download: wiretell-0.1.0-linux-aarch64.tar.gz | 5.9 MB |
| download: wiretell-0.1.0-linux-x86_64.tar.gz | 6.4 MB |
| download: wiretell-0.1.0-macos-universal.tar.gz | 12.3 MB |

## Memory of `wiretell proxy`

Idle value is `ps -o rss` 5 s after start. Peaks are "maximum resident set size" from `/usr/bin/time -l`, one fresh proxy per row.

| Load | RSS |
|---|---|
| idle | 11.5 MB |
| peak: 400 latency requests, sequential | 18.1 MB |
| peak: 500 HTTPS GETs, 25 in parallel (500 ok, 1.5 s) | 22.4 MB (RSS right after: 22.4 MB) |
| peak: 20 uploads of 5.0 MB text, 5 in parallel (20 ok, 4.2 s, CPU 1.41 s) | 182.7 MB |
| peak: one 50 MB download | 34.1 MB |

## Added latency

`https://www.cloudflare.com/cdn-cgi/trace`, `/usr/bin/curl` `time_total`, milliseconds. Proxied means `curl -x http://127.0.0.1:PORT --cacert wiretell-ca.pem`.

New connection every time (200 direct and 200 proxied successful requests, interleaved, one curl process each). The client does a fresh handshake with wiretell on 127.0.0.1, while wiretell keeps its upstream connection pooled, so the proxied figure can be lower than direct: this row shows what a user feels, not the cost of the proxy hop. The keep-alive table isolates that cost.

| | direct | through wiretell | added |
|---|---|---|---|
| median | 71.6 | 30.9 | -40.7 |
| p95 | 154.5 | 106.8 | -47.7 |

Keep-alive (one curl process, first request dropped; 200 direct on 1 connection(s), 200 proxied on 1 connection(s)).

| | direct | through wiretell | added |
|---|---|---|---|
| median | 24.0 | 24.7 | +0.7 |
| p95 | 93.7 | 95.6 | +2.0 |

## Throughput

`https://speed.cloudflare.com/__down?bytes=50000000`, median of 3 runs each, alternating (100 MB is tried first; 50 MB is used if the endpoint refuses it).

| | MB/s |
|---|---|
| direct | 27.5 |
| through wiretell | 27.2 |

wiretell CPU time (user + sys) per 50 MB download, including proxy start and stop: 0.29 s.

## Start-up

Wall time over 30 runs, milliseconds, CA already created.

| Command | median | p95 |
|---|---|---|
| `/usr/bin/true` | 1.8 | 2.1 |
| `wiretell --version` | 3.9 | 4.3 |
| `wiretell run --quiet /usr/bin/true` | 7.7 | 9.6 |

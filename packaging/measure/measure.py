import atexit
import concurrent.futures as cf
import datetime
import os
import pathlib
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

repo = pathlib.Path(sys.argv[1])
out_md = pathlib.Path(sys.argv[2])
home = pathlib.Path(os.environ["WIRETELL_HOME"])
version = re.search(r'^version *= *"([^"]+)"', (repo / "crates/tattle/Cargo.toml").read_text(), re.M).group(1)
built = repo / "target/universal/release/wiretell"
if not built.exists():
    sys.exit("run packaging/build-macos.sh first")

LATENCY_URL = "https://www.cloudflare.com/cdn-cgi/trace"
DOWN_URL = "https://speed.cloudflare.com/__down?bytes=%d"
FALLBACK_URL = "https://fsn1-speed.hetzner.com/100MB.bin"
UP_URL = "https://speed.cloudflare.com/__up"
N = 200

work = pathlib.Path(tempfile.mkdtemp())


def cleanup():
    shutil.rmtree(work, ignore_errors=True)
    for name in ("flows.db", "flows.db-wal", "flows.db-shm"):
        (home / name).unlink(missing_ok=True)


atexit.register(cleanup)
binary = work / "wiretell"
shutil.copy2(built, binary)
project = work / "project"
project.mkdir()
home.mkdir(parents=True, exist_ok=True)
for stale in ("flows.db", "flows.db-wal", "flows.db-shm"):
    (home / stale).unlink(missing_ok=True)

env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
ca = home / "ca/wiretell-ca.pem"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def curl(args, port=None):
    cmd = ["/usr/bin/curl", "-sS", "--max-time", "120"]
    if port:
        cmd += ["-x", f"http://127.0.0.1:{port}", "--cacert", str(ca)]
    return subprocess.run(cmd + args, env=env, capture_output=True, text=True)


class Proxy:
    def __enter__(self):
        self.port = free_port()
        self.err = work / f"time-{self.port}.txt"
        self.errf = open(self.err, "w")
        self.timer = subprocess.Popen(
            ["/usr/bin/time", "-l", str(binary), "proxy", "--port", str(self.port), "--project", str(project)],
            env=env, cwd=project, stdout=subprocess.DEVNULL, stderr=self.errf,
        )
        deadline = time.time() + 20
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            except OSError:
                if time.time() > deadline or self.timer.poll() is not None:
                    raise RuntimeError("proxy did not start: " + self.err.read_text())
                time.sleep(0.05)
        self.pid = int(subprocess.check_output(["/usr/bin/pgrep", "-P", str(self.timer.pid)]).split()[0])
        return self

    def rss(self):
        return int(subprocess.check_output(["/bin/ps", "-o", "rss=", "-p", str(self.pid)]).strip()) * 1024

    def __exit__(self, *exc):
        os.kill(self.pid, signal.SIGTERM)
        self.timer.wait(timeout=60)
        self.errf.close()
        text = self.err.read_text()
        self.max_rss = int(re.search(r"(\d+)\s+maximum resident set size", text).group(1))
        m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", text)
        self.cpu = float(m.group(2)) + float(m.group(3))
        return False


def mb(n):
    return f"{n / 1e6:.1f} MB"


def pct(values, p):
    s = sorted(values)
    return s[min(len(s) - 1, max(0, round(p / 100 * len(s) + 0.5) - 1))]


def one_request(port):
    r = curl(["-o", "/dev/null", "-w", "%{time_total} %{http_code}", LATENCY_URL], port)
    if r.returncode:
        return None
    t, code = r.stdout.split()
    return float(t) * 1000 if code == "200" else None


def keepalive(port):
    cfg = work / "urls.cfg"
    cfg.write_text(f'url = "{LATENCY_URL}"\noutput = "/dev/null"\n' * (N + 1))
    r = curl(["-w", "%{time_total} %{http_code} %{num_connects}\n", "-K", str(cfg)], port)
    rows = [line.split() for line in r.stdout.split("\n") if line]
    ok = [float(t) * 1000 for t, code, _ in rows[1:] if code == "200"]
    connects = sum(int(c) for _, _, c in rows)
    return ok, connects


def latency_rows(direct, proxied):
    return [
        f"| {label} | {fn(direct):.1f} | {fn(proxied):.1f} | {fn(proxied) - fn(direct):+.1f} |"
        for label, fn in (("median", statistics.median), ("p95", lambda v: pct(v, 95)))
    ]


subprocess.run([str(binary), "run", "--quiet", "/usr/bin/true"], env=env, cwd=project, check=True)

with Proxy() as idle:
    time.sleep(5)
    idle_rss = idle.rss()

with Proxy() as p:
    direct, proxied = [], []
    for i in range(N):
        a = one_request(None)
        b = one_request(p.port)
        if a is not None:
            direct.append(a)
        if b is not None:
            proxied.append(b)
    ka_direct, ka_direct_conn = keepalive(None)
    ka_proxied, ka_proxied_conn = keepalive(p.port)
latency_proxy = p

with Proxy() as gets:
    t0 = time.time()
    with cf.ThreadPoolExecutor(25) as pool:
        res = list(pool.map(lambda _: one_request(gets.port), range(500)))
    gets_wall = time.time() - t0
    gets_ok = sum(r is not None for r in res)
    gets_after = gets.rss()

payload = work / "payload.json"
line = "def handler_%d(request, context):\\n    return context.render(request.path, status=200)\\n"
body, size, i = [], 0, 0
while size < 5_000_000:
    s = line % i
    body.append(s)
    size += len(s)
    i += 1
payload.write_text('{"model":"synthetic","messages":[{"role":"user","content":"' + "".join(body) + '"}]}')
with Proxy() as ups:
    def upload(_):
        r = curl(["-o", "/dev/null", "-w", "%{http_code}", "-H", "content-type: application/json", "--data-binary", f"@{payload}", UP_URL], ups.port)
        return r.stdout == "200"
    t0 = time.time()
    with cf.ThreadPoolExecutor(5) as pool:
        ups_ok = sum(pool.map(upload, range(20)))
    ups_wall = time.time() - t0


def download(port, url):
    r = curl(["-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}", url], port)
    code, got, t = r.stdout.split()
    return code, int(float(got)), float(t)


for down_url, size in ((DOWN_URL % 100_000_000, 100_000_000), (DOWN_URL % 50_000_000, 50_000_000), (FALLBACK_URL, 104_857_600)):
    if download(None, down_url)[0] == "200":
        break
d_runs, p_runs, cpu_runs, rss_runs, refused = [], [], [], [], set()
for _ in range(3):
    code, got, t = download(None, down_url)
    if code == "200" and got == size:
        d_runs.append(got / t / 1e6)
    else:
        refused.add(code)
    with Proxy() as dl:
        code, got, t = download(dl.port, down_url)
        if code == "200" and got == size:
            p_runs.append(got / t / 1e6)
        else:
            refused.add(code)
    cpu_runs.append(dl.cpu)
    rss_runs.append(dl.max_rss)


def wall(cmd, n=30):
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        subprocess.run(cmd, env=env, cwd=project, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ts.append((time.perf_counter() - t0) * 1000)
    return ts


t_true = wall(["/usr/bin/true"])
t_ver = wall([str(binary), "--version"])
t_run = wall([str(binary), "run", "--quiet", "/usr/bin/true"])


def tree_size(p):
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())


sizes = []
for label, path in (
    ("CLI, macOS arm64", "target/aarch64-apple-darwin/release/wiretell"),
    ("CLI, macOS x86_64", "target/x86_64-apple-darwin/release/wiretell"),
    ("CLI, macOS universal", "target/universal/release/wiretell"),
    ("CLI, Linux x86_64", "target/x86_64-unknown-linux-gnu/release/wiretell"),
    ("CLI, Linux aarch64", "target/aarch64-unknown-linux-gnu/release/wiretell"),
):
    f = repo / path
    if f.exists():
        sizes.append(f"| {label} | {mb(f.stat().st_size)} |")
app = repo / "mac/build/Wiretell.app"
app_rows = "Not measured: `mac/build/Wiretell.app` is not built."
if app.exists():
    total = tree_size(app)
    cli = app / "Contents/Resources/bin/wiretell"
    cli_size = cli.stat().st_size if cli.exists() else 0
    sizes.append(f"| Wiretell.app, unpacked (universal, CLI inside) | {mb(total)} |")
    sizes.append(f"| Wiretell.app without the CLI | {mb(total - cli_size)} |")
    p = subprocess.Popen([str(app / "Contents/MacOS/Wiretell")], env=env, cwd=project, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(20)

        def cpu_seconds():
            t = subprocess.check_output(["/bin/ps", "-o", "time=", "-p", str(p.pid)], text=True).strip()
            total_s = 0.0
            for part in t.split(":"):
                total_s = total_s * 60 + float(part)
            return total_s

        c0, t0 = cpu_seconds(), time.time()
        time.sleep(60)
        cpu_pct = (cpu_seconds() - c0) / (time.time() - t0) * 100
        app_rss = int(subprocess.check_output(["/bin/ps", "-o", "rss=", "-p", str(p.pid)]).strip()) * 1024
        fp = subprocess.run(["/usr/bin/footprint", "-p", str(p.pid)], capture_output=True, text=True).stdout
        m = re.search(r"Footprint:\s+([\d.]+)\s+(KB|MB|GB)", fp)
        footprint = f"{m.group(1)} {m.group(2)}" if m else "not measured"
    finally:
        p.terminate()
        p.wait(timeout=20)
    app_rows = f"""Menu bar app, panel closed, reading the database left by the runs above.

| | value |
|---|---|
| RSS after 80 s | {mb(app_rss)} |
| physical footprint (`footprint -p`) | {footprint} |
| CPU over 60 s idle | {cpu_pct:.2f} % of one core |"""
for f in sorted((repo / "dist").glob(f"*iretell-{version}-*")):
    sizes.append(f"| download: {f.name} | {mb(f.stat().st_size)} |")

sysctl = lambda k: subprocess.check_output(["/usr/sbin/sysctl", "-n", k], text=True).strip()
machine = f"{sysctl('hw.model')}, {sysctl('machdep.cpu.brand_string')}, {int(sysctl('hw.memsize')) // 2**30} GB, macOS {subprocess.check_output(['/usr/bin/sw_vers', '-productVersion'], text=True).strip()}"
commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
dirty = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "crates", "Cargo.toml"], capture_output=True, text=True).stdout.strip()

fmt = lambda v: f"{statistics.median(v):.1f}" if v else f"not measured (HTTP {', '.join(sorted(refused))})"
md = f"""# wiretell measurements

- Date: {datetime.datetime.now():%Y-%m-%d %H:%M}
- Machine: {machine}
- Code: wiretell {version}, commit {commit}{' with uncommitted changes' if dirty else ''}, release profile
- Reproduce: `packaging/build-macos.sh {version} && packaging/build-linux.sh {version} && packaging/measure.sh`
- Network numbers depend on the connection and on the endpoint at that moment; compare direct and proxied within one run only.

## Size

| What | Size (1 MB = 10^6 bytes) |
|---|---|
{chr(10).join(sizes)}

## Memory of `wiretell proxy`

Idle value is `ps -o rss` 5 s after start. Peaks are "maximum resident set size" from `/usr/bin/time -l`, one fresh proxy per row.

| Load | RSS |
|---|---|
| idle | {mb(idle_rss)} |
| peak: {2 * N} latency requests, sequential | {mb(latency_proxy.max_rss)} |
| peak: 500 HTTPS GETs, 25 in parallel ({gets_ok} ok, {gets_wall:.1f} s) | {mb(gets.max_rss)} (RSS right after: {mb(gets_after)}) |
| peak: 20 uploads of {mb(payload.stat().st_size)} text, 5 in parallel ({ups_ok} ok, {ups_wall:.1f} s, CPU {ups.cpu:.2f} s) | {mb(ups.max_rss)} |
| peak: one {size // 10**6} MB download | {mb(max(rss_runs))} |

macOS keeps freed large allocations in the proxy process, so the peak grows with each large request. One-off experiment on 2027-01-01 (local plain-HTTP upstream, 20 uploads of 5 MB one after another): 163 MB peak by default, 56 MB with `MallocLargeCache=0` in the proxy environment.

## Wiretell.app idle

{app_rows}

## Added latency

`{LATENCY_URL}`, `/usr/bin/curl` `time_total`, milliseconds. Proxied means `curl -x http://127.0.0.1:PORT --cacert wiretell-ca.pem`.

New connection every time ({len(direct)} direct and {len(proxied)} proxied successful requests, interleaved, one curl process each). The client does a fresh handshake with wiretell on 127.0.0.1, while wiretell keeps its upstream connection pooled, so the proxied figure can be lower than direct: this row shows what a user feels, not the cost of the proxy hop. The keep-alive table isolates that cost.

| | direct | through wiretell | added |
|---|---|---|---|
{chr(10).join(latency_rows(direct, proxied))}

Keep-alive (one curl process, first request dropped; {len(ka_direct)} direct on {ka_direct_conn} connection(s), {len(ka_proxied)} proxied on {ka_proxied_conn} connection(s)).

| | direct | through wiretell | added |
|---|---|---|---|
{chr(10).join(latency_rows(ka_direct, ka_proxied))}

## Throughput

`{down_url}`, median of 3 runs each, alternating (Cloudflare 100 MB is tried first, then 50 MB, then a 105 MB file at Hetzner, whichever the endpoint accepts).

| | MB/s |
|---|---|
| direct | {fmt(d_runs)} |
| through wiretell | {fmt(p_runs)} |

wiretell CPU time (user + sys) per {size // 10**6} MB download, including proxy start and stop: {statistics.median(cpu_runs):.2f} s.

## Start-up

Wall time over 30 runs, milliseconds, CA already created.

| Command | median | p95 |
|---|---|---|
| `/usr/bin/true` | {statistics.median(t_true):.1f} | {pct(t_true, 95):.1f} |
| `wiretell --version` | {statistics.median(t_ver):.1f} | {pct(t_ver, 95):.1f} |
| `wiretell run --quiet /usr/bin/true` | {statistics.median(t_run):.1f} | {pct(t_run, 95):.1f} |
"""
out_md.write_text(md)
print(md)

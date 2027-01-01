use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasickBuilder, MatchKind};

use crate::{Finding, Kind};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineFacts {
    pub hostname: Option<String>,
    pub computer_name: Option<String>,
    pub local_host_name: Option<String>,
    pub user: Option<String>,
    pub full_name: Option<String>,
    pub home: Option<String>,
    pub hardware_uuid: Option<String>,
    pub serial: Option<String>,
    pub machine_id: Option<String>,
    pub mac_addresses: Vec<String>,
    pub local_ipv4: Option<String>,
    pub git_name: Option<String>,
    pub git_email: Option<String>,
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let bytes = reader.join().ok()?;
                if !status.success() {
                    return None;
                }
                return String::from_utf8(bytes).ok();
            }
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return None,
        }
    }
}

fn clean(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn env(name: &str) -> Option<String> {
    clean(std::env::var(name).ok())
}

fn ioreg_value(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\" = \"");
    let i = text.find(&needle)? + needle.len();
    let rest = &text[i..];
    let j = rest.find('"')?;
    clean(Some(rest[..j].to_string()))
}

struct Iface {
    name: String,
    mac: Option<String>,
    ipv4: Option<String>,
}

fn parse_ifconfig(text: &str) -> Vec<Iface> {
    let mut out: Vec<Iface> = Vec::new();
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) && line.contains(':') {
            let name = line.split(':').next().unwrap_or("").trim().to_string();
            out.push(Iface { name, mac: None, ipv4: None });
            continue;
        }
        let t = line.trim();
        let Some(cur) = out.last_mut() else { continue };
        if let Some(rest) = t.strip_prefix("ether ") {
            cur.mac = rest.split_whitespace().next().map(|s| s.to_ascii_lowercase());
        } else if let Some(rest) = t.strip_prefix("inet ") {
            if cur.ipv4.is_none() {
                cur.ipv4 = rest.split_whitespace().next().map(|s| s.trim_start_matches("addr:").to_string());
            }
        }
    }
    out
}

fn parse_gitconfig(text: &str) -> (Option<String>, Option<String>) {
    let mut in_user = false;
    let mut name = None;
    let mut email = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            let sect = line.trim_start_matches('[').split([']', ' ', '"']).next().unwrap_or("");
            in_user = sect.eq_ignore_ascii_case("user");
            continue;
        }
        if !in_user || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.split([';', '#']).next().unwrap_or("").trim().trim_matches('"').trim().to_string();
        if v.is_empty() {
            continue;
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "name" => name = Some(v),
            "email" => email = Some(v),
            _ => {}
        }
    }
    (name, email)
}

fn find_git() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join("git");
        if !cand.is_file() {
            continue;
        }
        if cfg!(target_os = "macos") && cand == std::path::Path::new("/usr/bin/git") {
            let real = std::path::Path::new("/Library/Developer/CommandLineTools/usr/bin/git").is_file()
                || std::path::Path::new("/Applications/Xcode.app/Contents/Developer/usr/bin/git").is_file();
            if !real {
                continue;
            }
        }
        return Some(cand);
    }
    None
}

fn git_identity(home: Option<&str>) -> (Option<String>, Option<String>) {
    if let Some(git) = find_git() {
        let g = git.to_string_lossy().to_string();
        let name = clean(run(&g, &["config", "--global", "--get", "user.name"]));
        let email = clean(run(&g, &["config", "--global", "--get", "user.email"]));
        if name.is_some() || email.is_some() {
            return (name, email);
        }
    }
    let mut name = None;
    let mut email = None;
    let xdg = env("XDG_CONFIG_HOME").map(|x| format!("{x}/git/config"));
    let files = [home.map(|h| format!("{h}/.gitconfig")), xdg.or_else(|| home.map(|h| format!("{h}/.config/git/config")))];
    for f in files.into_iter().flatten() {
        if let Ok(t) = std::fs::read_to_string(&f) {
            let (n, e) = parse_gitconfig(&t);
            name = name.or(n);
            email = email.or(e);
        }
    }
    (name, email)
}

fn valid_mac(m: &str) -> bool {
    m.len() == 17 && m != "00:00:00:00:00:00" && m.split(':').count() == 6
}

fn usable_ip(ip: &str) -> bool {
    !ip.starts_with("127.") && ip != "0.0.0.0" && ip.split('.').count() == 4
}

impl MachineFacts {
    pub fn synthetic() -> MachineFacts {
        MachineFacts {
            hostname: Some("jane-roe-laptop.local".to_string()),
            computer_name: Some("Jane Roe's Laptop".to_string()),
            local_host_name: Some("jane-roe-laptop".to_string()),
            user: Some("janeroe".to_string()),
            full_name: Some("Jane Roe".to_string()),
            home: Some("/Users/janeroe".to_string()),
            hardware_uuid: Some("5D3E8C1A-77B2-4F0E-9A61-2C4B8E0F1D93".to_string()),
            serial: Some("C02ZT3STX9QK".to_string()),
            machine_id: Some("9f2c4e7a1b3d4c5e8f60718293a4b5c6".to_string()),
            mac_addresses: vec!["a4:83:e7:1f:2b:3c".to_string()],
            local_ipv4: Some("192.168.77.23".to_string()),
            git_name: Some("Jane Q. Roe".to_string()),
            git_email: Some("jane.roe@example.org".to_string()),
        }
    }

    pub fn collect() -> MachineFacts {
        let mut facts = if cfg!(target_os = "macos") {
            Self::collect_macos()
        } else if cfg!(target_os = "linux") {
            Self::collect_linux()
        } else {
            MachineFacts {
                hostname: clean(run("hostname", &[])),
                user: env("USER").or_else(|| env("USERNAME")),
                home: env("HOME").or_else(|| env("USERPROFILE")),
                ..Default::default()
            }
        };
        let (name, email) = git_identity(facts.home.as_deref());
        facts.git_name = name;
        facts.git_email = email;
        facts
    }

    fn collect_macos() -> MachineFacts {
        let user = env("USER").or_else(|| env("LOGNAME"));
        let (hostname, computer_name, local_host_name, full_name, ioreg, ifconfig, route) = std::thread::scope(|s| {
            let h = s.spawn(|| clean(run("/bin/hostname", &[])));
            let c = s.spawn(|| clean(run("/usr/sbin/scutil", &["--get", "ComputerName"])));
            let l = s.spawn(|| clean(run("/usr/sbin/scutil", &["--get", "LocalHostName"])));
            let f = s.spawn(|| clean(run("/usr/bin/id", &["-F"])));
            let io = s.spawn(|| run("/usr/sbin/ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]));
            let ifc = s.spawn(|| run("/sbin/ifconfig", &[]));
            let rt = s.spawn(|| run("/sbin/route", &["-n", "get", "default"]));
            (
                h.join().ok().flatten(),
                c.join().ok().flatten(),
                l.join().ok().flatten(),
                f.join().ok().flatten(),
                io.join().ok().flatten(),
                ifc.join().ok().flatten(),
                rt.join().ok().flatten(),
            )
        });
        let user = user.or_else(|| clean(run("/usr/bin/id", &["-un"])));
        let (hardware_uuid, serial) = match &ioreg {
            Some(t) => (ioreg_value(t, "IOPlatformUUID"), ioreg_value(t, "IOPlatformSerialNumber")),
            None => (None, None),
        };
        let ifaces = ifconfig.as_deref().map(parse_ifconfig).unwrap_or_default();
        let mut mac_addresses: Vec<String> = Vec::new();
        for i in &ifaces {
            if i.name.starts_with("en")
                && let Some(m) = &i.mac
                && valid_mac(m)
                && !mac_addresses.contains(m)
            {
                mac_addresses.push(m.clone());
            }
        }
        let default_if = route.as_deref().and_then(|r| {
            r.lines().find_map(|l| l.trim().strip_prefix("interface:").map(|s| s.trim().to_string()))
        });
        let local_ipv4 = default_if
            .and_then(|d| ifaces.iter().find(|i| i.name == d).and_then(|i| i.ipv4.clone()))
            .filter(|ip| usable_ip(ip))
            .or_else(|| {
                ifaces
                    .iter()
                    .filter(|i| i.name.starts_with("en"))
                    .find_map(|i| i.ipv4.clone().filter(|ip| usable_ip(ip)))
            });
        MachineFacts {
            hostname,
            computer_name,
            local_host_name,
            user,
            full_name,
            home: env("HOME"),
            hardware_uuid,
            serial,
            machine_id: None,
            mac_addresses,
            local_ipv4,
            git_name: None,
            git_email: None,
        }
    }

    fn collect_linux() -> MachineFacts {
        let read = |p: &str| clean(std::fs::read_to_string(p).ok());
        let hostname = read("/proc/sys/kernel/hostname").or_else(|| read("/etc/hostname"));
        let user = env("USER").or_else(|| env("LOGNAME")).or_else(|| clean(run("id", &["-un"])));
        let full_name = user.as_ref().and_then(|u| {
            let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
            passwd.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                if f.len() >= 5 && f[0] == u {
                    clean(Some(f[4].split(',').next().unwrap_or("").to_string()))
                } else {
                    None
                }
            })
        });
        let machine_id = read("/etc/machine-id").or_else(|| read("/var/lib/dbus/machine-id"));
        let hardware_uuid = read("/sys/class/dmi/id/product_uuid");
        let serial = read("/sys/class/dmi/id/product_serial").filter(|s| {
            let l = s.to_ascii_lowercase();
            !l.contains("default") && !l.contains("to be filled") && !l.contains("not specified") && l != "0"
        });
        let mut physical = Vec::new();
        let mut virt = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            let mut names: Vec<String> = rd.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
            names.sort();
            for n in names {
                if n == "lo" {
                    continue;
                }
                let Some(mac) = read(&format!("/sys/class/net/{n}/address")).map(|m| m.to_ascii_lowercase()) else {
                    continue;
                };
                if !valid_mac(&mac) {
                    continue;
                }
                if std::path::Path::new(&format!("/sys/class/net/{n}/device")).exists() {
                    if !physical.contains(&mac) {
                        physical.push(mac);
                    }
                } else if !virt.contains(&mac) {
                    virt.push(mac);
                }
            }
        }
        let mac_addresses = if physical.is_empty() { virt } else { physical };
        let default_if = std::fs::read_to_string("/proc/net/route").ok().and_then(|t| {
            t.lines().skip(1).find_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.len() > 2 && f[1] == "00000000").then(|| f[0].to_string())
            })
        });
        let local_ipv4 = run("ip", &["-4", "-o", "addr", "show"]).and_then(|t| {
            let mut first = None;
            for l in t.lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() < 4 || f[2] != "inet" {
                    continue;
                }
                let ip = f[3].split('/').next().unwrap_or("").to_string();
                if !usable_ip(&ip) {
                    continue;
                }
                if default_if.as_deref() == Some(f[1]) {
                    return Some(ip);
                }
                if first.is_none() {
                    first = Some(ip);
                }
            }
            first
        });
        MachineFacts {
            hostname,
            computer_name: None,
            local_host_name: None,
            user,
            full_name,
            home: env("HOME"),
            hardware_uuid,
            serial,
            machine_id,
            mac_addresses,
            local_ipv4,
            git_name: None,
            git_email: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    Path,
    Word,
    Host,
    Hex,
    Ip,
    Email,
}

struct Needle {
    text: String,
    fold: bool,
    bound: Bound,
    fact: usize,
}

struct Fact {
    rule: &'static str,
    label: &'static str,
    severity: u8,
}

fn generic_host(s: &str) -> bool {
    let mut l = s.to_ascii_lowercase().replace([' ', '_', '\''], "-");
    if let Some(x) = l.strip_suffix(".local") {
        l = x.to_string();
    }
    if let Some(x) = l.strip_suffix(".localdomain") {
        l = x.to_string();
    }
    let l = l.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '(' || c == ')');
    const GENERIC: &[&str] = &[
        "localhost", "macbook", "macbook-pro", "macbook-air", "imac", "imac-pro", "mac-mini", "mac-studio", "mac-pro",
        "mac", "ubuntu", "debian", "fedora", "raspberrypi", "linux", "computer", "desktop", "laptop", "server",
        "host", "pc", "arch", "archlinux", "kali", "mint", "manjaro", "pop-os", "my-macbook", "my-macbook-pro",
        "my-mac", "workstation", "localhost.localdomain", "",
    ];
    GENERIC.contains(&l)
}

fn generic_user(s: &str) -> bool {
    const GENERIC: &[&str] = &[
        "root", "admin", "user", "users", "guest", "test", "ubuntu", "runner", "vagrant", "ec2-user", "debian",
        "fedora", "macbook", "imac", "mac", "developer", "dev", "default", "shared", "home", "nobody", "docker",
        "node", "build", "local", "owner", "public",
    ];
    GENERIC.contains(&s.to_ascii_lowercase().as_str())
}

fn build_needles(facts: &MachineFacts) -> (Vec<Needle>, Vec<Fact>) {
    let mut needles: Vec<Needle> = Vec::new();
    let mut fs: Vec<Fact> = Vec::new();
    fn add(
        needles: &mut Vec<Needle>,
        fs: &mut Vec<Fact>,
        text: &str,
        fold: bool,
        bound: Bound,
        rule: &'static str,
        label: &'static str,
        severity: u8,
    ) {
        let fact = fs.len();
        fs.push(Fact { rule, label, severity });
        needles.push(Needle { text: text.to_string(), fold, bound, fact });
    }
    if let Some(h) = &facts.home
        && h.len() >= 4
        && h != "/"
        && h != "/root"
    {
        let h = h.trim_end_matches('/');
        add(&mut needles, &mut fs, h, false, Bound::Path, "home-path", "home folder path", 1);
    }
    if let Some(u) = &facts.user
        && u.chars().count() >= 4
        && !generic_user(u)
    {
        add(&mut needles, &mut fs, u, false, Bound::Word, "user-name", "your user name", 1);
    }
    let git_name = facts.git_name.as_ref().filter(|n| n.chars().count() >= 5 && !generic_user(n));
    if let Some(n) = git_name {
        add(&mut needles, &mut fs, n, false, Bound::Word, "git-name", "your git name", 1);
    }
    if let Some(e) = &facts.git_email
        && e.len() >= 6
        && e.contains('@')
    {
        add(&mut needles, &mut fs, e, true, Bound::Email, "git-email", "your git email", 2);
    }
    if let Some(n) = &facts.full_name
        && n.chars().count() >= 4
        && n.contains(' ')
        && Some(n) != facts.user.as_ref()
        && Some(n) != git_name
    {
        add(&mut needles, &mut fs, n, false, Bound::Word, "full-name", "your full name", 1);
    }
    let mut hosts: Vec<String> = Vec::new();
    for h in [&facts.hostname, &facts.local_host_name].into_iter().flatten() {
        let base = h.strip_suffix(".local").unwrap_or(h);
        for v in [h.as_str(), base] {
            if v.len() >= 4 && !generic_host(v) && !hosts.iter().any(|x| x.eq_ignore_ascii_case(v)) {
                hosts.push(v.to_string());
            }
        }
    }
    if !hosts.is_empty() {
        let fact = fs.len();
        fs.push(Fact { rule: "hostname", label: "computer host name", severity: 1 });
        for h in hosts {
            needles.push(Needle { text: h, fold: true, bound: Bound::Host, fact });
        }
    }
    if let Some(c) = &facts.computer_name
        && c.chars().count() >= 4
        && !generic_host(c)
        && !facts.hostname.as_ref().is_some_and(|h| h.eq_ignore_ascii_case(c))
    {
        add(&mut needles, &mut fs, c, false, Bound::Word, "computer-name", "computer name", 1);
    }
    let serial_label = if cfg!(target_os = "macos") { "Mac serial number" } else { "serial number" };
    if let Some(s) = &facts.serial
        && s.len() >= 8
    {
        add(&mut needles, &mut fs, s, true, Bound::Word, "serial-number", serial_label, 2);
    }
    if let Some(u) = &facts.hardware_uuid
        && u.len() >= 16
    {
        add(&mut needles, &mut fs, u, true, Bound::Hex, "hardware-uuid", "hardware UUID", 2);
    }
    if let Some(m) = &facts.machine_id
        && m.len() >= 16
    {
        add(&mut needles, &mut fs, m, true, Bound::Hex, "machine-id", "machine ID", 2);
    }
    for m in &facts.mac_addresses {
        if !valid_mac(m) {
            continue;
        }
        let fact = fs.len();
        fs.push(Fact { rule: "mac-address", label: "network MAC address", severity: 1 });
        needles.push(Needle { text: m.clone(), fold: true, bound: Bound::Hex, fact });
        needles.push(Needle { text: m.replace(':', "-"), fold: true, bound: Bound::Hex, fact });
    }
    if let Some(ip) = &facts.local_ipv4
        && usable_ip(ip)
    {
        add(&mut needles, &mut fs, ip, false, Bound::Ip, "local-ip", "local IP address", 1);
    }
    (needles, fs)
}

fn bound_ok(b: &[u8], s: usize, e: usize, bound: Bound) -> bool {
    let prev = if s > 0 { Some(b[s - 1]) } else { None };
    let next = b.get(e).copied();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    match bound {
        Bound::Path => !next.is_some_and(|c| word(c) || c == b'-' || c == b'.'),
        Bound::Word => !prev.is_some_and(word) && !next.is_some_and(word),
        Bound::Host => {
            let hostc = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
            !prev.is_some_and(|c| hostc(c) || c == b'.') && !next.is_some_and(hostc)
        }
        Bound::Hex => {
            let hexc = |c: u8| c.is_ascii_hexdigit() || c == b'-' || c == b':';
            !prev.is_some_and(hexc) && !next.is_some_and(hexc)
        }
        Bound::Email => {
            let ec = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-');
            !prev.is_some_and(ec) && !next.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        }
        Bound::Ip => {
            let prev_bad = prev.is_some_and(|c| c.is_ascii_digit() || c == b'.');
            let next_bad = match next {
                Some(c) if c.is_ascii_digit() => true,
                Some(b'.') => b.get(e + 1).is_some_and(|c| c.is_ascii_digit()),
                _ => false,
            };
            !prev_bad && !next_bad
        }
    }
}

pub fn scan_identifiers(text: &str, facts: &MachineFacts) -> Vec<Finding> {
    let (needles, fs) = build_needles(facts);
    if needles.is_empty() || text.is_empty() {
        return Vec::new();
    }
    let Ok(ac) = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(needles.iter().map(|n| n.text.as_bytes()))
    else {
        return Vec::new();
    };
    let b = text.as_bytes();
    let mut ms: Vec<(usize, usize, usize)> = Vec::new();
    for m in ac.find_overlapping_iter(b) {
        let n = &needles[m.pattern().as_usize()];
        let (s, e) = (m.start(), m.end());
        if !n.fold && &b[s..e] != n.text.as_bytes() {
            continue;
        }
        if !bound_ok(b, s, e, n.bound) {
            continue;
        }
        ms.push((s, e, n.fact));
    }
    ms.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut covered = 0usize;
    let mut agg: HashMap<usize, (usize, usize, usize)> = HashMap::new();
    for (s, e, fact) in ms {
        if s < covered {
            continue;
        }
        covered = e;
        let entry = agg.entry(fact).or_insert((s, e, 0));
        entry.2 += 1;
    }
    let mut out: Vec<Finding> = agg
        .into_iter()
        .map(|(fact, (s, e, count))| {
            let f = &fs[fact];
            Finding {
                kind: Kind::Identifier,
                severity: f.severity,
                rule: f.rule.to_string(),
                label: f.label.to_string(),
                detail: if count == 1 { "appears once".to_string() } else { format!("appears {count} times") },
                file_path: None,
                start: Some(s),
                end: Some(e),
            }
        })
        .collect();
    out.sort_by_key(|f| (f.start, f.end));
    out
}

//! Steam startup. HTTP, content and CM are deliberately independent.
//! No public network replies are parsed by the privileged namespace owner.
use super::*;
use probe::{Failure, Outcome};
use std::io::{Read, Seek, SeekFrom};
use std::net::Ipv4Addr;
const FIRST_CDN: &str = "cache5-fra1.steamcontent.com";
const SECOND_CDN: &str = "cache9-tyo3.steamcontent.com";
const STORE: &str = "store.steampowered.com";
const CM_DEFAULTS: [(&str, u16); 2] = [
    ("cmp1-tyo3.steamserver.net", 27018),
    ("cmp1-sto1.steamserver.net", 27019),
];
const HTTPS_LIMIT: Duration = Duration::from_secs(5);

fn cm_node(entry: &str) -> Option<(String, u16)> {
    let (host, port) = entry.split_once(':')?;
    let (number, pop) = host
        .strip_suffix(".steamserver.net")?
        .strip_prefix("cmp")?
        .split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|c| c.is_ascii_digit());
    if !digits(number)
        || !pop.is_ascii()
        || pop.len() < 4
        || !pop[..3].bytes().all(|b| b.is_ascii_lowercase())
        || !digits(&pop[3..])
    {
        return None;
    }
    let p = port.parse::<u16>().ok()?;
    if !matches!(p, 443 | 27017..=27025) || port != p.to_string() {
        return None;
    }
    Some((host.to_owned(), p))
}
fn candidates(data: &str) -> Vec<(String, u16)> {
    let recent = data.lines().rev().filter_map(|s| {
        let (_, endpoint) = s
            .split_once("Connect() starting connection (")?
            .1
            .split_once(", ")?;
        cm_node(endpoint.strip_suffix(", WebSocket)")?)
    });
    let mut list = Vec::new();
    for x in recent.chain(CM_DEFAULTS.map(|(h, p)| (h.to_owned(), p))) {
        if list.iter().any(|e: &(String, u16)| e.0 == x.0) {
            continue;
        }
        list.push(x);
        if list.len() == 2 {
            break;
        }
    }
    list
}
fn recent(log: &str) -> String {
    let reader = || -> Result<String> {
        let path = Path::new(&var("HOME")?)
            .join(".local/share/Steam/logs")
            .join(log);
        check(path.symlink_metadata()?.is_file(), "Нет журнала")?;
        let mut f = fs::File::open(path)?;
        let size = f.metadata()?.len();
        let limit = 256 * 1024;
        f.seek(SeekFrom::Start(size.saturating_sub(limit)))?;
        let mut buf = Vec::new();
        f.take(limit).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };
    reader().unwrap_or_default()
}
fn detail(name: &str, reason: &Outcome<u16>, start: Instant) {
    let label = match reason {
        Ok(c) => c.to_string(),
        Err(f) => f.label(),
    };
    println!(
        "probe {name} result={label} ms={}",
        start.elapsed().as_millis()
    );
}
fn ws() -> bool {
    for (n, (host, port)) in candidates(&recent("connection_log.txt")).iter().enumerate() {
        let start = Instant::now();
        let status = probe::websocket(host, *port);
        detail(&format!("cm{} {host}:{port} vpn", n + 1), &status, start);
        match status {
            Ok(101) => return true,
            Err(e) if e.transient() || e == Failure::Dns => continue,
            _ => return false,
        }
    }
    false
}
fn https(label: &str, host: &str, cdn: bool) -> (Option<Ipv4Addr>, Outcome<u16>) {
    let start = Instant::now();
    let a = probe::lookup(host, cdn);
    let status = a.and_then(|ip| probe::head(host, ip, HTTPS_LIMIT, !cdn));
    detail(
        &format!("{label} {host} {}", if cdn { "direct" } else { "vpn" }),
        &status,
        start,
    );
    (a.ok(), status)
}
// Read at most the tail of the local log, restrict values to SteamCache
// hosts and require a positive transfer. No tokens or addresses are stored.
fn content_pair(log: &str) -> [String; 2] {
    let mut list = Vec::<String>::new();
    let recent = log.lines().rev().filter_map(|s| {
        let (_, v) = s.split_once("stats: (SteamCache, ")?;
        let (_, record) = v.split_once(") ")?;
        let (host, transferred) = record.split_once(": ")?;
        let bytes = transferred.split_once(" Bytes")?.0.parse::<u64>().ok()?;
        (bytes > 0 && cache_host(host)).then_some(host)
    });
    for host in recent.chain([FIRST_CDN, SECOND_CDN]) {
        fn region(s: &str) -> Option<&str> {
            s.split_once('-')?.1.split('.').next()
        }
        if list.iter().any(|e| region(e) == region(host)) {
            continue;
        }
        list.push(host.to_owned());
        if list.len() == 2 {
            break;
        }
    }
    [list.remove(0), list.remove(0)]
}
fn content() {
    let [first, other] = content_pair(&recent("content_log.txt"));
    let (a, status) = https("cdn1", &first, true);
    match status {
        Ok(_) => {
            println!("content primary");
            return;
        }
        Err(e) if e.transient() || e == Failure::Dns => (),
        _ => {
            println!("content rejected");
            return;
        }
    }
    let (b, status) = https("cdn2", &other, true);
    let (Some(b), Ok(_)) = (b, status) else {
        println!("content unavailable");
        return;
    };
    println!("content secondary");
    // Never rebind a different TLS origin to this name or touch a game.
    // Retry once: just one slow connection must not quarantine an edge.
    if let Some(a) = a
        && a != b
    {
        let start = Instant::now();
        let retry = probe::head(&first, a, HTTPS_LIMIT, false);
        detail("cdn1-retry direct", &retry, start);
        if retry.is_err_and(Failure::transient) {
            println!("RESERVE {a} {b}");
        }
    }
}
/// Executed only by an unprivileged child after the original rules have loaded.
pub fn inspect() -> Result<()> {
    base(&group()?)?;
    check(
        var("JOY_NET")? == ns("net")? && fs::read_to_string("/proc/net/dev")?.contains("jbvpn:"),
        "Нет тестовой сети",
    )?;
    let stat = fs::read_to_string("/proc/self/status")?;
    for k in ["CapEff:", "CapAmb:", "CapInh:"] {
        check(
            stat.lines().any(|s| {
                s.strip_prefix(k)
                    .is_some_and(|v| v.trim() == "0000000000000000")
            }),
            "Лишние привилегии",
        )?;
    }
    // The CM result is authoritative. Slow optional services must not hold
    // a launch indefinitely, including a stalled secondary DNS resolver.
    let start = Instant::now();
    let (tx, rx) = mpsc::channel();
    let store = tx.clone();
    thread::spawn(move || {
        if https("store", STORE, false).1.is_err() {
            println!("warning Магазин Steam не ответил штатно. Онлайн проверяется отдельно.");
        }
        let _ = store.send(());
    });
    thread::spawn(move || {
        content();
        let _ = tx.send(());
    });
    let (api, done) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = api.send(ws());
    });
    // A missing upstream can otherwise multiply libc resolver retries by
    // both CM candidates. This helper exits after returning the verdict.
    let ok = done
        .recv_timeout(Duration::from_secs(8))
        .unwrap_or_else(|_| {
            println!("LIMIT cm");
            println!("warning Проверка WebSocket превысила общий лимит ожидания.");
            false
        });
    let budget = if ok {
        Duration::from_secs(8)
    } else {
        Duration::from_secs(3)
    };
    for _ in 0..2 {
        if rx
            .recv_timeout(budget.saturating_sub(start.elapsed()))
            .is_err()
        {
            println!("warning Время дополнительной проверки истекло.");
            break;
        }
    }
    println!("ONLINE {}", if ok { "ready" } else { "unavailable" });
    Ok(())
}
fn user_check() -> Result<String> {
    let mut cmd = network::unpriv("", &settings()?)?;
    // Only the startup helper uses faster retries against the loopback DNS
    // forwarder. This leaves Steam and launched games on their normal schedule.
    // Avoid spending three seconds before the first retry when an upstream
    // silently drops replies. Both upstreams remain on the same VPN route.
    out(cmd
        .env("RES_OPTIONS", "timeout:1 attempts:4")
        .arg(env::current_exe()?)
        .arg("_readiness"))
}
fn target(s: &str, alias: Ipv4Addr) -> Result<Ipv4Addr> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    let mut values = parts.windows(3).filter_map(|w| {
        if w[0].parse::<Ipv4Addr>().ok() != Some(alias) || w[1] != ":" {
            return None;
        }
        w[2].trim_end_matches([',', '}'])
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|v| probe::public(*v))
    });
    let ip = values
        .next()
        .ok_or_else(|| io::Error::other("DNS-адрес не подтверждён"))?;
    check(values.next().is_none(), "Неоднозначный адрес DNS")?;
    Ok(ip)
}
fn mapped(a: Ipv4Addr) -> Result<Ipv4Addr> {
    check(probe::alias(a), "Адрес вне диапазона SteamPipe")?;
    let raw = out(Command::new("/usr/bin/nft").args([
        "get",
        "element",
        "ip",
        "joy_steam",
        "targets",
        "{",
        &a.to_string(),
        "}",
    ]))?;
    target(&raw, a)
}
fn reserve(fields: &str) -> Result<()> {
    let (a, b) = fields
        .split_once(' ')
        .ok_or_else(|| io::Error::other("Неверная пара серверов"))?;
    let a = a.parse::<Ipv4Addr>().map_err(io::Error::other)?;
    let b = b.parse::<Ipv4Addr>().map_err(io::Error::other)?;
    let ip = mapped(b)?;
    check(a != b && mapped(a)? != ip, "Одинаковый сервер")?;
    network::nft(&format!(
        "add element ip joy_steam unavailable_https {{ {a} }}\n"
    ))?;
    println!("reserve steam-native 60s");
    Ok(())
}
pub fn ready() -> Result<()> {
    let report = user_check()?;
    for line in report.lines().filter(|s| !s.starts_with("RESERVE ")) {
        println!("{line}");
    }
    check(
        report.lines().any(|line| line == "ONLINE ready"),
        "Нет подтверждённого WebSocket Steam через VPN. Проверьте DNS и сеть. Прямой вход отключён.",
    )?;
    if let Some(fields) = report.lines().find_map(|s| s.strip_prefix("RESERVE "))
        && let Err(e) = reserve(fields)
    {
        eprintln!(
            "warning Резервный адрес не подтверждён. Steam выберет доступный сервер самостоятельно. {e}"
        );
    }
    if report
        .lines()
        .any(|l| matches!(l, "content unavailable" | "content rejected"))
    {
        eprintln!(
            "warning Контрольные загрузки недоступны. Онлайн работает, запуск клиента разрешён."
        );
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_observed_cache_hosts() {
        let line = |host: &str, bytes: u64| {
            format!("stats: (SteamCache, 1) {host}: {bytes} Bytes, 1 sec\n")
        };
        let text = line("cache1-abc2.steamcontent.com", 2000)
            + &line("cache2-fra2.steamcontent.com", 4000)
            + &line("cache21-fra2.steamcontent.com", 500)
            + &line("cache3-sfo2.steamcontent.com.example.com", 20)
            + &line("cache4-lon3.steamcontent.com", 0);
        assert_eq!(
            content_pair(&text),
            [
                "cache21-fra2.steamcontent.com",
                "cache1-abc2.steamcontent.com"
            ]
        );
        assert_eq!(content_pair(""), [FIRST_CDN, SECOND_CDN]);
        assert_eq!(
            content_pair(&line("cache1-tyo3.steamcontent.com", 4))[1],
            FIRST_CDN
        );
    }
    #[test]
    fn recent_pair() {
        let row = |s: &str| {
            format!("x Connect() starting connection (eNetQOSLevelHigh, {s}, WebSocket)\r\n")
        };
        let text = row("cmp1-tyo3.steamserver.net:27018")
            + &row("cmp2-sfo1.steamserver.net:443")
            + &row("cmp2-sfo1.steamserver.net:27019")
            + &row("cmp1-abc2.steamserver.net.example.org:443");
        assert_eq!(
            candidates(&text),
            vec![
                ("cmp2-sfo1.steamserver.net".into(), 27019),
                ("cmp1-tyo3.steamserver.net".into(), 27018)
            ]
        );
        assert_eq!(candidates("").len(), 2);
    }
    #[test]
    fn only_cm() {
        for value in [
            "127.0.0.1:443",
            "cmp1-abc2.steamserver.net:22",
            "cmp2-ff1.steamserver.net:443",
            "cmp2-abc1.steamserver.net:0443",
            "cmp2-abc1.steamserver.net:443/xx",
            "cmp1-abc1.steamserver.net@localhost:443",
            "cmp-xyz1.steamserver.net:443",
            "cmp1-юяx1.steamserver.net:443",
        ] {
            assert!(cm_node(value).is_none());
        }
    }
    #[test]
    fn exact_public_target() {
        let a = "198.18.96.2".parse().unwrap();
        assert!(target("elements = { 198.18.96.2 : 1.2.3.4 }", a).is_ok());
        for v in [
            "198.18.96.1 : 1.2.3.4",
            "198.18.96.2 : 127.0.0.1",
            "198.18.96.2 : 1.2.3.4 , 198.18.96.2 : 1.2.3.4",
            "198.18.96.2 : 198.18.96.1",
        ] {
            assert!(target(v, a).is_err());
        }
    }
}

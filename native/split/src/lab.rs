use super::*;
use network::{nft, unpriv};
use std::net::{SocketAddr, TcpStream, UdpSocket};
const TX: [&str; 5] = ["vpn_tx", "game_tx", "cdn_tx", "direct_tx", "blocked"];
fn count() -> Result<[u64; 7]> {
    let raw =
        out(Command::new("/usr/bin/nft").args(["list", "counters", "table", "ip", "joy_steam"]))?;
    let mut v = [0; 7];
    for (i, key) in TX.iter().chain(["wan_rx", "vpn_rx"].iter()).enumerate() {
        v[i] = raw
            .split_once(&format!("counter {key} {{"))
            .and_then(|(_, s)| s.split_once("packets "))
            .and_then(|(_, s)| s.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| io::Error::other("Нет счётчика"))?;
    }
    Ok(v)
}
fn delta(before: [u64; 7]) -> Result<[u64; 7]> {
    let after = count()?;
    Ok(std::array::from_fn(|i| after[i] - before[i]))
}
fn cpu() -> Result<u64> {
    let g = group()?;
    let b = base(&g)?;
    let s = fs::read_to_string(format!("/sys/fs/cgroup/{b}/cpu.stat"))?;
    s.lines()
        .find_map(|l| l.strip_prefix("usage_usec "))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("Нет cpu.stat"))
}
fn measure(label: &str, f: impl FnOnce() -> Result<()>) -> Result<()> {
    let before = cpu()?;
    let start = Instant::now();
    f()?;
    let t = start.elapsed().as_secs_f64();
    let used = cpu()? - before;
    let cpus = thread::available_parallelism()?.get();
    let pc = used as f64 / 1e4 / t;
    println!(
        "{label}: {t:.3}s cpu={used}us core={pc:.4}% total({cpus})={:.5}%",
        pc / cpus as f64
    );
    Ok(())
}
const BATCH: u64 = 100_000;
pub fn send(addr: &str, typ: &str) -> Result<()> {
    let g = group()?;
    check(
        ["auto", "direct", "vpn", "client"].iter().any(|k| {
            g.strip_suffix(k)
                .is_some_and(|p| base(&format!("{p}client")).is_ok())
        }) && ns("net")? == var("JOY_NET")?
            && (ip("-d link show dev jbwan")?.contains("dummy")
                || (typ == "echo"
                    && var("JOY_BENCH_HOST").is_ok()
                    && var("JOY_PARENT_net")? != var("JOY_BENCH_HOST")?)),
        "Только лаборатория",
    )?;
    let dest: SocketAddr = addr.parse().map_err(io::Error::other)?;
    check(
        matches!(
            dest.ip().to_string().as_str(),
            "192.0.2.1" | "10.1.1.1" | "198.18.96.1" | "198.18.96.2" | "2001:db8::1"
        ),
        "Только тестовые адреса",
    )?;
    if typ == "tcp" {
        let _ = TcpStream::connect_timeout(&dest, Duration::from_millis(12));
        return Ok(());
    }
    let sock = UdpSocket::bind(if dest.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    if typ == "echo" {
        sock.connect(dest)?;
        sock.set_read_timeout(Some(Duration::from_secs(2)))?;
        let start = Instant::now();
        for i in 1..=1000u64 {
            let mut msg = [0u8; 256];
            msg[..8].copy_from_slice(&i.to_be_bytes());
            sock.send(&msg)?;
            let mut reply = [0; 512];
            check(
                sock.recv(&mut reply)? == 256 && reply[..256] == msg,
                "Повреждён ответ",
            )?;
            thread::sleep(Duration::from_millis(i * 5).saturating_sub(start.elapsed()));
        }
        return Ok(());
    }
    if typ == "batch" || typ == "pace" {
        sock.connect(dest)?;
        let start = Instant::now();
        let packets = if typ == "batch" { BATCH } else { 1500 };
        for i in 1..=packets {
            sock.send(&[0; 256])?;
            if typ == "pace" {
                thread::sleep(Duration::from_millis(5 * i).saturating_sub(start.elapsed()))
            }
        }
    } else {
        let _ = sock.send_to(&[0; 256], dest);
    }
    Ok(())
}
fn fake(id: &str, prefix: &str, opts: &str, cmd: &str) -> Result<Command> {
    let mut c = unpriv(opts, "1 9999")?;
    c.env("HOME", var("RUNTIME_DIRECTORY")?)
        .arg(bin("joy-shell")?)
        .args(["--sample", id, "-c"])
        .arg(format!("{prefix}exec {cmd}"));
    Ok(c)
}
fn emit(id: &str, prefix: &str, opts: &str, dest: &str, typ: &str) -> Result<()> {
    let cmd = format!("_send {dest} {typ}");
    let mut c = if id == "client" {
        let mut c = unpriv("", "1 ")?;
        c.arg(env::current_exe()?).args(cmd.split_whitespace());
        c
    } else {
        fake(
            id,
            prefix,
            opts,
            &format!("'{}' {cmd}", env::current_exe()?.display()),
        )?
    };
    out(&mut c)?;
    Ok(())
}
pub fn baseline() -> Result<()> {
    measure("dummy baseline 100k", || {
        emit("client", "", "", "192.0.2.1:7786", "batch")
    })
}
fn case(id: &str, prefix: &str, opts: &str, dest: &str, typ: &str, expected: usize) -> Result<()> {
    let b = count()?;
    emit(id, prefix, opts, dest, typ)?;
    let d = delta(b)?;
    let mut want = [0; 7];
    if expected < 5 {
        want[expected] = 1
    }
    println!("probe {id} {prefix}{opts} {typ} {dest} {d:?}");
    check(d == want, "Неверный маршрут")
}
fn launcher_probe(prefix: &str, typ: &str) -> Result<()> {
    let path = Path::new(&var("RUNTIME_DIRECTORY")?).join("PlayGTAIV.exe");
    if !path.exists() {
        std::os::unix::fs::symlink(env::current_exe()?, &path)?;
    }
    let mut launch = fake(
        "12210",
        prefix,
        "",
        &format!("'{}' _send 192.0.2.1:7786 {typ}", path.display()),
    )?;
    out(&mut launch)?;
    Ok(())
}
pub fn run() -> Result<()> {
    for (prefix, expected) in [
        ("", [0, 0, 0, 1, 0, 0, 0]),
        ("viavpn ", [1, 0, 0, 0, 0, 0, 0]),
    ] {
        let b = count()?;
        launcher_probe(prefix, "tcp")?;
        check(delta(b)? == expected, "Неверный выход лаунчера")?;
    }
    println!("PASS launcher detected before TCP SYN, ViaVPN takes priority");
    // Replay the transport types from the Steam edition, including the first
    // TCP SYN, against a dummy destination. The production rule uses no ports.
    let ow = "2357570";
    for (typ, port) in [
        ("tcp", 80),
        ("tcp", 443),
        ("tcp", 1119),
        ("tcp", 3724),
        ("udp", 26512),
        ("udp", 443),
        ("tcp", 54321),
    ] {
        let dest = format!("192.0.2.1:{port}");
        case(ow, "", "", &dest, typ, 3)?;
        case(ow, "viavpn ", "", &dest, typ, 0)?;
        case("client", "", "", &dest, typ, 0)?;
    }
    case(ow, "", "2357570=vpn", "192.0.2.1:443", "tcp", 0)?;
    case("381210", "", "", "192.0.2.1:1119", "tcp", 0)?;
    case("1422450", "", "", "192.0.2.1:3724", "tcp", 0)?;
    let mut conflicting = fake("2357570,570", "", "", "/usr/bin/printenv JOY_MODE")?;
    check(out(&mut conflicting)? == "vpn", "Конфликт AppID Blizzard")?;
    println!("PASS Overwatch login, services, match, new ports, Steam and ViaVPN");
    nft("add element ip joy_steam targets { 198.18.96.1 : 192.0.2.1 }\n")?;
    for (id, port, k) in [
        ("381210", 7786, 1),
        ("1422450", 27023, 1),
        ("570", 54000, 1),
        ("0", 7786, 0),
        ("bad", 27032, 0),
        ("9999", 27032, 0),
        ("client", 7786, 0),
        ("570", 53, 0),
        ("570", 443, 0),
        ("570", 5353, 0),
    ] {
        case(id, "", "", &format!("192.0.2.1:{port}"), "udp", k)?;
    }
    for (id, prefix, opt, k) in [
        ("570", "viavpn ", "570=direct", 0),
        ("570", "/usr/local/bin/viavpn ", "", 0),
        ("570", "", "570=vpn", 0),
        ("570", "", "570=direct", 3),
        ("570", "novpn ", "", 3),
    ] {
        case(id, prefix, opt, "192.0.2.1:27032", "udp", k)?;
    }
    case("570", "", "", "10.1.1.1:7786", "udp", 0)?;
    case("570", "", "", "192.0.2.1:443", "tcp", 0)?;
    for (id, prefix, opt, k) in [
        ("client", "", "", 2),
        ("570", "viavpn ", "", 0),
        ("570", "", "", 0),
        ("570", "", "570=direct", 3),
    ] {
        case(id, prefix, opt, "198.18.96.1:443", "tcp", k)?;
    }
    case("client", "", "", "198.18.96.2:443", "tcp", 4)?;
    let mut privs = fake("570", "", "", "/usr/bin/cat /proc/self/status")?;
    let status = out(&mut privs)?;
    for line in ["CapEff:", "CapAmb:", "CapInh:"] {
        check(
            status.lines().any(|s| {
                s.strip_prefix(line)
                    .is_some_and(|v| v.trim() == "0000000000000000")
            }),
            "Привилегии клиента",
        )?;
    }
    for prefix in ["", "viavpn "] {
        let mut sample = fake(
            "1422450",
            prefix,
            "",
            "/usr/bin/printenv SteamAppId SteamGameId STEAM_COMPAT_APP_ID STEAM_COMPAT_DATA_PATH NOVPN_GAME_MODE NOVPN_GAME_ID",
        )?;
        let result = sample.output()?;
        check(
            result.status.code() == Some(1) && result.stdout.is_empty(),
            "От теста остались признаки запуска Steam",
        )?;
    }
    println!("PASS sample processes contain no Steam or NoVPN launch markers");
    let b = count()?;
    let commands = [("381210", ""), ("1422450", "viavpn "), ("client", "")];
    let jobs = commands
        .map(|(id, prefix)| thread::spawn(move || emit(id, prefix, "", "192.0.2.1:7786", "udp")));
    for j in jobs {
        j.join()
            .map_err(|_| io::Error::other("Поток остановлен"))??;
    }
    check(
        delta(b)? == [2, 1, 0, 0, 0, 0, 0],
        "Смешались параллельные запуски",
    )?;
    println!("PASS simultaneous auto + ViaVPN + Steam, no client capabilities");
    let mut conflict = fake("570,440", "", "570=direct", "/usr/bin/printenv JOY_MODE")?;
    check(out(&mut conflict)? == "vpn", "Конфликт AppID")?;
    let mut bad = fake("570", "", "", "/usr/bin/true")?;
    check(
        !bad.env("JOY_NET", "net:[0]").output()?.status.success(),
        "Подмена сети",
    )?;
    let mut via = fake("570", "", "570=direct", "/usr/bin/printenv JOY_MODE")?;
    check(
        out(via.env("NOVPN_ROUTE", "vpn"))? == "vpn",
        "Наследование ViaVPN",
    )?;
    let mut mixed = fake("570", "", "", "/usr/bin/true")?;
    check(
        !mixed.env("JOY_SETTINGS", "").output()?.status.success(),
        "Повреждение правил",
    )?;
    ip("-6 addr add 2001:db8::2/64 dev jbwan nodad")?;
    let tx6 = || -> Result<u64> {
        let text = fs::read_to_string("/proc/net/dev")?;
        text.lines()
            .find_map(|l| l.trim().strip_prefix("jbwan:"))
            .and_then(|s| s.split_whitespace().nth(9))
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| io::Error::other("Нет статистики"))
    };
    let first = tx6()?;
    case("570", "", "570=direct", "[2001:db8::1]:7786", "udp", 5)?;
    check(first == tx6()?, "IPv6 вышел")?;
    for (typ, total) in [("batch", BATCH), ("pace", 1500)] {
        let b = count()?;
        measure(typ, || emit("570", "", "", "192.0.2.1:7786", typ))?;
        check(
            delta(b)? == [0, total, 0, 0, 0, 0, 0],
            "Потери при нагрузке",
        )?;
    }
    ip("link set jbwan down")?;
    case(ow, "", "", "192.0.2.1:443", "tcp", 5)?;
    case(ow, "", "", "192.0.2.1:26512", "udp", 5)?;
    case("570", "", "", "192.0.2.1:7786", "udp", 5)?;
    case("client", "", "", "198.18.96.1:443", "tcp", 5)?;
    case("570", "viavpn ", "", "192.0.2.1:7786", "udp", 0)?;
    ip("link set jbwan up")?;
    ip("route replace default via 10.224.82.1 dev jbwan table 101")?;
    ip("link set jbvpn down")?;
    case("570", "viavpn ", "", "192.0.2.1:7786", "udp", 5)?;
    case("client", "", "", "192.0.2.1:443", "tcp", 5)?;
    case(ow, "viavpn ", "", "192.0.2.1:443", "tcp", 5)?;
    ip("route replace default via 10.224.82.1 dev jbwan")?;
    case("570", "viavpn ", "", "192.0.2.1:7786", "udp", 4)?;
    case("client", "", "", "192.0.2.1:443", "tcp", 4)?;
    case(ow, "viavpn ", "", "192.0.2.1:443", "tcp", 4)?;
    println!("PASS offline");
    Ok(())
}
pub fn blizzard_probe() -> Result<()> {
    let g = group()?;
    check(
        var("JOY_NET")? == ns("net")?
            && ["direct", "vpn"].iter().any(|mode| {
                g.strip_suffix(mode)
                    .is_some_and(|p| base(&format!("{p}client")).is_ok())
            }),
        "Проверка вне игровой группы",
    )?;
    let host = "account.battle.net";
    let code = probe::lookup(host, false)
        .and_then(|a| probe::head(host, a, Duration::from_secs(6), true))
        .map_err(|e| io::Error::other(e.label()))?;
    println!("{code}");
    Ok(())
}
pub fn online(full: bool, blizzard_via: Option<bool>) -> Result<()> {
    let Some(via) = blizzard_via else {
        online::ready()?;
        if full {
            println!("idle start");
            measure("idle", || {
                thread::sleep(Duration::from_secs(15));
                Ok(())
            })?;
        }
        return Ok(());
    };
    let name = "account.battle.net";
    let shell = if via {
        r#"viavpn exec "$@""#
    } else {
        r#"exec "$@""#
    };
    let mut c = unpriv("", &settings()?)?;
    c.arg(bin("joy-shell")?)
        .args(["--sample", "2357570", "-c", shell, "test"])
        .arg(env::current_exe()?)
        .arg("_battle");
    let b = count()?;
    println!("begin {name} via={via}");
    let code = out(&mut c)?;
    let d = delta(b)?;
    println!("HTTPS {name} via={via} HTTP={code} {d:?}");
    // DNS for Blizzard is shared even in direct mode.
    check(
        d[4] == 0
            && if !via {
                d[1] == 0 && d[2] == 0 && d[3] > 0 && d[5] > 0
            } else {
                d[0] > 0 && d[6] > 0 && d[1..4] == [0, 0, 0] && d[5] == 0
            },
        "Не подтверждён путь HTTPS",
    )
}

// Second isolated network, no host uplink. Both pasta bridges talk only to
// this private echo endpoint. Include the server and client in the CPU cost.
pub fn echo() -> Result<Links> {
    check(
        ns("net")? != var("JOY_BENCH_HOST")?
            && ip("-br link")?.lines().count() == 1
            && ip("-br link")?.starts_with("lo "),
        "Нужна отдельная сеть стенда",
    )?;
    for s in [
        "link set lo up",
        "link add testwan type dummy",
        "link set testwan up",
        "addr add 192.0.2.2/24 dev testwan",
        "route add default via 192.0.2.254 dev testwan",
    ] {
        ip(s)?;
    }
    let sock = UdpSocket::bind("127.0.0.1:7786")?;
    thread::spawn(move || {
        let mut buf = [0; 1024];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], peer);
        }
    });
    Ok(Links {
        wan: "testwan".into(),
        vpn: "lo".into(),
        indices: Default::default(),
    })
}
pub fn load() -> Result<()> {
    for (label, prefix, want) in [
        ("echo auto 200/s", "", [0, 1000, 0, 0, 0, 1000, 0]),
        ("echo ViaVPN 200/s", "viavpn ", [1000, 0, 0, 0, 0, 0, 1000]),
        (
            "echo launcher 200/s",
            "launcher",
            [0, 0, 0, 1000, 0, 1000, 0],
        ),
    ] {
        let b = count()?;
        measure(label, || {
            if prefix == "launcher" {
                launcher_probe("", "echo")
            } else {
                emit("570", prefix, "", "192.0.2.1:7786", "echo")
            }
        })?;
        let d = delta(b)?;
        println!("echo {d:?}");
        check(d == want, "Неверный путь или потеря ответов")?;
    }
    Ok(())
}

use super::*;
use std::os::unix::fs::PermissionsExt;
pub fn nft(text: &str) -> Result<()> {
    let mut c = Command::new("/usr/bin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    c.stdin.take().unwrap().write_all(text.as_bytes())?;
    check(c.wait()?.success(), "Невозможно применить правила")
}
fn arm() -> Result<()> {
    let g = group()?;
    let b = base(&g)?;
    for name in ["auto", "vpn", "direct"] {
        fs::create_dir(format!("/sys/fs/cgroup/{b}/{name}"))?;
    }
    ip("rule add fwmark 0x200/0xffc lookup 101 priority 110")?;
    ip("rule add fwmark 0x200/0xffc unreachable priority 111")?;
    nft(&include_str!("route.nft")
        .replace("@L@", &g.split('/').count().to_string())
        .replace("@B@", b))
}
fn configure(lab: bool) -> Result<()> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    check(line == "ready\n", "Нет родителя")?;
    for kind in ["user", "mnt", "net"] {
        let prev = var(&format!("JOY_PARENT_{kind}"))?;
        let parent = fs::read_to_string("/proc/self/status")?
            .lines()
            .find_map(|s| s.strip_prefix("PPid:"))
            .unwrap_or("")
            .trim()
            .parse::<u32>()
            .map_err(io::Error::other)?;
        check(
            ns(kind)? != prev
                && prev.starts_with(&format!("{kind}:["))
                && parent.to_string() == var("JOY_PARENT_PID")?,
            "Операция вне изолированной среды запрещена",
        )?;
    }
    base(&group()?)?;
    let start = Instant::now();
    loop {
        let devices = ip("-br link")?;
        let names: Vec<_> = devices
            .lines()
            .filter_map(|s| s.split_whitespace().next())
            .collect();
        check(
            names.iter().all(|n| matches!(*n, "lo" | "jbvpn" | "jbwan")),
            "Неизвестный интерфейс",
        )?;
        if lab || names.len() == 3 {
            break;
        }
        check(start.elapsed() < Duration::from_secs(6), "Нет интерфейсов")?;
        thread::sleep(Duration::from_millis(40));
    }
    ip("link set lo up")?;
    for (name, num, table) in [("jbvpn", 81, "main"), ("jbwan", 82, "101")] {
        if lab {
            ip(&format!("link add {name} type dummy"))?;
        }
        ip(&format!("link set {name} mtu 1380 up"))?;
        ip(&format!("addr add 10.224.{num}.2/24 dev {name}"))?;
        ip(&format!(
            "route add default via 10.224.{num}.1 dev {name} table {table}"
        ))?;
    }
    Ok(())
}
fn bind(name: &str, txt: &str) -> Result<()> {
    let dst = fs::canonicalize(Path::new("/etc").join(name))?;
    check(
        dst.starts_with("/etc") || dst.starts_with("/run/systemd/resolve"),
        "Неизвестный путь DNS",
    )?;
    let local = Path::new(&var("RUNTIME_DIRECTORY")?).join(name);
    fs::File::create_new(&local)?.write_all(txt.as_bytes())?;
    fs::set_permissions(&local, fs::Permissions::from_mode(0o444))?;
    out(Command::new("/usr/bin/mount")
        .args(["-n", "--bind"])
        .arg(&local)
        .arg(&dst))?;
    check(fs::read_to_string(dst)? == txt, "Ошибка частного DNS")
}
fn dns(tx: &Exit, rx: &mpsc::Receiver<(String, bool)>) -> Result<()> {
    bind(
        "resolv.conf",
        "nameserver 127.0.0.1\noptions timeout:3 attempts:2\n",
    )?;
    let mut nss = String::new();
    for l in fs::read_to_string("/etc/nsswitch.conf")?.lines() {
        nss.push_str(if l.starts_with("hosts:") {
            "hosts: files dns"
        } else {
            l
        });
        nss.push('\n');
    }
    check(nss.contains("hosts: files dns"), "NSS")?;
    bind("nsswitch.conf", &nss)?;
    watch(
        Command::new(bin("joy-dns")?).stdin(Stdio::null()).spawn()?,
        "joy-dns",
        tx,
    );
    watch(
        Command::new("/usr/bin/dnsmasq")
            .args([
                "--keep-in-foreground",
                "--listen-address=127.0.0.1",
                "--bind-interfaces",
                "--conf-file=/dev/null",
                "--no-resolv",
                "--no-hosts",
                "--no-poll",
                "--pid-file=",
                "--no-negcache",
                "--filter-AAAA",
                "--strict-order",
                "--fast-dns-retry=750,2300",
                &format!("--server={}", RESOLVERS[0]),
                &format!("--server={}", RESOLVERS[1]),
                "--server=/steamcontent.com/steampipe.akamaized.net/127.0.0.1#5301",
                "--cache-size=512",
                "--log-facility=-",
            ])
            .stdin(Stdio::null())
            .spawn()?,
        "dnsmasq",
        tx,
    );
    for _ in 0..120 {
        if let Ok((name, _)) = rx.try_recv() {
            return Err(io::Error::other(format!("Остановлено: {name}")));
        }
        let udp = fs::read_to_string("/proc/net/udp")?;
        if udp.contains("0100007F:0035") && udp.contains("0100007F:14B5") {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(io::Error::other("DNS не запустился"))
}
pub fn unpriv(opts: &str, global: &str) -> Result<Command> {
    let mut c = Command::new("/usr/bin/setpriv");
    c.args([
        "--no-new-privs",
        "--ambient-caps=-all",
        "--inh-caps=-all",
        "--",
    ]);
    for (k, _) in env::vars_os() {
        if k.as_encoded_bytes().starts_with(b"NOVPN_") {
            c.env_remove(k);
        }
    }
    for key in STEAM_HINTS {
        c.env_remove(key);
    }
    for k in [
        "SYSTEMD_NSS_RESOLVE_INTERFACE",
        "RES_OPTIONS",
        "LOCALDOMAIN",
        "LISTEN_PID",
        "LISTEN_FDS",
        "NOTIFY_SOCKET",
        "RUNTIME_DIRECTORY",
        "JOY_OUTER_NS",
        "JOY_PREFLIGHT",
        "JOY_MODE",
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "all_proxy",
    ] {
        c.env_remove(k);
    }
    c.env("JOY_NET", ns("net")?)
        .env("JOY_RULES", opts)
        .env("JOY_SETTINGS", global)
        .env("STEAM_GAME_LAUNCH_SHELL", bin("joy-shell")?)
        .env("STEAM_LAUNCH_WRAPPER_SCOPE", "0")
        .env("PRESSURE_VESSEL_SYSTEMD_SCOPE", "0")
        .stdin(Stdio::null());
    Ok(c)
}
pub fn inside(mode: &str, opts: &str) -> Result<()> {
    configure(mode == "lab")?;
    if mode == "lab" {
        lab::baseline()?;
    }
    arm()?;
    if let Err(e) = meter::serve() {
        eprintln!("Нет статистики сеанса: {e}");
    }
    if mode == "bench" {
        return lab::load();
    }
    if mode == "lab" {
        return lab::run();
    }
    let (tx, rx) = mpsc::channel();
    dns(&tx, &rx)?;
    println!("router ready");
    let opts = opts.to_owned();
    let game = mode.strip_prefix("game-").and_then(id);
    let blizzard_via = match mode {
        "check-blizzard" => Some(false),
        "check-blizzard-vpn" => Some(true),
        _ => None,
    };
    let mode_check = mode == "check" || blizzard_via.is_some();
    let mode = mode.to_owned();
    thread::spawn(move || {
        let job = || -> Result<()> {
            if let Some(game) = game {
                let mut cmd = unpriv(&opts, &settings()?)?;
                let child = cmd
                    .env("JOY_PREFLIGHT", "1")
                    .arg(bin("joy-shell")?)
                    .args([
                        "--sample",
                        &game.to_string(),
                        "-c",
                        "exec /usr/bin/printenv JOY_MODE",
                    ])
                    .status()?;
                return check(child.success(), "Проверка игрового маршрута не пройдена");
            }
            if mode == panel::PREFLIGHT {
                return panel::measure();
            }
            lab::online(mode_check, blizzard_via)?;
            if mode_check {
                return Ok(());
            }
            check(mode == "steam", "Неизвестный режим")?;
            panel::player_free()?;
            let mut cmd = unpriv(&opts, &settings()?)?;
            let mut child = cmd
                .env("JOY_PREFLIGHT", "1")
                .arg("/usr/bin/steam")
                .current_dir(var("HOME")?)
                .spawn()?;
            panel::record(&opts)?;
            check(child.wait()?.success(), "Ошибка Steam")
        };
        let res = job();
        if let Err(e) = &res {
            eprintln!("{e}")
        }
        let _ = tx.send(("job".into(), res.is_ok()));
    });
    let (name, ok) = rx.recv().map_err(io::Error::other)?;
    check(name == "job" && ok, &format!("Остановлено: {name}"))
}

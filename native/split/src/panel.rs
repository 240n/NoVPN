//! Read-only planning plus explicit commands for the private desktop. No
//! installation, application arguments, credentials, DNS logs or process names
//! are exchanged with the desktop. Reading a plan never contacts a server.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

// Both terminal and desktop launches compete for this single unit. A service
// with this name may never be replaced while populated, even if its GUI exits.
pub const UNIT: &str = STEAM_UNIT;
pub const PREFLIGHT: &str = "preflight";
const LIMIT: usize = 2048;
const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn steam_running() -> Result<bool> {
    // One snapshot on request. Do not require procps to open the settings
    // page. Look at process names only in the current user's session.
    let user = uid()?;
    for item in fs::read_dir("/proc")? {
        let item = item?;
        if !item
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let read = || -> Result<bool> {
            if item.metadata()?.uid() != user {
                return Ok(false);
            }
            let bytes = fs::read(item.path().join("stat"))?;
            Ok(is_client(&bytes))
        };
        match read() {
            Ok(true) => return Ok(true),
            Err(error) if !matches!(error.raw_os_error(), Some(2 | 3)) => return Err(error),
            _ => (),
        }
    }
    Ok(false)
}

fn is_client(stat: &[u8]) -> bool {
    let Some(first) = stat.iter().position(|&b| b == b' ') else {
        return false;
    };
    let Some(end) = stat.iter().rposition(|&b| b == b')') else {
        return false;
    };
    stat.get(first..=end) == Some(&b" (steam)"[..])
        && matches!(&stat[end+1..], [b' ',state,b' ',..] if !matches!(state, b'Z'|b'X'|b'x'))
}

fn root(uid: u32) -> PathBuf {
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{UNIT}.service"
    ))
}
fn runtime(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{uid}/{UNIT}"))
}
fn private(folder: &Path, uid: u32) -> Result<()> {
    let m = folder.symlink_metadata()?;
    check(
        m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0,
        "Проверьте права на каталог сеанса.",
    )
}
fn scoped(uid: u32) -> bool {
    fs::read_to_string(root(uid).join("cgroup.events"))
        .is_ok_and(|s| s.lines().any(|line| line == "populated 1"))
}
pub fn idle() -> Result<()> {
    check(
        !scoped(uid()?),
        "Сеанс уже открыт. Дождитесь выхода из Steam.",
    )?;
    check(
        !steam_running()?,
        "Steam уже запущен. Завершите его через меню Steam.",
    )
}
pub fn player_free() -> Result<()> {
    check(
        !steam_running()?,
        "Пока шла проверка, запустился другой Steam. Завершите его через меню Steam.",
    )
}
pub fn inputs(raw: &str) -> Result<()> {
    check(
        raw.len() <= 40960 && rules(raw)?.len() <= LIMIT,
        "Слишком много правил сеанса.",
    )
}
fn snapshot(data: &str) -> Result<BTreeMap<u32, Mode>> {
    inputs(data)?;
    rules(data)
}
// In the service's private RuntimeDirectory. Never display arbitrary service
// output as status. Only a strictly parsed list of overrides is written.
pub fn record(opts: &str) -> Result<()> {
    let uid = uid()?;
    let dir = runtime(uid);
    check(
        Path::new(&var("RUNTIME_DIRECTORY")?) == dir,
        "Неверный каталог сеанса",
    )?;
    check(
        Path::new("/sys/fs/cgroup").join(group()?) == root(uid).join("client"),
        "Неверная группа сеанса",
    )?;
    private(&dir, uid)?;
    let opts = snapshot(opts)?
        .into_iter()
        .map(|(id, m)| format!("{id}={}", m.name()))
        .collect::<Vec<_>>()
        .join(" ");
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("starting"))?;
    f.write_all(opts.as_bytes())?;
    drop(f);
    fs::rename(dir.join("starting"), dir.join("session"))
}
fn saved_opts(uid: u32) -> Result<BTreeMap<u32, Mode>> {
    let dir = runtime(uid);
    private(&dir, uid)?;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o4000) // Linux O_NOFOLLOW | O_NONBLOCK.
        .open(dir.join("session"))?;
    let m = f.metadata()?;
    check(
        m.is_file() && m.mode() & 0o077 == 0 && m.uid() == uid && m.len() <= 40960,
        "Неверный файл сеанса",
    )?;
    let mut data = String::new();
    f.take(40961).read_to_string(&mut data)?;
    snapshot(&data)
}

fn list(args: &[String]) -> Result<(BTreeSet<u32>, BTreeMap<u32, Mode>)> {
    let mut ids = BTreeSet::new();
    let mut opts = BTreeMap::new();
    check(args.len() <= LIMIT, "Слишком много игр в запросе.")?;
    for token in args {
        let (key, mode) = token
            .split_once('=')
            .map_or((token.as_str(), None), |(a, b)| (a, Some(b)));
        let n = id(key).ok_or_else(|| io::Error::other("Неверный AppID"))?;
        check(ids.insert(n), "Повтор AppID")?;
        if let Some(mode) = mode {
            let item = rules(&format!("{n}={mode}"))?;
            check(
                !mode.contains(char::is_whitespace) && item.len() == 1,
                "Неверный режим",
            )?;
            opts.insert(n, item[&n]);
        }
    }
    Ok((ids, opts))
}
fn preview(
    n: u32,
    wanted: Option<Mode>,
    global: &str,
    home: &Path,
    library: &launchers::Libraries,
) -> Result<Value> {
    let choice = wanted.map_or(String::new(), |m| format!("{n}={}", m.name()));
    let initial = decide(Some(n), None, &choice, global, home)?;
    let resolved = library.preview(initial, n);
    Ok(json!({
        "requested": wanted.map_or("",Mode::name),
        "mode": resolved.0.name(),
        "automatic": initial.0==Mode::Auto,
        "why": resolved.1, "source": initial.1,
        "locked": initial.1=="novpn-vpn",
    }))
}
fn dependencies() -> bool {
    [
        "pasta",
        "ip",
        "nft",
        "setpriv",
        "dnsmasq",
        "dig",
        "unshare",
        "mount",
        "systemd-run",
    ]
    .iter()
    .all(|n| {
        fs::metadata(Path::new("/usr/bin").join(n))
            .is_ok_and(|s| s.is_file() && s.mode() & 0o111 != 0)
    }) && Path::new("/sys/fs/cgroup/cgroup.controllers").is_file()
}
pub fn plan(args: &[String]) -> Result<Value> {
    let uid = uid()?;
    let (mut ids, mut opts) = list(args)?;
    let home = PathBuf::from(var("HOME")?);
    let global = settings()?;
    let active = scoped(uid);
    let (service, ttl) =
        automatic::overview().map_or(("error", 0), |(state, ttl)| (state.name(), ttl));
    let (protection, reasons) = if !active && matches!(service, "on" | "degraded" | "dns-down") {
        automatic::protection()
    } else {
        None
    }
    .unzip();
    let running = steam_running()?;
    let mut recorded = false;
    if active {
        opts.clear();
        if let Ok(choices) = saved_opts(uid) {
            opts = choices;
            recorded = true;
            ids.extend(opts.keys().copied());
        }
    }
    let links = Links::read();
    let mut rows = BTreeMap::new();
    let library = launchers::Libraries::read(&home);
    let mut damaged = false;
    for n in ids {
        let row=preview(n,opts.get(&n).copied(),&global,&home,&library).unwrap_or_else(|_|{
            damaged=true;
            json!({"mode":"error","why":"invalid","locked":true,"automatic":false,"requested":"","source":"invalid"})
        });
        rows.insert(n.to_string(), row);
    }
    let location_ok = !group()?.contains("novpn.slice") && env::var_os("NOVPN_ROUTE").is_none();
    let deps = dependencies();
    let steam = fs::metadata("/usr/bin/steam").is_ok_and(|f| f.is_file() && f.mode() & 0o111 != 0);
    let reason = if active {
        if !recorded {
            "Проверяем Steam перед запуском…"
        } else if running {
            "Для смены правил полностью закройте Steam."
        } else {
            "Сеанс открыт. Ожидаем клиент Steam."
        }
    } else if service == "on" {
        if running {
            "Правила применяются при запуске. Чтобы изменить режим открытого Steam, полностью закройте клиент и откройте снова."
        } else {
            "Готово. Откройте Steam из меню, автозапуска, терминала или по ссылке steam://."
        }
    } else if service == "waiting" {
        "Ждём сеть. До подтверждения VPN и прямого адаптера новые сетевые подключения Steam заблокированы."
    } else if service == "dns-down" {
        "DNS Steam недоступен. Запросы не перенаправляются другому серверу. Повторно включите разделение, если служба не восстановится."
    } else if service == "degraded" {
        "Один из маршрутов недоступен. Доступный маршрут продолжает работать, автоматического переключения нет."
    } else if service == "unsupported" {
        "Автоматическое разделение недоступно. Проверьте поддержку eBPF, BPF LSM и cgroup v2."
    } else if service == "error" {
        "Служба приложений не ответила. Обновите состояние и проверьте маршруты."
    } else if service == "off" {
        "Автоматическое разделение выключено. Действуют обычные правила NoVPN."
    } else if !location_ok {
        "Запустите менеджер без префиксов novpn и viavpn."
    } else if !deps {
        "Проверьте зависимости и доступ к cgroup v2."
    } else if links.is_err() {
        "Для запуска нужны активный VPN в режиме TUN и прямой маршрут NoVPN."
    } else if running {
        "Откройте меню Steam и выберите «Выход». Затем обновите состояние."
    } else if !steam {
        "Не найден нативный клиент Steam."
    } else if damaged {
        "Исправьте повреждённое правило игры в NoVPN."
    } else {
        ""
    };
    let allowed = matches!(service, "absent" | "unsupported")
        && location_ok
        && deps
        && links.is_ok()
        && !active;
    let generation = links
        .as_ref()
        .map(|l| l.indices.each_ref().map(|s| s.trim().to_owned()))
        .unwrap_or_default();
    let (wan, vpn) = links.map_or_else(|_| (String::new(), String::new()), |l| (l.wan, l.vpn));
    Ok(json!({
        "version":VERSION, "schema":1,"generation":generation,"automatic":service,"downloadTtl":ttl,"wan":wan,"vpn":vpn,"active":active,
        "recorded":recorded,"running":running,"canTest":allowed,
        "canStart":allowed && !running && steam && !damaged,
        "message":reason, "games":rows,"protection":protection, "protectionReasons":reasons,
    }))
}

// These additional counters exist only during an explicit one-shot test.
// Postrouting follows the filtering chain. Count actual TCP in both directions
// and track DNS separately from client TCP. Loopback is excluded. Nothing per-packet
// is added to a normal game session.
pub fn measure() -> Result<()> {
    network::nft(
        r#"table ip joy_evidence {
        counter tunnel_out {}
        counter tunnel_in {}
        counter edge_out {}
        counter edge_in {}
        counter resolver_out {}
        counter resolver_in {}
        chain tx {
            type filter hook postrouting priority 10; policy accept;
            oifname "jbvpn" ct mark 0x204 tcp dport { 443, 27017-27025 } counter name tunnel_out
            oifname "jbwan" ct mark 0x202 ct status dnat tcp dport 443 counter name edge_out
            oifname "jbvpn" meta l4proto { tcp, udp } th dport 53 counter name resolver_out
        }
        chain rx {
            type filter hook input priority 10; policy accept;
            iifname "jbvpn" ct mark 0x204 tcp sport { 443, 27017-27025 } counter name tunnel_in
            iifname "jbwan" ct mark 0x202 ct status dnat tcp sport 443 counter name edge_in
            iifname "jbvpn" meta l4proto { tcp, udp } th sport 53 counter name resolver_in
        }
    }
"#,
    )?;
    let result = online::ready();
    let raw = out(Command::new("/usr/bin/nft").args([
        "list",
        "counters",
        "table",
        "ip",
        "joy_evidence",
    ]))?;
    for (name, label) in [("tunnel", "vpn"), ("edge", "direct"), ("resolver", "dns")] {
        let tx = meter::bytes(&raw, &format!("{name}_out"))?;
        let rx = meter::bytes(&raw, &format!("{name}_in"))?;
        println!("proof {label} {tx} {rx}");
    }
    result
}

// A deliberately small protocol: HTML, DNS names, full IPs, logs, arbitrary
// stderr and account information never cross into the user interface.
fn result_code(s: &str) -> bool {
    matches!(
        s,
        "timeout" | "transport" | "dns" | "tls-verification" | "protocol" | "ok"
    ) || s
        .strip_prefix("http-")
        .unwrap_or(s)
        .parse::<u16>()
        .is_ok_and(|n| (100..=599).contains(&n))
}
fn probes(stdout: &str, success: bool) -> Value {
    let mut events = Vec::new();
    let mut ready = false;
    let mut limited = false;
    let mut paths = BTreeMap::new();
    for line in stdout.lines().take(40) {
        if let Some(record) = line.strip_prefix("proof ") {
            let mut fields = record.split_ascii_whitespace();
            if let (Some(key @ ("vpn" | "direct" | "dns")), Some(tx), Some(rx), None) = (
                fields.next(),
                fields.next().and_then(|v| v.parse::<u64>().ok()),
                fields.next().and_then(|v| v.parse::<u64>().ok()),
                fields.next(),
            ) {
                paths.insert(key, json!({"tx":tx, "rx":rx}));
            }
            continue;
        }
        if line == "LIMIT cm" {
            limited = true;
            continue;
        }
        if line == "ONLINE ready" {
            ready = true;
            continue;
        }
        let mut words = line.split_ascii_whitespace();
        if words.next() != Some("probe") {
            continue;
        }
        let Some(key) = words.next() else { continue };
        if !matches!(
            key,
            "cm1" | "cm2" | "store" | "cdn1" | "cdn2" | "cdn1-retry"
        ) {
            continue;
        }
        let path = if key.starts_with("cdn") {
            "direct"
        } else {
            "vpn"
        };
        if key != "cdn1-retry" {
            words.next();
        }
        if words.next() != Some(path) {
            continue;
        }
        let Some(code) = words
            .next()
            .and_then(|v| v.strip_prefix("result="))
            .filter(|s| result_code(s))
        else {
            continue;
        };
        let Some(ms) = words
            .next()
            .and_then(|v| v.strip_prefix("ms="))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if words.next().is_none() {
            events.push(json!({"key":key,"path":path,"code":code,"ms":ms}));
        }
    }
    let cm = events
        .iter()
        .any(|item| (item["key"] == "cm1" || item["key"] == "cm2") && item["code"] == "101");
    let via = paths
        .get("vpn")
        .is_some_and(|p| ["rx", "tx"].iter().all(|k| p[*k].as_u64().unwrap_or(0) > 0));
    json!({"version":VERSION,"schema":1,"online":success&&ready&&cm&&via&&!limited,"limited":limited,"attempts":events,"paths":paths})
}

pub fn inspect(mut runner: Command) -> Result<()> {
    let result = runner.output()?;
    let raw = String::from_utf8_lossy(&result.stdout);
    println!("{}", probes(&raw, result.status.success()));
    Ok(())
}

pub fn launch(mut runner: Command) -> Result<()> {
    let status = runner.stdin(Stdio::null()).stdout(Stdio::null()).status()?;
    check(
        status.success(),
        "Служба не запустилась. Проверьте, не открыт ли второй сеанс.",
    )?;
    let mut seen = false;
    let started = Instant::now();
    let uid = uid()?;
    // Only the foreground request waits for the start handshake. The client
    // and its children are owned by systemd and never by the GUI process.
    while started.elapsed() < Duration::from_secs(26) {
        if scoped(uid) {
            seen = true;
            if saved_opts(uid).is_ok() {
                println!("{}", json!({"version":VERSION,"schema":1,"accepted":true}));
                return Ok(());
            }
        } else if seen || started.elapsed() > Duration::from_secs(3) {
            return Err(io::Error::other(
                "Сеанс завершился при запуске. Проверьте связь со Steam и закройте другие копии клиента.",
            ));
        }
        thread::sleep(Duration::from_millis(150));
    }
    Err(io::Error::other(
        "Запуск пока не подтверждён. Обновите состояние перед повторной попыткой.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_name_requires_exact_live_process() {
        assert!(is_client(b"53 (steam) S 1 1"));
        for line in [
            "53 (steamwebhelper) R 1",
            "53 (steam) Z 1",
            "53 (steam) X 1",
            "53 (steam) R more) S 1",
            "53 (Steam) S 1",
            "",
        ] {
            assert!(!is_client(line.as_bytes()), "{line}");
        }
    }
    #[test]
    fn bounded_appids_and_overrides() {
        let (ids, map) = list(&["42".into(), "21=direct".into(), "3=vpn".into()]).unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(map.len(), 2);
        for raw in [
            "1=",
            "1=direct 3=vpn",
            "1=direct ",
            "-1",
            "1=direct;id",
            "1=--help",
            "1=invalid",
            "1=direct=true",
            "../2",
        ] {
            assert!(list(&[raw.into()]).is_err(), "{raw}");
        }
        assert!(list(&["42".into(), "42=auto".into()]).is_err());
        assert!(list(&vec!["7".into(); LIMIT + 1]).is_err());
    }
    #[test]
    fn preview_obeys_vpn_and_automatic_launcher_rules() {
        let h = Path::new("/nonexistent");
        let libs = launchers::Libraries::read(h);
        let p = preview(launchers::OVERWATCH, None, "1 ", h, &libs).unwrap();
        assert_eq!(p["mode"], "direct");
        assert_eq!(p["automatic"], true);
        let p = preview(
            launchers::OVERWATCH,
            Some(Mode::Direct),
            "1 2357570",
            h,
            &libs,
        )
        .unwrap();
        assert_eq!(p["locked"], true);
        assert_eq!(p["mode"], "vpn");
        let p = preview(570, Some(Mode::Direct), "0 ", h, &libs).unwrap();
        assert_eq!(p["mode"], "vpn");
        assert_eq!(preview(570, None, "1 ", h, &libs).unwrap()["mode"], "auto");
    }
    #[test]
    fn do_not_count_cached_or_unrelated_success_as_steam() {
        let sample = "probe cm1 hidden:443 vpn result=timeout ms=455\nprobe cm2 hidden:443 vpn result=101 ms=236\nprobe cdn1 alias direct result=200 ms=101\nprobe store secret vpn result=http-403 ms=100\nONLINE ready\nproof vpn 520 611\nproof direct 612 721\n";
        let d = probes(sample, true);
        assert_eq!(d["online"], true);
        assert_eq!(d["paths"]["direct"]["rx"], 721);
        assert_eq!(d["limited"], false);
        assert_eq!(
            probes(&format!("{sample}LIMIT cm\n"), true)["online"],
            false
        );
        for fake in [
            "proof vpn 0 32",
            "proof vpn 33 0",
            "proof vpn 12 23 extras",
            "proof vpn -1 1",
            "",
        ] {
            assert_eq!(
                probes(&sample.replace("proof vpn 520 611", fake), true)["online"],
                false
            );
        }
        assert_eq!(d["attempts"].as_array().unwrap().len(), 4);
        assert!(!d.to_string().contains("hidden") && !d.to_string().contains("secret"));
        assert_eq!(probes(sample, false)["online"], false);
        assert_eq!(
            probes("probe cm1 wrong direct result=101 ms=3\nONLINE ready", true)["online"],
            false
        );
        assert_eq!(
            probes("probe cm1 wrong vpn result=101 ms=3", true)["online"],
            false
        );
        assert_eq!(
            probes("probe cm1 x vpn result=<html> ms=3\nONLINE ready", true)["online"],
            false
        );
    }
}

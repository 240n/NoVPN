#![forbid(unsafe_code)]
mod automatic;
mod lab;
mod meter;
mod network;
mod online;
mod panel;
mod preference;
use joy_boy::{
    assignments::{id, iface},
    *,
};
use std::{
    env, fs,
    io::{self, BufRead, Result, Write},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::mpsc::{self, Sender},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
fn bin(name: &str) -> Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name(name))
}
fn out(cmd: &mut Command) -> Result<String> {
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{:?}: {}",
            cmd.get_program(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().into())
}
fn ip(s: &str) -> Result<String> {
    out(Command::new("/usr/bin/ip").args(s.split_whitespace()))
}
fn uid() -> Result<u32> {
    let u = fs::metadata("/proc/self")?.uid();
    check(u != 0, "Нужен обычный пользователь")?;
    Ok(u)
}
fn route(s: &str) -> Result<String> {
    let r = ip(s)?;
    let mut words = r.split_whitespace();
    let dev = words
        .find(|&v| v == "dev")
        .and_then(|_| words.next())
        .unwrap_or("");
    check(iface(dev), "Нет маршрута")?;
    Ok(dev.to_owned())
}
#[derive(Debug, PartialEq, Eq)]
struct Links {
    wan: String,
    vpn: String,
    indices: [String; 2],
}
impl Links {
    fn read() -> Result<Self> {
        let wan = fs::read_to_string("/run/novpn/iface")?.trim().to_owned();
        let vpn = route("-4 route get 1.1.1.1")?;
        check(
            iface(&wan)
                && wan != "lo"
                && wan != vpn
                && fs::metadata(format!("/sys/class/net/{vpn}/tun_flags")).is_ok(),
            "Нужен активный TUN VPN и отдельный WAN",
        )?;
        let conf = assignments::parse(&fs::read_to_string("/etc/novpn.conf")?)?;
        let mark = conf.get("MARK").map_or("0x2024", String::as_str);
        check(
            u32::from_str_radix(mark.trim_start_matches("0x"), 16).is_ok()
                && route(&format!("-4 route get 1.1.1.1 mark {mark}"))? == wan,
            "Маршрут NoVPN недоступен",
        )?;
        let index = |d: &str| -> Result<String> {
            let p = Path::new("/sys/class/net").join(d);
            check(
                fs::read_to_string(p.join("carrier"))?.trim() == "1",
                "Нет связи",
            )?;
            fs::read_to_string(p.join("ifindex"))
        };
        Ok(Self {
            indices: [index(&wan)?, index(&vpn)?],
            wan,
            vpn,
        })
    }
}
// The transient unit owns all descendants. On ANY critical exit systemd
// reaps the entire cgroup (including the other namespace) and runtime dir.
type Exit = Sender<(String, bool)>;
fn watch(mut p: Child, label: &str, tx: &Exit) {
    let tx = tx.clone();
    let name = label.to_owned();
    thread::spawn(move || {
        let ok = p.wait().is_ok_and(|s| s.success());
        let _ = tx.send((name, ok));
    });
}
fn monitor(links: Links, tx: Exit) -> Result<()> {
    let mut p = Command::new("/usr/bin/ip")
        .args(["-4", "monitor", "link", "route", "rule"])
        .stdout(Stdio::piped())
        .spawn()?;
    let pipe = p.stdout.take().unwrap();
    watch(p, "ip monitor", &tx);
    thread::spawn(move || {
        for event in io::BufReader::new(pipe).lines() {
            if event.is_err() || !Links::read().is_ok_and(|cur| cur == links) {
                break;
            }
        }
        let _ = tx.send(("изменились интерфейсы или маршрут VPN".into(), false));
    });
    Ok(())
}
fn outer(mode: &str, opts: &str) -> Result<()> {
    base(&group()?)?;
    let (tx, rx) = mpsc::channel();
    let net = ns("net")?;
    let mut c = Command::new("/usr/bin/unshare");
    c.args([
        "--user",
        "--map-current-user",
        "--mount",
        "--net",
        "--keep-caps",
        "--propagation",
        "private",
    ])
    .arg(env::current_exe()?)
    .args(["_inside", mode, opts])
    .env("JOY_OUTER_NS", &net)
    .env("JOY_PARENT_PID", process::id().to_string());
    for n in ["net", "user", "mnt"] {
        c.env(format!("JOY_PARENT_{n}"), ns(n)?);
    }
    let links = if mode == "bench" {
        Some(lab::echo()?)
    } else if mode == "lab" {
        None
    } else {
        Some(Links::read()?)
    };
    if let Some(ref pair) = links {
        c.env("JOY_WAN", &pair.wan).env("JOY_VPN", &pair.vpn);
    } else {
        c.env("JOY_WAN", "jbwan").env("JOY_VPN", "jbvpn");
    }
    let mut child = c.stdin(Stdio::piped()).spawn()?;
    let pid = child.id();
    let mut input = child.stdin.take().unwrap();
    watch(child, "session", &tx);
    if let Some(links) = links {
        let start = Instant::now();
        while ["net", "user", "mnt"].iter().any(|n| {
            fs::read_link(format!("/proc/{pid}/ns/{n}")).ok()
                == fs::read_link(format!("/proc/self/ns/{n}")).ok()
        }) {
            check(
                start.elapsed() < Duration::from_secs(5),
                "Не создано сетевое пространство",
            )?;
            thread::sleep(Duration::from_millis(20));
        }
        for (name, dev, sub) in [("jbvpn", &links.vpn, 81), ("jbwan", &links.wan, 82)] {
            let mut bridge = Command::new("/usr/bin/pasta");
            if mode == "bench" {
                bridge.args(["--map-host-loopback", "192.0.2.1"]);
            }
            let p = bridge
                .args([
                    "-q",
                    "-f",
                    "-4",
                    "--userns",
                    &format!("/proc/{pid}/ns/user"),
                    "--netns",
                    &format!("/proc/{pid}/ns/net"),
                    "-I",
                    name,
                    "-a",
                    &format!("10.224.{sub}.2/24"),
                    "-g",
                    &format!("10.224.{sub}.1"),
                    "-i",
                    &links.wan,
                    "--outbound-if4",
                    if mode == "bench" { "lo" } else { dev },
                    "-m",
                    "1380",
                    "--no-map-gw",
                    "-D",
                    "1.1.1.1",
                    "--no-dhcp",
                    "--no-ndp",
                    "--no-dhcpv6",
                    "--no-ra",
                    "-t",
                    "none",
                    "-u",
                    "none",
                    "-T",
                    "none",
                    "-U",
                    "none",
                ])
                .stdin(Stdio::null())
                .spawn()?;
            watch(p, name, &tx);
        }
        if mode != "bench" {
            monitor(links, tx.clone())?;
        }
    }
    writeln!(input, "ready")?;
    drop(input);
    let (name, ok) = rx.recv().map_err(io::Error::other)?;
    check(name == "session" && ok, &format!("Остановлено: {name}"))
}
fn launch(action: &str, opts: &str) -> Result<()> {
    panel::inputs(opts)?;
    let detached = action == "start";
    let mode = if detached { "steam" } else { action };
    if mode == "steam" {
        panel::idle()?;
    }
    if mode != "lab" && mode != "bench" {
        check(
            !group()?.contains("novpn.slice") && env::var_os("NOVPN_ROUTE").is_none(),
            "Запускайте разделение Steam отдельно от NoVPN/ViaVPN",
        )?;
        Links::read()?;
        settings()?;
    }
    let num = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
        % 1_000_000_000_000;
    let unit = if mode == "steam" {
        panel::UNIT.to_owned()
    } else {
        format!("joyboy-{:012}", num.max(2))
    };
    let mut runner = Command::new("/usr/bin/systemd-run");
    runner.args(["--user", "--collect", "--expand-environment=no"]);
    if mode != "steam" {
        runner.args([
            "-p",
            &format!(
                "UnsetEnvironment={} NOVPN_GAME_ID NOVPN_GAME_MODE NOVPN_STEAM_CLIENT",
                STEAM_HINTS.join(" ")
            ),
        ]);
    }
    if detached {
        runner.args([
            "--quiet",
            "--service-type=exec",
            "-p",
            "StandardOutput=null",
            "-p",
            "StandardError=null",
        ]);
    } else {
        runner.args(["--pipe", "--wait"]);
    }
    if mode == panel::PREFLIGHT || mode.starts_with("game-") {
        runner.args(["-p", "RuntimeMaxSec=42s"]);
    }
    runner.args([
        "-p",
        "Delegate=yes",
        "-p",
        "DelegateSubgroup=client",
        "-p",
        "KillMode=control-group",
        "-p",
        "TimeoutStopSec=3s",
        "-p",
        "RuntimeDirectoryMode=0700",
        "-p",
        &format!("RuntimeDirectory={unit}"),
        &format!("--unit={unit}"),
        "--",
    ]);
    if mode == "bench" {
        runner.args([
            "/usr/bin/unshare",
            "--user",
            "--map-current-user",
            "--net",
            "--keep-caps",
            "/usr/bin/env",
            &format!("JOY_BENCH_HOST={}", ns("net")?),
        ]);
    }
    runner.arg(env::current_exe()?).args(["_outer", mode, opts]);
    if detached {
        panel::launch(runner)
    } else if mode == panel::PREFLIGHT {
        panel::inspect(runner)
    } else {
        Err(runner.exec())
    }
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let a = args.first().map_or("", String::as_str);
    match a {
        "_battle" if args.len() == 1 => lab::blizzard_probe()?,
        "_readiness" if args.len() == 1 => online::inspect()?,
        "_send" if args.len() == 3 => lab::send(&args[1], &args[2])?,
        "steam-refresh" if args.len() == 1 => {
            // Only the systemd.path helper coalesces a burst of manifest
            // renames. No timer for game launch, manual edits or sockets.
            thread::sleep(Duration::from_millis(60));
            preference::refresh(false)?;
        }
        "steam-state" | "steam-sync" if args.len() == 1 => {
            println!("{}", automatic::command(a == "steam-sync")?)
        }
        "preference" => {
            uid()?;
            println!("{}", preference::command(&args[1..])?);
        }
        "start-saved" if args.len() == 2 => preference::start(&args[1])?,
        "plan" => println!("{}", panel::plan(&args[1..])?),
        "preflight" if args.len() == 1 => {
            uid()?;
            launch(panel::PREFLIGHT, "")?
        }
        "--version" => println!("NoVPN Steam Split {}", env!("CARGO_PKG_VERSION")),
        "explain" if args.len() >= 2 => {
            let n = id(&args[1]).ok_or_else(|| io::Error::other("Неверный AppID"))?;
            let (m, s) = decide(
                Some(n),
                None,
                &args[2..].join(" "),
                &settings()?,
                Path::new(&var("HOME")?),
            )?;
            let (m, s) = launchers::resolve((m, s), Some(n), "", Path::new(&var("HOME")?));
            println!("{n} {} ({s})", m.name())
        }
        "check-game" if args.len() >= 2 => {
            uid()?;
            let n = id(&args[1]).ok_or_else(|| io::Error::other("Неверный AppID"))?;
            launch(&format!("game-{n}"), &args[2..].join(" "))?
        }
        "check-blizzard" | "check-blizzard-vpn" if args.len() == 1 => {
            uid()?;
            launch(a, "")?
        }
        "bench" | "lab" | "check" | "steam" | "start" => {
            uid()?;
            launch(a, &args[1..].join(" "))?
        }
        "_inside" | "_outer"
            if args.len() == 3
                && (args[1].strip_prefix("game-").and_then(id).is_some()
                    || matches!(
                        args[1].as_str(),
                        "lab"
                            | "steam"
                            | "preflight"
                            | "check"
                            | "check-blizzard"
                            | "check-blizzard-vpn"
                            | "bench"
                    )) =>
        {
            uid()?;
            rules(&args[2])?;
            if a == "_outer" {
                outer(&args[1], &args[2])?
            } else {
                network::inside(&args[1], &args[2])?
            }
        }
        _ => {
            println!(
                "joy-boy steam-state | steam-sync | preference [REV on|off|clear|APPID mode] | start-saved REV | plan [APPID[=режим] …] | preflight | start [APPID=режим …] | lab | bench | check | check-blizzard | check-blizzard-vpn | check-game APPID [APPID=режим …] | explain APPID [APPID=режим …] | steam [APPID=auto|vpn|direct …]"
            );
            check(matches!(a, "" | "--help"), "Неизвестная команда")?
        }
    }
    Ok(())
}

//! One-shot network and session operations, CLI and socket-activated workers.
//! Only the independent network and Steam observers run continuously.
#[path = "../apps/mod.rs"]
mod apps;
#[path = "../assignments.rs"]
mod assignments;
mod browsers;
mod chromium;
mod cli;
mod config;
mod dns;
#[path = "../dns_mode.rs"]
mod dns_mode;
#[path = "../dns_policy.rs"]
mod dns_policy;
#[path = "../dns_tunnels.rs"]
mod dns_tunnels;
mod domains;
mod engine;
mod games;
#[path = "../groups.rs"]
mod groups;
#[path = "../happ_rules.rs"]
mod happ_rules;
mod json;
mod network;
#[path = "../nft.rs"]
mod nft;
#[path = "../open_flags.rs"]
mod open_flags;
mod torrent;
mod traffic;
mod tunnel_owners;
// net-watch also exposes render() as a standalone compatibility command.
mod filter;
mod policy;
#[allow(dead_code)]
#[path = "../route_guard.rs"]
mod route_guard;
mod rtnl;
mod session;
#[path = "../socket_mark.rs"]
mod socket_mark;
mod support;

use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read},
    os::unix::process::CommandExt,
    path::Path,
    process::{self, Command},
};
use support::{store, unlink};

pub const CORE: &str = "/usr/local/lib/novpn/novpn-core";
pub fn scope(args: &[OsString]) -> Command {
    let mut cmd = Command::new("/usr/bin/systemd-run");
    cmd.args(["--user", "--scope", "--quiet", "--collect"]);
    if args.iter().any(|s| s.as_encoded_bytes().contains(&b'$')) {
        cmd.arg("--expand-environment=no");
    }
    cmd
}

pub fn read(path: impl AsRef<Path>) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(x) => Ok(x.trim().to_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}
unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
}
pub fn uid() -> u32 {
    unsafe { getuid() }
}
pub fn euid() -> u32 {
    unsafe { geteuid() }
}
pub fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

fn run(args: &[OsString]) -> io::Result<()> {
    if args == [OsStr::new("--supports-happ-dns")] {
        println!("happ-dot-v1");
        return Ok(());
    }
    if args == [OsStr::new("--supports-adapter-dns")] {
        println!("adapter-dot-v1");
        return Ok(());
    }
    if args == [OsStr::new("--version")] {
        println!("NoVPN Core v{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // The installer can verify the exact bytes with the installed parser
    // before stopping any service. No writes or privileged paths here.
    if args == [OsStr::new("--check-config")] {
        let mut input = String::new();
        io::stdin()
            .take(256 * 1024 + 1)
            .read_to_string(&mut input)?;
        config::Config::parse(&input)?;
        return Ok(());
    }
    let Some((cmd, rest)) = args.split_first() else {
        return Err(invalid());
    };
    let cmd = cmd.to_str().ok_or_else(invalid)?;
    let (cmd, params) = if let Some(action) = cmd.strip_prefix('@') {
        // Linux passes the interpreter option, the entry-point path, then argv.
        (action, rest.get(1..).ok_or_else(invalid)?)
    } else {
        (cmd, rest)
    };
    if cmd == "cli" {
        return cli::run(params);
    }
    if cmd == "launch-encrypted-dns" || cmd == "launch-system-dns" {
        return cli::start(params, Some(cmd == "launch-system-dns"));
    }
    if cmd == "dns-system" {
        return torrent::mount_dns(params, true);
    }
    if cmd == "torrent" {
        return torrent::run(params);
    }
    let words = params
        .iter()
        .map(|s| s.to_str().ok_or_else(invalid))
        .collect::<io::Result<Vec<_>>>()?;
    let args = words.as_slice();
    match (cmd, args) {
        ("apps", args) => apps::run(args),
        ("browsers", known) => browsers::report(known),
        ("network" | "route", _) => network::run(args),
        ("dispatcher", _) => network::dispatcher(args),
        ("dns", []) => dns::run(),
        ("dns", ["serve"]) => dns::serve(),
        ("dns", ["stopped"]) => dns::stopped(),
        ("traffic", [account]) => traffic::serve(assignments::id(account).ok_or_else(invalid)?),
        ("watch", [account]) => {
            support::root()?;
            assignments::id(account).ok_or_else(invalid)?;
            let cfg = config::Config::load()?;
            if !cfg.games {
                return Ok(());
            }
            Err(Command::new("/usr/local/lib/novpn/novpn-steam-rs")
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .args([
                    "--service",
                    account,
                    &cfg.mark_text,
                    if cfg.bpf { "1" } else { "0" },
                    &cfg.steam_via,
                ])
                .exec())
        }
        _ => Err(invalid()),
    }
}
fn main() {
    if let Err(e) = run(&env::args_os().skip(1).collect::<Vec<_>>()) {
        eprintln!("NoVPN: {e}");
        process::exit(if e.kind() == io::ErrorKind::NotFound {
            127
        } else {
            1
        });
    }
}

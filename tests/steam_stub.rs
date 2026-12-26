//! Test-only host for the production Steam decision code. Supply two
//! temporary files and print the arguments at the pre-socket boundary.
#[path = "../native/src/assignments.rs"]
mod assignments;
#[path = "../native/src/steam.rs"]
mod steam;
use std::env;
use std::ffi::OsString;
use std::path::Path;
fn main() {
    let args: Vec<OsString> = env::args_os().collect();
    let dir = Path::new(&args[0]).parent().unwrap();
    let conf = dir.join("novpn.conf");
    let device = dir.join("iface");
    let offset = if args[1] == "--steam" { 2 } else { 1 };
    let checked = steam::prepare(
        &args[0],
        &args[offset..],
        &[conf.to_str().unwrap()],
        &[device.to_str().unwrap()],
    )
    .unwrap();
    for arg in &checked[1..] {
        println!("{}", arg.to_str().unwrap());
    }
    for key in [
        "NOVPN_DNS",
        "SYSTEMD_NSS_RESOLVE_INTERFACE",
        "PRESSURE_VESSEL_SYSTEMD_SCOPE",
    ] {
        println!("{}", env::var(key).unwrap_or_else(|_| "none".into()));
    }
}

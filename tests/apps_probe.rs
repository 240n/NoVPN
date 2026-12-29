//! Guest-only socket probe. No resolver or network library is called before
//! the first raw socket(). Timestamps use the same monotonic clock as eBPF.
use std::{
    env, fs,
    io::{Read, Write},
    net::{TcpStream, UdpSocket},
    os::{fd::FromRawFd, raw::c_int},
    process,
};
#[repr(C)]
#[derive(Default)]
struct Time {
    s: i64,
    ns: i64,
}
unsafe extern "C" {
    fn clock_gettime(id: i32, out: *mut Time) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut u8, len: *mut u32) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn getuid() -> u32;
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u64) -> i32;
}
fn now(id: i32) -> u64 {
    let mut t = Time::default();
    assert_eq!(unsafe { clock_gettime(id, &mut t) }, 0);
    t.s as u64 * 1_000_000_000 + t.ns as u64
}
fn option(fd: i32, option: i32) -> ([u8; 32], usize) {
    let mut out = [0u8; 32];
    let mut len = 32;
    assert_eq!(
        unsafe { getsockopt(fd, 1, option, out.as_mut_ptr(), &mut len) },
        0
    );
    (out, len as usize)
}
fn mark(fd: i32) -> u32 {
    let (b, n) = option(fd, 36);
    assert_eq!(n, 4);
    u32::from_ne_bytes(b[..4].try_into().unwrap())
}
fn make(domain: i32, kind: i32) -> i32 {
    let fd = unsafe { socket(domain, kind | 0x80000, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    fd
}
fn first(family: i32, ty: i32) {
    let start = now(1);
    let fd = make(family, ty);
    let end = now(1);
    let tag = mark(fd);
    let (dev, n) = option(fd, 25);
    let name = std::str::from_utf8(&dev[..n])
        .unwrap()
        .trim_end_matches('\0');
    println!(
        "{} {start} {end} {tag} {}",
        process::id(),
        if name.is_empty() { "-" } else { name }
    );
    std::io::stdout().flush().unwrap();
    // Keep pidfd/task storage available until the parent reads the sample.
    std::io::stdin().read_exact(&mut [0]).unwrap();
    assert_eq!(mark(fd), tag);
    unsafe { close(fd) };
}
// Keep systemd-run and observer startup outside CPU measurements.
fn begin_work() {
    if env::var_os("NOVPN_LAB_FENCE").is_some() {
        println!("READY");
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut [0]).unwrap();
    }
}
fn end_work(cpu: u64, wall: u64) {
    println!("{cpu} {wall}");
    if env::var_os("NOVPN_LAB_FENCE").is_some() {
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut [0]).unwrap();
    }
}
fn batch(n: usize, expected: u32) {
    for k in 0..512 {
        let fd = make(2, k % 2 + 1);
        assert_eq!(mark(fd), expected);
        unsafe { close(fd) };
    }
    begin_work();
    let wall = now(1);
    let cpu = now(2);
    for k in 0..n {
        let fd = make(if k % 4 < 2 { 2 } else { 10 }, (k % 2 + 1) as i32);
        if k % 997 == 0 {
            assert_eq!(mark(fd), expected)
        }
        unsafe { close(fd) };
    }
    let cpu = now(2) - cpu;
    let wall = now(1) - wall;
    end_work(cpu, wall);
}
fn exchange(n: usize, expected: u32, paced: bool) {
    let raw = make(2, 2);
    assert_eq!(mark(raw), expected);
    let socket = unsafe { UdpSocket::from_raw_fd(raw) };
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    socket.connect("198.51.100.40:6000").unwrap();
    let mut rx = [0; 512];
    let tx = [19u8; 256];
    let round = || {
        socket.send(&tx).unwrap();
        let mut b = rx;
        let size = socket.recv(&mut b).unwrap();
        assert_eq!(&b[..size], &tx);
    };
    for _ in 0..10 {
        round()
    }
    begin_work();
    let wall = now(1);
    let cpu = now(2);
    for i in 0..n {
        if paced {
            let deadline = wall + i as u64 * 1_000_000_000 / 120;
            let wait = deadline.saturating_sub(now(1));
            if wait > 0 {
                std::thread::sleep(std::time::Duration::from_nanos(wait));
            }
        }
        socket.send(&tx).unwrap();
        let size = socket.recv(&mut rx).unwrap();
        assert_eq!(&rx[..size], &tx);
    }
    let cpu = now(2) - cpu;
    let wall = now(1) - wall;
    end_work(cpu, wall);
}
/// A short rate-limited download. Measure only the actual transfer.
/// The peer is another network namespace in the same offline guest.
fn bulk(n: usize, expected: u32, pinned: bool) {
    if pinned {
        let mask: u64 = 1 << 1;
        // SAFETY: Linux reads a single 64-bit bitmap for the current process.
        assert_eq!(unsafe { sched_setaffinity(0, size_of::<u64>(), &mask) }, 0);
    }
    let mut socket = TcpStream::connect("192.0.2.1:6850").unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    use std::os::fd::AsRawFd;
    assert_eq!(mark(socket.as_raw_fd()), expected);
    let mut rx = [0; 65536];
    let begin = now(1);
    let cpu = now(2);
    socket.write_all(&(n as u64).to_be_bytes()).unwrap();
    let mut total = 0usize;
    loop {
        let got = socket.read(&mut rx).unwrap();
        if got == 0 {
            break;
        }
        assert!(rx[..got].iter().all(|&b| b == 73));
        total += got;
    }
    assert_eq!(total, n);
    let cpu_ns = now(2) - cpu;
    let elapsed = now(1) - begin;
    println!("{cpu_ns} {elapsed}");
}
fn transfer(n: usize, expected: u32, ip: &str) {
    use std::os::fd::AsRawFd;
    let mask: u64 = 1 << 1;
    // SAFETY: Linux reads the supplied 64 bit affinity mask.
    assert_eq!(unsafe { sched_setaffinity(0, 8, &mask) }, 0);
    let mut fd = TcpStream::connect((ip, 443)).unwrap();
    fd.set_read_timeout(Some(std::time::Duration::from_secs(8)))
        .unwrap();
    assert_eq!(mark(fd.as_raw_fd()), expected);
    let mut buf = [0; 65536];
    begin_work();
    let begin = now(1);
    let cpu = now(2);
    fd.write_all(format!("bulk {n}").as_bytes()).unwrap();
    let mut total = 0;
    while total < n {
        let got = fd.read(&mut buf).unwrap();
        assert_ne!(got, 0);
        total += got;
    }
    assert_eq!(total, n);
    let cpu_ns = now(2) - cpu;
    let elapsed = now(1) - begin;
    end_work(cpu_ns, elapsed);
}
fn child(mode: u32) {
    let fd = make(2, 2);
    let expected = if mode == 2 { 0 } else { 0x2024 };
    if mark(fd) != expected {
        let again = make(2, 2);
        let id = process::id();
        let file = format!("/tmp/nv-failed-{id}");
        let target = env::current_exe().unwrap();
        let record = format!(
            "mode={mode} first={} second={} cgroup={:?} name={:?}",
            mark(fd),
            mark(again),
            fs::read_to_string("/proc/self/cgroup").unwrap(),
            target.file_name().unwrap()
        );
        fs::write(&file, record).unwrap();
        for _ in 0..200 {
            if !std::path::Path::new(&file).exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("initial mark mismatch");
    }
    let (device, len) = option(fd, 25);
    let name = std::str::from_utf8(&device[..len])
        .unwrap()
        .trim_end_matches('\0');
    assert_eq!(name, if mode == 3 { "labWan" } else { "" });
    unsafe { close(fd) };
}

/// All targets are hard links to this binary. Only their paths differ.
fn churn(profile: &str) {
    assert!(matches!(profile, "off" | "mixed" | "miss"));
    let root = "/usr/lib/nv-load/";
    let prefix = format!("{root}{}", "a".repeat(255 - root.len() - 3));
    let before = now(1);
    std::thread::scope(|s| {
        for worker in 0..4 {
            let prefix = &prefix;
            s.spawn(move || {
                for i in (worker..512).step_by(4) {
                    let path = if profile == "miss" {
                        "/usr/bin/app-probe".to_string()
                    } else {
                        format!("{prefix}{i:03}")
                    };
                    let mode = if profile == "mixed" { i % 3 + 1 } else { 2 };
                    let result = process::Command::new(path)
                        .arg("child")
                        .arg(mode.to_string())
                        .status()
                        .unwrap();
                    assert!(result.success(), "bad policy for target {i}");
                }
            });
        }
    });
    let elapsed = now(1) - before;
    child(2); // the parent must still be unselected
    println!("{elapsed}");
}

/// A classified and an unrelated launch use the same inode. Concurrent
/// execs must not inherit marks from siblings or a previous process id.
fn split_stress(total: usize) {
    let app = env::current_exe().unwrap();
    let began = now(1);
    std::thread::scope(|s| {
        for t in 0..4 {
            let app = &app;
            s.spawn(move || {
                for n in 0..total / 4 {
                    let k = (n + t) % 6;
                    let role = [0, 4, 5, 6, 7, 0][k];
                    let game = format!(
                        "/opt/steamapps/common/Test {}/probe",
                        if k == 5 { 5 } else { role }
                    );
                    let mut cmd = match k {
                        0 => process::Command::new(app),
                        5 => process::Command::new(&game),
                        _ => process::Command::new("/usr/bin/steam"),
                    };
                    if (2..=4).contains(&k) {
                        cmd.arg("chain").arg(game);
                    }
                    let out = cmd.arg("tag").arg(role.to_string()).status().unwrap();
                    assert!(out.success(), "index={n} role={role}");
                }
            });
        }
    });
    println!("{}", now(1) - began)
}
fn chain(args: &[String]) {
    use std::os::unix::process::CommandExt;
    let fd = make(2, 2);
    assert_eq!(mark(fd), 0x4a420004);
    // SAFETY: this is the unique owner of the newly created socket.
    unsafe {
        close(fd);
    }
    let err = process::Command::new(&args[0]).args(&args[1..]).exec();
    panic!("failed to execute test child: {err}")
}
fn tag(mode: u32) {
    let fd = make(2, 2);
    assert_eq!(mark(fd), if mode == 0 { 0 } else { 0x4a420000 + mode });
    // SAFETY: this is the unique owner of the newly created socket.
    unsafe {
        close(fd);
    }
}
fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(unsafe { getuid() }, 1000);
    assert!(fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_ascii_whitespace()
        .any(|a| a == "novpn.lab=1"));
    match args[1].as_str() {
        "split-stress" => split_stress(args[2].parse().unwrap()),
        "chain" => chain(&args[2..]),
        "tag" => tag(args[2].parse().unwrap()),
        "churn" => churn(&args[2]),
        "child" => child(args[2].parse().unwrap()),
        "first" => first(args[2].parse().unwrap(), args[3].parse().unwrap()),
        "bulk" | "pinned" => bulk(
            args[2].parse().unwrap(),
            args[3].parse().unwrap(),
            args[1] == "pinned",
        ),
        "transfer" => transfer(args[2].parse().unwrap(), args[3].parse().unwrap(), &args[4]),
        "batch" => batch(args[2].parse().unwrap(), args[3].parse().unwrap()),
        "exchange" | "paced" => exchange(
            args[2].parse().unwrap(),
            args[3].parse().unwrap(),
            args[1] == "paced",
        ),
        _ => panic!("invalid probe"),
    }
}

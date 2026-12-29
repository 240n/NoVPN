//! Fixed NoVPN socket mark and per-device torrent filters. Linux UAPI
//! from linux/bpf.h. A client cannot supply bytecode, paths or instructions.
use crate::open_flags::{DIRECTORY, NOFOLLOW};
use std::ffi::{c_long, CString};
use std::fs::{self, File};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const PROG_LOAD: u32 = 5;
const OBJ_PIN: u32 = 6;
const OBJ_GET: u32 = 7;
const PROG_ATTACH: u32 = 8;
const PROG_DETACH: u32 = 9;
const OBJ_INFO: u32 = 15;
const PROG_QUERY: u32 = 16;
#[derive(Clone, Copy)]
#[repr(u32)]
enum Hook {
    Ingress = 0,
    Egress = 1,
    Create = 2,
    Connect4 = 10,
    Send4 = 14,
}

impl Hook {
    fn program_type(self) -> u32 {
        match self {
            Hook::Connect4 | Hook::Send4 => 18, // BPF_PROG_TYPE_CGROUP_SOCK_ADDR
            Hook::Create => 9,                  // BPF_PROG_TYPE_CGROUP_SOCK
            Hook::Ingress | Hook::Egress => 8,  // BPF_PROG_TYPE_CGROUP_SKB
        }
    }
}
const ALLOW_MULTI: u32 = 2;
const SYS_BPF: c_long = if cfg!(target_arch = "x86_64") {
    321
} else if cfg!(target_arch = "aarch64") {
    280
} else {
    -1
};

unsafe extern "C" {
    fn syscall(nr: c_long, ...) -> c_long;
}

// Pass only the initialized prefix of union bpf_attr that we actually use.
// No pointer outlives a syscall. All structures are repr(C) without holes.
#[repr(C)]
#[derive(Default)]
struct Load {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    name: [u8; 16],
    ifindex: u32,
    expected_attach_type: u32,
}
#[repr(C)]
struct Pinned {
    pathname: u64,
    fd: u32,
    flags: u32,
}
#[repr(C)]
struct Link {
    target_fd: u32,
    program_fd: u32,
    attach_type: u32,
    flags: u32,
    replace_fd: u32,
}
#[repr(C)]
struct Info {
    fd: u32,
    len: u32,
    info: u64,
}
#[repr(C)]
struct Query {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    ids: u64,
    count: u32,
    pad: u32,
    program_flags: u64,
}

/// SAFETY: attr must be the matching bpf_attr prefix, including valid buffers
/// for all embedded pointers until the call returns.
unsafe fn command<T>(op: u32, attr: &mut T) -> io::Result<i32> {
    if SYS_BPF < 0 || !cfg!(all(target_endian = "little", target_pointer_width = "64")) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // SAFETY: callers own the attribute and all input/output buffers.
    let rc = unsafe { syscall(SYS_BPF, op as c_long, attr as *mut T, size_of::<T>()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as i32)
    }
}

fn instructions(mark: u32) -> io::Result<[[u8; 8]; 4]> {
    if mark == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut code = [
        [0xb7, 0x02, 0, 0, 0, 0, 0, 0],  // r2 = mark
        [0x63, 0x21, 16, 0, 0, 0, 0, 0], // bpf_sock.mark = r2
        [0xb7, 0x00, 0, 0, 1, 0, 0, 0],  // r0 = 1 (allow)
        [0x95, 0, 0, 0, 0, 0, 0, 0],     // exit
    ];
    code[0][4..].copy_from_slice(&mark.to_le_bytes());
    Ok(code)
}

fn load(code: &[[u8; 8]], hook: Hook) -> io::Result<OwnedFd> {
    let mut attr = Load {
        prog_type: hook.program_type(),
        insn_cnt: code.len() as u32,
        insns: code.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        name: *b"novpn_mark\0\0\0\0\0\0",
        expected_attach_type: hook as u32,
        ..Default::default()
    };
    // SAFETY: fixed instruction array and static license remain live. A
    // successful PROG_LOAD returns a fresh descriptor owned by this process.
    unsafe { Ok(OwnedFd::from_raw_fd(command(PROG_LOAD, &mut attr)?)) }
}

fn pin(file: &Path, program: &OwnedFd) -> io::Result<()> {
    let path = CString::new(file.as_os_str().as_bytes())?;
    let mut attr = Pinned {
        pathname: path.as_ptr() as u64,
        fd: program.as_raw_fd() as u32,
        flags: 0,
    };
    // SAFETY: path is a NUL-terminated CString. OBJ_PIN borrows the fd.
    unsafe {
        command(OBJ_PIN, &mut attr)?;
    }
    Ok(())
}

fn pinned(file: &Path) -> io::Result<OwnedFd> {
    let path = CString::new(file.as_os_str().as_bytes())?;
    let mut attr = Pinned {
        pathname: path.as_ptr() as u64,
        fd: 0,
        flags: 0,
    };
    // SAFETY: path lives across the call. OBJ_GET returns a new owned fd.
    unsafe { Ok(OwnedFd::from_raw_fd(command(OBJ_GET, &mut attr)?)) }
}

fn group(path: &Path, expected: u64) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(DIRECTORY | NOFOLLOW)
        .open(path)?;
    if file.metadata()?.ino() != expected {
        return Err(io::Error::from_raw_os_error(116)); // ESTALE
    }
    Ok(file)
}

fn link(group: &File, program: &OwnedFd, hook: Hook, attach: bool) -> io::Result<()> {
    let mut attr = Link {
        target_fd: group.as_raw_fd() as u32,
        program_fd: program.as_raw_fd() as u32,
        attach_type: hook as u32,
        flags: if attach { ALLOW_MULTI } else { 0 },
        replace_fd: 0,
    };
    // SAFETY: attribute contains no pointers. Only the specified program
    // can be detached; never request a blanket detach.
    unsafe {
        command(if attach { PROG_ATTACH } else { PROG_DETACH }, &mut attr)?;
    }
    Ok(())
}

pub fn replace(folder: &Path, ino: u64, mark: u32, file: &Path) -> io::Result<()> {
    // Recover an interrupted pin/attach pair, including a pin from rc.8.
    // detach() always verifies the group inode and removes just this pin.
    if file.try_exists()? {
        detach(folder, ino, file)?
    }
    attach(folder, ino, mark, file)
}

pub fn attach(folder: &Path, ino: u64, mark: u32, file: &Path) -> io::Result<()> {
    let cg = group(folder, ino)?;
    let prog = load(&instructions(mark)?, Hook::Create)?;
    // Pin first: an interrupted attach must never leave an untracked program.
    // An existing pin is not overwritten; the recovery path owns it.
    pin(file, &prog)?;
    if let Err(err) = link(&cg, &prog, Hook::Create, true) {
        let _ = fs::remove_file(file);
        return Err(err);
    }
    Ok(())
}

fn program_id(prog: &OwnedFd, hook: Hook) -> io::Result<u32> {
    let mut info = [0u32; 64];
    let mut request = Info {
        fd: prog.as_raw_fd() as u32,
        len: size_of::<[u32; 64]>() as u32,
        info: info.as_mut_ptr() as u64,
    };
    // SAFETY: request points at the complete, initialized info buffer.
    unsafe {
        command(OBJ_INFO, &mut request)?;
    }
    if request.len < 8 || info[0] != hook.program_type() || info[1] == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(info[1])
}

fn attached_ids(cg: &File, hook: Hook) -> io::Result<Vec<u32>> {
    let mut ids = [0u32; 64];
    let mut query = Query {
        target_fd: cg.as_raw_fd() as u32,
        attach_type: hook as u32,
        query_flags: 0,
        attach_flags: 0,
        ids: ids.as_mut_ptr() as u64,
        count: ids.len() as u32,
        pad: 0,
        program_flags: 0,
    };
    // SAFETY: the initialized ids buffer has the advertised element count.
    unsafe {
        command(PROG_QUERY, &mut query)?;
    }
    let entries = ids
        .get(..query.count as usize)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(entries.to_vec())
}

fn attached(cg: &File, prog: &OwnedFd) -> io::Result<Option<u32>> {
    let id = program_id(prog, Hook::Create)?;
    Ok(attached_ids(cg, Hook::Create)?.contains(&id).then_some(id))
}

pub fn status(folder: &Path, ino: u64, file: &Path) -> io::Result<Option<u32>> {
    let cg = group(folder, ino)?;
    let prog = pinned(file)?;
    attached(&cg, &prog)
}

pub fn detach(folder: &Path, ino: u64, file: &Path) -> io::Result<()> {
    let cg = group(folder, ino)?;
    let prog = pinned(file)?;
    if let Err(err) = link(&cg, &prog, Hook::Create, false) {
        // The daemon may have stopped between pin and attach. Only discard
        // this handle if the old program really is absent from the cgroup.
        if !matches!(err.raw_os_error(), Some(2 | 22)) || attached(&cg, &prog)?.is_some() {
            return Err(err);
        }
    }
    fs::remove_file(file)
}

type Program<const N: usize> = [[u8; 8]; N];

fn device_instructions(mark: u32, index: u32) -> io::Result<(Program<6>, Program<5>)> {
    if index == 0 || index > i32::MAX as u32 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bind = [[0u8; 8]; 6];
    bind[0][..2].copy_from_slice(&[0xb7, 0x02]); // r2 = index
    bind[0][4..].copy_from_slice(&index.to_le_bytes());
    bind[1][..2].copy_from_slice(&[0x63, 0x21]); // bpf_sock.bound_dev_if = r2
    bind[2..].copy_from_slice(&instructions(mark)?);
    let mut guard = [
        [0x61, 0x12, 40, 0, 0, 0, 0, 0], // r2 = __sk_buff.ifindex
        [0xb7, 0x00, 0, 0, 0, 0, 0, 0],  // r0 = 0 (deny)
        [0x55, 0x02, 1, 0, 0, 0, 0, 0],  // jump to exit on a different device
        [0xb7, 0x00, 0, 0, 1, 0, 0, 0],  // r0 = 1 (allow)
        [0x95, 0, 0, 0, 0, 0, 0, 0],     // exit
    ];
    guard[2][4..].copy_from_slice(&index.to_le_bytes());
    Ok((bind, guard))
}

// Images are supported only on little-endian 64-bit Linux. These
// instructions operate on the network byte order fields of bpf_sock_addr
// and __sk_buff. Only the exact private resolver may use loopback.
fn insn(op: u8, regs: u8, off: i16, value: i32) -> [u8; 8] {
    let mut b = [op, regs, 0, 0, 0, 0, 0, 0];
    b[2..4].copy_from_slice(&off.to_le_bytes());
    b[4..].copy_from_slice(&value.to_le_bytes());
    b
}
const LOCAL_DNS: i32 = i32::from_le_bytes([127, 0, 0, 56]);
const PORT_DNS: i32 = 53_i32 << 8;
// Do not attempt to change the device of an already bound socket. The
// kernel correctly requires privileges for rebinding. IPv4 sockets get
// their mark and the two packet guards immediately, then their one-time
// binding before connect or the first connectionless UDP send. Other
// families retain the original binding at socket creation.
fn mark_then_bind(bind: &Program<6>) -> Program<8> {
    let mut code = [[0u8; 8]; 8];
    code[0] = insn(0x61, 0x12, 4, 0); // bpf_sock.family
    code[1] = insn(0x15, 0x02, 2, 2); // AF_INET skips the unconditional device assignment
    code[2..].copy_from_slice(bind);
    code
}
fn destination(index: u32) -> Program<24> {
    [
        insn(0xb7, 0x06, 0, index as i32), // 0 physical device by default
        insn(0x61, 0x12, 24, 0),
        insn(0x55, 0x02, 3, PORT_DNS),
        insn(0x61, 0x12, 4, 0),
        insn(0x55, 0x02, 15, LOCAL_DNS), // 4 deny other DNS
        insn(0xb7, 0x06, 0, 1),          // Linux LOOPBACK_IFINDEX
        insn(0x79, 0x12, 64, 0),         // bpf_sock_addr.sk
        insn(0x15, 0x02, 12, 0),
        insn(0x61, 0x22, 0, 0),  // bpf_sock.bound_dev_if
        insn(0x1d, 0x62, 12, 0), // 9 already bound to this device
        insn(0x55, 0x02, 9, 0),  // never transplant a socket across devices
        insn(0x63, 0x6a, -4, 0),
        insn(0xb7, 0x02, 0, 1),  // SOL_SOCKET
        insn(0xb7, 0x03, 0, 62), // SO_BINDTOIFINDEX
        insn(0xbf, 0xa4, 0, 0),
        insn(0x07, 0x04, 0, -4),
        insn(0xb7, 0x05, 0, 4),
        insn(0x85, 0, 0, 49), // bpf_setsockopt
        insn(0x55, 0, 1, 0),  // 18 failed -> deny
        insn(0x05, 0, 2, 0),  // success -> allow
        insn(0xb7, 0, 0, 0),
        insn(0x95, 0, 0, 0),
        insn(0xb7, 0, 0, 1),
        insn(0x95, 0, 0, 0),
    ]
}
fn guarded_dns(index: u32, ingress: bool) -> Program<26> {
    [
        insn(0x61, 0x12, 40, 0),            // 0 skb.ifindex
        insn(0x15, 0x02, 20, index as i32), // allow the physical interface
        insn(0x55, 0x02, 21, 1),            // Linux LOOPBACK_IFINDEX
        insn(0xb7, 0x02, 0, 0),
        insn(0xbf, 0xa3, 0, 0),
        insn(0x07, 0x03, 0, -24),
        insn(0xb7, 0x04, 0, 24),
        insn(0xb7, 0x05, 0, 1), // BPF_HDR_START_NET
        insn(0x85, 0, 0, 68),   // bpf_skb_load_bytes_relative
        insn(0x55, 0, 14, 0),
        insn(0x71, 0xa2, -24, 0),
        insn(0x55, 0x02, 12, 0x45), // IPv4 with fixed 20-byte header
        insn(0x69, 0xa2, -18, 0),
        insn(0x45, 0x02, 10, 0xff3f), // no IP fragments
        insn(0x71, 0xa2, -15, 0),
        insn(0x15, 0x02, 1, 6),  // TCP
        insn(0x55, 0x02, 7, 17), // or UDP
        insn(0x61, 0xa2, if ingress { -12 } else { -8 }, 0),
        insn(0x55, 0x02, 5, LOCAL_DNS),
        insn(0x69, 0xa2, if ingress { -4 } else { -2 }, 0),
        insn(0x15, 0x02, 1, PORT_DNS),
        insn(0x05, 0, 2, 0),
        insn(0xb7, 0, 0, 1),
        insn(0x95, 0, 0, 0),
        insn(0xb7, 0, 0, 0),
        insn(0x95, 0, 0, 0),
    ]
}
/// Attach all required hooks as a set. No application may start after
/// partial installation or if another owner already uses that hook.
pub fn restrict_device_dns(
    folder: &Path,
    ino: u64,
    mark: u32,
    index: u32,
    secure: bool,
) -> io::Result<()> {
    let cg = group(folder, ino)?;
    let (bind, guard) = device_instructions(mark, index)?;
    let setup = if secure {
        load(&mark_then_bind(&bind), Hook::Create)?
    } else {
        load(&bind, Hook::Create)?
    };
    let mut programs = vec![(Hook::Create, setup)];
    if secure {
        if index == 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        programs.extend([
            (
                Hook::Egress,
                load(&guarded_dns(index, false), Hook::Egress)?,
            ),
            (
                Hook::Ingress,
                load(&guarded_dns(index, true), Hook::Ingress)?,
            ),
            (Hook::Connect4, load(&destination(index), Hook::Connect4)?),
            (Hook::Send4, load(&destination(index), Hook::Send4)?),
        ]);
    } else {
        programs.extend([
            (Hook::Egress, load(&guard, Hook::Egress)?),
            (Hook::Ingress, load(&guard, Hook::Ingress)?),
        ]);
    }
    for (hook, _) in &programs {
        if !attached_ids(&cg, *hook)?.is_empty() {
            return Err(io::Error::other("torrent scope in use"));
        }
    }
    let mut bound = 0;
    let result = (|| {
        for (hook, prog) in &programs {
            link(&cg, prog, *hook, true)?;
            bound += 1;
            let id = program_id(prog, *hook)?;
            if attached_ids(&cg, *hook)? != [id] {
                return Err(io::Error::other("device restriction not confirmed"));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        for (hook, prog) in programs[..bound].iter().rev() {
            let _ = link(&cg, prog, *hook, false);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uapi_layouts() {
        assert_eq!(size_of::<Load>(), 72);
        assert_eq!(std::mem::offset_of!(Load, expected_attach_type), 68);
        assert_eq!(size_of::<Pinned>(), 16);
        assert_eq!(size_of::<Link>(), 20);
        assert_eq!(size_of::<Info>(), 16);
        assert_eq!(size_of::<Query>(), 40);
        assert_eq!(std::mem::offset_of!(Query, count), 24);
    }
    #[test]
    fn unsigned_marks_and_zero() {
        assert!(instructions(0).is_err());
        assert_eq!(&instructions(0x2024).unwrap()[0][4..], &[0x24, 0x20, 0, 0]);
        assert_eq!(
            &instructions(0xff001122).unwrap()[0][4..],
            &[0x22, 0x11, 0, 0xff]
        );
    }
    #[test]
    fn device_filter_is_mandatory_and_matches_the_bound_socket() {
        for bad in [0, 0x80000000, u32::MAX] {
            assert!(device_instructions(0x2024, bad).is_err());
        }
        assert!(device_instructions(0, 42).is_err());
        let (bind, guard) = device_instructions(0xa0112233, 0x10203).unwrap();
        assert_eq!(&bind[0][4..], &[3, 2, 1, 0]);
        assert_eq!(&bind[2..], &instructions(0xa0112233).unwrap());
        assert_eq!(&guard[2][4..], &bind[0][4..]);
        assert_eq!(&guard[2][..4], &[0x55, 2, 1, 0]);
    }

    #[test]
    fn refuses_recycled_group_or_symlink() {
        let here = Path::new(".");
        let inode = fs::metadata(here).unwrap().ino();
        assert!(group(here, inode).is_ok());
        assert!(group(here, inode + 1).is_err());
        assert!(group(
            Path::new("/proc/self"),
            fs::metadata("/proc/self").unwrap().ino()
        )
        .is_err());
    }
}

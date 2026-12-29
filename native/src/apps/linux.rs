//! Minimal Linux bpf(2) UAPI. All descriptors are owned, all attribute
//! tails are zero. No dependency on libbpf, clang, a kernel build tree or
//! precompiled objects. The kernel verifier still checks every program.
use super::{asm::Code, btf};
use crate::invalid;
use std::{
    ffi::{c_long, CString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};
unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
}
const SYS_BPF: c_long = if cfg!(target_arch = "x86_64") {
    321
} else if cfg!(target_arch = "aarch64") {
    280
} else {
    -1
};
const MAP_CREATE: u32 = 0;
const MAP_LOOKUP: u32 = 1;
const MAP_UPDATE: u32 = 2;
const PROG_LOAD: u32 = 5;
const OBJ_PIN: u32 = 6;
const OBJ_GET: u32 = 7;
const INFO: u32 = 15;
const BTF_LOAD: u32 = 18;
const LINK_CREATE: u32 = 28;

#[repr(align(8))]
struct Attr([u8; 144]);
impl Attr {
    fn new() -> Self {
        Self([0; 144])
    }
    fn u32(&mut self, at: usize, n: u32) {
        self.0[at..at + 4].copy_from_slice(&n.to_ne_bytes())
    }
    fn ptr<T>(&mut self, at: usize, p: *const T) {
        self.0[at..at + 8].copy_from_slice(&(p as u64).to_ne_bytes())
    }
    fn name(&mut self, at: usize, s: &str) {
        assert!(s.len() < 16);
        self.0[at..at + s.len()].copy_from_slice(s.as_bytes());
    }
    // SAFETY: nested pointers must point at initialized, live input and/or
    // output of the size and direction required by this bpf command.
    unsafe fn call(&mut self, command: u32) -> io::Result<i32> {
        if SYS_BPF < 0 || !cfg!(all(target_endian = "little", target_pointer_width = "64")) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // SAFETY: attribute lives until syscall returns, nested pointers are
        // guaranteed by the caller.
        let rc = unsafe {
            syscall(
                SYS_BPF,
                command as c_long,
                self.0.as_mut_ptr(),
                self.0.len(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as i32)
        }
    }
    unsafe fn fd(&mut self, command: u32) -> io::Result<OwnedFd> {
        // SAFETY: only commands returning new descriptors may use fd().
        unsafe { Ok(OwnedFd::from_raw_fd(self.call(command)?)) }
    }
}

fn explain(e: io::Error, tag: &str, log: &[u8]) -> io::Error {
    let end = log.iter().position(|v| *v == 0).unwrap_or(log.len());
    let tail = String::from_utf8_lossy(&log[end.saturating_sub(3600)..end]);
    io::Error::other(format!("{tag} / {e}\n{tail}"))
}

pub fn types() -> io::Result<OwnedFd> {
    let bytes = btf::local_types();
    let mut log = vec![0u8; 65536];
    let mut a = Attr::new();
    a.ptr(0, bytes.as_ptr());
    a.ptr(8, log.as_mut_ptr());
    a.u32(16, bytes.len() as u32);
    a.u32(20, log.len() as u32);
    a.u32(24, 1);
    // SAFETY: BTF and writable log remain in scope at their actual lengths.
    unsafe { a.fd(BTF_LOAD) }.map_err(|e| explain(e, "BTF", &log))
}

pub fn storage(types: &OwnedFd, socket: bool) -> io::Result<OwnedFd> {
    let mut a = Attr::new();
    // SK_STORAGE clones for accepted sockets. Task inheritance is explicit
    // at fork. Both maps have kernel-managed lifetimes, no PID/hash eviction.
    let (kind, size, flags, btf_id, name) = if socket {
        (24, 8, 1 | 512, 5, "nv_sock")
    } else {
        (29, 32, 1, 4, "nv_task")
    };
    a.u32(0, kind);
    a.u32(4, 4);
    a.u32(8, size);
    a.u32(16, flags);
    a.name(28, name);
    a.u32(48, types.as_raw_fd() as u32);
    a.u32(52, 2);
    a.u32(56, btf_id);
    // SAFETY: no embedded pointers, valid BTF descriptor.
    unsafe { a.fd(MAP_CREATE) }.map_err(|e| explain(e, name, &[]))
}

/// Single-slot map of maps. Publication of a complete replacement is one
/// update even when multiple applications change their route simultaneously.
pub fn rule_index(template: &OwnedFd) -> io::Result<OwnedFd> {
    let mut a = Attr::new();
    a.u32(0, 12);
    a.u32(4, 4);
    a.u32(8, 4);
    a.u32(12, 1);
    a.u32(20, template.as_raw_fd() as u32);
    a.name(28, "nv_index");
    // SAFETY: no embedded pointers, valid inner map template.
    unsafe { a.fd(MAP_CREATE) }
}
pub fn map(
    name: &str,
    kind: u32,
    key_bytes: u32,
    value_bytes: u32,
    max: u32,
    flags: u32,
) -> io::Result<OwnedFd> {
    let mut a = Attr::new();
    a.u32(0, kind);
    a.u32(4, key_bytes);
    a.u32(8, value_bytes);
    a.u32(12, max);
    a.u32(16, flags);
    a.name(28, name);
    // SAFETY: no pointers.
    unsafe { a.fd(MAP_CREATE) }.map_err(|e| explain(e, name, &[]))
}
fn check_sizes(fd: &OwnedFd, key: usize, value: usize) -> io::Result<()> {
    let mut info = [0u32; 6];
    let mut a = Attr::new();
    a.u32(0, fd.as_raw_fd() as u32);
    a.u32(4, std::mem::size_of_val(&info) as u32);
    a.ptr(8, info.as_mut_ptr());
    // SAFETY: writable prefix of bpf_map_info above. Reject per-CPU maps
    // since they have a larger effective value size than map_info reports.
    unsafe { a.call(INFO)? };
    if !matches!(info[0], 1 | 2 | 11 | 12 | 29)
        || info[2] as usize != key
        || info[3] as usize != value
    {
        return Err(invalid());
    }
    Ok(())
}
pub fn update(fd: &OwnedFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    check_sizes(fd, key.len(), value.len())?;
    let mut a = Attr::new();
    a.u32(0, fd.as_raw_fd() as u32);
    a.ptr(8, key.as_ptr());
    a.ptr(16, value.as_ptr());
    // SAFETY: sizes validated against this fd. No per-CPU values.
    unsafe { a.call(MAP_UPDATE)? };
    Ok(())
}
pub fn lookup<const N: usize>(fd: &OwnedFd, key: &[u8]) -> io::Result<[u8; N]> {
    check_sizes(fd, key.len(), N)?;
    let mut out = [0u8; N];
    let mut a = Attr::new();
    a.u32(0, fd.as_raw_fd() as u32);
    a.ptr(8, key.as_ptr());
    a.ptr(16, out.as_mut_ptr());
    // SAFETY: sizes validated against this fd. No per-CPU values.
    unsafe { a.call(MAP_LOOKUP)? };
    Ok(out)
}
/// One inlineable slot shared by the launch and packet filters. Route
/// events replace both fields with one aligned release store. No packet
/// path hash lookup, torn mark/device pair or writable userspace mapping
/// between changes. All callers hold the per-user session lock.
pub fn replace_route(map: &OwnedFd, pair: [u8; 8]) -> io::Result<()> {
    use std::{
        ffi::c_void,
        sync::atomic::{AtomicU64, Ordering},
    };
    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }
    const BYTES: usize = std::mem::size_of::<AtomicU64>();
    check_sizes(map, 4, BYTES)?;
    // SAFETY: BPF_F_MMAPABLE one-entry array, offset 0 at the first page
    // of values, MAP_SHARED, PROT_READ|PROT_WRITE. No executable mapping.
    let p = unsafe { mmap(std::ptr::null_mut(), BYTES, 3, 1, map.as_raw_fd(), 0) };
    if p as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    let aligned = !p.is_null() && p.cast::<AtomicU64>().is_aligned();
    if aligned {
        // SAFETY: p is live and writable for BYTES until munmap. No
        // reference survives this full expression. BPF reads with LDXDW.
        unsafe {
            AtomicU64::from_ptr(p.cast()).store(u64::from_ne_bytes(pair), Ordering::Release);
        }
    }
    // SAFETY: unmap the successful mapping exactly once.
    if unsafe { munmap(p, BYTES) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !aligned {
        return Err(invalid());
    }
    Ok(())
}
pub fn clear_index(index: &OwnedFd) -> io::Result<()> {
    check_sizes(index, 4, 4)?;
    let mut a = Attr::new();
    let key = 0u32;
    a.u32(0, index.as_raw_fd() as u32);
    a.ptr(8, &key);
    // SAFETY: this one-slot array-of-maps takes a u32 key and no value.
    unsafe { a.call(3) }.map(|_| ())
}
pub fn map_id(map: &OwnedFd) -> io::Result<u32> {
    let mut info = [0u32; 6];
    let mut a = Attr::new();
    a.u32(0, map.as_raw_fd() as u32);
    a.u32(4, std::mem::size_of_val(&info) as u32);
    a.ptr(8, info.as_mut_ptr());
    // SAFETY: bpf_map_info prefix with actual buffer size.
    unsafe { a.call(INFO)? };
    Ok(info[1])
}
pub fn entries<const N: usize>(map: &OwnedFd, limit: usize) -> io::Result<Vec<([u8; N], u32)>> {
    check_sizes(map, N, 4)?;
    let mut rows: Vec<([u8; N], u32)> = Vec::new();
    loop {
        let mut a = Attr::new();
        let mut next = [0u8; N];
        a.u32(0, map.as_raw_fd() as u32);
        if let Some((key, _)) = rows.last() {
            a.ptr(8, key.as_ptr())
        }
        a.ptr(16, next.as_mut_ptr());
        // SAFETY: BPF_MAP_GET_NEXT_KEY uses two buffers of the exact key
        // size, or a null previous key for the first lookup.
        match unsafe { a.call(4) } {
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            result => {
                result?;
            }
        }
        if rows.len() >= limit {
            return Err(invalid());
        }
        let mode = u32::from_ne_bytes(lookup(map, &next)?);
        rows.push((next, mode));
    }
    Ok(rows)
}

pub(super) fn pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open on x86_64/arm64 has two scalar arguments.
    let raw = unsafe { syscall(434, pid as c_long, 0 as c_long) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success returned a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}
pub fn task(fd: &OwnedFd, pid: u32) -> io::Result<[u8; 32]> {
    let pidfd = pidfd(pid)?;
    lookup(fd, &pidfd.as_raw_fd().to_ne_bytes())
}

pub(super) fn request_exit(fd: &OwnedFd) -> io::Result<()> {
    if crate::uid() == 0 || crate::uid() != crate::euid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: Linux pidfd_send_signal, for a descriptor held across the
    // recheck. Never use a numeric PID as a fallback or escalate to KILL.
    let result = unsafe {
        syscall(
            424,
            fd.as_raw_fd() as c_long,
            15 as c_long,
            std::ptr::null::<u8>(),
            0 as c_long,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn pin(fd: &OwnedFd, path: &Path) -> io::Result<()> {
    let p = CString::new(path.as_os_str().as_bytes())?;
    let mut a = Attr::new();
    a.ptr(0, p.as_ptr());
    a.u32(8, fd.as_raw_fd() as u32);
    // SAFETY: NUL terminated pathname stays live.
    unsafe { a.call(OBJ_PIN)? };
    Ok(())
}
pub fn get(path: &Path) -> io::Result<OwnedFd> {
    let p = CString::new(path.as_os_str().as_bytes())?;
    let mut a = Attr::new();
    a.ptr(0, p.as_ptr());
    // SAFETY: NUL terminated pathname stays live.
    unsafe { a.fd(OBJ_GET) }
}

pub enum Hook<'a> {
    Lsm(u32),
    Cgroup(&'a File, u32, u32),
}
pub struct Program {
    fd: OwnedFd,
    pub name: &'static str,
    target: u32,
    attach: u32,
}
impl Program {
    pub fn load(name: &'static str, hook: Hook<'_>, code: Code) -> io::Result<Self> {
        let (kind, attach, id, target) = match hook {
            Hook::Lsm(id) => (29, 27, id, 0),
            Hook::Cgroup(file, kind, attach) => (kind, attach, 0, file.as_raw_fd() as u32),
        };
        let code = code.finish()?;
        let mut a = Attr::new();
        a.u32(0, kind);
        a.u32(4, code.len() as u32);
        a.ptr(8, code.as_ptr());
        a.ptr(16, c"GPL".as_ptr());
        a.name(48, name);
        a.u32(68, attach);
        a.u32(108, id);
        // SAFETY: the initialized 8-byte instructions and license remain live.
        let fd = unsafe { a.fd(PROG_LOAD) }.or_else(|_| {
            let mut log = vec![0u8; 262144];
            a.u32(24, 1);
            a.u32(28, log.len() as u32);
            a.ptr(32, log.as_mut_ptr());
            // SAFETY: repeat with writable kernel verifier log.
            unsafe { a.fd(PROG_LOAD) }.map_err(|e| explain(e, name, &log))
        })?;
        Ok(Self {
            fd,
            name,
            target,
            attach,
        })
    }
    pub fn link(&self) -> io::Result<OwnedFd> {
        let mut a = Attr::new();
        a.u32(0, self.fd.as_raw_fd() as u32);
        a.u32(4, self.target);
        a.u32(8, self.attach);
        // SAFETY: no pointers. Caller keeps cgroup open until all links exist.
        unsafe { a.fd(LINK_CREATE) }.map_err(|e| explain(e, self.name, &[]))
    }
}

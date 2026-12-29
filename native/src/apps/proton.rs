//! Resolve only the executable argument of a known Proton entry point, during
//! the successful exec transition. No environment scanning, PID cache, stream
//! inspection or user-space event queue. A parse failure retains the VPN.
use super::{
    asm::*,
    btf::Kernel,
    hooks::{slot, task},
    linux::{self, Hook, Program},
    split, PATH_CAP,
};
use std::{io, os::fd::OwnedFd, path::Path};

const PATH: i16 = -272;

fn argument(c: &mut Code) {
    c.ptr(1, PATH);
    c.imm(2, PATH_CAP as i32);
    c.r(3, 7);
    c.call(READ_USER_STRING);
    // Includes the NUL. Unsigned comparison rejects negative error codes.
    c.lt(0, 2, "done");
    c.gt(0, PATH_CAP as i32 - 1, "done");
    c.add_reg(7, 0);
}

fn verb(c: &mut Code) {
    let (other, long, prefix) = ("done", "wait_for_exit", "in_prefix");
    c.load(W, 1, FP, PATH);
    c.eq(1, i32::from_ne_bytes(*b"run\0"), "target");
    c.eq(0, 12, prefix);
    c.eq(0, 18, long);
    c.jump(other);
    c.label(prefix);
    c.load(DW, 1, FP, PATH);
    c.wide(2, u64::from_ne_bytes(*b"runinpre"));
    c.ner(1, 2, other);
    c.load(W, 1, FP, PATH + 8);
    c.ne32(1, u32::from_ne_bytes(*b"fix\0"), other);
    c.jump("target");
    c.label(long);
    for (offset, bytes) in [(0, *b"waitfore"), (8, *b"xitandru")] {
        c.load(DW, 1, FP, PATH + offset);
        c.wide(2, u64::from_ne_bytes(bytes));
        c.ner(1, 2, other);
    }
    c.load(H, 1, FP, PATH + 16);
    c.ne(1, u16::from_ne_bytes(*b"n\0").into(), other);
    c.jump("target");
}

/// The entry script is checked against the very same profile snapshot as
/// the target. An arbitrary .exe mentioned later in options is never considered.
fn lookup(c: &mut Code) {
    c.r(1, 9);
    c.put(W, FP, PATH - 4, (PATH_CAP * 8) as i32);
    c.ptr(2, PATH - 4);
    c.call(LOOKUP);
    c.eq(0, 0, "done");
    c.load(W, 1, 0, 0);
}

/// Validate a complete absolute Windows executable path. The directory
/// lookup itself is an LPM match, so reject paths with ambiguous components
/// before allowing any rule to select a direct route.
fn target(c: &mut Code) {
    c.load(B, 1, FP, PATH);
    c.ne(1, b'/'.into(), "done");
    c.imm(3, 0);
    for offset in 0..PATH_CAP as i16 {
        c.load(B, 1, FP, PATH + offset);
        c.eq(1, 0, "extension");
        c.lt(1, 32, "done");
        c.eq(1, 127, "done");
        c.eq(1, b'\\'.into(), "done");
        c.push_byte(3, 1);
        c.eq(3, i32::from_be_bytes(*b"/../"), "done");
        c.r(4, 3);
        c.and32(4, 0xffffff);
        c.eq(4, i32::from_be_bytes(*b"\0/./"), "done");
        c.and32(4, 0xffff);
        c.eq(4, i32::from_be_bytes(*b"\0\0//"), "done");
    }
    c.jump("done");
    c.label("extension");
    c.or32(3, 0x00202020);
    c.ne32(3, u32::from_be_bytes(*b".exe"), "done");
}

pub(super) fn attach(dir: &Path, steam: &OwnedFd) -> io::Result<()> {
    let btf = Kernel::running()?;
    let tasks = linux::get(&dir.join("tasks"))?;
    let mut c = Code::default();
    c.load(DW, 6, 1, 0);
    c.call(CURRENT);
    c.r(9, 0);
    task(&mut c, &tasks, 9, false);
    c.eq(0, 0, "done");
    c.r(8, 0);
    c.load(W, 1, 8, 4);
    c.ne(1, split::PROTON, "done");
    c.load(DW, 1, 9, btf.field("task_struct.self_exec_id")?);
    c.load(DW, 2, 8, 24);
    c.eqr(1, 2, "done");
    c.put(W, 8, 4, split::VPN);
    c.load(DW, 7, 6, btf.field("linux_binprm.p")?);
    c.load(W, 6, 6, btf.field("linux_binprm.argc")?);
    c.lt(6, 4, "done");
    slot(&mut c, steam);
    c.eq(0, 0, "done");
    c.r(9, 0);
    // Interpreter, optional shebang argument, registered script, verb,
    // absolute path of the Windows executable. Never search launch options.
    argument(&mut c);
    argument(&mut c);
    c.load(B, 1, FP, PATH);
    c.eq(1, b'/'.into(), "script");
    c.lt(6, 5, "done");
    argument(&mut c);
    c.label("script");
    lookup(&mut c);
    c.ne(1, split::PROTON, "done");
    argument(&mut c);
    verb(&mut c);
    c.label("target");
    argument(&mut c);
    target(&mut c);
    lookup(&mut c);
    c.lt(1, split::AUTO, "done");
    c.gt(1, split::VPN, "done");
    c.store(W, 8, 4, 1);
    c.label("done");
    c.ret(0);
    let p = Program::load(
        "nv_proton",
        Hook::Lsm(btf.symbol("bpf_lsm_bprm_committed_creds")?),
        c,
    )?;
    linux::pin(&p.link()?, &dir.join(p.name))
}

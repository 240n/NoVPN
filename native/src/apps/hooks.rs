//! Fixed eBPF programs. Register 6 holds the hook argument, 7..9 survive
//! helper calls. Local state belongs to kernel tasks, not to reusable PIDs.
//! The launch decision and socket mark have separate points in time.
use super::{
    asm::*,
    btf::Kernel,
    linux::{Hook, Program},
    split, DIRECT, PATH_CAP, ROUTED, STRICT, VIA,
};
use std::{fs::File, io, os::fd::OwnedFd};

pub(super) struct Hooks<'a> {
    pub btf: &'a Kernel,
    pub tasks: &'a OwnedFd,
    pub sockets: &'a OwnedFd,
    pub steam: &'a OwnedFd,
    pub tunnel: &'a OwnedFd,
    pub rules: &'a OwnedFd,
    pub device: &'a OwnedFd,
    pub group: &'a File,
    pub group_id: u64,
    pub user: u32,
    pub measure: bool,
}
pub(super) fn task(c: &mut Code, map: &OwnedFd, reg: Reg, create: bool) {
    c.r(2, reg);
    c.map(1, map);
    c.imm(3, 0);
    c.imm(4, create as i32);
    c.call(TASK_LOCAL)
}
pub(super) fn sk(c: &mut Code, map: &OwnedFd, reg: Reg, create: bool) {
    c.r(2, reg);
    c.map(1, map);
    c.imm(3, 0);
    c.imm(4, create as i32);
    c.call(SK_LOCAL)
}
pub(super) fn slot(c: &mut Code, map: &OwnedFd) {
    c.put(W, FP, -4, 0);
    c.ptr(2, -4);
    c.map(1, map);
    c.call(LOOKUP)
}
/// LSM programs must preserve any rejection by a previous program.
pub(super) fn lsm(return_at: i16) -> Code {
    let mut c = Code::default();
    c.load(DW, 0, 1, return_at);
    c.eq(0, 0, "ours");
    c.exit();
    c.label("ours");
    c.load(DW, 6, 1, 0);
    c
}
/// Consume a canonical positive u32 in a bounded cgroup name. R5 always
/// points at one of the statically initialized stack bytes. This keeps
/// app-steam-app42-extra.scope and lookalike ViaVPN names out of the map.
fn decimal(c: &mut Code, delimiter: u8, parsed: &'static str, other: &'static str) {
    c.imm(3, 0);
    for i in 0..10 {
        c.load(B, 1, 5, 0);
        if i != 0 {
            c.eq(1, delimiter.into(), parsed)
        }
        c.lt(1, if i == 0 { 49 } else { 48 }, other);
        c.gt(1, 57, other);
        c.decimal(3, 1);
        c.add(5, 1);
    }
    c.wide(4, u32::MAX.into());
    c.gt_reg(3, 4, other);
    c.load(B, 1, 5, 0);
    c.ne(1, delimiter.into(), other);
    c.label(parsed);
    c.add(5, 1);
}
fn suffix(c: &mut Code, other: &'static str) {
    for (i, &ch) in b"scope\0".iter().enumerate() {
        c.load(B, 1, 5, i as i16);
        c.ne(1, ch.into(), other);
    }
}
impl Hooks<'_> {
    fn owner(&self, c: &mut Code) {
        c.call(UID);
        c.ne32(0, self.user, "pass");
        // /user.slice/user-UID.slice (also covers ordinary session scopes).
        c.imm(1, 2);
        c.call(ANCESTOR);
        c.wide(1, self.group_id);
        c.ner(0, 1, "pass");
    }
    /// R9 is the current task. The kernel increments self_exec_id as the
    /// new image takes over. A failed exec keeps the old generation, so even
    /// a failed attempt at a different route cannot change existing sockets
    /// or affect a subsequent fork. No tracepoint delivery is required.
    ///
    /// The kernel's change of generation selects the new policy. The first
    /// reader merely folds that selection into the hot active slot. Every
    /// consumer (fork, exec, socket, broker) must go through this path.
    pub(super) fn active_task(&self, c: &mut Code, missing: &'static str) -> io::Result<()> {
        c.call(CURRENT);
        c.r(9, 0);
        task(c, self.tasks, 9, false);
        c.eq(0, 0, missing);
        c.load(W, 2, 0, 4);
        c.eq(2, 0, "active");
        c.load(DW, 3, 9, self.btf.field("task_struct.self_exec_id")?);
        c.load(DW, 4, 0, 24);
        c.eqr(3, 4, "active");
        // A pending Proton exec can race a policy replacement or detach.
        // Never expose the internal token as an unfiltered socket mark.
        c.ne(2, split::PROTON, "resolved");
        c.imm(2, split::VPN);
        c.label("resolved");
        c.store(W, 0, 0, 2);
        c.put(W, 0, 4, 0);
        c.label("active");
        Ok(())
    }
    fn launch(&self) -> io::Result<Program> {
        let mut c = lsm(8);
        self.owner(&mut c);
        slot(&mut c, self.rules);
        c.eq(0, 0, "pass"); // all guards are attached before the rules go live
        c.r(7, 0);
        // Resolve the kernel's opened file, before #! interpreter selection.
        // Match a full, NUL-terminated canonical path, never comm or argv[0].
        // LPM lookup ignores the scratch bytes after the NUL in d_path.
        const PATH: i16 = -272;
        for i in (0..PATH_CAP).step_by(8) {
            c.put(DW, FP, PATH + i as i16, 0)
        }
        c.load(DW, 1, 6, self.btf.field("linux_binprm.file")?);
        c.add(1, self.btf.field("file.f_path")?.into());
        c.ptr(2, PATH);
        c.imm(3, PATH_CAP as i32);
        c.kfunc(self.btf.symbol("bpf_path_d_path")?);
        c.imm(8, 0);
        c.put(W, FP, -8, 0);
        c.negative(0, "inherited");
        c.put(W, FP, PATH - 4, (PATH_CAP * 8) as i32);
        c.r(1, 7);
        c.ptr(2, PATH - 4);
        c.call(LOOKUP);
        c.eq(0, 0, "overlay");
        c.load(W, 8, 0, 0);
        // Explicit VPN and strict policy always precede the Steam overlay.
        c.eq(8, ROUTED, "overlay");
        c.ne(8, DIRECT, "inherited");
        c.label("overlay");
        slot(&mut c, self.steam);
        c.eq(0, 0, "inherited");
        c.r(1, 0);
        c.ptr(2, PATH - 4);
        c.call(LOOKUP);
        c.eq(0, 0, "inherited");
        c.load(W, 1, 0, 0);
        c.eq(1, split::CLIENT, "use_profile");
        // Preserve the base rule until the parent is known. A directory
        // rule can never affect an independent launch outside Steam.
        c.store(W, FP, -8, 8);
        c.label("use_profile");
        c.r(8, 1);
        c.label("inherited");
        c.imm(7, 0);
        self.active_task(&mut c, "scope")?;
        c.put(W, 0, 4, 0); // retire pending state from an earlier failed exec
        c.load(W, 7, 0, 0); // keep parent policy across fork and exec
        c.label("scope");
        c.eq(7, split::CLIENT, "scope_name");
        c.eq(8, ROUTED, "scope_name");
        c.lt(8, split::AUTO, "scope_name");
        c.load(W, 8, FP, -8);
        c.label("scope_name");
        // ViaVPN creates a dedicated viavpn-PID.scope before executing
        // novpn-first. Its choice must already win inside that first check.
        c.r(3, 9);
        for field in [
            "task_struct.cgroups",
            "css_set.dfl_cgrp",
            "cgroup.kn",
            "kernfs_node.name",
        ] {
            // LSM BTF loads avoid four separate probe-read helper calls.
            // A missing component is handled by the final string read.
            c.load(DW, 3, 3, self.btf.field(field)?);
        }
        // A similar application unit name is not an explicit choice.
        // Match viavpn-<nonzero decimal PID>.scope, including the final NUL.
        const NAME: i16 = PATH;
        for i in (0..48).step_by(8) {
            c.put(DW, FP, NAME + i, 0)
        }
        c.ptr(1, NAME);
        c.imm(2, 48);
        c.call(READ_STRING);
        c.negative(0, "no_name");
        c.load(W, 1, FP, NAME);
        c.ne32(1, u32::from_ne_bytes(*b"viav"), "ordinary");
        c.load(H, 1, FP, NAME + 4);
        c.ne(1, i32::from(u16::from_ne_bytes(*b"pn")), "ordinary");
        c.load(B, 1, FP, NAME + 6);
        c.ne(1, b'-'.into(), "ordinary");
        c.ptr(5, NAME + 7);
        decimal(&mut c, b'.', "via_pid", "ordinary");
        suffix(&mut c, "ordinary");
        c.jump("via");
        c.label("no_name");
        c.ne(7, 0, "deny");
        c.ne(8, 0, "deny");
        c.jump("pass");
        c.label("ordinary");
        c.eq(7, VIA, "via");
        c.eq(8, VIA, "via");
        c.eq(7, STRICT, "strict");
        c.eq(8, STRICT, "save");
        c.eq(7, ROUTED, "normal_parent");
        c.gt(7, split::CLIENT, "inherit_class"); // live matches keep their class
        c.eq(7, split::CLIENT, "steam_child");
        c.label("normal_parent");
        c.ne(8, 0, "save");
        c.eq(7, 0, "pass");
        c.jump("inherit_class");
        c.label("steam_child");
        c.load(DW, 1, FP, NAME);
        c.wide(2, u64::from_ne_bytes(*b"app-stea"));
        c.ner(1, 2, "by_directory");
        c.load(W, 1, FP, NAME + 8);
        c.ne32(1, u32::from_ne_bytes(*b"m-ap"), "by_directory");
        c.load(B, 1, FP, NAME + 12);
        c.ne(1, b'p'.into(), "by_directory");
        c.ptr(5, NAME + 13);
        decimal(&mut c, b'-', "steam_id", "by_directory");
        decimal(&mut c, b'.', "steam_pid", "by_directory");
        suffix(&mut c, "by_directory");
        slot(&mut c, self.steam);
        c.eq(0, 0, "inherit_class");
        c.put(W, FP, NAME - 4, 48 * 8);
        c.r(1, 0);
        c.ptr(2, NAME - 4);
        c.call(LOOKUP);
        c.eq(0, 0, "inherit_class");
        c.load(W, 8, 0, 0);
        c.jump("save");
        c.label("by_directory");
        c.gt(8, split::CLIENT, "save");
        c.label("inherit_class");
        c.r(8, 7);
        c.jump("save");
        c.label("strict");
        c.imm(8, STRICT);
        c.jump("save");
        c.label("via");
        // A contradictory launch must not silently send torrent DNS via VPN.
        c.eq(7, STRICT, "deny");
        c.eq(8, STRICT, "deny");
        c.imm(8, VIA);
        c.label("save");
        task(&mut c, self.tasks, 9, true);
        c.eq(0, 0, "deny");
        // This choice applies iff the task transitions to a new image.
        c.load(DW, 2, 9, self.btf.field("task_struct.self_exec_id")?);
        c.store(DW, 0, 24, 2);
        c.store(W, 0, 4, 8);
        c.label("pass");
        c.ret(0);
        c.label("deny");
        c.ret(-13);
        Program::load(
            "nv_launch",
            Hook::Lsm(self.btf.symbol("bpf_lsm_bprm_creds_for_exec")?),
            c,
        )
    }

    /// Measurement-only witness, after the generation changed and before
    /// returning to userspace. This hook cannot write any policy fields.
    fn witness(&self) -> io::Result<Program> {
        let mut c = Code::default();
        c.call(CURRENT);
        c.r(9, 0);
        task(&mut c, self.tasks, 9, false);
        c.eq(0, 0, "pass");
        c.r(6, 0);
        c.put(DW, 6, 8, 0);
        c.put(DW, 6, 16, 0);
        c.load(W, 1, 6, 4);
        c.eq(1, 0, "pass");
        c.load(DW, 1, 9, self.btf.field("task_struct.self_exec_id")?);
        c.load(DW, 2, 6, 24);
        c.eqr(1, 2, "pass");
        c.call(CLOCK);
        c.store(DW, 6, 8, 0);
        c.label("pass");
        c.ret(0);
        Program::load(
            "nv_witness",
            Hook::Lsm(self.btf.symbol("bpf_lsm_bprm_committed_creds")?),
            c,
        )
    }
    fn fork(&self) -> io::Result<Program> {
        let mut c = lsm(16);
        self.active_task(&mut c, "pass")?;
        c.load(W, 7, 0, 0);
        c.eq(7, 0, "pass");
        // Copy only the active policy, never an unsuccessful pending exec.
        task(&mut c, self.tasks, 6, true);
        c.eq(0, 0, "deny");
        c.store(W, 0, 0, 7);
        c.label("pass");
        c.ret(0);
        c.label("deny");
        c.ret(-12);
        Program::load(
            "nv_fork",
            Hook::Lsm(self.btf.symbol("bpf_lsm_task_alloc")?),
            c,
        )
    }
    fn create(&self) -> io::Result<Program> {
        let mut c = Code::default();
        c.r(6, 1);
        self.active_task(&mut c, "allow")?;
        c.r(7, 0);
        c.load(W, 8, 7, 0);
        c.eq(8, ROUTED, "configured");
        c.lt(8, split::CLIENT, "regular");
        // On cold login the profile can precede the VPN. Arm no socket
        // until filtering and DNS are ready. Retry in the same process.
        c.put(W, FP, -4, 1);
        c.ptr(2, -4);
        c.map(1, self.tunnel);
        c.call(LOOKUP);
        c.eq(0, 0, "deny");
        c.load(W, 1, 0, 0);
        c.eq(1, 0, "deny");
        c.r(1, 8);
        c.add(1, split::TAG);
        c.store(W, 6, 16, 1); // immutable socket role, before return to user space
        c.jump("record");
        c.label("regular");
        c.eq(8, DIRECT, "configured");
        c.ne(8, STRICT, "record");
        c.label("configured");
        // Acquire both fields of the current route in a single load.
        c.tagged_route(self.device, 9, 1);
        c.eq(1, 0, "deny");
        c.store(W, 6, 16, 1); // bpf_sock.mark
        c.ne(8, STRICT, "record");
        c.eq(9, 0, "deny");
        sk(&mut c, self.sockets, 6, true);
        c.eq(0, 0, "deny");
        c.r(1, 9);
        c.and32(1, i32::MAX);
        c.store(W, 0, 0, 1); // always remember the verified physical device
        c.negative(9, "check_family");
        c.jump("bind");
        c.label("check_family");
        // Only protected IPv4 TCP/UDP needs to choose between the private
        // resolver and the uplink. Both packet guards and SO_MARK are
        // already in force. Bind once, on connect / first UDP send.
        c.load(W, 2, 6, 4);
        c.ne(2, 2, "bind");
        c.load(W, 2, 6, 12);
        c.eq(2, 6, "record");
        c.eq(2, 17, "record");
        c.label("bind");
        c.store(W, 6, 0, 1); // bpf_sock.bound_dev_if
        c.label("record");
        if self.measure {
            // Sample only after all writes to the very first socket. The
            // production program omits the clock read and both stores.
            c.load(DW, 1, 7, 16);
            c.ne(1, 0, "allow");
            c.call(CLOCK);
            c.store(DW, 7, 16, 0);
        }
        c.label("allow");
        c.ret(1);
        c.label("deny");
        c.ret(0);
        Program::load("nv_create", Hook::Cgroup(self.group, 9, 2), c)
    }
    pub fn all(&self) -> io::Result<Vec<Program>> {
        let mut hooks = vec![self.create()?, self.fork()?];
        if self.measure {
            hooks.push(self.witness()?);
        }
        hooks.push(self.launch()?);
        Ok(hooks)
    }
}

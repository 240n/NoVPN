#!/usr/bin/env python3
"""novpn-bpf — set SO_MARK on every socket created inside a cgroup.

Attaches a 4-instruction BPF_PROG_TYPE_CGROUP_SOCK program (sock_create hook)
to a cgroup v2 directory; it applies to all descendant cgroups too. With the
mark set on the socket itself, the kernel picks the bypass route (and the real
source address) already at connect()/sendto(), so the VPN going up or down
later does not change the source address of existing sockets.

  novpn-bpf attach CGROUP_DIR MARK PIN
  novpn-bpf detach CGROUP_DIR PIN
  novpn-bpf status CGROUP_DIR PIN
  novpn-bpf torrent CGROUP_DIR MARK IFINDEX

PIN is a path on bpffs (e.g. /sys/fs/bpf/novpn-4242) that keeps a handle to
the loaded program so it can be detached later.
"""

import ctypes
import errno
import os
import platform
import struct
import sys

SYS_BPF = {"x86_64": 321, "aarch64": 280, "armv7l": 386, "i686": 357, "riscv64": 280}

BPF_PROG_LOAD = 5
BPF_OBJ_PIN = 6
BPF_OBJ_GET = 7
BPF_PROG_ATTACH = 8
BPF_PROG_DETACH = 9
BPF_OBJ_GET_INFO_BY_FD = 15
BPF_PROG_QUERY = 16

BPF_PROG_TYPE_CGROUP_SKB = 8
BPF_PROG_TYPE_CGROUP_SOCK = 9
BPF_CGROUP_INET_INGRESS = 0
BPF_CGROUP_INET_EGRESS = 1
BPF_CGROUP_INET_SOCK_CREATE = 2
BPF_F_ALLOW_MULTI = 2

OFF_BPF_SOCK_DEVICE = 0  # offsetof(struct bpf_sock, bound_dev_if)
OFF_SKB_IFINDEX = 40  # offsetof(struct __sk_buff, ifindex)
OFF_BPF_SOCK_MARK = 16  # offsetof(struct bpf_sock, mark)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


class BpfError(Exception):
    def __str__(self):
        return str(self.args[0])


def bpf(cmd, attr):
    nr = SYS_BPF.get(platform.machine())
    if nr is None:
        raise BpfError(f"unsupported architecture {platform.machine()}")
    buf = ctypes.create_string_buffer(bytes(attr), len(attr))
    ret = libc.syscall(nr, cmd, buf, len(attr))
    if ret < 0:
        e = ctypes.get_errno()
        raise BpfError(f"bpf cmd {cmd}: {os.strerror(e)}", e)
    return ret, buf.raw


def insn(code, dst=0, src=0, off=0, imm=0):
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def prog_load(mark, ifindex=None):
    if not 0 < mark <= 0xFFFFFFFF:
        raise BpfError("mark must be a non-zero uint32")
    # eBPF stores a signed 32-bit immediate even for the unsigned socket field.
    mark = ctypes.c_int32(mark).value
    code = b""
    if ifindex is not None:
        if not 0 < ifindex <= 0x7FFFFFFF:
            raise BpfError("invalid interface index")
        code += insn(0xB7, dst=2, imm=ifindex)
        code += insn(0x63, dst=1, src=2, off=OFF_BPF_SOCK_DEVICE)
    code += b"".join(
        [
            insn(0xB7, dst=2, imm=mark),  # r2 = mark
            insn(0x63, dst=1, src=2, off=OFF_BPF_SOCK_MARK),  # *(u32 *)(r1 + 16) = r2
            insn(0xB7, dst=0, imm=1),  # r0 = 1 (allow)
            insn(0x95),  # exit
        ]
    )
    return load_program(code, BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE)


def device_filter(ifindex, attach_type):
    # One equality test per packet. Do not look at DNS names, payload or peers.
    code = b"".join(
        [
            insn(0x61, dst=2, src=1, off=OFF_SKB_IFINDEX),
            insn(0xB7, dst=0, imm=0),
            insn(0x55, dst=2, off=1, imm=ifindex),  # wrong device -> deny
            insn(0xB7, dst=0, imm=1),
            insn(0x95),
        ]
    )
    return load_program(code, BPF_PROG_TYPE_CGROUP_SKB, attach_type)


def load_program(code, program_type, attach_type):
    insns = ctypes.create_string_buffer(code, len(code))
    lic = ctypes.create_string_buffer(b"GPL")
    log = ctypes.create_string_buffer(65536)
    attr = bytearray(128)
    struct.pack_into(
        "<IIQQIIQ",
        attr,
        0,
        program_type,
        len(code) // 8,
        ctypes.addressof(insns),
        ctypes.addressof(lic),
        1,
        len(log),
        ctypes.addressof(log),
    )
    attr[48:58] = b"novpn_mark"
    struct.pack_into("<I", attr, 68, attach_type)
    try:
        fd, _ = bpf(BPF_PROG_LOAD, attr)
    except BpfError as e:
        msg = log.value.decode(errors="replace").strip()
        raise BpfError(f"{e}\n{msg}" if msg else str(e), *e.args[1:]) from e
    return fd


def obj_pin(fd, path):
    p = ctypes.create_string_buffer(path.encode())
    attr = bytearray(24)
    struct.pack_into("<QI", attr, 0, ctypes.addressof(p), fd)
    bpf(BPF_OBJ_PIN, attr)


def obj_get(path):
    p = ctypes.create_string_buffer(path.encode())
    attr = bytearray(24)
    struct.pack_into("<Q", attr, 0, ctypes.addressof(p))
    fd, _ = bpf(BPF_OBJ_GET, attr)
    return fd


def prog_id(fd):
    info = ctypes.create_string_buffer(256)
    attr = bytearray(16)
    struct.pack_into("<IIQ", attr, 0, fd, len(info), ctypes.addressof(info))
    bpf(BPF_OBJ_GET_INFO_BY_FD, attr)
    return struct.unpack_from("<I", info.raw, 4)[0]


def attached_ids(cgfd, attach_type=BPF_CGROUP_INET_SOCK_CREATE):
    ids = (ctypes.c_uint32 * 64)()
    attr = bytearray(40)
    struct.pack_into("<IIIIQI", attr, 0, cgfd, attach_type, 0, 0, ctypes.addressof(ids), 64)
    _, out = bpf(BPF_PROG_QUERY, attr)
    cnt = struct.unpack_from("<I", out, 24)[0]
    return list(ids[:cnt])


def attach(cgfd, fd, attach_type=BPF_CGROUP_INET_SOCK_CREATE):
    attr = bytearray(20)
    struct.pack_into("<IIII", attr, 0, cgfd, fd, attach_type, BPF_F_ALLOW_MULTI)
    bpf(BPF_PROG_ATTACH, attr)


def detach(cgfd, fd, attach_type=BPF_CGROUP_INET_SOCK_CREATE):
    attr = bytearray(20)
    struct.pack_into("<III", attr, 0, cgfd, fd, attach_type)
    bpf(BPF_PROG_DETACH, attr)


def open_cgroup(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    expected = os.environ.get("NOVPN_EXPECT_INO")
    if expected and str(os.fstat(fd).st_ino) != expected:
        os.close(fd)
        raise OSError(errno.ESTALE, "Control group changed before the operation")
    return fd


def drop_pinned(cgfd, pin):
    """Detach the previously pinned program from this cgroup (if attached) and unpin it."""
    if not os.path.exists(pin):
        return
    old = obj_get(pin)
    try:
        detach(cgfd, old)
    except BpfError as e:
        if len(e.args) < 2 or e.args[1] not in (errno.ENOENT, errno.EINVAL):
            raise
    finally:
        os.close(old)
    # Preserve the pin when a detach fails so the next attempt can retry.
    os.unlink(pin)


def cmd_attach(cgroup, mark, pin):
    cgfd = open_cgroup(cgroup)
    try:
        drop_pinned(cgfd, pin)
        fd = prog_load(mark)
        try:
            attach(cgfd, fd)
            try:
                obj_pin(fd, pin)
            except (OSError, BpfError):
                detach(cgfd, fd)
                raise
        finally:
            os.close(fd)
    finally:
        os.close(cgfd)


def cmd_detach(cgroup, pin):
    try:
        cgfd = open_cgroup(cgroup)
    except FileNotFoundError:
        if os.path.exists(pin):
            os.unlink(pin)
        return
    try:
        drop_pinned(cgfd, pin)
    finally:
        os.close(cgfd)


def cmd_status(cgroup, pin):
    if not os.path.exists(pin):
        print("not loaded")
        return 1
    fd = obj_get(pin)
    try:
        pid = prog_id(fd)
    finally:
        os.close(fd)
    try:
        cgfd = open_cgroup(cgroup)
    except FileNotFoundError:
        print(f"loaded (id {pid}), cgroup missing")
        return 1
    try:
        ok = pid in attached_ids(cgfd)
    finally:
        os.close(cgfd)
    print(f"{'attached' if ok else 'loaded but NOT attached'} (id {pid})")
    return 0 if ok else 1


def cmd_torrent(cgroup, mark, ifindex):
    # A new transient scope per launch. No pins, no persistent changes and
    # no daemon to poll. Linux releases these hooks with the empty scope.
    if not os.environ.get("NOVPN_EXPECT_INO"):
        raise BpfError("missing scope identity")
    cgfd = open_cgroup(cgroup)
    programs = {}
    bound = []
    try:
        programs[BPF_CGROUP_INET_SOCK_CREATE] = prog_load(mark, ifindex)
        for hook in (BPF_CGROUP_INET_EGRESS, BPF_CGROUP_INET_INGRESS):
            programs[hook] = device_filter(ifindex, hook)
        if any(attached_ids(cgfd, hook) for hook in programs):
            raise BpfError("scope already in use")
        for hook, fd in programs.items():
            attach(cgfd, fd, hook)
            bound.append(hook)
            if prog_id(fd) not in attached_ids(cgfd, hook):
                raise BpfError("device restriction not attached")
    except Exception:
        for hook in reversed(bound):
            detach(cgfd, programs[hook], hook)
        raise
    finally:
        for fd in programs.values():
            os.close(fd)
        os.close(cgfd)


def main(argv):
    try:
        if len(argv) == 4 and argv[0] == "torrent":
            cmd_torrent(argv[1], int(argv[2], 0), int(argv[3]))
            return 0
        if len(argv) == 4 and argv[0] == "attach":
            cmd_attach(argv[1], int(argv[2], 0), argv[3])
            return 0
        if len(argv) == 3 and argv[0] == "detach":
            cmd_detach(argv[1], argv[2])
            return 0
        if len(argv) == 3 and argv[0] == "status":
            return cmd_status(argv[1], argv[2])
    except (BpfError, OSError, ValueError) as e:
        print(f"novpn-bpf: {e}", file=sys.stderr)
        return 1
    print(__doc__.split("\n\n")[2], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

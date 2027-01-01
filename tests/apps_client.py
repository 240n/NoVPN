"""Clients and fault probes for the offline KVM test. Never run on a host."""
import errno
import os
import runpy
import socket
import struct
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Run tests/isolated_apps.py instead.")

assert os.getuid() == 1000
D = "198.51.100.40"
V = "203.0.113.53"
VIA = "/usr/local/bin/viavpn"
APP = "/usr/bin/test-direct"
PY = "/usr/bin/python3"
NESTED = "/usr/bin/test-strict"
M = 0x2024
SELF = Path(__file__)
QUERY = bytes.fromhex("322701000001000000000000") + b"\x07tracker\x07example\x04test\x00\x00\x01\x00\x01"


def info(so):
    return so.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), so.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0")


def expect(mode):
    return (0 if mode == "via" else M, b"labWan" if mode == "strict" else b"")


def socket_check(mode, network=True):
    for family in (socket.AF_INET, socket.AF_INET6):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as so:
                assert info(so) == expect(mode), (info(so), mode, Path("/proc/self/cgroup").read_text())
                if network and family == socket.AF_INET:
                    so.settimeout(3)
                    so.connect((D, 6000))
                    so.sendall(b"hello")
                    assert so.recv(64) == (b"vpn-hello" if mode == "via" else b"hello")
                    assert so.getsockname()[0] == ("203.0.113.2" if mode == "via" else "192.0.2.2")
                    assert info(so) == expect(mode)


def dns(target, kind, answer, connected=True, timeout=2):
    tcp = kind == socket.SOCK_STREAM
    msg = (struct.pack("!H", len(QUERY)) if tcp else b"") + QUERY
    with socket.socket(socket.AF_INET, kind) as so:
        so.settimeout(timeout)
        if connected:
            so.connect((target, 53))
            assert so.getpeername() == (target, 53), (target, so.getpeername())
            so.sendall(msg)
            reply = so.recv(2048)
            if tcp:
                assert len(reply) >= 2
                n = struct.unpack("!H", reply[:2])[0]
                reply = reply[2:]
                while len(reply) < n:
                    rest = so.recv(n - len(reply))
                    assert rest
                    reply += rest
        else:
            so.sendto(msg, (target, 53))
            reply, peer = so.recvfrom(2048)
            assert peer == (target, 53), peer
        assert reply[:2] == QUERY[:2] and socket.inet_aton(answer) in reply, (target, kind, reply.hex())


def must_fail(f):
    try:
        f()
    except OSError:
        return
    raise AssertionError("unexpected network success")


def inherit(mode):
    socket_check(mode)
    results = []

    def thread():
        socket_check(mode)
        results.append(1)
    threads = [threading.Thread(target=thread) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 6
    pid = os.fork()
    if pid == 0:
        socket_check(mode)
        os._exit(0)
    assert os.waitpid(pid, 0)[1] == 0
    sp.run([PY, "-I", SELF, "simple", mode], check=True, timeout=6)


def nested():
    socket_check("direct")
    with socket.socket(type=socket.SOCK_DGRAM) as so:
        so.settimeout(2)
        so.connect((D, 6000))
        so.send(b"before")
        assert so.recv(64) == b"before"
        sp.run([VIA, APP, "-I", SELF, "inherit", "via"], check=True, timeout=10)
        so.send(b"after")
        assert so.recv(64) == b"after" and info(so) == expect("direct")
    socket_check("direct")


def verify_resolvers(ordinary=False):
    inherit("direct" if ordinary else "strict")
    assert Path("/etc/resolv.conf").read_text() == "nameserver 127.0.0.53\n"
    for path in ("/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket", "/run/dbus/system_bus_socket", "/tmp/dns-alias"):
        with socket.socket(socket.AF_UNIX) as so:
            if ordinary and path == "/run/dbus/system_bus_socket":
                so.connect(path)
                continue
            try:
                so.connect(path)
            except OSError as e:
                assert e.errno == errno.ECONNREFUSED, (e, path)
            else:
                raise AssertionError(path)
    if not ordinary:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as so:
            must_fail(lambda:so.sendto(b"not-a-query", "/run/avahi-daemon/socket"))
    # User IPC (Wayland, application D-Bus) must remain usable.
    with socket.socket(socket.AF_UNIX) as so:
        so.connect("/tmp/user-app.sock")
    print("PASS", "ordinary" if ordinary else "strict", "DNS broker denial via socket and alias, benign IPC still works", flush=True)
    assert socket.gethostbyname("seed.example.test") == D


def strict():
    verify_resolvers()
    addrs = socket.getaddrinfo("seed6.example.test", 443, 0, socket.SOCK_STREAM)
    assert {a[4][0] for a in addrs} == {D}, addrs
    for target in ("127.0.0.53", "127.0.0.54", "1.1.1.1", "203.0.113.53"):
        dns(target, socket.SOCK_STREAM, D)
        dns(target, socket.SOCK_DGRAM, D)
        dns(target, socket.SOCK_DGRAM, D, False)
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET6, kind) as so:
            so.settimeout(0.3)
            must_fail(lambda:so.connect(("::1", 53)))
            if kind == socket.SOCK_DGRAM:
                must_fail(lambda:so.sendto(QUERY, ("2001:db8::53", 53)))
        with socket.socket(socket.AF_INET, kind) as so:
            for opt, value in ((25, b""), (25, b"labVpn\0"), (62, 0), (36, 0)):
                must_fail(lambda:so.setsockopt(1, opt, value))
            assert info(so) == expect("strict")
    print("PASS strict getaddrinfo, TCP, UDP connect and sendto/recvfrom, IPv6 DNS blocked, binding protected", flush=True)


def bad_exec(mode):
    socket_check(mode)
    for bad in ("/usr/bin/nv-bad", "/usr/bin/nv-nointerp"):
        try:
            os.execv(bad, [bad])
        except OSError as e:
            assert e.errno in (errno.ENOENT, errno.ENOEXEC)
        else:
            raise AssertionError(bad)
        socket_check(mode)
    os.execv(PY, [PY, "-I", str(SELF), "simple", mode])


def loss():
    socket_check("strict")
    with socket.socket(type=socket.SOCK_DGRAM) as held:
        held.settimeout(0.25)
        held.connect((D, 6000))
        held.send(b"ping")
        assert held.recv(64) == b"ping"
        Path("/tmp/strict-up").touch()
        until = time.monotonic() + 15
        while not Path("/tmp/strict-down").exists():
            assert time.monotonic() < until
            time.sleep(0.02)
        must_fail(lambda:(held.send(b"again"), held.recv(64)))
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            for target in ("127.0.0.53", "1.1.1.1", "203.0.113.53"):
                must_fail(lambda:dns(target, kind, D, timeout=.25))
            with socket.socket(socket.AF_INET, kind) as so:
                so.settimeout(.25)
                must_fail(lambda:(so.connect((D, 6000)), so.sendall(b"x"), so.recv(8)))
    must_fail(lambda:socket.gethostbyname("lost.example.test"))
    print("PASS strict held and new sockets, DNS unavailable with direct uplink down", flush=True)


def main():
    kind, *args = sys.argv[1:]
    if kind == "simple":
        socket_check(*args)
    elif kind == "labels":
        socket_check(*args, network=False)
    elif kind == "inherit":
        inherit(*args)
    elif kind == "fork-first":
        # The child has to inherit even if its parent has not used a socket.
        pid = os.fork()
        if pid == 0:
            socket_check(args[0])
            os._exit(0)
        assert os.waitpid(pid, 0)[1] == 0
        os.execv(PY, [PY, "-I", str(SELF), "simple", args[0]])
    elif kind == "via-descendant":
        os.execv(APP, [APP, "-I", str(SELF), "simple", "via"])
    elif kind == "nested":
        nested()
    elif kind == "bad":
        bad_exec(*args)
    elif kind == "strict":
        strict()
    elif kind == "ordinary":
        verify_resolvers(True)
    elif kind == "loss":
        loss()
    elif kind == "control":
        socket_check("via")
        for ty in (1, 2):
            dns("1.1.1.1", ty, V)
    elif kind == "late-reset":
        with socket.socket() as s:
            assert info(s) == expect("strict")
            s.settimeout(3)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.connect((D, 6000))
            s.sendall(b"late-peer")
            assert s.recv(9, socket.MSG_WAITALL) == b"late-peer"
            assert s.getsockname()[0] == "192.0.2.2"
    elif kind == "tracker":
        runpy.run_path("/guest.py")["tracker"]()
    elif kind == "desktop":
        with socket.socket() as parent:
            assert info(parent) == (0, b"")
        runpy.run_path("/guest.py")["desktop_client"]()
    elif kind == "adapter":
        pending = None
        for tag in ("labWan", "labWifi", "labWan"):
            assert input() == tag
            active, other = ("192.0.2.2", "10.55.55.2")
            if tag == "labWifi":
                active, other = other, active
            if pending is not None:
                # The fd remembers the previous NIC. It cannot silently
                # become a new listener on either address after handover.
                for addr in (active, other):
                    try:
                        pending.bind((addr, 0))
                    except PermissionError:
                        pass
                    else:
                        raise AssertionError(("stale socket accepted", tag, addr))
                pending.close()
            pending = socket.socket(type=socket.SOCK_DGRAM)
            with socket.socket(type=socket.SOCK_DGRAM) as so:
                assert info(so) == (M, tag.encode()), (info(so), tag)
                so.bind((active, 0))
                so.settimeout(3)
                so.connect((D, 6000))
                so.send(b"adapter")
                assert so.recv(64) == b"adapter"
            for ty in (1, 2):
                dns("127.0.0.53", ty, D)
            print("OK", tag, flush=True)
        pending.close()
    elif kind == "editor":
        sys.path.insert(0, str(SELF.parent))
        import rules
        assert rules.executable_rules_available()
        p = "/usr/bin/test-direct"
        reply = rules.executable_rules("via", p)
        assert any(row["path"] == p and row["mode"] == "via" for row in reply["rows"])
        reply = rules.executable_rules("direct", p)
        assert any(row["path"] == p and row["mode"] == "direct" for row in reply["rows"])
        print("PASS Qt backend with real Rust IPC and no launcher edits", flush=True)
    elif kind == "takeover":
        with socket.socket(type=socket.SOCK_DGRAM) as so:
            so.settimeout(3)
            so.connect((D, 6000))
            so.send(b"old")
            assert so.recv(64) == b"old"
            print("READY", flush=True)
            assert input() == "check"
            so.send(b"same")
            assert so.recv(64) == b"same"
            socket_check("direct")
    elif kind == "pass-unix":
        with socket.socket(socket.AF_UNIX) as s:
            s.connect("/run/systemd/resolve/inherited")
            sp.run([NESTED, "-I", SELF, "inherited", str(s.fileno())], pass_fds=(s.fileno(),), timeout=7, check=True)
    elif kind == "inherited":
        with socket.socket(fileno=int(args[0])) as s:
            try:
                s.sendall(b"dummy")
            except OSError as e:
                assert e.errno in (errno.ECONNREFUSED, errno.EACCES)
            else:
                raise AssertionError("inherited DNS agent reached")
        print("PASS strict cannot send to an inherited resolver connection", flush=True)
    elif kind == "pass-fds":
        with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
            assert info(udp) == (0, b"")
            udp.connect(("1.1.1.1", 53))
            fds = (udp.fileno(), tcp.fileno())
            sp.run([NESTED, "-I", SELF, "fds", *map(str, fds)], pass_fds=fds, check=True, timeout=10)
    elif kind == "fds":
        with socket.socket(fileno=int(args[0])) as udp, socket.socket(fileno=int(args[1])) as tcp:
            for fn in (lambda:udp.send(QUERY), lambda:tcp.connect(("1.1.1.1", 53))):
                try:
                    fn()
                except PermissionError:
                    pass
                else:
                    raise AssertionError("inherited socket not blocked")
        print("PASS strict cannot send or connect on a non-strict inherited DNS socket", flush=True)
    elif kind == "positive":
        dns("1.1.1.1", 2, D)
    elif kind == "hijack":
        for ty in (1, 2):
            must_fail(lambda:dns("1.0.0.1", ty, D, timeout=.4))
    else:
        raise ValueError(kind)


if __name__ == "__main__":
    main()

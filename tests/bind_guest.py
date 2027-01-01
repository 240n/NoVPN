"""Only in the isolated NoVPN guest. All addresses belong to its own cables."""
import errno
import os
import select
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

if not (__debug__ and Path("/novpn-lab").is_file() and "novpn.lab=1" in Path("/proc/cmdline").read_text().split()):
    raise SystemExit("Run isolated_dot.py test --app-rules --resolved inside the offline lab.")

WAN = "192.0.2.2"
VPN = "203.0.113.2"
WAN6 = "2001:db8:40::2"
VPN6 = "2001:db8:50::2"
SHARED = "fe80::29"
LINK = "fe80::53"
ALIAS = "192.0.2.66"
NEW_ALIAS = "192.0.2.67"
NOVPN = "/usr/local/bin/novpn"
STRICT = "/usr/bin/ktorrent"
PY = "/usr/bin/python3"


def denied(action, reason):
    try:
        action()
    except PermissionError as error:
        assert error.errno in (errno.EPERM, errno.EACCES), error
    else:
        raise AssertionError(("forbidden operation succeeded", reason))


def bind(socktype, host, port=0, zone=0, *, reject=False, device=None, deferred=False):
    v6 = ":" in host
    addr = (host, port, 0, zone) if v6 else (host, port)
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socktype) as fd:
        if deferred:
            fd.setsockopt(socket.IPPROTO_IP, socket.IP_BIND_ADDRESS_NO_PORT, 1)
        if reject:
            denied(lambda: fd.bind(addr), (addr, socktype, deferred))
            assert fd.getsockname()[1] == 0
            return
        fd.bind(addr)
        if socktype == socket.SOCK_STREAM and not deferred:
            fd.listen(1)
        if device:
            actual = fd.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0")
            assert actual == device, (addr, actual, device)


def client(role):
    assert os.getuid() == 1000
    wan = socket.if_nametoindex("labWan")
    vpn = socket.if_nametoindex("labVpn")
    if role == "blocked":
        def create():
            with socket.socket(type=socket.SOCK_DGRAM):
                raise AssertionError("strict socket survived incomplete policy")
        denied(create, "incomplete policy")
        return
    if role == "reassign":
        # Keep a not-yet-bound fd over the change, then also try a fresh fd.
        with socket.socket(type=socket.SOCK_DGRAM) as waiting:
            bind(socket.SOCK_DGRAM, ALIAS, device=b"labWan")
            print("ready", flush=True)
            assert input() == "moved"
            # Wait for the real netlink worker to admit a previously unknown
            # address. No explicit sync, process restart or new wrapper.
            deadline = time.monotonic() + 6
            while True:
                try:
                    bind(socket.SOCK_DGRAM, NEW_ALIAS, device=b"labWan")
                except PermissionError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.08)
                else:
                    break
            denied(lambda: waiting.bind((ALIAS, 0)), "address changed before bind")
        role = "alias-gone"
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        if role == "alias-gone":
            # The address is still valid, but now exclusively on the tunnel.
            bind(kind, ALIAS, reject=True)
            bind(kind, WAN, device=b"labWan")
            continue
        if role == "control":
            for addr, zone in [(VPN, 0), (VPN6, 0), (LINK, vpn), (SHARED, vpn)]:
                bind(kind, addr, zone=zone)
            continue
        assert role == "strict"
        for addr, zone in [(WAN, 0), (ALIAS, 0), (WAN6, 0), ("::ffff:" + WAN, 0), (SHARED, wan)]:
            bind(kind, addr, zone=zone, device=b"labWan")
        for addr, zone in [(VPN, 0), (VPN6, 0), ("::ffff:" + VPN, 0), (LINK, vpn),
                           (SHARED, vpn), ("::", vpn), ("2001:db8:90::c000:202", 0)]:
            bind(kind, addr, zone=zone, reject=True)
        for any_ip in ("0.0.0.0", "::"):
            bind(kind, any_ip, 31652, device=b"labWan")
        bind(kind, SHARED, zone=vpn, reject=True, deferred=True)
        bind(kind, SHARED, zone=wan, device=b"labWan", deferred=True)
        with socket.socket(socket.AF_INET, kind) as fd:
            denied(lambda: fd.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"labVpn\0"), "device")
            denied(lambda: fd.setsockopt(socket.SOL_SOCKET, 62, vpn), "index")
            denied(lambda: fd.bind((VPN, 0)), "retry")
            fd.bind((WAN, 0))
        with socket.socket(socket.AF_INET, kind) as fd:
            fd.bind(("0.0.0.0", 0))
            fd.settimeout(4)
            fd.connect(("127.0.0.53", 53))
            assert fd.getpeername() == ("127.0.0.53", 53)
            assert fd.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0") == b"lo"


def verify(user, ip, run):
    assert os.getuid() == 0

    def execute(role, *prefix):
        run(*user(*prefix, "-IB", "/bind_guest.py", role))

    def sync():
        run("/usr/local/lib/novpn/novpn-core", "network", "sync")

    addresses = [(WAN6, "labWan"), (VPN6, "labVpn"), (SHARED, "labWan"),
                 (SHARED, "labVpn"), (LINK, "labVpn")]
    for addr, dev in addresses:
        ip("-6", "addr", "add", addr + "/128", "dev", dev, "nodad")
    ip("addr", "add", ALIAS + "/32", "dev", "labWan")
    sync()
    execute("control", PY)
    execute("control", "/usr/local/bin/viavpn", PY)
    conflict = sp.run(user("/usr/local/bin/viavpn", STRICT, "-IB", "-c", "pass"),
                      capture_output=True, timeout=10)
    assert conflict.returncode == 126 and b"os error 13" in conflict.stderr, conflict
    execute("strict", STRICT)
    execute("strict", NOVPN, "--torrent", PY)
    print("PASS strict TCP/UDP binds, IPv4, mapped IPv4, IPv6, duplicate zones, deferred ports, DNS and ViaVPN controls", flush=True)
    def pending(*prefix):
        return sp.Popen(user(*prefix, "-IB", "/bind_guest.py", "reassign"),
                        stdin=sp.PIPE, stdout=sp.PIPE, text=True)
    with pending(STRICT) as app, pending(NOVPN, "--torrent", PY) as legacy:
        for client in (app, legacy):
            assert select.select([client.stdout], [], [], 10)[0]
            assert client.stdout.readline().strip() == "ready"
        ip("addr", "del", ALIAS + "/32", "dev", "labWan")
        ip("addr", "add", ALIAS + "/32", "dev", "labVpn")
        ip("addr", "add", NEW_ALIAS + "/32", "dev", "labWan")
        for client in (app, legacy):
            client.communicate("moved\n", timeout=10)
            assert client.returncode == 0
    print("PASS bind snapshot refreshed on address reassignment by netlink alone", flush=True)
    ip("addr", "del", NEW_ALIAS + "/32", "dev", "labWan")
    # Keep the original kernel objects alive, but temporarily hide one pin.
    # This permits a reversible partial-failure test with the real services.
    base = Path("/sys/fs/bpf/novpn_apps_1000")
    for name in ("local", "nv_bind6"):
        pin = base / name
        parked = base / "saved_bind"
        pin.rename(parked)
        try:
            status = sp.run(user(NOVPN, "--apps", "verify"), capture_output=True, timeout=10)
            assert status.returncode != 0, status
            result = sp.run(["/usr/local/lib/novpn/novpn-core", "network", "sync"],
                            capture_output=True, text=True, timeout=25)
            assert result.returncode != 0 and "Не все фильтры" in result.stderr, result
            execute("blocked", STRICT)
            execute("control", PY)
            execute("alias-gone", NOVPN, "--torrent", PY)
        finally:
            parked.rename(pin)
            sync()
        execute("alias-gone", STRICT)
    print("PASS missing address map or IPv6 hook stopped strict sockets only, both restored on event", flush=True)
    ip("addr", "del", ALIAS + "/32", "dev", "labVpn")
    for addr, dev in addresses:
        ip("-6", "addr", "del", addr + "/128", "dev", dev)
    sync()


if __name__ == "__main__":
    client(sys.argv[1])

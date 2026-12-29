"""Faults in an offline systemd guest only. A second egress has a distinct echo reply."""

import errno
import fcntl
import json
import os
import select
import signal
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

if (
    not __debug__
    or not Path("/novpn-lab").is_file()
    or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split()
):
    raise SystemExit("Use isolated_kernel.py --systemd --failures, never run on the host.")

LIB = Path("/usr/local/lib/novpn")
PY = "/usr/bin/python3"
CHECK = [PY, "-I", "-u", str(LIB / "recovery_guest.py")]
NET = "novpn-network.service"
WORKER = "novpn-maintain.service"
LOCK = Path("/run/novpn/network.lock")
DEST6 = "2001:db8:3::40"
now = time.monotonic
sys.path.insert(0, str(LIB))
from network_guest import CONF, HOOK, count, read, run, stable  # noqa: E402
from route_guest import DEST, DIRECT, VIA, add_vpn  # noqa: E402


def echo6(side):
    with (
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp,
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp,
    ):
        for s in tcp, udp:
            s.bind((DEST6, 6000))
        tcp.listen()
        Path("/tmp/ipv6-" + side).touch()
        while True:
            for s in select.select([tcp, udp], [], [])[0]:
                prefix = b"vpn-" if side == "vpn" else b""
                if s is tcp:
                    conn, _ = tcp.accept()
                    with conn:
                        conn.settimeout(4)
                        conn.sendall(prefix + conn.recv(64))
                else:
                    data, addr = s.recvfrom(64)
                    s.sendto(prefix + data, addr)


def client(mode, path):
    assert os.getuid() == 1000
    assert os.environ["NOVPN_ROUTE"] == ("vpn" if mode == "via" else "direct")
    checks = []
    for family, target in [(socket.AF_INET, DEST), (socket.AF_INET6, DEST6)]:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as s:
                mark = s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
                assert mark == (0 if mode == "via" else 0x2024), (mode, mark)
                s.settimeout(0.35 if path == "blocked" else 2)
                try:
                    s.connect((target, 6000))
                    s.sendall(b"check")
                    response = s.recv(64)
                except OSError as exc:
                    assert path == "blocked" and (
                        isinstance(exc, TimeoutError)
                        or exc.errno
                        in (
                            errno.ENETUNREACH,
                            errno.EHOSTUNREACH,
                            errno.EPERM,
                            errno.EACCES,
                        )
                    ), exc
                else:
                    assert path != "blocked" and response == (
                        b"vpn-check" if path == "vpn" else b"check"
                    ), (target, mark, path, response)
                checks.append((family, kind))
    assert len(checks) == 4
    print("PROBE", mode, hex(mark), path, "v4+v6 TCP+UDP", flush=True)


def held(mode):
    """Keep the original UDP sockets and source ports through the outage."""
    via = mode == "via"
    expected = 0 if via else 0x2024
    with (
        socket.socket(type=socket.SOCK_DGRAM) as v4,
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6,
    ):
        for sock, target in [(v4, DEST), (v6, DEST6)]:
            sock.connect((target, 6000))
            sock.settimeout(0.5 if via else 0.1)
        ports = [s.getsockname() for s in (v4, v6)]
        attempts = replies = 0

        def exchange(payload, allow_loss):
            nonlocal attempts, replies
            for idx, sock in enumerate((v4, v6)):
                assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == expected
                assert sock.getsockname() == ports[idx]
                attempts += 1
                try:
                    sock.send(payload)
                    response = sock.recv(64)
                except OSError:
                    # The kernel can also continue using a valid cached WAN path.
                    assert not via and allow_loss
                else:
                    assert response == (b"vpn-" if via else b"") + payload, response
                    replies += 1

        for stage in ("before", "lost", "recovered"):
            end = now() + 16
            while stage != "before" and not Path("/tmp/udp-" + stage).is_file():
                assert now() < end
                exchange(str(attempts).encode(), True)
                time.sleep(0.01)
            exchange(stage.encode(), stage == "lost")
            Path(f"/tmp/udp-{mode}-{stage}").touch()
        if via:
            assert attempts == replies and attempts > 200
        print(f"STREAM {mode} UDP v4+v6 attempts={attempts} replies={replies}", flush=True)


def persistent_server():
    """Only the guest VPN namespace has a persistent listener on this port."""
    from contextlib import ExitStack

    with ExitStack() as stack:
        listeners = []
        for family, target in ((socket.AF_INET, DEST), (socket.AF_INET6, DEST6)):
            listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
            listener.bind((target, 6001))
            listener.listen(1)
            listener.settimeout(12)
            listeners.append(listener)
        Path("/tmp/long-tcp-ready").touch()
        peers = []
        for listener in listeners:
            conn, _ = listener.accept()
            stack.enter_context(conn)
            conn.settimeout(3)
            peers.append(conn)
        # One accept per family, no reconnects. Fixed-size frames avoid
        # assuming that TCP preserves the boundaries of individual writes.
        while peers:
            for peer in select.select(peers, [], [], 5)[0]:
                request = peer.recv(8, socket.MSG_WAITALL)
                if not request:
                    peers.remove(peer)
                else:
                    assert len(request) == 8
                    peer.sendall(b"vpn-" + request)


def persistent_via():
    """Keep both TCP connections open for the entire fault sequence."""
    assert os.getuid() == 1000 and os.environ["NOVPN_ROUTE"] == "vpn"
    with socket.socket() as v4, socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as v6:
        for sock, target in ((v4, DEST), (v6, DEST6)):
            sock.settimeout(2)
            sock.connect((target, 6001))
        local = [s.getsockname() for s in (v4, v6)]
        assert local[0][0] == "203.0.113.2" and local[1][0] == "2001:db8:2::2", local
        started = now()
        count = 0
        while True:
            for idx, sock in enumerate((v4, v6)):
                assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 0
                assert sock.getsockname() == local[idx]
                message = count.to_bytes(8, "big")
                sock.sendall(message)
                assert sock.recv(12, socket.MSG_WAITALL) == b"vpn-" + message
                count += 1
            if count == 2:
                Path("/tmp/long-tcp-open").touch()
            if Path("/tmp/long-tcp-end").exists():
                break
            assert now() - started < 210
            time.sleep(0.1)
        assert count >= 1500 and now() - started > 90
        print(
            f"PASS ViaVPN continuous TCP v4+v6 replies={count} elapsed={now() - started:.3f}s reconnects=0",
            flush=True,
        )


def prop(field, unit=NET):
    return read("systemctl", "show", unit, "-p", field, "--value").strip()


def pid(unit=NET):
    return int(prop("MainPID", unit))


def inject(unit, sig):
    assert unit in (NET, WORKER)
    p = pid(unit)
    assert p > 1 and ("/" + unit) in Path(f"/proc/{p}/cgroup").read_text()
    os.kill(p, sig)
    return p


def routed():
    for fam, address in (("-4", DEST), ("-6", DEST6)):
        p = sp.run(
            ["ip", fam, "route", "get", address, "mark", "0x2024"],
            capture_output=True,
            check=False,
            text=True,
            timeout=3,
        )
        if p.returncode != 0 or "dev labWan " not in p.stdout:
            return False
    return True


def counters():
    data = json.loads(read("nft-real", "-j", "list", "chain", "inet", "verify_route", "seen"))
    result = [
        e["counter"]["packets"]
        for item in data["nftables"]
        for e in item.get("rule", {}).get("expr", [])
        if "counter" in e
    ]
    assert len(result) == 2, result
    return result


def setup(ip, wait, servers):
    servers.append(add_vpn(ip))
    peer = next(
        x["ifname"] for x in json.loads(read("ip", "-j", "-n", "lab", "link")) if x["ifname"] != "lo"
    )
    for subnet, dev, side, other in [(1, "labWan", "lab", peer), (2, "labVpn", "vpn", "vpnPeer")]:
        ip("-6", "addr", "add", f"2001:db8:{subnet}::2/64", "nodad", "dev", dev)
        ip("-n", side, "-6", "addr", "add", f"2001:db8:{subnet}::1/64", "nodad", "dev", other)
        ip("-n", side, "-6", "addr", "add", DEST6 + "/128", "nodad", "dev", "lo")
        servers.append(sp.Popen(["ip", "netns", "exec", side, *CHECK, "echo6", side]))
    ip("-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", "labWan", "metric", "900")
    ip("-6", "route", "add", "::/1", "via", "2001:db8:2::1", "dev", "labVpn")
    wait(lambda: all(Path("/tmp/" + name).exists() for name in ("vpn-echo-up", "ipv6-lab", "ipv6-vpn")))
    wait(routed)
    # Independent counters *after* the actual guard. Even a single leaking
    # UDP packet, TCP SYN or retransmission fails the negative probes.
    sp.run(
        ["nft-real", "-f", "-"],
        input="""
table inet verify_route {
 chain seen {
  type filter hook postrouting priority 150; policy accept;
  oifname "labVpn" meta mark 0x2024 meta l4proto { tcp, udp } th dport 6000 counter
  oifname "labVpn" meta mark 0 meta l4proto { tcp, udp } th dport 6000 counter
 }
}
""",
        text=True,
        check=True,
    )


def verify(ip, wait, user_command):
    assert os.geteuid() == 0 and Path("/test-failures").exists()
    servers = []
    try:
        setup(ip, wait, servers)
        server = sp.Popen(["ip", "netns", "exec", "vpn", *CHECK, "persistent-server"])
        servers.append(server)
        wait(lambda: Path("/tmp/long-tcp-ready").exists())
        client_process = sp.Popen(user_command(DIRECT, VIA, *CHECK, "persistent-via"))
        try:
            wait(lambda: Path("/tmp/long-tcp-open").exists() or client_process.poll() is not None, 6)
            assert Path("/tmp/long-tcp-open").exists()
            exercise(ip, wait, user_command)
            Path("/tmp/long-tcp-end").touch()
            assert client_process.wait(timeout=5) == 0
            assert server.wait(timeout=5) == 0
        finally:
            if client_process.poll() is None:
                client_process.terminate()
                client_process.wait(timeout=4)
    except BaseException:
        for name in ("network", "maintain"):
            log = Path("/run/" + name + ".log")
            if log.exists():
                print(name, log.read_text()[-950:], flush=True)
        for unit in (NET, WORKER):
            print(unit, prop("ActiveState", unit), prop("Result", unit), pid(unit), flush=True)
        print(
            read("ip", "rule"),
            read("ip", "-6", "rule"),
            read("ip", "route", "show", "table", "all")[:900],
            flush=True,
        )
        sp.run(["nft-real", "list", "table", "inet", "novpn"], check=False)
        raise
    finally:
        for p in servers:
            p.terminate()
            p.wait(timeout=4)


def exercise(ip, wait, user_command):
    def launch_command(mode, *args):
        launch = [DIRECT] if mode == "direct" else [DIRECT, VIA]
        return user_command(
            *launch,
            str(LIB / "novpn-first"),
            "verify",
            "vpn" if mode == "via" else "0x2024",
            *CHECK,
            *args,
        )

    def probe(mode="direct", path="wan"):
        cmd = launch_command(mode, "client", mode, path)
        result = sp.run(cmd, capture_output=True, timeout=9, text=True, check=False)
        assert not result.returncode and "PROBE" in result.stdout, (result.stdout, result.stderr)
        print(result.stdout.strip(), flush=True)

    def both(path="wan"):
        before = counters()
        probe("direct", path)
        probe("via", "vpn")
        after = counters()
        assert after[1] >= before[1] + 4, (before, after)
        if path == "vpn":
            assert after[0] >= before[0] + 4, (before, after)
        else:
            assert after[0] == before[0], (before, after)

    def cut():
        assert routed()
        for family in ("-4", "-6"):
            ip(family, "route", "del", "default", "table", "100")
        assert not routed()

    def crash(sig=signal.SIGKILL, after_beat=False):
        stable(wait)
        assert prop("ActiveState") == "active" and routed()
        if after_beat:
            last = prop("WatchdogTimestampMonotonic")
            wait(lambda: prop("WatchdogTimestampMonotonic") != last, 4)
        n = count()
        t = now()
        old = inject(NET, sig)
        if sig == signal.SIGSTOP:
            wait(lambda: "T (stopped)" in Path(f"/proc/{old}/status").read_text())
        else:
            wait(lambda: pid() == 0, 0.9)
        return t, old, n

    def recovered(name, t, old, n):
        wait(lambda: pid() not in (0, old) and prop("ActiveState") == "active")
        restart = now() - t
        wait(routed)
        elapsed = now() - t
        wait(lambda: count() > n)
        assert elapsed < 12, elapsed
        print(f"PASS {name} restart={restart:.3f}s restored={elapsed:.3f}s", flush=True)
        both()

    stable(wait)
    print("TEST baseline", prop("Restart"), prop("RestartUSec"), prop("WatchdogUSec"), flush=True)
    assert prop("WatchdogUSec") == "6s"
    both()
    t, old, n = crash()
    both()
    assert pid() == 0
    recovered("SIGKILL with intact routes", t, old, n)

    t, old, n = crash()
    cut()
    both("blocked")
    assert pid() == 0
    recovered("SIGKILL with lost defaults", t, old, n)

    held_clients = {mode: sp.Popen(launch_command(mode, "held", mode)) for mode in ("direct", "via")}
    try:

        def verify_held(stage):
            Path("/tmp/udp-" + stage).touch()
            for mode, proc in held_clients.items():
                done = Path(f"/tmp/udp-{mode}-{stage}")
                wait(lambda: done.exists() or proc.poll() is not None, 2.5)
                assert done.exists(), (mode, stage, proc.poll())

        verify_held("before")
        t, old, n = crash(signal.SIGSTOP)
        cut()
        run(HOOK, "labVpn", "vpn-up")
        verify_held("lost")
        both("blocked")
        assert pid() == old
        recovered("SIGSTOP with lost defaults", t, old, n)
        verify_held("recovered")
        for proc in held_clients.values():
            assert proc.wait(timeout=3) == 0
        print(
            "PASS original direct and ViaVPN UDP sockets retained their source ports and marks", flush=True
        )
    finally:
        for proc in held_clients.values():
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)

    # Delete the lookup AND the terminal rule. Routing now selects the
    # alternate path. Only the nftables egress guard can still stop it.
    t, old, n = crash(signal.SIGSTOP, after_beat=True)
    for family, target in [("-4", DEST), ("-6", DEST6)]:
        ip(family, "rule", "del", "priority", "1001", "lookup", "100", "protocol", "242")
        ip(
            family,
            "rule",
            "del",
            "priority",
            "1002",
            "fwmark",
            "0x2024",
            "type",
            "unreachable",
            "protocol",
            "242",
        )
        assert "dev labVpn " in read("ip", family, "route", "get", target, "mark", "0x2024")
    both("blocked")
    assert pid() == old
    data = json.loads(read("nft-real", "-j", "list", "chain", "inet", "novpn", "direct_guard"))
    dropped = sum(
        e["counter"]["packets"]
        for item in data["nftables"]
        for e in item.get("rule", {}).get("expr", [])
        if "counter" in e
    )
    assert dropped >= 4, dropped
    print("PASS independent postrouting drop", dropped, "escaped", counters()[0], flush=True)
    recovered("SIGSTOP with both policy rules deleted", t, old, n)

    t, old, n = crash(signal.SIGTERM)
    cut()
    notified = now()
    run(HOOK, "labVpn", "vpn-down")
    wait(routed)
    assert pid() == 0
    print(f"PASS dispatcher restored during restart in {now() - notified:.3f}s", flush=True)
    recovered("SIGTERM", t, old, n)

    # Hold the real worker for longer than WatchdogSec. The main event loop
    # remains reachable, without launching repeated checks during the wait.
    n = stable(wait)
    old = pid()
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cut()
        wait(lambda: pid(WORKER) > 1)
        worker = pid(WORKER)
        heartbeat = prop("WatchdogTimestampMonotonic")
        time.sleep(7.5)
        assert prop("WatchdogTimestampMonotonic") != heartbeat
        assert pid() == old and pid(WORKER) == worker and count() == n
        both("blocked")
    wait(routed)
    print("PASS worker busy 7.5s, watchdog alive without false restart", flush=True)
    both()

    # Once the network lock has been acquired, the same native worker
    # must be able to finish a real DNS operation taking longer than the
    # initial watchdog deadline. Stall only the guest's DNS transaction.
    n = stable(wait)
    with Path("/run/novpn/dns-switch.lock").open("a") as dns_lock:
        fcntl.flock(dns_lock, fcntl.LOCK_EX)
        run("nft-real", "delete", "table", "ip", "novpn_dns")
        wait(lambda: pid(WORKER) > 1)
        worker = pid(WORKER)
        heartbeat = prop("WatchdogTimestampMonotonic")
        started = now()
        time.sleep(13)
        assert prop("WatchdogTimestampMonotonic") != heartbeat
        assert pid() == old and pid(WORKER) == worker and count() == n
    wait(lambda: count() > n and "table ip novpn_dns" in read("nft-real","list","tables"))
    assert prop("Result", WORKER) == "success"
    print(f"PASS one extended DNS transaction {now()-started:.3f}s, original worker, no false timeout",flush=True)
    both()

    # Keep the real worker blocked through its full service timeout. PID 1
    # must kill only the worker. The listener must repair on its own retry.
    n = stable(wait)
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert prop("TimeoutStartUSec", WORKER) == "12s"
        assert prop("NotifyAccess", WORKER) == "main"
        cut()
        wait(lambda: pid(WORKER) > 1)
        started = now()
        worker = pid(WORKER)
        for _ in range(2):
            heartbeat = prop("WatchdogTimestampMonotonic")
            time.sleep(4)
            assert pid() == old and pid(WORKER) == worker and count() == n
            assert prop("WatchdogTimestampMonotonic") != heartbeat
        both("blocked")
        wait(lambda: prop("Result", WORKER) == "timeout", 7)
        expired = now()
    wait(routed)
    assert pid() == old and 11 <= expired - started < 15
    print(
        f"PASS worker timed out after {expired - started:.3f}s, listener stayed up, "
        f"retry restored in {now() - expired:.3f}s",
        flush=True,
    )
    both()

    stable(wait)
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cut()
        wait(lambda: pid(WORKER) > 1)
        t = now()
        inject(WORKER, signal.SIGKILL)
        wait(lambda: prop("Result", WORKER) == "signal", 0.9)
    wait(routed)
    assert pid() == old
    print(f"PASS worker killed, retry restored in {now() - t:.3f}s", flush=True)
    both()

    n = stable(wait)
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cut()
        intervals = []
        last = None
        for _ in range(4):
            wait(lambda: pid(WORKER) > 1)
            if last:
                intervals.append(round(now() - last, 3))
            last = now()
            inject(WORKER, signal.SIGKILL)
            wait(lambda: prop("Result", WORKER) == "signal" and pid(WORKER) == 0, 0.9)
            assert pid() == old
    time.sleep(11.5)
    assert pid(WORKER) == 0 and count() == n and not routed()
    both("blocked")
    assert all(seconds <= got <= seconds + 0.9 for seconds, got in zip((1, 3, 10), intervals, strict=True))
    t = now()
    run(HOOK, "labWan", "reapply")
    wait(routed)
    print(
        f"PASS four failures, delays={intervals}, blocked 11.5s, restored after event in {now() - t:.3f}s",
        flush=True,
    )
    both()
    assert counters()[0] == 0
    print(
        "PASS before explicit exceptions, marked packets on VPN",
        counters()[0],
        "ViaVPN packets",
        counters()[1],
        flush=True,
    )

    # A configured exception must still be routable even though it carries a
    # direct mark. Removing it must immediately restore both physical paths.
    original = CONF.read_text()
    try:
        changed = original.replace('NOVPN_VIA_VPN="2.21.0.0/16"', f'NOVPN_VIA_VPN="{DEST}/32 {DEST6}/128"')
        assert changed != original
        CONF.write_text(changed)
        wait(lambda: DEST6 in read("ip", "-6", "rule", "show"))
        both("vpn")
    finally:
        CONF.write_text(original)
    wait(routed)
    both()
    print("PASS explicit IPv4/IPv6 VPN exceptions added and removed", flush=True)
    # With no direct gateways, a healthy listener should leave both
    # families unreachable and keep the unmarked VPN sessions functional.
    for action in ("del", "add"):
        for family, gateway in [("-4", "192.0.2.1"), ("-6", "2001:db8:1::1")]:
            ip(family, "route", action, "default", "via", gateway, "dev", "labWan", "metric", "900")
        if action == "del":
            wait(
                lambda: all(
                    "unreachable" in read("ip", family, "route", "show", "table", "100")
                    for family in ("-4", "-6")
                )
            )
            both("blocked")
        else:
            wait(routed)
            both()
    print("PASS loss and return of physical gateways with ViaVPN active", flush=True)
    stable(wait)
    before = count()
    run("systemctl", "stop", NET)
    time.sleep(1.7)
    assert pid() == 0 and prop("ActiveState") == "inactive"
    cut()
    both("blocked")
    run(HOOK, "labWan", "reapply")
    wait(lambda: count() > before and routed())
    assert pid() == 0
    run("systemctl", "start", NET)
    stable(wait)
    both()
    print("PASS intentional stop respected, dispatcher still works", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "echo6":
        echo6(sys.argv[2])
    elif sys.argv[1] == "persistent-server":
        persistent_server()
    elif sys.argv[1] == "persistent-via":
        persistent_via()
    elif sys.argv[1] == "client":
        client(*sys.argv[2:])
    elif sys.argv[1] == "held":
        held(sys.argv[2])
    else:
        raise SystemExit(2)

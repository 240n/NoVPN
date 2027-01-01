"""Exercise the release listener on the local kernel in an empty network namespace.

Only systemctl is replaced. Everything from the raw multicast datagrams through
the production event loop runs in the same binary as in the offline installer.
"""

import argparse
from contextlib import ExitStack
import json
import os
import select
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
calls = Path("/run/calls")
runtime = Path("/run/novpn")
SYSTEM = """#!/usr/bin/bash
set -eu
if [[ $1 == is-active ]]; then
    [[ $3 != novpn-network.service || ! -e /run/fallback ]]
    exit
fi
if [[ $1 == --no-block ]]; then shift; fi
[[ $# == 2 && $1 == start && ( $2 == novpn-maintain.service || $2 == novpn-domains.service ) ]]
echo "$2" >>/run/calls
if [[ $2 == novpn-domains.service ]]; then rm -f /run/novpn/domains.next; fi
if [[ -f /run/pause ]]; then rm /run/pause; sleep 1.1; fi
if [[ -f /run/fail ]]; then rm /run/fail; exit 1; fi
"""


def log():
    return calls.read_text().splitlines()


def run(*args):
    sp.run(args, check=True, timeout=4)


def at(n, kind="novpn-maintain.service"):
    deadline = time.monotonic() + 4.5
    while len(log()) < n:
        assert proc.poll() is None and time.monotonic() < deadline, (n, log(), proc.poll())
        time.sleep(0.025)
    assert len(log()) == n and log()[-1] == kind, log()


def quiet(seconds, notify=None):
    before = log()
    # /proc/PID/schedstat reports on-CPU nanoseconds of the listener alone.
    stat = Path("/proc") / str(proc.pid) / "schedstat"

    def clock():
        return int(stat.read_text().split()[0])

    t = time.monotonic()
    t0 = clock()
    beats = 0
    if notify is None:
        time.sleep(seconds)
    else:
        while (remaining := t + seconds - time.monotonic()) > 0:
            if select.select([notify], [], [], remaining)[0]:
                assert notify.recv(512) == b"WATCHDOG=1"
                beats += 1
        assert seconds // 3 - 1 <= beats <= seconds // 3 + 1, (seconds, beats)
    used = clock() - t0
    elapsed = time.monotonic() - t
    assert log() == before and proc.poll() is None, (before, log())
    print(
        f"PASS idle {elapsed:.3f}s: 0 jobs; listener CPU {used / 1e6:.6f} ms ({used / elapsed / 1e7:.8f}% of one CPU), {beats} heartbeats",
        flush=True,
    )


def check_reset_capacity():
    """Test the rendered firewall with one slot per family, inside the lab only."""
    assert __file__ == "/lab-events" and os.readlink("/proc/self/ns/net") != os.environ["ORIGINAL_NET"]
    assert socket.if_nameindex() == [(1, "lo")]
    run("ip", "link", "set", "lo", "up")
    rules = sp.check_output(["/watch", "--firewall", "create", "8228", "lo"], text=True, input="")
    assert rules.count("size 65536;") == 2
    rules = rules.replace("size 65536;", "size 1;").replace("timeout 5m; gc-interval 30s;",
                                                          "timeout 3s; gc-interval 100ms;")
    # The only device in this lab is loopback. Never masquerade loopback traffic.
    sp.run(["nft", "-f", "-"], input=rules + "flush chain inet novpn nat_post\n", text=True, check=True)

    def entries(name):
        doc = json.loads(sp.check_output(["nft", "-j", "list", "set", "inet", "novpn", name]))
        return next(row["set"].get("elem", []) for row in doc["nftables"] if "set" in row)

    with ExitStack() as sockets:
        def connect(host, mark=8228, denied=False, after_expiry=False):
            af = socket.AF_INET6 if ":" in host else socket.AF_INET
            server = sockets.enter_context(socket.socket(af))
            server.settimeout(1)
            server.bind((host, 0))
            server.listen()
            client = sockets.enter_context(socket.socket(af))
            client.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            # Expired entries disappear from listings before the kernel
            # reclaims their slots. Allow one SYN retry only for recovery.
            client.settimeout(2.5 if after_expiry else .4)
            try:
                client.connect(server.getsockname())
            except (TimeoutError, PermissionError):
                # A timed-out connect can still retransmit and claim the
                # single free slot before the recovery probe gets it.
                client.close()
                server.close()
                if not denied:
                    raise
                return
            assert not denied, "untracked direct TCP connection admitted"
            peer = sockets.enter_context(server.accept()[0])
            peer.settimeout(1)
            return client, peer

        hosts = ("127.0.0.1", "::1")
        live = [connect(host) for host in hosts]
        for family in ("direct_tcp4", "direct_tcp6"):
            assert len(entries(family)) == 1
        for host in hosts:
            connect(host, denied=True)
            connect(host, mark=0)
        for client, peer in live:
            client.sendall(b"x")
            assert peer.recv(1) == b"x"
        deadline = time.monotonic() + 7
        while entries("direct_tcp4") or entries("direct_tcp6"):
            assert time.monotonic() < deadline, "TCP tracking entries did not expire"
            time.sleep(.1)
        for host in hosts:
            client, peer = connect(host, after_expiry=True)
            client.sendall(b"y")
            assert peer.recv(1) == b"y"
            assert len(entries("direct_tcp6" if ":" in host else "direct_tcp4")) == 1
    print("PASS IPv4/IPv6 tracking capacity, active and unmarked traffic, expiry", flush=True)


def check(idle, watchdog):
    global proc
    assert os.getuid() == 0 and Path("/lab-events").is_file()
    assert os.readlink("/proc/self/ns/net") != os.environ["ORIGINAL_NET"]
    assert socket.if_nameindex() == [(1, "lo")]
    calls.touch()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.bind("/run/notify")
        notify.settimeout(4)
        env = {**os.environ, "NOTIFY_SOCKET": "/run/notify"}
        if watchdog:
            env["WATCHDOG_USEC"] = "6000000"
        proc = sp.Popen(["/watch", "--service"], env=env)
        try:
            assert b"READY=1" in notify.recv(512)
            at(1)
            time.sleep(0.35)
            quiet(idle, notify if watchdog else None)
            before = time.monotonic()
            run("ip", "link", "add", "labVpn", "type", "dummy")
            run("ip", "link", "set", "labVpn", "up")
            run("ip", "addr", "add", "192.0.2.3/24", "dev", "labVpn")
            run("ip", "route", "add", "default", "dev", "labVpn", "table", "205")
            run("ip", "rule", "add", "priority", "1135", "lookup", "205")
            for action in ["up", "vpn-up", "dns-change", "dhcp4-change", "reapply"]:
                run("/50-novpn", "labVpn", action)
            at(2)
            print(
                "PASS external VPN + 5 dispatcher actions coalesced, ms",
                round((time.monotonic() - before) * 1e3),
                flush=True,
            )
            quiet(1.3)
            run("ip", "link", "del", "labVpn")
            at(3)
            run("ip", "rule", "del", "priority", "1135", "lookup", "205")
            at(4)
            run("ip", "-6", "rule", "add", "priority", "1195", "lookup", "205")
            at(5)
            run("ip", "route", "add", "default", "dev", "lo", "table", "100", "proto", "242")
            run("ip", "rule", "add", "priority", "1001", "lookup", "100", "protocol", "242")
            run("nft", "add", "table", "inet", "other")
            run("nft", "delete", "table", "inet", "other")
            for _ in range(500):
                with socket.socket(type=socket.SOCK_DGRAM) as s:
                    s.sendto(b"offline", ("127.0.0.1", 31012))
            quiet(1.3)
            run("ip", "route", "del", "default", "table", "100")
            at(6)
            run("ip", "rule", "del", "priority", "1001", "lookup", "100")
            at(7)
            print(
                "PASS VPN down, policy changes, deletion of owned rules and routes, no packet triggers",
                flush=True,
            )
            run("nft", "add", "table", "inet", "novpn")
            run("nft", "add", "chain", "inet", "novpn", "output")
            run("nft", "add", "rule", "inet", "novpn", "output", "counter")
            run("nft", "flush", "chain", "inet", "novpn", "output")
            at(8)
            run("nft", "delete", "table", "inet", "novpn")
            at(9)
            run("nft", "add", "table", "ip", "novpn_dns")
            run("nft", "flush", "ruleset")
            at(10)
            print("PASS chain flush, table deletion and ruleset flush", flush=True)
            run("/50-novpn", "labVpn", "vpn-down")
            at(11)
            run("/50-novpn", "none", "resume")
            at(12)
            Path("/etc/conf.tmp").write_text("replace\n")
            Path("/etc/conf.tmp").replace("/etc/novpn.conf")
            at(13)
            Path("/etc/novpn-dns.conf").write_text("dns\n")
            at(14)
            (runtime / "domains.next").write_text(str(int(time.time()) + 1))
            at(15, "novpn-domains.service")
            (runtime / "domains.next").write_text(str(int(time.time()) + 1))
            (runtime / "domains.next").unlink()
            quiet(1.4)
            Path("/run/pause").touch()
            (runtime / "network-event").touch()
            at(16)
            time.sleep(0.2)
            run("ip", "-6", "rule", "del", "priority", "1195", "lookup", "205")
            at(17)
            Path("/run/fail").touch()
            (runtime / "network-event").touch()
            at(18)
            at(19)
            quiet(1.5)
            print(
                "PASS resume, edits, DNS-only refresh/cancel, in-flight change and transient retry",
                flush=True,
            )
        finally:
            proc.terminate()
            proc.wait(timeout=3)
    Path("/run/fallback").touch()
    run("/50-novpn", "labVpn", "vpn-up")
    assert len(log()) == 20 and log()[-1] == "novpn-maintain.service"
    print("PASS dispatcher fallback when listener is unavailable", flush=True)
    check_reset_capacity()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listener", type=Path)
    parser.add_argument("--idle", type=int, default=3)
    parser.add_argument("--watchdog", action="store_true", help="measure 6s watchdog notifications")
    args = parser.parse_args()
    if os.getuid() == 0 or not 1 <= args.idle <= 900:
        parser.error("Use an ordinary user and --idle between 1 and 900 seconds")
    with tempfile.TemporaryDirectory() as tmp:
        system = Path(tmp) / "systemctl"
        system.write_text(SYSTEM)
        system.chmod(0o755)
        sp.run(
            [
                "bwrap",
                "--unshare-user",
                "--uid",
                "0",
                "--gid",
                "0",
                "--unshare-net",
                "--unshare-pid",
                "--unshare-ipc",
                "--die-with-parent",
                "--new-session",
                "--cap-add",
                "CAP_NET_ADMIN",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "ORIGINAL_NET",
                os.readlink("/proc/self/ns/net"),
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib",
                "/lib64",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/usr/local",
                "--dir",
                "/usr/local/lib/novpn",
                "--tmpfs",
                "/etc",
                "--tmpfs",
                "/run",
                "--dir",
                "/run/novpn",
                "--chdir",
                "/",
                "--ro-bind",
                str(args.listener.resolve(strict=True)),
                "/watch",
                "--ro-bind",
                str(system),
                "/usr/bin/systemctl",
                "--ro-bind",
                str(args.listener.resolve(strict=True).with_name("novpn-core")),
                "/usr/local/lib/novpn/novpn-core",
                "--ro-bind",
                str(ROOT / "networkmanager/50-novpn"),
                "/50-novpn",
                "--ro-bind",
                str(Path(__file__).resolve()),
                "/lab-events",
                "/usr/bin/python3",
                "-Iu",
                "/lab-events",
                str(args.idle),
                str(int(args.watchdog)),
            ],
            check=True,
            timeout=args.idle + 120,
        )


if __name__ == "__main__":
    if __file__ == "/lab-events":
        check(int(sys.argv[1]), bool(int(sys.argv[2])))
    else:
        main()

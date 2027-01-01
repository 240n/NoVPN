"""Guest-only first-socket tests with two isolated egress paths and DNS replies."""

import json
import os
import select
import shutil
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Use tests/isolated_kernel.py --systemd. Never run on the host.")

LIB = Path("/usr/local/lib/novpn")
PY = "/usr/bin/python3"
CHECK = [PY, "-I", "-u", str(LIB / "route_guest.py")]
VIA = "/usr/local/bin/viavpn"
DIRECT = "/usr/local/bin/novpn"
DEST = "198.51.100.40"
WAN = "192.0.2.2"
VPN = "203.0.113.2"
STUB = "203.0.113.53"


def vpn_echo():
    # Separate namespace: same remote address, different reply and source.
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        for s in (tcp, udp):
            s.bind((DEST, 6000))
        tcp.listen()
        Path("/tmp/vpn-echo-up").touch()
        while True:
            for s in select.select([tcp, udp], [], [])[0]:
                if s is tcp:
                    conn, addr = s.accept()
                    with conn:
                        assert addr[0] == VPN
                        conn.settimeout(4)
                        conn.sendall(b"vpn-" + conn.recv(64))
                else:
                    data, addr = s.recvfrom(2048)
                    assert addr[0] == VPN
                    s.sendto(b"vpn-" + data, addr)


def mark(s):
    return s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)


def probe(via, system_dns=False):
    # No wait or retry before opening the game's very first sockets.
    with (
        socket.socket() as tcp,
        socket.socket(type=socket.SOCK_DGRAM) as udp,
        socket.socket(socket.AF_INET6) as tcp6,
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp6,
    ):
        actual = [mark(s) for s in (tcp, udp, tcp6, udp6)]
        expected = 0 if via else 0x2024
        assert actual == [expected] * 4, (actual, expected, Path("/proc/self/cgroup").read_text())
        assert os.getuid() == 1000
        assert os.environ["NOVPN_ROUTE"] == ("vpn" if via else "direct")
        if via:
            assert not {"NOVPN_DNS", "SYSTEMD_NSS_RESOLVE_INTERFACE", "NOVPN_STEAM_CLIENT"}.intersection(
                os.environ
            )
            assert "/novpn.slice/" not in Path("/proc/self/cgroup").read_text()
        elif system_dns:
            assert os.getenv("SYSTEMD_NSS_RESOLVE_INTERFACE") is None
        else:
            assert os.getenv("SYSTEMD_NSS_RESOLVE_INTERFACE") == "labWan"
        for s in (tcp, udp):
            s.settimeout(4)
            s.connect((DEST, 6000))
            assert s.getsockname()[0] == (VPN if via else WAN), s.getsockname()
            s.sendall(b"hello")
            assert s.recv(64) == (b"vpn-hello" if via else b"hello")
        address = socket.gethostbyname(f"game-{os.getpid()}.example.test")
        assert address == (STUB if via or system_dns else DEST), (via, system_dns, address)
        assert [mark(s) for s in (tcp, udp, tcp6, udp6)] == actual


def child(role):
    if role == "nested":
        with socket.socket(type=socket.SOCK_DGRAM) as held:
            assert mark(held) == 0x2024
            held.settimeout(4)
            held.connect((DEST, 6000))
            held.send(b"before")
            assert held.recv(64) == b"before"
            sp.run([VIA, *CHECK, "reverse"], check=True, timeout=22)
            assert mark(held) == 0x2024
            held.send(b"after")
            assert held.recv(64) == b"after"
        probe(False)
    elif role == "reverse":
        probe(True)
        sp.run([DIRECT, *CHECK, "direct"], check=True, timeout=12)
        time.sleep(0.42)
        probe(True)
    elif role == "via":
        probe(True)
        time.sleep(0.42)
        probe(True)
    elif role == "system":
        probe(False, True)
    else:
        assert role == "direct"
        probe(False)
    print(
        "PASS route",
        role,
        Path("/proc/self/cgroup").read_text().strip().split("service/")[-1],
        flush=True,
    )


def overlapping_games():
    """A single marked client with mixed simultaneous launches of one AppID."""
    assert os.getuid() == 1000
    variants = [
        ("client", "", "", 0x2024),
        ("forced", "", "--scope", 0x2024),
        ("via", "viavpn ", "", 0),
        ("via_override", "viavpn ", "--no-scope", 0),
    ]
    tail = """ -- /usr/bin/reaper SteamLaunch AppId=570 -- /usr/bin/game 'two words' '' '$literal;*' "$0" "$1" """
    env = dict(os.environ, SteamAppId="570", SteamGameId="570", NOVPN_STEAM_CLIENT="1")
    assert env["NOVPN_ROUTE"] == "direct"
    with socket.socket(type=socket.SOCK_DGRAM) as kept:
        assert mark(kept) == 0x2024
        for batch in range(10):
            processes = []
            try:
                # The first client launch stays alive until both VPN choices
                # have also started. The remaining order alternates.
                for label, prefix, option, expected in [
                    variants[0],
                    *variants[1:][:: (-1 if batch % 2 else 1)],
                ]:
                    overlay = "/usr/bin/bgmod -- env gamemoderun " if batch % 2 else ""
                    line = prefix + overlay + "/usr/bin/steam-launch-wrapper --no-journal " + option + tail
                    start = time.monotonic_ns()
                    proc = sp.Popen(
                        [LIB / "steam-bridge", "-c", line, "argument 0", "argument 1"],
                        env=env,
                        stdin=sp.PIPE,
                        stdout=sp.PIPE,
                        text=True,
                    )
                    processes.append((proc, label, expected))
                    assert select.select([proc.stdout], [], [], 6)[0], label
                    ts, first = json.loads(proc.stdout.readline())
                    assert first == [expected] * 4, (batch, label, first)
                    elapsed = round((ts - start) / 1e6, 3)
                    print(
                        "WRAPPER "
                        + json.dumps(
                            dict(batch=batch, mode=label, first=first, launch_ms=elapsed),
                            separators=(",", ":"),
                        ),
                        flush=True,
                    )
                time.sleep(0.10)
                for proc, label, expected in processes:
                    data, _ = proc.communicate("again\n", timeout=8)
                    assert proc.returncode == 0, (batch, label, proc.returncode)
                    held, fresh = json.loads(data)
                    assert held == fresh == [expected] * 4, (batch, label, held, fresh)
                assert mark(kept) == 0x2024
            finally:
                for proc, _, _ in processes:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=4)
    print(
        "PASS 40 overlapping launches, same AppID, direct and via, first and fresh TCP/UDP v4/v6",
        flush=True,
    )


def runtime_client():
    """Simulate Steam Runtime paths while using the locally supplied launcher."""
    assert os.getuid() == 1000
    Path("/tmp/runtime-client").touch()
    deadline = time.monotonic() + 10
    while not Path("/tmp/runtime-mounted").exists():
        assert time.monotonic() < deadline
        time.sleep(0.01)
    assert not Path("/usr/bin/systemd-run").exists() and not (LIB / "novpn-first").exists()
    bridge = LIB / "steam-bridge"
    for prefix, option, role in [("", "--scope", "direct"), ("viavpn ", "--no-scope", "via")]:
        line = (
            prefix
            + "/usr/bin/steam-launch-wrapper --no-journal "
            + option
            + " -- "
            + " ".join([*CHECK, role])
        )
        sp.run([bridge, line], check=True, timeout=10)
    # No launcher and no means of leaving the marked group: refuse the command.
    failure = sp.run([bridge, "viavpn /usr/bin/true"], capture_output=True, timeout=5)
    assert failure.returncode == 126 and b"cancelled" in failure.stderr, failure
    print("PASS /run/host Steam Runtime layout without systemd-run, verified via and direct", flush=True)


def runtime_layout(user_command, wait):
    # Only the disposable guest has these paths. The original host never
    # mounts into the VM. Leave the running systemd managers untouched.
    host = Path("/run/host/usr/local/lib/novpn")
    host.mkdir(parents=True)
    (Path("/run/host") / "etc").symlink_to("/etc")
    (Path("/run/host") / "run").symlink_to("/run")
    client = sp.Popen(
        user_command(
            "/usr/bin/env",
            "SteamAppId=777",
            "SteamGameId=777",
            "NOVPN_STEAM_CLIENT=1",
            DIRECT,
            *CHECK,
            "runtime",
        )
    )
    wait(lambda: Path("/tmp/runtime-client").exists())
    moved = []
    try:
        for path in (Path("/usr/bin/systemd-run"), LIB / "novpn-first", LIB / "novpn-steam-shell"):
            shutil.move(path, host / path.name)
            moved.append(path)
        Path("/tmp/runtime-mounted").touch()
        assert client.wait(timeout=32) == 0
    finally:
        for path in reversed(moved):
            shutil.move(host / path.name, path)
        for link in (Path("/run/host/etc"), Path("/run/host/run")):
            link.unlink()


def cache_path_mtu(ip, wait):
    """Make the isolated router report a smaller MTU on a marked path."""
    dst = "198.51.100.149"
    ip("-n", "lab", "link", "add", "narrow", "type", "dummy")
    try:
        ip("-n", "lab", "link", "set", "narrow", "mtu", "1492", "up")
        ip("-n", "lab", "route", "add", dst, "dev", "narrow")
        ip("netns", "exec", "lab", PY, "-c", "open('/proc/sys/net/ipv4/ip_forward','w').write('1')")
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x2024)
            sock.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER = IP_PMTUDISC_DO
            sock.connect((dst, 6000))
            assert sock.getsockname()[0] == WAN
            sock.send(bytes(1472))  # 1500 bytes with IP and UDP headers
            wait(lambda: sock.getsockopt(socket.IPPROTO_IP, 14) == 1492, 4)  # IP_MTU
        route = sp.check_output(["ip", "route", "get", dst, "mark", "0x2024"], text=True)
        assert "dev labWan " in route and "mtu 1492" in route, route
        print("PASS kernel learned PMTU 1492 on the direct path", flush=True)
    finally:
        ip("netns", "exec", "lab", PY, "-c", "open('/proc/sys/net/ipv4/ip_forward','w').write('0')")
        ip("-n", "lab", "link", "del", "narrow")


def add_vpn(ip):
    # Main-table traffic destined to the same test server now has a second
    # path. Table 100 remains on labWan. No host routing or external packets.
    ip("netns", "add", "vpn")
    ip("link", "add", "labVpn", "type", "veth", "peer", "name", "vpnPeer")
    ip("link", "set", "vpnPeer", "netns", "vpn")
    ip("addr", "add", VPN + "/24", "dev", "labVpn")
    ip("link", "set", "labVpn", "up")
    ip("-n", "vpn", "addr", "add", "203.0.113.1/24", "dev", "vpnPeer")
    ip("-n", "vpn", "link", "set", "vpnPeer", "up")
    ip("-n", "vpn", "link", "set", "lo", "up")
    ip("-n", "vpn", "addr", "add", DEST + "/32", "dev", "lo")
    ip("route", "add", "128.0.0.0/1", "via", "203.0.113.1", "dev", "labVpn")
    for mark_value, device in [("0x2024", "labWan"), ("0", "labVpn")]:
        route = sp.check_output(["ip", "route", "get", DEST, "mark", mark_value], text=True)
        assert f"dev {device} " in route, route
    return sp.Popen(["ip", "netns", "exec", "vpn", *CHECK, "echo"])


def verify(user_command, ip, wait, intercepts):
    responder = add_vpn(ip)
    stub = sp.Popen(
        [
            "dnsmasq",
            "--keep-in-foreground",
            "--conf-file=/dev/null",
            "--no-hosts",
            "--no-resolv",
            "--listen-address=127.0.0.53",
            "--bind-interfaces",
            "--user=root",
            "--group=root",
            "--pid-file=/run/lab-stub.pid",
            "--address=/#/" + STUB,
        ]
    )
    rule = Path("/home/test/.local/share/novpn/steam/777")
    sp.run(user_command("/usr/bin/mkdir", "-p", str(rule.parent)), check=True, timeout=12)
    config = Path("/etc/novpn.conf")
    original = config.read_text()
    try:
        wait(lambda: Path("/tmp/vpn-echo-up").exists() and Path("/run/lab-stub.pid").exists())
        print(
            "Checking first sockets, TCP and UDP egress, DNS, scope recovery and nesting",
            "local Steam launcher" if Path("/has-launcher").exists() else "test launcher",
            flush=True,
        )
        for label, prefix, option, role, preference in [
            ("normal", "", "", "direct", ""),
            ("forced scope", "", "--scope", "direct", ""),
            ("explicit via", "viavpn ", "", "via", "direct"),
            ("via recovery", "viavpn ", "--no-scope", "via", ""),
            ("app rule", "", "", "via", "vpn"),
            ("direct override", "novpn ", "", "direct", "vpn"),
            ("global exception", "", "", "via", "global"),
            ("system DNS", "", "", "system", ""),
            ("marked parent to via and back", "", "--scope", "nested", ""),
        ]:
            rule.unlink(missing_ok=True)
            if preference in ("direct", "vpn"):
                rule.write_text(preference + "\n")
            config.write_text(
                original.replace('NOVPN_STEAM_VIA_VPN=""', 'NOVPN_STEAM_VIA_VPN="777"')
                if preference == "global"
                else original
            )
            print("Testing", label, flush=True)
            command = (
                prefix
                + "/usr/bin/steam-launch-wrapper --no-journal "
                + option
                + " -- "
                + " ".join([*CHECK, role])
            )
            args = ["/usr/bin/env", "SteamAppId=777", "SteamGameId=777", "NOVPN_STEAM_CLIENT=1", DIRECT]
            if role == "system":
                args.append("--dns=system")
            args.extend([str(LIB / "steam-bridge"), "-c", command])
            previous = intercepts()
            sp.run(user_command(*args), check=True, timeout=36)
            assert (intercepts() > previous) == (role in ("direct", "nested")), label
        # A custom shell without a Steam wrapper must also leave novpn.slice.
        sp.run(
            user_command(
                "/usr/bin/env",
                "SteamAppId=777",
                DIRECT,
                str(LIB / "steam-bridge"),
                "-c",
                "viavpn " + " ".join([*CHECK, "via"]),
            ),
            check=True,
            timeout=22,
        )
        if Path("/has-launcher").exists():
            sp.run(user_command(DIRECT, *CHECK, "overlap"), check=True, timeout=44)
            runtime_layout(user_command, wait)
        # A plain viavpn call also has to work with no AppID or launch hook.
        sp.run(user_command(DIRECT, VIA, *CHECK, "via"), check=True, timeout=22)
        # Invoke the actual Linux interpreter entry point from a marked
        # parent. Preserve the argument vector and clear inherited DNS policy.
        sp.run(user_command(*CHECK, "raw-args"), check=True, timeout=14)
        help_result = sp.run(user_command(VIA, "--help"), capture_output=True, timeout=6, check=False)
        assert help_result.returncode == 2 and b"usage: viavpn" in help_result.stderr, help_result
        print(
            "PASS Rust ViaVPN launcher, arguments, inherited environment, help, dual transport and DNS",
            flush=True,
        )
        # A wrong mark never permits the target to run. No retry loop on
        # denied verification of a VPN launch still inside novpn.slice.
        for mode in ("vpn", "0xf0002024"):
            failure = user_command(DIRECT, str(LIB / "novpn-first"), "verify", mode, "/usr/bin/true")
            result = sp.run(failure, timeout=12, capture_output=True, text=True)
            assert result.returncode == 126 and "cancelled" in result.stderr, result
        print("PASS no execution on incorrect mark or inherited direct cgroup", flush=True)
        print(
            "PASS first IPv4/IPv6 marks, two independent TCP/UDP paths and DNS answers, parent preserved",
            flush=True,
        )
    finally:
        rule.unlink(missing_ok=True)
        config.write_text(original)
        for p in (stub, responder):
            p.terminate()
            p.wait(timeout=5)
        ip("route", "del", "128.0.0.0/1", "via", "203.0.113.1", "dev", "labVpn")
        ip("link", "del", "labVpn")
        ip("netns", "del", "vpn")


if __name__ == "__main__":
    raw = ["two words", "", "$literal;*", "${HOME}", "--flag", os.fsdecode("кириллица".encode())]
    if sys.argv[1] == "raw-args":
        # Generate these after the outer test service has finished processing argv.
        os.environ["NOVPN_ELECTRON_SCOPE"] = "1"
        os.execv(DIRECT, [DIRECT, *CHECK, "via-parent", *raw])
    elif sys.argv[1] == "via-parent":
        assert os.environ["NOVPN_ELECTRON_HINT"] == "1"
        assert os.environ["FLATPAK_SANDBOX_DIR"] == ""
        assert sys.argv[2:] == raw, repr(sys.argv[2:])
        with socket.socket() as parent:
            assert mark(parent) == 0x2024
        rows = json.loads(sp.check_output([DIRECT, "--browsers"]))
        assert any(r["pid"] == os.getpid() and not r["escaped"] for r in rows), rows
        # Simulate Chromium moving only NetworkService to its own system scope.
        # A renderer without this role must not raise the same warning.
        for role in ("--type=renderer", "--utility-sub-type=network.mojom.NetworkService"):
            sp.run(
                [
                    "systemd-run",
                    "--user",
                    "--scope",
                    "--quiet",
                    "--collect",
                    "--slice=app.slice",
                    "--",
                    PY,
                    "-I",
                    "-c",
                    """import json, os, subprocess, sys
rows = json.loads(subprocess.check_output(["/usr/local/bin/novpn", "--browsers"]))
row = next(r for r in rows if r["pid"] == os.getppid())
assert row["escaped"] == (os.getpid() if "NetworkService" in sys.argv[1] else 0), row
""",
                    role,
                ],
                check=True,
                timeout=6,
            )
        print("PASS isolated NetworkService escape detected, renderer-only escape ignored")
        env = dict(
            os.environ,
            SteamAppId="777",
            NOVPN_GAME_ID="42",
            NOVPN_GAME_MODE="direct",
            NOVPN_DNS="direct",
            NOVPN_STEAM_CLIENT="1",
        )
        os.execve(VIA, [VIA, *CHECK, "via-cli", *raw], env)
    elif sys.argv[1] == "via-cli":
        rows = json.loads(sp.check_output([DIRECT, "--browsers"]))
        assert not any(r["pid"] == os.getpid() for r in rows), rows
        assert not list(Path("/run/user/1000/novpn-browsers").glob(f"{os.getpid()}.*")), rows
        print("PASS direct launch handed to ViaVPN with the same PID and no stale warning")
        assert "NOVPN_ELECTRON_HINT" not in os.environ
        assert "FLATPAK_SANDBOX_DIR" not in os.environ
        assert sys.argv[2:] == raw, repr(sys.argv[2:])
        assert os.environ["NOVPN_GAME_ID"] == "777"
        assert os.environ["NOVPN_GAME_MODE"] == "vpn"
        assert os.environ["NOVPN_GAME_SOURCE"] == "explicit"
        assert os.environ["STEAM_LAUNCH_WRAPPER_SCOPE"] == "1"
        probe(True)
    elif sys.argv[-1] == "echo":
        vpn_echo()
    elif sys.argv[-1] == "overlap":
        overlapping_games()
    elif sys.argv[-1] == "runtime":
        runtime_client()
    else:
        child(sys.argv[-1])

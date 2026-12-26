"""Real notification -> PID 1 -> production service worker on the offline guest."""

import json
import subprocess as sp
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Use tests/isolated_kernel.py --systemd, never run on the host.")

RUN = Path("/run/novpn")
CONF = Path("/etc/novpn.conf")
HOOK = "/etc/NetworkManager/dispatcher.d/50-novpn"


def count(unit="maintain"):
    path = RUN / (unit + ".ok")
    return len(path.read_text().splitlines()) if path.exists() else 0


def read(*args):
    return sp.check_output(args, text=True, timeout=4)


def run(*args):
    sp.run(args, check=True, timeout=6)


def stable(wait):
    wait(lambda: count() > 0, 12)
    start = time.monotonic()
    while time.monotonic() - start < 14:
        n = count()
        time.sleep(2.2)
        if count() == n:
            return n
    raise AssertionError("self-induced repair loop")


def check(ip, wait):
    n = stable(wait)
    assert not (RUN / "domains.next").exists()
    assert count("domains") == 0
    run("systemctl", "is-active", "--quiet", "novpn-network.service")
    print("PASS listener ready, idle without domain wakeups", n, flush=True)

    # Real unannounced adapter and rule changes generated outside NetworkManager.
    ip("link", "add", "tunExtra", "type", "dummy")
    ip("link", "set", "tunExtra", "up")
    ip("addr", "add", "192.0.2.33/32", "dev", "tunExtra")
    ip("route", "add", "default", "via", "192.0.2.99", "dev", "labWan", "metric", "800")
    wait(lambda: "192.0.2.99" in read("ip", "route", "show", "table", "100"))
    wait(lambda: count() > n)
    ip("route", "del", "default", "via", "192.0.2.99", "dev", "labWan", "metric", "800")
    ip("link", "del", "tunExtra")
    wait(lambda: "192.0.2.1 " in read("ip", "route", "show", "table", "100"))
    print("PASS gateway change and VPN adapter removal without dispatcher", flush=True)

    for fam in ("-4", "-6"):
        ip(fam, "rule", "del", "priority", "1001", "lookup", "100", "protocol", "242")
        wait(lambda fam=fam: "1001:" in read("ip", fam, "rule", "show"))
    ip("-4", "route", "del", "default", "table", "100")
    wait(lambda: "192.0.2.1 " in read("ip", "-4", "route", "show", "table", "100"))
    print("PASS lost direct route and IPv4/IPv6 rules repaired", flush=True)

    run("nft-real", "flush", "chain", "inet", "novpn", "direct_guard")
    wait(lambda: "drop" in read("nft-real", "list", "chain", "inet", "novpn", "direct_guard"))
    wait(lambda: "jump u1000" in read("nft-real", "list", "table", "inet", "novpn"))
    print("PASS flushed output guard restored, user chain attached", flush=True)
    run("nft-real", "flush", "chain", "inet", "novpn", "u1000")
    wait(lambda: "cgroupv2" in read("nft-real", "list", "chain", "inet", "novpn", "u1000"))
    run("nft-real", "delete", "table", "inet", "novpn")
    wait(lambda: "table inet novpn" in read("nft-real", "list", "tables").splitlines())
    wait(lambda: "jump u1000" in read("nft-real", "list", "table", "inet", "novpn"))
    run("nft-real", "flush", "chain", "ip", "novpn_dns", "intercept")

    def dns_ready():
        data = sp.run(
            ["nft-real", "list", "chain", "ip", "novpn_dns", "intercept"],
            capture_output=True,
            text=True,
            check=False,
        )
        return data.returncode == 0 and data.stdout.count("dnat") == 2

    wait(dns_ready)
    n = stable(wait)
    print("PASS user chain, deleted firewall table, DNS repair and no repeating jobs", n, flush=True)

    run(HOOK, "labWan", "resume")
    wait(lambda: count() > n)
    n = count()
    run(HOOK, "tunExtra", "vpn-up")
    wait(lambda: count() > n)
    n = count()
    run(HOOK, "tunExtra", "vpn-down")
    wait(lambda: count() > n)
    print("PASS resume and VPN dispatcher notifications", flush=True)

    # A local /etc/hosts answer avoids external DNS. Advance a test cache
    # entry to its deadline rather than waiting five minutes in the VM.
    hosts = Path("/etc/hosts")
    orig = hosts.read_text()
    original = CONF.read_text()
    hosts.write_text(orig + "9.9.9.9 lab-exception.example.test\n")
    CONF.write_text(
        original.replace('NOVPN_VIA_VPN_DOMAINS=""', 'NOVPN_VIA_VPN_DOMAINS="lab-exception.example.test"')
    )
    deadline = RUN / "domains.next"
    cache = RUN / "domains.json"
    wait(lambda: deadline.exists())
    assert "9.9.9.9" in read("ip", "-4", "rule", "show")
    n = stable(wait)
    prior = count("domains")
    records = json.loads(cache.read_text())
    for record in records.values():
        record["checked"] -= 301
    cache.write_text(json.dumps(records))
    deadline.write_text("1\n")
    wait(lambda: count("domains") > prior)
    assert int(deadline.read_text()) > time.time() + 220
    assert count() == n, "domain refresh started an unnecessary full audit"
    CONF.write_text(original)
    wait(lambda: not deadline.exists() and not cache.exists())
    assert "9.9.9.9" not in read("ip", "-4", "rule", "show")
    hosts.write_text(orig)
    stable(wait)
    print(
        "PASS DNS-only refresh, no route scan for unchanged IP, removed last exception disarms wakeup",
        flush=True,
    )


def datagrams(mode, seconds):
    """A synthetic 120 Hz UDP sender, with a different response per route."""
    import socket

    via = mode == "via"
    expected = 0 if via else 0x2024
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.0)
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == expected
        sock.connect(("198.51.100.40", 6000))
        assert sock.getsockname()[0] == ("203.0.113.2" if via else "192.0.2.2")
        samples = []
        base = time.monotonic()
        for n in range(seconds * 120):
            payload = n.to_bytes(4, "big") + bytes(124)
            start_ns = time.monotonic_ns()
            sock.sendall(payload)
            reply = sock.recv(256)
            samples.append(time.monotonic_ns() - start_ns)
            assert reply == (b"vpn-" + payload if via else payload), (mode, n, len(reply))
            time.sleep(max(0, base + (n + 1) / 120 - time.monotonic()))
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == expected
    # Compute nearest ranks in the test client, outside the NoVPN slice.
    samples.sort()
    percentiles = {f"p{p}": samples[(p * len(samples) + 99) // 100 - 1] / 1000 for p in (50, 95, 99)}
    print("UDP_BENCH", mode, len(samples), json.dumps(percentiles), flush=True)


def repairs(data, ip, wait, usage):
    """Time the kernel route delete and re-add notifications, excluding the ip startup.
    The observer in this test is outside novpnbench.slice and blocks between events.
    """
    import socket
    import struct

    samples = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as events:
        events.bind((0, 0x40))  # RTMGRP_IPV4_ROUTE
        events.settimeout(8)

        def notification(kind):
            while True:
                buf, source = events.recvfrom(65536)
                received = time.monotonic_ns()
                assert source[0] == 0
                offset = 0
                while offset + 28 <= len(buf):
                    size, msg = struct.unpack_from("=IH", buf, offset)
                    assert 16 <= size <= len(buf) - offset
                    if msg == kind and size >= 28:
                        family, prefix, _, _, table, proto = struct.unpack_from("6B", buf, offset + 16)
                        if (family, prefix, table, proto) == (socket.AF_INET, 0, 100, 242):
                            return received
                    offset += (size + 3) & ~3

        for i in range(data["events"]):
            before = count()
            cpu_before = usage()
            ip("-4", "route", "del", "default", "table", "100")
            start = notification(25)  # RTM_DELROUTE
            end = notification(24)  # RTM_NEWROUTE
            wait(lambda: count() > before, 8)
            assert "192.0.2.1 " in read("ip", "-4", "route", "show", "table", "100")
            time.sleep(1.35)  # do not group consecutive independent faults
            assert count() == before + 1, (i, count(), before)
            samples.append(dict(repair_ms=round((end - start) / 1e6, 3), cpu_us=usage() - cpu_before))
    data["repairs"] = samples


def cli_launches(repeats):
    """Run from one unprivileged user service, outside the measured slice."""
    import os
    import resource
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from route_guest import DIRECT, VIA

    assert os.getuid() == 1000
    env = dict(os.environ, SteamAppId="777", SteamGameId="777")
    modes = [("direct", [DIRECT]), ("via", [VIA]), ("nested", [DIRECT, VIA])]
    results = {key: [] for key, _ in modes}

    def cost():
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        return r.ru_utime + r.ru_stime

    for n in range(repeats + 1):
        for mode, prefix in modes[n % 3 :] + modes[: n % 3]:
            cpu = cost()
            cmd = [*prefix, "/usr/bin/cli-probe"]
            start = time.monotonic_ns()
            response = sp.check_output(cmd, env=env, text=True, timeout=6)
            used = cost() - cpu
            route, end = response.split()
            assert route == ("direct" if mode == "direct" else "vpn"), response
            assert int(end) >= start and used > 0
            if n:  # discard one warm-up per mode
                results[mode].append([round((int(end) - start) / 1e6, 3), round(used * 1e3, 3)])
            time.sleep(0.10)
    print(json.dumps(results), flush=True)


def meter_reader(seconds):
    import socket

    seen = {}
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect("/run/novpn/traffic-1000.sock")
        with s.makefile("rb") as f:
            for _ in range(seconds - 2):
                msg = json.loads(f.readline())
                assert "error" not in msg, msg
                for name, counters in msg["values"].items():
                    if name.startswith(("novpn-", "viavpn-")):
                        seen[name.split("-")[0]] = counters
    assert seen["novpn"]["wan"] > 0 and seen["viavpn"]["wan"] == 0 and seen["viavpn"]["tx"] > 0, seen
    print(json.dumps({"samples": seconds - 2, "last": seen}), flush=True)


def benchmark(service, wait, ip, user_command):
    """Measure the listener, workers and optionally the other resident services."""
    data = json.loads(Path("/idle-network.json").read_text())
    target = data["unit"]
    service("start", "novpn-route.service", "novpn-dns.service", "novpn-mark@1000.service")
    service("start", "novpnbench.slice", target)
    if data.get("whole"):
        service("start", "novpn-steam@1000.service", "novpn-traffic@1000.socket")
        # A missing system bus can make the old CLI do extra work on the error path.
        sp.run(
            user_command("/usr/bin/systemctl", "is-active", "--quiet", "novpn-mark@1000.service"),
            check=True,
            timeout=8,
        )
        data["system_bus_verified"] = True
    if data.get("traffic"):
        from route_guest import DIRECT, VIA, add_vpn

        server = add_vpn(ip)
        wait(lambda: Path("/tmp/vpn-echo-up").exists())
    wait(lambda: count() > 0, 25)
    time.sleep(6.5)
    assert not (RUN / "domains.next").exists()
    cpu = Path("/sys/fs/cgroup/novpnbench.slice/cpu.stat")

    def usage():
        return int(dict(row.split() for row in cpu.read_text().splitlines())["usage_usec"])

    def field(name):
        return read("systemctl", "show", target, "-p", name, "--value").strip()

    def listener():
        proc = Path("/proc") / pid
        ns = int((proc / "schedstat").read_text().split()[0])
        switches = next(
            int(line.split()[-1])
            for line in (proc / "status").read_text().splitlines()
            if line.startswith("voluntary_ctxt_switches:")
        )
        return ns, switches

    watched = target.endswith(".service")
    if watched:
        pid = field("MainPID")
        restarts = field("NRestarts")
        heartbeat = field("WatchdogTimestampMonotonic")
        data["watchdog"] = field("WatchdogUSec")
        ns, switches = listener()

    def components():
        result = {}
        for stat in cpu.parent.glob("*/cpu.stat"):
            result[stat.parent.name] = int(
                dict(row.split() for row in stat.read_text().splitlines())["usage_usec"]
            )
        return result

    initial = components()
    if data.get("whole"):
        assert {
            "novpn-dns.service",
            "novpn-steam@1000.service",
            "novpn-network.service",
        } <= initial.keys(), initial
    before = count()
    start = time.monotonic()
    baseline = usage()
    if data.get("events"):
        repairs(data, ip, wait, usage)
    elif data.get("launches"):
        cmd = user_command("/usr/bin/python3", "-I", "-u", __file__, "cli-launches", str(data["launches"]))
        data["cli_elapsed_and_cpu_ms"] = json.loads(sp.check_output(cmd, text=True, timeout=120))
        assert all(len(rows) == data["launches"] for rows in data["cli_elapsed_and_cpu_ms"].values())
    elif data.get("traffic"):
        clients = {}
        meter = None
        try:
            for mode, launch in (("direct", [DIRECT]), ("via", [DIRECT, VIA])):
                if data.get("whole"):
                    app = 777 if mode == "direct" else 778
                    launch = ["/usr/bin/env", f"SteamAppId={app}", f"SteamGameId={app}", *launch]
                cmd = user_command(
                    *launch, "/usr/bin/python3", "-I", "-u", __file__, mode, str(data["seconds"])
                )
                clients[mode] = sp.Popen(cmd, stdout=sp.PIPE, text=True)
            if data.get("meter"):
                time.sleep(0.55)
                meter = sp.Popen(
                    user_command(
                        "/usr/bin/python3", "-I", "-u", __file__, "read-meter", str(data["seconds"])
                    ),
                    stdout=sp.PIPE,
                    text=True,
                )
            data["udp_echoes"] = {}
            data["udp_rtt_us"] = {}
            for mode, client in clients.items():
                output, _ = client.communicate(timeout=data["seconds"] + 10)
                prefix = f"UDP_BENCH {mode} {data['seconds'] * 120} "
                assert client.returncode == 0, output
                record = next(line for line in output.splitlines() if line.startswith(prefix))
                values = json.loads(record.removeprefix(prefix))
                assert 0 < values["p50"] <= values["p95"] <= values["p99"], values
                data["udp_echoes"][mode] = data["seconds"] * 120
                data["udp_rtt_us"][mode] = values
            if meter is not None:
                output, _ = meter.communicate(timeout=6)
                assert meter.returncode == 0, output
                data["meter_report"] = json.loads(output)
        finally:
            if meter and meter.poll() is None:
                meter.terminate()
                meter.wait(timeout=4)
            for child in (*clients.values(), server):
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=4)
    else:
        time.sleep(data["seconds"])
    used = usage() - baseline
    elapsed = time.monotonic() - start
    data["resident_cpu_us"] = {k: v - initial[k] for k, v in components().items() if k in initial}
    if data.get("whole"):
        for name in ("novpn-dns.service", "novpn-steam@1000.service"):
            service("is-active", "--quiet", name)
            assert read("systemctl", "show", name, "-p", "NRestarts", "--value").strip() == "0"
    if watched:
        after_ns, after_switches = listener()
        assert field("MainPID") == pid and field("NRestarts") == restarts == "0"
        data.update(
            listener_cpu_ns=after_ns - ns,
            voluntary_switches=after_switches - switches,
            watchdog_advanced=heartbeat != field("WatchdogTimestampMonotonic"),
            restarts=int(restarts),
        )
        if data["watchdog"] != "0" and elapsed >= 7:
            assert data["watchdog_advanced"], data
        assert count() == before + data.get("events", 0) and not count("domains"), data
    data.update(
        elapsed_s=round(elapsed, 4),
        jobs=count() - before,
        cpu_us=used,
        cpu_percent_one_logical_cpu=round(used / 10000 / elapsed, 7),
        domain_jobs=count("domains"),
    )
    service("is-active", "--quiet", target, "novpn-route.service", "novpn-mark@1000.service")
    print("NETWORK_BENCH " + json.dumps(data, sort_keys=True), flush=True)


if __name__ == "__main__":
    import sys

    if sys.argv[1] == "cli-launches":
        cli_launches(int(sys.argv[2]))
    elif sys.argv[1] == "read-meter":
        meter_reader(int(sys.argv[2]))
    else:
        datagrams(sys.argv[1], int(sys.argv[2]))


def verify(ip, wait):
    try:
        check(ip, wait)
    except BaseException:
        for unit in ["network", "maintain", "domains", "dns"]:
            log = Path("/run") / (unit + ".log")
            if log.exists():
                print(unit, log.read_text()[-1400:], flush=True)
        sp.run(
            [
                "systemctl",
                "--no-pager",
                "-n0",
                "status",
                "novpn-network.service",
                "novpn-maintain.service",
                "novpn-domains.service",
            ],
            check=False,
        )
        raise

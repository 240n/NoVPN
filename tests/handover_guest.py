"""Network transactions and socket lifecycle on three emulated Ethernet cards.
The caller refuses to boot this workload without a disposable initramfs.
"""

import json
import socket
import subprocess as sp
from pathlib import Path

if not Path("/test-handover").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Never run on the host. Use tests/isolated_network.py.")

from network_guest import RUN, CONF, read, run, stable

CORE = "/usr/local/lib/novpn/novpn-core"


def network(*args, ok=True):
    p = sp.run([CORE, "network", *args], capture_output=True, text=True, timeout=18)
    assert (p.returncode == 0) == ok, (args, p.returncode, p.stdout, p.stderr)
    return p.stderr


def configure(auto, iface="", domains="", ok=True):
    return network("configure", "--auto", str(auto), "--iface", iface, "--domains", domains, ok=ok)


def dev(addr="8.8.4.4", mark=True):
    cmd = ["ip", "-j", "route", "get", addr]
    if mark:
        cmd += ["mark", "0x2024"]
    result = sp.run(cmd, capture_output=True, text=True)
    return json.loads(result.stdout)[0]["dev"] if not result.returncode else None


def nft(*args):
    return read("nft-real", *args)


def viewer(wait, user_command):
    def tables():
        return "inet novpn_meter_1000" in nft("list", "tables")

    unit = "novpn-traffic@1000.service"

    def active():
        return read("systemctl", "show", unit, "-p", "ActiveState", "--value").strip() == "active"

    # Keep one scope populated. Root is a different SO_PEERCRED UID and
    # must get no data even when it can open the user's socket.
    proc = sp.Popen(user_command("/usr/local/bin/novpn", "/usr/bin/sleep", "17"))
    try:
        g = Path("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/novpn.slice")
        wait(lambda: any(g.glob("novpn-*.scope")))
        path = "/run/novpn/traffic-1000.sock"
        with socket.socket(socket.AF_UNIX) as bad:
            bad.settimeout(4)
            bad.connect(path)
            assert not bad.recv(1024)
        wait(lambda: not active() and not tables())
        code = """import socket, json, sys
s=socket.socket(socket.AF_UNIX)
s.settimeout(6)
s.connect('/run/novpn/traffic-1000.sock')
f=s.makefile('rb')
for _ in range(10):
    line=f.readline()
    assert line
    print(line.decode().strip(),flush=True)
    if sys.stdin.readline().strip()=='end':break
s.sendall(b'not a read-only request')
try: assert not s.recv(16)
except ConnectionResetError:pass
"""
        worker = sp.Popen(
            user_command("/usr/bin/python3", "-I", "-u", "-c", code),
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            text=True,
        )
        try:

            def sample():
                return json.loads(worker.stdout.readline())

            initial = sample()
            assert initial["iface"] == "labWan" and any(
                n.startswith("novpn-") for n in initial["values"]
            ), initial
            assert tables()
            run("nft-real", "delete", "table", "inet", "novpn_meter_1000")
            for _ in range(5):
                print("next", file=worker.stdin, flush=True)
                msg = sample()
                if "values" in msg and msg["generation"] != initial["generation"]:
                    assert msg["values"].keys() == initial["values"].keys()
                    break
            else:
                raise AssertionError("deleted table was not recreated")
            print("end", file=worker.stdin, flush=True)
            assert worker.wait(timeout=4) == 0
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.wait()
        wait(lambda: not active() and not tables())
        print(
            "PASS wrong UID and client writes rejected, deleted counters regenerated, last close stops worker and removes table",
            flush=True,
        )
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


def verify(ip, wait, service, user_command):
    stable(wait)
    assert dev() == "labWan" and dev(mark=False) == "tunTest"
    assert dev("2.21.1.1") == "tunTest" and dev("2001:db8:2::1") == "labWan"
    viewer(wait, user_command)
    # Stop automatic corrections to attribute all changes to this exact operation.
    service("stop", "novpn-network.service")
    service("stop", "novpn-maintain.service")
    network("sync")
    run("nft-real", "add", "table", "inet", "foreign")
    run("nft-real", "add", "chain", "inet", "novpn", "live_user")
    ip("rule", "add", "fwmark", "0x88", "lookup", "main", "priority", "1101")
    hosts = Path("/etc/hosts")
    original = hosts.read_text()
    hosts.write_text(original + "9.9.9.9 lab-exception.example.test\n")
    before = CONF.read_bytes()
    configure(0, "tunTest", ok=False)
    configure(0, "labWifi", "*.invalid", ok=False)
    assert CONF.read_bytes() == before
    configure(0, "labWifi", "LAB-EXCEPTION.EXAMPLE.TEST.")
    assert dev() == "labWifi" and dev("9.9.9.9") == "tunTest"
    assert dev("2001:db8:2::1") is None
    assert (RUN / "dns.conf").read_text().count("@labWifi") == 2
    assert "labWifi" in nft("list", "chain", "ip", "novpn_dns", "guard")
    assert "live_user" in nft("list", "table", "inet", "novpn")
    assert Path("/etc/novpn.conf.previous").read_bytes() == before
    assert "lab-exception.example.test" in CONF.read_text()
    hosts.write_text(original + "8.8.8.8 lab-exception.example.test\n")
    network("force")
    assert dev("9.9.9.9") == "labWifi" and dev("8.8.8.8") == "tunTest"
    assert "8.8.8.8" in nft("list", "set", "inet", "novpn", "via4")
    print(
        "PASS manual switch, IPv6 blocked without a gateway, Steam chain, DNS and live domain rotation",
        flush=True,
    )
    # Config is replaced only if every step of the change succeeds. Simulate
    # a collision on the second family, after the first has been updated.
    old = CONF.read_bytes()
    ip("-6", "rule", "add", "priority", "1001", "fwmark", "0x88", "lookup", "main")
    configure(1, ok=False)
    assert CONF.read_bytes() == old and dev() == "labWifi"
    assert "0x88" in read("ip", "-6", "rule", "show")
    ip("-6", "rule", "del", "priority", "1001", "fwmark", "0x88", "lookup", "main")
    configure(1)
    assert dev() == "labWan" and dev("8.8.8.8") == "labWan"
    assert not (RUN / "domains.next").exists()
    assert dev("2001:db8:2::1") == "labWan"
    print(
        "PASS invalid choices refused, failed desktop configuration rolled back, automatic uplink restored",
        flush=True,
    )
    service("stop", "novpn-dns.service")
    network("sync")
    assert "table ip novpn_dns" not in nft("list", "tables")
    assert (
        read("systemctl", "show", "novpn-dns.service", "-p", "ActiveState", "--value").strip() == "inactive"
    )
    service("start", "novpn-dns.service")
    service("start", "novpn-network.service")
    stable(wait)
    Path("/run/pause-dns").touch()
    ip("link", "set", "labWan", "down")
    wait(lambda: Path("/run/paused-dns").exists())
    assert nft("list", "chain", "ip", "novpn_dns", "intercept").count("dnat") == 2
    assert "labWan" in nft("list", "chain", "ip", "novpn_dns", "guard")
    # Verify a real marked lookup cannot reach the shared DNS socket even
    # when the replacement DNS process has deliberately not started yet.
    # Use the actual novpn scope. Both the socket and the conntrack mark
    # are required for an intercept. SO_MARK on the test runner alone is
    # intentionally *not* enough to redirect other software's DNS.
    payload = """import socket,sys
via=sys.argv[1]=="via"
with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
    for s in (udp,tcp):
        s.settimeout(0.35)
        assert s.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==(0 if via else 0x2024)
    udp.sendto(sys.argv[1].encode(),('127.0.0.53',53))
    result=tcp.connect_ex(('127.0.0.53',53))
    assert (result==0)==via,(via,result)
"""
    with socket.socket(type=socket.SOCK_DGRAM) as stub, socket.socket() as tcp:
        stub.bind(("127.0.0.53", 53))
        tcp.bind(stub.getsockname())
        tcp.listen()
        for mode, command in [("direct", "novpn"), ("via", "viavpn")]:
            run(*user_command("/usr/local/bin/" + command, "/usr/bin/python3", "-I", "-c", payload, mode))
        stub.settimeout(0.25)
        assert stub.recv(128) == b"via"
        assert "labWan" in nft("list", "chain", "ip", "novpn_dns", "guard")
        stats = nft("list", "chain", "ip", "novpn_dns", "intercept")
        assert "counter packets 0 " not in stats, stats
    Path("/run/pause-dns").unlink()
    print("PASS marked DNS could not reach system stub during a 1.5-second restart gap", flush=True)
    wait(lambda: dev() == "labWifi" and "labWifi" in (RUN / "iface").read_text())
    wait(lambda: "labWifi" in nft("list", "table", "ip", "novpn_dns"))
    assert dev(mark=False) == "tunTest" and dev("2001:db8:2::1") is None
    ip("link", "set", "labWan", "up")
    ip("route", "replace", "default", "via", "192.0.2.1", "dev", "labWan", "metric", "900")
    wait(lambda: dev() == "labWan" and "labWan" in (RUN / "iface").read_text())
    wait(lambda: "labWan" in nft("list", "table", "ip", "novpn_dns"))
    print(
        "PASS manual DNS stop respected and event-driven physical adapter failover and return", flush=True
    )
    service("stop", "novpn-network.service")
    service("stop", "novpn-maintain.service")
    ip("route", "add", "192.0.2.99/32", "dev", "labWan", "table", "100")
    assert "посторонние маршруты" in network("sync", ok=False)
    ip("route", "del", "192.0.2.99/32", "dev", "labWan", "table", "100")
    original = CONF.read_text()
    CONF.write_text(
        original.replace("NOVPN_TABLE=100", "NOVPN_TABLE=101").replace(
            "NOVPN_MARK=0x2024", "NOVPN_MARK=0x1234"
        )
    )
    assert "MARK" in network("sync", ok=False)
    service("stop", "novpn-route.service")
    assert not (RUN / "policy.json").exists()
    assert dev() == "tunTest" and "0x88" in read("ip", "rule", "show")
    assert "table inet foreign" in nft("list", "tables")
    assert "table inet novpn\n" not in nft("list", "tables")
    CONF.write_text(original)
    network("domains", ok=False)
    # Fail after some entries have actually been committed to the IPv4 table.
    ip("-6", "rule", "add", "priority", "1001", "fwmark", "0x88", "lookup", "main")
    network("start", ok=False)
    assert not (RUN / "policy.json").exists()
    assert "table inet novpn\n" not in nft("list", "tables")
    for fam in ("-4", "-6"):
        assert "0x2024" not in read("ip", fam, "rule", "show")
        rows = json.loads(read("ip", fam, "-j", "-N", "route", "show", "table", "all"))
        assert not any(str(row.get("table")) == "100" for row in rows)
    assert "0x88" in read("ip", "-6", "rule", "show")
    print(
        "PASS old policy removed on stop, no restart after stop, partial startup cleaned up, foreign resources retained",
        flush=True,
    )

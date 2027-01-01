"""Real systemd, DNS, policy and counter checks in an offline QEMU guest."""
import json
import subprocess as sp
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Use isolated_kernel.py --systemd --maintenance. Never run on the host.")


def verify(user_command, ip, service):
    lib = Path("/usr/local/lib/novpn")
    tag = (lib / "VERSION").read_text().strip()
    units = ["novpn-network.service", "novpn-route.service", "novpn-dns.service", "novpn-mark@1000.service",
             "novpn-steam@1000.service", "novpn-traffic@1000.socket", "novpn-torrent@1000.socket"]
    service("enable", *units)
    assert Path("/sys/fs/bpf/novpn_local_1000").exists()
    service("--global", "enable", "novpn-anchor.service")
    ip("rule", "add", "priority", "8765", "fwmark", "0x7788", "lookup", "156")
    sp.run(["nft-real", "add", "table", "inet", "unrelated"], check=True)

    def test(mode):
        raw = sp.check_output(user_command("/usr/local/bin/novpn", "--diagnose", mode,
                                           "host", "example.org"), timeout=35)
        result = json.loads(raw)
        print(mode, result, flush=True)
        return result

    # tunTest is a dummy, not a tunnel. An explicit VPN diagnostic may not
    # silently fall back to the physical WAN. The lab DNS serves a reserved
    # IPv4 address, which must be rejected before attempting HTTPS.
    vpn = test("vpn")
    assert vpn["severity"]=="error" and not vpn["attempts"] and "Туннель" in vpn["title"]
    for mode in ("direct","strict"):
        report = test(mode)
        assert report["severity"] == "error" and report["outputs"]==["labWan"],report
        assert report["attempts"][-1]["result"]=="Непубличный адрес",report
        assert all(row["tcpMs"] is None for row in report["attempts"])
    print("PASS guest unprivileged CLI, direct and strict DNS counters, no tunnel and private answer rejection", flush=True)
    before = sp.check_output(["ip","-4","rule","show"],text=True)
    assert "0x2024" in before and "0x7788" in before
    for cmd in (["--purge","--expected","v0.0.1"],["--purge","--expected",tag]):
        result = sp.run(["bash","/uninstall.sh",*cmd], timeout=68, capture_output=True,text=True)
        print(result.stdout, result.stderr,flush=True)
        if cmd[-1] != tag:
            assert result.returncode and (lib / "novpn-core").exists()
            service("is-active","--quiet","novpn-route.service")
        else:
            assert not result.returncode and "NOVPN_REMOVED" in result.stdout
    for folder, allowed in ((lib, {"network_guest.py", "recovery_guest.py", "route_guest.py"}),
                            (Path("/run/novpn"), {"maintain.ok","domains.ok"})):
        names = {p.name for p in folder.iterdir()} if folder.exists() else set()
        assert names <= allowed, names
        if names:
            assert f"LEFT {folder}" in result.stdout
        print("Guest-only files",sorted(names),flush=True)
    for unit in units:
        assert sp.run(["systemctl","is-active","--quiet",unit]).returncode != 0,unit
    assert not Path("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/novpn.slice/novpn-systemdns.slice/novpn-anchor.service").exists()
    assert not Path("/sys/fs/bpf/novpn-1000").exists()
    assert not Path("/sys/fs/bpf/novpn_local_1000").exists()
    assert not Path("/run/novpn/dns.conf").exists()
    assert not Path("/run/novpn/policy.json").exists()
    assert not Path("/etc/novpn.conf").exists() and not Path("/etc/novpn-dns.conf").exists()
    for family in ("-4","-6"):
        remaining=sp.check_output(["ip",family,"rule","show"],text=True)
        assert "0x2024" not in remaining
        if family=="-4":
            assert "0x7788" in remaining
    tables = sp.check_output(["nft-real","list","tables"],text=True)
    assert "novpn" not in tables and "inet unrelated" in tables,tables
    assert not list(Path("/etc/systemd/system").glob("*.wants/novpn-*"))
    assert not list(Path("/etc/systemd/user").glob("*.wants/novpn-*"))
    print("PASS guest systemd service and socket removal, DNS, BPF, IPv4/IPv6 rules, nft, unrelated policies intact",flush=True)

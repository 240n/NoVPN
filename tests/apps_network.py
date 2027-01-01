"""Two different egress paths for the same DNS and data peers, in QEMU only."""
import contextlib
import json
import os
import select
import shutil
import socket
import subprocess as sp
import time
from pathlib import Path
import route_guest

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
LIB = Path("/usr/local/lib/novpn")
CLIENT = str(LIB / "apps_client.py")
PY = "/usr/bin/python3"
APP = "/usr/bin/test-direct"
STRICT = "/usr/bin/test-strict"
VIA = "/usr/local/bin/viavpn"
NOVPN = "/usr/local/bin/novpn"
RULES = Path("/etc/novpn-apps/1000.rules")


def nft(source):
    sp.run(["nft-real", "-f", "-"], input=source, text=True, check=True)


def counters():
    rows = json.loads(sp.check_output(["nft-real", "-j", "list", "table", "inet", "proof"]))["nftables"]
    return {r["comment"]:e["counter"]["packets"] for row in rows if (r := row.get("rule")) for e in r["expr"] if "counter" in e}


def diff(before, label):
    delta = {k:v - before[k] for k, v in counters().items()}
    print("APP_COUNTS", json.dumps([label, delta], separators=(",", ":")), flush=True)
    return delta


def route_witness():
    """Only packet headers on the guest's isolated VPN wire, never host traffic."""
    def rows():
        out=[]
        for port in (6000,6969):
            for src,kind in (("192.0.2.2","wan"),("203.0.113.2","vpn")):
                base=f'ip saddr {src} ip daddr 198.51.100.40'
                for label,rule in (("all",""),("rst","tcp flags & rst == rst"),("fin","tcp flags & fin == fin"),
                                   ("syn","tcp flags & syn == syn"),("ack","tcp flags == ack"),
                                   ("pure_rst","tcp flags & rst == rst ip length 40")):
                    out.append(f'{base} tcp dport {port} {rule} counter comment "{kind}_{port}_{label}"')
                out.append(f'{base} udp dport {port} counter comment "{kind}_{port}_udp"')
        out.append('meta l4proto { udp, tcp } th dport 53 counter comment "dns"')
        return "\n".join(out)
    tx="table inet debugwire {\n chain proof {\n type filter hook postrouting priority filter; policy accept;\noifname labVpn jump tags\n }\n chain tags {\n"+rows()+"\n }\n}\n"
    rx="table inet debugwire {\n chain tags {\n type filter hook prerouting priority raw; policy accept;\n"+rows()+"\n }\n}\n"
    nft(tx)
    sp.run(["ip","netns","exec","vpn","nft-real","-f","-"],input=rx,text=True,check=True)
    Path("/run/debugwire").touch()


def witness(stage):
    if not Path("/run/debugwire").exists():return
    for where,prefix in (("tx",[]),("rx",["ip","netns","exec","vpn"])):
        rows=json.loads(sp.check_output([*prefix,"nft-real","-j","list","table","inet","debugwire"]))["nftables"]
        counts={rule["comment"]:e["counter"]["packets"] for row in rows
            if (rule:=row.get("rule")) and "comment" in rule for e in rule["expr"] if "counter" in e and e["counter"]["packets"]}
        print("WIRE",stage,where,json.dumps(counts,separators=(",",":")),flush=True)
        if stage=="positive":
            assert all(counts.get(k,0)>0 for k in ("dns","vpn_6000_all","vpn_6000_udp")),counts
        elif where=="rx":
            assert not counts,counts


def assert_clean(before, label, live=True):
    count = diff(before, label)
    witness(label)
    assert all(v == 0 for k, v in count.items() if k.startswith(("vpn", "tun", "stub"))), count
    if live:
        assert count["wan_udp"] > 0 and count["wan_data"] > 0, count
    return count


def late_tracker_reset(run, wait):
    """Lose the client's reset. A delayed FIN then elicits a socketless RST."""
    def blocked():
        doc = json.loads(sp.check_output(
            ["nft-real", "-j", "list", "chain", "inet", "novpn", "orphan_reset"]))
        return sum(expr["counter"]["packets"] for row in doc["nftables"]
                   if "direct_tcp4" in json.dumps(row)
                   for expr in row["rule"]["expr"] if "counter" in expr)

    before = blocked()
    # Affect only the test socket's WAN reset. No filter on the VPN path.
    nft("""table inet late_peer {
 chain gap {
  type filter hook output priority raw - 50; policy accept;
  oifname "labWan" ip daddr 198.51.100.40 tcp dport 6000 tcp flags & rst == rst counter drop
 }
}
""")
    try:
        run(STRICT, "late-reset")
    finally:
        nft("delete table inet late_peer\n")
        Path("/run/late-fin").touch()
    wait(lambda: blocked() > before, 5)
    witness("late-tracker-reset")
    print("PASS late strict TCP reset blocked before VPN egress", flush=True)


def setup_counters():
    rules = []
    for device, tag in (("labWan", "wan"), ("labVpn", "vpn"), ("tunTest", "tun")):
        for proto in ("udp", "tcp"):
            rules.append(f'oifname "{device}" {proto} dport 53 counter comment "{tag}_{proto}"')
        rules.append(f'oifname "{device}" meta skuid 1000 counter comment "{tag}_user"')
        rules.append(f'oifname "{device}" meta l4proto {{ udp, tcp }} th dport {{ 6000, 6969 }} counter comment "{tag}_data"')
    rules.append('oifname "lo" ip daddr { 127.0.0.53, 127.0.0.54, 127.0.0.55 } meta l4proto { udp, tcp } th dport 53 counter comment "stub"')
    nft("table inet proof {\n chain check {\n type filter hook postrouting priority filter; policy accept;\n" + "\n".join(rules) + "\n }\n}\n")


@contextlib.contextmanager
def servers(ip, wait, split=False):
    echo = route_guest.add_vpn(ip)
    children = [echo]
    try:
        # The same public DNS address is reachable by either path and gives
        # deliberately different answers. Absence of VPN traffic is meaningful.
        ip("-n", "vpn", "addr", "add", "1.1.1.1/32", "dev", "lo")
        ip("route", "add", "1.1.1.1/32", "via", "203.0.113.1", "dev", "labVpn")
        if split:
            ip("-n", "vpn", "addr", "add", "1.0.0.1/32", "dev", "lo")
            ip("route", "add", "1.0.0.1/32", "via", "203.0.113.1", "dev", "labVpn")
        for addr, ns in (("1.1.1.1", True), ("127.0.0.53", False)):
            command = ["ip", "netns", "exec", "vpn"] if ns else []
            pidfile = f"/run/dns-{addr}.pid"
            options=["--address=/steamcontent.com/store.steampowered.com/151.8.8.8","--local-ttl=30"] if split and ns else []
            if split and ns and Path("/apps-suite").read_text() in ("split-mixed","split-load","split-load-fast"):
                options+=["--log-queries","--log-facility=/tmp/vpn-fixture.log"]
            children.append(sp.Popen([*command, "dnsmasq",*options, "--keep-in-foreground", "--no-hosts", "--no-resolv", "--conf-file=/dev/null", "--bind-interfaces", "--user=root", "--group=root", "--listen-address=" + addr, "--pid-file=" + pidfile, "--address=/#/203.0.113.53"]))
            wait(lambda:Path(pidfile).exists())
        wait(lambda:Path("/tmp/vpn-echo-up").exists())
        setup_counters()
        yield
    finally:
        for s in children:
            if s.poll() is None:
                s.terminate()
            s.wait(timeout=4)


@contextlib.contextmanager
def brokers(ordinary=False):
    sockets = []
    user = None
    try:
        for path in ("/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket", "/run/dbus/system_bus_socket", "/run/avahi-daemon/socket", "/tmp/user-app.sock"):
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.exists():
                assert p.is_file()
                p.unlink()
            udp = "avahi" in path
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
            s.bind(path)
            p.chmod(0o777)
            if not udp:
                s.listen(16)
            if path.startswith("/tmp"):
                user = s
            else:
                sockets.append(s)
        Path("/tmp/dns-alias").symlink_to("/run/systemd/resolve/io.systemd.Resolve")
        yield
        assert select.select([user], [], [], 0)[0], "user IPC failed"
        if ordinary:
            bus = next(s for s in sockets if s.getsockname() == "/run/dbus/system_bus_socket")
            assert select.select([bus], [], [], 0)[0], "system D-Bus unavailable to ordinary application"
            bus.accept()[0].close()
        assert not select.select(sockets, [], [], 0)[0], "a resolver broker was reached"
    finally:
        Path("/tmp/dns-alias").unlink(missing_ok=True)
        for s in [*sockets, user]:
            if s:
                p = Path(s.getsockname())
                s.close()
                p.unlink(missing_ok=True)


def split_setup(user_command,service,apps):
    steam="/usr/bin/steam"
    shutil.copy(PY,steam)
    service("start","novpn-apps@1000.socket")
    apps("prepare","labVpn")
    result=sp.check_output(user_command(NOVPN,"--apps","steam-sync"),input="on\tauto\nsteam\t/usr/bin/steam\n",text=True)
    assert result=="on\n",result
    sp.run(user_command(steam,"-I",LIB/"apps_split_client.py","network","client"),check=True,timeout=10)
    print("PASS Steam traffic established before strict DNS tests",flush=True)


def full(user_command, ip, wait, service, apps,split=False):

    def command(path, role, *args, prefix=()):
        return user_command(*prefix, path, "-I", CLIENT, role, *args)

    def run(*args, ok=True, **kwargs):
        p = sp.run(command(*args, **kwargs), timeout=46, check=ok)
        if not ok:
            assert p.returncode != 0
    with servers(ip, wait,split=split):
        if split: split_setup(user_command,service,apps)
        # Wrong uid or same basename must get no rule.
        sp.run([APP, "-I", "-c", "import socket;assert socket.socket().getsockopt(1,36)==0"], check=True)
        same = Path("/tmp/other/test-direct")
        same.parent.mkdir()
        shutil.copy(PY, same)
        Path("/tmp/alias").symlink_to(APP)
        shutil.copy(PY, APP + "-helper")
        run(same, "simple", "via")
        run(APP + "-helper", "simple", "via")
        run(APP, "simple", "direct", prefix=("systemd-run", "--user", "--scope", "--quiet", "--collect", "--unit=viavpn-extra", "--"))
        run("/tmp/alias", "simple", "direct")
        run("/usr/bin/test-script", "inherit", "direct")
        run(APP, "inherit", "direct")
        run(APP, "fork-first", "direct")
        run(STRICT, "fork-first", "strict")
        run(APP, "fork-first", "via", prefix=(VIA,))
        print("PASS parent forks before first socket, inherited policy survives next exec", flush=True)
        run(APP, "bad", "direct")
        run(PY, "bad", "via")
        print("PASS exact executable, symlink, shebang, prefix, UID, fork, threads, unsuccessful exec", flush=True)
        service("start", "novpn-apps@1000.socket")

        def session(*args):
            return sp.check_output(user_command(NOVPN, "--apps", *args), timeout=10, text=True)
        assert f"direct\t{APP}\n" in session("list")
        route_guest.cache_path_mtu(ip, wait)
        assert f"strict\t{STRICT}\n" in session("verify")
        print("PASS executable rules verified with cached PMTU", flush=True)
        run(PY, "editor")
        with sp.Popen(command(APP, "takeover"), stdin=sp.PIPE, stdout=sp.PIPE, text=True) as hold:
            assert select.select([hold.stdout], [], [], 8)[0] and hold.stdout.readline().strip() == "READY"
            session("via", APP)
            run(APP, "simple", "via")
            hold.communicate("check\n", timeout=10)
            assert hold.returncode == 0
        session("direct", APP)
        print("PASS changed rule affects next launch only, live app and open socket stay direct", flush=True)
        live = Path("/home/test/Тест с пробелами")
        shutil.copy(PY, live)
        run(live, "simple", "via")
        assert "direct\t" + str(live) in session("direct", str(live))
        run(live, "simple", "direct")
        assert "strict\t" + str(live) in session("strict", str(live))
        run(live, "simple", "strict")
        assert "via\t" + str(live) in session("via", str(live))
        run(live, "simple", "via")
        run(live, "via-descendant")
        assert str(live) not in session("remove", str(live))
        assert not list(Path("/home/test").rglob("*.desktop*"))
        assert sp.run(user_command(NOVPN, "--apps", "direct", PY), timeout=10).returncode != 0
        service("stop", "novpn-apps@1000.service")
        run(APP, "simple", "direct")
        print("PASS application editor, add/change/remove path, no desktop changes, worker stopped", flush=True)
        original = RULES.read_text()
        RULES.write_text("direct\t./bad\n")
        apps("reload", ok=False)
        run(APP, "simple", "direct")
        RULES.write_text(original.replace("direct\t" + APP, "via\t" + APP))
        apps("reload")
        run(APP, "simple", "via")
        RULES.write_text(original)
        apps("reload")
        shutil.copy(PY, APP + ".new")
        os.replace(APP + ".new", APP)
        run(APP, "simple", "direct")
        print("PASS bad reload preserves old rules, atomic change, executable update", flush=True)
        run(APP, "nested")
        run(APP, "simple", "direct", prefix=(NOVPN,))
        run(APP, "inherit", "via", prefix=(VIA,))
        run(STRICT, "simple", "via", prefix=(VIA,), ok=False)
        print("PASS nested explicit ViaVPN, direct parent and old wrapper, strict conflict rejected", flush=True)
        route_witness()
        start = counters()
        run(APP, "control", prefix=(VIA,))
        witness("positive")
        nft("delete table inet debugwire\n")
        sp.run(["ip","netns","exec","vpn","nft-real","delete","table","inet","debugwire"],check=True)
        control = diff(start, "vpn-control")
        assert min(control[k] for k in ("vpn_tcp", "vpn_udp", "vpn_data")) > 0 and not control["wan_data"]
        start = counters()
        run(APP, "simple", "direct")
        data = diff(start, "direct")
        assert data["wan_data"] and data["vpn_data"] == 0
        start = counters()
        route_witness()
        run(PY, "pass-fds")
        with socket.socket(socket.AF_UNIX) as listener:
            dest = Path("/run/systemd/resolve/inherited")
            listener.bind(str(dest))
            dest.chmod(0o777)
            listener.listen()
            run(PY, "pass-unix")
            listener.settimeout(3)
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(2)
                assert conn.recv(32) == b""
        with brokers():
            run(STRICT, "strict")
        assert assert_clean(start, "strict-sockets")["wan_tcp"] > 0
        late_tracker_reset(run, wait)
        if Path("/has-libtorrent").is_file():
            start = counters()
            Path("/tmp/asked").unlink(missing_ok=True)
            run(STRICT, "tracker")
            assert_clean(start, "libtorrent")
        if Path("/usr/bin/qbittorrent").is_file():
            start = counters()
            run(PY, "desktop")
            assert_clean(start, "qbittorrent")
        # A forced local redirect can never reach the stub. Compare counters
        # after a normalized postrouting point and acknowledgements in client.
        remote = ["ip", "netns", "exec", "lab", "nft-real"]
        sp.run([*remote, "-f", "-"], input="""table inet peerproof {
 chain incoming {
  type filter hook prerouting priority raw - 1; policy accept;
  ip daddr 127.0.0.53 meta l4proto { udp, tcp } th dport 53 counter comment "altered"
  ip daddr 1.1.1.1 meta l4proto { udp, tcp } th dport 53 counter comment "control"
 }
}
""", text=True, check=True)
        nft("""table ip appintercept {
 chain hijack {
  type nat hook output priority dstnat - 12; policy accept;
  ip daddr 1.0.0.1 udp dport 53 counter dnat to 127.0.0.53:53
  ip daddr 1.0.0.1 tcp dport 53 counter dnat to 127.0.0.53:53
 }
}
""")
        start = counters()
        run(STRICT, "hijack")
        assert_clean(start, "dns-interception", False)
        table = json.loads(sp.check_output(["nft-real", "-j", "list", "table", "ip", "appintercept"]))
        values = [e["counter"]["packets"] for r in table["nftables"] if "rule" in r for e in r["rule"]["expr"] if "counter" in e]
        assert len(values) == 2 and min(values) > 0, values
        nft("delete table ip appintercept\n")
        run(STRICT, "positive")
        capture = json.loads(sp.check_output([*remote, "-j", "list", "table", "inet", "peerproof"]))
        observed = {r["comment"]:e["counter"]["packets"] for row in capture["nftables"] if (r := row.get("rule")) for e in r["expr"] if "counter" in e}
        assert observed["altered"] == 0 and observed["control"] > 0, observed
        print("PASS UDP and TCP DNS redirection attempted", values, "observed at external peer", observed, flush=True)
        service("stop", "novpn-network.service")
        start = counters()
        p = sp.Popen(command(STRICT, "loss"))
        try:
            wait(lambda:Path("/tmp/strict-up").exists() or p.poll() is not None, 10)
            assert p.poll() is None
            ip("link", "set", "labWan", "down")
            ip("route", "flush", "table", "100")
            Path("/tmp/strict-down").touch()
            assert p.wait(timeout=24) == 0
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        assert_clean(start, "lost-uplink", False)
        start = counters()
        run(APP, "control", prefix=(VIA,))
        witness("positive")
        nft("delete table inet debugwire\n")
        sp.run(["ip","netns","exec","vpn","nft-real","delete","table","inet","debugwire"],check=True)
        assert diff(start, "vpn-still-up")["vpn_udp"] > 0
        print("PASS VPN still available during failure", flush=True)


def handover(user_command, ip, wait,split=None):
    # The third virtual NIC shares only the offline hub with our peer.
    output = sp.check_output(["ip", "-n", "lab", "-o", "link", "show"], text=True)
    nic = next(line.split(": ")[1] for line in output.splitlines() if ": lo:" not in line)
    ip("-n", "lab", "addr", "add", "10.55.55.1/24", "dev", nic)
    with servers(ip, wait,split=bool(split)):
        if split: split_setup(user_command,*split)
        start = counters()
        with sp.Popen(user_command(STRICT, "-I", CLIENT, "adapter"), stdin=sp.PIPE, stdout=sp.PIPE, text=True) as p:

            def confirm(tag):
                wait(lambda:Path("/run/novpn/iface").read_text().strip() == tag and tag in sp.check_output(["nft-real", "list", "table", "ip", "novpn_dns"], text=True))
                p.stdin.write(tag + "\n")
                p.stdin.flush()
                assert select.select([p.stdout], [], [], 10)[0]
                reply = p.stdout.readline().strip()
                assert reply == "OK " + tag, reply
                print("PASS same running client, new sockets and TCP/UDP DNS on", tag, flush=True)
            confirm("labWan")
            ip("link", "set", "labWan", "down")
            confirm("labWifi")
            ip("link", "set", "labWan", "up")
            ip("route", "replace", "default", "via", "192.0.2.1", "dev", "labWan", "metric", "900")
            confirm("labWan")
            assert p.wait(timeout=6) == 0
        assert_clean(start, "handover")

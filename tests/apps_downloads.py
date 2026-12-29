"""Guest-only tests of the manual button's Rust operation on two private wires.

All apparent public addresses terminate inside this guest. The synthetic CA is
accepted only by /test-diagnose. The normal executable must reject it.
"""
import json
import os
from contextlib import ExitStack
from pathlib import Path
import socket
import ssl
import struct
import subprocess as sp
import sys
import threading
import time

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")

PY = "/usr/bin/python3"
STEAM = "/usr/bin/steam"
APP = "/usr/local/bin/novpn"
VIA = "/usr/local/bin/viavpn"
JOY = "/usr/local/lib/novpn/joy-boy"
CLI = "/usr/local/lib/novpn/apps_split_client.py"
API = "api.steampowered.com"
API_IP = "151.8.8.6"
HOST = "cache1-fra1.steamcontent.com"
OTHER = "google2.cdn.steampipe.steamcontent.com"
EXAMPLES = {"cache5-fra1.steamcontent.com", "cache9-tyo3.steamcontent.com"}
IPS = ("151.8.8.7", "151.8.8.8", "151.8.8.9")
PEERS = ("1.1.1.1", "1.0.0.1")
FILTERED = ("1.1.1.2", "1.0.0.2")
RAW = Path("/run/edge-mode")
EVIDENCE = Path("/run/edge-proof")
HINT = Path("/run/novpn/steam-preferred-1000")


def record(*parts):
    with EVIDENCE.open("a") as f:
        print(*parts, file=f)


def answer(query, mode, side):
    owner = ".".join(read_labels(query))
    if owner in EXAMPLES:
        # Valid NODATA and NXDOMAIN should each take exactly one DNS request.
        code = "8180" if owner.startswith("cache5-") else "8183"
        return query[:2] + bytes.fromhex(code + "0001000000000000") + query[12:]
    assert owner in (HOST, OTHER, API, "store.steampowered.com", "example.com"), owner
    values = IPS
    if mode == "dns-blocked":
        values = ("0.0.0.0",)
    elif mode == "rotated":
        values = (IPS[2], IPS[0], IPS[1])
    elif mode == "without-preferred":
        values = (IPS[0], IPS[2])
    elif mode == "no-verified":
        values = IPS[:1]
    if owner == "store.steampowered.com":
        values = IPS[:1]
    if owner == API:
        record("API-DNS", side)
        values = ("127.0.0.1",) if mode == "directory-private" else (API_IP,)
    result = query[:2] + b"\x81\x80\0\1" + struct.pack("!H", len(values)) + b"\0"*4 + query[12:]
    for ip in values:
        result += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(ip)
    return result


def read_labels(buf):
    i = 12
    while buf[i]:
        n = buf[i]
        i += 1
        yield buf[i:i+n].decode("ascii")
        i += n


def take(s, size):
    out = b""
    while len(out) < size:
        part = s.recv(size-len(out))
        if not part:
            raise EOFError
        out += part
    return out


def serve(side):
    assert os.getuid() == 0
    tls = {}
    if side == "lab":
        for tag in ("dns", "security", "edge"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain("/"+tag+".pem", "/"+tag+".key")
            ctx.set_servername_callback(lambda s, name, _: setattr(s, "expected", name))
            tls[tag] = ctx

    directory = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    directory.load_cert_chain("/directory.pem", "/directory.key")
    directory.set_servername_callback(lambda s, name, _: setattr(s, "expected", name))

    def catalogue(s, mode):
        with directory.wrap_socket(s, server_side=True) as peer:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 2048:
                data += take(peer, 1)
            assert peer.expected == API
            assert data == (
                b"GET /IContentServerDirectoryService/GetServersForSteamPipe/v1/"
                b"?input_json=%7B%22cell_id%22%3A0%2C%22max_servers%22%3A8%7D HTTP/1.1\r\n"
                b"Host: api.steampowered.com\r\nAccept: application/json\r\n"
                b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ), data
            record("DIRECTORY", side)
            if mode == "directory-pause":
                Path("/run/held-directory").touch()
                limit = time.monotonic() + 6
                while not Path("/run/continue-directory").exists() and time.monotonic() < limit:
                    time.sleep(.025)
            if mode == "directory-redirect":
                peer.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/stop\r\nContent-Length: 0\r\n\r\n")
                return
            if mode == "directory-timeout":
                time.sleep(4)
                return
            base = dict(type="SteamCache", https_support="mandatory")
            servers = [dict(base,host=HOST+".example.com"), dict(base,host="localhost"),
                       dict(base,host="cache3-fra1.steamcontent.com", use_as_proxy=True),
                       dict(base,host="cache4-fra1.steamcontent.com", allowed_app_ids=[7])]
            if mode != "directory-empty":
                servers.extend([dict(base,host=HOST,vhost=HOST),dict(base,host=HOST),
                                dict(base,host=OTHER,type="CDN",https_support="optional")])
            body = json.dumps({"response":{"servers":servers}}).encode()
            head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
            if mode=="directory-chunk":
                peer.sendall(head+b"Transfer-Encoding: chunked\r\n\r\n"+b"%x\r\n"%len(body)+body+b"\r\n0\r\n\r\n")
            else:
                peer.sendall(head+b"Content-Length: %d\r\n\r\n"%len(body)+body)

    def connection(s, ip, port):
        try:
            with s:
                s.settimeout(8)
                mode = RAW.read_text().strip()
                if ip == API_IP:
                    return catalogue(s, mode)
                if port == 80:
                    while s.recv(16):
                        s.sendall((side + " " + ip).encode())
                    return
                if port == 53:
                    q = take(s, int.from_bytes(take(s, 2), "big"))
                    ans = answer(q, mode, side)
                    s.sendall(len(ans).to_bytes(2, "big") + ans)
                    return
                if port == 443 and ip == IPS[0] and mode != "primary":
                    if mode == "delay":
                        time.sleep(3)
                    return
                if mode == "all-down" and port == 443:
                    return
                if port == 853 and mode in ("dns-fourth", "dns-blocked"):
                    if ip in PEERS or (mode == "dns-fourth" and ip == FILTERED[0]):
                        return
                tag = ("security" if ip in FILTERED else "dns") if port == 853 else "edge"
                with tls[tag].wrap_socket(s, server_side=True) as peer:
                    if port == 853:
                        assert peer.expected == ("security.cloudflare-dns.com" if ip in FILTERED else "one.one.one.one")
                        q = take(peer, int.from_bytes(take(peer, 2), "big"))
                        ans = answer(q, mode, side)
                        peer.sendall(len(ans).to_bytes(2, "big") + ans)
                        return
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 2048:
                        data += take(peer, 1)
                    assert data == ("HEAD / HTTP/1.1\r\nHost: " + HOST + "\r\nConnection: close\r\n\r\n").encode()
                    assert peer.expected == HOST
                    record("HEAD", side, ip)
                    if mode == "pause":
                        Path("/run/held-head").touch()
                        while not Path("/run/continue-head").exists():
                            time.sleep(.025)
                    redirect = ip == IPS[2] and mode != "two-verified"
                    response = (b"302 Found\r\nLocation: https://127.0.0.1/stop" if redirect else b"200 OK")
                    peer.sendall(b"HTTP/1.1 "+response+b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (OSError, EOFError):
            return

    def listener(s, ip, port):
        while True:
            if s.type == socket.SOCK_DGRAM:
                data, peer = s.recvfrom(1024)
                mode = RAW.read_text().strip()
                record("UDP", side, ip)
                if mode == "dns-backup" and ip == PEERS[0]:
                    continue
                s.sendto(answer(data, mode, side), peer)
            else:
                conn, peer = s.accept()
                record("API-TCP" if ip==API_IP else port, side, ip, peer[0])
                threading.Thread(target=connection, args=(conn, ip, port), daemon=True).start()

    for ip in (*IPS, *PEERS, *FILTERED, API_IP):
        ports = ([80,443] if side == "lab" else [80]) if ip in IPS else ([853] if side == "lab" else [53])
        if ip == API_IP:
            ports = [443]
        for port in ports:
            for kind in ([socket.SOCK_DGRAM, socket.SOCK_STREAM] if port == 53 else [socket.SOCK_STREAM]):
                fd = socket.socket(type=kind)
                fd.bind((ip, port))
                if kind == socket.SOCK_STREAM:
                    fd.listen(16)
                threading.Thread(target=listener, args=(fd,ip,port), daemon=True).start()
    Path("/run/edge-ready-" + side).touch()
    threading.Event().wait()


def verify(user, user_command, ip, wait, service, apps, cli):
    import apps_network as nw
    import apps_tun as tun

    def mode(value):
        p = RAW.with_suffix(".tmp")
        p.write_text(value)
        p.replace(RAW)

    def test(production=False):
        args = [APP, "--diagnose"] if production else ["/test-diagnose"]
        out = json.loads(user(*args, "direct", "steam-downloads"))
        print("REPORT", out, flush=True)
        return out

    def click(state):
        sp.run(user_command(PY, "-IBu", "/downloads_window_guest.py", state), check=True, timeout=48)
        assert user(APP, "--apps", "steam-state") == "off"

    def window():
        click("empty")
        assert not HINT.exists()
        mode("delay")
        before = nw.counters()
        click("saved")
        assert HINT.exists() and user(APP, "--apps", "steam-overview").startswith("off ")
        counts = nw.diff(before, "ui-click")
        assert counts["direct_443"] > 0 and not counts["tunnel_443"]
        assert not counts["wan_udp"] and not counts["direct_853"]
        count = len(events("443 "))
        click("restored")
        assert not HINT.exists() and len(events("443 ")) == count
        mode("normal")
        print("PASS packaged UI check, restore and reset before activation, DNS on VPN, HTTPS direct", flush=True)

    def changing_link():
        mode("pause")
        release = Path("/run/continue-head")
        with sp.Popen(user_command("/test-diagnose", "direct", "steam-downloads"),
                      text=True, stdout=sp.PIPE) as child:
            try:
                wait(lambda: Path("/run/held-head").exists(), 5)
                ip("addr", "add", "192.0.2.3/32", "dev", "labWan")
                release.touch()
                result = json.loads(child.communicate(timeout=10)[0])
                assert child.returncode == 0 and result["state"] == "changed", result
                assert not HINT.exists() and any(r["status"]=="ok" for r in result["rows"])
                ip("addr", "del", "192.0.2.3/32", "dev", "labWan")
                print("PASS address changed mid-check, late success ignored", flush=True)
            finally:
                release.touch(exist_ok=True)
                if child.poll() is None:
                    child.kill()

    def look(host=HOST, tcp=False):
        code = f"import runpy; print(runpy.run_path({cli!r})['query']({host!r},{tcp!r}))"
        return user(STEAM, "-I", "-c", code)

    def measure_cache(label):
        unit = "novpn-split-resolver@1000.service"
        group = sp.check_output(["systemctl", "show", unit, "-p", "ControlGroup", "--value"], text=True).strip()
        assert group.startswith("/") and unit in group
        counters = Path("/sys/fs/cgroup"+group, "cpu.stat")
        def used():
            return int(dict(row.split() for row in counters.read_text().splitlines())["usage_usec"])

        alias = look()
        assert alias.startswith("198.18.")
        n = len(events("443 "))
        code = f"""import json,runpy,time
query=runpy.run_path({cli!r})['query']
elapsed=[]
for i in range(256):
    start=time.monotonic_ns()
    assert query({HOST!r})=={alias!r}
    elapsed.append(time.monotonic_ns()-start)
print(json.dumps(sorted(elapsed)))"""
        before = used()
        sample = json.loads(user(STEAM, "-I", "-c", code))
        delta = used() - before
        assert len(sample) == 256 and delta > 0 and len(events("443 "))==n
        print("STEAM-CACHE", json.dumps(dict(label=label,queries=len(sample),worker_us=delta,
              mean_cpu_us=round(delta/len(sample),2), p50_us=sample[127]//1000,
              p95_us=sample[242]//1000)), flush=True)

    def http(addr, via=False):
        code = f"import socket; s=socket.create_connection(({addr!r},80),3); s.sendall(b'x'); print(s.recv(128).decode())"
        return user(*([VIA] if via else []), STEAM, "-I", "-c", code)

    def transfer(host=HOST):
        alias = look(host)
        assert alias.startswith("198.18."), alias
        return http(alias)

    def events(prefix):
        return [s for s in EVIDENCE.read_text().splitlines() if s.startswith(prefix)]

    mode("normal")
    EVIDENCE.touch()
    user(PY, "-I", "-c",
         "from pathlib import Path; p=Path.home()/'.local/share/Steam/logs'; p.mkdir(parents=True,exist_ok=True);"
         f"(p/'content_log.txt').write_text('stats: (CDN, 8) {OTHER}: 500 Bytes\\n"
         f"stats: (SteamCache, 1) {HOST}: 2000 Bytes\\n"
         "stats: (SteamCache, 1) cache1-fra1.steamcontent.com.evil.test: 12 Bytes\\n"
         "stats: (SteamCache, 2) cache3-fra1.steamcontent.com: 0 Bytes\\n')")
    ip("netns","add","vpn")
    ip("-n","vpn","link","set","lo","up")
    for addr in (*IPS, *PEERS, *FILTERED, API_IP):
        ip("-n","vpn","addr","add",addr+"/32","dev","lo")
    for addr in (*IPS, *FILTERED, API_IP):
        ip("-n","lab","addr","add",addr+"/32","dev","lo")
    with ExitStack() as tasks:
        for side in ("lab", "vpn"):
            tasks.enter_context(tun.worker("ip","netns","exec",side,PY,"-I",__file__,side))
            wait(lambda: Path("/run/edge-ready-"+side).exists(), 5)
        nw.setup_counters()
        nw.nft("\n".join(f'add rule inet proof check oifname "{dev}" tcp dport {port} counter comment "{tag}_{port}"'
                         for dev,tag in (("labWan","direct"),(tun.DEVICE,"tunnel"))
                         for port in (443,853))+"\n")
        # A late FIN/ACK from a timed-out directory call can arrive during
        # the next history-only probe. Separate endpoint and connection counts.
        nw.nft("\n".join(
            f'add rule inet proof check oifname "{dev}" tcp dport 443 ip daddr {API_IP} counter comment "{tag}_api"\n'
            f'add rule inet proof check oifname "{dev}" tcp dport 443 ip daddr {API_IP} tcp flags & syn == syn counter comment "{tag}_api_syn"'
            for dev, tag in (("labWan", "direct"), (tun.DEVICE, "tunnel"))
        )+"\n")
        apps("arm")
        try:
            service("start","novpn-apps@1000.socket")
            assert not EVIDENCE.read_text() and not HINT.exists()
            # Remove only the guest's fake default. The physical DNS path
            # has a synthetic TLS responder and no plaintext permission.
            ip("route","del","default","dev","tunTest")
            baseline = nw.counters()
            report = test()
            assert report["state"] == "offline" and report["via"] == "dot" and not HINT.exists()
            assert report["examples"] is False and report["source"] == "history"
            assert any(r["status"]=="ok" for r in report["rows"])
            counts = nw.diff(baseline, "offline-preview")
            assert counts["direct_853"] > 0 and not counts["wan_tcp"] and not counts["wan_udp"]
            print("PASS offline manual check, direct DoT and HTTPS only, no ranking saved",flush=True)
            assert not any(events("853 lab " + ip) for ip in FILTERED)
            mode("dns-fourth")
            fourth = test()
            assert fourth["state"] == "offline" and any(r["status"] == "ok" for r in fourth["rows"])
            assert all(len(events("853 lab " + ip)) == 2 for ip in FILTERED)
            before_http, before_last = len(events("443 ")), len(events("853 lab " + FILTERED[1]))
            mode("dns-blocked")
            blocked = test()
            assert len(blocked["rows"]) == 2 and all(r["status"] == "dns" and "ip" not in r for r in blocked["rows"])
            assert len(events("443 ")) == before_http and len(events("853 lab " + FILTERED[1])) == before_last
            assert not HINT.exists() and not events("API-")
            print("PASS direct Steam check uses fourth DoT server, filtered zero stops retry and HTTPS",flush=True)
            mode("normal")
            content = Path("/home/test/.local/share/Steam/logs/content_log.txt")
            moved = content.with_suffix(".missing")
            content.rename(moved)
            try:
                old443, old853 = len(events("443 ")), len(events("853 "))
                preview = test()
                assert preview["source"]=="examples" and preview["examples"] and preview["state"]=="offline"
                assert {r["host"] for r in preview["rows"]} == EXAMPLES
                assert all(r["status"]=="dns" and "ip" not in r for r in preview["rows"])
                assert len(events("443 "))==old443 and len(events("853 "))==old853+2
                assert not HINT.exists() and not events("API-")
                print("PASS offline without history, two examples, no directory DNS or TCP, NODATA and NXDOMAIN",flush=True)
            finally:
                moved.rename(content)
            with tun.tunnel(ip, wait):
                assert user(APP, "--apps","steam-state") == "off"
                before = nw.counters()
                report = test(True)
                assert report["state"] == "empty" and not HINT.exists()
                assert {r["status"] for r in report["rows"]} >= {"tls"}
                print("PASS production client rejected unknown test CA",flush=True)
                if Path("/downloads_window_guest.py").is_file():
                    window()
                assert not events("API-"), "the journal must suppress directory traffic"
                if Path("/downloads-dot").exists():
                    assert "# novpn-adapter-dot-v1" in Path("/run/novpn/dns.conf").read_text()
                    assert user(APP, "--apps", "steam-network").isdigit()
                    print("PASS authenticated ranking with DNS over TLS enabled before boot", flush=True)
                content.rename(moved)
                try:
                    initial = nw.counters()
                    assert test(True).get("reason")=="directory"
                    assert not events("DIRECTORY") and not HINT.exists()
                    old443=len(events("443 "))
                    mode("directory-chunk")
                    if Path("/downloads_window_guest.py").is_file():
                        click("directory")
                    else:
                        found = test()
                        assert found["source"]=="directory" and found["state"]=="saved"
                        assert found["via"]=="vpn" and not found["examples"]
                        assert {r["host"] for r in found["rows"]} == {HOST, OTHER}
                    assert len(events("DIRECTORY vpn"))==1
                    assert len(events("443 "))==old443+6 and HINT.is_file()
                    counters=nw.diff(initial,"directory-only-vpn")
                    assert counters["direct_443"] > 0 and not counters["direct_api"]
                    assert counters["tunnel_443"] == counters["tunnel_api"] > 0
                    assert counters["tunnel_api_syn"] > 0
                    assert not counters["wan_udp"] and not counters["direct_853"]
                    assert len(events("API-DNS vpn"))==2 and len(events("API-TCP vpn"))==2
                    assert not events("API-DNS lab") and not events("API-TCP lab")
                    print("PASS clean install, directory DNS and one anonymous GET via VPN only, direct HEAD on verified Steam names", flush=True)
                    before_get=len(events("DIRECTORY "))
                    mode("normal")
                    report=test()
                    assert report["source"]=="directory" and report["state"]=="saved"
                    assert len(events("DIRECTORY "))==before_get+1
                    assert len(report["rows"])==6 and {r["host"] for r in report["rows"]} == {HOST,OTHER}
                    saved = HINT.read_bytes()
                    old443 = len(events("443 "))
                    for case in ("directory-empty","directory-redirect","directory-private","directory-timeout"):
                        mode(case)
                        gets=len(events("DIRECTORY "))
                        failed = test()
                        assert failed == {"schema":1,"state":"error","rows":[],"reason":"directory"},(case,failed)
                        assert len(events("DIRECTORY "))==gets+int(case!="directory-private")
                        assert len(events("443 "))==old443 and HINT.read_bytes()==saved
                        assert not events("API-DNS lab") and not events("API-TCP lab")
                    print("PASS directory TLS rejection, empty list, redirect, private address and timeout without probing or erasing an earlier choice",flush=True)
                    user(APP,"--apps","steam-forget")
                    assert not HINT.exists()
                    mode("normal")
                finally:
                    moved.rename(content)
                before = nw.counters()
                history_count=len(events("API-"))
                changing_link()
                mode("delay")
                report = test()
                assert report["via"] == "vpn" and report["state"] == "saved" and HINT.is_file()
                assert HINT.stat().st_mode & 0o077 == 0
                state, ttl = user(APP, "--apps", "steam-overview").split()
                assert state=="off" and 0 < int(ttl) <= 600
                assert HOST not in HINT.read_text() and "." not in HINT.read_text()
                rows = {(r["host"], r["ip"]):r["status"] for r in report["rows"]}
                assert len(rows)==6 and [rows[HOST,ip] for ip in IPS] == ["timeout","ok","http-302"]
                assert all(rows[OTHER,ip]!="ok" for ip in IPS)
                assert all(line.endswith(" 192.0.2.2") for line in events("443 "))
                counts = nw.diff(before,"manual-tunnel")
                assert counts["tunnel_443"] == counts["tunnel_api"]
                assert not counts["tunnel_api_syn"] and not counts["direct_api"]
                assert not counts["direct_853"] and not counts["wan_udp"]
                assert report["source"]=="history" and len(events("API-"))==history_count
                assert counts["direct_443"] > 0 and events("UDP vpn")
                connections = len(events("443 "))
                mode("normal")
                assert json.loads(user(JOY,"preference","0","on"))["preferences"]["enabled"]
                assert user(APP, "--apps","steam-state") == "on"
                assert transfer() == "lab "+IPS[1]
                assert transfer(OTHER) == "lab "+IPS[0]
                print("PASS SteamCache and CDN with the same IP set never share a preference", flush=True)
                assert look("store.steampowered.com") == IPS[0]
                assert http(IPS[0]) == "vpn "+IPS[0]
                assert http(IPS[0],True) == "vpn "+IPS[0]
                assert len(events("443 ")) == connections
                print("PASS optional check before enable, timeout, alternate IP, no redirects, other hostname excluded, store and ViaVPN on TUN",flush=True)

                old = look(tcp=True)
                hold = ("import socket,sys; s=socket.create_connection(("+repr(old)+",80),3); s.settimeout(25);"
                        "s.sendall(b'a'); print(s.recv(128).decode(),flush=True); input(); "
                        "s.sendall(b'b'); print(s.recv(128).decode(),flush=True)")
                with sp.Popen(user_command(STEAM,"-I","-c",hold),text=True,stdin=sp.PIPE,stdout=sp.PIPE) as active:
                    try:
                        assert active.stdout.readline().strip() == "lab "+IPS[1]
                        mode("primary")
                        assert test()["state"] == "saved"
                        assert transfer() == "lab "+IPS[0]
                        assert http(old) == "lab "+IPS[1]
                    finally:
                        delivered = active.communicate("\n",timeout=6)[0].strip()
                    assert delivered == "lab "+IPS[1] and active.returncode == 0
                print("PASS active transfer and old alias stayed pinned across a manual recheck",flush=True)
                mode("normal")
                assert test()["state"]=="saved" and transfer() == "lab "+IPS[1]
                # An invalid future timestamp is ignored without changing the clock.
                # The exact lifetime boundary is tested with a supplied clock.
                stamp = HINT.read_text().split(" ", 1)[1]
                HINT.write_text("9999999 "+stamp)
                assert transfer() == "lab "+IPS[0]
                HINT.write_text("damaged")
                assert transfer() == "lab "+IPS[0]
                assert test()["state"]=="saved" and transfer() == "lab "+IPS[1]
                print("PASS future, corrupted and renewed hint on cached DNS answer", flush=True)
                measure_cache("chosen")
                active_alias = look()
                ip("addr", "add", "192.0.2.3/32", "dev", "labWan")
                assert transfer() == "lab "+IPS[0]
                assert http(active_alias) == "lab "+IPS[1]
                assert user(APP, "--apps", "steam-overview")=="on 0"
                ip("addr", "del", "192.0.2.3/32", "dev", "labWan")
                print("PASS new uplink address invalidates active priority immediately and preserves the previous mapping", flush=True)
                assert test()["state"]=="saved" and transfer() == "lab "+IPS[1]
                n = len(events("443 "))
                assert user(APP, "--apps", "steam-forget")=="cleared" and not HINT.exists()
                assert user(APP, "--apps", "steam-overview")=="on 0"
                assert transfer() == "lab "+IPS[0] and len(events("443 "))==n
                measure_cache("normal")
                print("PASS local priority reset without new probes or a Steam restart",flush=True)
                assert test()["state"]=="saved"
                mode("all-down")
                assert test()["state"]=="empty" and not HINT.exists()
                assert transfer() == "lab "+IPS[0] and http(IPS[0]) == "vpn "+IPS[0]
                print("PASS all unavailable, default order, store does not switch", flush=True)
                mode("normal")
                assert test()["state"]=="saved" and transfer() == "lab "+IPS[1]
                mode("two-verified")
                choices = [r for r in test()["rows"] if r["host"] == HOST and r["status"] == "ok"]
                assert [(r["ip"], r["first"]) for r in choices] == [(IPS[1], True), (IPS[2], False)]
                n = len(events("443 "))
                for answer_mode, target in (("rotated", IPS[1]), ("without-preferred", IPS[2]),
                                            ("no-verified", IPS[0])):
                    mode(answer_mode)
                    time.sleep(5.2)
                    assert transfer() == "lab " + target, answer_mode
                    assert len(events("443 ")) == n
                print("PASS DNS TTL expired and checked IP removed from answer", flush=True)
                print("PASS checked order after rotation, verified next IP, fallback without new HEAD", flush=True)
                mode("dns-backup")
                sent = len(events("UDP vpn "+PEERS[0]))
                for _ in range(6):
                    assert look("store.steampowered.com") == IPS[0]
                first = len(events("UDP vpn "+PEERS[0])) - sent
                assert first == 1, first
                for resolver in FILTERED:
                    assert not events("UDP vpn " + resolver) and not events("53 vpn " + resolver)
                print("PASS six tunnel DNS lookups, first upstream failed once only, no filtered plaintext targets", flush=True)
                mode("normal")
                assert test()["state"] == "saved"
            wait(lambda: not HINT.exists(), 9)
            assert user(APP, "--apps", "steam-state") == "degraded"
            with tun.tunnel(ip, wait):
                wait(lambda: user(APP,"--apps","steam-state")=="on", 10)
                connections = len(events("443 "))
                actual = transfer()
                print("RESTORED", actual, "want", "lab "+IPS[0], flush=True)
                assert actual == "lab "+IPS[0]
                assert len(events("443 ")) == connections
                print("PASS restored TUN has fresh priority, no automatic HTTPS", flush=True)
            assert not events("443 vpn") and len(events("API-"))==history_count
            content.rename(moved)
            held=Path("/run/held-directory")
            release=Path("/run/continue-directory")
            old443=len(events("443 "))
            try:
                mode("directory-pause")
                with ExitStack() as active:
                    with tun.tunnel(ip, wait):
                        process=active.enter_context(sp.Popen(user_command("/test-diagnose","direct","steam-downloads"),
                                                              stdout=sp.PIPE, text=True))
                        wait(held.exists, 7)
                    release.touch()
                    output=json.loads(process.communicate(timeout=10)[0])
                    assert process.returncode==0 and output["state"]=="error", output
                assert not events("API-DNS lab") and not events("API-TCP lab")
                assert not events("443 vpn") and len(events("443 "))==old443
                assert not HINT.exists()
                assert not nw.counters()["direct_api"]
                print("PASS tunnel removed mid-directory, no direct API request, no fallback to examples, no stale choice", flush=True)
            finally:
                release.touch()
                moved.rename(content)
        finally:
            service("stop","novpn-apps@1000.service","novpn-apps@1000.socket")
            apps("disarm")


if __name__ == "__main__":
    serve(sys.argv[1])

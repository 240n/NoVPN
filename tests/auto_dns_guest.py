"""Route changes in a disposable VM with a private DNS server inside a fake TUN."""
from pathlib import Path
import json
import os
import select
import socket
import struct
import sys
import time

if not (__debug__ and os.getuid() == 0 and Path("/novpn-lab").is_file()
        and "novpn.lab=1" in Path("/proc/cmdline").read_text().split()
        and Path("/happ-case").read_text() in ("auto", "auto-cpu")):
    raise SystemExit("Run in the offline DNS test guest only")

V6 = "2001:db8:61::1"
REMOTE = "93.184.216.35"
EXTRA = "9.9.9.9"


def response(q):
    i = 12
    while q[i]:
        i += q[i] + 1
    end = i + 5
    labels = []
    j = 12
    while j < i:
        labels.append(q[j + 1:j + 1 + q[j]])
        j += 1 + q[j]
    kind = struct.unpack("!H", q[i + 1:i + 3])[0]
    if not Path("/run/benchmark").exists():
        with open("/run/seen-auto-vpn", "ab") as out:
            out.write(b".".join(labels).lower() + b"\n")
    ip = socket.inet_pton(socket.AF_INET6, "2001:4860::2") if kind == 28 else socket.inet_aton(REMOTE)
    return (q[:2] + bytes.fromhex("81800001000100000000") + q[12:end] + b"\xc0\x0c" +
            struct.pack("!HHIH", kind, 1, 0, len(ip)) + ip)


def take(s, size):
    data = b""
    while len(data) < size:
        part = s.recv(size - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def vpn_resolver():
    # Entirely within the guest VPN namespace. Never bind a host port.
    assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    servers = []
    for family, addr in [(socket.AF_INET, "1.1.1.1"), (socket.AF_INET, "1.0.0.1"),
                         (socket.AF_INET6, V6)]:
        for proto in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(family, proto)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((addr, 53))
            if proto == socket.SOCK_STREAM:
                s.listen()
            servers.append(s)
    Path("/run/auto-ready").touch()
    clients = set()
    while True:
        for s in select.select(servers + list(clients), [], [])[0]:
            try:
                if s.type == socket.SOCK_DGRAM:
                    q, peer = s.recvfrom(4096)
                    if Path("/run/auto-stall").exists():
                        Path("/run/auto-stalled").touch()
                    else:
                        s.sendto(response(q), peer)
                elif s in clients:
                    q = take(s, int.from_bytes(take(s, 2), "big"))
                    if not Path("/run/auto-stall").exists():
                        answer = response(q)
                        s.sendall(len(answer).to_bytes(2, "big") + answer)
                else:
                    c = s.accept()[0]
                    c.settimeout(1)
                    clients.add(c)
            except (OSError, EOFError):
                if s in clients:
                    clients.remove(s)
                    s.close()


def assert_reset(h, stream, name, event):
    started = time.monotonic()
    try:
        got = h.send(stream, name)
    except ConnectionResetError:
        print("AUTO old TCP after", event, "reset in",
              round((time.monotonic() - started) * 1000, 3), "ms", flush=True)
    else:
        raise AssertionError(("stale TCP got a reply", event, got))
    assert name not in h.seen("lab") + h.seen("auto-vpn")


def verify(h, ip, ctl, wait, spawn, up, swap, restart, user):
    assert "NOVPN_ADAPTER_DNS_TLS=1\n" in h.CONF.read_text()
    assert "NOVPN_HAPP_DNS=0\n" in h.CONF.read_text()
    assert "novpn-happ-dot-v1" not in Path("/run/novpn/dns.conf").read_text()
    assert not Path("/run/novpn/dns-tunnels").exists()
    assert "happ_fence" not in h.cmd("nft-real", "list", "table", "inet", "novpn_dot")
    # The tunnel resolver has its own policy. DNS to it is expected and
    # counted. Do not mask an accidental ordinary packet on the test WAN.
    h.cmd("nft-real", "-f", "-", stdin="""table inet observer {
 chain tally {
 type filter hook postrouting priority srcnat + 45; policy accept;
 oifname "labWan" meta l4proto {udp,tcp} th dport 53 counter drop comment "clear"
 oifname "labWan" tcp dport 853 meta mark 0x2024 counter return comment "direct"
 oifname "happ-xray" meta l4proto {udp,tcp} th dport 53 counter return comment "owned"
 oifname "happ-xray" tcp dport 853 counter drop comment "vpn"
 tcp dport 853 counter drop comment "wrong"
 }
}""")
    ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", "labWan", "nodad")
    ip("-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", "labWan", "metric", "1400")
    ip("-n", "vpn", "-6", "addr", "add", V6 + "/128", "dev", "lo", "nodad")
    ip("route", "add", EXTRA + "/32", "via", "192.0.2.1", "dev", "labWan")
    spawn("ip", "netns", "exec", "lab", *h.ME, "server", "lab")
    spawn("ip", "netns", "exec", "vpn", h.PY, "-IBu", "/auto_dns_guest.py", "server")
    wait(lambda: Path("/run/auto-ready").exists() and Path("/run/tls-lab").exists())
    h.closed("untrusted.auto.test")
    assert h.counts()["direct"] > 0 and not h.seen("lab")
    print("PASS automatic production resolver rejected test CA", flush=True)
    swap("/test-diagnose")
    restart("ok")

    def activate():
        proc = up()
        ip("-n", "vpn", "route", "replace", h.WAN + "/32", "dev", "remote")
        ip("-n", "vpn", "-6", "route", "replace", "2001:db8:61::2/128", "dev", "remote")
        ip("-n", "vpn", "-6", "route", "replace", "2001:db8:1::2/128", "dev", "remote")
        return proc

    def pid():
        return h.cmd("systemctl", "show", h.DNS, "--value", "-p", "MainPID")

    original = pid()
    assert int(original) > 0
    for tcp in (False, True):
        for addr in [h.H1, V6]:
            assert h.ask("offline.auto.test", tcp=tcp, target=addr) == h.DIRECT
    assert h.counts()["owned"] == 0
    print("PASS automatic cold boot, encrypted IPv4 + IPv6, UDP + TCP", flush=True)
    if h.CASE == "auto-cpu":
        benchmark(h, activate, wait)
        assert pid() == original
        print("PASS no plain DNS on physical link", h.no_plain(), flush=True)
        print("PASS automatic DNS", h.CASE, flush=True)
        return
    with h.opened(limit=1) as old, h.opened(limit=1, tcp=True) as stream:
        assert h.send(old, "old.auto.test") == h.DIRECT
        assert h.send(stream, "stream.auto.test") == h.DIRECT
        proc = activate()
        for tcp in (False, True):
            for addr in [h.H1, V6]:
                try:
                    assert h.ask("tunnel.auto.test", tcp=tcp, target=addr, limit=1.5) == REMOTE
                except Exception:
                    print("AUTO failed on", tcp, addr, h.counts(), h.cmd("ip", "route", "get", addr),
                          Path("/run/seen-auto-vpn").exists(), flush=True)
                    raise
                assert h.ask("vk.ru", tcp=tcp, target=addr) == REMOTE
            assert h.ask("direct.auto.test", tcp=tcp, target=EXTRA) == h.DIRECT
            assert h.ask("marked.auto.test", tcp=tcp, mark=h.MARK) == h.DIRECT
        assert h.counts()["owned"] >= 8
        print("PASS tunnel owns its DNS, dormant split list, marked and unmarked direct TLS", h.no_plain(), flush=True)
        old_name = "old-after-vpn.auto.test"
        try:
            got = h.send(old, old_name)
        except (OSError, EOFError):
            got = "rejected"
        print("AUTO old socket after VPN up", got, flush=True)
        assert old_name not in h.seen("lab"), "stale DNS mapping reused the physical uplink"
        assert got == REMOTE
        assert_reset(h, stream, "stale-stream.auto.test", "VPN up")
        assert h.ask("vpn-after.auto.test", tcp=True) == REMOTE
        h.remove_tunnel(proc, wait)
        assert h.send(old, "direct-again.auto.test") == h.DIRECT
    print("PASS reused UDP changed paths twice, stale TCP blocked", flush=True)
    with h.opened(limit=1) as reusable, h.opened(limit=1, target=V6) as reuse6:
        for i in range(10):
            assert h.send(reusable, f"before{i}.auto.test") == h.DIRECT
            assert h.send(reuse6, f"before6-{i}.auto.test") == h.DIRECT
            proc = activate()
            assert h.send(reusable, f"inside{i}.auto.test") == REMOTE
            assert h.send(reuse6, f"inside6-{i}.auto.test") == REMOTE
            assert h.ask(f"forced{i}.auto.test", target=EXTRA) == h.DIRECT
            h.remove_tunnel(proc, wait)
            assert h.send(reusable, f"after{i}.auto.test") == h.DIRECT
            assert h.send(reuse6, f"after6-{i}.auto.test") == h.DIRECT
    for i in range(10):
        assert f"inside{i}.auto.test" not in h.seen("lab")
        assert f"inside6-{i}.auto.test" not in h.seen("lab")
        assert f"after{i}.auto.test" not in h.seen("auto-vpn")
        assert f"after6-{i}.auto.test" not in h.seen("auto-vpn")
    proc = activate()
    print("PASS 10 rapid cycles, first query each way, same IPv4 and IPv6 sockets", flush=True)
    # Stays connected to the same tunnel. Change only the selected route
    # for the DNS IP, while retaining the original source address.
    with h.opened(limit=1) as tunnel_first, h.opened(tcp=True, limit=1) as prior:
        assert h.send(tunnel_first, "native-first.auto.test") == REMOTE
        assert h.send(prior, "persist.auto.test") == REMOTE
        assert h.send(prior, "persist-again.auto.test") == REMOTE
        ip("route", "add", h.H1 + "/32", "via", "192.0.2.1", "dev", "labWan")
        assert h.send(tunnel_first, "native-return.auto.test") == h.DIRECT
        assert_reset(h, prior, "stale-native.auto.test", "return to adapter")
        assert h.ask("tcp-retry.auto.test", tcp=True) == h.DIRECT
        ip("route", "del", h.H1 + "/32", "dev", "labWan")
        assert h.send(tunnel_first, "native-back.auto.test") == REMOTE
    print("PASS VPN to direct to VPN while interface stays up", flush=True)
    h.cmd("nft-real", "-f", "-", stdin="""table ip vpn_owner {
 chain client_dns {
 type nat hook output priority dstnat - 12; policy accept;
 oifname "happ-xray" ip daddr 1.1.1.1 udp dport 53 counter dnat to 1.0.0.1:53
 }
}""")
    assert h.ask("vpn-policy.auto.test") == REMOTE
    assert "vpn-policy.auto.test" not in h.seen("lab")
    assert "packets 1 " in h.cmd("nft-real", "list", "table", "ip", "vpn_owner")
    h.cmd("nft-real", "delete", "table", "ip", "vpn_owner")
    print("PASS independent VPN DNS redirect still applied", flush=True)
    Path("/run/auto-stall").touch()
    for tcp in (False, True):
        h.closed("stalled.auto.test", tcp=tcp, limit=.45)
        assert h.ask("working.auto.test", target=EXTRA, tcp=tcp) == h.DIRECT
    assert Path("/run/auto-stalled").exists()
    Path("/run/auto-stall").unlink()
    assert "stalled.auto.test" not in h.seen("lab")
    assert h.ask("recovered.auto.test") == REMOTE
    print("PASS stalled VPN DNS never rerouted to direct, automatic recovery", flush=True)
    h.setup_resolved(spawn, wait)
    h.cmd("resolvectl", "dns", h.DEV, h.H1)
    h.cmd("resolvectl", "domain", h.DEV, "~.")
    h.cmd("resolvectl", "dns", "labWan", EXTRA)
    h.cmd("resolvectl", "domain", "labWan", "~physical.auto.test")

    def resolved(name, addr):
        out = h.cmd("resolvectl", "query", "--cache=no", "--type=A", name)
        assert addr in out, out

    resolved("ordinary.auto.test", REMOTE)
    resolved("check.physical.auto.test", h.DIRECT)
    assert "ordinary.auto.test" not in h.seen("lab") and "vk.ru" not in h.seen("lab")
    assert "check.physical.auto.test" not in h.seen("auto-vpn")
    assert "check.physical.auto.test" in h.seen("lab")
    assert "ordinary.auto.test" in h.seen("auto-vpn")
    assert pid() == original
    h.remove_tunnel(proc, wait)
    h.cmd("resolvectl", "domain", "labWan", "~.")
    resolved("after-resolved.auto.test", h.DIRECT)
    assert "after-resolved.auto.test" in h.seen("lab")
    assert h.ask("offline-again.auto.test") == h.DIRECT
    assert pid() == original
    print("PASS systemd-resolved on both links, then offline, same worker", flush=True)
    proc = activate()
    h.cmd("resolvectl", "domain", "labWan", "~physical.auto.test")
    h.cmd("resolvectl", "dns", h.DEV, h.H1)
    h.cmd("resolvectl", "domain", h.DEV, "~.")
    resolved("before-trackers.auto.test", REMOTE)
    h.clients(user)
    resolved("after-trackers.auto.test", REMOTE)
    faults(h, wait, ctl, pid)
    switch(h)
    h.remove_tunnel(proc, wait)
    assert h.ask("final.auto.test") == h.DIRECT
    assert h.no_plain()["vpn"] == 0
    print("PASS no plain DNS on physical link", h.no_plain(), flush=True)
    print("PASS automatic DNS", h.CASE, flush=True)


def switch(h):
    # The guest split resolver uses only direct DNS for this suffix. There
    # is intentionally no DoT server inside the guest tunnel.
    h.set_rules("vk.ru")
    with h.opened(limit=1) as split:
        assert h.send(split, "split.vk.ru") == h.DIRECT
        h.set_rules("vk.ru", False)
        assert not Path("/run/novpn/dns-tunnels").exists()
        assert "direct vk.ru" not in Path("/run/novpn/dns.conf").read_text()
        assert "vk.ru" in h.CONF.read_text()
        try:
            assert h.send(split, "dormant.vk.ru") == REMOTE
        except (OSError, EOFError):
            pass
        assert h.ask("fresh.vk.ru") == REMOTE
        assert not {"dormant.vk.ru", "fresh.vk.ru"}.intersection(h.seen("lab"))
    print("PASS domain split to automatic, saved list dormant, old split socket fenced", flush=True)
    # Use the exact master-switch path. Do not send an unencrypted DNS
    # question to the test WAN even while protection is deliberately off.
    toggle = [*h.BASE, "--dns-tls", "0", "--adapter-dns-tls"]
    h.cmd(*toggle, "0")
    tables = h.cmd("nft-real", "list", "tables")
    assert "table inet novpn_dns" not in tables and "table inet novpn_dot" not in tables
    listeners = h.cmd("ss", "-Hlnut")
    assert "127.0.0.58:535" not in listeners and "[::1]:535" not in listeners
    assert "vk.ru" in h.CONF.read_text()
    assert h.ask("off.vk.ru") == REMOTE
    h.cmd(*toggle, "1")
    assert "NOVPN_HAPP_DNS=0\n" in h.CONF.read_text()
    assert "vk.ru" in h.CONF.read_text()
    assert h.ask("on.vk.ru") == REMOTE
    assert h.ask("on-direct.auto.test", target=EXTRA) == h.DIRECT
    print("PASS off removes private listeners and tables, on restores automatic only", flush=True)


def benchmark(h, activate, wait):
    # Service cgroups give independent cumulative user + kernel CPU times.
    # The unmetered guest DNS fixtures and traffic generator are not NoVPN.
    watcher = "novpn-network.service"
    Path("/run/benchmark").touch()

    def sample(path, phase, run, count=0):
        online = path == "online"
        with h.opened(limit=1) as s, h.opened(target=EXTRA, limit=1) as direct:
            if not count:
                Path("/run/idle-window").touch()
            before = h.no_plain()
            u, w = h.usage(h.DNS), h.usage(watcher)
            latency = []
            start = time.monotonic()
            if count:
                for i in range(count):
                    time.sleep(max(0, start + i / 20 - time.monotonic()))
                    vpn = online and (phase == "vpn" or i % 2 == 0)
                    sent = time.monotonic_ns()
                    assert h.send(s if vpn else direct, f"q{run}-{i}.auto.test") == (
                        REMOTE if vpn else h.DIRECT)
                    latency.append((time.monotonic_ns()-sent)//1000)
                time.sleep(max(0, start + count / 20 - time.monotonic()))
            else:
                time.sleep(12)
            seconds = time.monotonic() - start
            dns_us, net_us = h.usage(h.DNS) - u, h.usage(watcher) - w
            after = h.no_plain()
            assert dns_us >= 0 and net_us >= 0 and after["vpn"] == 0
            if not count:
                Path("/run/idle-window").unlink()
                assert not Path("/run/idle-query").exists() and after["owned"] == before["owned"]
            if phase == "vpn":
                assert after["owned"] - before["owned"] == count and dns_us < 25000
            elif count:
                assert after["owned"] - before["owned"] == (count // 2 if online else 0)
                assert after["direct"] > before["direct"]
            latency.sort()
            print("AUTO-CPU", json.dumps(dict(path=path, activity=phase, run=run,
                  p50_us=latency[count//2] if count else None,
                  p95_us=latency[(95*count-1)//100] if count else None,
                  seconds=round(seconds, 6), requests=count, worker_us=dns_us, watcher_us=net_us,
                  one_core_pct=round((dns_us + net_us) / (seconds * 1e4), 5))), flush=True)

    for path in ("online", "offline"):
        if path == "online":
            proc = activate()
            assert h.ask("ready.auto.test") == REMOTE
        else:
            h.remove_tunnel(proc, wait)
            assert h.ask("ready.auto.test") == h.DIRECT
        assert h.ask("ready.auto.test", target=EXTRA) == h.DIRECT
        time.sleep(3)
        sample(path, "idle", 1)
        for n in range(1, 4):
            if path == "online":
                sample(path, "vpn", n, 100)
            sample(path, "mixed" if path == "online" else "direct", n, 120)
    print("PASS idle without queries and 1020 timed lookups at 20/s", flush=True)
    # Same offline link and pacing. Force a live fallback and warm the
    # fourth resolver first. The clock runs well inside the recovery hold.
    h.set_mode("only-fourth")
    assert h.ask("warm-fourth.test", target=EXTRA, limit=3.5) == h.DIRECT
    trace = Path("/run/attempts-lab")
    assert trace.read_text().splitlines()[-1] == "only-fourth " + h.H4
    attempts = trace.read_bytes()
    sample("offline", "idle-reserve", 1)
    for n in range(1, 4):
        sample("offline", "reserve", n, 120)
    assert trace.read_bytes() == attempts
    print("PASS fourth resolver idle, 360 measured lookups, no extra attempts", flush=True)


def faults(h, wait, ctl, pid):
    watcher = "novpn-network.service"
    ctl("stop", watcher)

    def isolated_failure():
        for tcp in (False, True):
            assert h.ask("intact.auto.test", tcp=tcp) == REMOTE
            h.closed("broken.auto.test", tcp=tcp, target=EXTRA, limit=.7)
            h.closed("broken.auto.test", tcp=tcp, mark=h.MARK, limit=.7)
        assert "broken.auto.test" not in h.seen("auto-vpn")
        assert "intact.auto.test" not in h.seen("lab")
        assert h.no_plain()["vpn"] == 0

    def healthy():
        try:
            return (h.ask("vpn-health.auto.test", limit=.6) == REMOTE and
                    h.ask("health.auto.test", target=EXTRA, limit=.6) == h.DIRECT)
        except (OSError, EOFError):
            return False

    initial = pid()
    failures = Path("/run/auto-unavailable")
    failures.touch()
    for single in ("only-first", "only-second", "only-first"):
        before = failures.stat().st_size
        h.set_mode(single)
        retired = Path("/run/closed-" + single)
        for i in range(8):
            label = f"{single}-{i}.auto.test"
            assert h.ask(label, target=EXTRA, tcp=bool(i % 2), limit=2) == h.DIRECT
            assert label in h.seen("lab") and label not in h.seen("auto-vpn")
            assert h.ask(f"vpn-{label}", limit=1) == REMOTE
        assert retired.stat().st_size >= 8 and pid() == initial
        missed = failures.stat().st_size - before
        print("AUTO-POOL", single, "queries", 8, "unavailable", missed, flush=True)
        assert missed <= 1, (single, missed)
    # After one request has established a working backup, parallel
    # workers should know to use it too, even with no reusable session.
    h.set_mode("only-second")
    assert h.ask("warm.auto.test", target=EXTRA, limit=2) == h.DIRECT
    before = failures.stat().st_size
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=6) as pool:
        burst = [pool.submit(h.ask, f"burst-{i}.auto.test", target=EXTRA, limit=2) for i in range(6)]
        assert all(job.result() == h.DIRECT for job in burst)
    misses = failures.stat().st_size - before
    print("AUTO-BURST queries 6 unavailable", misses, flush=True)
    assert misses == 0, misses
    before = failures.stat().st_size
    assert h.ask("absent.auto.test", target=EXTRA, limit=2) == "rcode3"
    assert failures.stat().st_size == before
    assert h.seen("lab").count("absent.auto.test")==1
    assert h.ask("return.auto.test", limit=1) == REMOTE
    assert "absent.auto.test" not in h.seen("auto-vpn")
    print("PASS existing negative DNS answer preserved, no extra connection", flush=True)
    assert h.no_plain()["vpn"] == 0
    print("PASS 24 direct answers after TLS expiry with only one server, recovery in both directions, VPN DNS intact", flush=True)
    attempts = Path("/run/attempts-lab")
    assert not any(row.split()[-1] in (h.H3,h.H4) for row in attempts.read_text().splitlines())
    print("PASS filtered DNS not contacted when an ordinary server works",flush=True)
    for mode in ("only-third","only-fourth","only-first"):
        h.set_mode(mode)
        before=failures.stat().st_size
        for i in range(8):
            label=f"{mode}-{i}.pool.test"
            assert h.ask(label,target=EXTRA,tcp=bool(i%2),limit=3.5)==h.DIRECT
            assert label in h.seen("lab") and label not in h.seen("auto-vpn")
            assert h.ask(f"vpn-{label}",limit=1)==REMOTE
        misses=failures.stat().st_size-before
        print("AUTO-SECURITY",mode,"answers",8,"unavailable",misses,flush=True)
        assert misses<=2 and pid()==initial,(mode,misses)
        if mode == "only-fourth":
            before = failures.stat().st_size
            with ThreadPoolExecutor(max_workers=6) as pool:
                jobs = [pool.submit(h.ask, f"burst-filter-{i}.auto.test", target=EXTRA, limit=2)
                        for i in range(6)]
                assert all(job.result() == h.DIRECT for job in jobs)
            assert failures.stat().st_size == before
            print("PASS six workers reuse fourth preference without probing failed peers", flush=True)
    assert h.no_plain()["vpn"]==0
    h.set_mode("wrong-security")
    assert h.ask("wrong-cert.auto.test",target=EXTRA,limit=3.5)=="rcode2"
    assert "wrong-cert.auto.test" not in h.seen("lab")
    h.set_mode("silent-three")
    start=time.monotonic()
    assert h.ask("last-only.auto.test",target=EXTRA,limit=3.5)==h.DIRECT
    took=time.monotonic()-start
    tried=[r.split()[1] for r in attempts.read_text().splitlines() if r.startswith("silent-three ")]
    assert tried==list(h.DOT_SERVERS) and took<3.25,(tried,took)
    print("PASS three silent servers, fourth answered inside original budget, ms",round(took*1000),flush=True)
    h.set_mode("filtered-answer")
    assert h.ask("blocked.auto.test",target=EXTRA,tcp=True)=="0.0.0.0"
    assert h.seen("lab").count("blocked.auto.test")==1
    assert "blocked.auto.test" not in h.seen("auto-vpn")
    print("PASS valid filtered response returned once without any alternative lookup",flush=True)
    # The normal pair recovers while the fourth resolver keeps answering
    # on the very same connection. No active health probes are needed.
    h.set_mode("recovery")
    answers = Path("/run/answered-by")
    assert h.ask("recovery-1.auto.test", target=EXTRA) == h.DIRECT
    assert answers.read_text().splitlines() == [h.H4]
    Path("/run/ordinary-up").touch()
    assert h.ask("recovery-2.auto.test", target=EXTRA) == h.DIRECT
    assert answers.read_text().splitlines() == [h.H4, h.H4]
    attempts_before = attempts.read_bytes()
    time.sleep(60.25)
    assert attempts.read_bytes() == attempts_before and pid() == initial
    assert h.ask("recovery-3.auto.test", target=EXTRA) == h.DIRECT
    assert answers.read_text().splitlines()[-1] in (h.H1, h.H2)
    assert len(answers.read_text().splitlines()) == 3
    assert h.ask("vpn-recovery.auto.test", limit=1) == REMOTE
    print("PASS no background probes for 60s, live filtered connection retired for ordinary DNS on next query", flush=True)
    h.set_mode("drop-lab")
    isolated_failure()
    h.set_mode("ok")
    wait(healthy)
    print("PASS four direct TLS servers down, no plaintext fallback, VPN DNS intact",flush=True)
    h.cmd("nft-real", "delete", "table", "inet", "novpn_dns")
    isolated_failure()
    h.cmd(h.CORE, "network", "force")
    wait(healthy)
    ctl("stop", h.DNS)
    isolated_failure()
    ctl("start", h.DNS)
    ctl("start", watcher)
    wait(healthy)
    print("PASS missing redirects and stopped worker, VPN DNS intact", flush=True)
    for table, chain, rule in (("novpn_dot", "auto_fence", "jump auto_target"),
                               ("novpn_dot", "auto_target", "goto stale_dns"),
                               ("novpn_dot", "stale_dns", "reject with tcp reset"),
                               ("novpn_dns", "auto_udp", "ct zone set")):
        h.cmd("nft-real", "flush", "chain", "inet", table, chain)
        wait(lambda: rule in h.cmd("nft-real", "list", "chain", "inet", table, chain))
        wait(healthy)
    print("PASS watchdog restored all four automatic chains", flush=True)
    old_pid = pid()
    assert int(old_pid) > 1
    h.cmd("systemctl", "kill", "--signal=SIGKILL", h.DNS)
    assert h.ask("during-restart.auto.test", limit=1) == REMOTE
    wait(lambda: int(pid()) > 1 and pid() != old_pid and healthy(), 20)
    assert "during-restart.auto.test" not in h.seen("lab")
    print("PASS automatic restart after SIGKILL, VPN DNS kept working", flush=True)


if __name__ == "__main__" and sys.argv[1:] == ["server"]:
    vpn_resolver()

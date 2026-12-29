"""Two real Linux TUN endpoints in separate namespaces, only in the offline VM.

No VPN software or keys. This wires packets between two guest-only tun fds.
The production tunnel check must accept the live device, never its name.
"""
from contextlib import contextmanager, ExitStack
from pathlib import Path
import fcntl
import json
import os
import select
import socket
import struct
import subprocess as sp
import sys

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
DEVICE = "nvTest42"
PEER = "nvPeer"
READY = Path("/tmp/real-tun")
PY = "/usr/bin/python3"
STEAM = "/usr/bin/steam"
JOY = "/usr/local/lib/novpn/joy-boy"
VIA = "/usr/local/bin/viavpn"
TUNSETIFF = 0x400454CA
IFF_TUN_NO_PI = 0x0001 | 0x1000


def relay():
    def endpoint(name):
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN_NO_PI))
        return fd

    link = endpoint(DEVICE)
    os.setns(os.open("/run/netns/vpn", os.O_RDONLY), os.CLONE_NEWNET)
    other = endpoint(PEER)
    READY.touch()
    while True:
        for fd in select.select([link, other], [], [])[0]:
            data = os.read(fd, 65536)
            if data and data[0] >> 4 == 4:
                assert os.write(other if fd == link else link, data) == len(data)


@contextmanager
def worker(*args):
    with sp.Popen(args) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=4)


@contextmanager
def tunnel(ip, wait):
    READY.unlink(missing_ok=True)
    with worker(PY, "-I", __file__) as child:
        wait(lambda: READY.exists() or child.poll() is not None, 4)
        assert READY.exists() and child.poll() is None
        ip("addr", "add", "203.0.113.2/24", "dev", DEVICE)
        ip("-n", "vpn", "addr", "add", "203.0.113.1/24", "dev", PEER)
        ip("-n", "vpn", "link", "set", PEER, "up")
        ip("link", "set", DEVICE, "up")
        for addr in ("128.0.0.0/1", "1.1.1.1/32", "1.0.0.1/32"):
            ip("route", "add", addr, "dev", DEVICE)
        link = Path("/sys/class/net") / DEVICE
        assert (link / "tun_flags").is_file() and not (link / "device").exists()
        assert (link / "carrier").read_text().strip() == "1"
        yield socket.if_nametoindex(DEVICE)
        assert child.poll() is None
    wait(lambda: not (Path("/sys/class/net") / DEVICE).exists(), 5)


def verify(user, client, ip, wait, service, apps, game, cli):
    import apps_network as nw
    import route_guest

    state = lambda: json.loads(user(JOY, "steam-state"))["state"]
    ip("netns", "add", "vpn")
    ip("-n", "vpn", "link", "set", "lo", "up")
    for addr in (route_guest.DEST, "151.8.8.8", "1.1.1.1", "1.0.0.1"):
        ip("-n", "vpn", "addr", "add", addr + "/32", "dev", "lo")
    ip("-n", "lab", "addr", "add", "151.8.8.8/32", "dev", "lo")
    ns = ["ip", "netns", "exec", "vpn"]
    with ExitStack() as tasks:
        def spawn(*args):
            return tasks.enter_context(worker(*args))
        spawn(*ns, *route_guest.CHECK, "echo")
        wait(lambda: Path("/tmp/vpn-echo-up").exists())
        spawn(*ns, "dnsmasq", "--keep-in-foreground", "--no-hosts", "--no-resolv", "--conf-file=/dev/null",
              "--bind-interfaces", "--user=root", "--group=root", "--listen-address=1.1.1.1",
              "--pid-file=/run/dns-tun.pid", "--address=/steamcontent.com/store.steampowered.com/151.8.8.8",
              "--address=/#/203.0.113.53", "--local-ttl=10")
        wait(lambda: Path("/run/dns-tun.pid").exists())
        for net, label in (("lab", "wan"), ("vpn", "vpn")):
            spawn("ip", "netns", "exec", net, PY, "-I", cli, "server", label)
            wait(lambda: Path("/tmp/fixture-" + label).exists())
        nw.setup_counters()
        nw.nft("\n".join(f'add rule inet proof check oifname "{DEVICE}" {proto} dport 53 counter comment "actual_{proto}"'
                         for proto in ("tcp", "udp")) +
               f'\nadd rule inet proof check oifname "{DEVICE}" meta l4proto {{ udp,tcp }} th dport 6000 counter comment "actual_data"\n')
        apps("arm")
        try:
            service("start", "novpn-apps@1000.socket")
            assert json.loads(user(JOY, "preference", "0", "on"))["preferences"]["enabled"]
            assert state() == "waiting"
            # A dummy with the right name and routes must not trigger activation.
            ip("link", "add", DEVICE, "type", "dummy")
            ip("link", "set", DEVICE, "up")
            for dest in ("128.0.0.0/1", "1.1.1.1/32", "1.0.0.1/32"):
                ip("route", "add", dest, "dev", DEVICE)
            apps("restore")
            assert state() == "waiting" and not Path("/run/novpn/tunnel-1000").exists()
            ip("link", "del", DEVICE)
            print("PASS inactive profile refused a dummy with matching routes", flush=True)
            indices = []
            for iteration in range(2):
                with tunnel(ip, wait) as index:
                    indices.append(index)
                    wait(lambda: state() == "on", 10)
                    assert Path("/run/novpn/tunnel-1000").read_text().strip() == DEVICE
                    before = nw.counters()
                    client(STEAM, "network", "client")
                    client(STEAM, "content")
                    client(STEAM, "network", "via", prefix=(VIA,))
                    client(STEAM, "child", str(game), "auto")
                    row = nw.diff(before, "tun-traffic-" + str(iteration))
                    assert min(row["actual_udp"], row["actual_tcp"], row["actual_data"], row["wan_data"]) > 0
                    before = nw.counters()
                    user("/usr/bin/test-strict", "-I", "-c",
                         "import runpy; m=runpy.run_path('/usr/local/lib/novpn/apps_client.py'); "
                         "m['socket_check']('strict'); "
                         "[m['dns']('1.1.1.1', kind, m['D']) for kind in (1,2)]")
                    row = nw.diff(before, "tun-strict-" + str(iteration))
                    assert not any(v for k, v in row.items() if not k.startswith("wan_")), row
                    assert min(row["wan_data"], row["wan_tcp"], row["wan_udp"]) > 0
                wait(lambda: state() == "degraded", 10)
                # Prove an alternative public route works while Steam must stay blocked.
                ip("route", "add", route_guest.DEST + "/32", "via", "192.0.2.1", "dev", "labWan")
                user(PY, "-I", "-c", "import socket; s=socket.create_connection(('198.51.100.40',6000),2); "
                     "s.sendall(b'hello'); assert s.recv(64)==b'hello'")
                client(STEAM, "blocked", "client")
                ip("route", "del", route_guest.DEST + "/32", "dev", "labWan")
            assert indices[0] != indices[1]
            print("PASS real Linux TUN discovered, removed and recreated with another ifindex, no store fallback", flush=True)
            print("PASS Steam and ViaVPN over TUN, direct CDN, direct game UDP, direct strict TCP and UDP DNS", flush=True)
        finally:
            service("stop", "novpn-apps@1000.service", "novpn-apps@1000.socket")
            apps("disarm")


if __name__ == "__main__":
    relay()

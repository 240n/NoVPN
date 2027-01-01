"""Guest-only system test, executed by isolated_kernel.py."""

import json
import os
import runpy
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Run tests/isolated_kernel.py instead. Never run this script on a host.")

LIB = Path("/usr/local/lib/novpn")
PY = "/usr/bin/python3"
CG = Path("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service")
RUN = Path("/run/novpn")
STUB = Path("/run/systemd/resolve/stub-resolv.conf")
sys.path.insert(0, str(LIB))
RESOLV = "nameserver 1.1.1.1\nnameserver 1.0.0.1\noptions timeout:2 attempts:2\n"
CORE = str(LIB / "novpn-core")


def ip(*args):
    sp.run(["ip", *args], check=True)


def wait(done, timeout=14):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if done():
            return
        time.sleep(0.06)
    raise RuntimeError("guest test did not converge")


def read(path):
    try:
        return path.read_text()
    except OSError:
        return ""


def echo():
    servers = []
    for typ, port in [
        (socket.SOCK_DGRAM, 53),
        (socket.SOCK_STREAM, 53),
        (socket.SOCK_STREAM, 6000),
        (socket.SOCK_STREAM, 6969),
        (socket.SOCK_DGRAM, 6000),
    ]:
        s = socket.socket(socket.AF_INET, typ)
        s.bind(("1.1.1.1" if port == 53 else "198.51.100.40", port))
        if typ == socket.SOCK_STREAM:
            s.listen()
        servers.append(s)
    Path("/tmp/ready").touch()
    while True:
        for s in select.select(servers, [], [])[0]:
            stream = s.type == socket.SOCK_STREAM
            if stream:
                c, peer = s.accept()
                c.settimeout(4)
                data = c.recv(1024)
            else:
                data, peer = s.recvfrom(1024)
            if s.getsockname()[1] == 53:
                query = data[2:] if stream else data
                end = query.find(b"\0", 12) + 5
                reply = (
                    query[:2]
                    + bytes.fromhex("81800001000100000000")
                    + query[12:end]
                    + bytes.fromhex("c00c000100010000000a0004")
                    + socket.inet_aton("198.51.100.40")
                )
                if Path("/tmp/wan-fixture.log").is_file():
                    # Only fixed-purpose guest DNS test names, never host data.
                    labels=query[12:end-5]
                    with open("/tmp/wan-fixture.log","a") as sink:
                        print("tcp" if stream else "udp",labels[1:1+labels[0]].decode("ascii"),file=sink)
                if b"\x07tracker\x07example\x04test" in query:
                    Path("/tmp/asked").touch()
                if b"\x07desktop\x07example\x04test" in query:
                    Path("/tmp/desktop-asked").touch()
                if query[end - 4 : end - 2] != b"\x00\x01":
                    reply = query[:2] + bytes.fromhex("81800001000000000000") + query[12:end]
                if stream:
                    reply = struct.pack("!H", len(reply)) + reply
            elif s.getsockname()[1] == 6969:
                assert peer[0] == "192.0.2.2"
                if data.startswith(b"GET /desktop?"):
                    Path("/tmp/desktop-announced").touch()
                else:
                    assert data.startswith(b"GET /announce?")
                    Path("/tmp/announced").touch()
                body = b"d8:intervali600e5:peers0:e"
                reply = (
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + body
                )
            else:
                reply = data
            if stream:
                c.sendall(reply)
                if data == b"late-peer":
                    # The client socket must be gone before this FIN is sent.
                    wait(lambda: Path("/run/late-fin").exists(), 5)
                c.close()
            else:
                s.sendto(reply, peer)


def send(sock, addr, packet):
    sock.settimeout(3)
    sock.connect(addr)
    sock.sendall(packet)
    return sock.recv(2048)


def tracker():
    import libtorrent as lt

    # Empty peer list. Neither the VM nor the private tracker can reach the internet.
    session = lt.session(
        {
            "enable_dht": False,
            "enable_lsd": False,
            "enable_natpmp": False,
            "enable_upnp": False,
            "listen_interfaces": "0.0.0.0:39419",
            "alert_mask": lt.alert.category_t.tracker_notification | lt.alert.category_t.error_notification,
        }
    )
    config = lt.add_torrent_params()
    config.info_hashes = lt.info_hash_t(lt.sha1_hash(b"X" * 20))
    config.save_path = "/tmp"
    config.flags &= ~(lt.torrent_flags.paused | lt.torrent_flags.auto_managed)
    config.trackers = ["http://tracker.example.test:6969/announce"]
    handle = session.add_torrent(config)
    until = time.monotonic() + 13
    while time.monotonic() < until:
        session.wait_for_alert(300)
        for event in session.pop_alerts():
            if isinstance(event, lt.tracker_reply_alert):
                assert Path("/tmp/asked").is_file() and Path("/tmp/announced").is_file()
                print(
                    f"PASS libtorrent {lt.__version__}, tracker hostname resolved and announce answered",
                    flush=True,
                )
                session.remove_torrent(handle)
                return
            if isinstance(event, lt.tracker_error_alert):
                print("Tracker candidate", event.message(), flush=True)
    raise RuntimeError("no response from local test tracker")


def desktop_client():
    """Only in the disposable offline guest, using a fresh synthetic profile."""
    home = Path("/home/test")
    config = home / ".config/qBittorrent/qBittorrent.conf"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        "[BitTorrent]\nSession\\DHTEnabled=false\nSession\\LSDEnabled=false\n"
        "Session\\PeXEnabled=false\n[Network]\nPortForwardingEnabled=false\n"
        "[Application]\nCheckForUpdates=false\n"
    )
    # A private, artificial one-byte job with no peers. No external trackers.
    url = b"http://desktop.example.test:6969/desktop"
    torrent_file = home / "lab.torrent"
    torrent_file.write_bytes(
        b"d8:announce"
        + str(len(url)).encode()
        + b":"
        + url
        + b"4:infod6:lengthi1e4:name3:lab12:piece lengthi16384e6:pieces20:"
        + b"Z" * 20
        + b"7:privatei1eee"
    )
    runtime = home / "run"
    runtime.mkdir(mode=0o700)
    process = sp.Popen(
        [
            "/usr/bin/qbittorrent",
            "--no-splash",
            "--confirm-legal-notice",
            "--skip-dialog=true",
            "--add-stopped=false",
            "--save-path=/tmp",
            str(torrent_file),
        ],
        env=dict(os.environ, XDG_RUNTIME_DIR=str(runtime), QT_QPA_PLATFORM="offscreen", LANG="C.UTF-8"),
    )
    try:
        replied = Path("/tmp/desktop-announced")
        wait(lambda: replied.is_file() or process.poll() is not None, 25)
        assert replied.is_file() and Path("/tmp/desktop-asked").is_file(), process.returncode
        if Path("/with-app-rules").is_file():
            # A successful tracker reply alone says nothing about the
            # listening sockets that libtorrent opened on other interfaces.
            rows = sp.check_output(["ss", "-Hnlutp"], text=True, timeout=5).splitlines()
            local = [(p[0], p[4]) for line in rows if f"pid={process.pid}," in line
                     if len(p := line.split()) >= 5]
            assert {proto for proto, _ in local} == {"tcp", "udp"}, local
            assert all("%labWan:" in addr for _, addr in local), local
            print("PASS qBittorrent TCP and UDP listeners only on labWan", flush=True)
        print(
            "PASS qBittorrent native client resolved a private lab tracker and announced over labWan",
            flush=True,
        )
    except Exception:
        for p in home.rglob("*.log"):
            print(read(p)[-2400:], flush=True)
        raise
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=6)
            except sp.TimeoutExpired:
                process.kill()
                process.wait()


def test_meter():
    with socket.socket(socket.AF_UNIX) as meter:
        meter.settimeout(9)
        meter.connect("/run/novpn/traffic-1000.sock")
        with meter.makefile("rb") as stream:

            def snapshot():
                data = json.loads(stream.readline())
                assert data["iface"] == "labWan", data
                keys = [key for key in data["values"] if key.startswith("novpn-torrent-")]
                assert len(keys) == 1, data
                return data["values"][keys[0]]

            first = snapshot()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                assert send(sock, ("198.51.100.40", 6000), b"sample") == b"sample"
            last = snapshot()
            assert last["wan"] > first["wan"] and last["rx"] > first["rx"], (first, last)
            assert last["other"] == 0 and last["dev0_"] == 0
    print("PASS traffic socket named counters record only labWan TX and RX in torrent scope", flush=True)


def legacy_stub(upstream, answer, device):
    """Run inside --torrent. The real system stub must never see a request."""
    for family in (socket.AF_INET, socket.AF_INET6):
        if family == socket.AF_INET6 and not Path("/proc/sys/net/ipv6").exists():
            continue
        legacy_dns_sockets(family, upstream, answer, device)


def legacy_dns_sockets(family, upstream, answer, device):
    def endpoint(ip, port=53):
        return (ip, port) if family == socket.AF_INET else ("::ffff:" + ip, port, 0, 0)

    stub = endpoint("127.0.0.53")
    real = endpoint(upstream)
    query = bytes.fromhex("851e01000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"

    def verify(data, tcp=False):
        body = data[2:] if tcp else data
        assert body[:2] == query[:2] and body[2] & 0x80 and not body[3] & 15, body
        assert body.endswith(socket.inet_aton(answer)), body

    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as s:
            tcp = kind == socket.SOCK_STREAM
            packet = struct.pack("!H", len(query)) + query if tcp else query
            verify(send(s, stub, packet), tcp)
            assert s.getpeername() == stub
            assert s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 0x2024
            assert s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0") == device
    with socket.socket(family, socket.SOCK_DGRAM) as a, socket.socket(family, socket.SOCK_DGRAM) as b:
        for s in (a, b):
            s.settimeout(4)
        # Alternate destinations on one socket and keep a second socket
        # pointed at the real address. No alias may leak between them.
        for dest in (stub, real, stub):
            a.sendto(query, dest)
            b.sendto(query, real)
            for s, expected in ((b, real), (a, dest)):
                data, peer = s.recvfrom(4096)
                assert peer == expected, (peer, expected)
                verify(data)
        for s, peer, other in ((a, stub, real), (b, real, stub)):
            s.connect(peer)
            try:
                s.sendto(query, other)
            except PermissionError:
                pass
            else:
                # The IPv4 sender inside a dual-stack socket sees the same
                # wire address for an implicit send and an explicit upstream.
                assert family == socket.AF_INET6 and peer == stub and other == real
                data, seen = s.recvfrom(4096)
                assert seen == peer, seen
                verify(data)
            assert s.getpeername() == peer
            s.send(query)
            data, seen = s.recvfrom(4096)
            assert seen == peer, seen
            verify(data)
    for peer in (endpoint("127.0.0.54"), endpoint("127.0.0.1"), endpoint("127.0.0.53", 5353)):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as s:
                s.settimeout(0.5)
                try:
                    if kind == socket.SOCK_DGRAM:
                        s.sendto(query, peer)
                    else:
                        s.connect(peer)
                except PermissionError:
                    continue
                raise AssertionError(("unexpected loopback destination", peer, kind))
    print("PASS --torrent stub TCP, UDP, recvfrom, peer identity and socket reuse", family.name, flush=True)


def client():
    assert os.getuid() == 1000
    assert Path("/etc/resolv.conf").read_text() == RESOLV
    assert not Path("/run/systemd/resolve/io.systemd.Resolve").exists()
    assert "ALL_PROXY" not in os.environ
    if Path("/has-systemd").exists():
        test_meter()
    assert socket.gethostbyname("seed.example.test") == "198.51.100.40"
    legacy_stub("1.1.1.1", "198.51.100.40", b"labWan")
    for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, typ) as s:
            assert send(s, ("198.51.100.40", 6000), b"demo-packet") == b"demo-packet"
        with socket.socket(socket.AF_INET, typ) as s:
            query = bytes.fromhex("151501000001000000000000") + b"\x07tracker\x04test\x00\x00\x01\x00\x01"
            reply = send(
                s,
                ("1.1.1.1", 53),
                struct.pack("!H", len(query)) + query if typ == socket.SOCK_STREAM else query,
            )
            assert reply.endswith(socket.inet_aton("198.51.100.40"))
    print("PASS torrent DNS via getaddrinfo, UDP and TCP and both data transports", flush=True)
    if Path("/usr/bin/qbittorrent").exists():
        sp.run(
            ["/usr/bin/qbittorrent", "--version"],
            env=dict(os.environ, QT_QPA_PLATFORM="offscreen"),
            check=True,
            timeout=12,
        )
        desktop_client()
    if Path("/has-libtorrent").exists():
        tracker()
    if Path("/has-systemd").exists():
        # A VPN may attempt to transparently redirect a public DNS address
        # to its own resolver on loopback. Only the secondary test IP is
        # redirected here. The other end must never see a DNS packet.
        for typ in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET, typ) as sock:
                sock.settimeout(0.5)
                try:
                    sock.connect(("1.0.0.1", 53))
                    sock.sendall(
                        struct.pack("!H", len(query)) + query if typ == socket.SOCK_STREAM else query
                    )
                    sock.recv(2048)
                except OSError:
                    continue
                raise AssertionError("a redirected DNS request received an answer")
    persistent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    persistent.connect(("198.51.100.40", 6000))
    Path("/tmp/disconnect").touch()
    if Path("/has-systemd").exists():
        wait(lambda: Path("/tmp/route-lost").exists())
        # A concurrent route failure must never send either DNS transport
        # or torrent data to the VPN, even if a physical NIC is still up.
        for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            dns_data = struct.pack("!H", len(query)) + query if typ == socket.SOCK_STREAM else query
            for addr, data in [
                (("198.51.100.40", 6000), b"testing"),
                (("1.1.1.1", 53), dns_data),
                (("127.0.0.53", 53), dns_data),
            ]:
                with socket.socket(socket.AF_INET, typ) as so:
                    assert (
                        so.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\x00")
                        == b"labWan"
                    )
                    so.settimeout(0.5)
                    try:
                        so.connect(addr)
                        so.sendall(data)
                        answer = so.recv(2048)
                    except OSError:
                        continue
                    assert (
                        answer == data
                        if addr[1] == 6000
                        else answer.endswith(socket.inet_aton("198.51.100.40"))
                    )
        Path("/tmp/route-checked").touch()
    wait(lambda: Path("/tmp/disconnected").exists())
    for s, target in [
        (persistent, None),
        (socket.socket(socket.AF_INET, socket.SOCK_DGRAM), ("1.1.1.1", 53)),
        (socket.socket(socket.AF_INET, socket.SOCK_DGRAM), ("127.0.0.53", 53)),
        (socket.socket(socket.AF_INET, socket.SOCK_STREAM), ("127.0.0.53", 53)),
        (socket.socket(socket.AF_INET, socket.SOCK_STREAM), ("198.51.100.40", 6000)),
        (socket.socket(socket.AF_INET6, socket.SOCK_DGRAM), ("2001:db8::1", 6000)),
    ]:
        with s:
            s.settimeout(0.5)
            try:
                if target:
                    s.connect(target)
                s.send(b"never-vpn")
                s.recv(64)
            except OSError:
                continue
            raise AssertionError("a response after link loss")
    print("PASS existing and fresh sockets blocked on uplink loss", flush=True)


def move_to(group):
    def prepare():
        (group / "cgroup.procs").write_text(str(os.getpid()))
        os.setgroups([])
        os.setgid(1000)
        os.setuid(1000)

    return prepare


def start(child_group, commands, **env):
    child_group.mkdir(parents=True, exist_ok=True)
    return sp.Popen(
        commands,
        preexec_fn=move_to(child_group),
        env={"HOME": "/home/test", "PATH": "/usr/bin:/bin", **env},
    )


def check_game_socket(folder, expected):
    proof = start(
        folder,
        [
            PY,
            "-I",
            "-c",
            "import socket\n"
            "for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):\n"
            "  with socket.socket(socket.AF_INET,kind) as s:\n"
            f"    assert (s.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)&0xffffffff)=={expected}",
        ],
        SteamGameId="570",
        SteamAppId="570",
        NOVPN_ROUTE="direct",
    )
    assert proof.wait(timeout=10) == 0


def test_game(*, native=True):
    binary = LIB / "novpn-steam-rs"
    sp.run(
        ["nft", "-f", "-"],
        input="add table inet novpn\nadd chain inet novpn session\n",
        check=True,
        text=True,
    )
    folder = CG / "app.slice/new-vendor.scope"
    game = start(
        folder, ["/usr/bin/sleep", "80"], SteamGameId="570", SteamAppId="570", NOVPN_ROUTE="direct"
    )
    pause = Path("/run/pause-steam-commit")
    pause.touch()
    late = None
    # Interpose only in the disposable guest. All independent verification
    # uses the original helper directly, outside the observer's call log.
    helper = LIB / "novpn-bpf"
    original = LIB / "novpn-bpf-real"
    helper.rename(original)
    calls = RUN / "helper-calls"
    helper.write_text(
        "#!/usr/bin/bash\n"
        'echo "$1" >> /run/novpn/helper-calls\n'
        'exec /usr/local/lib/novpn/novpn-bpf-real "$@"\n'
    )
    helper.chmod(0o755)
    for path in (Path("/run/nft-audits"), Path("/run/commit-paused"), calls):
        path.unlink(missing_ok=True)
    env = dict(os.environ, LD_LIBRARY_PATH="/lab-api" if native else "/lab-noapi")
    watcher = sp.Popen([binary, "--service", "1000", "0x2024", "1", ""], env=env)
    detail = RUN / "steam-1000.tsv"
    try:
        wait(lambda: bool(read(Path("/run/commit-paused"))))
        assert read(Path("/run/commit-paused")).strip() == ("native" if native else "waiting")
        late = start(
            folder, ["/usr/bin/sleep", "80"], SteamGameId="570", SteamAppId="570", NOVPN_ROUTE="direct"
        )
        before = time.monotonic()
        pause.unlink()
        wait(lambda: "\tmarked\t2\t" in read(detail), 6)
        elapsed = time.monotonic() - before
        print(f"PASS late PID between nft and BPF checks, both marked after {elapsed:.3f}s", flush=True)
        pin = Path("/sys/fs/bpf/nvsteam") / f"u1000-cg{folder.stat().st_ino}"
        sp.run([original, "status", folder, pin], check=True)
        check_game_socket(folder, 0x2024)
        assert not calls.exists(), "unexpected Python fallback on first attach"
        late.terminate()
        late.wait(timeout=4)

        def rules():
            return sp.check_output(["nft-real", "list", "chain", "inet", "novpn", "steam1000"], text=True)

        assert "novpn-cg-" in rules()
        audits = Path("/run/nft-audits")
        wait(lambda: audits.exists())
        time.sleep(6.6)
        assert len(audits.read_text().splitlines()) == 1, "full nft lookup repeated for unchanged rules"
        sp.run(["nft", "flush", "chain", "inet", "novpn", "steam1000"], check=True)
        wait(lambda: "novpn-cg-" in rules(), 9)
        assert len(audits.read_text().splitlines()) == 2
        print("PASS generation cache, no redundant reads and automatic repair without reload")
        sp.run(["nft", "flush", "chain", "inet", "novpn", "steam1000"], check=True)
        (RUN / "nft.created").touch()
        wait(lambda: "novpn-cg-" in rules())

        def audit():
            count = len(audits.read_text().splitlines())
            watcher.send_signal(signal.SIGHUP)
            wait(lambda: len(audits.read_text().splitlines()) > count)

        audit()
        sp.run([original, "status", folder, pin], check=True)
        assert not calls.exists(), "ordinary attachment/status invoked Python"

        # Reproduce an interrupted setup: the pin is still present but
        # there is no attached program. An audit must detect it, the old
        # pin must be repaired and a fresh socket must be marked again.
        bpf = runpy.run_path(str(original))
        cgfd = bpf["open_cgroup"](folder)
        oldfd = bpf["obj_get"](str(pin))
        try:
            oldid = bpf["prog_id"](oldfd)
            bpf["detach"](cgfd, oldfd)
            assert oldid not in bpf["attached_ids"](cgfd) and pin.exists()
            audit()
            wait(lambda: bool(bpf["attached_ids"](cgfd)) and pin.exists())
            wait(lambda: len(bpf["attached_ids"](cgfd)) == 1)
            assert oldid not in bpf["attached_ids"](cgfd)
            assert not calls.exists(), "Python helper unexpectedly invoked for Rust recovery"
            sp.run([original, "status", folder, pin], check=True)
            check_game_socket(folder, 0x2024)
            print(
                "PASS native attach/status, orphaned pin detected and repaired without Python", flush=True
            )

            # Stop the observer with a populated group. Native detach must
            # target the precise program installed by the native repair.
            watcher.terminate()
            assert watcher.wait(timeout=10) == 0
            assert not bpf["attached_ids"](cgfd) and not pin.exists()
            assert not calls.exists(), "Python helper unexpectedly invoked for Rust recovery"
            assert "novpn-cg-" not in rules()
            check_game_socket(folder, 0)
            print("PASS native detach of repaired program, live TCP/UDP sockets unmarked", flush=True)
        finally:
            os.close(oldfd)
            os.close(cgfd)
        game.terminate()
        game.wait()
        print(
            "PASS Rust service, SO_MARK, live BPF attach, nft repair and cleanup",
            "libnftables" if native else "nft CLI",
        )
    finally:
        pause.unlink(missing_ok=True)
        if late and late.poll() is None:
            late.kill()
            late.wait()
        if game.poll() is None:
            game.kill()
            game.wait()
        watcher.terminate()
        assert watcher.wait(timeout=10) == 0
        original.replace(helper)


def test_library_lifecycle():
    """Uninstrumented service. Reuse a path with a fresh inode and a different DNS rule."""
    watcher = sp.Popen([LIB / "novpn-steam-rs", "--service", "1000", "0x2024", "1", ""])
    maps = Path("/proc") / str(watcher.pid) / "maps"
    detail = RUN / "steam-1000.tsv"
    folder = CG / "app.slice/vendor-next.service"

    def loaded():
        return "libnftables.so." in read(maps)

    def rules():
        return sp.check_output(["nft-real", "list", "table", "inet", "novpn"], text=True)

    try:
        wait(lambda: "v21" in read(detail))
        assert not loaded()
        previous = None
        for dns in ("system", "direct", "system"):
            game = start(
                folder,
                ["/usr/bin/sleep", "80"],
                SteamGameId="571",
                SteamAppId="571",
                NOVPN_ROUTE="direct",
                NOVPN_DNS=dns,
            )
            try:
                current = folder.stat().st_ino
                assert current != previous
                previous = current
                wait(lambda: "\tmarked\t" in read(detail))
                assert loaded()
                rule = f'novpn-cg-{current}"'
                dns_rule = f'novpn-dns-{current}"'
                text = rules()
                assert text.count("jump steam1000") == text.count(rule) == text.count("novpn-cg-") == 1
                assert text.count("novpn-dns-") == text.count(dns_rule) == int(dns == "system")
                assert dns != "system" or text.index(dns_rule) < text.index(rule)
                check_game_socket(folder, 0x2024)
                sp.run(
                    ["nft-real", "-f", "-"],
                    input=(
                        "flush chain inet novpn session\nflush chain inet novpn steam1000\n"
                        "delete chain inet novpn steam1000\n"
                    ),
                    text=True,
                    check=True,
                )
                watcher.send_signal(signal.SIGHUP)
                wait(lambda rule=rule: rule in rules())
                text = rules()
                assert text.count("jump steam1000") == text.count(rule) == 1
                assert text.count(dns_rule) == int(dns == "system")
            finally:
                game.terminate()
                game.wait(timeout=5)
            folder.rmdir()
            wait(lambda: folder.name not in read(detail) and not loaded())
            assert watcher.poll() is None
            assert "novpn-cg-" not in rules() and "novpn-dns-" not in rules()
        print("PASS library unload/reload, recreated cgroup, DNS replacement and missing jump repair")
    finally:
        watcher.terminate()
        assert watcher.wait(timeout=10) == 0


def guard(listener):
    # Simulate systemd socket activation with the real service capabilities.
    fd = listener.fileno()
    cmd = [
        "setpriv",
        "--no-new-privs",
        "--bounding-set=-all,+net_admin,+bpf,+perfmon",
        "/usr/bin/bash",
        "-c",
        'export LISTEN_PID=$$ LISTEN_FDS=1; exec 3<&"$1"; exec /usr/local/lib/novpn/novpn-core torrent serve 1000',
        "socket",
        str(fd),
    ]
    sp.run(cmd, pass_fds=[fd], check=True, timeout=12)


def start_counting():
    # A bound socket can put a loopback destination on the physical wire,
    # even when neither local stub received it. Count before peer routing.
    sp.run(
        ["ip", "netns", "exec", "lab", "nft-real", "-f", "-"],
        input="""
table ip witness {
 chain incoming {
  type filter hook prerouting priority raw; policy accept;
  iifname != "lo" ip daddr 127.0.0.0/8 counter
 }
}
""",
        text=True,
        check=True,
    )
    # A dummy interface can emit IPv6 neighbour discovery on its own.
    # Account for every IP packet by owner and protocol, including DNS.
    sp.run(
        ["nft-real", "-f", "-"],
        input="""
table inet proof {
 chain check_egress {
  type filter hook postrouting priority filter; policy accept;
  oifname "tunTest" meta skuid 1000 counter comment "client"
  oifname "tunTest" meta l4proto udp counter comment "udp"
  oifname "tunTest" meta l4proto tcp counter comment "tcp"
  oifname "tunTest" meta l4proto 58 counter comment "icmp6"
  oifname "tunTest" udp dport 53 counter comment "dnsUDP"
  oifname "tunTest" tcp dport 53 counter comment "dnsTCP"
  oifname "tunTest" counter comment "total"
 }
}
""",
        text=True,
        check=True,
    )
    return int(Path("/sys/class/net/tunTest/statistics/tx_packets").read_text())


def verify_counts(before, when):
    observed = sp.check_output(
        ["ip", "netns", "exec", "lab", "nft-real", "list", "table", "ip", "witness"], text=True
    )
    assert "counter packets 0 bytes 0" in observed, observed
    table = json.loads(sp.check_output(["nft-real", "-j", "list", "table", "inet", "proof"]))
    counts = {
        rule["comment"]: entry["counter"]["packets"]
        for info in table["nftables"]
        if (rule := info.get("rule"))
        for entry in rule["expr"]
        if "counter" in entry
    }
    delta = int(Path("/sys/class/net/tunTest/statistics/tx_packets").read_text()) - before
    print("Tunnel packets", when, delta, counts, flush=True)
    assert all(counts[k] == 0 for k in ("client", "udp", "tcp", "dnsTCP", "dnsUDP"))
    assert counts["total"] == counts["icmp6"] == delta


def native_entrypoints():
    """Exercise all fixed commands in the guest. The Python path is an independent verifier."""
    engine = LIB / "novpn-steam-rs"
    legacy = LIB / "novpn-bpf"
    bpf = runpy.run_path(str(legacy))
    direct = CG / "novpn.slice"
    direct.mkdir(exist_ok=True)
    ino = direct.stat().st_ino
    pin = Path("/sys/fs/bpf/novpn-1000")

    def invoke(*args, expected=True):
        result = sp.run([engine, *map(str, args)], capture_output=True, text=True, timeout=8)
        assert (result.returncode == 0) == expected, (args, result.returncode, result.stderr)
        return result.stdout.strip()

    def ids(group):
        fd = bpf["open_cgroup"](group)
        try:
            return [bpf["attached_ids"](fd, hook) for hook in (0, 1, 2)]
        finally:
            os.close(fd)

    slice_cmd = ["--mark-slice", 1000, ino]
    invoke("--mark-slice", 1000, ino + 1, "attach", "0x2024", expected=False)
    invoke(*slice_cmd, "attach", 0, expected=False)
    assert not pin.exists() and not any(ids(direct))
    invoke(*slice_cmd, "attach", "0xf0002024")
    check_game_socket(direct, 0xF0002024)
    native = invoke(*slice_cmd, "status")
    assert native.startswith("attached (id ")
    assert native == sp.check_output([legacy, "status", direct, pin], text=True).strip()
    invoke("--mark-slice", 1000, ino + 1, "detach", expected=False)
    assert native == invoke(*slice_cmd, "status")
    invoke(*slice_cmd, "attach", "0x2024")
    assert len(ids(direct)[2]) == 1
    check_game_socket(direct, 0x2024)
    invoke(*slice_cmd, "detach")
    assert not pin.exists() and not any(ids(direct))
    check_game_socket(direct, 0)
    print(
        "PASS native slice mark, uint32, stale inode refused, replacement, independent status and detach",
        flush=True,
    )

    scope = direct / "novpn-torrent-129345678abcdef0.scope"
    scope.mkdir()
    inode = scope.stat().st_ino
    index = socket.if_nametoindex("labWan")
    cmd = ["--mark-torrent", 1000, inode, scope.name, "0x2024"]
    invoke(*cmd, 0, expected=False)
    invoke(*cmd, 2**31, expected=False)
    invoke("--mark-torrent", 1000, inode + 1, scope.name, "0x2024", index, expected=False)
    invoke("--mark-torrent", 1000, inode, "../" + scope.name, "0x2024", index, expected=False)
    assert not any(ids(scope))
    invoke(*cmd, index)
    original = ids(scope)
    assert all(len(values) == 1 for values in original)
    invoke(*cmd, index, expected=False)
    assert original == ids(scope)
    scope.rmdir()
    print(
        "PASS verified all three native torrent hooks, invalid input and duplicate scope refused",
        flush=True,
    )


def test_torrent():
    group = CG / "novpn.slice/novpn-torrent-a43762ae764efa43.scope"
    group.mkdir(parents=True, exist_ok=True)
    sp.run([LIB / "novpn-bpf", "attach", group.parent, "0x2024", "/sys/fs/bpf/novpn-1000"], check=True)
    # Confirm that an ordinary, unmarked UDP socket really uses tunTest.
    tx = Path("/sys/class/net/tunTest/statistics/tx_packets")
    original = int(tx.read_text())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        assert control.sendto(b"probe", ("203.0.113.1", 44444)) == 5
    wait(lambda: int(tx.read_text()) > original)
    print("PASS unmarked UDP routed to tunnel in lab")
    before = start_counting()
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stub,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcpstub,
        socket.socket(socket.AF_UNIX) as listener,
    ):
        stub.bind(("127.0.0.53", 53))
        tcpstub.bind(("127.0.0.53", 53))
        tcpstub.listen()
        path = RUN / "torrent-1000.sock"
        listener.bind(str(path))
        os.chown(path, 1000, 1000)
        path.chmod(0o600)
        listener.listen()
        probe = CG / "novpn.slice/novpn-torrent-1000000000000001.scope"
        # A configurable table number by itself is not evidence that the route
        # belongs to NoVPN. Reject a matching gateway with a foreign protocol.
        denied = start(probe, [CORE, "torrent", "enter", "--check"])
        wait(lambda: select.select([listener], [], [], 0)[0] or denied.poll() is not None)
        assert denied.poll() is None
        guard(listener)
        assert denied.wait(timeout=12) != 0
        assert "proto 242" not in sp.check_output(["ip", "route", "show", "table", "100"], text=True)
        print("PASS foreign table refused and left untouched", flush=True)
        ip(
            "route",
            "replace",
            "default",
            "via",
            "192.0.2.1",
            "dev",
            "labWan",
            "table",
            "100",
            "proto",
            "242",
        )
        test = start(probe, [CORE, "torrent", "enter", "--check"])
        wait(lambda: select.select([listener], [], [], 0)[0] or test.poll() is not None)
        assert test.poll() is None
        guard(listener)
        assert test.wait(timeout=12) == 0
        probe.rmdir()
        # Exercise the actual service path, including a real unprivileged peer.
        proc = start(
            group,
            [CORE, "torrent", "enter", PY, "-I", "-u", "/guest.py", "client"],
            ALL_PROXY="http://127.0.0.1:8080",
        )
        wait(lambda: select.select([listener], [], [], 0)[0] or proc.poll() is not None)
        assert proc.poll() is None
        guard(listener)
        wait(lambda: Path("/tmp/disconnect").exists() or proc.poll() is not None, 70)
        assert proc.poll() is None, proc.returncode
        verify_counts(before, "before link loss")
        # Remove the return path while the client remains open.
        ip("link", "set", "labWan", "down")
        ip("-4", "route", "flush", "table", "100")
        Path("/tmp/disconnected").touch()
        assert proc.wait(timeout=13) == 0
        verify_counts(before, "after link loss")
        assert not select.select([stub, tcpstub], [], [], 0)[0]
        assert "127.0.0.53" in STUB.read_text()
        print("PASS no host stub query, no fallback on tunnel, host files unchanged")
        group.rmdir()
        # A new client without a valid uplink must not start.
        denied = start(group, [CORE, "torrent", "enter", "/usr/bin/true"])
        wait(lambda: select.select([listener], [], [], 0)[0] or denied.poll() is not None)
        assert denied.poll() is None
        guard(listener)
        assert denied.wait(timeout=10) != 0
        print("PASS startup refused without a physical default")


def service(*args):
    try:
        sp.run(["systemctl", "--no-pager", *args], check=True, timeout=34)
    except sp.SubprocessError:
        print(read(Path("/run/dns.log")), flush=True)
        sp.run(["systemctl", "--no-pager", "-n0", "status", "novpn-dns.service"])
        raise


def user_command(*args):
    return [
        "setpriv",
        "--reuid=1000",
        "--regid=1000",
        "--clear-groups",
        "env",
        "XDG_RUNTIME_DIR=/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
        "HOME=/home/test",
        "PATH=/usr/bin:/bin",
        "systemd-run",
        "--user",
        "--wait",
        "--pipe",
        "--collect",
        "--quiet",
        "--",
        *args,
    ]


def game_process():
    assert os.getuid() == 1000

    def marked():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            return sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 0x2024

    print("New test game", read(Path("/proc/self/cgroup")), os.getenv("SteamAppId"), flush=True)
    try:
        wait(marked)
    except RuntimeError:
        print("Test state", read(RUN / "steam-1000.tsv"), flush=True)
        sp.run([LIB / "novpn-steam-rs", "--inspect"])
        raise
    if Path("/has-systemd").exists():
        # No privileged entrypoint is allowed to fall back to a Python reader.
        wait(lambda: "AppID 777" in sp.check_output(["/usr/local/bin/novpn", "--games"], text=True))
        listing = sp.check_output(["/usr/local/bin/novpn", "--list"], text=True)
        assert "Steam 777" in listing and "novpn-mark@1000.service: active" in listing, listing
        print("PASS native --games and --list on a live Steam process", flush=True)
    assert socket.gethostbyname("game.example.test") == "198.51.100.40"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        assert send(sock, ("198.51.100.40", 6000), b"test-game") == b"test-game"
    print(
        "PASS Steam AppID in unfamiliar transient user service, real direct mark, DNS and UDP", flush=True
    )


def intercepts():
    data = json.loads(sp.check_output(["nft-real", "-j", "list", "chain", "ip", "novpn_dns", "intercept"]))
    return sum(
        expr["counter"]["packets"]
        for entry in data["nftables"]
        for expr in entry.get("rule", {}).get("expr", [])
        if "counter" in expr
    )


def test_managers():
    print("Checking PID 1 and user manager", flush=True)
    # With no legacy helper available, success proves the installed units
    # actually used the same Rust engine for all three mark paths.
    if not Path("/idle-network.json").is_file():
        for old in ("novpn-bpf", "network.py", "game_state.py", "torrent.py", "traffic.py"):
            assert not (LIB / old).exists(), old
        for service_path in Path("/etc/systemd/system").glob("novpn-*.service"):
            assert "python" not in service_path.read_text(), service_path
    service("start", "user@1000.service")
    wait(lambda: (CG / "novpn.slice/novpn-systemdns.slice/novpn-anchor.service").exists())
    wait(lambda: Path("/run/user/1000/bus").is_socket())
    import network_guest

    if Path("/idle-network.json").is_file():
        network_guest.benchmark(service, wait, ip, user_command)
        return
    service(
        "start",
        "novpn-route.service",
        "novpn-dns.service",
        "novpn-mark@1000.service",
        "novpn-network.service",
        "novpn-steam@1000.service",
        "novpn-torrent@1000.socket",
        "novpn-traffic@1000.socket",
    )
    wait(lambda: Path("/sys/fs/bpf/novpn-1000").exists())
    service("is-active", "--quiet", "novpn-mark@1000.service")
    if (LIB / "apps_guest.py").is_file():
        import apps_guest

        apps_guest.verify(user_command, ip, wait, service)
        if apps_guest.SUITE != "compat":
            return
    if Path("/maintenance_guest.py").is_file():
        runpy.run_path("/maintenance_guest.py")["verify"](user_command, ip, service)
        return
    if Path("/test-handover").exists():
        import handover_guest

        handover_guest.verify(ip, wait, service, user_command)
        return
    if Path("/test-failures").exists():
        import recovery_guest

        recovery_guest.verify(ip, wait, user_command)
        return
    network_guest.verify(ip, wait)
    print(
        "PASS actual system and user managers, NoVPN anchor, route, marking, Steam and sockets", flush=True
    )
    unit = "novpn-torrent@1000.service"
    launch = user_command("/usr/local/bin/novpn", "--torrent")
    time.sleep(0.35)
    game = user_command(
        "/usr/bin/env",
        "SteamAppId=777",
        "SteamGameId=777",
        "NOVPN_ROUTE=direct",
        PY,
        "-I",
        "-u",
        "/guest.py",
        "game",
    )
    try:
        sp.run(game, check=True, timeout=32)
    except sp.SubprocessError:
        print("Steam service", read(Path("/run/steam.log")), flush=True)
        raise
    import route_guest

    route_guest.verify(user_command, ip, wait, intercepts)
    intercepted = intercepts()
    assert intercepted > 0
    sp.run([*launch, "--check"], check=True, timeout=30)

    def inactive():
        return (
            sp.check_output(["systemctl", "show", unit, "-p", "ActiveState", "--value"], text=True).strip()
            == "inactive"
        )

    wait(inactive)
    print("PASS user CLI, strict preflight, actual socket activation and service idle exit", flush=True)
    # A missing broker must never trigger an ordinary or unprotected launch.
    broker = "novpn-torrent@1000.socket"
    service("stop", broker)
    proof = Path("/tmp/unauthorized-torrent-start")
    denied = sp.run([*launch, "/usr/bin/touch", str(proof)], capture_output=True, timeout=6)
    assert denied.returncode and not proof.exists(), denied
    browser = user_command(
        "/usr/bin/env", "NOVPN_CHROMIUM_APP_ID=org.example.Browser", "/usr/local/bin/novpn", "--torrent"
    )
    denied = sp.run([*browser, "/usr/bin/touch", str(proof)], capture_output=True, timeout=12, check=False)
    assert denied.returncode and not proof.exists(), denied
    service("start", broker)
    sp.run(
        [
            *browser,
            PY,
            "-I",
            "-c",
            """import os, socket, json, subprocess
name = f"/novpn.slice/novpn-torrent.slice/app-org.example.Browser-{os.getpid()}.scope"
assert open("/proc/self/cgroup").read().strip().endswith(name), name
rows = json.loads(subprocess.check_output(["/usr/local/bin/novpn", "--browsers"]))
assert any(r["pid"] == os.getpid() and r["strict"] and not r["escaped"] for r in rows), rows
assert "NOVPN_CHROMIUM_APP_ID" not in os.environ
assert os.environ["NOVPN_DNS"] == "torrent"
assert "nameserver 1.1.1.1" in open("/etc/resolv.conf").read()
assert socket.gethostbyname("seed.example.test") == "198.51.100.40"
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        assert s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 0x2024
        assert s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(bytes(1)) == b"labWan"
        s.settimeout(4)
        s.connect(("198.51.100.40",6000))
        s.sendall(b"browser")
        assert s.recv(64) == b"browser"
""",
        ],
        check=True,
        timeout=20,
    )
    wait(inactive)
    print("PASS Chromium final PID, broker fails closed, bound TCP/UDP and private DNS", flush=True)
    # Verify a real client at the end of both scope and sandbox exec chains.
    # Do not let the outer, test-only systemd-run expand the client's argv.
    env_test = user_command(
        "/usr/bin/env",
        "HTTP_PROXY=http://proxy.invalid",
        "all_proxy=socks5://proxy.invalid",
        "LOCALDOMAIN=unexpected.invalid",
        "SYSTEMD_NSS_RESOLVE_INTERFACE=labVpn",
        "/usr/local/bin/novpn",
        "--torrent",
        PY,
        "-I",
        "-c",
        """import os,sys
assert os.environ['NOVPN_DNS']=='torrent' and os.environ['NOVPN_ROUTE']=='direct'
assert os.environ['DBUS_SYSTEM_BUS_ADDRESS']=='unix:path=/dev/null'
assert not any(k.lower().endswith('_proxy') for k in os.environ)
assert 'LOCALDOMAIN' not in os.environ and 'SYSTEMD_NSS_RESOLVE_INTERFACE' not in os.environ
assert sys.argv[1:]==['two words','','${HOME}','$literal;*','--flag'],sys.argv
assert '127.0.0.53' not in open('/etc/resolv.conf').read()
""",
        "two words",
        "",
        "${HOME}",
        "$literal;*",
        "--flag",
    )
    env_test.insert(env_test.index("--"), "--expand-environment=no")
    sp.run(env_test, check=True, timeout=15)
    wait(inactive)
    print(
        "PASS offline torrent broker blocks launch, private DNS env and literal argv preserved", flush=True
    )
    # Exercise the installed category editor and its real preflight.
    rule = user_command("/usr/local/bin/novpn-desktop", "category", "torrents")
    shortcuts = Path("/home/test/.local/share/applications")
    file = shortcuts / "t.desktop"
    sp.run([*rule, "--mode=torrent", "--apply"], check=True, timeout=30)
    assert [file] == list(shortcuts.glob("*.desktop"))
    assert "Exec=/usr/local/bin/novpn --torrent qbittorrent %U" in file.read_text()
    if Path("/usr/bin/qbittorrent").exists():
        probe = user_command(
            "/usr/bin/env",
            "QT_QPA_PLATFORM=offscreen",
            "/usr/local/bin/novpn",
            "--torrent",
            "/usr/bin/qbittorrent",
            "--version",
        )
        sp.run(probe, check=True, timeout=24)
    sp.run([*rule, "--mode=system", "--apply"], check=True, timeout=15)
    assert not file.exists()
    print(
        "PASS category CLI preflight, selected only the torrent shortcut, direct client launch and undo",
        flush=True,
    )
    wait(inactive)
    before = start_counting()
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stub,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcpstub,
    ):
        stub.bind(("127.0.0.53", 53))
        tcpstub.bind(("127.0.0.53", 53))
        tcpstub.listen()
        sp.run(
            ["nft-real", "-f", "-"],
            input="""
table ip redirect_lab {
    chain dns_output {
        type nat hook output priority -106; policy accept;
        ip daddr 1.0.0.1 udp dport 53 counter dnat to 127.0.0.53:53
        ip daddr 1.0.0.1 tcp dport 53 counter dnat to 127.0.0.53:53
    }
}
""",
            text=True,
            check=True,
        )
        proc = sp.Popen([*launch, PY, "-I", "-u", "/guest.py", "client"])
        wait(lambda: Path("/tmp/disconnect").exists() or proc.poll() is not None, 80)
        assert proc.poll() is None, proc.returncode
        assert inactive()
        wait(lambda: sp.check_output(
            ["systemctl", "show", "-p", "ActiveState", "--value", "novpn-traffic@1000.service"]
        ).strip() == b"inactive")
        assert "inet novpn_meter_1000" not in sp.check_output(["nft-real", "list", "tables"], text=True)
        log = Path("/run/meter.log").read_text()
        assert "Error:" not in log and "delete table inet novpn_meter_1000" not in log, log
        print("PASS meter removed without missing-table warnings", flush=True)
        verify_counts(before, "with service inactive")
        import recovery_guest as recovery

        listener = recovery.inject(recovery.NET, signal.SIGSTOP)
        wait(lambda: "T (stopped)" in Path(f"/proc/{listener}/status").read_text())
        ip("-4", "route", "del", "default", "table", "100")
        Path("/tmp/route-lost").touch()
        wait(lambda: Path("/tmp/route-checked").exists() or proc.poll() is not None, 10)
        assert proc.poll() is None and recovery.pid() == listener
        verify_counts(before, "torrent TCP/UDP and DNS after lost route, listener frozen")
        recovery.inject(recovery.NET, signal.SIGCONT)
        wait(lambda: "192.0.2.1" in recovery.read("ip", "-4", "route", "show", "table", "100"))
        ip("link", "set", "labWan", "down")
        ip("-4", "route", "flush", "table", "100")
        Path("/tmp/disconnected").touch()
        assert proc.wait(timeout=18) == 0
        verify_counts(before, "after link loss")
        assert not select.select([stub, tcpstub], [], [], 0)[0]
        assert "127.0.0.53" in STUB.read_text()
        assert intercepted == intercepts(), "torrent used the shared NoVPN DNS"
        trace = json.loads(sp.check_output(["nft-real", "-j", "list", "table", "ip", "redirect_lab"]))
        hits = [
            expr["counter"]["packets"]
            for entry in trace["nftables"]
            for expr in entry.get("rule", {}).get("expr", [])
            if "counter" in expr
        ]
        assert len(hits) == 2 and min(hits) >= 1, hits
        print("PASS forced UDP and TCP DNS redirection reached neither local resolver", flush=True)
    assert not (LIB / "novpn-bpf").exists()
    print(
        "PASS full systemd, CLI, native client, DNS isolation and fail-closed routing, no Python BPF helper",
        flush=True,
    )


def main():
    if os.getuid() != 0 or not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        raise SystemExit("missing guest cgroup v2")
    os.chown("/home/test", 1000, 1000)
    STUB.write_text("nameserver 127.0.0.53\n")
    (STUB.parent / "io.systemd.Resolve").touch()
    Path("/run/dbus/system_bus_socket").touch()
    names = [
        n for _, n in socket.if_nameindex() if n != "lo" and Path("/sys/class/net", n, "device").is_dir()
    ]
    handover = Path("/test-handover").exists()
    if len(names) != (3 if handover else 2):
        raise SystemExit("unexpected number of offline QEMU adapters")
    if handover:
        ip("link", "set", names[2], "name", "labWifi")
        ip("link", "set", "labWifi", "up")
        ip("addr", "add", "10.55.55.2/24", "dev", "labWifi")
        ip("route", "add", "default", "via", "10.55.55.1", "dev", "labWifi", "metric", "1400")
        ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", names[0], "nodad")
    ip("link", "set", "lo", "up")
    ip("link", "set", names[0], "name", "labWan")
    ip("link", "set", "labWan", "up")
    ip("addr", "add", "192.0.2.2/24", "dev", "labWan")
    if handover:
        ip("-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", "labWan", "metric", "1800")
    ip("netns", "add", "lab")
    ip("link", "set", names[1], "netns", "lab")
    ip("-n", "lab", "link", "set", names[1], "up")
    ip("-n", "lab", "link", "set", "lo", "up")
    ip("-n", "lab", "addr", "add", "192.0.2.1/24", "dev", names[1])
    for address in ("1.1.1.1/32", "1.0.0.1/32", "198.51.100.40/32"):
        ip("-n", "lab", "addr", "add", address, "dev", "lo")
    ip("link", "add", "tunTest", "type", "dummy")
    ip("link", "set", "tunTest", "up")
    ip("route", "add", "default", "via", "192.0.2.1", "dev", "labWan", "metric", "900")
    ip("route", "add", "default", "dev", "tunTest", "metric", "1")
    ip("-6", "route", "add", "default", "dev", "tunTest")
    managers = Path("/has-systemd").exists()
    if not managers:
        ip("rule", "add", "priority", "1000", "fwmark", "0x2024", "lookup", "100")
        ip("route", "add", "default", "via", "192.0.2.1", "dev", "labWan", "table", "100")
        (RUN / "iface").write_text("labWan\n")
        (RUN / "policy.json").write_text(json.dumps({"MARK": "0x2024", "TABLE": "100", "PRIO": "1000"}))
    echo_server = sp.Popen(["ip", "netns", "exec", "lab", PY, "-I", "-u", "/guest.py", "echo"])
    wait(lambda: Path("/tmp/ready").exists())
    wait(lambda: read(Path("/sys/class/net/labWan/operstate")).strip() == "up")
    try:
        if managers:
            test_managers()
        else:
            test_game()
            test_game(native=False)
            test_library_lifecycle()
            native_entrypoints()
            test_torrent()
    finally:
        echo_server.terminate()
        echo_server.wait(timeout=4)
    print("PASS offline kernel")


if __name__ == "__main__":
    {"echo": echo, "client": client, "game": game_process}.get(sys.argv[-1], main)()

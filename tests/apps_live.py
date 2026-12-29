"""Guest-only session test. Disconnect policy while the same sockets stay open."""
from contextlib import ExitStack
from pathlib import Path
import json
import os
import select
import socket
import subprocess as sp
import sys
import time

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
sys.path.insert(0, "/usr/local/lib/novpn")
import apps_split_client as c

TARGET = (c.IP, 16127)
ROLES = ("client", "auto", "via", "strict")
HERE = str(Path(__file__))


def server(label):
    """Both namespaces expose the same address. Echo the actual ingress side."""
    assert os.getuid() == 0
    source = {"wan": "192.0.2.2", "vpn": "203.0.113.2"}[label]
    stamp = label[:1].encode()
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind(TARGET)
        tcp.listen(10)
        udp.bind(TARGET)
        opened = set()
        Path("/tmp/ready-peer-" + label).touch()
        while True:
            for fd in select.select([tcp, udp, *opened], [], [])[0]:
                if fd is tcp:
                    conn, peer = fd.accept()
                    assert peer[0] == source, (label, peer)
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    opened.add(conn)
                elif fd is udp:
                    data, peer = fd.recvfrom(1024)
                    assert peer[0] == source and len(data) == 1
                    fd.sendto(stamp + data, peer)
                else:
                    block = fd.recv(32)
                    if block:
                        fd.sendall(b"".join(stamp + bytes([b]) for b in block))
                    else:
                        opened.remove(fd)
                        fd.close()


def query(seq):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in c.CDN.split("."))
    return bytes([71, seq]) + bytes.fromhex("01000001000000000000") + labels + b"\0\0\1\0\1"


def session(role):
    assert os.getuid() == 1000 and role in ROLES
    mark = c.roles["direct" if role == "strict" else role]
    tcp_path = b"w" if role == "strict" else b"v"
    udp_path = b"w" if role in ("auto", "strict") else b"v"
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp, \
            socket.socket(type=socket.SOCK_DGRAM) as dns:
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        opened = (tcp, udp, dns)
        for fd in opened:
            fd.settimeout(6)
            fd.connect(("1.1.1.1", 53) if fd is dns else TARGET)

        def identities():
            return [fd.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_COOKIE", 57), 8) for fd in opened]

        original = identities()
        assert len(set(original)) == 3
        print("READY", flush=True)
        for seq, action in enumerate(sys.stdin, start=1):
            action = action.strip()
            if action == "quit":
                return
            assert action in ("loss", "ok") and original == identities()
            assert all(fd.getsockopt(1, socket.SO_MARK) == mark for fd in opened)
            packet = bytes([seq])
            if action == "loss":
                assert role in ("client", "auto")
                for fd in opened:
                    try:
                        fd.sendall(query(seq) if fd is dns else packet)
                    except OSError:
                        pass
                # A successful send can be only a local enqueue. Separate
                # prerouting counters at the destinations are authoritative.
                time.sleep(.2)
            else:
                udp.sendall(packet)
                assert udp.recv(128) == udp_path + packet
                dns.sendall(query(seq))
                response = dns.recv(4096)
                assert response[:2] == bytes([71, seq]) and response[3] & 15 == 0
                assert response[6:8] == b"\0\1"
                addr = socket.inet_ntoa(response[-4:])
                if role == "client":
                    assert addr.startswith("198.18."), addr
                else:
                    assert addr == (c.IP if role == "strict" else c.ORIGIN), (role, addr)
                tcp.sendall(packet)
                # A blocked TCP byte can be retransmitted on the original
                # route after restoration. Verify the path of every reply.
                for _ in range(2):
                    data = tcp.recv(2, socket.MSG_WAITALL)
                    assert len(data) == 2 and data[:1] == tcp_path, (role, seq, data)
                    if data[1] == seq:
                        break
                    assert data[1] == seq - 1
                else:
                    raise AssertionError("current TCP reply not received")
            print("OK", action, seq, flush=True)


def check(user_command, apps, wait, service, script, game):
    import apps_network as nw
    assert os.getuid() == 0
    script.write_text('#!/bin/sh\nexec "$@"\n')
    commands = {"client": ["/usr/bin/steam"], "auto": [str(script), str(game)],
                "via": ["/usr/local/bin/viavpn", "/usr/bin/steam"], "strict": ["/usr/bin/test-strict"]}
    jobs = {}
    labels = {"lab": "wan", "vpn": "vpn"}

    def counter(ns):
        table = json.loads(sp.check_output(["ip", "netns", "exec", ns, "nft-real", "-j",
                                           "list", "table", "inet", "hot"]))
        return [e["counter"]["packets"] for row in table["nftables"] if "rule" in row
                for e in row["rule"]["expr"] if "counter" in e]

    def read(role):
        stream = jobs[role].stdout
        assert select.select([stream], [], [], 12)[0], role
        return stream.readline().strip()

    def send(roles, stage):
        for role in roles:
            jobs[role].stdin.write(stage + "\n")
            jobs[role].stdin.flush()
        for role in roles:
            assert read(role).startswith("OK " + stage + " "), (role, stage)

    def alive():
        return {label: counter(ns) for ns, label in labels.items()}

    def delta(before):
        result = alive()
        return {label: [a - b for a, b in zip(row, before[label], strict=True)] for label, row in result.items()}

    with ExitStack() as stack:
        def spawn(*args):
            job = stack.enter_context(sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, text=True))
            stack.callback(lambda: job.kill() if job.poll() is None else None)
            return job

        for ns, label in labels.items():
            sp.run(["ip", "netns", "exec", ns, "nft-real", "-f", "-"], input="""table inet hot {
 chain seen {
  type filter hook prerouting priority raw - 3; policy accept;
  ip daddr 198.51.100.40 tcp dport 16127 tcp flags & psh == psh counter
  ip daddr 198.51.100.40 udp dport 16127 counter
  udp dport 53 counter
 }
}
""", text=True, check=True)
            spawn("ip", "netns", "exec", ns, c.PY, "-I", HERE, "server", label)
            wait(lambda: Path("/tmp/ready-peer-" + label).exists())
        for role in ROLES:
            jobs[role] = spawn(*user_command(*commands[role], "-I", HERE, "session", role))
            assert read(role) == "READY", role
        service("stop", "novpn-network.service")
        service("start", "novpn-maintain.service")
        before = alive()
        send(ROLES, "ok")
        initial = delta(before)
        assert all(len(rr) == 3 and min(rr) > 0 for rr in initial.values()), initial
        print("SPLIT_ACTIVE", json.dumps(["start", initial]), flush=True)
        for i in range(3):
            nw.nft("delete table inet nv_split_1000\n")
            before = alive()
            send(("client", "auto"), "loss")
            loss = delta(before)
            assert all(rr == [0, 0, 0] for rr in loss.values()), loss
            print("SPLIT_ACTIVE", json.dumps(["loss", loss]), flush=True)
            before = alive()
            send(("via", "strict"), "ok")
            other = delta(before)
            assert all(rr == [1, 1, 1] for rr in other.values()), other
            print("SPLIT_ACTIVE", json.dumps(["independent", other]), flush=True)
            apps("restore")
            before = alive()
            send(ROLES, "ok")
            restored = delta(before)
            assert all(len(rr) == 3 and min(rr) > 0 for rr in restored.values()), restored
            print("SPLIT_ACTIVE", json.dumps(["restored", restored]), flush=True)
        for role in ROLES:
            stdout, _ = jobs[role].communicate("quit\n", timeout=10)
            assert jobs[role].returncode == 0 and not stdout
        print("PASS 12 persistent sockets over three table outages, ViaVPN and strict remained online", flush=True)


if __name__ == "__main__":
    {"server": server, "session": session}[sys.argv[1]](sys.argv[2])

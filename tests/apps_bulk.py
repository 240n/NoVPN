"""Paced TCP throughput and an inbound connection on the offline test network."""
import os
import select
import shutil
import socket
import struct
import subprocess as sp
import sys
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")

SIZE = 24 * 1024 * 1024
PEER = "192.0.2.1"
MARK = 0x2024
PY = "/usr/bin/python3"
THIS = str(Path(__file__).absolute())


def server():
    """Limit the sender to 100 Mbit/s so the CPU fraction is easy to interpret."""
    if sys.argv[1] == "fixed":
        os.sched_setaffinity(0, {0})
    block = bytes([73]) * 32768
    with socket.socket() as listener:
        listener.bind((PEER, 6850))
        listener.listen()
        print("ready", flush=True)
        while True:
            conn, remote = listener.accept()
            with conn:
                assert remote[0] == "192.0.2.2"
                conn.settimeout(4)
                size, = struct.unpack("!Q", conn.recv(8, socket.MSG_WAITALL))
                assert size == SIZE
                start = time.monotonic_ns()
                for at in range(0, size, len(block)):
                    delay = (start + at * 80 - time.monotonic_ns()) / 1e9
                    if delay > 0:
                        time.sleep(delay)
                    conn.sendall(block)


def listen():
    assert os.getuid() == 1000
    with socket.socket() as listener:
        listener.bind(("192.0.2.2", 6851))
        listener.listen()
        listener.settimeout(6)
        print("ready", flush=True)
        conn, remote = listener.accept()
        with conn:
            assert remote[0] == PEER
            assert conn.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == MARK
            assert conn.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0") == b"labWan"
            try:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"")
            except PermissionError:
                pass
            else:
                raise AssertionError("accepted socket lost its protection")
            assert conn.recv(8, socket.MSG_WAITALL) == b"incoming"
            conn.sendall(b"ok")


def incoming():
    with socket.create_connection(("192.0.2.2", 6851), timeout=5) as conn:
        conn.sendall(b"incoming")
        assert conn.recv(2, socket.MSG_WAITALL) == b"ok"


def ready(p):
    assert select.select([p.stdout], [], [], 10)[0]
    assert p.stdout.readline() == b"ready\n"


def run(user_command, apps, pinned):
    from apps_bench import CONTROL, LEGACY, PROBE, STRICT, show, stats

    remote = ["ip", "netns", "exec", "lab", PY, "-I", THIS]
    shutil.copy(PROBE, CONTROL)
    flag = Path("/proc/sys/kernel/bpf_stats_enabled")
    count = 0
    repeats = 8 if pinned else 3
    kind = "pinned" if pinned else "bulk"

    def sample(label, args, index, enabled, profile="off"):
        before = stats() if enabled and not pinned else {}
        expected = 0 if label == "control" else MARK
        raw = sp.check_output(user_command(*args, kind, str(SIZE), str(expected)), timeout=20)
        cpu, wall = map(int, raw.split())
        after = stats() if enabled and not pinned else {}
        delta = {k: [a - before[k][0], b - before[k][1]] for k, (a, b) in after.items()}
        if profile == "full" and not pinned:
            assert delta["nv_ingress"][1] > 100 and delta["nv_egress"][1] > 100, delta
        show("APP_PINNED" if pinned else "APP_BULK", dict(mode=label, n=SIZE, round=index, cpu_ns=cpu, wall_ns=wall,
                              hooks=delta, profile=profile))

    with sp.Popen([*remote, "fixed" if pinned else "server"], stdout=sp.PIPE) as sender:
        try:
            ready(sender)
            flag.write_text("0" if pinned else "1")
            assert flag.read_text().strip() == ("0" if pinned else "1")
            for i in range(repeats):
                for enabled in ([False, True] if i % 2 == 0 else [True, False]):
                    if enabled:
                        apps("arm")
                        if i == 0:
                            with sp.Popen(user_command("/usr/bin/test-strict", "-I", THIS, "listen"),
                                          stdout=sp.PIPE) as listener:
                                ready(listener)
                                sp.run([*remote, "incoming"], timeout=8, check=True)
                                assert listener.wait(timeout=6) == 0
                            print("PASS inbound TCP inherits strict device, mark and option protection", flush=True)
                    jobs = [("control", [CONTROL])]
                    if enabled:
                        jobs.extend([("auto", [PROBE]), ("strict", [STRICT])])
                    else:
                        jobs.extend([("legacy", [LEGACY, "--dns=system", CONTROL]),
                                     ("legacy-strict", [LEGACY, "--torrent", CONTROL])])
                    try:
                        for label, args in (reversed(jobs) if i % 2 else jobs):
                            sample(label, args, i, enabled, "full" if enabled else "off")
                            count += 1
                    finally:
                        if enabled:
                            apps("disarm")
        finally:
            flag.write_text("0")
            sender.terminate()
            sender.wait(timeout=4)
    assert count == repeats * 6
    print(f"PASS {count} TCP transfers, 24 MiB each, validated payload, 100 Mbit/s target", flush=True)
    if pinned:
        print("PASS sender CPU0, client CPU1, BPF attribution disabled", flush=True)


if __name__ == "__main__":
    {"server": server, "fixed": server, "listen": listen, "incoming": incoming}[sys.argv[1]]()

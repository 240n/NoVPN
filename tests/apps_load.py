"""Concurrent, rate-limited gameplay, store traffic, CDN, ViaVPN and strict DNS."""
from contextlib import ExitStack
from pathlib import Path
import json
import os
import re
import select
import shutil
import socket
import subprocess as sp
import sys
import time

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
LIB = Path("/usr/local/lib/novpn")
PY = "/usr/bin/python3"
STEAM = "/usr/bin/steam"
SIZE = 60 * 1024 * 1024
PINS = Path("/sys/fs/bpf/novpn_apps_1000")


def client(role, round_id):
    """Client-side assertions. Remote peer logs are checked independently."""
    assert os.getuid() == 1000
    sys.path.insert(0, str(LIB))
    import apps_split_client as c
    print("READY", flush=True)
    assert sys.stdin.buffer.read(1) == b"1"
    start = time.monotonic_ns()
    if role == "download":
        address = c.query(c.CDN)
        assert address.startswith("198.18.")
        for _ in range(2):
            with socket.create_connection((address, 443), 5) as s:
                assert s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == c.roles["client"]
                s.sendall(f"bulk {SIZE}".encode())
                left = SIZE
                while left:
                    block = s.recv(min(65536, left))
                    assert block
                    left -= len(block)
                assert s.recv(1) == b""
    else:
        expected = {"steam": c.ORIGIN, "strict": c.IP, "via": "203.0.113.53"}[role]
        for i in range(20):
            deadline = start + i * 500_000_000
            time.sleep(max(0, (deadline - time.monotonic_ns()) / 1e9))
            name = f"work-{role}-{round_id}-{i}." + ("steamcontent.com" if role == "steam" else "example.test")
            assert c.query(name, bool(i % 2), ("1.1.1.1", 53)) == expected
            if i % 4 == 0:
                if role == "steam":
                    c.http(c.ORIGIN, 443, "vpn 203.0.113.2")
                else:
                    c.network("direct" if role == "strict" else "via")
    print("OK", time.monotonic_ns() - start, flush=True)
    assert sys.stdin.buffer.read(1) == b"1"


def run(user_command, game, script, fast=False):
    import apps_network as nw
    from apps_bench import stats, processes, PROBE

    Path("/tmp/wan-fixture.log").touch()
    flag = Path("/proc/sys/kernel/bpf_stats_enabled")
    # Explicitly exclude both guest fixture DNS servers. The actual
    # NoVPN resolver, observer and daemon threads remain in the sample.
    excluded = {p.read_text().strip() for p in Path("/run").glob("dns-*.pid")}
    assert len(excluded) == 2

    def procs():
        return {k: v for k, v in processes().items() if k[0] not in excluded}

    def start_measure():
        return procs(), stats(), time.monotonic_ns()

    def finish_measure(before):
        wall = time.monotonic_ns() - before[2]
        hooks, end = stats(), procs()
        assert end.keys() == before[0].keys() and hooks.keys() == before[1].keys()
        costs = {}
        for key, value in end.items():
            name = Path(key[-1]).name
            costs[name] = costs.get(name, 0) + value - before[0][key]
        bpf = {k: [t - before[1][k][0], n - before[1][k][1]] for k, (t, n) in hooks.items()}
        return dict(hooks=bpf, services=costs, wall_ns=wall, changed=0)

    script.write_text('#!/bin/sh\nexec "$@"\n')
    shutil.copy(PROBE, game)
    flag.write_text("1")
    time.sleep(3)
    old = start_measure()
    length, rounds = (1, 1) if fast else (60, 3)
    time.sleep(length)
    idle = finish_measure(old)
    assert idle["wall_ns"] >= length * 1_000_000_000
    print("SPLIT_LONG_IDLE", json.dumps(idle, separators=(",", ":")), flush=True)
    print(f"PASS {length} seconds idle with stable service threads and strict plus Steam attached", flush=True)

    for round_id in range(rounds):
        with ExitStack() as stack:
            tasks = {}
            commands = {
                "game": ["/usr/bin/env", "NOVPN_LAB_FENCE=1", str(script), str(game), "paced", "1200", str(0x4a420005)],
                "download": [STEAM], "steam": [STEAM], "strict": ["/usr/bin/test-strict"],
                "via": ["/usr/local/bin/viavpn", STEAM],
            }
            for label, args in commands.items():
                if label != "game":
                    args.extend(["-I", str(LIB / "apps_load.py"), label, str(round_id)])
                proc = stack.enter_context(sp.Popen(user_command(*args), stdin=sp.PIPE, stdout=sp.PIPE))
                stack.callback(lambda p=proc: p.kill() if p.poll() is None else None)
                tasks[label] = proc
                assert select.select([proc.stdout], [], [], 7)[0] and proc.stdout.readline().strip() == b"READY", label
            time.sleep(.25)
            peers = nw.counters()
            old = start_measure()
            for proc in tasks.values():
                proc.stdin.write(b"1")
                proc.stdin.flush()
            work = {}
            for name, proc in tasks.items():
                assert select.select([proc.stdout], [], [], 18)[0], name
                parts = proc.stdout.readline().strip().split()
                assert len(parts) == 2 and (parts[0] == b"OK" or name == "game"), (name, parts)
                work[name] = int(parts[1])
            row = finish_measure(old)
            row.update(round=round_id, work_ns=work, bytes=2 * SIZE, pairs=1200)
            for proc in tasks.values():
                assert proc.communicate(b"1", timeout=5) == (b"", None) and proc.returncode == 0
            assert row["hooks"]["nv_egress"][1] >= 1200 and row["hooks"]["nv_ingress"][1] >= 1200
            assert min(work.values()) > 9_000_000_000
            print("SPLIT_LOAD", json.dumps(row, separators=(",", ":")), flush=True)
            data = nw.diff(peers, "sustained-" + str(round_id))
            assert data["stub"] == data["tun_udp"] == data["tun_tcp"] == 0
            assert min(data[k] for k in ("wan_udp", "wan_tcp", "vpn_udp", "vpn_tcp", "vpn_data")) > 0
            assert data["wan_data"] >= 1200
    flag.write_text("0")
    result = {}
    for role in ("steam", "via", "strict"):
        results = []
        for label in ("wan", "vpn"):
            text = Path("/tmp/" + label + "-fixture.log").read_text()
            names = set(re.findall(r"\bwork-" + role + r"-(\d+)-(\d+)\b", text))
            expected = {(str(i), str(j)) for i in range(rounds) for j in range(20)}
            assert names == (expected if (role == "strict") == (label == "wan") else set()), (role, label, len(names))
            results.append(len(names))
        result[role] = dict(zip(("wan", "vpn"), results))
    print("SPLIT_LOAD_DNS", json.dumps(result, separators=(",", ":")), flush=True)
    print(f"PASS {rounds} overlapping rounds of 1200 UDP exchanges, 120 MiB CDN, store TCP and independent DNS", flush=True)


if __name__ == "__main__":
    client(*sys.argv[1:])

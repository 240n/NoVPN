#!/usr/bin/env python3
"""Compare with 2.0 or a previous Rust observer (--baseline), without root.

Run with a normal user on Linux. Both watchers receive equivalent temp trees,
one per process. Measures only observers and their waited-for children, never
the fixture generator. No real Steam, nft, ip or BPF commands are executed.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from steam_fixture import OLD, Fixture, read, wait_for  # noqa: E402


def memory(pid):
    """Sum current private + proportionally shared pages of the process tree."""
    todo = [pid]
    seen = set()
    pss = 0
    rss = 0
    while todo:
        pid = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        task = Path("/proc") / str(pid)
        try:
            todo.extend(map(int, (task / f"task/{pid}/children").read_text().split()))
            for line in (task / "smaps_rollup").read_text().splitlines():
                if line.startswith("Pss:"):
                    pss += int(line.split()[1])
                elif line.startswith("Rss:"):
                    rss += int(line.split()[1])
        except (FileNotFoundError, ProcessLookupError):
            continue
    return pss, rss, len(seen)


def result(fixture, samples):
    wall, usage = fixture.stop()
    cpu_ms = 1000 * (usage.ru_utime + usage.ru_stime)
    pss, rss, counts = zip(*samples, strict=True)
    return dict(
        seconds=round(wall, 4),
        cpu_ms=round(cpu_ms, 3),
        cpu_percent=round(cpu_ms / (10 * wall), 5),
        pss_kib=statistics.median(pss),
        rss_kib=statistics.median(rss),
        processes=statistics.median(counts),
        samples=len(samples),
    )


def steady(binary, seconds, groups, round_id, extra_cases=(), baseline=OLD):
    pairs = {}
    samples = {}
    with ExitStack() as stack:
        # Each pair is added to a *single* Steam client and a single AppID.
        variants = {"idle": (0, 0), "steam": (0, 0), "game": (0, 0), "helpers": (16, 32)}
        for client_count, game_count in extra_cases:
            variants[f"helpers_{client_count}_{game_count}"] = client_count, game_count
        for case, (client_count, game_count) in variants.items():
            versions = (("rust", binary), ("bash" if baseline == OLD else "baseline", baseline))
            for version, path in versions[:: 1 if round_id % 2 else -1]:
                f = stack.enter_context(Fixture())
                f.desktop(groups)
                if case != "idle":
                    client = f.steam()
                if case not in ("idle", "steam"):
                    rel = f.game()
                    for pid in range(60, 60 + client_count):
                        f.process(
                            client,
                            pid,
                            "steamwebhelper",
                            40,
                            {"NOVPN_STEAM_CLIENT": 1, "NOVPN_ROUTE": "direct"},
                        )
                    for pid in range(1000, 1000 + game_count):
                        f.process(
                            rel,
                            pid,
                            "wine64" if pid % 2 else "game.exe",
                            41,
                            {"SteamAppId": 570, "NOVPN_ROUTE": "direct", "SteamGameId": 570},
                        )
                key = f"{case}_{version}"
                pairs[key] = (f, path)
                samples[key] = []
        for f, path in pairs.values():
            f.start(path)
        for key, (f, _) in pairs.items():
            if key.startswith(("game", "helpers")):
                wait_for(lambda f=f: "app-steam-app570-41.scope direct" in read(f.raw))
                if not key.endswith("_bash"):
                    assert {row["app"] for row in f.rows().values()} == {570}, (key, f.rows())
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            time.sleep(min(1, max(0, end - time.monotonic())))
            for key, (f, _) in pairs.items():
                samples[key].append(memory(f.child.pid))
        for key, (f, _) in pairs.items():
            assert ("app-steam-app570-41.scope direct" in read(f.raw)) == key.startswith(
                ("game", "helpers")
            )
        return {key: result(f, samples[key]) for key, (f, _) in pairs.items()}


def launches(binary, groups, count):
    with Fixture() as f:
        f.desktop(groups)
        f.steam()
        f.start(binary)
        samples = []
        times = []
        for index in range(count):
            pid = index + 500
            appid = 9000 + index
            rel = f.legacy(appid, pid)
            f.process(
                rel,
                pid,
                "future.exe",
                40,
                {"SteamAppId": appid, "SteamGameId": appid, "NOVPN_ROUTE": "direct"},
                join=False,
            )
            stage = f.root / "next"
            stage.mkdir()
            (stage / "cgroup.procs").write_text(f"{pid}\n")
            t = time.monotonic()
            stage.rename(f.base / rel)
            wait_for(lambda rel=rel: Path(rel).name + " direct" in read(f.raw))
            times.append((time.monotonic() - t) * 1000)
            samples.append(memory(f.child.pid))
            # End the task as well as the group. Keeping its /proc entry
            # alive would benchmark a migration, not exit cleanup.
            (f.proc / str(pid)).rename(f.root / f"ended-{pid}")
            f.drop(rel)
            wait_for(lambda: not read(f.raw))
            # Space launches apart to distinguish events from continuous churn.
            time.sleep(0.06)
        stats = result(f, samples)
        stats.update(
            launches=count,
            p50_ms=round(statistics.median(times), 2),
            p95_ms=round(sorted(times)[math.ceil(0.95 * len(times)) - 1], 2),
            max_ms=round(max(times), 2),
            cpu_ms_per_cycle=round(stats["cpu_ms"] / count, 3),
        )
        return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline", type=Path, help="trusted earlier Rust observer with --simulate")
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--groups", type=int, default=48)
    parser.add_argument("--launches", type=int, default=24)
    parser.add_argument(
        "--extra-case",
        type=int,
        nargs=2,
        default=[],
        action="append",
        metavar=("CLIENT", "GAME"),
        help="also measure one game with CLIENT extra Steam helpers and GAME child processes (0–256 each)",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if os.getuid() == 0 or min(args.seconds, args.rounds, args.groups, args.launches) < 1:
        parser.error("Use a non-root account and positive parameters")
    if any(n < 0 or n > 256 for pair in args.extra_case for n in pair):
        parser.error("Use 0–256 additional processes per group")
    baseline = args.baseline.resolve(strict=True) if args.baseline else OLD
    binary = args.binary.resolve(strict=True)
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (OLD, binary)}
    if args.baseline:
        hashes = {
            name: hashlib.sha256(p.read_bytes()).hexdigest()
            for name, p in (("baseline", baseline), ("rust", binary))
        }
    data = dict(
        kernel=platform.release(),
        arch=platform.machine(),
        groups=args.groups,
        background_pids=args.groups * 4,
        extra_client_processes=16,
        extra_game_processes=32,
        additional_cases=args.extra_case,
        game_app_id=570,
        seconds=args.seconds,
        rounds=[],
        hashes=hashes,
    )
    for index in range(args.rounds):
        rows = steady(binary, args.seconds, args.groups, index, args.extra_case, baseline)
        for name, path in (
            ("churn_baseline" if args.baseline else "churn_bash", baseline),
            ("churn_rust", binary),
        ):
            rows[name] = launches(path, args.groups, args.launches)
        data["rounds"].append(rows)
        print(f"Completed {index + 1}/{args.rounds}", file=sys.stderr, flush=True)
        if args.output:
            args.output.write_text(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()

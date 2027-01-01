#!/usr/bin/env python3
"""Compare socket marks using original NoVPN bundles inside an offline VM.

Use trusted NoVPN-Linux.sh archives (2.0.0-rc.1, 2.1.0-rc.2, rc.3 and rc.4).
With --chains use only rc.3 and rc.4, which support unlabelled descendants.
With --first-socket pass two versions from 2.1 rc.4 to 2.2.4 in ascending order.
No installer runs on the host. A guest with no NIC or disks runs one observer
at a time. KVM is required for measurement. TCG is for smoke testing only.
"""

import argparse
import base64
import hashlib
import io
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess as sp
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import isolated_kernel as lab  # noqa: E402

VERSIONS = ("v2.0.0-rc.1", "v2.1.0-rc.2", "v2.1.0-rc.3", "v2.1.0-rc.4")
NATIVE_CORE = ("v2.2.0-rc.1", "v2.2.0", "v2.2.1", "v2.2.2", "v2.2.3", "v2.2.4", "v2.3.0-rc.1", "v2.3.0", "v2.3.1", "v2.3.2-rc.1", "v2.3.2-rc.2", "v2.3.2-rc.3", "v2.3.2-rc.4", "v2.3.2-rc.5", "v2.3.2-rc.7", "v2.3.2-rc.8", "v2.3.2-rc.9", "v2.3.2", "v2.4.0-rc.3", "v2.4.0-rc.4", "v2.4.0-rc.5", "v2.4.0", "v2.4.1-rc.1", "v2.4.1", "v2.5.0-rc.1", "v2.5.0", "v2.5.1", "v2.6.0")
FIRST = ("v2.1.0-rc.4", "v2.1.0-rc.5", "v2.1.0-rc.6", "v2.1.0-rc.7", "v2.1.0-rc.8", *NATIVE_CORE)
FIRST_CASES = ("pre_marked", "standard", "new_service", "at_commit", "via")
EXTRA = "dirname stat rm mktemp mv head tr".split()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unpack(installer, version, out, *, first=False):
    if installer.stat().st_size > 16 * 1024**2:
        raise ValueError("unexpected installer size")
    data = installer.read_bytes()
    archive = base64.b64decode(data.split(b"<<'NOVPN_PAYLOAD'\n")[1].split(b"\nNOVPN_PAYLOAD\n")[0])
    chk = re.search(rb"(?m)^digest='([0-9a-f]{64})'$", data[:2048])
    if not chk or chk[1].decode() != digest(archive):
        raise ValueError("bundle checksum mismatch")
    files = ["VERSION", "novpn.conf", "bin/novpn-steam-watch"]
    files.append("native/novpn-core" if version in NATIVE_CORE else "bin/novpn-bpf")
    if version != VERSIONS[0]:
        files.append("native/novpn-steam-rs")
    if first:
        files.extend(("bin/novpn-steam-shell", "bin/steam-bridge"))
        if version in FIRST[1:]:
            files.append("native/novpn-first")
    info = {"installer_sha256": digest(data)}
    out.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for name in files:
            meta = tar.getmember(name)
            if not meta.isfile() or meta.size > 4 * 1024**2:
                raise ValueError("invalid bundle entry")
            blob = tar.extractfile(meta).read()
            if name == "VERSION" and blob.decode().strip() != version:
                raise ValueError(f"expected {version} at {installer}")
            target = out / Path(name).name
            target.write_bytes(blob)
            target.chmod(0o755 if "/" in name else 0o644)
            info[name] = digest(blob)
    if version == VERSIONS[0]:
        assert (out / "novpn-steam-watch").read_bytes() == (
            HERE / "fixtures/steam-watch-2.0.sh"
        ).read_bytes()
    return info


def summary(rows, versions):
    results = {}
    for case in sorted({r["case"] for r in rows}):
        table = {}
        for tag in versions:
            samples = [r for r in rows if r["case"] == case and r["version"] == tag]
            times = sorted(r["both_ms"] for r in samples if r["both_ms"] is not None)
            assert samples
            stats = dict(
                attempts=len(samples),
                marked=len(times),
                first_pair_marked=sum(r["initial"] for r in samples),
                first_socket_changed_later=sum(r["changed"] for r in samples),
            )
            if times:
                stats.update(
                    p50_ms=round(statistics.median(times), 3),
                    p95_ms=times[math.ceil(0.95 * len(times)) - 1],
                    min_ms=times[0],
                    max_ms=times[-1],
                )
            table[tag] = stats
        results[case] = table
    return results


def first_summary(rows, versions, cases):
    results = {}
    for case in cases:
        results[case] = {}
        for tag in versions:
            samples = [r for r in rows if r["case"] == case and r["version"] == tag]
            assert samples
            stats = dict(
                attempts=len(samples),
                first_correct=sum(r["initial"] for r in samples),
                held_changed=sum(r["changed"] for r in samples),
            )
            for key in ("first_ms", "move_ms", "after_move_ms", "launch_ms", "launch_cpu_ms"):
                times = sorted(r[key] for r in samples)
                stats[key] = dict(
                    p50=round(statistics.median(times), 3),
                    p95=times[math.ceil(0.95 * len(times)) - 1],
                    maximum=times[-1],
                )
            results[case][tag] = stats
    return results


def benchmark(folder, args):
    versions = VERSIONS[-2:] if args.chains else VERSIONS[: len(args.installers)]
    if args.first_socket:
        tags = []
        for installer in args.installers:
            with installer.open("rb") as stream:
                header = re.search(rb"(?m)^version='(v2\.[12]\.0(?:-rc\.[0-9]+)?)'$", stream.read(2048))
            if not header or header[1].decode() not in FIRST:
                raise ValueError(f"unrecognised first-socket release at {installer}")
            tags.append(header[1].decode())
        versions = tuple(tags)
        if tuple(tag for tag in FIRST if tag in versions) != versions:
            raise ValueError("pass distinct versions in ascending order")
        cases = tuple(case for case in FIRST_CASES if case != "at_commit" or not args.no_race)
    bundles = {}
    for version, path in zip(versions, args.installers, strict=True):
        bundles[version] = unpack(path, version, folder / version, first=args.first_socket)
    root = folder / "root"
    root.mkdir()
    lab.image(root, folder / versions[-1] / "novpn-steam-rs", False, extra_tools=EXTRA, mark_only=True)
    if args.first_socket:
        lab.build_probe(root)
        if "at_commit" in cases and set(versions).intersection(FIRST[2:]):
            lab.build_nft_probe(root)
        (root / "usr/bin/steam-launch-wrapper").symlink_to("game")
    for version in versions:
        shutil.copytree(folder / version, root / version)
    # Restore the real nft tool for timings. Only the dedicated race case
    # temporarily interposes a rendezvous in the guest.
    (root / "usr/bin/nft-real").replace(root / "usr/bin/nft")
    shutil.copyfile(HERE / "mark_guest.py", root / "guest.py")
    cfg = dict(
        versions=versions, blocks=args.blocks, count=args.count, smoke=args.smoke, chains=args.chains
    )
    if args.reverse_order:
        cfg["reverse_order"] = True
    if args.first_socket:
        cfg.update(first_cases=cases, sockets=["TCP4", "UDP4", "TCP6", "UDP6"])
    (root / "lab.json").write_text(json.dumps(cfg))
    cpio = folder / "mark.cpio.zst"
    cmd = "set -eo pipefail; find . -print0 | cpio --quiet --null --owner=0:0 -o -H newc | zstd -1 -q"
    with cpio.open("wb") as fd:
        sp.run(["bash", "-c", cmd], cwd=root, stdout=fd, check=True)
    print("Starting disposable guest", args.accel, args.kernel.name, flush=True)
    command = [
        "qemu-system-x86_64",
        "-no-user-config",
        "-nodefaults",
        "-display",
        "none",
        "-no-reboot",
        "-nic",
        "none",
        "-serial",
        "stdio",
        "-m",
        "768",
        "-smp",
        "2",
        "-accel",
        args.accel,
        "-cpu",
        "host" if args.accel == "kvm" else "max",
        "-kernel",
        str(args.kernel.resolve(strict=True)),
        "-initrd",
        str(cpio),
        "-append",
        "console=ttyS0,115200 rdinit=/init quiet loglevel=3 panic=-1 novpn.lab=1 novpn.marktest=1",
    ]
    timeout = 110 + args.blocks * (90 + args.count * 12)
    serial = folder / "console.log"
    with serial.open("wb") as stream:
        proc = sp.run(command, stdout=stream, stderr=sp.STDOUT, timeout=timeout)
    log = serial.read_text(errors="replace")
    print(log, flush=True)
    if proc.returncode or "Guest exit code 0" not in log or "PASS mark comparison" not in log:
        raise RuntimeError("comparison did not complete")
    rows = [json.loads(line[7:]) for line in log.splitlines() if line.startswith("SAMPLE ")]
    per_version = (
        5 * args.count
        if args.chains
        else 2 * args.count + max(1, args.count // 2) + (3 if args.smoke else 4)
    )
    if args.first_socket:
        per_version = len(cases) * args.count
    expected = args.blocks * len(versions) * per_version
    if len(rows) != expected:
        raise RuntimeError(f"received {len(rows)} samples, expected {expected}")
    cpu = [json.loads(line[6:]) for line in log.splitlines() if line.startswith("WATCH ")]
    pairs = {(v, block) for v in versions for block in range(args.blocks)}
    if len(cpu) != len(pairs) or {(r["version"], r["block"]) for r in cpu} != pairs:
        raise RuntimeError("incomplete observer CPU measurements")
    result = dict(
        kernel=platform.release(),
        acceleration=args.accel,
        vcpu=2,
        config=cfg,
        bundles=bundles,
        summary=first_summary(rows, versions, cases) if args.first_socket else summary(rows, versions),
        watcher_cpu_including_warmup=cpu,
        samples=rows,
    )
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result["summary"], indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installers", nargs="+", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--first-socket",
        action="store_true",
        help="compare two versions (2.1 rc.4 through 2.2.4) through Steam launch hooks",
    )
    modes.add_argument(
        "--chains", action="store_true", help="compare untagged descendant chains on rc.3 and rc.4"
    )
    parser.add_argument(
        "--no-race",
        action="store_true",
        help="omit the injected race and use the uninstrumented system library",
    )
    parser.add_argument(
        "--reverse-order",
        action="store_true",
        help="reverse release order within every block for a control run",
    )
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    parser.add_argument("--blocks", type=int, default=8)
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--kernel", type=Path, default=Path("/usr/lib/modules") / platform.release() / "vmlinuz"
    )
    args = parser.parse_args()
    if (
        os.getuid() == 0
        or platform.machine() != "x86_64"
        or not 1 <= args.blocks <= 12
        or not 1 <= args.count <= 100
    ):
        parser.error("Use a non-root x86_64 Linux account, 1–12 blocks and 1–100 samples per block")
    if args.chains and len(args.installers) != 2:
        parser.error("--chains requires the rc.3 and rc.4 installers, in order")
    if args.first_socket and len(args.installers) != 2:
        parser.error("--first-socket requires two releases from 2.1 rc.4 through 2.2.4, in order")
    if args.no_race and not args.first_socket:
        parser.error("--no-race requires --first-socket")
    if not (args.chains or args.first_socket) and len(args.installers) not in (3, 4):
        parser.error("Pass 2.0.0-rc.1, 2.1.0-rc.2, rc.3 and optionally rc.4, in order")
    if args.accel == "tcg" and not args.smoke:
        parser.error("Use --smoke for emulation")
    if args.smoke:
        args.blocks = args.count = 1
    with tempfile.TemporaryDirectory(prefix="novpn-mark-") as tmp:
        benchmark(Path(tmp), args)


if __name__ == "__main__":
    main()

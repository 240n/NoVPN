#!/usr/bin/env python3
"""Measure a read-only NoVPN observer alongside the existing systemd service."""

import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess as sp
import sys
import tempfile
import time
import zipfile
from pathlib import Path


def installed():
    pattern = f"system-novpn*steam.slice/novpn-steam@{os.getuid()}.service"
    service = next(Path("/sys/fs/cgroup/system.slice").glob(pattern), None)
    if service is None:
        return None
    try:
        usage = (service / "cpu.stat").read_text()
        return (service.stat().st_ino, int(dict(line.split() for line in usage.splitlines())["usage_usec"]))
    except (OSError, ValueError, KeyError):
        return None


def memory_tree(pid):
    total = 0
    queue = [pid]
    seen = set()
    while queue and len(seen) < 32:
        pid = queue.pop()
        if pid in seen:
            continue
        seen.add(pid)
        task = Path("/proc") / str(pid)
        try:
            queue.extend(map(int, (task / f"task/{pid}/children").read_text().split()))
            fields = (task / "smaps_rollup").read_text().splitlines()
            total += next(int(line.split()[1]) for line in fields if line.startswith("Pss:"))
        except (OSError, StopIteration, ValueError):
            continue
    return total


def run(binary, seconds):
    if os.getuid() == 0:
        raise ValueError("Запустите проверку от обычного пользователя без sudo.")
    samples = []
    groups = []
    baseline = installed()
    started = time.monotonic()
    with sp.Popen(
        [binary, "--observe", str(seconds)], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True
    ) as proc:
        while True:
            pid, code, usage = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                proc.returncode = os.waitstatus_to_exitcode(code)
                break
            if value := memory_tree(proc.pid):
                samples.append(value)
            if time.monotonic() > started + seconds + 8:
                proc.kill()
                raise RuntimeError("Наблюдатель не завершил проверку вовремя.")
            time.sleep(min(1, max(0.01, started + seconds - time.monotonic())))
        wall = time.monotonic() - started
        last = installed()
        info = proc.stderr.read()
        if proc.returncode:
            raise RuntimeError(f"Наблюдатель завершился с кодом {proc.returncode}.")
        groups = re.findall(r"Проверок (\d+) · групп (\d+) · игр (\d+)", info)
        if not groups:
            raise RuntimeError("Нет результатов измерения.")
        cpu = usage.ru_utime + usage.ru_stime
        data = dict(
            seconds=round(wall, 4),
            sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
            observations=int(groups[-1][0]),
            groups=int(groups[-1][1]),
            games_observed=int(groups[-1][2]) > 0,
            peak_games=int(groups[-1][2]),
            rust_pss_kib=statistics.median(samples) if samples else None,
            rust_cpu_ms=round(cpu * 1000, 3),
            rust_cpu_percent=round(cpu * 100 / wall, 5),
        )
        if last and baseline and last[0] == baseline[0] and last[1] >= baseline[1]:
            data["installed_cpu_ms"] = (last[1] - baseline[1]) / 1000
            data["installed_cpu_percent"] = round(data["installed_cpu_ms"] / (10 * wall), 5)
        return data


def report(data):
    lines = [
        f"Наблюдение длилось {data['seconds']:.1f} с.",
        f"Rust использовал {data['rust_cpu_percent']:.3f}% одного ядра ({data['rust_cpu_ms']:.1f} мс CPU).",
    ]
    if data["rust_pss_kib"] is not None:
        lines.append(f"Медиана памяти Rust по PSS — {data['rust_pss_kib'] / 1024:.2f} МиБ.")
    if "installed_cpu_percent" in data:
        lines.append(
            f"Установленная служба Steam за это же время использовала {data['installed_cpu_percent']:.3f}% одного ядра."
        )
    lines.append(f"Проверок — {data['observations']}. Групп в сеансе — {data['groups']}.")
    lines.append(
        f"Одновременно распознано игр — {data['peak_games']}."
        if data["peak_games"]
        else "За время проверки игр не обнаружено."
    )
    lines.append(
        "Проверка Rust только наблюдает за процессами. Нагрузка применения правил и FPS игры здесь не измеряются."
    )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Проверка NoVPN Steam на Rust без установки и изменения маршрутов"
    )
    parser.add_argument("--seconds", type=int, default=30, help="длительность от 1 до 600 секунд")
    parser.add_argument("--json", action="store_true", help="вывести результат в формате JSON")
    parser.add_argument("--version", action="store_true", help="показать версию")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 600:
        parser.error("Допустимая длительность от 1 до 600 секунд.")
    gui = (
        not args.json
        and not sys.stdout.isatty()
        and (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))
        and shutil.which("kdialog")
    )
    try:
        with zipfile.ZipFile(sys.argv[0]) as bundle:
            version = bundle.read("VERSION").decode().strip()
            if args.version:
                print("NoVPN Rust Check", version)
                return
            if os.getuid() == 0:
                raise ValueError("Запустите проверку от обычного пользователя без sudo.")
            data = bundle.read("novpn-steam-rs")
            if hashlib.sha256(data).hexdigest() != bundle.read("observer.sha256").decode():
                raise ValueError("Ошибка проверки файла Rust.")
        if not args.json:
            status = f"Наблюдаю за запусками Steam в течение {args.seconds} с. Установка и права администратора не нужны."
            print(status, flush=True)
            if gui:
                sp.run([gui, "--title", "NoVPN · Rust", "--passivepopup", status, "6"], check=False)
        with tempfile.TemporaryDirectory(prefix="novpn-observe-") as directory:
            binary = Path(directory) / "novpn-steam-rs"
            binary.write_bytes(data)
            binary.chmod(0o700)
            result = run(binary, args.seconds)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            text = report(result)
            print(text)
            if gui:
                sp.run([gui, "--title", "NoVPN · Rust", "--msgbox", text], check=False)
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile) as exc:
        text = f"Проверка прервана. {exc}"
        if gui:
            sp.run([gui, "--title", "NoVPN · Rust", "--error", text], check=False)
        raise SystemExit(text) from exc


if __name__ == "__main__":
    main()

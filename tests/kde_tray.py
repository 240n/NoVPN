#!/usr/bin/env python3
"""Check the real KDE tray menu of a manager started by this test only.

Run with an installed or portable manager path. Never activate or exit another
instance. Only the test process and the secondary launches are owned here.
"""

import os
import re
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


def text(*args):
    return sp.check_output(args, timeout=4, text=True, stderr=sp.DEVNULL).strip()


def bus_property(service, name):
    return text(
        "busctl",
        "--user",
        "get-property",
        service,
        "/StatusNotifierItem",
        "org.kde.StatusNotifierItem",
        name,
    )


def registrations():
    return text(
        "qdbus6",
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
        "org.kde.StatusNotifierWatcher.RegisteredStatusNotifierItems",
    ).splitlines()


def owner(service):
    return int(
        text(
            "qdbus6",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.GetConnectionUnixProcessID",
            service,
        )
    )


def menu(service, path, method, *args):
    return text(
        "gdbus",
        "call",
        "--session",
        "--dest",
        service,
        "--object-path",
        path,
        "--method",
        "com.canonical.dbusmenu." + method,
        *args,
    )


def current(pid):
    services = []
    for item in registrations():
        if not item.endswith("/StatusNotifierItem"):
            continue
        service = item.split("/")[0]
        try:
            if owner(service) == pid and bus_property(service, "Id") == 's "NoVPN"':
                services.append(service)
        except sp.CalledProcessError:
            continue
    return services


def check(target):
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    link = runtime / "novpn-manager.sock"
    lock = runtime / "novpn-manager.lock"
    if link.exists() or lock.exists():
        raise SystemExit("A manager may already be running. Test skipped.")
    if not os.getuid() or not target.is_file() or target.name not in ("NoVPN-Desktop.sh", "novpn-manager"):
        raise SystemExit("Run as a normal user with a NoVPN manager path.")
    with tempfile.TemporaryDirectory() as temp:
        flags = dict(
            os.environ,
            XDG_STATE_HOME=temp + "/state",
            XDG_CONFIG_HOME=temp + "/config",
            XDG_DATA_HOME=temp + "/data",
            XDG_CACHE_HOME=temp + "/cache",
        )
        args = [str(target.resolve())]
        with sp.Popen(args, env=flags) as first:
            try:
                due = time.monotonic() + 9
                services = []
                while not services and first.poll() is None and time.monotonic() < due:
                    time.sleep(0.15)
                    services = current(first.pid)
                assert first.poll() is None and len(services) == 1, (first.poll(), services)
                service = services[0]
                print("PASS one real tray icon", service, "PID", first.pid, flush=True)
                for _ in range(2):
                    sp.run(args, env=flags, timeout=5, check=True)
                assert current(first.pid) == [service]
                assert link.is_socket() and int(lock.read_text().splitlines()[0]) == first.pid
                print("PASS two more launches reused the original manager", flush=True)
                path = bus_property(service, "Menu").split('"')[1]
                layout = menu(service, path, "GetLayout", "0", "1", "['label','enabled','visible']")
                match = re.findall(r"\((\d+), \{'label': <'Выйти'>", layout)
                assert len(match) == 1, layout[:600]
                item = match[0]
                assert "Выйти" in menu(service, path, "GetProperty", item, "label")
                assert owner(service) == first.pid and first.poll() is None
                start = time.monotonic()
                menu(service, path, "Event", item, "clicked", "<0>", "0")
                assert first.wait(timeout=6) == 0
                elapsed = time.monotonic() - start
                due = time.monotonic() + 2
                while service + "/StatusNotifierItem" in registrations() and time.monotonic() < due:
                    time.sleep(0.08)
                assert service + "/StatusNotifierItem" not in registrations()
                assert not link.exists() and not lock.exists()
                print(f"PASS KDE Exit, process gone in {elapsed:.3f}s, no icon, socket or lock remains")
            finally:
                if first.poll() is None:
                    first.terminate()
                    first.wait(timeout=4)


if __name__ == "__main__":
    check(Path(sys.argv[1]))

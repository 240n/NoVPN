"""Exercise the actual tray actions and QML close flow without using a desktop.

Usage: python3 -I tests/tray_ui.py dist/NoVPN-Desktop.sh [a second manager path]
All processes share an isolated runtime directory. No live tray is touched.
"""

import os
import subprocess as sp
import sys
import tempfile
import traceback
from pathlib import Path
from unittest.mock import patch


def check(mode, target, second):
    sys.path.insert(0, str(target))
    sys.argv = [str(target)]
    import manager
    from PySide6.QtCore import QMetaObject, QObject, QTimer
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QSystemTrayIcon

    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    sock = runtime / "novpn-manager.sock"
    lock = runtime / "novpn-manager.lock"
    if mode == "crash":
        # Simulate a crash in an isolated runtime without killing any process.
        app = QApplication(sys.argv)
        guard = manager.DesktopInstance(app)
        assert guard.acquire()
        os._exit(0)

    tray_events = []
    successful = False

    class Tray(QSystemTrayIcon):
        def isSystemTrayAvailable(self):
            return True

        def show(self):
            tray_events.append("show")

        def hide(self):
            tray_events.append("hide")

    def exercise(engine):
        nonlocal successful
        try:
            window = engine.rootObjects()[0]
            backend = engine.rootContext().contextProperty("backend")
            tray = QApplication.instance().findChild(Tray)
            menu = tray.contextMenu()
            (quit_action,) = [a for a in menu.actions() if a.objectName() == "trayExit"]
            assert quit_action.text() == ("Quit" if window.property("english") else "Выйти")
            assert window.isVisible() and tray_events == ["show"]
            assert sock.is_socket() and int(lock.read_text().splitlines()[0]) == os.getpid()
            confirm = window.findChild(QObject, "discardChanges")
            assert confirm is not None
            if mode == "close":
                assert window.close()
            else:
                backend.request("hide", {})
                assert not window.isVisible() and tray_events == ["show"]
                if mode == "hidden":
                    quit_action.trigger()
                elif mode == "draft":
                    # The other binary must activate this hidden window and exit.
                    sp.run([str(second)], timeout=4, check=True)
                    QTest.qWait(120)
                    assert window.isVisible() and tray_events == ["show"]
                    for kind in ("apply", "configure", "install"):
                        backend.jobs.add(kind)
                        backend.job.emit(kind, True)
                        backend.request("hide", {})
                        quit_action.trigger()
                        assert window.isVisible() and not confirm.property("visible")
                        assert not window.close() and tray_events == ["show"]
                        backend.jobs.remove(kind)
                        backend.job.emit(kind, False)
                    window.setProperty("changes", {"demo.desktop": 1})
                    assert window.property("pending")
                    backend.request("hide", {})
                    quit_action.trigger()
                    QTest.qWait(100)
                    assert confirm.property("visible") and window.isVisible()
                    QMetaObject.invokeMethod(confirm, "reject")
                    QTest.qWait(220)
                    assert window.property("pending") and window.isVisible()
                    assert not confirm.property("visible") and tray_events == ["show"]
                    assert not window.close()
                    QTest.qWait(100)
                    assert confirm.property("visible")
                    QMetaObject.invokeMethod(confirm, "accept")
                else:
                    raise ValueError(mode)
            assert tray_events[-1] == "hide" and not window.isVisible()
            successful = True
        except BaseException:
            traceback.print_exc()
            QApplication.exit(2)

    original = manager.QQmlApplicationEngine.loadData

    def load(engine, *args):
        original(engine, *args)
        QTimer.singleShot(140, lambda: exercise(engine))
        QTimer.singleShot(8000, lambda: QApplication.exit(3))

    with (
        patch.object(manager, "QSystemTrayIcon", Tray),
        patch.object(manager.QQmlApplicationEngine, "loadData", load),
        patch.object(manager.Manager, "work", lambda *a, **k: None),
        patch.object(manager.Manager, "watch_games", lambda *a: None),
        patch.object(manager.Manager, "scan", lambda *a: None),
        patch.object(manager.Manager, "refresh", lambda *a: None),
    ):
        result = manager.main()
    assert result == 0 and successful, (mode, result)
    assert not lock.exists() and not sock.exists()
    print("PASS", mode, "closed, tray hidden and lock released", flush=True)


def main():
    if len(sys.argv) > 3:
        check(sys.argv[3], Path(sys.argv[1]), Path(sys.argv[2]))
        return
    if len(sys.argv) < 2 or not os.getuid():
        raise SystemExit("Supply an executable NoVPN desktop bundle as a normal user.")
    target = Path(sys.argv[1]).resolve()
    second = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else target
    with tempfile.TemporaryDirectory() as temp:
        runtime = Path(temp, "runtime")
        runtime.mkdir(mode=0o700)
        flags = dict(
            os.environ,
            HOME=temp,
            XDG_RUNTIME_DIR=str(runtime),
            QT_QPA_PLATFORM="offscreen",
            QT_QUICK_BACKEND="software",
            XDG_CONFIG_HOME=temp + "/config",
            XDG_CACHE_HOME=temp + "/cache",
            XDG_STATE_HOME=temp + "/state",
            XDG_DATA_HOME=temp + "/data",
            XDG_DATA_DIRS=temp + "/shared",
            DBUS_SESSION_BUS_ADDRESS="disabled:",
        )
        for mode in ("crash", "draft", "hidden", "close"):
            sp.run(
                [sys.executable, "-I", __file__, target, second, mode], env=flags, timeout=13, check=True
            )
            if mode == "crash":
                assert (runtime / "novpn-manager.sock").is_socket()
                assert (runtime / "novpn-manager.lock").exists()


if __name__ == "__main__":
    main()

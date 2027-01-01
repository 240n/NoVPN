"""Offscreen, unprivileged update handoff. No installation or release requests.

A test-only bootstrap runs both sides of exec in the same process, using the
real packaged Qt manager, a private lock and synthetic installer responses.
"""
from contextlib import ExitStack
from pathlib import Path
import os
import subprocess as sp
import sys
import tempfile
import traceback
from unittest.mock import patch

CASES = ("window", "tray", "minimized", "tray-lost", "cancel", "broken", "stale", "dirty", "exec-error")
HERE = Path(__file__).resolve()


def exercise(bundle, case, resume):
    assert case in CASES and __debug__ and os.getuid()
    sys.path.insert(0, str(bundle))
    sys.argv = [str(bundle), *resume]
    import manager
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QSystemTrayIcon
    from PySide6.QtTest import QTest

    target_tag = manager.VERSION
    real_exec = os.execv
    base = Path.home()
    assert base.name.startswith("novpn-qt-") and (base / "test-only").is_file()
    run = base / "runtime"
    lock, sock = run / "novpn-manager.lock", run / "novpn-manager.sock"
    flag = base / "pid"
    current = base / "VERSION"
    available = not (resume and case == "tray-lost")
    desired = {"window": 7, "minimized": 9, "tray": 10, "tray-lost": 1}.get(case, 7)
    expected_language = "en" if case in ("window", "tray", "cancel", "dirty", "broken") else "ru"
    prefs = base / "state" / "novpn" / "preferences.json"
    if not resume:
        prefs.parent.mkdir(parents=True, exist_ok=True)
        prefs.write_text('{"language":"' + expected_language + '"}')
    mode = "tray" if case == "tray-lost" else case
    ok = False
    icons = []
    calls = []

    class Tray(QSystemTrayIcon):
        def isSystemTrayAvailable(self):
            return available

        def show(self):
            icons.append("show")

        def hide(self):
            icons.append("hide")

    def install(*_, language):
        assert language == expected_language
        assert not resume
        calls.append("install")
        if case == "cancel":
            raise ValueError("Установка отменена.")
        current.write_text("v2.2.4" if case == "stale" else target_tag)
        return target_tag

    def proof(tag):
        assert tag == target_tag
        if case == "broken":
            raise ValueError("Incomplete package")
        return ["fixture", 0o755, 10]

    def handoff(path, args):
        # Never pass the original program to the actual exec. Re-enter
        # only this fixture so the second window also has test-only hooks.
        try:
            assert not resume and case in (*CASES[:4], "exec-error")
            assert not lock.exists() and not sock.exists() and icons[-1] == "hide"
            assert path == "/usr/local/bin/novpn-manager"
            expect = mode if case != "exec-error" else "window"
            assert args == [path, "--after-update", target_tag, str(desired), expect], args
            assert calls == ["install"]
        except BaseException:
            traceback.print_exc()
            os._exit(5)
        calls.append("exec")
        if case == "exec-error":
            raise OSError("test failure")
        flag.write_text(str(os.getpid()))
        real_exec(sys.executable, [sys.executable, "-IB", str(HERE), str(bundle), case, *args[1:]])

    def run_case(engine):
        nonlocal ok
        try:
            window = engine.rootObjects()[0]
            mgr = engine.rootContext().contextProperty("backend")
            assert window.property("english") == (expected_language == "en")
            assert sock.is_socket() and int(lock.read_text().splitlines()[0]) == os.getpid()
            if resume:
                assert flag.read_text() == str(os.getpid())
                assert icons == (["show"] if available else [])
                assert window.property("page") == desired
                assert window.isVisible() == (case != "tray")
                assert not calls and not window.property("busy")
                if case == "minimized":
                    assert window.visibility() == manager.QWindow.Visibility.Minimized
                if case == "tray":
                    mgr.hideWindow.emit()
                    sp.run([str(bundle)], check=True, timeout=4)
                    QTest.qWait(120)
                    assert window.isVisible() and icons == ["show"]
            else:
                assert window.isVisible() and icons == ["show"]
                window.setProperty("page", desired)
                if mode == "tray":
                    mgr.request("hide", {})
                    assert not window.isVisible()
                if mode == "minimized":
                    window.showMinimized()
                if case == "dirty":
                    window.setProperty("dirty", True)
                if case == "window":
                    mgr.release = dict(available=True, newer=True, tag=target_tag, revision="release-137")
                    mgr.request("install", dict(tag=target_tag, revision="release-137"))
                else:
                    mgr.request("install", dict(local=True))
                for _ in range(160):
                    QTest.qWait(15)
                    if "install" not in mgr.jobs:
                        break
                assert case not in CASES[:4], (case, window.property("note"), calls, mgr.jobs)
                assert "install" not in mgr.jobs and window.isVisible() and not window.property("busy")
                assert lock.is_file() and sock.is_socket() and window.property("error")
                assert icons == (["show", "hide", "show"] if case == "exec-error" else ["show"]), icons
                assert calls == (["install", "exec"] if case == "exec-error" else ["install"])
                assert not flag.exists()
                if case == "dirty":
                    assert window.property("dirty")
                    window.setProperty("dirty", False)
                mgr.sync_installation(force=True)
                QTest.qWait(100)
                assert window.isVisible() and calls.count("exec") == int(case == "exec-error")
            mgr.request("exit", {})
            ok = True
        except BaseException:
            traceback.print_exc()
            QApplication.exit(2)

    original = manager.QQmlApplicationEngine.loadData

    def load(engine, *args):
        original(engine, *args)
        QTimer.singleShot(160, lambda: run_case(engine))
        QTimer.singleShot(8000, lambda: QApplication.exit(3))

    with ExitStack() as stack:
        def mock(obj, name, value):
            stack.enter_context(patch.object(obj, name, value))

        mock(manager, "QSystemTrayIcon", Tray)
        mock(manager.QQmlApplicationEngine, "loadData", load)
        mock(manager, "installed_manager_proof", proof)
        mock(manager.integrity, "fixed_issue", lambda p, x: "")
        if case == "window" and not resume:
            mock(manager, "VERSION", "v2.3.0")
        mock(manager.updates, "INSTALLED", current)
        mock(manager.updates, "install_local", install)
        mock(manager.updates, "install_release", install)
        mock(manager.os, "execv", handoff)
        # No reads of the user's installation, no system changes.
        mock(manager.os, "access", lambda *args: True)
        for key in ("scan", "refresh", "refresh_library", "watch_games", "check_periodic", "check_browsers"):
            mock(manager.Manager, key, lambda *_: None)
        code = manager.main()
    assert ok and code == 0 and not lock.exists() and not sock.exists()
    print("PASS restart", case, flush=True)


if __name__ == "__main__":
    bundle = Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv) > 2:
        exercise(bundle, sys.argv[2], sys.argv[3:])
    else:
        for case in CASES:
            with tempfile.TemporaryDirectory(prefix="novpn-qt-") as home:
                root = Path(home)
                (root / "runtime").mkdir(mode=0o700)
                (root / "test-only").touch()
                env = dict(os.environ, HOME=home, QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software",
                           XDG_RUNTIME_DIR=home + "/runtime", XDG_CONFIG_HOME=home + "/config",
                           XDG_STATE_HOME=home + "/state", XDG_CACHE_HOME=home + "/cache",
                           XDG_DATA_HOME=home + "/data", XDG_DATA_DIRS=home + "/share",
                           DBUS_SESSION_BUS_ADDRESS="disabled:")
                sp.run([sys.executable, "-IB", HERE, bundle, case], check=True, timeout=14, env=env)

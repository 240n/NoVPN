"""Verify that the distribution window cannot start lab tools or create a second tray."""
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
import desktop_ui as ui


def exercise(window):
    root = window.contentItem()
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    ui.wait(lambda: window.property("installerWindow"))
    assert not window.property("integratedBuild")
    assert (runtime / "novpn-manager.sock").is_socket()
    assert not (runtime / "novpn-joy-manager.sock").exists()
    ui.wait(lambda: ui.find(root, "nav-10"))
    button = ui.find(root, "nav-10")
    point = button.mapToScene(ui.QPointF(button.width()/2, button.height()/2)).toPoint()
    ui.QTest.mouseClick(window, ui.Qt.LeftButton, ui.Qt.NoModifier, point)
    ui.wait(lambda: window.property("page") == 10)
    hint = ui.find(root, "steamInstallHint")
    assert hint and hint.isVisible() and "Дополнительно" in hint.property("text")
    for key in ("joySettingsSwitch", "openJoy"):
        btn = ui.find(root, key)
        assert not btn or not btn.isVisible()
    # The second path points at the exact installed manager inside a test
    # namespace. There must still be a single lock holder and a single tray.
    if os.environ.get("TEST_DUAL_LAUNCH") == "1":
        subprocess.run(["/usr/local/bin/novpn-manager"], check=True, timeout=5)
        ui.QTest.qWait(170)
        assert window.isVisible()
        assert int((runtime / "novpn-manager.lock").read_text().splitlines()[0]) == os.getpid()
    print("PASS installer hint, shared manager lock and no uninstalled Steam actions")


if __name__ == "__main__":
    assert len(sys.argv) == 1 and ui.manager.PIN
    with patch.object(ui.manager.joy, "call", side_effect=AssertionError) as forbidden:
        ui.main(exercise)
        forbidden.assert_not_called()

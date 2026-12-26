"""Exercise browser checks and notifications in an isolated offscreen Qt session."""

import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_ui as ui
from PySide6.QtCore import QMetaObject
from PySide6.QtQml import QQmlEngine
from PySide6.QtTest import QTest


def exercise(w):
    backend = QQmlEngine.contextForObject(w).contextProperty("backend")
    notices = []
    backend.notify.connect(notices.append)
    records = []

    def data(core, known):
        return {"rows": [r.copy() for r in records]}

    def item(name):
        return ui.find(w.contentItem(), name)

    def click(name):
        ui.wait(lambda: item(name) and item(name).isEnabled())
        assert QMetaObject.invokeMethod(item(name), "click")
        QTest.qWait(120)

    def report():
        value = w.property("browserRows")
        return value.toVariant() if hasattr(value, "toVariant") else value

    with patch.object(ui.manager, "browser_sample", side_effect=data) as probe:
        w.resize(930, 640)
        click("nav-2")
        click("browserReport")
        assert w.property("browserView")
        assert not report() and not notices
        record = dict(
            pid=42,
            start="1024",
            scope="novpn-42.scope",
            name="Test",
            file="test",
            chrome="150.0.7871.250",
            electron="43.8.7",
            escaped=0,
            strict=False,
        )
        records.append(record)
        marker = backend.browser_dir / "sample"
        marker.touch()
        ui.wait(lambda: item("browser-42"))
        assert "Electron 43.8.7" in report()[0]["engine"]
        assert not item("browserWarning-42") and not notices
        record.update(escaped=52, chrome="", electron="")
        click("recheckBrowsers")
        assert not notices and not item("browserWarning-42")
        ui.wait(lambda: item("browserWarning-42"))
        assert len(notices) == 1 and "PID 52" in notices[0] and "43.8.7" in notices[0]
        assert w.property("browserIssues") == 1
        click("recheckBrowsers")
        assert len(notices) == 1
        record.update(escaped=0)
        click("recheckBrowsers")
        ui.wait(lambda: not item("browserWarning-42"))
        assert not w.property("browserIssues")
        click("browserReport")
        click("nav-7")
        click("browserAlerts")
        assert backend.library.preferences()["browserAlerts"] is False
        record.update(start="2031", escaped=42, strict=True, file="changed")
        w.hide()
        backend.check_browsers()
        ui.wait(lambda: w.property("browserIssues") == 1)
        assert len(notices) == 1
        w.show()
        click("nav-2")
        click("browserReport")
        assert "Отдельный DNS" in item("browserWarning-42").property("message")
        assert "неизвестна" in report()[0]["engine"]
        marker.unlink()
        ui.wait(lambda: not report())
        probe.reset_mock()
        backend.check_browsers()
        probe.assert_not_called()
        print("PASS Qt browser launch, cache, persistent mismatch, deduplication, mute, exit, idle")


if __name__ == "__main__":
    ui.main(exercise)

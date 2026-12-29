"""Exercise the actual QML buttons with fake responses, no Steam or network."""
import os
from pathlib import Path
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import joy_ui as base
from joy_ui import joy, ui
from test_downloads import sample

requests = []
selection = {"ttl":0, "resets":0}


def command(action, args=()):
    info = base.command(action, args)
    if action == "plan":
        info["downloadTtl"] = selection["ttl"]
    return info


def forget():
    selection["resets"] += 1
    selection["ttl"] = 0
    return {"cleared": True}


def manual(request, cancelled):
    assert request == ["direct", "steam-downloads"] and not cancelled.is_set()
    requests.append(tuple(request))
    time.sleep(.28)
    value = sample()
    if len(requests) == 1:
        value["source"] = "directory"
    if len(requests) == 2:
        value["rows"] = value["rows"][:2]
        value["state"] = "empty"
    if len(requests) == 3:
        raise ValueError("Нет подтверждения прямого маршрута.")
    if len(requests) == 4:
        value.update(state="offline", via="dot")
    if len(requests) == 5:
        value.update(state="offline", via="dot", source="examples", examples=True, rows=[
            dict(host="cache5-fra1.steamcontent.com", status="dns"),
            dict(host="cache9-tyo3.steamcontent.com", status="dns")
        ])
    if len(requests) == 6:
        value["rows"][1]["host"] = "x"*63+".cdn.steampipe.steamcontent.com"
    selection["ttl"] = 580 if value["state"]=="saved" else 0
    return ui.manager.diag.download_report(value)


def exercise(w):
    def get(name):
        return ui.find(w.contentItem(), name)

    def click(name):
        ui.wait(lambda: get(name) and get(name).isEnabled(), 6)
        b = get(name)
        pt = b.mapToScene(ui.QPointF(b.width()/2, b.height()/2)).toPoint()
        assert 0 < pt.x() < w.width() and 0 < pt.y() < w.height(), (name, pt, w.size())
        ui.QTest.mouseClick(w, ui.Qt.LeftButton, ui.Qt.NoModifier, pt)
        ui.QTest.qWait(80)

    def ready():
        ui.wait(lambda: w.property("joyReady") and not w.property("busy"), 6)

    def run():
        with patch.object(joy, "INSTALLED", True):
            click("downloadCheck")
            assert w.property("checkingDownloads") and not get("downloadCheck").isEnabled()
            assert not get("joySwitch").isEnabled()
        # The re-read of the plan uses the real source-tree helper.
        ready()

    def shoot(name):
        path = os.environ.get("DOWNLOAD_PREVIEW")
        ui.QTest.qWait(120)
        if path:
            assert w.grabWindow().save(str(Path(path)/f"{name}.png"))

    ready()
    assert not get("downloadCheck")
    w.setProperty("integratedBuild", True)
    w.setProperty("dark", True)
    w.resize(1020, 740)
    ready()
    click("nav-10")
    ready()
    assert get("openJoy") and not requests
    click("openJoy")
    ready()
    assert get("downloadCheck") and not requests
    assert "список у Valve через VPN" in get("downloadMessage").property("text")
    shoot("before")
    assert not requests and not w.property("joyEnabled")
    click("joySwitch")
    ready()
    assert w.property("joyEnabled") and not requests
    click("joySwitch")
    ready()
    assert not requests
    print("PASS open, enable and disable with no probe", flush=True)
    run()
    assert len(requests) == 1 and not w.property("joyEnabled")
    assert "каталога Valve" in get("downloadSource").property("text")
    assert "через VPN" in get("downloadSource").property("text")
    assert "1 из 2" in get("downloadSummary").property("text")
    assert "2 из 3" in get("downloadSummary").property("text")
    click("downloadExpand")
    assert get("downloadRow-3") and not get("downloadRow-4")
    w.resize(930,640)
    w.setProperty("dark", False)
    shoot("before-detail")
    for name in ("downloadSummary", "downloadMessage"):
        assert not get(name).property("truncated")
    click("downloadExpand")
    w.setProperty("dark", True)
    w.resize(1120,830)
    base.state["automatic"] = "on"
    click("joySwitch")
    ready()
    assert w.property("joyEnabled") and len(requests) == 1
    click("downloadExpand")
    shoot("result")
    assert get("downloadUntil") and get("downloadForget")
    selection["ttl"] = 0
    base.state["vpn"] = "tun2"
    click("refreshPage")
    ready()
    # The source-tree fixture identifies as portable after every full refresh.
    w.setProperty("integratedBuild", True)
    ui.QTest.qWait(120)
    assert "Сеть изменилась" in get("downloadMessage").property("text")
    assert len(requests) == 1
    print("PASS manual check before enabling, existing preference and stale route", flush=True)
    run()
    assert "0 из 2" in get("downloadSummary").property("text") and get("downloadRow-1")
    shoot("failed")
    run()
    assert not get("downloadSummary") and "Нет подтверждения" in get("downloadMessage").property("text")
    run()
    assert "без VPN" in get("downloadMessage").property("text")
    assert len(requests) == 4 and w.property("joyEnabled")
    run()
    assert "0 из 2" in get("downloadSummary").property("text")
    assert "0 из 0" not in get("downloadSummary").property("text")
    assert get("downloadExamples") and not get("downloadSource")
    shoot("examples")
    run()
    assert not get("downloadExamples") and "из журнала" in get("downloadSource").property("text")
    print("PASS directory via VPN, built-in offline examples and previous download history", flush=True)
    click("downloadExpand")
    w.resize(930,640)
    ui.QTest.qWait(170)
    for i in range(4):
        row = get(f"downloadRow-{i}")
        assert row and row.width() <= 700, (i,row)
    assert len(requests)==6
    click("downloadExpand")
    assert get("downloadUntil") and get("downloadForget")
    # Simulate reopening the window: the local report is gone and only a
    # remaining duration is available from the active profile.
    w.setProperty("joyDownloads", {})
    selection["ttl"]=85
    click("refreshPage")
    ready()
    w.setProperty("integratedBuild", True)
    ui.QTest.qWait(120)
    assert "предыдущей проверке" in get("downloadMessage").property("text")
    with patch.object(joy, "INSTALLED", True), patch.object(joy, "forget_downloads", forget):
        click("downloadForget")
        ready()
    assert "восстановлен" in get("downloadMessage").property("text")
    assert not get("downloadForget") and selection["resets"] == 1 and len(requests)==6
    print("PASS restored timer and manual reset without a connection",flush=True)
    print("PASS DNS-only failures, fallback label and maximum hostname length",flush=True)
    assert not ui.messages, ui.messages
    print("PASS repeated manual check while on, timeout, error and offline preview", flush=True)


if __name__ == "__main__":
    base.state["automatic"] = "off"
    with (patch.object(joy,"call",command),
          patch.object(ui.manager.diag,"connection",manual),
          patch.object(ui.manager.updates,"check",side_effect=AssertionError)):
        ui.main(exercise, base.setup, True)

"""Offscreen interaction test for the actual client, with no administrator calls."""
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_ui as ui
from PySide6.QtCore import QPointF, Qt
from PySide6.QtTest import QTest

manager = ui.manager
calls = []


def connection(request, cancelled, embedded):
    calls.append(request)
    if len(calls) == 1:
        if not cancelled.wait(4):
            raise AssertionError("stop was not requested")
        return {"cancelled": True}
    fixture = os.getenv("NOVPN_UI_REPORT")
    if fixture:
        return dict(json.loads(Path(fixture).read_text()), time=time.strftime("%H:%M:%S", time.localtime(Path(fixture).stat().st_mtime)))
    return dict(severity="warning", title="Второй узел связи Steam ответил", reason="Ответил второй узел.",
                action="Повторите тест позже.", mode="Напрямую", elapsedMs=550, time="16:00:00",
                outputs=["lan"], rows=[dict(title="Магазин", path="Напрямую", result="HTTP 200",
                                             status="ok", ms=100)],
                attempts=[dict(target="example.org", result="HTTP 200", ms=100, device="lan",
                               dnsMs=12, tcpMs=15, tlsMs=17, queries=1)])


def status():
    return dict(tag=manager.VERSION, count=40, changed=1, signed=True, settings=0, repairable=True,
                warning="", rows=[dict(title="/usr/local/lib/novpn/novpn-diagnose", value="Отсутствует")])


def exercise(w):
    if os.getenv("NOVPN_UI_DARK"):
        w.setProperty("dark",True)
    def control(name):
        ui.wait(lambda: ui.find(w.contentItem(), name))
        return ui.find(w.contentItem(), name)

    def click(name):
        item = control(name)
        assert item.isEnabled(), name + " disabled"
        def position():
            return item.mapToScene(QPointF(item.width()/2, item.height()/2)).toPoint()
        point = position()
        if not 35 < point.y() < w.height()-70:
            parent = item.parentItem()
            while parent and parent.metaObject().indexOfProperty("contentY") < 0:
                parent = parent.parentItem()
            assert parent is not None, (name,point)
            limit = parent.property("contentHeight") - parent.height()
            parent.setProperty("contentY", min(limit, max(0, parent.property("contentY")+point.y()-w.height()/2)))
            QTest.qWait(120)
            point = position()
        assert 0 < point.y() < w.height() and 0 < point.x() < w.width(), (name,point)
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, point)
        QTest.qWait(145)

    def grab(name):
        if folder := os.getenv("NOVPN_UI_SHOTS"):
            QTest.qWait(100)
            assert w.grabWindow().save(str(Path(folder)/(name + ".png")))

    w.resize(930,640)
    QTest.qWait(100)
    click("nav-2")
    grab("activity-small")
    click("activityTest")
    assert w.property("page")==3 and w.property("testKey")=="steam.desktop"
    assert not control("testMode").isEnabled()
    click("startConnection")
    click("dialogCancel")
    assert not calls
    click("startConnection")
    click("dialogAction")
    ui.wait(lambda: calls)
    click("startConnection")
    ui.wait(lambda: control("startConnection").property("text")=="Проверить")
    click("nav-0")
    click("probe-demo.desktop")
    assert w.property("testKey")=="demo.desktop"
    assert control("testHost").isVisible() and not control("startConnection").isEnabled()
    click("testApp")
    QTest.keyClick(w, Qt.Key_Home)
    QTest.keyClick(w, Qt.Key_Return)
    QTest.qWait(120)
    assert w.property("testKey")=="" and control("testMode").isEnabled()
    click("testMode")
    QTest.keyClick(w, Qt.Key_Home)
    QTest.keyClick(w, Qt.Key_Down)
    QTest.keyClick(w, Qt.Key_Return)
    QTest.qWait(120)
    assert control("testMode").property("currentIndex")==1
    click("startConnection")
    click("dialogAction")
    ui.wait(lambda: len(calls)==2)
    assert calls==[["system","steam"], ["direct","steam"]],calls
    grab("diagnostics-small")
    w.resize(1120,1050)
    QTest.qWait(200)
    grab("diagnostics")
    click("connectionDetails")
    assert control("connectionDetails").property("checked")
    print("PASS connection from activity and rule, cancel, stop, manual selection, table and details")
    click("nav-8")
    assert control("keepData").property("checked")
    click("checkIntegrity")
    assert control("repairFiles").isEnabled()
    w.resize(1120,800)
    QTest.qWait(150)
    grab("maintenance")
    click("repairFiles")
    click("dialogCancel")
    manager.maintenance.repair.assert_not_called()
    click("repairFiles")
    click("dialogAction")
    ui.wait(lambda: manager.maintenance.repair.call_count == 1 and not w.property("busy"))
    assert not ui.find(w.contentItem(),"repairFiles")
    click("removeSystem")
    manager.maintenance.preview.assert_called_once()
    assert manager.maintenance.preview.call_args.args[1] is False
    assert control("confirmRemoval").isEnabled()
    click("cancelRemoval")
    manager.maintenance.remove.assert_not_called()
    w.resize(930,640)
    QTest.qWait(150)
    grab("maintenance-small")
    click("eraseData")
    assert not control("keepData").property("checked")
    click("removeSystem")
    assert not control("confirmRemoval").isEnabled()
    grab("purge-small")
    control("eraseWord").setProperty("text","удалить")
    assert not control("confirmRemoval").isEnabled()
    control("eraseWord").setProperty("text","УДАЛИТЬ")
    click("confirmRemoval")
    ui.wait(lambda: manager.maintenance.remove.call_count==1 and not w.property("busy"))
    assert manager.maintenance.remove.call_args.args[-1]=="УДАЛИТЬ"
    assert control("finishRemoval").isEnabled()
    print("PASS integrity, repair confirmation, keep by default, cancel and separate purge confirmation")
    if ui.messages:
        raise AssertionError(ui.messages)


def preview(client, purge):
    return dict(tag=manager.VERSION, shortcuts=3, startup=1, token="test", purge=purge, count=22,
                state="~/.local/state/novpn", games="~/.local/share/novpn/steam")


def repair(*args):
    time.sleep(.25)
    return dict(status(), changed=0, rows=[], message="Повторная проверка пройдена.", repairable=False)


if __name__=="__main__":
    with (
        patch.object(manager.diag,"connection",side_effect=connection),
        patch.object(manager.integrity,"check",return_value=status()),
        patch.object(manager.maintenance,"preview",side_effect=preview),
        patch.object(manager.maintenance,"repair",side_effect=repair),
        patch.object(manager.maintenance,"remove",return_value=dict(removed=True,purge=True,remaining=[],message="NoVPN удалён.")),
        patch.object(manager.maintenance,"_admin",side_effect=AssertionError("unexpected admin call")),
    ):
        ui.main(exercise)

"""Offscreen UI, real controls. No host routing changes, profiles or DNS queries."""
import json
import os
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import desktop_ui as ui
from desktop_ui import QPointF, QTest, Qt, manager, wait
from PySide6.QtQml import QQmlEngine


def commands():
    base = dict(auto=True, iface="", domains="", adapterDnsTls=True, happDns=True, happDirect="Vk.Ru full:ONE.com .RU")
    with (patch.object(manager, "available_network", return_value=True),
          patch.object(manager, "adapter_dns_available", return_value=True),
          patch.object(manager, "happ_dns_available", return_value=True) as ready,
          patch.object(manager.shutil, "which", return_value="/mock/pkexec"),
          patch.object(manager.sp, "run") as process):
        process.return_value.returncode = 0
        manager.apply_network(base)
        args = process.call_args
        assert args.args[0][-5:] == ["--adapter-dns-tls", "1", "--happ-dns", "1", "--happ-rules-stdin"]
        assert args.kwargs["input"] == "full:one.com ru vk.ru" and "vk.ru" not in repr(args.args).lower()
        assert "stdin" not in args.kwargs
        manager.apply_network(dict(base, adapterDnsTls=False, happDns=False))
        assert process.call_args.args[0][-4:] == ["0", "--happ-dns", "0", "--happ-rules-stdin"]
        for diff in ({"adapterDnsTls": False}, {"happDns": "1"}, {"happDirect": "domain:..ru"},
                     {"happDirect": "ok.com\nNOVPN_BPF=0"}, {"happDirect": None}, {"happDirect": 12}):
            try:
                manager.apply_network(dict(base, **diff))
            except ValueError:
                continue
            raise AssertionError(diff)
        ready.return_value = False
        for action in (lambda: manager.apply_network(base), manager.import_happ):
            try:
                action()
            except ValueError:
                continue
            raise AssertionError("old service accepted")
        assert process.call_count == 2
        ready.return_value = True
        value = dict(rules="ru vk.com", count=2, hasIp=True, geo=True)
        process.return_value.stdout = json.dumps(value).encode()
        assert manager.import_happ() == value
        assert process.call_args.args[0] == [str(manager.diag.DIAGNOSE), "--happ-dns-rules"]
        for raw in (dict(value, count=3), dict(value, rules="* vk.com"), dict(value, rules=None)):
            process.return_value.stdout = json.dumps(raw).encode()
            try:
                manager.import_happ()
            except ValueError:
                continue
            raise AssertionError(raw)
    print("PASS typed input over stdin, old service safety, import only as user and no partial list")


def exercise(w):
    def control(name):
        wait(lambda: ui.find(w.contentItem(), name))
        return ui.find(w.contentItem(), name)

    def center(name):
        btn = control(name)
        p = btn.parentItem()
        while p and p.property("contentY") is None:
            p = p.parentItem()
        if p:
            before = p.property("contentY")
            delta = btn.mapToItem(p, QPointF(0, btn.height()/2)).y() - p.height()/2
            p.setProperty("contentY", min(max(0, p.property("contentHeight")-p.height()), max(0, before+delta)))
            QTest.qWait(120)

    def click(name):
        center(name)
        btn = control(name)
        assert btn.isEnabled(), name + " disabled"
        pos = btn.mapToScene(QPointF(btn.width()/2, btn.height()/2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width(), (name, pos)
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(140)

    def screenshot(label):
        if dest := os.getenv("NOVPN_PREVIEW"):
            QTest.qWait(150)
            assert w.grabWindow().save(str(Path(dest) / ("happ-"+label+".png")))

    def variant(name):
        x = w.property(name)
        return x.toVariant() if hasattr(x, "toVariant") else x

    changes, imports = [], []
    state = dict(interfaces=["lan"], records=[], iface="lan", auto=True, domains="", dnsTls=False,
                 canAdapterDns=True, adapterDnsTls=False, canHappDns=True, happDns=False,
                 happDirect="", happState="online")
    many = " ".join(sorted(["ru","vk.com"]+["full:site%d.test"%i for i in range(1160)]))

    def apply(data):
        changes.append(data)
        state.update(data)
        return {"message":"Тестовый профиль изменён."}

    def snapshot():
        imports.append(True)
        return dict(rules=many, count=1162, hasIp=True, geo=True)

    def network():
        return dict(iface="lan", dnsTls=state["adapterDnsTls"], good=True,
                    adapterDnsTls=state["adapterDnsTls"], regular="happ-xray",
                    happDns=state["happDns"], happState=state["happState"],
                    state="Маршрут совпал", direct="lan", dnsOk=True, rows=[])

    with ExitStack() as stack:
        for obj, name, fun in [
            (manager, "network_settings", state.copy),
            (manager, "apply_network", apply),
            (manager, "import_happ", snapshot),
            (manager.diag, "diagnostics", network),
            (manager.diag, "extra_checks", lambda: []),
        ]:
            stack.enter_context(patch.object(obj, name, fun))
        w.resize(1060, 875)
        click("nav-3")
        wait(lambda: variant("config").get("canHappDns"))
        click("nav-4")
        assert not w.property("happDns") and not imports
        assert not control("dnsAutoMode").property("selected")
        click("adapterDnsSwitch")
        assert w.property("autoDns") and not w.property("happDns")
        assert control("dnsAutoMode").property("selected")
        assert not control("happDnsSwitch").property("selected")
        assert not ui.find(w.contentItem(), "happImport")
        assert "VPN" in control("dnsAutoPolicy").property("text")
        click("resetDraft")
        assert not w.property("adapterDnsTls") and not w.property("dirty")
        assert not imports and not changes
        click("happDnsSwitch")
        assert w.property("happDns") and w.property("adapterDnsTls") and w.property("dirty")
        assert not imports and not changes and w.property("happCount") == 0
        click("happVk")
        assert w.property("happCount") == 7
        center("happImport")
        screenshot("draft")
        click("happImport")
        wait(lambda: w.property("happCount") == 1162)
        assert len(imports) == 1 and not changes
        assert "IP" in control("happImportNote").property("text")
        screenshot("snapshot")
        w.resize(w.minimumWidth(), w.minimumHeight())
        QTest.qWait(150)
        center("happImport")
        screenshot("small")
        click("configure")
        screenshot("prompt")
        click("dialogCancel")
        assert not changes and w.property("dirty")
        click("resetDraft")
        assert not w.property("happDns") and not w.property("dirty")
        click("happDnsSwitch")
        click("happImport")
        # The second import is also asynchronous. Wait for the model and
        # action, including when a guest is busy compiling or testing.
        wait(lambda: len(imports) == 2 and w.property("happCount") == 1162
             and control("configure").isEnabled())
        click("configure")
        click("dialogAction")
        wait(lambda: len(changes)==1 and not w.property("dirty") and variant("config").get("happDns"))
        assert changes[0]["happDirect"] == many and changes[0]["adapterDnsTls"]
        assert w.property("happDns") and not w.property("happEdited")
        backend = QQmlEngine.contextForObject(w).contextProperty("backend")
        legacy = dict(auto=True, iface="lan", domains="", adapterDnsTls=False)
        backend.emit("draft", **legacy)
        assert w.property("adapterDnsTls") and w.property("happDns") and not w.property("dirty")
        print("PASS snapshot, 1162 names, cancel, reset, consent, minimum width and safe legacy backup")
        for client, expected in (("happ", "Happ"), ("sing-box", "sing-box"),
                                 ("amneziawg", "AmneziaWG"), ("awg-go", "AmneziaWG-Go"),
                                 ("unknown", "Проверьте сеть")):
            state["happState"] = client
            backend.emit("network", **network())
            wait(lambda: expected == control("happDnsStatus").property("text"))
            if client in ("sing-box","awg-go","unknown"):
                center("happDnsSwitch")
                screenshot(client)
        print("PASS DNS modes, Happ, sing-box, both AWG drivers and ambiguous state")
        state["happState"] = "offline"
        backend.emit("network", **network())
        assert "отключён" in control("happDnsStatus").property("text")
        backend.emit("draft", **dict(legacy,adapterDnsTls=True,happDirect="new.test",happDns=True))
        assert w.property("dirty") and w.property("happDirect")=="new.test"
        click("configure")
        click("dialogAction")
        wait(lambda: len(changes)==2 and not w.property("dirty") and variant("config").get("happDirect")=="new.test")
        assert changes[-1]["happDns"] and changes[-1]["adapterDnsTls"]
        clicks = len(imports)
        click("dnsAutoMode")
        assert w.property("autoDns") and w.property("happEdited") and w.property("dirty")
        assert not ui.find(w.contentItem(), "happImport")
        assert not ui.find(w.contentItem(), "happDnsStatus")
        click("configure")
        assert "Авто" in control("dialogDescription").property("text")
        click("dialogCancel")
        assert state["happDns"] and len(changes)==2
        click("resetDraft")
        assert w.property("happDns") and not w.property("dirty")
        click("dnsAutoMode")
        click("configure")
        click("dialogAction")
        wait(lambda: len(changes)==3 and not w.property("dirty") and not variant("config").get("happDns"))
        assert w.property("autoDns") and len(imports)==clicks
        assert changes[-1]["happDns"] is False and changes[-1]["adapterDnsTls"] is True
        assert changes[-1]["happDirect"] == "new.test"
        center("dnsAutoMode")
        screenshot("auto-small")
        w.resize(1080, 900)
        QTest.qWait(170)
        w.setProperty("note", "")
        center("dnsAutoMode")
        screenshot("auto")
        click("happDnsSwitch")
        assert w.property("happDirect")=="new.test" and not w.property("autoDns")
        click("resetDraft")
        assert w.property("autoDns") and len(imports)==clicks
        print("PASS automatic by default, cancel, split to automatic, saved list, no implicit import")
        click("happDnsSwitch")
        click("configure")
        click("dialogAction")
        wait(lambda: len(changes)==4 and not w.property("dirty") and variant("config").get("happDns"))
        click("adapterDnsSwitch")
        assert not w.property("happDns") and w.property("dirty")
        click("configure")
        click("dialogAction")
        wait(lambda: len(changes)==5 and not w.property("dirty") and not variant("config").get("happDns"))
        assert not changes[-1]["happDns"] and not changes[-1]["adapterDnsTls"]
        assert changes[-1]["happDirect"] == "new.test"
        click("happDnsSwitch")
        assert w.property("happDirect") == "new.test"
        click("resetDraft")
        backend.emit("settings", **dict(state,canHappDns=False))
        assert not ui.find(w.contentItem(),"happDnsSwitch")
        print("PASS offline state, list-only change, disable both, retain list, old service hidden")


if __name__=="__main__":
    commands()
    ui.main(exercise)

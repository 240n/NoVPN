"""Click the real Qt controls, with no administrator, live profile or Internet."""
from contextlib import ExitStack
import os
from pathlib import Path
from threading import Event
from unittest.mock import patch

import desktop_ui as ui
from PySide6.QtQml import QQmlEngine
from desktop_ui import QTest, Qt, QPointF, manager, wait


def check_commands():
    base = dict(auto=True, iface="", domains="")
    with (patch.object(manager, "available_network", return_value=True),
          patch.object(manager, "adapter_dns_available", return_value=True) as supported,
          patch.object(manager.shutil, "which", return_value="/mock/pkexec"),
          patch.object(manager.sp, "run") as process):
        process.return_value.returncode = 0
        manager.apply_network(base)
        assert not any("dns-tls" in token for token in process.call_args.args[0])
        for flag in (True, False):
            manager.apply_network(dict(base, adapterDnsTls=flag))
            assert process.call_args.args[0][-4:] == ["--dns-tls", "0", "--adapter-dns-tls", str(int(flag))]
        supported.return_value = False
        for data in (dict(adapterDnsTls="0"), dict(dnsTls=True), dict(adapterDnsTls=True)):
            try:
                manager.apply_network(dict(base, **data))
            except ValueError:
                continue
            raise AssertionError(data)
        assert process.call_count == 3
    print("PASS explicit, atomic adapter-only migration, no unsupported commands")
    with (patch.object(manager, "network_values", side_effect=dict),
          patch.object(manager, "config", side_effect=dict),
          patch.object(manager, "available_network", return_value=True),
          patch.object(manager, "adapter_dns_available", return_value=True),
          patch.object(manager, "happ_dns_available", return_value=True),
          patch.object(manager.routing, "json_cmd", side_effect=OSError),
          patch.object(manager.updates, "installed") as installed):
        for tag, expected in (("", False), ("v2.3.2", False), ("v2.4.0", False),
                              ("v2.4.1-rc.1", True), ("v2.4.1", True), ("v2.5.0", True), ("v2.5.1", True),
                              ("v2.6.0", True)):
            installed.return_value = tag
            assert manager.network_settings()["securityDnsFallback"] is expected
    print("PASS portable manager uses the installed resolver version")


def exercise(w):
    def control(name):
        wait(lambda: ui.find(w.contentItem(), name))
        return ui.find(w.contentItem(), name)

    def click(name):
        btn = control(name)
        assert btn.isEnabled(), name + " disabled"
        pos = btn.mapToScene(QPointF(btn.width() / 2, btn.height() / 2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width(), (name, pos)
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(120)

    def variant(name):
        x = w.property(name)
        return x.toVariant() if hasattr(x, "toVariant") else x

    def screenshot(label):
        if dest := os.getenv("NOVPN_PREVIEW"):
            QTest.qWait(120)
            assert w.grabWindow().save(str(Path(dest) / (label + ".png")))

    state = dict(interfaces=["lan"], records=[], iface="lan", auto=True, domains="",
                 dnsTls=False, adapterDnsTls=False, canAdapterDns=True, securityDnsFallback=True)
    outgoing, changes = [], []
    waiting = Event()
    answer = {}

    def check(request, cancel, embedded):
        flag = "--expect-dot" if (state["dnsTls"] or state["adapterDnsTls"]) else "--expect-plain"
        assert request == ["direct", "host", "example.com", flag], request
        outgoing.append(request)
        if waiting.is_set():
            assert cancel.wait(6)
            return {"cancelled": True}
        return {"time": "12:04:12", "privacy": answer.copy()}

    def apply(data):
        changes.append(data)
        assert "dnsTls" not in data
        if "adapterDnsTls" in data:
            state["dnsTls"] = False
        state.update(data)
        state["iface"] = "lan"
        return {"message": "Изменения применены в тестовом профиле."}

    def network():
        return dict(iface="lan", dnsTls=state["dnsTls"] or state["adapterDnsTls"], good=True,
                    adapterDnsTls=state["adapterDnsTls"], regular="tun0",
                    state="Маршрут совпал", direct="lan", dnsOk=True, rows=[])

    def finished():
        wait(lambda: not w.property("privacyPending") and not variant("tasks").get("connection"))

    with ExitStack() as stack:
        for obj, name, fun in [
            (manager, "network_settings", state.copy),
            (manager, "apply_network", apply),
            (manager, "connection_binary", lambda: None),
            (manager.diag, "connection", check),
            (manager.diag, "diagnostics", network),
            (manager.diag, "extra_checks", lambda: []),
        ]:
            stack.enter_context(patch.object(obj, name, fun))
        w.resize(1120, 900)
        click("nav-3")
        wait(lambda: variant("config").get("canAdapterDns"))
        click("privacyCheck")
        click("dialogCancel")
        assert not outgoing and not changes and not w.property("privacyPending")
        click("privacyCheck")
        w.setProperty("net", dict(network(),dnsTls=True))
        click("dialogAction")
        assert not outgoing and not w.property("privacyPending")
        assert "изменились" in variant("privacyResult")["error"]
        w.setProperty("net", network())
        print("PASS changed DNS while confirming produces no request")
        answer.update(dns="plain-replied", https=True, sni="visible")
        click("privacyCheck")
        click("dialogAction")
        finished()
        assert variant("privacyResult")["privacy"] == answer
        assert w.property("privacyDns") == "Открытый DNS"
        print("PASS explicit consent and direct diagnosis with plain DNS")
        click("privacySettings")
        assert w.property("page") == 4 and not w.property("dirty")
        w.resize(930, 640)
        QTest.qWait(120)
        viewport = control("networkScroll")
        toggle = control("adapterDnsSwitch")
        # A point inside the window can still lie under the fixed Apply bar.
        top = toggle.mapToItem(viewport, QPointF(0, 0)).y()
        assert 0 <= top and top + toggle.height() <= viewport.height(), (top, viewport.height())
        assert not changes and not w.property("dirty")
        print("PASS privacy action reveals the DNS switch above the footer")
        assert not ui.find(w.contentItem(), "dnsTlsSwitch")
        assert not ui.find(w.contentItem(), "dnsSettings")
        backend = QQmlEngine.contextForObject(w).contextProperty("backend")
        legacy = dict(auto=True, iface="lan", domains="", dnsTls=True)
        backend.emit("draft", **legacy)
        assert not w.property("dirty") and not w.property("adapterDnsTls")
        backend.emit("draft", **dict(legacy, adapterDnsTls=True))
        assert w.property("dirty") and w.property("adapterDnsTls") and not changes
        click("resetDraft")
        assert not w.property("dirty") and not w.property("adapterDnsTls")
        assert control("adapterDnsStatus").property("text") == "Выключен"
        click("adapterDnsSwitch")
        assert w.property("adapterDnsTls") and w.property("dirty")
        assert "Будет" in control("adapterDnsStatus").property("text")
        policy = control("dnsUpstreamPolicy").property("text")
        assert all(ip in policy for ip in ("1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2"))
        assert "фильтром вредоносных сайтов" in policy
        screenshot("draft-small")
        click("configure")
        notice = control("dialogDescription").property("text")
        assert "1.1.1.1" in notice and "1.0.0.2" in notice and "фишинга" in notice
        screenshot("adapter-prompt")
        click("dialogCancel")
        assert not changes and w.property("dirty")
        click("resetDraft")
        assert not w.property("adapterDnsTls") and not w.property("dirty")
        assert not control("adapterDnsSwitch").property("checked")
        click("adapterDnsSwitch")
        click("nav-3")
        assert not control("privacyCheck").isEnabled()
        click("nav-4")
        assert control("adapterDnsSwitch").property("checked")
        click("configure")
        click("dialogAction")
        wait(lambda: not w.property("dirty") and variant("config").get("adapterDnsTls"))
        assert len(changes) == 1 and changes[0]["adapterDnsTls"] is True
        wait(lambda: control("adapterDnsStatus").property("text") == "Включён")
        assert not variant("privacyResult")
        w.resize(1110, 980)
        w.setProperty("note", "")
        screenshot("adapter-on")
        backend.emit("draft", **dict(legacy, dnsTls=False))
        assert w.property("adapterDnsTls") and not w.property("dirty")
        print("PASS old backups preserve adapter off and on, new backup requires approval")
        print("PASS switch, cancel, draft, reset and confirmation at minimum window size")
        w.resize(1120, 960)
        w.setProperty("dark", True)
        w.setProperty("note", "")
        screenshot("network")
        click("nav-3")
        answer.update(dns="dot-replied", https=True, sni="visible")
        click("privacyCheck")
        screenshot("prompt")
        click("dialogAction")
        finished()
        assert variant("privacyResult")["privacy"] == answer
        assert w.property("privacyDns") == "Получен ответ по TLS"
        screenshot("privacy")
        w.setProperty("dark", False)
        w.resize(930, 640)
        screenshot("privacy-small")
        w.resize(1120, 900)
        answer.update(dns="dot-failed", https=False, sni="unknown")
        click("privacyCheck")
        click("dialogAction")
        finished()
        assert variant("privacyResult")["privacy"] == answer
        assert w.property("privacyDns") == "Защищённый DNS не ответил"
        waiting.set()
        click("privacyCheck")
        click("dialogAction")
        wait(lambda: w.property("privacyPending"))
        click("privacyCheck")
        finished()
        assert variant("privacyResult") == {"cancelled": True}
        assert len(outgoing) == 4
        print("PASS encrypted, unavailable and stopped results, no extra requests")
        click("nav-4")
        control("domains").setProperty("text", "lab.example.com")
        click("configure")
        click("dialogAction")
        wait(lambda: not w.property("dirty") and not w.property("busy"))
        assert len(changes) == 2 and "adapterDnsTls" not in changes[-1] and state["adapterDnsTls"]
        click("adapterDnsSwitch")
        click("configure")
        click("dialogAction")
        wait(lambda: not w.property("dirty") and not variant("config").get("adapterDnsTls"))
        assert len(changes) == 3 and changes[-1]["adapterDnsTls"] is False
        state["dnsTls"] = True
        click("nav-3")
        click("nav-4")
        wait(lambda: w.property("legacyDns"))
        assert not control("adapterDnsSwitch").property("checked")
        assert control("adapterDnsStatus").property("text") == "Только приложения"
        assert not w.property("dirty") and len(changes) == 3
        click("adapterDnsSwitch")
        click("configure")
        click("dialogAction")
        wait(lambda: not w.property("dirty") and variant("config").get("adapterDnsTls"))
        assert len(changes) == 4 and changes[-1]["adapterDnsTls"] and not state["dnsTls"]
        click("adapterDnsSwitch")
        click("configure")
        click("dialogAction")
        wait(lambda: not w.property("dirty") and not variant("config").get("adapterDnsTls"))
        assert len(changes) == 5 and not changes[-1]["adapterDnsTls"] and not state["dnsTls"]
        print("PASS one switch, legacy preference expands only on consent, explicit off")
        state["securityDnsFallback"] = False
        state["canAdapterDns"] = False
        click("nav-3")
        click("nav-4")
        wait(lambda: not control("adapterDnsSwitch").isEnabled())
        assert "1.1.1.2" not in control("dnsUpstreamPolicy").property("text")
        print("PASS Cloudflare fallback disclosed only for supporting services")
        assert len(outgoing) == 4 and not ui.messages, ui.messages
        print("PASS settings preservation, explicit disable and compatibility with older services")


if __name__ == "__main__":
    check_commands()
    ui.main(exercise)

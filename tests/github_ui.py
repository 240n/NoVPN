"""Exercise public release checks, signatures and downloads without network or gh."""

import hashlib
import os
import subprocess as sp
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_ui as ui
from public_release import PublicRelease
from PySide6.QtCore import QMetaObject
from PySide6.QtQml import QQmlEngine
from PySide6.QtTest import QTest

home = ui.home
mode = home / "mode"
os.environ.update(GH_TOKEN="unused", GITHUB_TOKEN="unused")
kit = home / "kit"
kit.mkdir()
filename = "NoVPN-v99.0.0-linux-x86_64.zip"
sample = kit / filename
key = home / "test-key"
sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key], check=True)
ui.manager.updates.SIGNERS = home / "no-system-signers"
ui.manager.updates.PUBLISHER = b" ".join(key.with_suffix(".pub").read_bytes().split()[:2])
script = kit / "NoVPN-Linux.sh"
script.write_bytes(b"#!/bin/bash\nversion='v99.0.0'\nexit 99\n")
(kit / "SHA256SUMS").write_text(hashlib.sha256(script.read_bytes()).hexdigest() + "  NoVPN-Linux.sh\n")
with zipfile.ZipFile(sample, "w") as archive:
    archive.writestr(script.name, script.read_bytes())
for entry, suffix in [(sample, "-zip"), (script, "")]:
    sp.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", "novpn-linux-v99.0.0" + suffix, entry],
           check=True, capture_output=True)
remote = PublicRelease("v99.0.0")
for entry in kit.iterdir():
    remote.add(entry.name, entry.read_bytes())


def metadata(path):
    state = mode.read_text()
    if state == "offline":
        raise ValueError("Нет ответа GitHub.")
    result = remote.metadata(path)
    if "assets" in result:
        if state == "unsigned":
            result["assets"] = [obj for obj in result["assets"] if not obj["name"].endswith(".sig")]
        if state == "replaced":
            result["assets"][0]["id"] += 55
    return result


def exercise(w):
    def item(name):
        return ui.find(w.contentItem(), name)

    def click(name):
        ui.wait(lambda: item(name) and item(name).isEnabled())
        assert QMetaObject.invokeMethod(item(name), "click")
        QTest.qWait(120)

    def prop(name):
        value = w.property(name)
        return value.toVariant() if hasattr(value, "toVariant") else value

    click("nav-7")
    assert not item("downloadZip") and not item("githubLogin") and not item("githubAccount")
    assert "Вход не требуется" in item("updateSource").property("text")
    assert "подпись издателя" in prop("hints")[7] and "закрыт" not in prop("hints")[7]
    backend = QQmlEngine.contextForObject(w).contextProperty("backend")
    assert not backend.periodic.isActive()
    assert not item("periodicUpdates").isEnabled()
    mode.write_text("offline")
    click("checkRelease")
    ui.wait(lambda: item("releaseError"))
    assert "Нет ответа" in prop("release")["error"] and not item("downloadZip")
    mode.write_text("public")
    click("checkRelease")
    ui.wait(lambda: item("downloadZip"))
    assert "account" not in prop("release")
    assert not prop("signatureOk") and "подтверждена" not in item("signatureStatus").property("text")
    click("verifyInstaller")
    ui.wait(lambda: prop("signatureOk") or item("releaseError") or item("signatureError"))
    assert prop("signatureOk"), prop("release").get("error")
    assert "подтверждена" in item("signatureStatus").property("text")
    assert not item("dialogAction") and not prop("savedZip")
    proof = kit / (script.name + ".sig")
    good = proof.read_bytes()
    remote.add(proof.name, b"invalid")
    click("checkRelease")
    ui.wait(lambda: not prop("checking"))
    click("verifyInstaller")
    ui.wait(lambda: item("signatureError"))
    assert "Подпись" in prop("release")["proofError"] and not prop("signatureOk")
    assert not item("releaseError")
    assert not item("installRelease") and not item("dialogAction")
    remote.add(proof.name, good)
    backend.notified = ""
    mode.write_text("unsigned")
    click("checkRelease")
    ui.wait(lambda: item("signatureStatus") and not prop("checking"))
    assert not item("verifyInstaller") and not item("installRelease") and not item("downloadZip")
    assert "заблокирована" in item("signatureStatus").property("text")
    assert not backend.notified
    print("PASS signed installer checked without launching, invalid proof rejected, unsigned actions hidden")
    mode.write_text("public")
    click("checkRelease")
    ui.wait(lambda: item("downloadZip"))
    click("downloadZip")
    ui.wait(lambda: prop("savedZip").get("path"))
    path = Path(prop("savedZip")["path"])
    assert path.is_relative_to(home) and path.name == filename and path.read_bytes() == sample.read_bytes()
    mode.write_text("replaced")
    click("downloadZip")
    ui.wait(lambda: item("releaseError"))
    assert "изменился" in prop("release")["error"] and not item("downloadZip")
    assert not prop("savedZip") and not prop("signatureOk") and len(list(path.parent.iterdir())) == 1
    click("checkRelease")
    ui.wait(lambda: item("downloadZip"))
    assert item("installRelease") and item("downloadZip")
    queued = backend.release.copy()
    notices = []
    backend.notify.connect(notices.append)
    click("installRelease")
    assert item("dialogAction")
    version = ui.manager.updates.INSTALLED
    temp = version.with_suffix(".tmp")
    temp.write_text("v99.0.0\n")
    temp.replace(version)
    ui.wait(lambda: prop("core") == "v99.0.0" and not item("downloadZip"))
    assert not item("installRelease") and not item("dialogAction") and not item("localInstall")
    assert "Установлена последняя версия" in item("releaseStatus").property("text")
    backend.notified = ""
    backend.finish("periodic", queued)
    assert not notices and not item("downloadZip") and not item("installRelease")
    click("checkRelease")
    ui.wait(lambda: not prop("checking"))
    assert not item("downloadZip") and not item("installRelease") and not prop("release")["newer"]
    assert item("verifyInstaller")
    click("verifyInstaller")
    ui.wait(lambda: prop("signatureOk"))
    assert not item("dialogAction") and not item("downloadZip") and not item("installRelease")
    assert not notices
    print("PASS current release signature check without install action or notification")
    temp.write_text("v99.0.1\n")
    temp.replace(version)
    ui.wait(lambda: prop("core") == "v99.0.1")
    assert item("releaseStatus").property("text") == "Обновлений нет"
    assert not item("verifyInstaller") and not prop("signatureOk")
    version.write_text("v99.0.0-rc.2\n")
    ui.wait(lambda: prop("core") == "v99.0.0-rc.2")
    click("checkRelease")
    ui.wait(lambda: item("downloadZip") and item("installRelease"))
    assert notices == ["Доступно обновление NoVPN v99.0.0"]
    print("PASS external ZIP install, stale dialog, current, newer, RC to stable")
    mode.write_text("offline")
    click("checkRelease")
    ui.wait(lambda: item("releaseError"))
    assert not item("downloadZip") and not item("installRelease")
    print("PASS public updates with no account, offline failure, ZIP and stale release")
    mode.write_text("public")
    with patch.object(ui.manager.joy, "INSTALLED", True):
        backend.request("preference", dict(key="updates", value=True))
        ui.wait(lambda: backend.periodic.isActive() and item("downloadZip"))
        assert backend.periodic.interval() == 6 * 3600 * 1000
        backend.check_periodic()
        ui.wait(lambda: not prop("checking"))
        assert notices == ["Доступно обновление NoVPN v99.0.0"]
        backend.request("preference", dict(key="updates", value=False))
        assert not backend.periodic.isActive()
        backend.check_periodic()
        assert not backend.jobs.intersection({"release", "periodic"})
    print("PASS periodic update opt-in, no duplicates, portable and disabled stay idle")


if __name__ == "__main__":
    with (
        patch.object(ui.manager.updates, "install_release", side_effect=AssertionError("unexpected install")) as install,
        patch.object(ui.manager.updates.release_http, "metadata", side_effect=metadata),
        patch.object(ui.manager.updates.release_http, "download", side_effect=remote.download),
    ):
        ui.main(exercise)
        install.assert_not_called()

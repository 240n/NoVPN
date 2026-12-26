"""Exercise GitHub login, denied access and a download via a fake gh, offline."""

import hashlib
import json
import os
import subprocess as sp
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_ui as ui
from PySide6.QtCore import QMetaObject
from PySide6.QtQml import QQmlEngine
from PySide6.QtTest import QTest

home = ui.home
mode = home / "mode"
fake = home / "gh"
fake.write_text("""#!/usr/bin/python3 -I
import os, sys, time, shutil
from pathlib import Path
home = Path.home()
args = sys.argv[1:]
assert "GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ
if args[:2] == ["auth","login"]:
    assert "--web" in args and "github.com" in args
    print("Device confirmation TEST-1234", file=sys.stderr, flush=True)
    for i in range(500):
        if (home/"mode").read_text() != "waiting":
            break
        time.sleep(0.01)
    else:
        sys.exit(1)
elif args[:2] == ["api","graphql"]:
    state=(home/"mode").read_text()
    print((home/(state+".json")).read_text())
    if state=="denied":
        sys.exit(1)
elif args[:2] == ["release","download"]:
    dest=Path(args[args.index("--dir")+1])
    assert dest.is_relative_to(home) or (dest.name.startswith("novpn-update-") and dest.stat().st_uid==os.getuid())
    for i,flag in enumerate(args):
        if flag=="--pattern":
            name=args[i+1]
            assert Path(name).name==name
            shutil.copyfile(home/"kit"/name, dest/name)
else:
    sys.exit(1)
""")
fake.chmod(0o700)
os.environ.update(PATH=str(home) + os.pathsep + os.environ["PATH"], GH_TOKEN="fake", GITHUB_TOKEN="fake")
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
asset = {
    "name": filename,
    "id": "asset",
    "digest": "sha256:" + hashlib.sha256(sample.read_bytes()).hexdigest(),
    "size": sample.stat().st_size,
}
release = {
    "id": "test-release",
    "tagName": "v99.0.0",
    "isDraft": False,
    "isPrerelease": False,
    "description": "Тестовый релиз",
    "releaseAssets": {
        "nodes": [asset] + [{"name": p.name, "size": p.stat().st_size} for p in kit.iterdir() if p != sample]
    },
}
repository = {
    "databaseId": ui.manager.updates.REPO_ID,
    "nameWithOwner": ui.manager.updates.REPO,
    "latestRelease": release,
}
for key in ("denied", "member", "other"):
    denied = key == "denied"
    data = {"viewer": {"id": "id-" + key, "login": key}, "repository": None if denied else repository}
    (home / (key + ".json")).write_text(
        json.dumps({"data": data, "errors": [{"type": "NOT_FOUND"}] if denied else []})
    )
unsigned = json.loads((home / "member.json").read_text())
assets = unsigned["data"]["repository"]["latestRelease"]["releaseAssets"]
assets["nodes"] = [node for node in assets["nodes"] if not node["name"].endswith(".sig")]
(home / "unsigned.json").write_text(json.dumps(unsigned))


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

    def login():
        mode.write_text("waiting")
        click("githubLogin")
        click("dialogAction")
        ui.wait(lambda: prop("login").get("code") == "TEST-1234")
        assert not item("checkRelease").isEnabled() and not item("downloadZip")

    click("nav-7")
    assert not item("downloadZip")
    login()
    click("githubLogin")
    ui.wait(lambda: not prop("login")["active"])
    assert not prop("login")["code"] and not item("downloadZip")
    login()
    mode.write_text("denied")
    ui.wait(lambda: item("releaseError"))
    assert "@denied" in prop("release")["error"] and not item("downloadZip")
    login()
    mode.write_text("member")
    ui.wait(lambda: item("downloadZip"))
    assert "@member" in item("githubAccount").property("text") and not prop("login")["code"]
    assert not prop("signatureOk") and "подтверждена" not in item("signatureStatus").property("text")
    click("verifyInstaller")
    ui.wait(lambda: prop("signatureOk") or item("releaseError") or item("signatureError"))
    assert prop("signatureOk"), prop("release").get("error")
    assert "подтверждена" in item("signatureStatus").property("text")
    assert not item("dialogAction") and not prop("savedZip")
    proof = kit / (script.name + ".sig")
    good = proof.read_bytes()
    proof.write_bytes(b"invalid")
    click("verifyInstaller")
    ui.wait(lambda: item("signatureError"))
    assert "Подпись" in prop("release")["proofError"] and not prop("signatureOk")
    assert "@member" in item("githubAccount").property("text") and not item("releaseError")
    assert not item("installRelease") and not item("dialogAction")
    proof.write_bytes(good)
    mode.write_text("unsigned")
    click("checkRelease")
    ui.wait(lambda: item("signatureStatus") and not prop("checking"))
    assert not item("verifyInstaller") and not item("installRelease") and not item("downloadZip")
    assert "заблокирована" in item("signatureStatus").property("text")
    print("PASS signed installer checked without launching, invalid proof rejected, unsigned actions hidden")
    mode.write_text("member")
    click("checkRelease")
    ui.wait(lambda: item("downloadZip"))
    click("downloadZip")
    ui.wait(lambda: prop("savedZip").get("path"))
    path = Path(prop("savedZip")["path"])
    assert path.is_relative_to(home) and path.name == filename and path.read_bytes() == sample.read_bytes()
    mode.write_text("other")
    click("downloadZip")
    ui.wait(lambda: item("releaseError"))
    assert "Аккаунт" in prop("release")["error"] and not item("downloadZip")
    assert not prop("savedZip") and not prop("signatureOk") and len(list(path.parent.iterdir())) == 1
    click("checkRelease")
    ui.wait(lambda: prop("release").get("account") == "other")
    assert item("installRelease") and item("downloadZip")
    backend = QQmlEngine.contextForObject(w).contextProperty("backend")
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
    mode.write_text("denied")
    click("checkRelease")
    ui.wait(lambda: item("releaseError"))
    assert not item("downloadZip") and not item("installRelease")
    print("PASS login, cancellation, private access, ZIP, account switch, revoked access")


if __name__ == "__main__":
    with patch.object(
        ui.manager.updates, "install_release", side_effect=AssertionError("unexpected install")
    ) as install:
        ui.main(exercise)
        install.assert_not_called()

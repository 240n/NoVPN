"""Guest-only scripts for isolated_install.py --maintenance.

All files, the test publisher and its trust policy live in the bubblewrap
namespace. Never generate a signature beside the real installer.
"""

AUTH = r"""#!/usr/bin/bash
set -eu
[[ $1 == --disable-internal-agent && $2 == /usr/bin/bash && -e /run/test-maintenance ]] || exit 99
if [[ -e /run/reject ]]; then exit 126; fi
export PKEXEC_UID=1000
shift
exec "$@"
"""

PREPARE = r"""
set -eu
touch /run/test-maintenance
mkdir -p /tmp/kit /run/user/1000
cd /tmp/kit
cp /installer NoVPN-Linux.sh
cp /preview NoVPN-Desktop.sh
if [ -d /support ]; then cp -r /support .; fi
tag=$(bash NoVPN-Linux.sh --version | cut -d' ' -f2)
if [[ -e /publisher-proof ]]; then
    cp /publisher-proof NoVPN-Linux.sh.sig
    echo "Testing the signed kit using the built-in publisher"
else
    ssh-keygen -q -t ed25519 -N '' -f /tmp/disposable
    printf 'novpn namespaces="novpn-linux-v*" %s\n' "$(cat /tmp/disposable.pub)" >/etc/novpn-release-signers
    ssh-keygen -Y sign -q -f /tmp/disposable -n novpn-linux-"$tag" NoVPN-Linux.sh
fi
"""

CHECK = PREPARE + r"""
bash NoVPN-Linux.sh --confirmed-state fresh
python3 -IB - "$tag" <<'PY'
import os, subprocess as sp, sys, zipfile
from pathlib import Path
assert os.geteuid() == 0 and Path("/run/test-maintenance").exists()
tag = sys.argv[1]
desktop = Path.cwd() / "NoVPN-Desktop.sh"
sys.path.insert(0, str(desktop))
import integrity, maintenance, rules, library, updates
with zipfile.ZipFile(desktop) as package:
    pin = package.read("installer.sha256").decode()
    script = package.read("uninstall.sh")
    client = rules.Rules(package.read("steam-bridge"))
kit = desktop.with_name(updates.ASSET)
lib = integrity.LIB
config = Path("/etc/novpn.conf")
dns = Path("/etc/novpn-dns.conf")
config.write_text(config.read_text() + '\n# custom options\n')
dns.write_text(dns.read_text() + '\nserver=/lab.invalid/127.0.0.53\n')
original = (config.read_bytes(), dns.read_bytes())
def clean():
    status = integrity.check()
    assert status["signed"] and not status["rows"] and not status["repairable"], status
    assert (config.read_bytes(), dns.read_bytes()) == original
    return status
def denied(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("unexpected success")
print("PASS signed installation, cached installer, verified files",clean()["count"],flush=True)
# Check the same restart gate that the installing GUI invokes. Do not
# enter the desktop or execute the program as the guest administrator.
sys.argv[0] = str(desktop)
import manager
trusted = manager.installed_manager_proof(tag)
assert manager.restart_arguments(tag, trusted, 7, "tray") == [
    integrity.USER_MANAGER, "--after-update", tag, "7", "tray"]
print("PASS restart target matches signed inventory", flush=True)
proof = integrity.SIGNATURE
saved = proof.read_bytes()
proof.write_bytes(b"bad")
damaged = Path("/usr/local/bin/novpn-manager")
damaged.unlink()
denied(lambda: manager.installed_manager_proof(tag))
denied(lambda: manager.restart_arguments(tag, trusted, 7, "tray"))
print("PASS restart refused with bad signature or missing executable", flush=True)
status = integrity.check()
assert not status["signed"] and not status["repairable"] and status["changed"] == 1, status
denied(lambda: maintenance.repair(tag))
denied(lambda: integrity.verified_kit(kit, "v9.9.9", pin))
denied(lambda: integrity.verified_kit(kit, tag, "1"*64))
assert not damaged.exists()
proof.write_bytes(saved)
print("PASS no repair with damaged signature, different version or digest",flush=True)
(lib/"novpn-diagnose").chmod(0o644)
(lib/"novpn-steam-watch").write_bytes(b"broken\n")
integrity.STAMP.unlink()
config.write_text("NOVPN_IFACE=lo\n")
status=integrity.check()
assert status["changed"]==4 and status["settings"]==1 and not status["repairable"], status
denied(lambda: maintenance.repair(tag))
config.write_bytes(original[0])
status=integrity.check()
assert status["repairable"] and status["changed"]==4, status
denied(lambda: maintenance.repair("v2.2.3"))
failure = Path("/run/fail")
failure.touch()
denied(lambda: maintenance.repair(tag))
assert not failure.exists() and not damaged.exists()
assert (lib/"novpn-steam-watch").read_bytes()==b"broken\n"
assert (config.read_bytes(), dns.read_bytes())==original
assert Path("/run/novpn-route.service").exists() and Path("/run/novpn-dns.service").exists()
print("PASS damaged config handled separately, DNS startup failure rolls back",flush=True)
result=maintenance.repair(tag)
assert not result.get("error"), result
assert damaged.is_file()
clean()
print("PASS same-version offline repair after deleting VERSION and the manager, changing content and permissions",flush=True)
proof.unlink()
status = integrity.check(kit,pin)
assert status["changed"] == 1 and status["repairable"] and status["rows"][0]["title"] == str(proof)
maintenance.repair(tag,kit,pin)
clean()
integrity.INDEX.write_bytes(b'{"broken":true}')
integrity.CACHE.write_bytes(b"wrong")
if (Path.cwd()/"support/gh").exists():
    (lib/"gh").unlink()
status=integrity.check(kit,pin)
assert status["repairable"] and status["signed"],status
maintenance.repair(tag,kit,pin)
clean()
print("PASS portable repair of corrupt local inventory and cached installer",flush=True)

client.auto.mkdir(parents=True,exist_ok=True)
client.local.mkdir(parents=True,exist_ok=True)
name="demo.desktop"
entry=b"[Desktop Entry]\nType=Application\nName=Demo\nExec=/usr/bin/true\n"
for directory in (client.auto, client.local):
    (directory/name).write_bytes(entry)
def setup():
    tx=rules.Changes()
    client.shortcut(tx,name,1)
    tx.commit()
    assert rules.entry_mode((client.auto/name).read_bytes())==1
    client.games.mkdir(parents=True,exist_ok=True)
    (client.games/"123").write_text("vpn\n")
    client.state.mkdir(parents=True,exist_ok=True)
    (client.state/"profiles.json").write_text('{"Demo":{"demo.desktop":1}}')
setup()
archive=library.Library(client.state)
before=maintenance.preview(client,False)
assert before["startup"]==1 and before["shortcuts"]==1, before
reject=Path("/run/reject")
reject.touch()
denied(lambda:maintenance.remove(client,script,before,"keep"))
reject.unlink()
assert client.helper.exists() and not archive.files()
assert rules.entry_mode((client.auto/name).read_bytes())==1
assert rules.entry_mode((client.local/name).read_bytes())==1
clean()
print("PASS authorization cancellation restores local launcher, autostart, bridge and backups",flush=True)
before=maintenance.preview(client,False)
saved_marker=Path("/run/novpn/policy.json")
saved_marker.parent.mkdir(exist_ok=True)
saved_marker.touch()
denied(lambda:maintenance.remove(client,script,before,"keep"))
saved_marker.unlink()
assert Path("/run/novpn-route.service").exists() and Path("/run/novpn-dns.service").exists()
assert Path("/run/novpn-mark@1000.service").exists() and Path("/run/novpn-torrent@1000.socket").exists()
assert Path("/run/novpn-anchor.service").exists()
assert rules.entry_mode((client.auto/name).read_bytes())==1
clean()
print("PASS system removal halted on residual routing policy",flush=True)
before=maintenance.preview(client,False)
result=maintenance.remove(client,script,before,"keep")
assert not result["remaining"],result
assert (client.auto/name).read_bytes()==entry and (client.local/name).read_bytes()==entry
assert not client.helper.exists() and not damaged.exists()
assert (config.read_bytes(),dns.read_bytes())==original
assert archive.files() and (client.games/"123").read_text()=="vpn\n"
assert library.load_backup(archive.files()[0])["rules"]=={"demo.desktop":1,"123":2}
assert Path("/var/backups/novpn").is_dir()
print("PASS keep-data removal, exact launcher restoration, importable rules backup",flush=True)

sp.run(["bash",kit,"--confirmed-state","config"],check=True)
setup()
clean()
records=maintenance._records(client)
records.mkdir(parents=True,exist_ok=True)
(records/"234.123.d.app-org.chromium.Chromium-234.scope").touch()
(client.state/"events.json").write_text("[]")
before=maintenance.preview(client,True)
denied(lambda:maintenance.remove(client,script,before,"keep"))
assert damaged.exists() and archive.files()
(client.state/"events.json").write_text("[{}]")
denied(lambda:maintenance.remove(client,script,before,"УДАЛИТЬ"))
assert damaged.exists() and archive.files()
before=maintenance.preview(client,True)
Path("/run/novpn").mkdir(exist_ok=True)
Path("/run/novpn/steam-1000.tsv").touch()
result=maintenance.remove(client,script,before,"УДАЛИТЬ")
assert not result["remaining"],result
for path in [lib,config,dns,records,client.state,client.games.parent,client.helper,
             Path("/var/backups/novpn"),Path("/run/novpn"),Path("/run/novpn-install.lock")]:
    assert not path.exists(),path
assert (client.auto/name).read_bytes()==entry and (client.local/name).read_bytes()==entry
assert Path("/etc/novpn-release-signers").exists() != Path("/publisher-proof").exists()
assert not Path("/run/novpn-dns.service").exists()
print("PASS reinstall, explicit purge confirmation, changed-plan refusal, purge, leftovers, admin trust preserved",flush=True)
PY
"""

# Test both forms of the old -> new transition. The release manager in 2.2.4
# verifies the signature but only copies the installer to its temporary folder.
MIGRATE_224 = PREPARE + r"""
bash /previous --confirmed-state fresh
grep -Fxq v2.2.4 /usr/local/lib/novpn/VERSION
python3 -IB - "$tag" <<'PY'
import sys
from pathlib import Path
assert Path("/run/test-maintenance").exists()
sys.path.insert(0,"/usr/local/bin/novpn-manager")
import updates
kit = Path("NoVPN-Linux.sh")
updates.verify_signature(kit.read_bytes(), kit.with_suffix(".sh.sig"), sys.argv[1])
if Path("/bundle").exists():
    updates.verify_signature(Path("/bundle").read_bytes(), Path("/bundle.sig"), sys.argv[1], archive=True)
    print("PASS 2.2.4 verifies installer and ZIP before upgrade", flush=True)
PY
mkdir -p "$HOME/.local/share/novpn/steam"
printf 'vpn\n' >"$HOME/.local/share/novpn/steam/570"
printf 'server=/lab.invalid/127.0.0.53\n' >>/etc/novpn-dns.conf
# The 2.2.4 config predates the opt-in DNS settings. Require the exact old
# bytes followed only by the four disabled defaults, both before and after repair.
cp /etc/novpn.conf /tmp/migrated.conf
printf 'NOVPN_DNS_TLS=0\nNOVPN_ADAPTER_DNS_TLS=0\nNOVPN_HAPP_DNS=0\nNOVPN_HAPP_DIRECT_DNS=""\n' >>/tmp/migrated.conf
sha256sum /etc/novpn-dns.conf "$HOME/.local/share/novpn/steam/570" >/tmp/settings
if [[ $1 == manager ]]; then
    mkdir /tmp/from-manager
    cp NoVPN-Linux.sh /tmp/from-manager/
    bash /tmp/from-manager/NoVPN-Linux.sh --confirmed-state installed
else
    bash NoVPN-Linux.sh --confirmed-state installed
fi
cmp /tmp/migrated.conf /etc/novpn.conf
sha256sum -c /tmp/settings
python3 -IB - "$tag" "$1" <<'PY'
import sys, zipfile
from pathlib import Path
assert Path("/run/test-maintenance").exists()
desktop = Path.cwd() / "NoVPN-Desktop.sh"
sys.path.insert(0, str(desktop))
import integrity, maintenance
tag, mode = sys.argv[1:]
status = integrity.check()
assert status["tag"] == tag, status
assert not status["rows"] and not status["repairable"], status
if mode == "manager":
    assert not status["signed"]
    assert not integrity.CACHE.exists() and not integrity.SIGNATURE.exists()
    kit = desktop.with_name("NoVPN-Linux.sh")
    with zipfile.ZipFile(desktop) as package:
        pin = package.read("installer.sha256").decode()
    portable = integrity.check(kit, pin)
    assert portable["signed"] and portable["repairable"], portable
    assert {e["title"] for e in portable["rows"]} == {str(integrity.CACHE),str(integrity.SIGNATURE)}, portable
    maintenance.repair(tag, kit, pin)
else:
    assert status["signed"]
result = integrity.check()
assert result["tag"] == tag and result["signed"] and not result["rows"], result
print("PASS 2.2.4 migration with offline recovery via", mode, "files", result["count"], flush=True)
PY
cmp /tmp/migrated.conf /etc/novpn.conf
sha256sum -c /tmp/settings
echo "PASS 2.2.4 exact config plus four disabled DNS defaults via $1"
cmp NoVPN-Linux.sh /usr/local/lib/novpn/NoVPN-Linux.sh
cmp NoVPN-Linux.sh.sig /usr/local/lib/novpn/NoVPN-Linux.sh.sig
bash NoVPN-Linux.sh --uninstall --purge
test ! -e /usr/local/lib/novpn
test ! -e /etc/novpn.conf
test ! -e /etc/novpn-dns.conf
test ! -e /var/backups/novpn
grep -Fxq vpn "$HOME/.local/share/novpn/steam/570"
echo "PASS terminal purge after migration kept personal data"
"""

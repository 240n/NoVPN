"""Optional offscreen Qt support for isolated_apps.py --suite split-downloads.

The guest boots without external networking or shared folders. Read only the
expected inner files, never run an installer on the host. All libraries used
with ldd come from the system Qt and Python packages, not from the archive.
"""
import base64
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess as sp
import sysconfig
import tarfile


def qt_runtime(root):
    py = Path(sysconfig.get_path("stdlib"))
    qt = Path("/usr/lib/qt6")
    bindings = {"Qt" + component for component in (
        "Core", "Gui", "Network", "Widgets", "Qml", "Quick", "QuickControls2",
        "Test", "OpenGL", "Svg", "SvgWidgets", "DBus",
    )}
    libs = []

    def put(src):
        assert src.is_file() and src.resolve().is_relative_to("/usr")
        dest = root / src.relative_to("/")
        if not dest.is_file():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            dest.chmod(0o755 if ".so" in src.name else 0o644)

    for folder in (py / "site-packages/PySide6", py / "site-packages/shiboken6",
                   py / "lib-dynload", qt / "qml/QtQuick", qt / "qml/QtQml", qt / "qml/Qt"):
        for src in folder.rglob("*"):
            if not src.is_file() or src.suffix not in (".py", ".so", ".qml", ".js") and src.name != "qmldir":
                continue
            if "PySide6" in src.parts and src.suffix == ".so" and src.name.split(".")[0] not in bindings:
                continue
            put(src)
            if src.suffix == ".so":
                libs.append(src)
    for name in ("platforms/libqoffscreen.so", "imageformats/libqsvg.so", "iconengines/libqsvgicon.so"):
        src = qt / "plugins" / name
        put(src)
        libs.append(src)
    listing = sp.check_output(["ldd", *map(str, libs)], text=True)
    for file in set(re.findall(r"(/usr/lib/[^\s]+) \(0x[0-9a-f]+\)", listing)):
        put(Path(file))
    fontconfig = root / "etc/fonts/fonts.conf"
    if not fontconfig.is_file():
        fontconfig.parent.mkdir(exist_ok=True)
        fontconfig.write_text("<fontconfig><dir>/usr/share/fonts</dir><cachedir>/tmp/fonts</cachedir></fontconfig>")
    for name in ("DejaVuSans", "DejaVuSans-Bold", "DejaVuSansMono"):
        put(Path("/usr/share/fonts/TTF", name + ".ttf"))


def install_window(root, installer):
    """Match the exact manager against the production binaries of this run."""
    assert installer.is_file() and installer.stat().st_size <= 32 * 1024**2
    data = installer.read_bytes()
    encoded = data.split(b"<<'NOVPN_PAYLOAD'\n", 1)[1].split(b"\nNOVPN_PAYLOAD\n", 1)[0]
    archive = base64.b64decode(b"".join(encoded.split()), validate=True)
    assert b"digest='" + hashlib.sha256(archive).hexdigest().encode() + b"'" in data
    lib = root / "usr/local/lib/novpn"
    manager = root / "usr/local/bin/novpn-manager"
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as payload:
        def entry(name):
            item = payload.getmember(name)
            assert item.isfile() and item.size <= 16 * 1024**2
            return payload.extractfile(item).read()

        for name in ("joy-boy", "joy-dns", "novpn-core", "novpn-diagnose", "novpn-first",
                     "novpn-net-watch", "novpn-steam-rs"):
            assert entry("native/" + name) == (lib / name).read_bytes(), name
        (lib / "joy-shell").write_bytes(entry("native/joy-shell"))
        (lib / "joy-shell").chmod(0o755)
        (lib / "VERSION").write_bytes(entry("VERSION"))
        assert entry("gui/rules.py") == (lib / "rules.py").read_bytes()
        manager.write_bytes(entry("native/novpn-manager"))
        manager.chmod(0o755)
    qt_runtime(root)
    shutil.copyfile(Path(__file__).with_name("downloads_window_guest.py"), root / "downloads_window_guest.py")
    print("PACKAGED MANAGER", hashlib.sha256(manager.read_bytes()).hexdigest(), flush=True)

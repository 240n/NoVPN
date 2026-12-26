"""Sign the installer first, then its complete ZIP in a separate namespace."""

import argparse
import re
import subprocess as sp
import zipfile
from pathlib import Path

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--key", type=Path, required=True)
    args = parser.parse_args()
    artifact = args.artifact
    detached = artifact.with_name(artifact.name + ".sig")
    if artifact.is_symlink() or not artifact.is_file() or not 0 < artifact.stat().st_size <= 32 * 1024 * 1024:
        parser.error("Нужен обычный файл выпуска NoVPN.")
    if detached.exists() or detached.is_symlink():
        parser.error("Для этого файла уже есть подпись.")
    archive = artifact.suffix == ".zip"
    if archive:
        with zipfile.ZipFile(artifact) as kit:
            path = artifact.stem + "/NoVPN-Linux.sh"
            if kit.namelist().count(path) != 1 or kit.namelist().count(path + ".sig") != 1:
                parser.error("В ZIP требуется один установщик с подписью.")
            with kit.open(path) as src:
                header = src.read(4096)
    else:
        with artifact.open("rb") as src:
            header = src.read(4096)
    version = re.search(rb"(?m)^version='(v\d+\.\d+\.\d+(?:-rc\.\d+)?)'$", header)
    if not version:
        parser.error("Не удалось определить версию установщика.")
    tag = version[1].decode()
    if artifact.name != (f"NoVPN-{tag}-linux-x86_64.zip" if archive else "NoVPN-Linux.sh"):
        parser.error("Имя файла не соответствует версии установщика.")
    sp.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(args.key.resolve()),
            "-n",
            "novpn-linux-" + tag + ("-zip" if archive else ""),
            str(artifact.resolve()),
        ],
        check=True,
    )

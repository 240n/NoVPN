#!/usr/bin/env python3
"""Build a local A/B control. The tested tree is never edited by this script."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/reference"


def change(file, start, end, text):
    content = file.read_text()
    if content.count(start) != 1 or content.count(end) != 1:
        raise ValueError(f"{file.name} does not match the test baseline")
    first = content.index(start)
    last = content.index(end, first)
    file.write_text(content[:first] + text + content[last:])


def build():
    os.umask(0o077)
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ab-", dir=OUT) as work:
        tmp = Path(work)
        src = tmp / "NoVPN/native"
        src.mkdir(parents=True)
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / "native" / file, src / file)
        shutil.copytree(ROOT / "native/src", src / "src")
        (src / "split/src").mkdir(parents=True)
        shutil.copyfile(ROOT / "native/split/src/wire.rs", src / "split/src/wire.rs")
        apps = src / "src/apps"
        mod = apps / "mod.rs"
        old = 'linux::map("nv_device", 2, 4, 8, 1, 1 << 10)?'
        if mod.read_text().count(old) != 1:
            raise ValueError("unexpected device map declaration")
        mod.write_text(mod.read_text().replace(old, 'linux::map("nv_device", 1, 4, 8, 1, 0)?'))
        # Previous RCU hash, one key. Identical routing semantics and
        # validation after the load. Only storage and lookup are changed.
        change(apps / "linux.rs", "pub fn replace_route(", "pub fn clear_index(",
               """pub fn replace_route(map: &OwnedFd, pair: [u8; 8]) -> io::Result<()> {
    update(map, &0u32.to_ne_bytes(), &pair)
}
""")
        change(apps / "asm.rs", "    pub fn tagged_route(", "    pub fn route(",
               """    pub fn tagged_route(&mut self, device: &OwnedFd, index: Reg, mark: Reg) {
        assert_ne!(mark,0);
        self.put(W, FP, -4, 0);
        self.ptr(2, -4);
        self.map(1, device);
        self.call(LOOKUP);
        self.eq(0,0,"deny");
        self.load(W,mark,0,4);
        self.load(W,index,0,0);
    }
""")
        sp.run(["cargo", "build", "--release", "--offline", "--locked", "--bin", "novpn-core",
                "--manifest-path", str(src / "Cargo.toml"), "--target-dir", str(tmp / "target")],
               cwd=ROOT, check=True)
        binary = tmp / "target/release/novpn-core"
        binary.chmod(0o700)
        print("Reference core", hashlib.sha256(binary.read_bytes()).hexdigest())
        binary.replace(OUT / "novpn-core")


if __name__ == "__main__":
    build()

#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
# Do not put the user's home or build path into panic locations. JSON
# quoting keeps the extra Cargo configuration safe for paths with spaces.
paths=$(python3 -IB -c '
import json, os
from pathlib import Path
roots = [(Path.cwd(), "/source"), (Path(os.environ.get("CARGO_HOME", Path.home()/".cargo")).resolve(), "/cargo")]
print("build.rustflags = " + json.dumps(["--remap-path-prefix=" + str(p) + "=" + out for p, out in roots], ensure_ascii=False))
')
(umask 022; cargo --config "$paths" build --manifest-path native/Cargo.toml \
    --bin novpn-core --bin novpn-net-watch --bin novpn-steam-watch --release --offline --locked -j 3)
# The game helper runs even in a Steam runtime with a different ELF loader.
(umask 022; cargo --config native/split/.cargo/static.toml --config "$paths" build \
    --manifest-path native/Cargo.toml --bin novpn-first --offline --locked --release)
cp native/target/x86_64-unknown-linux-gnu/release/novpn-first native/target/release/novpn-first.next
mv native/target/release/novpn-first.next native/target/release/novpn-first
cargo --config "$paths" build --manifest-path native/diagnose/Cargo.toml --release --offline --locked -j 3
cp native/diagnose/target/release/novpn-diagnose native/novpn-diagnose.next
mv native/novpn-diagnose.next native/novpn-diagnose

(umask 022; cargo --config native/split/.cargo/static.toml --config "$paths" build \
    --manifest-path native/split/Cargo.toml --offline --locked --release -j 3)
mkdir -p native/split/target/release results
for name in joy-boy joy-dns joy-shell; do
    cp "native/split/target/x86_64-unknown-linux-gnu/release/$name" "native/split/target/release/$name.next"
    mv "native/split/target/release/$name.next" "native/split/target/release/$name"
done
(cd native/split && sha256sum target/release/joy-boy target/release/joy-dns target/release/joy-shell >SHA256SUMS)
sha256sum native/split/target/release/joy-boy native/split/target/release/joy-dns native/split/target/release/joy-shell \
    native/novpn-diagnose native/target/release/novpn-core native/target/release/novpn-first \
    native/target/release/novpn-net-watch native/target/release/novpn-steam-watch >results/SHA256SUMS
sha256sum --quiet -c results/SHA256SUMS

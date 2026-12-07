#!/bin/sh
# Build and verify a standalone ARM64 Linux release for Pocket Distro.
set -eu
cd "$(dirname "$0")/.."
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl
python3 - <<'PY'
from pathlib import Path
import hashlib, os, struct, zipfile

binary = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "aarch64-unknown-linux-musl/release/siderescue"
data = binary.read_bytes()
if data[:6] != b"\x7fELF\x02\x01":
    raise SystemExit("Expected little-endian ELF64")
header = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
if header[0] != 2 or header[1] != 183:
    raise SystemExit("Expected non-PIE AArch64 ELF executable")
types = [struct.unpack_from("<I", data, header[4] + i * header[8])[0]
         for i in range(header[9])]
if 2 in types or 3 in types:
    raise SystemExit("Expected static ELF without PT_DYNAMIC/PT_INTERP")
dist = Path("dist")
dist.mkdir(exist_ok=True)
package = dist / "siderescue-test.zip"
temp = dist / "siderescue-test.tmp"
try:
    with zipfile.ZipFile(temp, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.write(binary, "siderescue")
    with zipfile.ZipFile(temp) as archive:
        if archive.testzip() is not None or archive.namelist() != ["siderescue"] or archive.read("siderescue") != data:
            raise SystemExit("ZIP verification failed")
    os.replace(temp, package)
finally:
    temp.unlink(missing_ok=True)
print(f"ELF: {len(data):,} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}")
print(f"ZIP: {package} ({package.stat().st_size:,} bytes), SHA-256 {hashlib.sha256(package.read_bytes()).hexdigest()}")
PY

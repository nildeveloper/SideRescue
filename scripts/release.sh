#!/bin/sh
# Build the official ARM64 archive and matching source/notice bundle.
set -eu
cd "$(dirname "$0")/.."
root=$PWD
mkdir -p dist
stage=$(mktemp -d "$root/dist/.release.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
src="$stage/source"
mkdir "$src"

# Snapshot only project source and build inputs, never runtime state or build outputs.
python3 - "$src" <<'PY'
from pathlib import Path
import shutil, sys
dest = Path(sys.argv[1])
for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", "README.md", "Cargo.toml",
             "Cargo.lock", ".gitignore", "install.sh", ".cargo/config.toml"):
    target = dest / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(name, target)
for name in ("src", "web", "scripts", "licenses", "vendor/isideload", "vendor/apple-codesign-quick"):
    shutil.copytree(name, dest / name, ignore=shutil.ignore_patterns(
        ".DS_Store", ".git", "target", "__pycache__", "*.swp", "*.tmp"))
PY

# Capture all locked registry sources, including the LGPL library, and preserve
# the Cargo source-replacement configuration so this snapshot builds offline.
(
    cd "$src"
    cargo vendor --locked --versioned-dirs vendor/crates > "$stage/vendor-config.toml"
    printf '\n' >> .cargo/config.toml
    cat "$stage/vendor-config.toml" >> .cargo/config.toml
    cargo metadata --locked --offline --filter-platform aarch64-unknown-linux-musl --format-version 1 > "$stage/metadata.json"
    CARGO_TARGET_DIR="$root/target" CARGO_NET_OFFLINE=true sh scripts/build.sh
)

python3 - "$stage" <<'PY'
from pathlib import Path
import hashlib, io, json, shutil, sys, tarfile, zipfile

stage = Path(sys.argv[1])
src = stage / "source"
meta = json.loads((stage / "metadata.json").read_text())
active = {n["id"] for n in meta["resolve"]["nodes"]}
packages = sorted((p for p in meta["packages"] if p["id"] in active and p["name"] != "siderescue"),
                  key=lambda p: (p["name"], p["version"]))

with (stage / "LICENSES.txt").open("w", encoding="utf-8") as out:
    out.write((src / "LICENSE").read_text() + "\n\n")
    out.write((src / "THIRD_PARTY_NOTICES.md").read_text() + "\n\n")
    for p in sorted((src / "licenses").iterdir()):
        if p.is_file():
            out.write(f"\n--- {p.name} ---\n" + p.read_text(errors="replace") + "\n")
    for p in packages:
        name, ver = p["name"], p["version"]
        out.write(f"\n{'=' * 70}\n{name} {ver} — {p['license'] or 'see source'}\n")
        if p.get("authors"):
            out.write("Authors: " + ", ".join(p["authors"]) + "\n")
        if p.get("repository"):
            out.write("Source: " + p["repository"] + "\n")
        folder = Path(p["manifest_path"]).parent
        files = {f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(
            ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE"))}
        if p.get("license_file") and (folder / p["license_file"]).is_file():
            files.add(folder / p["license_file"])
        for f in sorted(files):
            out.write(f"\n--- {f.relative_to(folder)} ---\n" + f.read_text(errors="replace") + "\n")
        if not files:
            out.write("The crate archive declares the license above without a separate top-level notice file; "
                      "see the corresponding source and supplemental license texts.\n")

# The test ZIP already passed the ELF and static-link checks in build.sh.
with zipfile.ZipFile(src / "dist/siderescue-test.zip") as z:
    binary = z.read("siderescue")
shutil.copy2(src / "dist/siderescue-test.zip", stage / "siderescue-test.zip")
shutil.rmtree(src / "dist")
shutil.copy2(stage / "LICENSES.txt", src / "LICENSES.txt")
asset = stage / "siderescue-linux-arm64.tar.gz"
with tarfile.open(asset, "w:gz", compresslevel=6) as tar:
    entry = tarfile.TarInfo("siderescue")
    entry.size = len(binary)
    entry.mode = 0o755
    tar.addfile(entry, io.BytesIO(binary))
    tar.add(stage / "LICENSES.txt", arcname="LICENSES.txt")
with tarfile.open(asset) as tar:
    assert tar.getnames() == ["siderescue", "LICENSES.txt"]
    assert tar.extractfile("siderescue").read() == binary
    assert tar.getmember("siderescue").mode == 0o755
source = stage / "siderescue-source.tar.gz"
with tarfile.open(source, "w:gz", compresslevel=6) as tar:
    tar.add(src, arcname="siderescue-source")
with (stage / "SHA256SUMS").open("w", encoding="ascii") as sums:
    for f in (asset, source):
        h = hashlib.sha256()
        with f.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
        sums.write(f"{digest}  {f.name}\n")
        print(f"{f.name}: {f.stat().st_size:,} bytes; SHA-256 {digest}")
PY

# Publish only locally; a release is uploaded explicitly by the maintainer.
for asset in siderescue-test.zip siderescue-linux-arm64.tar.gz siderescue-source.tar.gz SHA256SUMS; do
    mv -f "$stage/$asset" "$root/dist/$asset"
done
printf '\nRelease assets are ready in dist/. Upload the ARM64 archive, source archive, and SHA256SUMS together.\n'

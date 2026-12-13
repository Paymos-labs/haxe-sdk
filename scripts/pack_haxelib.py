#!/usr/bin/env python3
"""Build and validate a deterministic Haxelib archive (dist/paymos-<version>.zip).

Includes strictly: haxelib.json, README.md, LICENSE, CHANGELOG.md, and src/**.
Zero external Python dependencies; validates Haxelib metadata and zip structure.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path

ALLOWED_LICENSES = {"GPL", "LGPL", "BSD", "Public", "MIT", "Apache"}
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)
REQUIRED_ROOT_FILES = ("haxelib.json", "README.md", "LICENSE", "CHANGELOG.md")


def validate_haxelib_json(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    meta = json.loads(raw)

    if not isinstance(meta, dict):
        raise ValueError("haxelib.json must be a JSON object")

    name = meta.get("name")
    if not isinstance(name, str) or not re.match(r"^[a-z0-9._-]{2,64}$", name):
        raise ValueError(f"Invalid haxelib name: {name!r}")

    version = meta.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        raise ValueError(f"Invalid SemVer version: {version!r}")

    license_name = meta.get("license")
    if license_name not in ALLOWED_LICENSES:
        raise ValueError(f"License {license_name!r} not in Haxelib allowlist {sorted(ALLOWED_LICENSES)}")

    url = meta.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError(f"Invalid haxelib url: {url!r}")

    description = meta.get("description")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("haxelib.json description must be non-empty")

    releasenote = meta.get("releasenote")
    if not isinstance(releasenote, str) or not releasenote.strip():
        raise ValueError("haxelib.json releasenote must be non-empty")

    contributors = meta.get("contributors")
    if not isinstance(contributors, list) or not contributors or not all(isinstance(c, str) and c.strip() for c in contributors):
        raise ValueError("haxelib.json contributors must be a non-empty list of strings")

    tags = meta.get("tags")
    if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t.strip() for t in tags):
        raise ValueError("haxelib.json tags must be a non-empty list of strings")

    class_path = meta.get("classPath")
    if class_path != "src":
        raise ValueError(f"Expected classPath 'src', got {class_path!r}")

    deps = meta.get("dependencies")
    if not isinstance(deps, dict) or len(deps) != 0:
        raise ValueError(f"Expected zero external dependencies ({{}}), got {deps!r}")

    return meta


def collect_files(root: Path) -> list[tuple[str, Path]]:
    entries: list[tuple[str, Path]] = []

    for filename in REQUIRED_ROOT_FILES:
        file_path = root / filename
        if not file_path.is_file():
            raise FileNotFoundError(f"Missing required root file: {filename}")
        entries.append((filename, file_path))

    src_dir = root / "src"
    if not src_dir.is_dir():
        raise FileNotFoundError("Missing required src/ directory")

    src_files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            full_path = Path(dirpath) / fname
            rel_posix = full_path.relative_to(root).as_posix()
            if not rel_posix.endswith(".hx"):
                raise ValueError(f"Unexpected non-.hx file under src/: {rel_posix}")
            src_files.append((rel_posix, full_path))

    if not src_files:
        raise ValueError("No .hx source files found under src/")

    entries.extend(sorted(src_files, key=lambda item: item[0]))
    return entries


def build_zip(root: Path) -> tuple[Path, int, str, int]:
    meta = validate_haxelib_json(root / "haxelib.json")
    entries = collect_files(root)

    dist_dir = root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    archive_name = f"{meta['name']}-{meta['version']}.zip"
    archive_path = dist_dir / archive_name

    with zipfile.ZipFile(archive_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, file_path in entries:
            data = file_path.read_bytes()
            # Normalize CRLF -> LF for cross-platform deterministic Haxelib packaging
            data = data.replace(b"\r\n", b"\n")
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)

    # Verify archive integrity and strict allowlist
    with zipfile.ZipFile(archive_path, mode="r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupt ZIP entry: {bad}")
        names = zf.namelist()
        if "haxelib.json" not in names:
            raise RuntimeError("haxelib.json missing at archive root")
        for n in names:
            if n not in REQUIRED_ROOT_FILES and not n.startswith("src/"):
                raise RuntimeError(f"Disallowed file in archive: {n}")

    raw_zip = archive_path.read_bytes()
    sha256_hex = hashlib.sha256(raw_zip).hexdigest()
    return archive_path, len(raw_zip), sha256_hex, len(entries)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    archive_path, size_bytes, sha256_hex, file_count = build_zip(root)
    print(f"Built {archive_path.relative_to(root).as_posix()} ({size_bytes} bytes, {file_count} files, sha256={sha256_hex})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

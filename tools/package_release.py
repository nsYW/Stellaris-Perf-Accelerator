#!/usr/bin/env python3
"""
Stellaris-Perf-Accelerator Release Packager & Integrity Gate.

Verifies:
  1. Built version.dll is Stellaris-only (UTF-16LE whitelist contains 'stellaris.exe'
     and does NOT contain 'hoi4.exe' or 'eu4.exe').
  2. config/stellaris_perf_accel.ini has NO UTF-8 BOM.
  3. Stages artifacts into --out-dir (default: src/build/dist, NEVER creating release/ inside repo),
     reads config/安装方法.txt (synced with stellaris_version.h), and builds
     Stellaris-Perf-Accelerator-win64.zip + SHA256SUMS.txt.
  4. Asserts exact SHA-256 parity across build/, staged files, and inside the zip archive.
"""

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "src" / "build"
CONFIG_INI = ROOT / "config" / "stellaris_perf_accel.ini"
CONFIG_INSTALL_TXT = ROOT / "config" / "安装方法.txt"
VERSION_HEADER = ROOT / "src" / "games" / "stellaris" / "stellaris_version.h"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_version_str() -> str:
    if VERSION_HEADER.is_file():
        m = re.search(r'STELLARIS_PERF_VERSION_STR\s+"([^"]+)"', VERSION_HEADER.read_text(encoding="utf-8", errors="ignore"))
        if m:
            return m.group(1)
    return "0.0.0"


def assert_version_dll_whitelist(path: pathlib.Path) -> None:
    if not path.is_file():
        raise RuntimeError(f"Missing Stellaris proxy loader: {path}")
    blob = path.read_bytes()
    has_stellaris = "stellaris.exe".encode("utf-16le") in blob
    has_hoi4 = "hoi4.exe".encode("utf-16le") in blob
    has_eu4 = "eu4.exe".encode("utf-16le") in blob
    if not has_stellaris or has_hoi4 or has_eu4:
        raise RuntimeError(
            f"version.dll whitelist assertion failed! "
            f"stellaris={has_stellaris}, hoi4={has_hoi4}, eu4={has_eu4}"
        )
    print(f"[PASS] version.dll whitelist verified (stellaris.exe ONLY, {len(blob):,} B)")


def assert_ini_no_bom(path: pathlib.Path) -> None:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise RuntimeError(f"INI file MUST NOT have UTF-8 BOM: {path}")
    print(f"[PASS] INI encoding verified (UTF-8 without BOM, {len(raw):,} B)")


def _has_active_overrides(path: pathlib.Path) -> bool:
    if not path.is_file():
        return False
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    sym_ov = doc.get("sym_overrides") or doc.get("symbol_overrides") or doc.get("symbols") or doc.get("targets") or {}
    off_ov = doc.get("off_overrides") or doc.get("offset_overrides") or doc.get("offsets") or {}
    force_dis = doc.get("force_disable_subsystems") or []
    return bool(sym_ov or off_ov or force_dis)


def main() -> int:
    parser = argparse.ArgumentParser(description="Package Stellaris-Perf-Accelerator release archive.")
    parser.add_argument("--dll", type=pathlib.Path, default=None, help="Path to built stellaris_perf_accel.dll")
    parser.add_argument("--version-dll", type=pathlib.Path, default=None, help="Path to built version.dll")
    parser.add_argument("--out-dir", type=pathlib.Path, default=BUILD_DIR / "dist", help="Staging output directory")
    parser.add_argument("--overrides", type=pathlib.Path, default=None, help="Optional active stellaris_overrides.json")
    args = parser.parse_args()

    build_dll = args.dll.resolve() if args.dll is not None else (BUILD_DIR / "stellaris_perf_accel.dll")
    if not build_dll.is_file():
        alt_dll = BUILD_DIR / "Release" / "stellaris_perf_accel.dll"
        if args.dll is None and alt_dll.is_file():
            build_dll = alt_dll
        else:
            print(f"[FAIL] Build output missing: {build_dll}", file=sys.stderr)
            return 1

    ver_dll = args.version_dll.resolve() if args.version_dll is not None else (BUILD_DIR / "version.dll")
    if not ver_dll.is_file():
        alt_ver = BUILD_DIR / "Release" / "version.dll"
        if args.version_dll is None and alt_ver.is_file():
            ver_dll = alt_ver
        else:
            print(f"[FAIL] Built version.dll missing: {ver_dll}", file=sys.stderr)
            return 1

    if not CONFIG_INI.is_file():
        print(f"[FAIL] Config INI missing: {CONFIG_INI}", file=sys.stderr)
        return 1

    ver_str = read_version_str()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    assert_version_dll_whitelist(ver_dll)
    assert_ini_no_bom(CONFIG_INI)

    staged_ver = out_dir / "version.dll"
    staged_dll = out_dir / "stellaris_perf_accel.dll"
    staged_ini = out_dir / "stellaris_perf_accel.ini"
    staged_txt = out_dir / "安装方法.txt"
    zip_path = out_dir / "Stellaris-Perf-Accelerator-win64.zip"

    shutil.copy2(ver_dll, staged_ver)
    shutil.copy2(build_dll, staged_dll)
    shutil.copy2(CONFIG_INI, staged_ini)
    if CONFIG_INSTALL_TXT.is_file():
        txt = CONFIG_INSTALL_TXT.read_text(encoding="utf-8-sig")
        txt = re.sub(r"v\d+\.\d+\.\d+", f"v{ver_str}", txt)
        staged_txt.write_text(txt, encoding="utf-8", newline="\r\n")
    else:
        staged_txt.write_text(f"Stellaris-Perf-Accelerator v{ver_str}\r\n", encoding="utf-8")

    overrides_path = args.overrides.resolve() if args.overrides else (out_dir / "stellaris_overrides.json")
    include_overrides = _has_active_overrides(overrides_path)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(staged_ver, arcname="version.dll")
        zf.write(staged_dll, arcname="plugins/stellaris_perf_accel.dll")
        zf.write(staged_ini, arcname="plugins/stellaris_perf_accel.ini")
        if include_overrides:
            zf.write(overrides_path, arcname="plugins/stellaris_overrides.json")
        zf.write(staged_txt, arcname="安装方法.txt")

    h_build_dll = sha256_file(build_dll)
    h_rel_dll = sha256_file(staged_dll)
    h_cfg_ini = sha256_file(CONFIG_INI)
    h_rel_ini = sha256_file(staged_ini)
    h_ver_dll = sha256_file(staged_ver)
    h_zip = sha256_file(zip_path)

    with zipfile.ZipFile(zip_path, "r") as zf:
        h_zip_ver = sha256_bytes(zf.read("version.dll"))
        h_zip_dll = sha256_bytes(zf.read("plugins/stellaris_perf_accel.dll"))
        h_zip_ini = sha256_bytes(zf.read("plugins/stellaris_perf_accel.ini"))
        h_zip_ov = sha256_bytes(zf.read("plugins/stellaris_overrides.json")) if include_overrides else ""

    assert h_build_dll == h_rel_dll == h_zip_dll, "SHA-256 mismatch on stellaris_perf_accel.dll!"
    assert h_cfg_ini == h_rel_ini == h_zip_ini, "SHA-256 mismatch on stellaris_perf_accel.ini!"
    assert h_ver_dll == h_zip_ver, "SHA-256 mismatch on version.dll!"
    if include_overrides:
        h_rel_ov = sha256_file(overrides_path)
        assert h_rel_ov == h_zip_ov, "SHA-256 mismatch on stellaris_overrides.json!"

    sums = out_dir / "SHA256SUMS.txt"
    sums.write_text(
        f"{h_zip.lower()}  Stellaris-Perf-Accelerator-win64.zip\n"
        f"{h_ver_dll.lower()}  version.dll\n"
        f"{h_rel_dll.lower()}  plugins/stellaris_perf_accel.dll\n"
        f"{h_rel_ini.lower()}  plugins/stellaris_perf_accel.ini\n",
        encoding="utf-8",
    )

    print(f"[PASS] Version                          : v{ver_str}")
    print(f"[PASS] SHA-256 stellaris_perf_accel.dll : {h_rel_dll} ({staged_dll.stat().st_size:,} B)")
    print(f"[PASS] SHA-256 version.dll              : {h_ver_dll} ({staged_ver.stat().st_size:,} B)")
    print(f"[PASS] SHA-256 stellaris_perf_accel.ini : {h_rel_ini} ({staged_ini.stat().st_size:,} B)")
    print(f"[PASS] Packaged archive                 : {zip_path} ({zip_path.stat().st_size:,} B)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""
Stellaris-Perf-Accelerator Release Packager & Integrity Gate.

Verifies:
  1. release/version.dll is Stellaris-only (UTF-16LE whitelist contains 'stellaris.exe'
     and does NOT contain 'hoi4.exe' or 'eu4.exe').
  2. config/stellaris_perf_accel.ini has NO UTF-8 BOM.
  3. Copies src/build/stellaris_perf_accel.dll and config/stellaris_perf_accel.ini to release/,
     generates release/安装方法.txt, and creates release/Stellaris-Perf-Accelerator-win64.zip.
  4. Asserts exact SHA-256 parity across build/, release/, and inside the zip archive.
"""

import argparse
import hashlib
import json
import pathlib
import shutil
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD_DLL = ROOT / "src" / "build" / "stellaris_perf_accel.dll"
CONFIG_INI = ROOT / "config" / "stellaris_perf_accel.ini"
RELEASE_DIR = ROOT / "release"
VERSION_DLL = RELEASE_DIR / "version.dll"
RELEASE_DLL = RELEASE_DIR / "stellaris_perf_accel.dll"
RELEASE_INI = RELEASE_DIR / "stellaris_perf_accel.ini"
RELEASE_OVERRIDES = RELEASE_DIR / "stellaris_overrides.json"
INSTALL_TXT = RELEASE_DIR / "安装方法.txt"
ZIP_PATH = RELEASE_DIR / "Stellaris-Perf-Accelerator-win64.zip"

INSTALL_GUIDE = """============================================================
  Stellaris-Perf-Accelerator v1.1.1 安装与使用说明
============================================================

【一、安装步骤】
1. 找到您的 Stellaris（群星）游戏根目录（即包含 stellaris.exe 的文件夹）。
   例如：E:\\SteamLibrary\\steamapps\\common\\Stellaris\\
2. 将压缩包内的全部文件直接解压到游戏根目录，解压后应满足以下路径：
   - <游戏根目录>\\version.dll
   - <游戏根目录>\\plugins\\stellaris_perf_accel.dll
   - <游戏根目录>\\plugins\\stellaris_perf_accel.ini
3. 正常启动游戏即可自动加载加速补丁。

【二、如何确认生效】
启动游戏并进入主菜单或读档后，打开：
   <游戏根目录>\\plugins\\stellaris_perf_accel.log
若看到各模块 [OK] 日志以及游戏运行后的 [BENCH] 每日/每月耗时统计，即表示已成功生效。

【三、配置调整】
可使用记事本（保存为 UTF-8 无 BOM 编码）编辑：
   <游戏根目录>\\plugins\\stellaris_perf_accel.ini
任意模块均可设为 0 单独关闭。
注：physfs_freeze_config 保持为 0，以确保读写 .sav 存档时挂载正常。

【四、卸载方法】
关闭游戏后，删除以下文件即可完全还原：
   - <游戏根目录>\\version.dll
   - <游戏根目录>\\plugins\\stellaris_perf_accel.dll
   - <游戏根目录>\\plugins\\stellaris_perf_accel.ini
   - <游戏根目录>\\plugins\\stellaris_perf_accel.log
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())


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
    args = parser.parse_args()

    build_dll = args.dll.resolve() if args.dll is not None else BUILD_DLL
    if not build_dll.is_file():
        alt_dll = ROOT / "src" / "build" / "Release" / "stellaris_perf_accel.dll"
        if args.dll is None and alt_dll.is_file():
            build_dll = alt_dll
        else:
            print(f"[FAIL] Build output missing: {build_dll}", file=sys.stderr)
            return 1
    if not CONFIG_INI.is_file():
        print(f"[FAIL] Config INI missing: {CONFIG_INI}", file=sys.stderr)
        return 1

    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    assert_version_dll_whitelist(VERSION_DLL)
    assert_ini_no_bom(CONFIG_INI)

    shutil.copy2(build_dll, RELEASE_DLL)
    shutil.copy2(CONFIG_INI, RELEASE_INI)
    INSTALL_TXT.write_text(INSTALL_GUIDE, encoding="utf-8", newline="\r\n")

    include_overrides = _has_active_overrides(RELEASE_OVERRIDES)

    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(VERSION_DLL, arcname="version.dll")
        zf.write(RELEASE_DLL, arcname="plugins/stellaris_perf_accel.dll")
        zf.write(RELEASE_INI, arcname="plugins/stellaris_perf_accel.ini")
        if include_overrides:
            zf.write(RELEASE_OVERRIDES, arcname="plugins/stellaris_overrides.json")
        zf.write(INSTALL_TXT, arcname="安装方法.txt")

    # SHA-256 consistency assertions across build/, release/, and zip!
    h_build_dll = sha256_file(build_dll)
    h_rel_dll = sha256_file(RELEASE_DLL)
    h_cfg_ini = sha256_file(CONFIG_INI)
    h_rel_ini = sha256_file(RELEASE_INI)
    h_ver_dll = sha256_file(VERSION_DLL)

    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        h_zip_ver = sha256_bytes(zf.read("version.dll"))
        h_zip_dll = sha256_bytes(zf.read("plugins/stellaris_perf_accel.dll"))
        h_zip_ini = sha256_bytes(zf.read("plugins/stellaris_perf_accel.ini"))
        h_zip_ov = sha256_bytes(zf.read("plugins/stellaris_overrides.json")) if include_overrides else ""

    assert h_build_dll == h_rel_dll == h_zip_dll, "SHA-256 mismatch on stellaris_perf_accel.dll!"
    assert h_cfg_ini == h_rel_ini == h_zip_ini, "SHA-256 mismatch on stellaris_perf_accel.ini!"
    assert h_ver_dll == h_zip_ver, "SHA-256 mismatch on version.dll!"
    if include_overrides:
        h_rel_ov = sha256_file(RELEASE_OVERRIDES)
        assert h_rel_ov == h_zip_ov, "SHA-256 mismatch on stellaris_overrides.json!"
        print(f"[PASS] SHA-256 stellaris_overrides.json : {h_rel_ov} ({RELEASE_OVERRIDES.stat().st_size:,} B)")

    print(f"[PASS] SHA-256 stellaris_perf_accel.dll : {h_rel_dll} ({RELEASE_DLL.stat().st_size:,} B)")
    print(f"[PASS] SHA-256 version.dll              : {h_ver_dll} ({VERSION_DLL.stat().st_size:,} B)")
    print(f"[PASS] SHA-256 stellaris_perf_accel.ini : {h_rel_ini} ({RELEASE_INI.stat().st_size:,} B)")
    print(f"[PASS] Packaged archive                 : {ZIP_PATH} ({ZIP_PATH.stat().st_size:,} B)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)

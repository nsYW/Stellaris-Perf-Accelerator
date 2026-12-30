#!/usr/bin/env python3
"""
PE Import Table & Public Security Gate (Gate 3a — Win7 SP1 x64 + Offline Safety Auditor).
Verifies that built DLLs contain ZERO static imports of Win8+/Win10+ APIs,
optional zero TLS directory/callbacks, zero networking/shell-exec DLLs,
and minimal pure-Win32 kernel32-only imports on version.dll.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any

try:
    import pefile

    HAS_PEFILE = True
except ImportError:
    pefile = None  # type: ignore[assignment]
    HAS_PEFILE = False

FORBIDDEN_WIN8_PLUS_IMPORTS = {
    "WaitOnAddress",
    "WakeByAddressSingle",
    "WakeByAddressAll",
    "VirtualAlloc2",
    "VirtualAlloc2FromApp",
    "SetProcessInformation",
    "GetSystemCpuSetInformation",
    "SetThreadSelectedCpuSets",
    "SetThreadDescription",
    "GetThreadDescription",
    "GetCurrentThreadStackLimits",
    "PrefetchVirtualMemory",
    "SetProcessMitigationPolicy",
    "MapViewOfFile3",
    "GetSystemTimePreciseAsFileTime",
    "DiscardVirtualMemory",
    "OfferVirtualMemory",
    "SetThreadInformation",
}

FORBIDDEN_DLL_PREFIXES = (
    "api-ms-win-core-synch-l1-2-",
    "api-ms-win-core-memory-l1-1-3",
    "api-ms-win-core-memory-l1-1-5",
)

FORBIDDEN_NETWORK_OR_SHELL_DLLS = {
    "ws2_32.dll",
    "wsock32.dll",
    "wininet.dll",
    "winhttp.dll",
    "urlmon.dll",
    "dnsapi.dll",
    "iphlpapi.dll",
    "shell32.dll",
    "crypt32.dll",
    "secur32.dll",
    "netapi32.dll",
}

FORBIDDEN_LOADER_APIS = {
    "VirtualProtect",
    "VirtualProtectEx",
    "VirtualAlloc",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "NtProtectVirtualMemory",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
}


def _inspect_tls_directory(pe: Any) -> dict[str, int]:
    """Inspect PE IMAGE_DIRECTORY_ENTRY_TLS header and callback table pointer."""
    tls_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]
    if tls_idx >= len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        return {"rva": 0, "size": 0, "callbacks": 0, "raw_size": 0}
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[tls_idx]
    tls_rva = int(dd.VirtualAddress)
    tls_size = int(dd.Size)
    callbacks = 0
    raw_size = 0
    if tls_rva != 0 or tls_size != 0:
        pe.parse_data_directories(directories=[tls_idx])
        tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        tls_struct = getattr(tls_dir, "struct", None)
        if tls_struct is not None:
            callbacks = int(getattr(tls_struct, "AddressOfCallBacks", 0) or 0)
            start_va = int(getattr(tls_struct, "StartAddressOfRawData", 0) or 0)
            end_va = int(getattr(tls_struct, "EndAddressOfRawData", 0) or 0)
            if end_va >= start_va:
                raw_size = end_va - start_va
    return {
        "rva": tls_rva,
        "size": tls_size,
        "callbacks": callbacks,
        "raw_size": raw_size,
    }


def audit_binary_report(
    path: Path,
    *,
    check_no_tls: bool = False,
    check_no_network: bool = False,
    check_loader_minimal: bool = False,
) -> dict[str, Any]:
    """Structured Gate 3a Win7-safe IAT (+ optional TLS/offline/loader) audit report."""
    if not HAS_PEFILE or pefile is None:
        return {
            "ok": False,
            "binary": str(path),
            "error": "pefile not installed",
            "dll_count": 0,
            "import_count": 0,
            "imported_dlls": {},
            "exports": [],
            "size_bytes": 0,
            "sha256": "",
            "tls": {"rva": 0, "size": 0, "callbacks": 0, "raw_size": 0, "checked": check_no_tls},
            "violations": ["pefile not installed"],
        }
    if not path.exists():
        return {
            "ok": False,
            "binary": str(path),
            "error": f"Binary not found: {path}",
            "dll_count": 0,
            "import_count": 0,
            "imported_dlls": {},
            "exports": [],
            "size_bytes": 0,
            "sha256": "",
            "tls": {"rva": 0, "size": 0, "callbacks": 0, "raw_size": 0, "checked": check_no_tls},
            "violations": [f"Binary not found: {path}"],
        }

    raw_bytes = path.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    pe = pefile.PE(data=raw_bytes, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ]
    )
    violations: list[str] = []
    imported_dlls: dict[str, list[str]] = {}
    dll_count = 0
    sym_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="replace")
            dll_l = dll.lower()
            dll_count += 1
            syms: list[str] = []
            for pfx in FORBIDDEN_DLL_PREFIXES:
                if dll_l.startswith(pfx):
                    violations.append(f"forbidden DLL import: {dll}")
            if check_no_network and dll_l in FORBIDDEN_NETWORK_OR_SHELL_DLLS:
                violations.append(f"forbidden network/shell DLL import: {dll}")
            if check_loader_minimal and dll_l != "kernel32.dll":
                violations.append(f"loader imports non-kernel32 DLL: {dll}")
            for imp in entry.imports:
                sym_count += 1
                if imp.name:
                    name = imp.name.decode("ascii", errors="replace")
                    syms.append(name)
                    if name in FORBIDDEN_WIN8_PLUS_IMPORTS:
                        violations.append(f"{dll}!{name}")
                    if check_loader_minimal and name in FORBIDDEN_LOADER_APIS:
                        violations.append(f"forbidden loader API: {dll}!{name}")
                else:
                    syms.append(f"ord_{imp.ordinal}")
            imported_dlls[dll] = syms

    exports: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.append(exp.name.decode("ascii", errors="replace"))
            else:
                exports.append(f"ord_{exp.ordinal}")

    tls_info = _inspect_tls_directory(pe)
    tls_info["checked"] = bool(check_no_tls)
    if check_no_tls:
        if tls_info["size"] != 0 or tls_info["rva"] != 0 or tls_info["callbacks"] != 0:
            violations.append(
                f"non-empty PE TLS directory (RVA=0x{tls_info['rva']:X}, Size={tls_info['size']}, "
                f"AddressOfCallBacks=0x{tls_info['callbacks']:X}, raw_tls_bytes={tls_info['raw_size']})"
            )

    return {
        "ok": len(violations) == 0,
        "binary": str(path),
        "name": path.name,
        "size_bytes": len(raw_bytes),
        "sha256": sha256_hex,
        "dll_count": dll_count,
        "import_count": sym_count,
        "imported_dlls": imported_dlls,
        "exports": exports,
        "tls": tls_info,
        "violations": violations,
    }


def format_markdown_report(reports: list[dict[str, Any]]) -> str:
    lines = [
        "### Public Binary Security & Static Import Audit",
        "",
        "| Binary | Size | SHA-256 | Imported DLLs | Imports | Network / Shell DLLs | Status |",
        "| --- | ---: | --- | --- | ---: | ---: | --- |",
    ]
    for r in reports:
        dlls = list(r.get("imported_dlls", {}).keys())
        net_hits = [d for d in dlls if d.lower() in FORBIDDEN_NETWORK_OR_SHELL_DLLS]
        status = "PASS" if r.get("ok") else "FAIL"
        lines.append(
            f"| `{r.get('name', Path(r['binary']).name)}` | {r.get('size_bytes', 0):,} B "
            f"| `{r.get('sha256', '')}` | {', '.join(f'`{d}`' for d in dlls) or 'none'} "
            f"| {r.get('import_count', 0)} | {len(net_hits)} | **{status}** |"
        )
    lines.append("")
    for r in reports:
        name = r.get("name", Path(r["binary"]).name)
        lines.append(f"<details><summary>Full static imports & exports for <code>{name}</code></summary>")
        lines.append("")
        for dll, syms in r.get("imported_dlls", {}).items():
            lines.append(f"- **{dll}** ({len(syms)}): `{', '.join(sorted(syms))}`")
        exps = r.get("exports", [])
        if exps:
            lines.append(f"- **Exports** ({len(exps)}): `{', '.join(exps)}`")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    return "\n".join(lines)


def audit_binary(
    path: Path,
    optional: bool = False,
    *,
    check_no_tls: bool = False,
    check_no_network: bool = False,
    check_loader_minimal: bool = False,
    reports_out: list[dict[str, Any]] | None = None,
) -> int:
    if not HAS_PEFILE:
        print("[FAIL] pefile not installed. Install with: pip install pefile")
        return 2
    if not path.exists():
        if optional:
            print(f"[SKIP] Optional binary not present: {path}")
            return 0
        print(f"[FAIL] Binary not found: {path}")
        return 1
    rep = audit_binary_report(
        path,
        check_no_tls=check_no_tls,
        check_no_network=check_no_network,
        check_loader_minimal=check_loader_minimal,
    )
    if reports_out is not None:
        reports_out.append(rep)
    if not rep["ok"]:
        print(
            f"[FAIL] {path.name}: PE IAT/TLS audit violations detected: {rep['violations']}"
        )
        return 1
    notes = []
    if check_no_tls:
        notes.append("0 TLS directory/callbacks")
    if check_no_network:
        notes.append("0 network/shell DLLs")
    if check_loader_minimal:
        notes.append("kernel32-only zero-CRT loader")
    extra = (", " + ", ".join(notes)) if notes else ""
    print(
        f"[PASS] {path.name}: Win7-safe IAT verified "
        f"({rep['dll_count']} DLLs, {rep['import_count']} imports, 0 Win8+ static imports{extra})"
    )
    return 0


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Audit x64 PE DLLs for Win7 SP1 x64 static IAT safety, offline safety, "
            "and optional zero-TLS / zero-CRT loader checks."
        )
    )
    parser.add_argument(
        "targets",
        nargs="*",
        type=Path,
        help="PE binaries to audit.",
    )
    parser.add_argument(
        "--check-no-tls",
        action="store_true",
        help="Fail if PE IMAGE_DIRECTORY_ENTRY_TLS is non-empty.",
    )
    parser.add_argument(
        "--check-no-network",
        action="store_true",
        help="Fail if any networking, shell-execution, or credential DLL is statically imported.",
    )
    parser.add_argument(
        "--check-loader-minimal",
        action="store_true",
        help="Fail if loader imports anything outside kernel32.dll or any patch/debug API.",
    )
    parser.add_argument(
        "--report-md",
        type=Path,
        default=None,
        help="Append a Markdown static security audit summary to this file.",
    )
    args = parser.parse_args()

    rc = 0
    reports: list[dict[str, Any]] = []
    if args.targets:
        for t in args.targets:
            rc |= audit_binary(
                t,
                optional=False,
                check_no_tls=args.check_no_tls,
                check_no_network=args.check_no_network,
                check_loader_minimal=args.check_loader_minimal,
                reports_out=reports,
            )
    else:
        build_dir = repo / "src" / "build"
        accel_dlls = sorted(build_dir.glob("*_perf_accel.dll")) if build_dir.is_dir() else []
        if not accel_dlls:
            accel_dlls = [build_dir / "stellaris_perf_accel.dll"]
        for dll in accel_dlls:
            rc |= audit_binary(
                dll,
                optional=False,
                check_no_tls=args.check_no_tls,
                check_no_network=args.check_no_network,
                check_loader_minimal=args.check_loader_minimal,
                reports_out=reports,
            )
        for vpath in (
            build_dir / "version.dll",
            repo / "release" / "version.dll",
        ):
            if vpath.exists():
                rc |= audit_binary(
                    vpath,
                    optional=True,
                    check_no_tls=args.check_no_tls,
                    check_no_network=args.check_no_network,
                    check_loader_minimal=args.check_loader_minimal,
                    reports_out=reports,
                )
    if args.report_md is not None and reports:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        existing = args.report_md.read_text(encoding="utf-8") if args.report_md.exists() else ""
        sep = "\n" if existing and not existing.endswith("\n") else ""
        args.report_md.write_text(existing + sep + format_markdown_report(reports), encoding="utf-8")
    return rc


if __name__ == "__main__":
    sys.exit(main())

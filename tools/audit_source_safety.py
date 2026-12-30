#!/usr/bin/env python3
"""
Source-Level Zero-Backdoor & Dynamic API Transparency Auditor.
Scans all C/C++ production sources (src/games/ + sdk/) and:
  1. Hard-fails CI if any networking, shell/process-exec, registry-write/service,
     credential-access, or Steam-DRM/DLC tampering API/string appears in code.
  2. Enumerates every LoadLibrary / GetProcAddress call site across the entire
     codebase for full public disclosure in SECURITY_AUDIT.md / CI Job Summary.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

FORBIDDEN_CATEGORIES: list[tuple[str, re.Pattern[str]]] = [
    (
        "networking",
        re.compile(
            r"\b(WinHttp\w*|InternetOpen\w*|InternetConnect\w*|HttpOpenRequest\w*|"
            r"HttpSendRequest\w*|URLDownloadToFile\w*|WSAStartup|WSASocket\w*|WSAConnect\w*|"
            r"getaddrinfo)\b|(?i:\b(?:wininet|winhttp|ws2_32|urlmon)\.dll\b)"
        ),
    ),
    (
        "process_or_shell_exec",
        re.compile(
            r"\b(CreateProcess[AW]?|CreateProcessAsUser[AW]?|CreateProcessWithLogonW|"
            r"ShellExecute[AW]?|ShellExecuteEx[AW]?|WinExec|_popen|_wpopen)\b|"
            r"(?<![.\w>])(?:std::)?(?:_w)?system\s*\("
        ),
    ),
    (
        "registry_write_or_persistence",
        re.compile(
            r"\b(RegSetValue\w*|RegCreateKey\w*|RegDeleteValue\w*|RegDeleteKey\w*|"
            r"CreateService[AW]?|OpenSCManager[AW]?|ChangeServiceConfig\w*)\b"
        ),
    ),
    (
        "credential_access",
        re.compile(
            r"\b(CryptUnprotectData|CredEnumerate[AW]?|CredRead[AW]?|LsaRetrievePrivateData)\b"
        ),
    ),
    (
        "steam_drm_or_dlc_tampering",
        re.compile(
            r"(?i:\b(?:steam_api64\.dll|steam_api\.dll|SteamAPI_RestartAppIfNecessary|"
            r"BIsDlcInstalled|BIsSubscribedApp)\b)"
        ),
    ),
]

DYNAMIC_API_RE = re.compile(
    r"\b(LoadLibrary[AW]?|LoadLibraryEx[AW]|GetProcAddress)\s*\("
)

SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def strip_comments_preserve_lines(text: str) -> str:
    """Strip C/C++ // and /* */ comments while preserving line numbers and string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_chr = False
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif in_chr:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if c == "'":
                in_chr = False
            i += 1
        elif c == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            if c == '"':
                in_str = True
            elif c == "'":
                in_chr = True
            out.append(c)
            i += 1
    return "".join(out)


def audit_repo(repo_root: Path) -> dict[str, object]:
    files_scanned = 0
    violations: list[tuple[str, str, int, str, str]] = []
    dynamic_sites: list[tuple[str, int, str, str]] = []

    for sub in ("src/games", "sdk"):
        base = repo_root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in SOURCE_EXTS:
                continue
            if "third_party" in p.parts or "tests" in p.parts:
                continue
            files_scanned += 1
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8", errors="replace")
            cleaned = strip_comments_preserve_lines(raw)
            for lineno, line in enumerate(cleaned.splitlines(), 1):
                snippet = " ".join(line.strip().split())
                if not snippet:
                    continue
                for cat, pat in FORBIDDEN_CATEGORIES:
                    m = pat.search(line)
                    if m:
                        violations.append((cat, rel, lineno, m.group(0), snippet[:140]))
                m2 = DYNAMIC_API_RE.search(line)
                if m2:
                    dynamic_sites.append((rel, lineno, m2.group(1), snippet[:140]))

    return {
        "ok": len(violations) == 0,
        "files_scanned": files_scanned,
        "violations": violations,
        "dynamic_sites": dynamic_sites,
    }


def format_markdown(rep: dict[str, object]) -> str:
    violations: list[tuple[str, str, int, str, str]] = rep["violations"]  # type: ignore[assignment]
    dyn: list[tuple[str, int, str, str]] = rep["dynamic_sites"]  # type: ignore[assignment]
    status = "PASS" if rep["ok"] else "FAIL"
    lines = [
        "### Source-Level Zero-Backdoor & Dynamic API Audit",
        "",
        "| Check | Scope | Hits | Status |",
        "| --- | --- | ---: | --- |",
        f"| Forbidden Networking / Process-Exec / Registry-Write / Credential / Steam-DRM APIs | {rep['files_scanned']} C/C++ files (`src/games/` + `sdk/`) | {len(violations)} | **{status}** |",
        f"| Publicly Disclosed Dynamic API Call Sites (`LoadLibrary*` / `GetProcAddress`) | {rep['files_scanned']} C/C++ files | {len(dyn)} | **AUDITED** |",
        "",
        f"<details><summary>Complete list of all {len(dyn)} dynamic API call sites (<code>LoadLibrary*</code> / <code>GetProcAddress</code>)</summary>",
        "",
    ]
    for rel, lineno, api, snippet in dyn:
        safe = snippet.replace("`", "'")
        lines.append(f"- `{rel}:{lineno}` (**{api}**): `{safe}`")
    lines.append("")
    lines.append("</details>")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit production C/C++ sources for forbidden APIs and disclose all dynamic API lookups."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--report-md",
        type=Path,
        default=None,
        help="Append Markdown audit report to this file.",
    )
    args = parser.parse_args()

    rep = audit_repo(args.root.resolve())
    if args.report_md is not None:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        existing = args.report_md.read_text(encoding="utf-8") if args.report_md.exists() else ""
        sep = "\n" if existing and not existing.endswith("\n") else ""
        args.report_md.write_text(existing + sep + format_markdown(rep), encoding="utf-8")

    if not rep["ok"]:
        print(f"[FAIL] Source safety audit found {len(rep['violations'])} forbidden API hits:")
        for cat, rel, lineno, sym, snippet in rep["violations"]:  # type: ignore[misc]
            print(f"  [{cat}] {rel}:{lineno} ({sym}): {snippet}")
        return 1

    print(
        f"[PASS] Source safety audit verified "
        f"({rep['files_scanned']} C/C++ files, 0 forbidden networking/exec/persistence/credential/DRM APIs, "
        f"{len(rep['dynamic_sites'])} dynamic API call sites disclosed)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

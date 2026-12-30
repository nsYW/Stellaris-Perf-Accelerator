**English** | [简体中文](#安全策略与公开验真指南)

# Security Policy & Public Verification

`Stellaris-Perf-Accelerator` is a 100% open-source, offline native C++ performance optimization and bugfix plugin for *Stellaris* (`stellaris.exe`). Because native DLL mods run in-process, every release is designed for **full public auditability** so users never have to rely on blind trust.

## Verifiable Guarantees

1. **Zero Network, Zero Telemetry, Zero DRM Modification**
   - Every CI run executes `tools/audit_pe_imports.py --check-no-network` (static binary IAT) AND `tools/audit_source_safety.py` (full C/C++ source scan across `src/games/` and all 4 `sdk/` submodules) to enforce zero networking, process/shell execution, registry-write/persistence, credential-access, or Steam-DRM/DLC tampering APIs, and publishes every single `LoadLibrary*` / `GetProcAddress` call site in `SECURITY_AUDIT.md`.
   - Every build artifact is additionally scanned by the open-source **ClamAV** antivirus engine (`clamav-scan` CI job) with full scan logs published in GitHub Actions.
   - `version.dll` is an open-source transparent Win32 proxy loader (`--check-no-tls --check-no-network`) importing only `KERNEL32.dll` and activating strictly when loaded by `stellaris.exe`.
   - The full imported DLL/symbol table and SHA-256 of every built binary are published automatically in each GitHub Actions run summary.

2. **Cloud-Built Releases & Cryptographic Provenance (SLSA)**
   - Official release archives are built directly from public source on Microsoft-hosted GitHub Actions (`windows-latest`) runners—never packaged on a private workstation—and attested via Sigstore / GitHub Build Provenance.
   - Anyone can cryptographically verify a downloaded release archive with the GitHub CLI:
     ```bash
     gh attestation verify Stellaris-Perf-Accelerator-win64.zip --owner nsYW
     ```

3. **Automated Static Analysis & Community Oversight**
   - GitHub **CodeQL** scans the C++ codebase on every push, pull request, and weekly schedule.
   - Pull requests, commit diffs, SDK submodule commits, and CI logs are completely public.

## Reporting a Security Concern

If you discover a security issue, unexpected binary behavior, or supply-chain concern, please open a [GitHub Security Advisory](https://github.com/nsYW/Stellaris-Perf-Accelerator/security/advisories/new) or file a public [GitHub Issue](https://github.com/nsYW/Stellaris-Perf-Accelerator/issues).

---

# 安全策略与公开验真指南

`Stellaris-Perf-Accelerator` 是面向《群星》（`stellaris.exe`）的 100% 开源、纯离线原生 C++ 性能优化与缺陷修复插件。由于原生 DLL 插件运行在游戏进程内，本项目将每次发布都设计为**全链路公开可审计**，玩家无需盲信作者即可自行核验。

## 可验证的安全承诺

1. **零联网、零遥测、不触碰 Steam/DRM 校验**
   - 每次 CI 都会执行 `tools/audit_pe_imports.py --check-no-network`（二进制静态导入表门禁）与 `tools/audit_source_safety.py`（全量 C/C++ 源码与 4 大 SDK 扫描），强制保证 **0 个网络、外部进程/命令执行、注册表写入/持久化、凭证窃取或 Steam DRM/DLC 篡改 API**，并把全仓库每一处 `LoadLibrary*` / `GetProcAddress` 动态加载点全部公示在 `SECURITY_AUDIT.md` 中。
   - 每次构建产物均会通过独立的开源 **ClamAV** 杀毒扫描任务（`clamav-scan`）全量查毒，并在 GitHub Actions 摘要页公开结果。
   - 引导器 `version.dll` 为开源透明 Win32 代理（`--check-no-tls --check-no-network`），仅导入 `KERNEL32.dll` 且仅在宿主进程名为 `stellaris.exe` 时激活。
   - 每次 GitHub Actions 构建摘要页都会自动公示双 DLL 的完整静态导入表、导出表与 SHA-256 哈希。

2. **GitHub 官方云端编译 + 密码学溯源证明（SLSA）**
   - 所有官方 Release 压缩包均由微软托管的 GitHub Actions（`windows-latest`）服务器直接从公开源码编译打包，**绝不由私人本地电脑打包上传**，并附带 Sigstore / GitHub 构建溯源证明。
   - 任何人都可以用 GitHub CLI 一行命令验证下载包是否与公开源码构建产物逐字节一致：
     ```bash
     gh attestation verify Stellaris-Perf-Accelerator-win64.zip --owner nsYW
     ```

3. **自动安全扫描与社区公开监督**
   - 每次 Push、PR 及每周定时都会运行 GitHub 官方 **CodeQL** C++ 静态安全扫描，结果在仓库 **Security** 页公开可查。
   - 所有提交记录、PR Diff、4 个核心 SDK 子模块版本与 CI 构建日志全部公开透明，欢迎任何人审查或自行从源码编译。

## 报告安全问题

如发现任何安全隐患、异常二进制行为或供应链风险，欢迎通过 [GitHub Security Advisory](https://github.com/nsYW/Stellaris-Perf-Accelerator/security/advisories/new) 私密上报，或直接提交公开 [GitHub Issue](https://github.com/nsYW/Stellaris-Perf-Accelerator/issues)。

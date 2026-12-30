**English** | [简体中文](#代码签名与隐私策略)

# Code Signing & Privacy Policy

## Code Signing Attribution

Free code signing is provided by [SignPath.io](https://signpath.io), using a certificate issued by the [SignPath Foundation](https://signpath.org) (open-source signing program). Official release archives are additionally attested with GitHub Sigstore / SLSA Build Provenance.

## Signing & Release Policy

- **Automated CI Builds Only**: Only binaries compiled directly from public source code in this repository on GitHub-hosted Actions runners (`windows-latest`) are eligible for signing and release publication. Local workstation builds are never signed or published as official releases.
- **Public Verification Gates**: Every build must pass offline determinism/unit tests, Win7/offline PE static import auditing (`tools/audit_pe_imports.py`), and SIMD alignment auditing (`tools/audit_simd_alignment.py`) before packaging.
- **Team Roles**:
  - **Maintainer / Approver**: `nsYW` (repository owner; two-factor authentication enabled on GitHub).
  - **Contributors / Reviewers**: Open to public community review via GitHub Pull Requests, Issues, and transparent Actions build logs.

## Privacy Policy

`Stellaris-Perf-Accelerator` runs **100% offline**:
- It collects **zero** user data, analytics, crash telemetry, or identifiers.
- It makes **zero** network connections (enforced in CI via static import auditing).
- Diagnostic logs (`plugins/stellaris_perf_accel.log` and optional benchmark summaries) are written strictly to the local game directory and never transmitted anywhere.

---

# 代码签名与隐私策略

## 代码签名致谢

本项目由 [SignPath.io](https://signpath.io) 与 [SignPath Foundation](https://signpath.org)（开源代码签名计划）提供免费开源代码签名服务；所有官方 Release 压缩包同时附带 GitHub Sigstore / SLSA 构建溯源证明。

## 签名与发布规范

- **仅限自动化 CI 构建**：只有由 GitHub 官方托管构建环境（`windows-latest`）直接从本仓库公开源码编译生成的产物才具备签名与官方发布资格；私人本地编译的二进制文件绝不签名或作为官方 Release 分发。
- **公开自动化门禁**：每次打包前必须全部通过离线确定性/单测套件、Win7 与零联网 PE 静态导入表审计（`tools/audit_pe_imports.py`）以及 SIMD 对齐审计（`tools/audit_simd_alignment.py`）。
- **角色职责**：
  - **维护者 / 审批人**：`nsYW`（仓库所有者，GitHub 账号已启用两步验证 2FA）。
  - **贡献者 / 审查者**：面向全体社区公开，通过 Pull Requests、Issues 与公开 Actions 构建日志进行透明审查。

## 隐私声明

`Stellaris-Perf-Accelerator` **100% 纯离线运行**：
- 收集 **0 条**用户数据、行为分析、崩溃遥测或设备标识；
- 发起 **0 次**网络连接（由 CI 静态导入表审计强制约束）；
- 诊断日志（`plugins/stellaris_perf_accel.log` 及可选基准统计）仅写入本地游戏目录，绝不上传至任何外部服务器。

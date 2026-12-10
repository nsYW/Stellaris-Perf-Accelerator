# Stellaris Performance Accelerator `v1.0.0` (`4.6.x+ x64`)

**English** | [简体中文](README_CN.md)

[![Stellaris Version](https://img.shields.io/badge/Stellaris-Steam%204.6.1%2F4.6.2%2B%20(0--RVA)-blue)](#installation)
[![Semantics](https://img.shields.io/badge/Semantics-100%25%20Bit--Exact-brightgreen)](#verification)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

A native Windows x64 C++20 performance plugin for **Stellaris `4.6.1 / 4.6.2+` (Windows x64 / Steam Proton — 100% Pure 0-RVA dynamic semantic resolution automatically resilient across future x64 patches)**.

Built on the exact same four shared C++20 core runtime SDKs as [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) and [`HOI4-Perf-Accelerator`](https://github.com/nsYW/HOI4-Perf-Accelerator) ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)), it replaces brute-force workarounds with provable **mathematical models, algebraic folding, and complexity-class reductions** across late-game mega-galaxies and extreme modpacks (**Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UI Overhaul Dynamic**, etc.), under strict guarantees:
- Does not modify any base-game or mod `.txt` scripts, assets, or save formats.
- Does not skip simulation days, simplify AI evaluation, or alter MP checksums / Ironman rules.
- Preserves **100% deterministic, bit-exact simulation** (`1e5` fixed-point math, trigger short-circuit order, and `[meta] BYTE_EXACT = True` save integrity), certified across a 10.22-year 52-mod (`14.8 GB`) hands-off run with **0 crashes**.

---

## Benchmark Results (`v1.0.0` · 52-Mod `14.8 GB` Mega-Modpack)

Measured hands-off at Speed 5 on **Stellaris `v4.6.2`** (24-thread hybrid P+E CPU) running **52 mods (`14.8 GB`)** including **Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, More Events, Expanded Events, UI Overhaul Dynamic, and Ethics & Civics Classic** across **10.22 years (`3,679` days / `122` months)** on the identical save (Vanilla OFF vs `v1.0.0` ON, zero game/mod edits, **0 crashes**):

| Metric | Vanilla (OFF) | `v1.0.0` Accelerated (ON) | Improvement |
|---|---:|---:|---:|
| **10.22-Year Wall Time (`3,679` days)** | `1,120.7 s` | **`365.1 s`** | **`3.07×`** (`-755.6 s` / `-67.4%`) |
| **Main Gameplay CPU (Phase 1)** | `722.7 s` | **`261.1 s`** | **`2.77×`** (`-63.9%`) |
| **Main Total CPU (Boot + Gameplay)** | `797.9 s` | **`318.7 s`** | **`2.50×`** (`-60.1%`) |
| **Real Effective Cores** | `1.93 cores` | **`3.86 cores`** | **`2.00×`** (Main serial `39.9% → 1.9%`) |
| **Amdahl 8-Core Speedup Cap** | `2.11×` | **`7.07×`** | **`3.35×`** unlocked parallelism |
| **Spinlock Pause Samples** | `29,037` | **`9,806`** | **`-66.2%`** cross-core bus contention |
| **`>=120ms` Total Stutter Time / Count** | `233.3 s` (`279`) | **`16.0 s`** (`84`) | **`-93.1%`** (**`14.5×`** lower) |
| **`>=1s` Hard Freezes / Worst Spike** | `12` / `82.98 s` | **`0` / `0.74 s`** | **100% eliminated / `111.5×` lower** |
| **10.22-Yr Daily / Month-1 Steady State** | — | Daily `p50=21.18 ms`<br>Month-1 `p50=21.60 ms` | **Zero late-game snowball** (`max=132.2 ms`) |
| **714-Slot 0-RVA Cold / Warm Resolve** | `9,027 ms` | **`346 ms` / `0.08 ms`** | **`26.1×`** cold / instant warm cache |
| **52-Mod Startup Main CPU (0–90s)** | `75.12 s` | **`57.59 s`** | **`1.30×`** (`-23.3%`) |

### 10.22-Year Overall Speedup & Multi-Core Scaling

![52-Mod 10.22-Year Overview & Multi-Core Scaling](docs/charts/en/01_modpack_10yr_overview_en.png)

### Stutter Elimination & 10.22-Year Daily / Month-1 Stability Curve

![Stutter Elimination & 10.22-Year Daily/Month-1 Curve](docs/charts/en/02_stutter_and_10yr_daily_curve_en.png)

### Startup Loading, 0-RVA Engine, Save/IO & Core Kernel Throughput

![Startup Loading, 0-RVA Engine & Save/IO Throughput](docs/charts/en/03_startup_sig_io_save_accel_en.png)

---

## Core Mechanisms: Graph Theory & State-Space Optimization (`v1.0.0`)

This project attacks the two foundational mathematical bottlenecks of grand-strategy simulation—**large-scale dynamic graph computation** and **high-dimensional discrete state-space explosion**—achieving asymptotic complexity reductions under strict **100% bit-exact** equivalence.

### 1. Graph Theory & Topological Acceleration
1. **Late-Game Dependency DAG Acceleration & Relational Graph Pruning**
   - **Paradox Limitation**: Planets, pops, buildings, modifiers, and diplomatic triggers form a high-fanout dependency DAG that vanilla Stellaris re-traverses without memoization every day and month, driving late-game main-thread slowdown.
   - **Graph-Theoretic Mechanism**: Applies topological reduction and incremental short-circuiting across hot dependency graphs; across 10.22 live years, `Ultra DAG` alone records **`110.99M` accelerated hits**, pinning 122 consecutive Month-1 ticks flat at **`p50 = 21.60 ms`**.
2. **Hierarchical Shortest-Path & Topological Routing Foundation (CCH / ALT Landmark $A^*$ / Radix Heap)**
   - **Paradox Limitation**: Fleet routing and reachability across mega-galaxy hyperlane/gateway graphs trigger repeated scalar full-graph searches during wartime and late-game crises.
   - **Graph-Theoretic Mechanism**: `algo_core` provides **Customizable Contraction Hierarchies (CCH)**, triangle-inequality **ALT Landmark $A^*$**, 4-ary indexed heaps, and monotone **Radix Heaps**, paired with Stellaris's BFS pruning and high-frequency path caching (`path_hf`) to eliminate redundant topological scans.
3. **Trigger AST Homomorphic Reduction (`S-FOLD v1/v2` Tree Contraction) + W^X x86-64 Micro-JIT**
   - **Paradox Limitation**: Heavy modpacks create tens of thousands of deeply nested `CAndTrigger` / `COrTrigger` / `CNorTrigger` and `CMeanTimeToHappen` expression trees, causing severe virtual-dispatch and branch-misprediction spikes.
   - **Graph-Theoretic Mechanism**: Treats Boolean trigger ASTs as contractible directed trees—applying associativity and identity laws via **S-FOLD v1** same-mode flattening (`AND-in-AND` / `OR-in-OR`) and **S-FOLD v2** dead-node elision + constant folding—and compiles hot trees directly onto dual-mapped `PAGE_EXECUTE_READ` (W^X) x86-64 slabs (`4,096`-entry constant-mask cache). Live 10.22-yr result: **`59,916`** trees flattened, **`93,916`** triggers compiled, **`79.93M`** JIT hits.
4. **Compressed Sparse Row Call Graph (`CallGraphCSR`) + Minimum-Entropy 2-Byte 0-RVA Solver (26.1× Cold Scan)**
   - **Paradox Limitation**: Hardcoded offsets break on patches, while naive full-image scanning across the 58.4 MB `/GR-` executable adds **`9,027 ms`** of cold-boot overhead.
   - **Graph-Theoretic Mechanism**: `sig_engine` builds a single-pass `BuildUnifiedCodeIndex` and **`CallGraphCSR`** adjacency graph, selecting **minimum-entropy 2-byte rare anchors** for batched parallel filtering (`ParallelRawAobCache`) with call-graph neighborhood verification—cutting cold 0-RVA resolution of all **`714` targets + `6` struct offsets** to **`346 ms` (26.1×)** (`0.08 ms` warm).

### 2. State-Space Reduction & Succinct Algebraic Coding
5. **Commutative Monoid Presence Algebra (`J-ZMC Monoid`)**
   - **Paradox Limitation**: `CModifier::GetValue`, twin `1e5` economy calculators, and `RegisterModifierDefinition` degrade to $O(N)$–$O(N^2)$ linear scans over sparse high-dimensional modifier states.
   - **State-Space Mechanism**: Models modifier presence as a **commutative monoid (`J-ZMC`) 8,192-bit compact shadow bitmap** invalidated across all write paths, rejecting empty modifier queries in a single `O(1)` bit test alongside incremental `O(1)` token hash maps and unrolled FNV-1a probes.
6. **Multi-Dimensional Inverted Bitset Pruning (`K-SWI / Bitset256`) & Information-Theoretic Indexing (`Binary Fuse / PGM-Index`)**
   - **Paradox Limitation**: Galaxy-wide `has_*_flag` triggers (`CHasFlagBaseTrigger::Evaluate`) and static state lookups repeatedly walk scattered containers across hundreds of thousands of entities.
   - **State-Space Mechanism**: Deploys zero-false-negative **K-SWI 256-bit Bloom pre-filtering (`Bitset256`) + 8-wide unaligned SSE2 flag scans**; `algo_core` additionally provides near-information-theoretic **Binary Fuse Filters** ($\approx 1.13\log_2(1/\varepsilon)$ bits/key), $\varepsilon$-bounded piecewise-linear **PGM-Indexes**, and columnar **Vertical Bitsets** to keep hot state queries L1/L2-resident.
7. **Epoch-Invariant State Caching (`SeqlockRing` Epoch Rings + Static Dataflow Dead-Store Elimination)**
   - **Paradox Limitation**: Late-game rules, pops, fleets, and modifier states are recomputed tens of millions of times within the same state epoch, while 28 hot `QueryPerformanceCounter` calls write into unread stack slots.
   - **State-Space Mechanism**: Exploits intra-epoch state invariance via wait-free **`SeqlockRing` epoch-stamped caches** and sparse micro-kernels (`arm_pop + rules = 10.87M`, `mic + cln = 78.30M` hits), and provably bypasses 28 zero-reader dead-store `QPC` slots via static dataflow invariants.
8. **Exact `1e5` Fixed-Point State Arithmetic (Granlund-Montgomery Magic Multiplication & Integer Convergence)**
   - **State-Space Mechanism**: Replaces high-latency `idiv` and floating-point drift across `1e5` economy/modifier paths and 25 hot `sqrt` sites with reciprocal magic multiplication and monotonic pure-integer square-root convergence (`MagicDivS64 = 48,840` verified cases, `[meta] BYTE_EXACT = True`).

### 3. Queueing-Theoretic Concurrency, Closed-Loop Control & Zero-Stall I/O
9. **Lock-Free MESI-Shared Fast-Pop (`P-WCH`) + `WAITPKG` + Hybrid P/E-Core Topology Capping**
   - Replaces oversubscribed `21 + 21` worker contention with MESI-Shared fast-pop, adaptive capping (`21→7` / `21→4`), `WAITPKG` bounded waiting, and hybrid P/E steering (`P=7, E=8`)—doubling `RealEffCores` (`1.93 → 3.86`), slashing `MainSerialOnly` (`39.9% → 1.9%`), and cutting spinlock pauses by **`66.2%`** (`88.52M` fast-path hits).
10. **Closed-Loop IMC-PI + $C^2$ Minimum-Jerk + 40-Byte $P^2$ `p95` Governor & Zero-Stall Startup/Save I/O**
    - `FrameGovernorCore` combines 40-byte online $P^2$ quantile tracking with IMC-PI feedback and $C^2$ minimum-jerk smoothing across 13 decoupling points—reducing `>=120ms` stutters by **`-93.1%`** and eliminating **`>=1s` hard freezes (`12 → 0`)**; paired with `5,061`-dir VFS negative caching, post-`main()` 512 MB OS prefetch (`-23.3%` startup main CPU), `O(N)` backward log expansion (`894K` duplicate skips), 10 `zlib-ng` SIMD hooks, native two-stage async saves, and strict W^X / Win7 / SSE2 safety gates.

---

## Installation

### Requirements
- **Stellaris Steam `4.6.1 / 4.6.2+` (Windows x64 / Steam Proton)** — automatically resilient across future x64 patches via **100% 0-RVA semantic resolution** (exits cleanly without modifying memory if core validation ever fails on an unrecognized build).

### Steps
1. Download `Stellaris-Perf-Accelerator-win64.zip` from the latest [GitHub Releases](https://github.com/nsYW/Stellaris-Perf-Accelerator/releases) (or from [`release/`](release/)).
2. Extract into `<STELLARIS_DIR>` (where `stellaris.exe` lives):
   - **No existing `version.dll`**: extract all files so the layout is:
     ```text
     <STELLARIS_DIR>/
     ├── stellaris.exe
     ├── version.dll                 (bundled Stellaris-only open-source proxy loader)
     └── plugins/
         ├── stellaris_perf_accel.dll
         └── stellaris_perf_accel.ini
     ```
   - **Already using a third-party `version.dll` plugin loader**: keep your existing `version.dll` and copy only `plugins\stellaris_perf_accel.dll` and `plugins\stellaris_perf_accel.ini` into `<STELLARIS_DIR>\plugins\`.
3. Launch Stellaris normally. Diagnostics and benchmarks are written to `plugins\stellaris_perf_accel.log` and `plugins\stellaris_perf_accel_summary.txt` (save edits to `stellaris_perf_accel.ini` as **UTF-8 without BOM**).

### Linux / Steam Deck (Steam Proton)
1. In Steam, open Stellaris **Properties → Compatibility**, force a **Proton** version for Windows x64 `stellaris.exe`, and extract the files above.
2. Add to **Properties → General → Launch Options**:
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```

---

## Building from Source

Requires Windows x64, **Visual Studio 2019 / 2022 / 2026 C++ Build Tools (MSVC x64)**, and **CMake** (`src\build.bat` prefers `Ninja`):

```bat
git clone --recursive https://github.com/nsYW/Stellaris-Perf-Accelerator.git
cd Stellaris-Perf-Accelerator\src
build.bat
```

Run the offline verification suite:
```bat
src\build\test_stellaris_offline.exe "C:\Path\To\Stellaris\stellaris.exe"
```

---

## Verification

- **52-Mod (`14.8 GB`) 10.22-Year Live A/B Certification (0 Crashes)**: Verified hands-off across `3,679` days (`122` months) with Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UI Overhaul Dynamic, and full localization packs — **0 crashes**, **`3.07×`** wall-clock speedup, **`>=1s` hard freezes reduced `12 → 0`**, and `[meta]` save parity **`BYTE_EXACT = True`**.
- **3 Automated Offline & Binary Gates (100% Green)**:
  - `test_stellaris_offline.exe`: Verifies all **`714/714`** 0-RVA symbols + `6/6` struct offsets against live `stellaris.exe`, cold (`~346 ms`) and warm disk-cache round-trip (`< 0.2 ms`, 100% bit-identical), `MagicDivS64` (`48,840` cases) / `ParseInt` / `Float` / `FromStr` differential fuzzing, VFS safety allowlist, `SessionLifecycleBus` reset, and W^X JIT / S-FOLD / J-ZMC / K-SWI unit suites.
  - `tools/audit_pe_imports.py`: Verifies **0 Win8+/Win10+ static imports** (`stellaris_perf_accel.dll`: `2 DLLs, 154 imports, 0 Win8+ static imports`).
  - `tools/audit_simd_alignment.py`: Statically audits x64 instruction encodings across all **`2,510`** `.pdata` functions and verifies **0 real non-stack aligned SIMD (`movaps`/`movapd`/`movdqa`/`vmov*`) memory operands**.
  - `tools/package_release.py`: Asserts `version.dll` targets `stellaris.exe` exclusively, `INI` has no UTF-8 BOM, and SHA-256 matches identically across `build/`, `release/`, and the release ZIP.

---

## Disclaimer & License

- Designed for single-player performance; obtain host and lobby agreement before using in multiplayer.
- The Stellaris thin-layer source code in this repository is licensed under the [MIT License](LICENSE). It links our four GPL-3.0 core SDK repositories ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)) — compiled binaries linked with them are subject to GPL-3.0 — and uses `zlib-ng v2.2.4` (zlib License) and `Microsoft mimalloc v2.1.9` (MIT License) under their respective licenses.

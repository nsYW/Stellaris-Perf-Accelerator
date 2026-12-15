# Stellaris Performance Accelerator `v1.1.0` (`4.6.x+ x64`)

**English** | [简体中文](README_CN.md)

[![Stellaris Version](https://img.shields.io/badge/Stellaris-Steam%204.6.1%2F4.6.2%2B%20(0--RVA)-blue)](#installation)
[![Semantics](https://img.shields.io/badge/Semantics-100%25%20Bit--Exact-brightgreen)](#verification)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

A native Windows x64 C++20 performance plugin for **Stellaris `4.6.1 / 4.6.2+` (Windows x64 / Steam Proton — 100% Pure 0-RVA dynamic semantic resolution automatically resilient across future x64 patches)**.

Built on the exact same four shared C++20 core runtime SDKs as [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) and [`HOI4-Perf-Accelerator`](https://github.com/nsYW/HOI4-Perf-Accelerator) ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)), it replaces brute-force workarounds with provable **mathematical models, algebraic folding, and complexity-class reductions** across late-game mega-galaxies and extreme modpacks (**Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UI Overhaul Dynamic**, etc.), under strict guarantees:
- Does not modify any base-game or mod `.txt` scripts, assets, or save formats.
- Does not skip simulation days, simplify AI evaluation, or alter MP checksums / Ironman rules.
- Preserves **100% deterministic, bit-exact simulation** (`1e5` fixed-point math, trigger short-circuit order, and `[meta] BYTE_EXACT = True` save integrity), certified across both a 10.22-year A/B benchmark (`4.29×` faster) and a **172.7-year (`62,166`-day) 52-mod (`14.8 GB`) endurance run with 0 crashes**.
- Includes lightweight **0-RVA vanilla crash guards**: `crash_guard_remove_districts = 1` (4.6.2 `remove_all_districts` empty-array CTD) and `varval_uaf_guard = 1` (neutralizes dangling `CVariableValue` deferred modifier links on heavy modlists, auto-sleeping via body contract if patched upstream).

---

## Benchmark Results (`v1.1.0` · 52-Mod `14.8 GB` Mega-Modpack)

Measured hands-off at Speed 5 on **Stellaris `v4.6.2`** (24-thread hybrid P+E CPU) running **52 mods (`14.8 GB`)** including **Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, More Events, Expanded Events, UI Overhaul Dynamic, and Ethics & Civics Classic** across **10.22 years (`3,679` days / `122` months)** on the identical save (Vanilla OFF vs `v1.1.0` ON, zero game/mod edits, **0 crashes**):

| Metric | Vanilla (OFF) | `v1.1.0` Accelerated (ON) | Improvement |
|---|---:|---:|---:|
| **10.22-Year Wall Time (`3,679` days)** | `1,120.7 s` | **`261.3 s`** | **`4.29×`** (`-859.4 s` / `-76.7%`) |
| **Main Gameplay CPU (Phase 1)** | `722.7 s` | **`170.4 s`** | **`4.24×`** (`-76.4%`) |
| **Main Total CPU (Boot + Gameplay)** | `797.9 s` | **`228.0 s`** | **`3.50×`** (`-71.4%`) |
| **Real Effective Cores** | `1.93 cores` | **`3.86 cores`** | **`2.00×`** (Main serial `39.9% → 1.9%`) |
| **Amdahl 8-Core Speedup Cap** | `2.11×` | **`7.07×`** | **`3.35×`** unlocked parallelism |
| **Spinlock Pause Samples** | `29,037` | **`9,806`** | **`-66.2%`** cross-core bus contention |
| **`>=120ms` Total Stutter Time / Count** | `233.3 s` (`279`) | **`12.5 s`** (`65`) | **`-94.6%`** (**`18.7×`** lower) |
| **`>=1s` Hard Freezes / Worst Spike** | `12` / `82.98 s` | **`0` / `0.58 s`** | **100% eliminated / `143.1×` lower** |
| **Late-Game Mega-Galaxy 1-Yr (`370d`, Live)** | `129.0 ms` work / `225.3 ms` wall (`v1.0.5`) | **`84.1 ms` work (`p50=73.4 ms`)**<br>**`141.3 ms` wall** (`59.7 s/yr`) | **`-34.8%` work / `-37.3%` wall** (`Month-1 p50=88.0 ms`, **0 crashes**) |
| **714-Slot 0-RVA Cold / Warm Resolve** | `9,027 ms` | **`346 ms` / `0.08 ms`** | **`26.1×`** cold / instant warm cache |
| **52-Mod Startup Main CPU (0–90s)** | `75.12 s` | **`57.59 s`** | **`1.30×`** (`-23.3%`) |

### 10.22-Year Overall Speedup & Multi-Core Scaling

![52-Mod 10.22-Year Overview & Multi-Core Scaling](docs/charts/en/01_modpack_10yr_overview_en.png)

### Stutter Elimination & 10.22-Year Daily / Month-1 Stability Curve

![Stutter Elimination & 10.22-Year Daily/Month-1 Curve](docs/charts/en/02_stutter_and_10yr_daily_curve_en.png)

### Startup Loading, 0-RVA Engine, Save/IO & Core Kernel Throughput

![Startup Loading, 0-RVA Engine & Save/IO Throughput](docs/charts/en/03_startup_sig_io_save_accel_en.png)

---

## Core Mechanisms: Graph Theory & State-Space Optimization (`v1.1.0`)

This project attacks the two foundational mathematical bottlenecks of grand-strategy simulation—**large-scale dynamic graph computation** and **high-dimensional discrete state-space explosion**—achieving asymptotic complexity reductions under strict **100% bit-exact** equivalence, hardened for long-campaign stability with **353 normalized body-contract auto-sleep guards** (`v1.1.0` default profile trims high-risk UI/memory-pool/experimental hooks to optional INI toggles while retaining core speedup).

### 1. Graph Theory & Topological Acceleration
1. **Late-Game Dependency DAG Acceleration & Relational Graph Pruning**
   - **Paradox Limitation**: Planets, pops, buildings, modifiers, and diplomatic triggers form a high-fanout dependency DAG that vanilla Stellaris re-traverses without memoization every day and month, driving late-game main-thread slowdown.
   - **Graph-Theoretic Mechanism**: Applies topological reduction and incremental short-circuiting across hot dependency graphs (`ModDagDispatch`); across the **172.7-year (`62,166`-day)** 52-mod endurance run, `Ultra DAG` alone recorded **`1.33 billion` accelerated hits** (`1,327,939,604`), keeping 2,071 consecutive Month-1 ticks virtually flat (`p50 = 46.19 ms` vs normal daily `p50 = 44.07 ms`, and `22.92 ms` in years 0–20).
2. **Hierarchical Shortest-Path & Hyperlane Routing Kernel (CCH / ALT Landmark $A^*$ / Radix Heap + CSR Hyperlane SSSP)**
   - **Paradox Limitation**: Fleet routing and reachability across mega-galaxy hyperlane/gateway graphs trigger repeated scalar full-graph searches during wartime and late-game crises.
   - **Graph-Theoretic Mechanism**: `algo_core` provides **Customizable Contraction Hierarchies (CCH)**, triangle-inequality **ALT Landmark $A^*$**, 4-ary indexed heaps, and monotone **Radix Heaps**, paired with Stellaris's active stateless **CSR Hyperlane SSSP (`hyperlane_sssp_accel`)** and reciprocal magic edge-cost arithmetic (`hyperlane_cost_div`); peripheral experimental graph caches remain opt-in in `stellaris_perf_accel.ini`.
3. **Trigger AST Homomorphic Reduction (`S-FOLD v1/v2` Tree Contraction) + W^X x86-64 Micro-JIT**
   - **Paradox Limitation**: Heavy modpacks create tens of thousands of deeply nested `CAndTrigger` / `COrTrigger` / `CNorTrigger` and `CMeanTimeToHappen` expression trees, causing severe virtual-dispatch and branch-misprediction spikes.
   - **Graph-Theoretic Mechanism**: Treats Boolean trigger ASTs as contractible directed trees—applying associativity and identity laws via **S-FOLD v1** same-mode flattening (`AND-in-AND` / `OR-in-OR`) and **S-FOLD v2** dead-node elision + constant folding—and compiles hot trees directly onto dual-mapped `PAGE_EXECUTE_READ` (W^X) x86-64 slabs (`4,096`-entry constant-mask cache). Live 172.7-yr result: **`100,894`** trees flattened, **`164,750`** triggers compiled, **`1.88 billion`** (`1,879,359,498`) JIT hits.
4. **Compressed Sparse Row Call Graph (`CallGraphCSR`) + Minimum-Entropy 2-Byte 0-RVA Solver & Body-Contract Auto-Sleep**
   - **Paradox Limitation**: Hardcoded offsets break on patches, while naive full-image scanning across the 58.4 MB executable adds **`9,027 ms`** of cold-boot overhead.
   - **Graph-Theoretic Mechanism**: `sig_engine` builds a single-pass `BuildUnifiedCodeIndex` and **`CallGraphCSR`** adjacency graph with instruction-boundary decoding, selecting **minimum-entropy 2-byte rare anchors** for batched parallel filtering (`ParallelRawAobCache`) and verifying **`353` normalized struct-displacement body contracts** (`Auto-Sleep` automatically disables any single hook whose layout shifts on a future patch)—resolving all **`717` 0-RVA slots + `6` core offsets** in **`~330 ms`** cold (`~1.6 ms` warm cache).

### 2. State-Space Reduction & Succinct Algebraic Coding
5. **Commutative Monoid Presence Algebra (`J-ZMC Monoid`)**
   - **Paradox Limitation**: `CModifier::GetValue`, twin `1e5` economy calculators, and `RegisterModifierDefinition` degrade to $O(N)$–$O(N^2)$ linear scans over sparse high-dimensional modifier states.
   - **State-Space Mechanism**: Models modifier presence as a **commutative monoid (`J-ZMC`) 8,192-bit compact shadow bitmap** invalidated across all write paths, rejecting empty modifier queries in a single `O(1)` bit test alongside incremental `O(1)` token hash maps and unrolled FNV-1a probes.
6. **Multi-Dimensional Inverted Bitset Pruning (`K-SWI / Bitset256`) & Information-Theoretic Indexing (`Binary Fuse / PGM-Index`)**
   - **Paradox Limitation**: Galaxy-wide `has_*_flag` triggers (`CHasFlagBaseTrigger::Evaluate`) and static state lookups repeatedly walk scattered containers across hundreds of thousands of entities.
   - **State-Space Mechanism**: Deploys zero-false-negative **K-SWI 256-bit Bloom pre-filtering (`Bitset256`) + 8-wide unaligned SSE2 flag scans**; `algo_core` additionally provides near-information-theoretic **Binary Fuse Filters** ($\approx 1.13\log_2(1/\varepsilon)$ bits/key), $\varepsilon$-bounded piecewise-linear **PGM-Indexes**, and columnar **Vertical Bitsets** to keep hot state queries L1/L2-resident.
7. **Read-Only Epoch Invariance Caching (`SeqlockRing` Game-Rules Cache + Static Dataflow Dead-Store Elimination)**
   - **Paradox Limitation**: Late-game game rules (`CGameRules` borders/habitability/ideology/rule evaluation) are re-evaluated millions of times within the same read-only parallel phase, while 28 hot `QueryPerformanceCounter` calls write into unread stack slots.
   - **State-Space Mechanism**: Exploits intra-epoch read-only invariance via wait-free **`SeqlockRing` epoch-stamped caches (`gamerules_cache`)** strictly scoped to read-only `ParallelFor` windows (passing straight through to vanilla outside them), and provably bypasses 28 zero-reader dead-store `QPC` slots via static dataflow invariants.
8. **Exact `1e5` Fixed-Point State Arithmetic (Granlund-Montgomery Magic Multiplication & Integer Convergence)**
   - **State-Space Mechanism**: Replaces high-latency `idiv` and floating-point drift across `1e5` economy/modifier paths and 25 hot `sqrt` sites with reciprocal magic multiplication and monotonic pure-integer square-root convergence (`MagicDivS64 = 48,840` verified cases, `[meta] BYTE_EXACT = True`).

### 3. Queueing-Theoretic Concurrency, Pure Render-Only Frame Control & Zero-Stall I/O
9. **Lock-Free MESI-Shared Fast-Pop (`P-WCH`) + `WAITPKG` + Hybrid P/E-Core Topology Capping**
   - Replaces oversubscribed `21 + 21` worker contention with MESI-Shared fast-pop, topology-aware adaptive worker scaling (`21→11` / `21→4` on 24-thread hybrid CPUs, auto-scaling on any CPU), 3-site native `CPdxParallelFor` grain refinement, `WAITPKG` bounded waiting, and hybrid P/E steering—doubling `RealEffCores` (`1.93 → 3.86`), slashing `MainSerialOnly` (`39.9% → 1.9%`), and cutting spinlock pauses by **`66.2%`** (**`1.47B / 1.53B` = `96.1%`** fast-wait hit rate and **`500.8M`** lock-free pops over 172.7 years).
10. **Closed-Loop IMC-PI + $C^2$ Minimum-Jerk + 40-Byte $P^2$ Pure Render-Only Governor, Zero-Stall I/O & Vanilla Crash Guard**
    - `FrameGovernorCore` combines 40-byte online $P^2$ quantile tracking with IMC-PI feedback and $C^2$ minimum-jerk smoothing across **5 pure render-cadence hooks** (steady **60 FPS** at Speed 5 with **zero HUD/GUI/entity/Steam intrusion**; optional invasive skipping available via `fg_invasive_scene_skip = 0`), paired with `5,052`-dir VFS negative caching, post-`main()` 512 MB OS prefetch (`-23.3%` startup main CPU), $O(N)$ backward log deduplication (**`3.90M`** duplicate mod errors skipped over 172.7 years), 10 `zlib-ng` SIMD hooks, native async saves, and a **0-RVA vanilla `remove_all_districts` empty-array crash guard**—under strict W^X / Win7 / SSE2 safety gates.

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

- **52-Mod (`14.8 GB`) 10.22-Year Live A/B + 172.7-Year (`62,166`-Day) Endurance Certification (0 Crashes)**:
  - **10.22-Year A/B**: Verified hands-off across `3,679` days (`122` months) with Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UI Overhaul Dynamic, and full localization packs — **0 crashes**, **`3.07×`** wall-clock speedup, **`>=1s` hard freezes `12 → 0`**, and `[meta]` save parity **`BYTE_EXACT = True`**.
  - **172.7-Year Hardened Endurance (`v1.0.3+`)**: Continuous **`62,166`-day** (`2,071`-month) 52-mod run with **0 crashes** (`1.88B` Micro-JIT hits, `1.33B` DAG hits, `3.90M` duplicate error logs skipped, `20.0–22.5 s/yr` early-game and `72.6 s/yr` even at year 118, and `1` vanilla `remove_all_districts` empty-array CTD prevented live).
- **3 Automated Offline & Binary Gates (100% Green)**:
  - `test_stellaris_offline.exe`: Verifies all **`717/717`** 0-RVA slots + `6/6` core struct offsets + **`353/353`** body-contract auto-sleep hashes against live `stellaris.exe`, cold (`~330 ms`) and warm disk-cache round-trip (`~1.6 ms`, 100% bit-identical), `MagicDivS64` (`48,840` cases) / `ParseInt` / `Float` / `FromStr` / `RobinHood192` differential fuzzing, VFS safety allowlist, `SessionLifecycleBus` reset, and W^X JIT / S-FOLD / J-ZMC / K-SWI unit suites.
  - `tools/audit_pe_imports.py`: Verifies **0 Win8+/Win10+ static imports** (`stellaris_perf_accel.dll`: `3 DLLs, 157 imports, 0 Win8+ static imports`).
  - `tools/audit_simd_alignment.py`: Statically audits x64 instruction encodings across all **`2,631`** `.pdata` functions and verifies **0 real non-stack aligned SIMD (`movaps`/`movapd`/`movdqa`/`vmov*`) memory operands**.
  - `tools/package_release.py`: Asserts `version.dll` targets `stellaris.exe` exclusively, `INI` has no UTF-8 BOM, and SHA-256 matches identically across `build/`, `release/`, and the release ZIP.

---

## Disclaimer & License

- Designed for single-player performance; obtain host and lobby agreement before using in multiplayer.
- The Stellaris thin-layer source code in this repository is licensed under the [MIT License](LICENSE). It links our four GPL-3.0 core SDK repositories ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)) — compiled binaries linked with them are subject to GPL-3.0 — and uses `zlib-ng v2.2.4` (zlib License) and `Microsoft mimalloc v2.1.9` (MIT License) under their respective licenses.

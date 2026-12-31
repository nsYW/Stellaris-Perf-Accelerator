# Stellaris Performance Accelerator `v1.1.4` (`4.6.x+ x64`)

**English** | [简体中文](README_CN.md)

[![CI Build](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/build.yml/badge.svg)](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/build.yml)
[![CodeQL](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/codeql.yml/badge.svg)](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nsYW/Stellaris-Perf-Accelerator/badge)](https://scorecard.dev/viewer/?uri=github.com/nsYW/Stellaris-Perf-Accelerator)
[![Stellaris Version](https://img.shields.io/badge/Stellaris-Steam%204.6.1%2F4.6.2%2B%20(0--RVA)-blue)](#installation)
[![Semantics](https://img.shields.io/badge/Semantics-100%25%20Bit--Exact-brightgreen)](#verification)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

<p align="center">
  <img src="docs/thumbnail.png" alt="Stellaris Performance Accelerator" width="420">
</p>

<p align="center">
  <b>Clausewitz Performance Suite:</b>
  &nbsp;<a href="https://github.com/nsYW/EU4-Perf-Accelerator"><b>EU4</b> (up to 4.70×)</a> &nbsp;|&nbsp;
  <a href="https://github.com/nsYW/HOI4-Perf-Accelerator"><b>HOI4</b> (up to 2.08×)</a> &nbsp;|&nbsp;
  <b>Stellaris</b> (up to 4.29×)
</p>

A native Windows x64 C++20 performance plugin for **Stellaris `4.6.1 / 4.6.2+` (Windows x64 / Steam Proton — 100% Pure 0-RVA dynamic semantic resolution automatically resilient across future x64 patches)**.

Built on the exact same four shared C++20 core runtime SDKs as [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) and [`HOI4-Perf-Accelerator`](https://github.com/nsYW/HOI4-Perf-Accelerator) ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)), it rewrites the real engine bottlenecks across mega-galaxies and extreme modpacks (**Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UI Overhaul Dynamic**, etc.)—spanning modifier DAGs, economy/pop groups, fleet combat/auras/designers, sensors/routing, diplomacy/AI decisions, trigger JITs, thread-pool contention, startup I/O, save serialization, async spooling, and MP save transfers—under strict guarantees:
- Does not modify any base-game or mod `.txt` scripts, assets, or save formats.
- Does not skip simulation days, simplify AI evaluation, or alter MP checksums / Ironman rules.
- Preserves **100% deterministic, bit-exact simulation** (`1e5` fixed-point math, trigger short-circuit order, zero wall-clock TTLs, and `[meta] BYTE_EXACT = True` save integrity), certified across a 10.22-year A/B benchmark (`4.29×` faster), a **172.7-year (`62,166`-day) 52-mod (`14.8 GB`) endurance run with 0 crashes**, and live 1,013-system / 11,504-planet save conservation audits.
- Includes lightweight **0-RVA vanilla crash guards**: `crash_guard_remove_districts = 1` (4.6.2 `remove_all_districts` empty-array CTD) and `varval_uaf_guard = 1` (neutralizes dangling `CVariableValue` deferred modifier links on heavy modlists, auto-sleeping via body contract if patched upstream).

### Security & Capability Boundary (At a Glance)

| Scope | Behavior |
|---|---|
| **What it touches** | In-process CPU/memory optimization inside `stellaris.exe` only; local logs/config in `<STELLARIS_DIR>\plugins\`. |
| **Network / Telemetry** | **None (0 network/shell/credential DLL imports, enforced in CI).** Runs 100% offline. |
| **System / Steam / DRM** | **None.** Zero autostart, zero system-directory writes, zero Steam/DLC/licensing modifications. |
| **Trust & Verification** | Built exclusively on GitHub Actions with **SLSA provenance** + **CodeQL** + **OpenSSF Scorecard** + **ClamAV scan** + public `SECURITY_AUDIT.md`. You can also keep your existing `version.dll` or [build from source](#building-from-source) in 3 minutes. |

---

## Benchmark Results (`v1.1.0+` · 52-Mod `14.8 GB` Mega-Modpack)

Measured hands-off at Speed 5 on **Stellaris `v4.6.2`** (24-thread hybrid P+E CPU) running **52 mods (`14.8 GB`)** including **Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, More Events, Expanded Events, UI Overhaul Dynamic, and Ethics & Civics Classic** across **10.22 years (`3,679` days / `122` months)** on the identical save (Vanilla OFF vs Accelerated ON, zero game/mod edits, **0 crashes**):

| Metric | Vanilla (OFF) | Accelerated (ON) | Improvement |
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
| **717-Slot 0-RVA Cold / Warm Resolve** | `9,027 ms` | **`346 ms` / `0.08 ms`** | **`26.1×`** cold / instant warm cache |
| **52-Mod Startup Main CPU (0–90s)** | `75.12 s` | **`57.59 s`** | **`1.30×`** (`-23.3%`) |

### 10.22-Year Overall Speedup & Multi-Core Scaling

![52-Mod 10.22-Year Overview & Multi-Core Scaling](docs/charts/en/01_modpack_10yr_overview_en.png)

### Stutter Elimination & 10.22-Year Daily / Month-1 Stability Curve

![Stutter Elimination & 10.22-Year Daily/Month-1 Curve](docs/charts/en/02_stutter_and_10yr_daily_curve_en.png)

### Startup Loading, 0-RVA Engine, Save/IO & Core Kernel Throughput

![Startup Loading, 0-RVA Engine & Save/IO Throughput](docs/charts/en/03_startup_sig_io_save_accel_en.png)

---

## Complete Optimization Catalog (`v1.1.4`)

Every optimization targets a profiled `stellaris.exe` engine bottleneck with **100% bit-exact** parity, guarded by **357 normalized body-contract auto-sleep hashes** (optional high-risk/experimental modules remain configurable in `stellaris_perf_accel.ini`).

### 1. Native C++ Late-Game Simulation, Modifier DAG, Economy/Pops, Fleets & Pathfinding
1. **`CModifier` Dependency DAG Dispatch, J-ZMC Shadow Bitmap & Flat Modifier Merging**
   - **Paradox Limitation**: `CModifier::GetValue`, `AddModifier`, `CopyScaled`, `CModifierManager::RecalcWorker`, `CModifierNode::AddNode`, and global `g_ModDefDB` dirty-bit ORs degrade into linear scans, cross-core MESI RFO storms, and redundant `CPooledModifier` clones.
   - **Optimization**: Deploys a **J-ZMC 8,192-bit presence bitmap** (with Dekker `seq_cst` invalidation and `BumpCModMutGen` write tracking) plus 4/8-wide SSE2/AVX2 scans; generation-stamped $O(N+M)$ sparse-set `AddModifier` merging and branchless `CopyScaled`; `ModDagDispatch`, content-keyed `CPooledModifier` deduplication, and test-before-set dirty guards (**`1.33B`** `Ultra DAG` hits across 172.7 years, flattening Month-1 `p50` to **`46.19 ms`**).
2. **Economic Categories, `1e5` Resource Tables & Pop-Group Acceleration**
   - **Paradox Limitation**: All 8 twin `CEconomicCategory` functions, `TryGetTriggeredModifier`, `CEconResourceTable` reset/accumulate, `SumPlanetPopModifiers`, habitability/happiness updates, `PopCountToScale`, and `CCountPopGroupTrigger::GetCount` perform repeated scalar scans and slow 64-bit divisions across tens of thousands of pop groups.
   - **Optimization**: Applies **J-ZMC 512-bit Bloom + SSE2** across all 8 economic twins and triggered modifiers, zero-delta skips on 6 parallel atomic reduce sites, fused SSE2 across `CEconResourceTable`/`CalcHappiness`/`CalcHabitability`/9-key pop-modifier extraction, generation-stamped colonizable-species deduplication, zero-alloc bulk `CCountPopGroupTrigger` counting, and magic division for `PopCountToScale`/`WorkforceToScale`.
3. **Fleet Combat, Aura Collection, Movement Commits & Auto Ship Designer Freeze Fix**
   - **Paradox Limitation**: `CFleetCombat::FindTargetsInRange` performs pairwise scans, `CollectFleetAuraSources`/`CheckAuraChanges` run $O(F \cdot S^2)$ linear deduplication, `CShip::UpdateWeaponAndHangarComponents`/`UpdateRegenRates`/`CStrikeCraftComponent::Update` repeat multi-key lookups, fleet order progress deep-copies the full empire `CModifier` daily, and Auto Ship Designer runs expensive `EvaluateAiWeight` before `CanEquipComponent` (causing 7-second freezes).
   - **Optimization**: Adds conservative AABB + 1D sweep-line target pruning, 5-instruction peaceful-fleet fast-exit, `O(1)` incremental TLS aura deduplication with 4B-aligned MurmurHash3 change checks, single-pass 13-key fused SSE2 regen + hangar prefetching, zero-copy 7× ship/missile caches, direct 3-ID fixed-point fleet order progress, and reordered `CanEquipComponent`-first designer checks with scoped weight memoization.
4. **Sensor BFS, Intel, Cloaking Detection & System Visibility**
   - **Paradox Limitation**: `CCountry::ExpandSensorBFS` degrades to $O(N^2)$ sorted-array `memmove`s, `UpdateVisibleFleets`/`UpdateSystemIntel` repeatedly scan galaxy-wide fleets and known objects, `CanSeeFleet` probes cloaking hash tables for uncloaked fleets, and `system_blocks_sensors` repeatedly evaluates scripts per system.
   - **Optimization**: Replaces `ExpandSensorBFS` with an **$O(V+E)$ Dial's bucket priority queue** (exact vanilla pop order), builds a per-tick **CSR Fleet Visibility Index** with SSE2 intel scans and `O(1)` `HasKnownObject` bitsets, short-circuits uncloaked fleets, caches `UpdateSurveyedSystems` and per-system fleet summaries by epoch, and adds a strict pure-leaf allowlist + mod-sound `(root, sys_idx)` TLS cache for `system_blocks_sensors`.
5. **Hyperlane Routing, Exact `1e5` Fixed-Point Math & Division-Free Geometry**
   - **Paradox Limitation**: New-game and late-game hyperlane distance queries, `CStarGraph::GetHyperlaneEdgeCost`, `CFixedPoint::SinTaylor`, `FixedVec2::operator/=`, and 25 hot 64-bit Newton-Raphson `isqrt` loops incur heavy `idiv` latency.
   - **Optimization**: Deploys deterministic epoch/topology-fingerprinted (zero wall-clock TTL) **CSR Hyperlane SSSP** with vanilla-exact `nh < hops[v]` tie-breaking, Granlund-Montgomery 64-bit magic division for edge costs and `FixedVec2`, 12-cycle branchless bit-exact `SinTaylor`, and hardware `sqrtsd` + exact integer verification across all 25 `isqrt64` sites.
6. **Diplomacy, Casus Belli, Planet Decisions & Read-Only Parallel Epoch Caches**
   - **Paradox Limitation**: Late-game opinion modifiers, `UpdateCasusBelli`, `CPlanetDecision::Potential`/`IsAllowed`, `CGameRules` (borders, uncapped habitability, ideology, hostile fleets), and `CTechnology::CanResearch` are re-evaluated tens of millions of times per read-only phase, while 28 release-build `QueryPerformanceCounter` calls write to unread stack slots.
   - **Optimization**: Applies **bilinear unary bitmask pre-filtering** and outer invariant hoisting to opinion modifiers and Casus Belli, country/owner memoization and lazy checks to decisions and tech research, wait-free **`SeqlockRing` rules/opinion caches** strictly gated to verified read-only parallel scopes (with an independent unfrozen `HostileEpoch`), and provable dead-store `QPC` bypasses.

### 2. Script Engine, S-FOLD Tree Contraction, W^X Micro-JIT & Event-Scope Lifecycle
7. **Trigger AST Homomorphic Reduction (`S-FOLD v1/v2`) + W^X x86-64 Micro-JIT**
   - **Paradox Limitation**: Heavy modpacks create tens of thousands of deeply nested `CAndTrigger` / `COrTrigger` / `CNorTrigger` and `CMeanTimeToHappen` trees, causing severe virtual-dispatch and branch-misprediction spikes.
   - **Optimization**: Flattens associative subtrees (`S-FOLD v1`) and eliminates dead/constant nodes (`S-FOLD v2`), compiling hot trees onto dual-mapped `PAGE_EXECUTE_READ` (W^X) x86-64 slabs (`4,096`-entry constant-mask cache)—**`100,894`** trees flattened, **`164,750`** triggers compiled, and **`1.88B`** JIT hits across 172.7 years.
8. **K-SWI 256-Bit Flag Bloom Filtering, Trait/Ethic SSE2 & `CVariableValue` Bitsets**
   - **Paradox Limitation**: Galaxy-wide `has_*_flag` (`CHasFlagBaseTrigger::Evaluate`), trait/ethic loops, `CHasModifierTrigger`, `CCheckModifierValueTrigger`, and `CVariableValue` evaluation degenerate into pointer chasing.
   - **Optimization**: Deploys zero-false-negative **K-SWI 256-bit Bloom + 8-wide unaligned SSE2** flag scans, 2-wide 64-bit SSE2 trait/ethic scans, fused direct-SIMD `CheckModifierValue`, and dynamically probed 4 KB `CVariableValue` scope-change bitsets with constant-leaf fast paths.
9. **`CEventScope` Lifecycle & `O(1)` Scope Link Resolution**
   - **Paradox Limitation**: `CEventScope::IsValid`/`GetOwner` traverse cascading binary search trees, while `CEventScope` copy/assign/dtor and `ResolveScopeLink` run hundreds of millions of times per campaign.
   - **Optimization**: Auto-decodes `O(1)` `tzcnt`/`BSF` flat jump tables replacing the BSTs, adds shallow POD fast paths covering `~96%` of scope copies/assignments, and provides a single-copy `ResolveScopeLink` path with exact `fromfrom` self-loop resolution.

### 3. Multi-Core Thread Pool, 60 FPS Render-Only Governor, Startup I/O, Serialization & MP Transfer
10. **Hybrid P/E-Core Thread Pool, `P-WCH v2.0` MESI-Shared Fast-Pop, `WAITPKG` & 3-Site `CPdxParallelFor` Grain Refinement**
    - **Paradox Limitation**: Oversubscribed `21 + 21` worker threads trigger cache-line ping-pong, `CTask::Wait` exponential spin-stalls, `WorkerWake` broadcast storms, and coarse-grain parallel tail latency.
    - **Optimization**: Auto-caps and soft-pins workers to P/E cores (`21→11` / `21→4` on 24T hybrid CPUs), disables Win11 EcoQoS, and combines MESI-Shared lock-free fast-pop, Dekker `seq_cst` wake gating, bounded `WAITPKG` (`UMONITOR`/`UMWAIT`) waiting, and 3-site 0-RVA native `CPdxParallelFor` grain refinement (`UpdateShipParallel`/`PopFaction`/`PlanetDaily`, zero index reorder)—doubling `RealEffCores` (`1.93 → 3.86`) and cutting spinlock pauses by **`66.2%`** (**`96.1%`** fast-wait hit rate over 172.7 years).
11. **Closed-Loop IMC-PI + $C^2$ Minimum-Jerk 60 FPS Pure Render Governor & 2D GUI Batch Pruning**
    - **Paradox Limitation**: Blocking VSync and redundant intermediate renders slow Speed 5, while 11 `CMapIconManager::UpdateIconArray<T>` $O(N^2)$ prune loops and `CGui::Update` deferred deletions freeze solar-system entry and UI teardown; `CEffectButton`/`CGuiObject::UpdatePosition` spark micro-`ParallelFor` wake storms.
    - **Optimization**: `FrameGovernorCore` smooths **5 pure render-cadence hooks** via 40-byte $P^2$ quantile + IMC-PI + $C^2$ minimum-jerk (**60 FPS** at Speed 5, zero HUD/entity/Steam intrusion, `<=4 ms` input wake, ~3 FPS background); upgrades all 11 `CMapIconManager` loops and `CGui::Update` batch teardown to $O(N)$ alongside `O(1)` `GetGraphicalPosition` hashing and devirtualized GUI visibility checks.
12. **Startup VFS Negative Cache, 512 MB OS Parallel Prefetch, DX11 Shader Cache & $O(1)$ Load Indexes**
    - **Paradox Limitation**: 52-mod boots trigger millions of missing-file probes, redundant DX11 shader compiles, 1 MB buffer churn, $O(N^2)$ 100%-load stalls (`RegisterModifierDefinition`, `reader.cpp` variables, localization duplicate scans, global pointer shifts), and mod error storms causing $O(N^2)$ `CLog::Write` `memcpy` and mutex contention.
    - **Optimization**: Combines `5,052`-dir read-only VFS negative caching, post-`main()` 512 MB parallel OS page-cache prefetch, `D3DCompile` DXBC disk cache, adaptive `PHYSFS_setBuffer`, 60 Hz loading-pump throttling, $O(1)$ load/localization hash indexes, SSE2 pointer removal, and lock-free 2-layer `ErrorLog` deduplication (preserving first occurrences; **`3.90M`** duplicate mod errors skipped over 172.7 years).
13. **Zero-`sscanf`/`sprintf` Save Lexer & Serializer, `zlib-ng v2.2.4` & Async Atomic Saves**
    - **Paradox Limitation**: Text and binary Ironman/MP saves rely on per-byte virtual lexer calls, ternary-tree token lookups, slow `sscanf`/`sprintf`, and single-threaded legacy `zlib 1.2.8`, while deeply nested species names can overflow `CMemoryFile`'s 2 GB indent limit.
    - **Optimization**: Accelerates `CLexer`/`CTokenTable`/`CWriter`/`CReader` and binary array I/O with direct RAM scanning, flat lowercase hash snapshots, zero-`sprintf`/`sscanf` 2-digit LUT serialization (preserving vanilla `%lli` octal fixed-point parity), and safe indent capping (`save_indent_cap = 8`), backed by 10 SIMD `zlib-ng v2.2.4` bridges and atomic background `async_save_spool`.
14. **100% Vanilla-Compatible `CLargeFile` Sliding-Window MP Save Transfer**
    - **Paradox Limitation**: Vanilla `CLargeFile` uses stop-and-wait (`W=1`) and shifts remaining chunks via `_Chunks.Remove(0)` ($O(N^2)$ gigabyte-scale copying) with Nakama end-of-frame flush delays.
    - **Optimization**: Preserves exact **64 KB** wire chunks (100% compatible with unmodded clients), eliminates `_Chunks.Remove(0)` via an `O(1)` cursor, and scales to bounded Steam `W=10` (`640 KB`) / Nakama `W=24` (`1.5 MB`) sliding windows with zero-frame ACK refill and 3 s stall retransmit.

### 4. Cross-Version 0-RVA Resolution, Auto-Sleep Contracts, Session Reset & Vanilla Crash Guards
15. **Pure 0-RVA Semantic Solver + `357/357` Body-Contract Auto-Sleep + Full Session Reset**
    - **Paradox Limitation**: Hardcoded offsets break on patches, naive full-image AOB scans add **`9,027 ms`** cold boot, and lobby/hotjoin/save-load transitions before Day 1 can leak cross-session cache state.
    - **Optimization**: `sig_engine` builds `BuildUnifiedCodeIndex` + `CallGraphCSR` in one pass using minimum-entropy 2-byte anchors to solve all **`717` 0-RVA slots + `6` core offsets** in **`~330 ms`** cold (`~1.6 ms` warm disk cache), verifies **`357/357` normalized struct-displacement body contracts** at startup (auto-sleeping any shifted hook on future updates), polls `PollSessionTransition` across lobby/load/hotjoin/Day-0 boundaries, and enforces W^X / Win7 / SSE2 invariants.
16. **0-RVA Vanilla Engine Crash Guards (`crash_guard_remove_districts` + `varval_uaf_guard`)**
    - **Paradox Limitation**: Vanilla Stellaris `4.6.2` suffers deterministic CTDs on empty-array `remove_all_districts = yes` and heavy-mod dangling `CVariableValue` deferred modifier links (UAF).
    - **Optimization**: Ships two 100% bit-exact 0-RVA guards neutralizing empty-district faults and nulling dangling `g_pDeferredModifierLinks` entries on `~CVariableValue` (reclaiming to `0 B` RAM after startup), both auto-sleeping via body contracts once patched upstream.

---

## Installation

### Requirements
- **Stellaris Steam `4.6.1 / 4.6.2+` (Windows x64 / Steam Proton)** — automatically resilient across future x64 patches via **100% 0-RVA semantic resolution** (exits cleanly without modifying memory if core validation ever fails on an unrecognized build).

### Steps
1. Download `Stellaris-Perf-Accelerator-win64.zip` from the latest [GitHub Releases](https://github.com/nsYW/Stellaris-Perf-Accelerator/releases).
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
4. **If no `.log` appears in `plugins\` on Windows (plugin not loading)**: right-click `stellaris.exe` → **Properties → Compatibility** and **untick "Disable fullscreen optimizations"** (as well as any compatibility mode). Windows AppCompat loads `System32\AcGenral.dll`, which imports `System32\version.dll` ahead of the game's directory and bypasses the local proxy `version.dll`.

### Linux / Steam Deck (Steam Proton)
1. In Steam, open Stellaris **Properties → Compatibility**, force a **Proton** version for Windows x64 `stellaris.exe`, and extract the files above.
2. Add to **Properties → General → Launch Options**:
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```

---

## Building from Source

Requires Windows x64, **Visual Studio 2019 / 2022 / 2026 C++ Build Tools (MSVC x64 + MASM `ml64`)**, and **CMake** (`src\build.bat` prefers `Ninja`):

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

- **52-Mod (`14.8 GB`) 10.22-Year Live A/B + 172.7-Year (`62,166`-Day) Endurance + 1,013-System Live Save Conservation Certification**:
  - **10.22-Year A/B**: Verified hands-off across `3,679` days (`122` months) with Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UI Overhaul Dynamic, and full localization packs — **0 crashes**, **`4.29×`** wall-clock speedup, **`>=1s` hard freezes `12 → 0`**, and `[meta]` save parity **`BYTE_EXACT = True`**.
  - **172.7-Year Hardened Endurance**: Continuous **`62,166`-day** (`2,071`-month) 52-mod run with **0 crashes** (`1.88B` Micro-JIT hits, `1.33B` DAG hits, `3.90M` duplicate error logs skipped, `20.0–22.5 s/yr` early-game and `72.6 s/yr` at year 118, preventing vanilla empty-district CTDs and dangling `CVariableValue` links live).
  - **`v1.1.3` Live Save Conservation Audit (1,013 systems / 11,504 planets / 111 empires / 561K pops)**: `[meta]` 2,724 B **100% byte-exact**, `473/502` (`94.22%`) exact sections, `NaN/Inf = 0`, exact country/system/planet/fleet counts, `+0.0174%` pop delta, and `+0.03%` RNG draw delta.
- **3 Automated Offline & Binary Gates (100% Green)**:
  - `test_stellaris_offline.exe`: Verifies all **`717/717`** 0-RVA slots + `6/6` core struct offsets + **`357/357`** body-contract auto-sleep hashes against live `stellaris.exe`, cold (`~330 ms`) and warm disk-cache round-trip (`~1.6 ms`, 100% bit-identical), `MagicDivS64` (`48,840` cases) / `ParseInt` / `ParseFixed1e5Fast` (incl. `%lli` octal fallback) / `Float` / `FromStr` / `RobinHood192` differential fuzzing, VFS safety allowlist, `SessionLifecycleBus` reset, and W^X JIT / S-FOLD / J-ZMC Dekker / K-SWI / MP-OOS regression suites.
  - `tools/audit_pe_imports.py`: Verifies **0 Win8+/Win10+ static imports** across both `stellaris_perf_accel.dll` and open-source `version.dll`.
  - `tools/audit_simd_alignment.py`: Statically audits x64 instruction encodings across all `.pdata` functions and verifies **0 real non-stack aligned SIMD (`movaps`/`movapd`/`movdqa`/`vmov*`) memory operands**.

---

## Security, Public Audit & Code Signing

- **100% Open Source & Cloud-Built**: Official release archives are built directly from public source on Microsoft-hosted GitHub Actions runners with **Sigstore / SLSA Build Provenance** and **GitHub CodeQL** C++ security scanning. Verify any downloaded release archive in one command:
  ```bash
  gh attestation verify Stellaris-Perf-Accelerator-win64.zip --owner nsYW
  ```
- **Zero-Network Static Import Gate**: Every CI run publishes the full static import table and SHA-256 of both DLLs in the Actions job summary (`tools/audit_pe_imports.py --check-no-network`), enforcing **0 networking / shell / credential DLLs** and a zero-TLS `version.dll` proxy importing only `KERNEL32.dll`.
- **Code Signing**: Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org). See [SECURITY.md](SECURITY.md) and [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for full signing, verification, and zero-telemetry privacy policies.

---

## Disclaimer & License

- Designed for single-player performance; obtain host and lobby agreement before using in multiplayer.
- The Stellaris thin-layer source code in this repository is licensed under the [MIT License](LICENSE). It links our four GPL-3.0 core SDK repositories ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)) — compiled binaries linked with them are subject to GPL-3.0 — and uses `zlib-ng v2.2.4` (zlib License) and `Microsoft mimalloc v2.1.9` (MIT License) under their respective licenses.

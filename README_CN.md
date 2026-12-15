# Stellaris 性能加速插件 `v1.1.0`（`4.6.x+ x64`）

[English](README.md) | **简体中文**

[![Stellaris 版本](https://img.shields.io/badge/Stellaris-Steam%204.6.1%2F4.6.2%2B%20(0--RVA)-blue)](#安装与使用)
[![计算语义](https://img.shields.io/badge/计算语义-100%25%20比特精确-brightgreen)](#正确性与安全性验证)
[![开源协议](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

面向 **《群星》（Stellaris）`4.6.1 / 4.6.2+`（Windows x64 / Steam Proton — 100% 纯 0-RVA 语义动态解析，自动兼容当前及后续 x64 版本）** 的原生 C++20 性能优化插件。

本项目与 [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) 及 [`HOI4-Perf-Accelerator`](https://github.com/nsYW/HOI4-Perf-Accelerator) 共用同一套四大 C++20 核心运行时引擎（[`algo_core`](https://github.com/nsYW/algo_core)、[`sig_engine`](https://github.com/nsYW/sig_engine)、[`engine_core`](https://github.com/nsYW/engine_core)、[`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)），以严格的**数学建模与算法降维**取代传统暴力魔改，彻底化解超大银河中后期模拟、重型 Mod 生态（如 **Gigastructures 4.6、ACOT、Ancient Empire 2.3、Real Space 4.0、Planetary Diversity、ESC NEXT、UI Overhaul Dynamic** 等 52-Mod 整合包）中的核心算力、并行争用、卡顿尖峰、启动加载与存档 I/O 瓶颈，并严守以下约束：
- 不修改任何游戏本体或 Mod 的 `.txt` 脚本、贴图与存档格式；
- 不跳过模拟日、不削减 AI 评估逻辑、不改动联机校验码与铁人规则；
- 保持 **100% 确定性比特精确计算**，严守原版 `1e5` 定点数算术、触发器短路顺序与存档元信息逐字节守恒（`[meta] BYTE_EXACT = True`），通过 10.22 年 A/B 对照（`4.29×`）与 **172.7 年（`62,166` 天）52-Mod 超重整合包长跑 0 崩溃** 实测认证；
- 内置轻量级 **0-RVA 原版防崩守卫**：`crash_guard_remove_districts = 1`（4.6.2 `remove_all_districts` 空区划必崩拦截）与 `varval_uaf_guard = 1`（自动清除重型 Mod 生态下原版 `CVariableValue` 悬垂修正链接，受规范化体哈希契约管控，未来官方修复后自动休眠）。

---

## 实测性能对比（`v1.1.0` · 52-Mod `14.8 GB` 超重整合包）

以下数据均在 **Stellaris `v4.6.2`** 同一硬件（24 线程混合 P+E 架构）与同一中后期大银河存档上，开启含 **Gigastructures 4.6、ACOT、Ancient Empire 2.3、Real Space 4.0、Planetary Diversity、ESC NEXT、More Events、Expanded Events、UI Overhaul Dynamic、Ethics & Civics Classic** 等共 **52 个 Mod（总计 `14.8 GB`）**，五速无干预连续推进 **10.22 年（`3,679` 天 / `122` 个月）** 的纯原版（OFF）vs `v1.1.0` 加速版（ON）对照结果（零游戏/Mod 文件修改，**0 崩溃**）：

| 核心实测指标 | 纯原版（OFF） | `v1.1.0` 加速（ON） | 实测提升 |
|---|---:|---:|---:|
| **10.22 年总墙钟（`3,679` 天）** | `1,120.7 s` | **`261.3 s`** | **`4.29×`**（省 `859.4 s` / `-76.7%`） |
| **主线程游戏期 CPU（Phase 1）** | `722.7 s` | **`170.4 s`** | **`4.24×`**（`-76.4%`） |
| **主线程总 CPU（含启动 + 游戏）** | `797.9 s` | **`228.0 s`** | **`3.50×`**（`-71.4%`） |
| **真实有效算力核（RealEffCores）** | `1.93 核` | **`3.86 核`** | **`2.00×`**（主线程纯串行 `39.9% → 1.9%`） |
| **8 核理论加速上限（Amdahl Cap）** | `2.11×` | **`7.07×`** | **`3.35×`** 释放多核并行度 |
| **自旋锁空转采样（PauseSpinlocks）** | `29,037` | **`9,806`** | **`-66.2%`** 显著压低核间总线争用 |
| **`>=120ms` 卡顿总时长 / 次数** | `233.3 s`（`279` 次） | **`12.5 s`**（`65` 次） | **`-94.6%`**（**`18.7×`** 削减） |
| **`>=1s` 严重假死 / 单次最长卡死** | `12` 次 / `82.98 s` | **`0` 次 / `0.58 s`** | **100% 归零 / `143.1×` 削峰** |
| **大后期银河 1 年实测（`370` 天）** | `129.0 ms` 算力 / `225.3 ms` 墙钟（`v1.0.5`） | **`84.1 ms` 算力（`p50=73.4 ms`）**<br>**`141.3 ms` 墙钟**（`59.7 秒/年`） | **`-34.8%` 算力 / `-37.3%` 墙钟**（月初 `p50=88.0 ms`，**0 崩溃**） |
| **714 槽 0-RVA 签名冷扫 / 热载** | `9,027 ms` | **`346 ms` / `0.08 ms`** | **`26.1×`** 冷扫 / 磁盘缓存秒开 |
| **52-Mod 启动主线程 CPU（0–90s）** | `75.12 s` | **`57.59 s`** | **`1.30×`**（`-23.3%`） |

### 10.22 年总体提速与多核并行突破

![52-Mod 10.22年性能总览与多核并行突破](docs/charts/zh/01_modpack_10yr_overview.png)

### 严重卡顿根治与 10.22 年逐日/过月稳态曲线

![严重卡顿根治与10.22年逐日过月稳态曲线](docs/charts/zh/02_stutter_and_10yr_daily_curve.png)

### 加载启动、0-RVA 签名引擎、存档 I/O 与核心子系统吞吐

![加载启动、0-RVA签名引擎与存档I/O实测](docs/charts/zh/03_startup_sig_io_save_accel.png)

---

## 核心机制：图论与状态空间数学优化（`v1.1.0`）

本项目围绕大战略模拟最本质的两大数学难题——**大规模动态图论计算**与**高维离散状态空间爆炸**——展开系统性重构，在严格保证 **100% 比特精确语义** 的前提下实现复杂度降维，并配备 **353 项规范化体哈希自动休眠契约**（`v1.1.0` 默认将高侵入 UI/内存池/实验性模块收纳为 INI 可选开关，以极低攻击面保住核心加速收益与长期零崩溃稳定性）。

### 一、图论优化体系（Graph Theory & Topological Acceleration）
1. **大后期依赖有向无环图（DAG）拓扑加速与关系图剪枝**
   - **原版瓶颈**：中后期银河的星球、人口、建筑、修正与外交触发器构成高扇出依赖图，原版在每日/每月初反复进行无记忆遍历与冗余回溯，造成主线程算力持续线性膨胀。
   - **图论机制**：对核心依赖图（DAG）实施拓扑规约与增量短路（`ModDagDispatch`），消除重复子图遍历与无效边探测；在 **172.7 年（`62,166` 天）** 52-Mod 长跑实测中，仅 `Ultra DAG` 单项即累计命中 **`13.28 亿`次**（`1,327,939,604`），2,071 个月初（Month-1）全段压平至 **`p50 = 46.19 ms`**（与普通日结 `44.07 ms` 几乎齐平，前 20 年仅 `22.92 ms`）。
2. **层次化最短路与超空间航道寻路内核（CCH / ALT 地标 $A^*$ / Radix Heap + CSR 超空间最短路）**
   - **原版瓶颈**：超大银河星系图与超空间航道/星门网络上的舰队与可达性寻路频繁触发全图标量搜索，在战时与后期产生明显延迟尖峰。
   - **图论机制**：共享底座 `algo_core` 完整沉淀了 **CCH（Customizable Contraction Hierarchies）**、满足三角不等式的 **ALT 地标 $A^*$**、4 叉索引堆与单调 **Radix Heap**；Stellaris 薄层默认启用无状态 **CSR 超空间单源最短路（`hyperlane_sssp_accel`）** 与魔数边权除法（`hyperlane_cost_div`），外围实验性图缓存保留在 `stellaris_perf_accel.ini` 中按需自选。
3. **触发器语法树同态规约（S-FOLD v1/v2 树收缩）+ W^X 原生 x86-64 微 JIT**
   - **原版瓶颈**：52-Mod 整合包中存在数以万计深层嵌套的 `CAndTrigger` / `COrTrigger` / `CNorTrigger` 与 `CMeanTimeToHappen` 条件语法树，节点深度造成密集虚函数分发与分支预测失误。
   - **图论机制**：将布尔条件树视为可收缩有向树，利用布尔结合律与恒等律执行 **S-FOLD v1** 同类子图拍平（`AND-in-AND` / `OR-in-OR`）与 **S-FOLD v2** 空节点消除 + 常量折叠，再直接编译至双映射 `PAGE_EXECUTE_READ`（W^X）原生机器码（含 4,096 项虚表常量掩码缓存）；172.7 年实测拍平 **`100,894`** 棵树、编译 **`164,750`** 个触发器、累计命中 **`18.79 亿`次**（`1,879,359,498`）。
4. **压缩稀疏行调用图（`CallGraphCSR`）+ 最小熵 2-Byte 锚点 0-RVA 求解与体哈希自动休眠**
   - **原版瓶颈**：对 58.4 MB 无 RTTI 主程序执行传统线性特征扫描冷启动耗时长达 **`9,027 ms`**，且硬编码偏移随版本失效。
   - **图论机制**：`sig_engine` 单趟构建 `BuildUnifiedCodeIndex` 与调用邻接压缩稀疏行图（`CallGraphCSR`），全程按指令边界解码，依据字节联合频次**最小熵准则**选取最稀缺 2-Byte 锚点执行批量并行过滤（`ParallelRawAobCache`），并对 **`353` 项规范化结构体位移体哈希契约** 执行启动期自动校验（未来更新若偏移变动则单模块自动休眠），将全部 **717 槽 0-RVA 节点 + 6 项核心偏移** 冷解析压缩至 **`~330 ms`**，热缓存仅 **`~1.6 ms`**。

### 二、状态空间降维与紧致代数编码（State-Space Reduction & Algebraic Coding）
5. **交换幺半群存在性影子代数（J-ZMC Monoid）**
   - **原版瓶颈**：`CModifier::GetValue`、双套 `1e5` 经济修正计算与 `RegisterModifierDefinition` 在高维稀疏修正状态空间上退化为 $O(N)$–$O(N^2)$ 扫描与指针追逐。
   - **状态空间机制**：将修正集合的存在性与累加抽象为**交换幺半群（J-ZMC）8,192-bit 紧凑影子位图**（全量写路径精确失效），以 $O(1)$ 单指令位测试直接拒绝绝大多数空状态查询，并辅以增量 $O(1)$ 词元哈希索引与展开 FNV-1a 探针。
6. **多维倒排位图状态剪枝（K-SWI / Bitset256）与紧致索引底座（Binary Fuse / PGM-Index）**
   - **原版瓶颈**：全图 `has_*_flag` 判定（`CHasFlagBaseTrigger::Evaluate`）与静态状态表查询在数十万实体上反复遍历离散容器。
   - **状态空间机制**：部署零假阴性的 **K-SWI 256-bit 布隆预过滤（`Bitset256`）+ 8 路非对齐 SSE2 旗标扫描**；共享引擎 `algo_core` 同步提供逼近信息论空间下界（$\approx 1.13\log_2(1/\varepsilon)$ bits/key）的 **Binary Fuse Filter**、$\varepsilon$-有界分段线性 **PGM-Index** 与列存 **Vertical Bitset**，将高频状态查询稳固在 L1/L2 缓存内。
7. **只读状态纪元不变性缓存（`SeqlockRing` 规则缓存 + 静态数据流死存储消除）**
   - **原版瓶颈**：大后期游戏规则（`CGameRules` 边境、无上限宜居度、思潮遵循与规则求值）在同一只读并行纪元（Epoch）内被数千万次重复求值；同时 28 处主循环 `QueryPerformanceCounter` 写回零读者的死栈槽。
   - **状态空间机制**：利用只读 `ParallelFor` 窗口内的纪元不变性部署无锁 **`SeqlockRing` 世代戳顺序锁环（`gamerules_cache`）**（离开只读窗口 100% 直通原版），并对 28 处严格静态数据流可证零读者 `QPC` 实施死状态旁路，避免无效状态扰动。
8. **精确 `1e5` 定点状态算术（Granlund-Montgomery 魔数除法与纯整数收敛开方）**
   - **状态空间机制**：在 `algo_core` 中用无除法倒数魔数乘法与纯整数单调平方根覆盖 `1e5` 经济/修正算术及 25 处热点 `sqrt` 路径，经 `MagicDivS64`（`48,840` 例）等全量离线差分校验，保证整个状态空间演化 100% 逐比特确定性（存档 `[meta] BYTE_EXACT = True`）。

### 三、排队论并发调度、纯渲染闭环帧控与零阻塞 I/O
9. **无锁 MESI-Shared 队列快弹（P-WCH）+ `WAITPKG` + 混合 P/E 核约束**
   - 以 MESI-Shared 无锁快弹、自适应多核拓扑扩容（大核 + 安全配额自动适配不同 CPU，24 核混合架构 `21→11` / `21→4`）、3 处原生 `CPdxParallelFor` 细粒度防拖尾、`WAITPKG` 有界等待与 P/E 核拓扑绑定消除缓存行乒乓，将有效算力核从 `1.93` 翻倍至 **`3.86` 核**、主线程纯串行从 `39.9%` 压至 **`1.9%`**、自旋锁空转降 **`66.2%`**（172.7 年长跑实测快等待命中 **`14.68 亿 / 15.28 亿`（`96.1%`）**、无锁快弹 **`5.01 亿`次**、`WAITPKG` **`4.18 亿`次**）。
10. **闭环 IMC-PI + $C^2$ Minimum-Jerk + 40B $P^2$ 纯渲染帧控、零卡顿 I/O 与原版防崩守卫**
    - `FrameGovernorCore` 以 40 字节 $P^2$ 在线分位数配合 IMC-PI 与 $C^2$ 最小加加速度轨迹平滑 **5 处纯渲染节奏解耦点**（5 速稳定 **60 FPS** 且 **零 UI/实体/Steam 侵入**，高侵入模式作为 `fg_invasive_scene_skip = 0` 保留可选）；结合 5,052 目录只读 VFS 负缓存、延迟至 `main()` 后的 512 MB OS 异步预读（启动主线程 CPU `-23.3%`）、$O(N)$ 日志反向换行去重（172.7 年实测跳过 **`390 万`条**重复 Mod 报错）、10 处 `zlib-ng` SIMD 压解、两阶段异步落盘，以及 **0-RVA 4.6.2 原版 `remove_all_districts` 空区划防崩守卫**，全线 W^X + Win7 + SSE2 零违规运行。

---

## 安装与使用

### 环境要求
- **Stellaris Steam `4.6.1 / 4.6.2+`（Windows x64 / Steam Proton）** — 通过 **100% 纯 0-RVA 语义解析**自动兼容后续 x64 小版本更新（若遇未知构建导致核心校验未通过，插件自动安全静默退出，不修改任何内存）。

### 部署步骤
1. 从最新 [GitHub Releases](https://github.com/nsYW/Stellaris-Perf-Accelerator/releases) 下载 `Stellaris-Perf-Accelerator-win64.zip`（或从 [`release/`](release/) 获取文件）。
2. 将压缩包解压至 `<Stellaris 游戏根目录>`（即 `stellaris.exe` 所在目录）：
   - **目录内无 `version.dll`**：直接解压全部文件，使目录结构为：
     ```text
     <Stellaris 游戏根目录>/
     ├── stellaris.exe
     ├── version.dll                 （本包内置 Stellaris 专属极简透明代理引导器）
     └── plugins/
         ├── stellaris_perf_accel.dll
         └── stellaris_perf_accel.ini
     ```
   - **已有第三方 `version.dll` 插件引导器**：保留原有 `version.dll` 不要覆盖，仅复制 `plugins\stellaris_perf_accel.dll` 与 `plugins\stellaris_perf_accel.ini` 进入 `<Stellaris 游戏根目录>\plugins\`。
3. 正常启动游戏即可生效；诊断与性能统计输出在 `plugins\stellaris_perf_accel.log` 与 `plugins\stellaris_perf_accel_summary.txt`（编辑 `stellaris_perf_accel.ini` 时请保持 **UTF-8 无 BOM** 编码，任意子模块均可设为 `0` 单独开关）。

### Linux / Steam Deck（Steam Proton）
1. 在 Steam 中打开 Stellaris **属性 → 兼容性**，强制使用 **Proton** 运行 Windows x64 版 `stellaris.exe`，并按上方结构解压文件。
2. 在 **属性 → 通用 → 启动选项** 中添加：
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```

---

## 从源码编译

需要 Windows x64、**Visual Studio 2019 / 2022 / 2026 C++ 工具链（MSVC x64）** 与 **CMake**（`src\build.bat` 优先使用 `Ninja`）：

```bat
git clone --recursive https://github.com/nsYW/Stellaris-Perf-Accelerator.git
cd Stellaris-Perf-Accelerator\src
build.bat
```

运行离线全量验证套件：
```bat
src\build\test_stellaris_offline.exe "C:\Path\To\Stellaris\stellaris.exe"
```

---

## 正确性与安全性验证

- **52-Mod（14.8 GB）超重整合包 10.22 年 A/B + 172.7 年（`62,166` 天）长跑零崩溃认证**：
  - **10.22 年 A/B 对照**：在完整覆盖 Gigastructures 4.6、ACOT、Ancient Empire 2.3、Real Space 4.0、Planetary Diversity、ESC NEXT、UI Overhaul Dynamic 与中文汉化生态的 52-Mod 环境下连续推进 `3,679` 天（`122` 个月），全程 **0 崩溃**，总墙钟提速 **`3.07×`**，`>=1s` 严重假死 **`12 → 0`**，存档 `[meta]` 校验 **`BYTE_EXACT = True`**。
  - **172.7 年加固版长跑（`v1.0.3+`）**：连续推进 **`62,166` 天（`2,071` 个月）** **0 崩溃**（微 JIT 命中 `18.79 亿`次、DAG 命中 `13.28 亿`次、跳过 `390 万`条重复 Mod 报错，开局仅 `20.0–22.5 秒/年`、即便第 118 年大后期也仅 `72.6 秒/年`，且实机成功拦截 `1` 次 4.6.2 原版 `remove_all_districts` 空区划必崩）。
- **3 道自动化离线与二进制出厂门禁（100% 绿灯）**：
  - `test_stellaris_offline.exe`：在实机 `stellaris.exe` 上校验全部 **`717/717`** 0-RVA 符号、`6/6` 核心结构体偏移与 **`353/353`** 体哈希自动休眠契约，冷解析（`~330 ms`）与磁盘热缓存往返（`~1.6 ms`，100% 逐比特一致），`MagicDivS64`（`48,840` 例）/`ParseInt`/`Float`/`FromStr`/`RobinHood192` 等价 fuzz、只读 VFS 路径安全过滤、`SessionLifecycleBus` 跨档重置及全部 W^X JIT / S-FOLD / J-ZMC / K-SWI 单测；
  - `tools/audit_pe_imports.py`：验证构建产物 **0 个 Win8+/Win10+ 静态导入**（`stellaris_perf_accel.dll` 实测 `3 DLLs, 157 imports, 0 Win8+ static imports`）；
  - `tools/audit_simd_alignment.py`：静态扫描全部 **`2,631`** 个 `.pdata` 函数的 x64 指令编码，验证 **0 条真实非栈对齐 SIMD（`movaps`/`movapd`/`movdqa`/`vmov*`）访存指令**；
  - `tools/package_release.py`：强制校验 `version.dll` 仅白名单放行 `stellaris.exe`、`INI` 无 UTF-8 BOM，以及 `build/`、`release/` 与发布 ZIP 三端 **SHA-256 100% 一致**。

---

## 说明与协议

- 本项目面向单人游戏性能优化；联机场景请事先征得房主及其他玩家同意。
- 本仓库 Stellaris 薄层源码基于 [MIT License](LICENSE) 开源；底层链接的四个核心引擎 SDK 仓（[`algo_core`](https://github.com/nsYW/algo_core)、[`sig_engine`](https://github.com/nsYW/sig_engine)、[`engine_core`](https://github.com/nsYW/engine_core)、[`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)）采用 GPL-3.0（与其静态链接分发的编译产物遵循 GPL-3.0），内嵌第三方开源库（`zlib-ng v2.2.4`、`Microsoft mimalloc v2.1.9`）遵循各自原许可协议。

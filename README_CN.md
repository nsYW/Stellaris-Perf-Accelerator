# Stellaris 性能加速插件 `v1.1.4`（`4.6.x+ x64`）

[English](README.md) | **简体中文**

[![在线编译状态](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/build.yml/badge.svg)](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/build.yml)
[![CodeQL](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/codeql.yml/badge.svg)](https://github.com/nsYW/Stellaris-Perf-Accelerator/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nsYW/Stellaris-Perf-Accelerator/badge)](https://scorecard.dev/viewer/?uri=github.com/nsYW/Stellaris-Perf-Accelerator)
[![Stellaris 版本](https://img.shields.io/badge/Stellaris-Steam%204.6.1%2F4.6.2%2B%20(0--RVA)-blue)](#安装与使用)
[![计算语义](https://img.shields.io/badge/计算语义-100%25%20比特精确-brightgreen)](#正确性与安全性验证)
[![开源协议](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

<p align="center">
  <img src="docs/thumbnail.png" alt="Stellaris 性能加速插件" width="420">
</p>

<p align="center">
  <b>P 社克劳塞维茨引擎全系加速插件：</b>
  &nbsp;<a href="https://github.com/nsYW/EU4-Perf-Accelerator"><b>EU4</b>（最高 4.70×）</a> &nbsp;|&nbsp;
  <a href="https://github.com/nsYW/HOI4-Perf-Accelerator"><b>HOI4</b>（最高 2.08×）</a> &nbsp;|&nbsp;
  <b>Stellaris</b>（最高 4.29×）
</p>

面向 **《群星》（Stellaris）`4.6.1 / 4.6.2+`（Windows x64 / Steam Proton — 100% 纯 0-RVA 语义动态解析，自动兼容当前及后续 x64 版本）** 的原生 C++20 性能优化插件。

本项目与 [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) 及 [`HOI4-Perf-Accelerator`](https://github.com/nsYW/HOI4-Perf-Accelerator) 共用同一套四大 C++20 核心运行时引擎（[`algo_core`](https://github.com/nsYW/algo_core)、[`sig_engine`](https://github.com/nsYW/sig_engine)、[`engine_core`](https://github.com/nsYW/engine_core)、[`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)），针对超大银河中后期模拟与重型 Mod 生态（如 **Gigastructures 4.6、ACOT、Ancient Empire 2.3、Real Space 4.0、Planetary Diversity、ESC NEXT、UI Overhaul Dynamic** 等 52-Mod 整合包）中的核心算力、修正依赖图、舰队/人口/外交/AI 热点、脚本触发器、多核争用、启动加载、词法序列化、异步存档与联机传档瓶颈进行底层重写，并严守以下约束：
- 不修改任何游戏本体或 Mod 的 `.txt` 脚本、贴图与存档格式；
- 不跳过模拟日、不削减 AI 评估逻辑、不改动联机校验码与铁人规则；
- 保持 **100% 确定性比特精确计算**，严守原版 `1e5` 定点数算术、触发器短路顺序、联机零壁钟确定性与存档元信息逐字节守恒（`[meta] BYTE_EXACT = True`），通过 10.22 年 A/B 对照（`4.29×`）、**172.7 年（`62,166` 天）52-Mod 长跑 0 崩溃** 以及 1,013 星系 / 11,504 星球实机存档守恒验收；
- 内置轻量级 **0-RVA 原版防崩守卫**：`crash_guard_remove_districts = 1`（4.6.2 `remove_all_districts` 空区划必崩拦截）与 `varval_uaf_guard = 1`（自动清除重型 Mod 生态下原版 `CVariableValue` 悬垂修正链接，受规范化体哈希契约管控，未来官方修复后自动休眠）。

### 权限与安全边界一览

| 维度 | 实际行为 |
|---|---|
| **作用范围** | 仅在 `stellaris.exe` 进程内优化模拟与内存热点；仅向游戏目录 `plugins\` 读写配置与日志。 |
| **联网与遥测** | **完全没有（CI 强制检验 0 个网络/命令行/凭证 DLL 导入）**，100% 纯离线运行。 |
| **系统与 Steam/DRM** | **完全不碰。** 零开机自启、零系统目录写入、绝不触碰 Steam DRM 或 DLC 校验。 |
| **公开可验证** | 全部官方包由 GitHub Actions 云端直出，附 **SLSA 溯源证明**、**CodeQL**、**OpenSSF Scorecard**、**ClamAV 查毒**与公开 `SECURITY_AUDIT.md`；也支持保留你已信任的 `version.dll` 或[自行从源码编译](#从源码编译)。 |

---

## 实测性能对比（`v1.1.0+` · 52-Mod `14.8 GB` 超重整合包）

以下数据均在 **Stellaris `v4.6.2`** 同一硬件（24 线程混合 P+E 架构）与同一中后期大银河存档上，开启含 **Gigastructures 4.6、ACOT、Ancient Empire 2.3、Real Space 4.0、Planetary Diversity、ESC NEXT、More Events、Expanded Events、UI Overhaul Dynamic、Ethics & Civics Classic** 等共 **52 个 Mod（总计 `14.8 GB`）**，五速无干预连续推进 **10.22 年（`3,679` 天 / `122` 个月）** 的纯原版（OFF）vs 加速版（ON）对照结果（零游戏/Mod 文件修改，**0 崩溃**）：

| 核心实测指标 | 纯原版（OFF） | 加速版（ON） | 实测提升 |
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
| **717 槽 0-RVA 签名冷扫 / 热载** | `9,027 ms` | **`346 ms` / `0.08 ms`** | **`26.1×`** 冷扫 / 磁盘缓存秒开 |
| **52-Mod 启动主线程 CPU（0–90s）** | `75.12 s` | **`57.59 s`** | **`1.30×`**（`-23.3%`） |

### 10.22 年总体提速与多核并行突破

![52-Mod 10.22年性能总览与多核并行突破](docs/charts/zh/01_modpack_10yr_overview.png)

### 严重卡顿根治与 10.22 年逐日/过月稳态曲线

![严重卡顿根治与10.22年逐日过月稳态曲线](docs/charts/zh/02_stutter_and_10yr_daily_curve.png)

### 加载启动、0-RVA 签名引擎、存档 I/O 与核心子系统吞吐

![加载启动、0-RVA签名引擎与存档I/O实测](docs/charts/zh/03_startup_sig_io_save_accel.png)

---

## 全部核心优化清单（`v1.1.4`）

每项优化均针对实测剖析确认的 `stellaris.exe` 引擎瓶颈，严格保证 **100% 比特精确**，并配备 **357 项规范化体哈希自动休眠契约**（高侵入/实验性模块保留为 `stellaris_perf_accel.ini` 可选开关）。

### 一、原生 C++ 大后期模拟、修正 DAG、经济/人口、舰队与寻路热点
1. **`CModifier` 依赖图（DAG）调度、J-ZMC 影子位图与修正容器扁平化**
   - **Paradox 局限**：`CModifier::GetValue`、`CModifier::AddModifier`、`CopyScaled`、`CModifierManager::RecalcWorker`、`CModifierNode::AddNode` 与 `g_ModDefDB` 脏位回写在大后期高频触发线性扫描、跨核 MESI 缓存行争用与 `CPooledModifier` 重复深拷贝。
   - **改进**：为修正查询部署 **J-ZMC 8,192-bit 影子位图**（全量写路径 Dekker `seq_cst` 精准失效 + `BumpCModMutGen` 代际追踪）配合 4/8 路 SSE2/AVX2 扫描；以世代戳稀疏集合实现 $O(N+M)$ `AddModifier` 合并与无分支 `CopyScaled`；通过 `ModDagDispatch`、`CPooledModifier` 内容去重引用共享及写前测脏（Test-Before-Set）压平过月尖峰（172.7 年长跑仅 `Ultra DAG` 单项命中 **`13.28 亿`次**，月初 `p50 = 46.19 ms` 几乎与普通日结齐平）。
2. **经济类别、`1e5` 资源表与人口群组（PopGroup）加速**
   - **Paradox 局限**：8 组 `CEconomicCategory` 双胞胎修正函数、`TryGetTriggeredModifier`、`CEconResourceTable` 归零/累加、`SumPlanetPopModifiers`、宜居度与幸福度计算、`PopCountToScale` 及 `CCountPopGroupTrigger::GetCount` 在数万人口群组上产生密集标量扫描与高延迟 64 位整数除法。
   - **改进**：为全部 8 组经济双胞胎函数与 `TryGetTriggeredModifier` 部署 **J-ZMC 512-bit Bloom + SSE2** 扫描，对并行经济归约 `LOCK CMPXCHG`/`XADD` 增设零增量快跳；对 `CEconResourceTable`、`CalcHappiness`、`CalcHabitability` 与 9 键人口修正提取实施融合 SSE2 加速，用世代戳去重替代可殖民物种线性查重，并以零分配批量计数加速 `CCountPopGroupTrigger` 与魔数除法覆盖 `PopCountToScale`/`WorkforceToScale`。
3. **舰队战斗、光环收集、移动提交与自动舰船设计器防卡死**
   - **Paradox 局限**：`CFleetCombat::FindTargetsInRange` 全量两两测距，`CollectFleetAuraSources` 与 `CheckAuraChanges` 为 $O(F \cdot S^2)$ 线性去重，`CShip::UpdateWeaponAndHangarComponents`/`UpdateRegenRates`/`CStrikeCraftComponent::Update` 反复查多组修正，舰队指令进度每日整拷贝整个帝国 `CModifier`，且自动舰船设计器先算昂贵 `EvaluateAiWeight` 再检 `CanEquipComponent` 导致 7 秒级界面冻结。
   - **改进**：部署保守 AABB + 1D 扫描线目标筛选、和平舰队 5 指令快退、`O(1)` 增量 TLS 光环去重与 4B 对齐 MurmurHash3 变更检测、单趟 13-key 融合 SSE2 回复与机库软件预取、7× 舰船/导弹缓存零深拷贝、3-ID 定点舰队指令直算，并反转设计器检查顺序 + 作用域权重记忆化彻底根治设计器冻结。
4. **传感器 BFS、情报系统、隐身侦测与星系可见性**
   - **Paradox 局限**：`CCountry::ExpandSensorBFS` 使用有序数组插入/搬移退化为 $O(N^2)$，`UpdateVisibleFleets` 与 `UpdateSystemIntel` 重复遍历全银河舰队与已知对象，`CanSeeFleet` 对未隐身舰队也查隐身哈希表，且 `system_blocks_sensors` 在海量星系上反复执行脚本。
   - **改进**：将 `ExpandSensorBFS` 改写为 **$O(V+E)$ Dial 桶优先队列**（与原版出队顺序逐元素一致）；构建每 Tick **CSR 可见舰队索引** + SSE2 情报扫描与 `O(1)` `HasKnownObject` 位图；为未隐身舰队短路跳过隐身哈希查询、按世代缓存 `UpdateSurveyedSystems` 与星系舰队摘要，并为 `system_blocks_sensors` 部署严格纯触发器白名单 + Mod 安全的 `(root, sys_idx)` TLS 缓存。
5. **超空间寻路、精确 `1e5` 定点算术与无除法几何计算**
   - **Paradox 局限**：新开局与大后期全对超空间距离计算、`CStarGraph::GetHyperlaneEdgeCost`、`CFixedPoint::SinTaylor`、`FixedVec2::operator/=` 与 25 处 64 位牛顿迭代开方充斥高延迟 `idiv` 指令。
   - **改进**：部署基于确定性仿真世代戳与拓扑指纹（零壁钟超时）的 **CSR 超空间单源最短路**（平局规则与原版 `nh < hops[v]` 完全一致），以 Granlund-Montgomery 64 位倒数魔数乘法替换边权除法与 `FixedVec2`，以 12 周期无分支魔数乘法实现比特精确 `SinTaylor`，并以硬件 `sqrtsd` + 精确整数校验替换全部 25 处 `isqrt64` 循环。
6. **外交好感、宣战理由（CB）、星球决议与只读并行纪元缓存**
   - **Paradox 局限**：大后期外交循环、`UpdateCasusBelli`、`CPlanetDecision::Potential`/`IsAllowed`、`CGameRules`（边境、无上限宜居度、思潮遵循、敌对舰队）与 `CTechnology::CanResearch` 在同一只读并行窗口内重复求值数千万次；同时发布版残留 28 处写向零读者栈槽的死 `QueryPerformanceCounter` 调用。
   - **改进**：对触发好感修正与宣战理由实施**双线性一元位图预筛**与外层不变量外提，对星球决议与科技可研检查实施拥有者/前提前置过滤与国家层记忆化；在严格核验的只读并行上下文（与写并行工作线程完全隔离，敌对缓存使用独立无冻结 `HostileEpoch`）内部署无锁 **`SeqlockRing` 规则/好感缓存**，并静默旁路 28 处可证零读者死存储 `QPC`。

### 二、脚本引擎、S-FOLD 树收缩、W^X 微 JIT 与作用域生命周期
7. **触发器 AST 同态规约（S-FOLD v1/v2）+ W^X 原生 x86-64 微 JIT**
   - **Paradox 局限**：重型 Mod 整合包包含数以万计深层嵌套的 `CAndTrigger` / `COrTrigger` / `CNorTrigger` 与 `CMeanTimeToHappen` 条件树，造成严重虚函数分发与分支预测失误。
   - **改进**：应用 **S-FOLD v1** 同类布尔子树拍平（`AND-in-AND` / `OR-in-OR`）与 **S-FOLD v2** 空节点消除 + 常量折叠，再直接编译至双映射 `PAGE_EXECUTE_READ`（W^X）原生 x86-64 机器码（含 4,096 槽常量掩码缓存）；172.7 年长跑累计拍平 **`100,894`** 棵树、编译 **`164,750`** 个触发器、命中 **`18.79 亿`次**。
8. **K-SWI 256-bit 旗标布隆预筛、特质/思潮 SSE2 与 `CVariableValue` 位集快路径**
   - **Paradox 局限**：全银河 `has_*_flag`（`CHasFlagBaseTrigger::Evaluate`）、特质/思潮扫描、`CHasModifierTrigger`、`CCheckModifierValueTrigger` 与 `CVariableValue` 求值在海量实体上退化为标量指针追逐。
   - **改进**：部署零假阴性 **K-SWI 256-bit 布隆预筛 + 8 路非对齐 SSE2** 旗标扫描、2 路 64-bit SSE2 特质/思潮扫描、融合 `CheckModifierValue` 直读与动态探测的 4 KB `CVariableValue` 作用域位集及常量叶子快路径。
9. **`CEventScope` 生命周期优化与 `O(1)` 作用域链解析**
   - **Paradox 局限**：`CEventScope::IsValid`、`GetOwner` 每次遍历大型分支二叉搜索树，`CEventScope` 构造/拷贝/赋值与 `ResolveScopeLink` 在脚本与事件链上调用达亿次级。
   - **改进**：自动解码生成 `O(1)` `tzcnt`/`BSF` 扁平查表取代二叉搜索树，为约 `96%` 常见情形提供浅拷贝 POD 构造/赋值/析构快路径，并以单拷贝 `ResolveScopeLink` 快路径精确支持含 `fromfrom` 自环在内的任意作用域链。

### 三、多核调度、纯渲染 60 FPS 帧控、启动 I/O、词法序列化与联机传档
10. **大小核线程池驯服、`P-WCH v2.0` MESI-Shared 无锁快弹、`WAITPKG` 与 3 处 `CPdxParallelFor` 细粒度化**
    - **Paradox 局限**：原版 `21 + 21` 超额工作线程在混合架构 CPU 上产生剧烈缓存行乒乓与 `CTask::Wait` 指数自旋停顿，`WorkerWake` 广播风暴叠加 3 处粗粒度大并行循环长尾拖慢每帧推进。
    - **改进**：按 CPU 拓扑自动裁剪工作线程并软绑定 P/E 核（24 核混合架构 `21→11` / `21→4`），关闭 Win11 EcoQoS；部署无锁 MESI-Shared `TryPopOrSleep` 快弹、Dekker `seq_cst` 唤醒门控、`WAITPKG`（`UMONITOR`/`UMWAIT`）有界等待与 3 处 0-RVA 原生 `CPdxParallelFor` 细粒度切分（`UpdateShipParallel`/`PopFaction`/`PlanetDaily`，零索引重排），有效算力核翻倍（`1.93 → 3.86`）、自旋空转 `-66.2%`（172.7 年快等待命中率 **`96.1%`**）。
11. **闭环 IMC-PI + $C^2$ Minimum-Jerk 60 FPS 纯渲染帧控与 2D GUI 批清理**
    - **Paradox 局限**：5 速下垂直同步与过渡帧渲染拖慢模拟推进，大银河进出星系时 11 处 `CMapIconManager::UpdateIconArray<T>` $O(N^2)$ 剪枝与 `CGui::Update` 延迟窗口删除造成秒级假死，`CEffectButton`/`CGuiObject::UpdatePosition` 引发微并行唤醒风暴。
    - **改进**：`FrameGovernorCore` 以 40 字节 $P^2$ 分位数 + IMC-PI + $C^2$ 最小加加速度平滑治理 **5 处纯渲染节奏点**（5 速稳态 **60 FPS**，零 UI/实体/Steam 侵入，键鼠 `<=4 ms` 瞬时响应，后台降频 ~3 FPS）；将全部 11 处 `CMapIconManager` 剪枝与 `CGui::Update` 批量删除降为 $O(N)$，配合 `GetGraphicalPosition` $O(1)$ 哈希索引与去虚化 GUI 可见性判定彻底消灭界面冻结。
12. **启动 VFS 负缓存、512 MB OS 并行预读、`DX11` 着色器缓存与加载期 $O(1)$ 索引**
    - **Paradox 局限**：52-Mod 启动产生海量跨 Mod 缺失文件探测、重复编译 DX11 着色器、1 MB 缓冲抖动、加载屏 100% 时 `RegisterModifierDefinition`/`reader.cpp` 变量/本地化查重/全局指针移除的 $O(N^2)$ 停顿，以及重型 Mod 报错刷屏引发的 `CLog::Write` $O(N^2)$ `memcpy` 与全局日志锁风暴。
    - **改进**：部署 5,052 目录只读 VFS 负缓存、延迟至 `main()` 后的 512 MB 并行 OS 页缓存预读、`D3DCompile` DXBC 磁盘缓存、自适应 `PHYSFS_setBuffer` 与 60 Hz 加载消息泵节流；为修饰符注册、脚本变量、本地化查重与 `CLocalisationDatabase::Find` 建立 $O(1)$ 哈希索引；部署 SSE2 指针移除与两层锁无关 `ErrorLog` 去重（保留首次完整报错，172.7 年跳过 **`390 万`条**重复 Mod 报错）。
13. **零 `sscanf`/`sprintf` 存读档词法序列化、`zlib-ng v2.2.4` 与异步原子存档**
    - **Paradox 局限**：文本与二进制铁人/联机存档读写依赖逐字节虚调用词法器、三叉搜索树查表、慢速 `sscanf`/`sprintf` 及单线程旧版 `zlib 1.2.8`，且超大深层嵌套物种名会导致文本存档缩进突破 `CMemoryFile` 2 GB 限制。
    - **改进**：在 `CLexer`/`CTokenTable`/`CWriter`/`CReader` 与二进制数组读写上部署直接内存扫描、扁平小写哈希表、零 `sprintf`/`sscanf` 2-digit LUT 序列化（严格对齐原版 `%lli` 八进制定点语义）及文本缩进安全上限（`save_indent_cap = 8`）；全线桥接 10 处 SIMD `zlib-ng v2.2.4` 并启用后台原子异步落盘（`async_save_spool`）。
14. **100% 原版客户端兼容的 `CLargeFile` 联机传档滑动窗口加速**
    - **Paradox 局限**：原版 `CLargeFile` 采用单块停等（`W=1`）并每块执行 `_Chunks.Remove(0)` 引发 $O(N^2)$ 内存搬移（GB 级冗余拷贝），叠加 Nakama 帧末刷出延迟导致大存档联机传档极慢。
    - **改进**：严格保持原版 **64 KB** 协议分片兼容（无需对方安装也可无缝联机），以 $O(1)$ 游标彻底消除 `_Chunks.Remove(0)` 拷贝，扩展为 Steam `W=10`（`640 KB`）/ Nakama `W=24`（`1.5 MB`）有界滑动窗口 + 零延迟 ACK 补发与 3 秒超时重传。

### 四、跨版本 0-RVA 特征码、自动休眠契约、切局重置与原版防崩守卫
15. **纯 0-RVA 语义特征码引擎 + `357/357` 体哈希自动休眠契约 + 全周期切局重置**
    - **Paradox 局限**：硬编码偏移随小版本更新失效，传统全镜像扫描冷启动耗时长达 **`9,027 ms`**，且大厅/热加入/读档前若残留跨局缓存易导致 Day-0 失步。
    - **改进**：`sig_engine` 单趟构建 `BuildUnifiedCodeIndex` 与 `CallGraphCSR`，以熵最小化 2-Byte 稀缺锚点并行求解全部 **`717` 槽 0-RVA 符号 + `6` 项核心偏移**（冷扫 **`~330 ms`**，磁盘热缓存 **`~1.6 ms`**），启动期逐项校验 **`357/357` 规范化结构体位移体哈希契约**（未来版本布局变动单模块自动休眠）；通过 `PollSessionTransition` 在大厅/读档/热加入及切局瞬间全量刷新只读缓存，并严格保障 W^X、Win7 与基线 SSE2 零违规。
16. **0-RVA 原版引擎防崩守卫（`crash_guard_remove_districts` + `varval_uaf_guard`）**
    - **Paradox 局限**：Stellaris `4.6.2` 存在 `remove_all_districts = yes` 空区划必崩及重型 Mod 生态下 `~CVariableValue` 遗留悬垂延迟修正链接导致释放后使用（UAF）闪退两处原版缺陷。
    - **改进**：内置两项 100% 比特精确的 0-RVA 原版防崩护盾，精准拦截空区划故障并在 `~CVariableValue` 时即时清零 `g_pDeferredModifierLinks` 悬垂指针（初始化后回收至 `0 B` 内存），均受体哈希契约管控，未来官方修复后自动静默休眠。

---

## 安装与使用

### 环境要求
- **Stellaris Steam `4.6.1 / 4.6.2+`（Windows x64 / Steam Proton）** — 通过 **100% 纯 0-RVA 语义解析**自动兼容后续 x64 小版本更新（若遇未知构建导致核心校验未通过，插件自动安全静默退出，不修改任何内存）。

### 部署步骤
1. 从最新 [GitHub Releases](https://github.com/nsYW/Stellaris-Perf-Accelerator/releases) 下载 `Stellaris-Perf-Accelerator-win64.zip`。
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
4. **若 Windows 下 `plugins\` 未生成 `.log`（插件未加载）**：右键 `stellaris.exe` → **属性 → 兼容性**，**取消勾选「禁用全屏优化」**（以及兼容模式选项）。开启兼容性选项会触发 Windows 加载 `System32\AcGenral.dll`，该系统库会抢先导入 `System32\version.dll`，导致游戏根目录的代理 `version.dll` 被跳过。

### Linux / Steam Deck（Steam Proton）
1. 在 Steam 中打开 Stellaris **属性 → 兼容性**，强制使用 **Proton** 运行 Windows x64 版 `stellaris.exe`，并按上方结构解压文件。
2. 在 **属性 → 通用 → 启动选项** 中添加：
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```

---

## 从源码编译

需要 Windows x64、**Visual Studio 2019 / 2022 / 2026 C++ 工具链（MSVC x64 + MASM `ml64`）** 与 **CMake**（`src\build.bat` 优先使用 `Ninja`）：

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

- **52-Mod（`14.8 GB`）10.22 年 A/B + 172.7 年（`62,166` 天）长跑 + 1,013 星系实机存档守恒认证**：
  - **10.22 年 A/B 对照**：在完整覆盖 Gigastructures 4.6、ACOT、Ancient Empire 2.3、Real Space 4.0、Planetary Diversity、ESC NEXT、UI Overhaul Dynamic 与中文汉化生态的 52-Mod 环境下连续推进 `3,679` 天（`122` 个月），全程 **0 崩溃**，总墙钟提速 **`4.29×`**，`>=1s` 严重假死 **`12 → 0`**，存档 `[meta]` 校验 **`BYTE_EXACT = True`**。
  - **172.7 年加固版长跑**：连续推进 **`62,166` 天（`2,071` 个月）** **0 崩溃**（微 JIT 命中 `18.79 亿`次、DAG 命中 `13.28 亿`次、跳过 `390 万`条重复 Mod 报错，开局仅 `20.0–22.5 秒/年`、第 118 年大后期仅 `72.6 秒/年`，且实机成功拦截原版 `remove_all_districts` 空区划必崩与悬垂 `CVariableValue` 链接）。
  - **`v1.1.3` 实机存档守恒验收（1,013 星系 / 11,504 星球 / 111 国 / 56 万人口）**：`[meta]` 2,724 B **100% 字节一致**、区块精确一致率 `94.22%`（`473/502`）、`NaN/Inf = 0`、国家/星系/星球/舰队数 100% 一致、总人口偏差仅 `+0.0174%`、RNG 消耗差仅 `+0.03%`。
- **3 道自动化离线与二进制出厂门禁（100% 绿灯）**：
  - `test_stellaris_offline.exe`：在实机 `stellaris.exe` 上校验全部 **`717/717`** 0-RVA 符号、`6/6` 核心结构体偏移与 **`357/357`** 体哈希自动休眠契约，冷解析（`~330 ms`）与磁盘热缓存往返（`~1.6 ms`，100% 逐比特一致），`MagicDivS64`（`48,840` 例）/`ParseInt`/`ParseFixed1e5Fast`（含 `%lli` 八进制回退）/`Float`/`FromStr`/`RobinHood192` 等价 fuzz、只读 VFS 路径安全过滤、`SessionLifecycleBus` 跨档重置及全部 W^X JIT / S-FOLD / J-ZMC Dekker / K-SWI / MP-OOS 回归单测；
  - `tools/audit_pe_imports.py`：验证构建产物（`stellaris_perf_accel.dll` 与开源 `version.dll`）**0 个 Win8+/Win10+ 静态导入**；
  - `tools/audit_simd_alignment.py`：静态扫描全部 `.pdata` 函数的 x64 指令编码，验证 **0 条真实非栈对齐 SIMD（`movaps`/`movapd`/`movdqa`/`vmov*`）访存指令**。

---

## 公开安全审计与代码签名

- **100% 开源云端构建 + 密码学验真**：所有官方 Release 均由 GitHub Actions 托管服务器直接从公开源码自动编译打包，附带 **Sigstore / SLSA 构建溯源证明** 与 **GitHub CodeQL** C++ 静态安全扫描。任何人都可用一行命令验证下载包未被篡改：
  ```bash
  gh attestation verify Stellaris-Perf-Accelerator-win64.zip --owner nsYW
  ```
- **零联网静态导入门禁**：每次 CI 都会在 Actions 摘要页公开输出双 DLL 的完整静态导入表与 SHA-256（`tools/audit_pe_imports.py --check-no-network`），强制保证 **0 个网络/命令行/凭证 DLL 导入**，且 `version.dll` 仅导入 `KERNEL32.dll`、零 TLS 目录。
- **开源代码签名**：由 [SignPath.io](https://signpath.io) 与 [SignPath Foundation](https://signpath.org) 提供免费开源代码签名。完整验证指南、签名策略与零遥测隐私声明见 [SECURITY.md](SECURITY.md) 与 [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)。

---

## 说明与协议

- 本项目面向单人游戏性能优化；联机场景请事先征得房主及其他玩家同意。
- 本仓库 Stellaris 薄层源码基于 [MIT License](LICENSE) 开源；底层链接的四个核心引擎 SDK 仓（[`algo_core`](https://github.com/nsYW/algo_core)、[`sig_engine`](https://github.com/nsYW/sig_engine)、[`engine_core`](https://github.com/nsYW/engine_core)、[`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)）采用 GPL-3.0（与其静态链接分发的编译产物遵循 GPL-3.0），内嵌第三方开源库（`zlib-ng v2.2.4`、`Microsoft mimalloc v2.1.9`）遵循各自原许可协议。

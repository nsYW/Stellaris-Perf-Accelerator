#!/usr/bin/env python3
"""Generate 3 bilingual (ZH + EN) publication-grade performance charts for Stellaris-Perf-Accelerator."""

from __future__ import annotations

import csv
import pathlib
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

import os

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_ZH = ROOT / "docs" / "charts" / "zh"
OUT_EN = ROOT / "docs" / "charts" / "en"
DAYS_CSV = pathlib.Path(os.environ.get("STELLARIS_DAYS_CSV", str(ROOT / "stellaris_perf_accel_days.csv")))

# Publication palette matching EU4 & HOI4 chart suites
C_OFF = "#EC4067"      # Coral crimson (Vanilla OFF)
C_ON = "#0E86B8"       # Deep ocean cyan (Accelerated ON)
C_ACC = "#7C3AED"      # Vivid violet (Speedup / highlight)
C_GREEN = "#15803D"    # Emerald badge
C_AMBER = "#D97706"    # Warm amber (Month-1 / spike highlight)
C_SLATE = "#334155"
C_GRID = "#E2E8F0"
C_BG = "#FFFFFF"


def setup_fonts(lang: str) -> None:
    if lang == "zh":
        plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "Segoe UI", "DejaVu Sans"]
    else:
        plt.rcParams["font.sans-serif"] = ["Segoe UI", "DejaVu Sans", "Arial"]
    plt.rcParams["axes.unicode_minus"] = False
    plt.rcParams["figure.facecolor"] = C_BG
    plt.rcParams["axes.facecolor"] = C_BG
    plt.rcParams["axes.edgecolor"] = "#CBD5E1"
    plt.rcParams["axes.linewidth"] = 0.9


def add_badge(ax, x: float, y: float, text: str, edge: str = C_GREEN, fc: str = "#F0FDF4", tc: str = C_GREEN, fontsize: float = 9.5) -> None:
    ax.text(
        x, y, text,
        ha="center", va="bottom", fontsize=fontsize, fontweight="bold", color=tc,
        bbox=dict(boxstyle="round,pad=0.28", facecolor=fc, edgecolor=edge, linewidth=1.15),
        zorder=10,
    )


def style_axes(ax) -> None:
    ax.grid(axis="y", linestyle="--", linewidth=0.7, color=C_GRID, alpha=0.9, zorder=0)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


# ==============================================================================
# Chart 1: 52-Mod (14.8 GB) 10.22-Year Overall Speedup & Multi-Core Scaling
# ==============================================================================
def make_chart1(lang: str, out_path: pathlib.Path) -> None:
    setup_fonts(lang)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.2), dpi=200)
    fig.subplots_adjust(left=0.065, right=0.975, top=0.81, bottom=0.16, wspace=0.24)

    zh = (lang == "zh")
    fig.suptitle(
        "Stellaris-Perf-Accelerator v1.0.0 — 52-Mod 重型整合包（14.8 GB）10.22 年实测性能总览"
        if zh else
        "Stellaris-Perf-Accelerator v1.0.0 — 52-Mod (14.8 GB) 10.22-Year Performance Overview",
        fontsize=15.5, fontweight="bold", color="#0F172A", y=0.955,
    )

    # --- Left Panel: Total Wall Time & Main Thread CPU ---
    labels1 = (
        ["10.22 年总墙钟\n(3,679 天)", "主线程游戏 CPU\n(Phase 1)", "主线程总 CPU\n(含启动+游戏)"]
        if zh else
        ["10.22-Yr Wall Time\n(3,679 Days)", "Main Gameplay CPU\n(Phase 1)", "Main Total CPU\n(Boot + Gameplay)"]
    )
    off1 = [1120.7, 722.7, 797.9]
    on1 = [365.1, 261.1, 318.7]
    badges1 = (
        ["3.07x (-67.4%)", "2.77x (-63.9%)", "2.50x (-60.1%)"]
        if zh else
        ["3.07x (-67.4%)", "2.77x (-63.9%)", "2.50x (-60.1%)"]
    )

    x = np.arange(len(labels1))
    w = 0.34
    b_off = ax1.bar(x - w / 2, off1, w, color=C_OFF, label=("纯原版 OFF (秒)" if zh else "Vanilla OFF (s)"), zorder=3)
    b_on = ax1.bar(x + w / 2, on1, w, color=C_ON, label=("v1.0.0 加速 ON (秒)" if zh else "v1.0.0 Accel ON (s)"), zorder=3)

    for i in range(len(labels1)):
        ax1.text(x[i] - w / 2, off1[i] + 18, f"{off1[i]:.1f}s", ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=C_OFF)
        ax1.text(x[i] + w / 2, on1[i] + 18, f"{on1[i]:.1f}s", ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=C_ON)
        add_badge(ax1, x[i], max(off1[i], on1[i]) + 88, badges1[i], edge=C_ACC, fc="#F5F3FF", tc=C_ACC)

    ax1.set_title("10.22 年总耗时与主线程算力对比（越低越快）" if zh else "10.22-Year Wall Time & Main-Thread CPU (Lower is Better)", fontsize=12, fontweight="bold", pad=12, color="#1E293B")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels1, fontsize=10)
    ax1.set_ylabel("耗时（秒 — 越低越快）" if zh else "Elapsed Time (seconds — Lower is Better)", fontsize=10.5, fontweight="bold", color=C_SLATE)
    ax1.set_ylim(0, 1340)
    style_axes(ax1)
    ax1.legend(loc="upper right", frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1", fontsize=9.5)

    # --- Right Panel: Multi-Core Parallelism & Lock Contention ---
    labels2 = (
        ["有效算力核\n(RealEffCores)", "8核理论上限\n(Amdahl Cap)", "纯串行占比\n(Serial % / 10)", "自旋锁空转\n(×5,000 次)"]
        if zh else
        ["Real Effective\nCores", "Amdahl 8-Core\nSpeedup Cap", "Main Serial %\n(÷10 scale)", "Spinlock Pauses\n(×5,000 samples)"]
    )
    off2 = [1.93, 2.11, 3.99, 5.81]    # 39.9% / 10, 29037 / 5000
    on2 = [3.86, 7.07, 0.19, 1.96]     # 1.9% / 10, 9806 / 5000
    off2_txt = ["1.93核" if zh else "1.93c", "2.11x", "39.9%", "29.0K"]
    on2_txt = ["3.86核" if zh else "3.86c", "7.07x", "1.9%", "9.8K"]
    badges2 = (
        ["2.00x 翻倍", "3.35x 释放", "-95.2% 串行", "-66.2% 自旋"]
        if zh else
        ["2.00x Cores", "3.35x Cap", "-95.2% Serial", "-66.2% Spins"]
    )
    is_higher_better = [True, True, False, False]

    x2 = np.arange(len(labels2))
    ax2.bar(x2 - w / 2, off2, w, color=C_OFF, label=("纯原版 OFF" if zh else "Vanilla OFF"), zorder=3)
    ax2.bar(x2 + w / 2, on2, w, color=C_ON, label=("v1.0.0 加速 ON" if zh else "v1.0.0 Accel ON"), zorder=3)

    for i in range(len(labels2)):
        ax2.text(x2[i] - w / 2, off2[i] + 0.15, off2_txt[i], ha="center", va="bottom", fontsize=9.2, fontweight="bold", color=C_OFF)
        ax2.text(x2[i] + w / 2, on2[i] + 0.15, on2_txt[i], ha="center", va="bottom", fontsize=9.2, fontweight="bold", color=C_ON)
        ec = C_GREEN if is_higher_better[i] else C_ACC
        fc = "#F0FDF4" if is_higher_better[i] else "#F5F3FF"
        add_badge(ax2, x2[i], max(off2[i], on2[i]) + 0.72, badges2[i], edge=ec, fc=fc, tc=ec, fontsize=9.0)

    ax2.set_title("多核并行扩展性与锁争用突破（Phase 1）" if zh else "Multi-Core Scaling & Contention Reduction (Phase 1)", fontsize=12, fontweight="bold", pad=12, color="#1E293B")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(labels2, fontsize=9.6)
    ax2.set_ylabel("指标尺度（具体真值见柱顶标注）" if zh else "Metric Scale (Exact Values Labeled Above Bars)", fontsize=10.0, fontweight="bold", color=C_SLATE)
    ax2.set_ylim(0, 8.7)
    style_axes(ax2)
    ax2.legend(loc="upper right", frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1", fontsize=9.5)

    foot = (
        "测试环境：Stellaris v4.6.2 · 52-Mod 14.8 GB 超重整合包（Gigastructures 4.6 + ACOT + Ancient Empire 2.3 + Real Space 4.0 + Planetary Diversity + ESC NEXT + UIOD 等）· 10.22 年（3,679 天）同档对照 · 0 崩溃 · 100% 0-RVA（530 Near-5 钩子）"
        if zh else
        "Testbed: Stellaris v4.6.2 · 52-Mod 14.8 GB Mega-Modpack (Gigastructures 4.6, ACOT, Ancient Empire 2.3, Real Space 4.0, Planetary Diversity, ESC NEXT, UIOD, etc.) · 10.22-Yr (3,679d) A/B · 0 Crashes · 100% 0-RVA (530 Near-5 Hooks)"
    )
    fig.text(0.5, 0.032, foot, ha="center", fontsize=8.8, color="#475569")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


# ==============================================================================
# Chart 2: Stutter Elimination (>=120ms Histogram) & 10.22-Yr Daily/Month-1 Curve
# ==============================================================================
def make_chart2(lang: str, out_path: pathlib.Path) -> None:
    setup_fonts(lang)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.2), dpi=200)
    fig.subplots_adjust(left=0.065, right=0.975, top=0.81, bottom=0.16, wspace=0.22)

    zh = (lang == "zh")
    fig.suptitle(
        "Stellaris-Perf-Accelerator v1.0.0 — 严重卡顿根治（OFF vs ON）与 10.22 年逐日/过月稳态曲线"
        if zh else
        "Stellaris-Perf-Accelerator v1.0.0 — Stutter Elimination (OFF vs ON) & 10.22-Year Daily/Month-1 Stability",
        fontsize=15.0, fontweight="bold", color="#0F172A", y=0.955,
    )

    # --- Left Panel: >=120ms Stutter Spike Histogram ---
    bins = (
        ["120–250 ms\n(轻度掉帧)", "250–500 ms\n(明显卡顿)", "500–1000 ms\n(重度顿挫)", ">= 1,000 ms\n(严重假死)"]
        if zh else
        ["120–250 ms\n(Minor Drop)", "250–500 ms\n(Noticeable)", "500–1000 ms\n(Heavy Hitch)", ">= 1,000 ms\n(Hard Freeze)"]
    )
    off_h = [232, 32, 3, 12]
    on_h = [71, 11, 2, 0]
    b_txt = (
        ["-69.4%", "-65.6%", "-33.3%", "100% 归零!"]
        if zh else
        ["-69.4%", "-65.6%", "-33.3%", "100% ELIMINATED"]
    )

    x = np.arange(len(bins))
    w = 0.35
    ax1.bar(x - w / 2, off_h, w, color=C_OFF, label=("纯原版 OFF (共 279 次)" if zh else "Vanilla OFF (279 total)"), zorder=3)
    ax1.bar(x + w / 2, on_h, w, color=C_ON, label=("v1.0.0 加速 ON (共 84 次)" if zh else "v1.0.0 Accel ON (84 total)"), zorder=3)

    for i in range(len(bins)):
        ax1.text(x[i] - w / 2, off_h[i] + 4, f"{off_h[i]}", ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=C_OFF)
        ax1.text(x[i] + w / 2, on_h[i] + 4, f"{on_h[i]}", ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=C_ON)
        ec = C_GREEN if i == 3 else C_ACC
        fc = "#F0FDF4" if i == 3 else "#F5F3FF"
        add_badge(ax1, x[i], max(off_h[i], on_h[i]) + 22, b_txt[i], edge=ec, fc=fc, tc=ec, fontsize=9.0)

    # Callout KPI box inside Left Panel
    kpi = (
        "10.22 年 >=120ms 卡顿总时长：\n  OFF 233.3 秒 → ON 16.0 秒  (-93.1% / 14.5x)\n"
        "单次最长假死尖峰：\n  OFF 82.98 秒 → ON 0.74 秒  (111.5x 削峰)"
        if zh else
        "Total >=120ms Stutter Time (10.22 Yr):\n  OFF 233.3s -> ON 16.0s  (-93.1% / 14.5x)\n"
        "Worst Single Freeze Episode:\n  OFF 82.98s -> ON 0.74s  (111.5x Lower)"
    )
    ax1.text(
        0.97, 0.76, kpi,
        transform=ax1.transAxes, ha="right", va="top", multialignment="left",
        fontsize=9.2, fontweight="bold", color="#0F172A",
        bbox=dict(boxstyle="round,pad=0.55", facecolor="#F8FAFC", edgecolor=C_ON, linewidth=1.3),
        zorder=9,
    )

    ax1.set_title(">=120ms 卡顿尖峰分档次数对比（OFF vs ON）" if zh else ">=120ms Stutter Spike Distribution (OFF vs ON)", fontsize=12, fontweight="bold", pad=12, color="#1E293B")
    ax1.set_xticks(x)
    ax1.set_xticklabels(bins, fontsize=9.5)
    ax1.set_ylabel("卡顿发生次数（次 — 越低越流畅）" if zh else "Spike Count (Lower is Smoother)", fontsize=10.5, fontweight="bold", color=C_SLATE)
    ax1.set_ylim(0, 290)
    style_axes(ax1)
    ax1.legend(loc="upper right", frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1", fontsize=9.3)

    # --- Right Panel: Real 3,679-Day ON Curve from stellaris_perf_accel_days.csv ---
    days, work_ms, wall_ms, m1_days, m1_work = [], [], [], [], []
    with open(DAYS_CSV, "r", encoding="utf-8") as fh:
        rdr = csv.DictReader(fh)
        for row in rdr:
            d = int(row["day"])
            wk = float(row["daily_work_ms"])
            wl = float(row["wall_ms"])
            ism1 = int(row["is_month1"])
            days.append(d)
            work_ms.append(wk)
            wall_ms.append(wl)
            if ism1 == 1:
                m1_days.append(d)
                m1_work.append(wk)

    days_arr = np.array(days)
    work_arr = np.array(work_ms)
    wall_arr = np.array(wall_ms)
    # 30-day rolling median (immune to day 1-5 load warmup spike)
    win = 30
    roll_work = np.array([np.median(work_arr[max(0, i - win + 1) : i + 1]) for i in range(len(work_arr))])
    roll_wall = np.array([np.median(wall_arr[max(0, i - win + 1) : i + 1]) for i in range(len(wall_arr))])

    # Start plotting from day 30 (skip initial save-load warmup ticks) so steady-state scale is razor clear
    mask = days_arr >= 30
    yrs = days_arr[mask] / 360.0
    ax2.plot(yrs, roll_wall[mask], color="#64748B", linewidth=1.6, linestyle="--", alpha=0.85, label=("单日墙钟 30日滚动中位 (p50=39.6 ms)" if zh else "Daily Wall 30d Rolling Median (p50=39.6 ms)"), zorder=3)
    ax2.plot(yrs, roll_work[mask], color=C_ON, linewidth=2.2, label=("单日纯算力 30日滚动中位 (p50=21.2 ms)" if zh else "Daily Work 30d Rolling Median (p50=21.2 ms)"), zorder=4)
    ax2.fill_between(yrs, 0, roll_work[mask], color=C_ON, alpha=0.10, zorder=2)

    m1_arr_d = np.array(m1_days)
    m1_arr_w = np.array(m1_work)
    m1_mask = (m1_arr_d >= 15) & (m1_arr_w <= 145)
    ax2.scatter(
        m1_arr_d[m1_mask] / 360.0, m1_arr_w[m1_mask],
        s=18, color=C_AMBER, alpha=0.85, edgecolors="#FFFFFF", linewidths=0.4,
        label=("122 个月初 1 日纯算力 (p50=21.6 ms, max=132 ms)" if zh else "122 Month-1 Ticks Work (p50=21.6 ms, max=132 ms)"),
        zorder=5,
    )

    ax2.axhline(21.18, color=C_GREEN, linestyle=":", linewidth=1.2, alpha=0.8)
    ax2.text(
        0.97, 0.78,
        ("10.22 年长跑零后期雪崩：\n• 普通日 p50 = 21.18 ms | p90 = 27.34 ms\n• 月初 1 日 p50 = 21.60 ms | p90 = 26.62 ms\n• 全程 3,679 天稳态推演，无明显衰减"
         if zh else
         "Zero Late-Game Snowball (10.22 Yr):\n• Daily Work p50 = 21.18 ms | p90 = 27.34 ms\n• Month-1 p50 = 21.60 ms | p90 = 26.62 ms\n• Flat steady-state across all 3,679 days"),
        transform=ax2.transAxes, ha="right", va="top", multialignment="left",
        fontsize=8.9, fontweight="bold", color="#0F172A",
        bbox=dict(boxstyle="round,pad=0.5", facecolor="#F0FDF4", edgecolor=C_GREEN, linewidth=1.2),
        zorder=9,
    )

    ax2.set_title("v1.0.0 加速 ON：10.22 年逐日耗时与月初 1 日稳态走势" if zh else "v1.0.0 Accel ON: 10.22-Year Daily & Month-1 Stability Curve", fontsize=12, fontweight="bold", pad=12, color="#1E293B")
    ax2.set_xlabel("已推进游戏年数（年，总计 3,679 天 / 122 个月）" if zh else "Simulated Years Elapsed (3,679 Days / 122 Months)", fontsize=10.5, fontweight="bold", color=C_SLATE)
    ax2.set_ylabel("单日耗时（ms — 越低越快）" if zh else "Daily Tick Time (ms — Lower is Faster)", fontsize=10.5, fontweight="bold", color=C_SLATE)
    ax2.set_xlim(0, 10.4)
    ax2.set_ylim(0, 145)
    style_axes(ax2)
    ax2.legend(loc="upper left", frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1", fontsize=8.8)

    foot = (
        "左图来自同档 OFF vs ON 500 Hz 剖析实测；右图由实机记录的 stellaris_perf_accel_days.csv（3,679 天逐日 QPC 计时）直接绘制。"
        if zh else
        "Left: 500 Hz A/B telemetry on identical 52-mod save; Right: directly plotted from live stellaris_perf_accel_days.csv (3,679 QPC-timed days)."
    )
    fig.text(0.5, 0.032, foot, ha="center", fontsize=8.8, color="#475569")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


# ==============================================================================
# Chart 3: Startup Loading, 0-RVA Cold/Warm Engine, Save/IO & Runtime Kernel Hits
# ==============================================================================
def make_chart3(lang: str, out_path: pathlib.Path) -> None:
    setup_fonts(lang)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.2), dpi=200)
    fig.subplots_adjust(left=0.07, right=0.965, top=0.81, bottom=0.16, wspace=0.33)

    zh = (lang == "zh")
    fig.suptitle(
        "Stellaris-Perf-Accelerator v1.0.0 — 加载启动、0-RVA 签名引擎、存档 I/O 与核心加速吞吐实测"
        if zh else
        "Stellaris-Perf-Accelerator v1.0.0 — Startup Loading, 0-RVA Engine, Save/IO & Kernel Throughput",
        fontsize=14.8, fontweight="bold", color="#0F172A", y=0.955,
    )

    # --- Left Panel: Startup & 0-RVA Engine Acceleration (Log-Friendly Clean Dual Comparison) ---
    cats = (
        ["714 槽 0-RVA 签名解析\n(旧冷扫 → 新冷扫)", "714 槽 0-RVA 签名热载\n(新冷扫 → 磁盘缓存)", "52-Mod 启动主线程 CPU\n(0–90s Phase 0)"]
        if zh else
        ["714-Slot 0-RVA Cold Scan\n(Legacy → Unified Index)", "714-Slot 0-RVA Warm Load\n(Cold → Disk Cache)", "52-Mod Startup Main CPU\n(0–90s Phase 0)"]
    )
    # Express all 3 as normalized % of baseline (100% -> reduced %) with exact real values annotated!
    base_pct = [100.0, 100.0, 100.0]
    opt_pct = [
        346.0 / 9027.0 * 100.0,     # 3.83%
        0.08 / 346.0 * 100.0,       # 0.023% -> draw visible sliver 1.2%
        57.59 / 75.12 * 100.0,      # 76.66%
    ]
    opt_draw = [max(v, 1.8) for v in opt_pct]
    base_lbl = ["9,027 ms", "346 ms", "75.12 s"]
    opt_lbl = ["346 ms", "0.08 ms", "57.59 s"]
    badges = (
        ["26.1x 提速 (-96.2%)", "4,325x 秒开 (<0.1 ms)", "1.30x (-23.3% CPU)"]
        if zh else
        ["26.1x Faster (-96.2%)", "4,325x Warm (<0.1 ms)", "1.30x (-23.3% CPU)"]
    )

    x = np.arange(len(cats))
    w = 0.34
    ax1.bar(x - w / 2, base_pct, w, color=C_OFF, label=("优化前基线 (100%)" if zh else "Before / Baseline (100%)"), zorder=3)
    ax1.bar(x + w / 2, opt_draw, w, color=C_ON, label=("v1.0.0 优化后占比" if zh else "v1.0.0 Accelerated Share"), zorder=3)

    for i in range(len(cats)):
        ax1.text(x[i] - w / 2, base_pct[i] + 2.2, base_lbl[i], ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=C_OFF)
        ax1.text(x[i] + w / 2, opt_draw[i] + 2.2, opt_lbl[i], ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=C_ON)
        add_badge(ax1, x[i], 113.5, badges[i], edge=C_GREEN if i < 2 else C_ACC, fc="#F0FDF4" if i < 2 else "#F5F3FF", tc=C_GREEN if i < 2 else C_ACC, fontsize=9.0)

    ax1.set_title("加载启动与 0-RVA 引擎耗时削减（归一化对比）" if zh else "Startup Loading & 0-RVA Engine Overhead Reduction", fontsize=12, fontweight="bold", pad=12, color="#1E293B")
    ax1.set_xticks(x)
    ax1.set_xticklabels(cats, fontsize=9.2)
    ax1.set_ylabel("相对基线耗时占比（% — 越低越快）" if zh else "Relative Time vs Baseline (% — Lower is Faster)", fontsize=10.2, fontweight="bold", color=C_SLATE)
    ax1.set_ylim(0, 144)
    style_axes(ax1)
    ax1.legend(loc="upper center", ncol=2, frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1", fontsize=9.0)

    # --- Right Panel: Live 10.22-Year Subsystem Accelerated Hits (Millions, Log/Linear Horizontal Bars) ---
    sub_names = (
        [
            "Ultra DAG 依赖图加速\n(dag)",
            "W^X x64 触发器微 JIT 命中\n(93,916 编译 / 59,916 S-FOLD)",
            "Ultra 微内核与稀疏迭代\n(mic + cln)",
            "P-WCH 线程池快路径\n(WaitFast + FastPop + WAITPKG)",
            "大后期人口/规则快路径\n(arm_pop + rules)",
            "FrameGovernor 渲染解耦\n(midtick_blk + skip)",
            "错误日志去重与 I/O 跳扫\n(err_skips + dref/rvar)",
        ]
        if zh else
        [
            "Ultra DAG Dependency Accel\n(dag)",
            "W^X x64 Trigger Micro-JIT\n(93,916 compiled / 59,916 S-FOLD)",
            "Ultra Micro-Kernels & Clone\n(mic + cln)",
            "P-WCH ThreadPool Fast-Path\n(WaitFast + FastPop + WAITPKG)",
            "LateGame Pop & Rules Accel\n(arm_pop + rules)",
            "FrameGovernor Decoupling\n(midtick_blk + frame_skip)",
            "Log Dedup & Script Var Fast\n(err_skips + rvar + dref)",
        ]
    )
    # Exact live counts from stellaris_perf_accel_summary_on.txt (in Millions)
    vals_m = [
        110.99,                 # dag = 110,989,322
        79.93,                  # jit hits = 79,929,354
        78.30,                  # mic 66.69M + cln 11.61M
        88.52,                  # wait_fast 54.93M + fast_pop 17.03M + waitpkg 16.56M
        10.87,                  # arm_pop 6.02M + rules 4.85M
        1.62,                   # midtick_blk 1.45M + frame/hover/map skip 0.17M
        1.71,                   # err skips 0.89M + rvar 0.51M + dref 0.30M
    ]
    # Sort descending for visual elegance
    order = np.argsort(vals_m)
    sub_names = [sub_names[i] for i in order]
    vals_m = [vals_m[i] for i in order]
    bar_colors = ["#64748B", "#0284C7", "#0EA5E9", "#0E86B8", "#2563EB", "#6366F1", "#7C3AED"]

    y = np.arange(len(sub_names))
    ax2.barh(y, vals_m, height=0.62, color=bar_colors, zorder=3)
    for i, v in enumerate(vals_m):
        lbl = f"{v:.2f}M 次" if zh else f"{v:.2f}M hits"
        ax2.text(v + 1.8, y[i], lbl, va="center", ha="left", fontsize=9.2, fontweight="bold", color="#1E293B")

    io_box = (
        "52-Mod (14.8 GB) 加载与存档实测护航：\n"
        "• VFS 只读目录负缓存：5,061 个 Mod 目录\n"
        "• OS 异步页缓存预读：512 MB (126 核心文件)\n"
        "• 存档压缩/落盘：10 处 zlib-ng + 两阶段异步存盘\n"
        "• 存档元信息校验：[meta] 100% 逐字节精确"
        if zh else
        "52-Mod (14.8 GB) Loading & Save Pipeline:\n"
        "• Read-only VFS negative cache: 5,061 mod dirs\n"
        "• Deferred OS page-cache prefetch: 512 MB (126 files)\n"
        "• Save compression: 10 zlib-ng + 2-stage async write\n"
        "• Save integrity: [meta] 100% BYTE_EXACT = True"
    )
    ax2.text(
        0.98, 0.05, io_box,
        transform=ax2.transAxes, ha="right", va="bottom", multialignment="left",
        fontsize=8.3, color="#0F172A",
        bbox=dict(boxstyle="round,pad=0.48", facecolor="#F8FAFC", edgecolor=C_ON, linewidth=1.2),
        zorder=9,
    )

    ax2.set_title("10.22 年实机核心引擎拦截与加速命中量（百万次）" if zh else "10.22-Year Live Core Subsystem Accelerated Hits (Millions)", fontsize=12, fontweight="bold", pad=12, color="#1E293B")
    ax2.set_yticks(y)
    ax2.set_yticklabels(sub_names, fontsize=8.8)
    ax2.set_xlabel("累计加速命中次数（百万次）" if zh else "Accelerated Hit Count (Millions)", fontsize=10.2, fontweight="bold", color=C_SLATE)
    ax2.set_xlim(0, 132)
    ax2.grid(axis="x", linestyle="--", linewidth=0.7, color=C_GRID, alpha=0.9, zorder=0)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    foot = (
        "所有计数均直接取自 52-Mod（14.8 GB）10.22 年实机日志 stellaris_perf_accel_summary.txt 与 0-RVA 离线测试（530 Near-5 W^X 钩子 + 2,450 原位补丁，Win7 IAT 0 污染，SIMD 对齐 0 违规）。"
        if zh else
        "All counts taken directly from 52-Mod (14.8 GB) 10.22-Yr live stellaris_perf_accel_summary.txt & offline 0-RVA suite (530 Near-5 W^X hooks + 2,450 patches, 0 Win8+ IAT, 0 SIMD alignment violations)."
    )
    fig.text(0.5, 0.032, foot, ha="center", fontsize=8.8, color="#475569")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def main() -> int:
    for lang, folder, suf in [("zh", OUT_ZH, ""), ("en", OUT_EN, "_en")]:
        make_chart1(lang, folder / f"01_modpack_10yr_overview{suf}.png")
        make_chart2(lang, folder / f"02_stutter_and_10yr_daily_curve{suf}.png")
        make_chart3(lang, folder / f"03_startup_sig_io_save_accel{suf}.png")
    print("[PASS] Generated all 6 Stellaris performance charts (3 ZH + 3 EN).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

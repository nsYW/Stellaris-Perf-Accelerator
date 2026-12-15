#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include "stellaris_frame_gov.h"
#include "stellaris_sigs.h"
#include "frame_governor_core.h"
#include "hook_util.h"
#include <atomic>

namespace stellaris_frame {

namespace {

FrameGovConfig            g_cfg{};
ckit::frame::GovernorCore g_gov{};

using FnSwapChainPresent     = uint8_t(__fastcall*)(void* d3d_dev);
using FnIsTimeToRender       = uint8_t(__fastcall*)(void* app, double bias);
using FnAppDoRender          = void(__fastcall*)(void* app, uint8_t check_fps);
using FnGuiHandleInput       = void(__fastcall*)(uint8_t* gui, void* mouse, void* arg3, uint8_t* events);
using FnInGameViewUpdate     = void(__fastcall*)(void* view);
using FnFastFwdRender        = void(__fastcall*)(void* rcx, void* rdx, uint32_t r8d, uint8_t force_flag);
using FnPumpMidTickFrame     = void(__fastcall*)(void* a1, void* a2);
using FnMapGraphicsUpdate    = void(__fastcall*)(void* self, float dt1, float dt2, void* dirty1, void* dirty2);
using FnEntityGraphicsUpdate = void(__fastcall*)(void* self, float dt1, float dt2);
using FnParticleMgrUpdate    = void(__fastcall*)(void* self, double dt, void* a3, void* a4);
using FnEntityMgrUpdateScene = void(__fastcall*)(uint32_t a1, uint32_t a2, void* a3, uint8_t a4,
                                                 void* a5, double a6, void* a7, uint32_t a8, uint32_t a9);
using FnSteamUpdate          = void(__fastcall*)(void* self);

FnSwapChainPresent     g_orig_present              = nullptr;
FnIsTimeToRender       g_orig_is_time_to_render    = nullptr;
FnAppDoRender          g_orig_do_render            = nullptr;
FnGuiHandleInput       g_orig_gui_handle_input     = nullptr;
FnInGameViewUpdate     g_orig_mapicons_update      = nullptr;
FnInGameViewUpdate     g_orig_uigrid_update        = nullptr;
FnFastFwdRender        g_orig_fastfwd_render       = nullptr;
FnPumpMidTickFrame     g_orig_pump_midtick_frame   = nullptr;
FnMapGraphicsUpdate    g_orig_map_graphics_upd     = nullptr;
FnEntityGraphicsUpdate g_orig_entity_graphics_upd  = nullptr;
FnInGameViewUpdate     g_orig_topbar_update        = nullptr;
FnParticleMgrUpdate    g_orig_particle_mgr_upd     = nullptr;
FnEntityMgrUpdateScene g_orig_entity_mgr_scene_upd = nullptr;
FnSteamUpdate          g_orig_steam_upd            = nullptr;
FnSteamUpdate          g_orig_steam_cloud_upd      = nullptr;
const void* const*     g_loading_screen_slot       = nullptr;

// Dynamic user32.dll pointers (keeps static IAT minimal & Win7-safe)
using FnGetForegroundWindow      = HWND(WINAPI*)();
using FnGetWindowThreadProcessId = DWORD(WINAPI*)(HWND, LPDWORD);

FnGetForegroundWindow      g_pfn_get_fg_win   = nullptr;
FnGetWindowThreadProcessId g_pfn_get_win_pid  = nullptr;
DWORD                      g_self_pid         = 0u;

uint32_t g_off_present_vsync     = 0x50u;
bool     g_present_hooked        = false;
uint32_t g_decouple_hooks        = 0u;
bool     g_fastfwd_render_hooked = false;
int64_t  g_qpc_freq_hz           = 0;
std::atomic<int64_t>  g_last_fastfwd_render_qpc{0};

std::atomic<bool>     g_seen_first_tick{false};
std::atomic<bool>     g_speed5_active{false};
alignas(64) std::atomic<uint64_t> g_present_calls{0};
alignas(64) std::atomic<uint64_t> g_present_vsync_skipped{0};
alignas(64) std::atomic<uint64_t> g_frames_skipped{0};
alignas(64) std::atomic<uint64_t> g_gui_hover_skipped{0};
alignas(64) std::atomic<uint64_t> g_mapicons_skipped{0};
alignas(64) std::atomic<uint64_t> g_uigrid_skipped{0};
alignas(64) std::atomic<uint64_t> g_midtick_blocked{0};
alignas(64) std::atomic<uint64_t> g_fastfwd_render_skips{0};
alignas(64) std::atomic<uint64_t> g_map_graphics_skipped{0};
alignas(64) std::atomic<uint64_t> g_entity_graphics_skipped{0};
alignas(64) std::atomic<uint64_t> g_topbar_skipped{0};
alignas(64) std::atomic<uint64_t> g_particle_skipped{0};
alignas(64) std::atomic<uint64_t> g_entity_scene_skipped{0};
alignas(64) std::atomic<uint64_t> g_steam_skipped{0};
alignas(64) std::atomic<uint64_t> g_steam_cloud_skipped{0};

double g_prev_tick_start_ms  = 0.0;
double g_prev_tick_end_ms    = 0.0;
double g_prev_work_ms        = 0.0;
double g_ema_period_ms       = 300.0;
double g_ema_work_ms         = 10.0;
int    g_fast_streak         = 0;
int    g_slow_streak         = 0;

double   g_last_render_start_ms   = 0.0;
double   g_last_render_done_ms    = 0.0;
double   g_last_input_ms          = 0.0;
double   g_last_fg_poll_ms        = 0.0;
double   g_skipped_particle_dt    = 0.0;
uint64_t g_renders_completed      = 0ULL;
bool     g_cached_is_foreground   = true;
bool     g_skip_visual_this_frame = false;

bool     g_tsc_invariant = false;
uint64_t g_cal_start_tsc = 0ULL;
double   g_cal_start_ms  = 0.0;
double   g_tsc_per_ms    = 0.0;
alignas(64) std::atomic<uint64_t> g_midtick_skip_from_tsc{0ULL};
alignas(64) std::atomic<uint64_t> g_midtick_skip_delta_tsc{0ULL};
thread_local bool     t_in_app_do_render      = false;
thread_local uint32_t t_midtick_blocked_local = 0u;
thread_local int32_t  t_entity_scene_depth    = 0;

// Main-thread-only counter increment (non-locked load+store avoids `lock xadd` contention
// while remaining race-free for cross-thread relaxed reads in GetFrameGovStats()).
__forceinline void IncMainCounter(std::atomic<uint64_t>& c) noexcept {
    c.store(c.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
}

struct ScopedDepthGuard {
    int32_t& depth;
    explicit ScopedDepthGuard(int32_t& d) noexcept : depth(d) { ++depth; }
    ~ScopedDepthGuard() noexcept { --depth; }
    ScopedDepthGuard(const ScopedDepthGuard&) = delete;
    ScopedDepthGuard& operator=(const ScopedDepthGuard&) = delete;
};

void ProbeInvariantTsc() noexcept {
    int info[4]{};
    __cpuid(info, static_cast<int>(0x80000000u));
    if (static_cast<uint32_t>(info[0]) >= 0x80000007u) {
        __cpuid(info, static_cast<int>(0x80000007u));
        g_tsc_invariant = ((static_cast<uint32_t>(info[3]) & (1u << 8u)) != 0u);
    } else {
        g_tsc_invariant = false;
    }
    if (g_tsc_invariant) {
        g_cal_start_tsc = __rdtsc();
        g_cal_start_ms  = g_gov.NowMs();
    }
}

__forceinline void MaybeCalibrateTsc(double now_ms) noexcept {
    if (!g_tsc_invariant || g_tsc_per_ms > 0.0 || g_cal_start_tsc == 0ULL) return;
    const double dt_ms = now_ms - g_cal_start_ms;
    if (dt_ms < 50.0) return;
    const uint64_t now_tsc = __rdtsc();
    if (now_tsc <= g_cal_start_tsc) return;
    const double rate = static_cast<double>(now_tsc - g_cal_start_tsc) / dt_ms;
    if (rate >= 500000.0 && rate <= 20000000.0) {
        g_tsc_per_ms = rate;
    }
}

__forceinline void ClearMidTickTscFastPath() noexcept {
    if (g_midtick_skip_delta_tsc.load(std::memory_order_relaxed) != 0ULL) {
        g_midtick_skip_delta_tsc.store(0ULL, std::memory_order_release);
    }
}

void ResolveUser32Helpers() noexcept {
    g_self_pid = GetCurrentProcessId();
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) u32 = LoadLibraryW(L"user32.dll");
    if (!u32) return;
    g_pfn_get_fg_win   = reinterpret_cast<FnGetForegroundWindow>(GetProcAddress(u32, "GetForegroundWindow"));
    g_pfn_get_win_pid  = reinterpret_cast<FnGetWindowThreadProcessId>(GetProcAddress(u32, "GetWindowThreadProcessId"));
}

bool IsGameForeground(double now_ms) noexcept {
    if (now_ms - g_last_fg_poll_ms < 100.0) {
        return g_cached_is_foreground;
    }
    g_last_fg_poll_ms = now_ms;
    if (!g_pfn_get_fg_win || !g_pfn_get_win_pid) {
        g_cached_is_foreground = true;
        return true;
    }
    HWND fg = g_pfn_get_fg_win();
    if (!fg) {
        g_cached_is_foreground = false;
        return false;
    }
    DWORD pid = 0u;
    g_pfn_get_win_pid(fg, &pid);
    g_cached_is_foreground = (pid == g_self_pid);
    return g_cached_is_foreground;
}

// Unified input-first detection (covers mouse move/click/wheel + all keyboard input with zero extra hooks).
bool IsUserInteractive(double now_ms) noexcept {
    if (!IsGameForeground(now_ms)) {
        return false;
    }
    const uint32_t grace_ms = (g_cfg.fg_input_grace_ms > 0.0)
        ? static_cast<uint32_t>(g_cfg.fg_input_grace_ms)
        : 0u;
    if (g_gov.HasPendingUserInputMessage() ||
        (grace_ms > 0u && g_gov.GetInputIdleMs() < grace_ms)) {
        g_last_input_ms = now_ms;
        g_gov.notify_camera_input(g_gov.NowUs());
        return true;
    }
    return (g_last_input_ms > 0.0) && ((now_ms - g_last_input_ms) < g_cfg.fg_input_grace_ms);
}

double ComputeForegroundIdleTargetMs() noexcept {
    if ((g_ema_period_ms >= 35.0 || g_ema_work_ms >= 15.0) &&
        g_cfg.fg_speed5_lategame_render_ms > g_cfg.fg_speed5_render_ms) {
        return g_cfg.fg_speed5_lategame_render_ms;
    }
    return g_cfg.fg_speed5_render_ms;
}

double EffectiveRenderIntervalMs(double now_ms) noexcept {
    if (!IsGameForeground(now_ms)) {
        return g_cfg.bg_render_interval_ms;
    }
    const double idle_target_ms = ComputeForegroundIdleTargetMs();
    if (idle_target_ms <= 16.0) {
        return idle_target_ms;
    }
    const uint32_t target_u32 = static_cast<uint32_t>(idle_target_ms + 0.5);
    const uint64_t hold_us    = (g_cfg.fg_input_grace_ms > 0.0)
        ? static_cast<uint64_t>(g_cfg.fg_input_grace_ms * 1000.0)
        : 0ULL;
    // Smooth Flash-Hogan C^2 minimum-jerk ramp from 16ms -> idle_target_ms over 500ms after input grace
    const uint32_t paced_ms = g_gov.ComputeAdaptiveIntervalMs(
        g_gov.NowUs(), target_u32, target_u32, 16u, hold_us, 500000ULL, 20u);
    return static_cast<double>(paced_ms);
}

bool ShouldSkipVisualFrame(double now_ms) noexcept {
    if (!g_cfg.fg_speed5_decouple) return false;
    if (!g_seen_first_tick.load(std::memory_order_relaxed)) return false;
    if (!g_speed5_active.load(std::memory_order_relaxed)) return false;
    if (!g_gov.IsSimRecentlyActive(now_ms, 4000.0)) return false;
    if (g_last_render_start_ms <= 0.0) return false;

    if (IsUserInteractive(now_ms)) {
        return false;
    }
    const double target_ms = EffectiveRenderIntervalMs(now_ms);
    if (target_ms <= 0.0) return false;
    return (now_ms - g_last_render_start_ms) < target_ms;
}

// Honors the single per-frame decision made in DetourGuiHandleInput so DoRender never
// presents a half-updated frame with skipped graphics/HUD updates.
__forceinline bool ShouldSkipVisualDecouple() noexcept {
    return g_skip_visual_this_frame && !t_in_app_do_render;
}

// Wider interval for mid-tick rendering while keeping between-tick DoRender and input responsive.
bool ShouldSkipMidTickVisualFrame(double now_ms, double* out_rem_ms = nullptr) noexcept {
    if (!g_cfg.fg_speed5_decouple) return false;
    if (!g_seen_first_tick.load(std::memory_order_relaxed)) return false;
    if (!g_speed5_active.load(std::memory_order_relaxed)) return false;
    if (!g_gov.IsSimRecentlyActive(now_ms, 4000.0)) return false;
    if (g_last_render_start_ms <= 0.0) return false;

    if (IsUserInteractive(now_ms)) {
        return false;
    }
    const bool fg = IsGameForeground(now_ms);
    double midtick_ms = 0.0;
    if (!fg) {
        const double bg_ms = g_cfg.bg_render_interval_ms;
        if (bg_ms <= 0.0) return false;
        midtick_ms = (bg_ms * 4.0 > 1000.0) ? (bg_ms * 4.0) : 1000.0;
    } else {
        const double base_ms = EffectiveRenderIntervalMs(now_ms);
        if (base_ms <= 0.0) return false;
        const double target_mid = (g_cfg.fg_speed5_midtick_render_ms > base_ms)
            ? g_cfg.fg_speed5_midtick_render_ms
            : base_ms;
        // Smooth minimum-jerk ramp from 16ms -> target_mid over 500ms after exiting input grace
        if (g_last_input_ms > 0.0 && target_mid > 16.0) {
            const double since_grace_ms = (now_ms - g_last_input_ms) - g_cfg.fg_input_grace_ms;
            if (since_grace_ms < 500.0) {
                const uint64_t dt_us = (since_grace_ms > 0.0)
                    ? static_cast<uint64_t>(since_grace_ms * 1000.0)
                    : 0ULL;
                const uint32_t w_q16 = ckit::frame::GovernorCore::EvalMinJerkQ16(dt_us, 500000ULL);
                midtick_ms = 16.0 + (target_mid - 16.0) * (static_cast<double>(w_q16) / 65536.0);
                if (midtick_ms < base_ms) midtick_ms = base_ms;
            } else {
                midtick_ms = target_mid;
            }
        } else {
            midtick_ms = target_mid;
        }
    }
    const double elapsed_ms = now_ms - g_last_render_start_ms;
    if (elapsed_ms < midtick_ms) {
        if (out_rem_ms) *out_rem_ms = midtick_ms - elapsed_ms;
        return true;
    }
    return false;
}

uint8_t __fastcall DetourSwapChainPresent(void* d3d_dev) {
    g_present_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!d3d_dev || !g_cfg.startup_skip_vsync || g_off_present_vsync == 0u) {
        return g_orig_present(d3d_dev);
    }

    const double now_ms = g_gov.NowMs();
    const bool in_startup = !g_seen_first_tick.load(std::memory_order_relaxed);
    const bool in_fast_sim = !in_startup &&
                             g_speed5_active.load(std::memory_order_relaxed) &&
                             g_gov.IsSimRecentlyActive(now_ms, 4000.0);

    // Temporarily clear CD3D11Device::m_bVSync (+0x50) ONLY for the duration of Present()
    // during startup loading or active Speed-5 so Present(0, 0) never blocks for 16.7ms on VBlank!
    if (in_startup || in_fast_sim) {
        auto* vsync_byte = reinterpret_cast<uint8_t*>(d3d_dev) + g_off_present_vsync;
        const uint8_t saved = *vsync_byte;
        if (saved != 0u) {
            *vsync_byte = 0u;
            const uint8_t ret = g_orig_present(d3d_dev);
            *vsync_byte = saved;
            g_present_vsync_skipped.fetch_add(1u, std::memory_order_relaxed);
            return ret;
        }
    }

    return g_orig_present(d3d_dev);
}

uint8_t __fastcall DetourIsTimeToRenderFrame(void* app, double bias) {
    if (g_cfg.fg_speed5_decouple && !t_in_app_do_render) {
        // Always check live OS input queue before taking the zero-QPC TSC fast-path
        if (g_gov.HasPendingUserInputMessage()) {
            ClearMidTickTscFastPath();
            g_last_input_ms = g_gov.NowMs();
            g_gov.notify_camera_input(g_gov.NowUs());
            g_skip_visual_this_frame = false;
            return g_orig_is_time_to_render(app, bias);
        }
        // 4-instruction zero-QPC __rdtsc() fast-path (capped <= 4 ms for instant input wakeup)
        const uint64_t delta = g_midtick_skip_delta_tsc.load(std::memory_order_acquire);
        if (delta != 0ULL) {
            const uint64_t from = g_midtick_skip_from_tsc.load(std::memory_order_relaxed);
            if ((__rdtsc() - from) < delta) {
                if ((++t_midtick_blocked_local & 4095u) == 0u) {
                    g_midtick_blocked.store(
                        g_midtick_blocked.load(std::memory_order_relaxed) + 4096u,
                        std::memory_order_relaxed);
                }
                return 0u;
            }
        }
        const double now_ms = g_gov.NowMs();
        MaybeCalibrateTsc(now_ms);
        double rem_ms = 0.0;
        if (ShouldSkipMidTickVisualFrame(now_ms, &rem_ms)) {
            if (g_tsc_per_ms > 0.0 && rem_ms > 1.5) {
                // Cap blind TSC window strictly to <= 4.0 ms so input wakeup latency stays <= 4 ms
                const double cap_ms = (rem_ms * 0.5 < 4.0) ? (rem_ms * 0.5) : 4.0;
                const uint64_t new_delta = static_cast<uint64_t>(cap_ms * g_tsc_per_ms);
                g_midtick_skip_delta_tsc.store(0ULL, std::memory_order_relaxed);
                g_midtick_skip_from_tsc.store(__rdtsc(), std::memory_order_relaxed);
                g_midtick_skip_delta_tsc.store(new_delta, std::memory_order_release);
            } else {
                ClearMidTickTscFastPath();
            }
            IncMainCounter(g_midtick_blocked);
            return 0u;
        }
        ClearMidTickTscFastPath();
    }
    return g_orig_is_time_to_render(app, bias);
}

void __fastcall DetourPumpMidTickFrame(void* a1, void* a2) {
    if (g_cfg.fg_speed5_decouple) {
        const double now_ms = g_gov.NowMs();
        MaybeCalibrateTsc(now_ms);
        if (ShouldSkipMidTickVisualFrame(now_ms)) {
            IncMainCounter(g_midtick_blocked);
            return;
        }
    }
    ClearMidTickTscFastPath();
    const uint64_t renders_before = g_renders_completed;
    const bool     prev_skip      = g_skip_visual_this_frame;
    const double   pump_start_ms  = g_gov.NowMs();
    g_orig_pump_midtick_frame(a1, a2);
    // Advance render timestamps only if a render actually ran (prevents render starvation).
    if (g_renders_completed == renders_before && !g_orig_do_render && !prev_skip && !g_skip_visual_this_frame) {
        g_last_render_start_ms = pump_start_ms;
        g_last_render_done_ms  = g_gov.NowMs();
        MaybeCalibrateTsc(g_last_render_done_ms);
    }
}

void __fastcall DetourGuiHandleInput(uint8_t* gui, void* mouse, void* arg3, uint8_t* events) {
    const double now_ms = g_gov.NowMs();
    const bool has_input_events = (events != nullptr) &&
                                  (*reinterpret_cast<void* const*>(events + 8u) != nullptr);
    if (has_input_events || IsUserInteractive(now_ms)) {
        g_last_input_ms          = now_ms;
        g_gov.notify_camera_input(g_gov.NowUs());
        g_skip_visual_this_frame = false;
        ClearMidTickTscFastPath();
        g_orig_gui_handle_input(gui, mouse, arg3, events);
        return;
    }

    const bool skip = ShouldSkipVisualFrame(now_ms);
    g_skip_visual_this_frame = skip;
    if (skip && gui != nullptr) {
        // Set CGui::m_bSkipHoverUpdate (+0x238) so CGui::HandleInput skips the full
        // m_AllWindows UpdateMouseOver sweep (0x1DC6A21) and clears the flag cleanly at 0x1DC6AE0.
        *(gui + 0x238u) = 1u;
        IncMainCounter(g_gui_hover_skipped);
    }
    g_orig_gui_handle_input(gui, mouse, arg3, events);
}

uint64_t g_daily_tick_seq          = 0u;
uint64_t g_mapicons_synced_tick_seq = 0u;

void __fastcall DetourUpdateMapIcons(void* view) {
    // Only skip redundant same-tick map-icon refreshes; always sync once after any daily tick
    // so destroyed fleets/planets/alerts never leave clickable stale icons.
    if (ShouldSkipVisualDecouple() && g_mapicons_synced_tick_seq == g_daily_tick_seq) {
        IncMainCounter(g_mapicons_skipped);
        return;
    }
    g_orig_mapicons_update(view);
    g_mapicons_synced_tick_seq = g_daily_tick_seq;
}

void __fastcall DetourUpdateUiGrid(void* view) {
    if (ShouldSkipVisualDecouple()) {
        IncMainCounter(g_uigrid_skipped);
        return;
    }
    g_orig_uigrid_update(view);
}

void __fastcall DetourMapGraphicsUpdate(void* self, float dt1, float dt2, void* dirty1, void* dirty2) {
    if (ShouldSkipVisualDecouple()) {
        IncMainCounter(g_map_graphics_skipped);
        return;
    }
    g_orig_map_graphics_upd(self, dt1, dt2, dirty1, dirty2);
}

void __fastcall DetourEntityGraphicsUpdate(void* self, float dt1, float dt2) {
    if (ShouldSkipVisualDecouple()) {
        IncMainCounter(g_entity_graphics_skipped);
        return;
    }
    g_orig_entity_graphics_upd(self, dt1, dt2);
}

void __fastcall DetourUpdateTopbar(void* view) {
    if (ShouldSkipVisualDecouple()) {
        IncMainCounter(g_topbar_skipped);
        return;
    }
    g_orig_topbar_update(view);
}

void __fastcall DetourParticleMgrUpdate(void* self, double dt, void* a3, void* a4) {
    if (ShouldSkipVisualDecouple()) {
        if (dt > 0.0 && dt < 1.0) {
            g_skipped_particle_dt += dt;
            if (g_skipped_particle_dt > 0.25) {
                g_skipped_particle_dt = 0.25;
            }
        }
        IncMainCounter(g_particle_skipped);
        return;
    }
    if (g_skipped_particle_dt > 0.0) {
        if (dt > 0.0) {
            const double merged = dt + g_skipped_particle_dt;
            dt = (merged > 0.25 && dt <= 0.25) ? 0.25 : merged;
        }
        g_skipped_particle_dt = 0.0;
    }
    g_orig_particle_mgr_upd(self, dt, a3, a4);
}

void __fastcall DetourEntityMgrUpdateScene(uint32_t a1, uint32_t a2, void* a3, uint8_t a4,
                                           void* a5, double a6, void* a7, uint32_t a8, uint32_t a9) {
    if (t_entity_scene_depth == 0 && ShouldSkipVisualDecouple()) {
        IncMainCounter(g_entity_scene_skipped);
        return;
    }
    ScopedDepthGuard guard(t_entity_scene_depth);
    g_orig_entity_mgr_scene_upd(a1, a2, a3, a4, a5, a6, a7, a8, a9);
}

void __fastcall DetourSteamUpdate(void* self) {
    if (ShouldSkipVisualDecouple()) {
        IncMainCounter(g_steam_skipped);
        return;
    }
    g_orig_steam_upd(self);
}

void __fastcall DetourSteamCloudUpdate(void* self) {
    if (ShouldSkipVisualDecouple()) {
        IncMainCounter(g_steam_cloud_skipped);
        return;
    }
    g_orig_steam_cloud_upd(self);
}

void __fastcall DetourAppDoRender(void* app, uint8_t check_fps) {
    // Pure render-only pacing path when invasive GUI/scene skipping is disabled:
    if (!g_orig_gui_handle_input && g_cfg.fg_speed5_decouple) {
        const double now_ms = g_gov.NowMs();
        if (ShouldSkipVisualFrame(now_ms)) {
            IncMainCounter(g_frames_skipped);
            return;
        }
    }
    // Must skip DoRender when DetourGuiHandleInput skipped this frame's visual updaters.
    if (g_skip_visual_this_frame) {
        g_skip_visual_this_frame = false;
        IncMainCounter(g_frames_skipped);
        return;
    }
    ClearMidTickTscFastPath();
    const uint64_t r_t0_us = g_gov.NowUs();
    g_last_render_start_ms = g_gov.NowMs();
    t_in_app_do_render = true;
    g_orig_do_render(app, check_fps);
    t_in_app_do_render = false;
    ++g_renders_completed;
    const uint64_t r_t1_us = g_gov.NowUs();
    g_last_render_done_ms = g_gov.NowMs();
    if (r_t1_us >= r_t0_us) {
        g_gov.RecordFrameRenderUs(r_t1_us, r_t1_us - r_t0_us);
    }
    MaybeCalibrateTsc(g_last_render_done_ms);
}

void __fastcall DetourFastFwdRender(void* rcx, void* rdx, uint32_t r8d, uint8_t force_flag) {
    if (force_flag == 0u && g_loading_screen_slot && *g_loading_screen_slot != nullptr &&
        g_qpc_freq_hz > 0) {
        const int64_t last_qpc = g_last_fastfwd_render_qpc.load(std::memory_order_relaxed);
        if (last_qpc != 0) {
            LARGE_INTEGER now{};
            QueryPerformanceCounter(&now);
            const double elapsed_ms = static_cast<double>(now.QuadPart - last_qpc) * 1000.0 /
                                      static_cast<double>(g_qpc_freq_hz);
            if (elapsed_ms >= 0.0 && elapsed_ms < 100.0) {
                g_fastfwd_render_skips.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
        }
    }
    g_orig_fastfwd_render(rcx, rdx, r8d, force_flag);
    LARGE_INTEGER done{};
    QueryPerformanceCounter(&done);
    g_last_fastfwd_render_qpc.store(done.QuadPart, std::memory_order_relaxed);
}

template <typename DetourFn, typename OrigFn>
bool HookFrameRva(const char* name, uintptr_t host_base, uint32_t rva, uint8_t near_len,
                  DetourFn detour, OrigFn* orig_out) noexcept {
    if (!rva || near_len < 5u) return false;
    return perf_hook::InstallNear5Detour(name, host_base + rva, near_len, detour, orig_out);
}

} // namespace

bool InitFrameGovernor(uintptr_t host_base, const FrameGovConfig& cfg) {
    g_cfg                   = cfg;
    g_cfg.fg_invasive_scene_skip = false; // Permanently OFF: pure render pacing only
    if (g_cfg.fg_speed5_midtick_render_ms < 16.0) {
        g_cfg.fg_speed5_midtick_render_ms = 16.0;
    } else if (g_cfg.fg_speed5_midtick_render_ms > 250.0) {
        g_cfg.fg_speed5_midtick_render_ms = 250.0;
    }
    g_decouple_hooks        = 0u;
    g_fastfwd_render_hooked = false;
    ResolveUser32Helpers();
    {
        LARGE_INTEGER freq{};
        if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
            g_qpc_freq_hz = freq.QuadPart;
        }
    }

    ckit::frame::GovernorPolicy pol{};
    pol.fg_speed5_decouple    = cfg.fg_speed5_decouple;
    pol.fg_speed5_render_ms   = cfg.fg_speed5_render_ms;
    pol.bg_render_interval_ms = cfg.bg_render_interval_ms;
    pol.fg_idle_grace_ms      = static_cast<uint32_t>(cfg.fg_input_grace_ms);
    g_gov.Init(pol);
    ProbeInvariantTsc();

    const auto& s = stellaris_sigs::g_sigs;
    if (s.off_present_vsync) {
        g_off_present_vsync = s.off_present_vsync;
    }

    if (cfg.startup_skip_vsync &&
        HookFrameRva("STELLARIS_D3D11_Present", host_base, s.rva_swapchain_present,
                     s.near_swapchain_present, &DetourSwapChainPresent, &g_orig_present)) {
        g_present_hooked = true;
    }

    if (cfg.fg_speed5_decouple) {
        if (HookFrameRva("STELLARIS_FG_IsTimeToRender", host_base, s.rva_is_time_to_render_fn,
                         s.near_is_time_to_render_fn, &DetourIsTimeToRenderFrame, &g_orig_is_time_to_render)) {
            ++g_decouple_hooks;
        }
        if (HookFrameRva("STELLARIS_FG_AppDoRender", host_base, s.rva_app_do_render_fn,
                         s.near_app_do_render_fn, &DetourAppDoRender, &g_orig_do_render)) {
            ++g_decouple_hooks;
        }
        if (HookFrameRva("STELLARIS_FG_PumpMidTickFrame", host_base, s.rva_pump_midtick_frame_fn,
                         s.near_pump_midtick_frame_fn, &DetourPumpMidTickFrame, &g_orig_pump_midtick_frame)) {
            ++g_decouple_hooks;
        }
        // Invasive GUI/entity/particle/Steam skipping stays permanently OFF (fg_invasive_scene_skip = false)
        // so HUD widgets, animations, hover state, and Steam/MP callbacks stay 100% untouched.
        if (g_cfg.fg_invasive_scene_skip) {
            if (HookFrameRva("STELLARIS_FG_GuiHandleInput", host_base, s.rva_gui_handle_input_fn,
                             s.near_gui_handle_input_fn, &DetourGuiHandleInput, &g_orig_gui_handle_input)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_UpdateMapIcons", host_base, s.rva_ingame_mapicons_fn,
                             s.near_ingame_mapicons_fn, &DetourUpdateMapIcons, &g_orig_mapicons_update)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_MapGraphicsUpdate", host_base, s.rva_map_graphics_upd_fn,
                             s.near_map_graphics_upd_fn, &DetourMapGraphicsUpdate, &g_orig_map_graphics_upd)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_EntityGraphicsUpdate", host_base, s.rva_entity_graphics_upd_fn,
                             s.near_entity_graphics_upd_fn, &DetourEntityGraphicsUpdate, &g_orig_entity_graphics_upd)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_ParticleMgrUpdate", host_base, s.rva_particle_mgr_upd_fn,
                             s.near_particle_mgr_upd_fn, &DetourParticleMgrUpdate, &g_orig_particle_mgr_upd)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_EntityMgrUpdateScene", host_base, s.rva_entity_mgr_scene_upd_fn,
                             s.near_entity_mgr_scene_upd_fn, &DetourEntityMgrUpdateScene, &g_orig_entity_mgr_scene_upd)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_SteamUpdate", host_base, s.rva_steam_upd_fn,
                             s.near_steam_upd_fn, &DetourSteamUpdate, &g_orig_steam_upd)) {
                ++g_decouple_hooks;
            }
            if (HookFrameRva("STELLARIS_FG_SteamCloudUpdate", host_base, s.rva_steam_cloud_upd_fn,
                             s.near_steam_cloud_upd_fn, &DetourSteamCloudUpdate, &g_orig_steam_cloud_upd)) {
                ++g_decouple_hooks;
            }
        }
    }

    if (cfg.enable_fastfwd_render_throttle && s.rva_loading_screen_ptr) {
        g_loading_screen_slot = reinterpret_cast<const void* const*>(host_base + s.rva_loading_screen_ptr);
        if (HookFrameRva("STELLARIS_FG_FastFwdRender", host_base, s.rva_fastfwd_render_fn,
                         s.near_fastfwd_render_fn, &DetourFastFwdRender, &g_orig_fastfwd_render)) {
            g_fastfwd_render_hooked = true;
        }
    }

    return g_present_hooked || (g_decouple_hooks > 0u) || g_fastfwd_render_hooked;
}

double NowMs() noexcept {
    return g_gov.NowMs();
}

void NotifyDailyTick(double tick_start_ms, double tick_end_ms) noexcept {
    ++g_daily_tick_seq;
    g_seen_first_tick.store(true, std::memory_order_relaxed);
    g_gov.NotifySimActiveAt(tick_end_ms);
    MaybeCalibrateTsc(tick_end_ms);

    const double work_ms = (tick_end_ms > tick_start_ms) ? (tick_end_ms - tick_start_ms) : 0.0;
    g_ema_work_ms = g_ema_work_ms * 0.75 + work_ms * 0.25;

    if (g_prev_tick_start_ms > 0.0 && tick_start_ms > g_prev_tick_start_ms) {
        const double period = tick_start_ms - g_prev_tick_start_ms;
        const double gap    = (g_prev_tick_end_ms > 0.0 && tick_start_ms > g_prev_tick_end_ms)
                              ? (tick_start_ms - g_prev_tick_end_ms) : 0.0;
        if (period < 5000.0) {
            g_ema_period_ms = g_ema_period_ms * 0.75 + period * 0.25;
            // Active Fast/Fastest (or CPU-bound late-game tick with no slow-speed sleep gap)
            const bool is_fast = (period <= 450.0) ||
                                 (work_ms >= 35.0 && gap <= (work_ms * 2.5 + 80.0));
            if (is_fast) {
                g_slow_streak = 0;
                if (++g_fast_streak >= 2) {
                    g_speed5_active.store(true, std::memory_order_relaxed);
                }
            } else {
                // Require 3 consecutive slow light ticks before clearing Speed-5 decoupling.
                const bool heavy_tick = (work_ms > 80.0) || (g_prev_work_ms > 80.0);
                if (!heavy_tick) {
                    g_fast_streak = 0;
                    if (++g_slow_streak >= 3) {
                        g_speed5_active.store(false, std::memory_order_relaxed);
                        ClearMidTickTscFastPath();
                    }
                }
            }
        }
    }
    g_prev_tick_start_ms = tick_start_ms;
    g_prev_tick_end_ms   = tick_end_ms;
    g_prev_work_ms       = work_ms;
}

void NotifySessionReset() noexcept {
    g_speed5_active.store(false, std::memory_order_relaxed);
    ClearMidTickTscFastPath();
    g_prev_tick_start_ms     = 0.0;
    g_prev_tick_end_ms       = 0.0;
    g_prev_work_ms           = 0.0;
    g_ema_period_ms          = 300.0;
    g_ema_work_ms            = 10.0;
    g_fast_streak            = 0;
    g_slow_streak            = 0;
    g_last_render_start_ms   = 0.0;
    g_last_render_done_ms    = 0.0;
    g_skip_visual_this_frame = false;
    g_skipped_particle_dt    = 0.0;
    ++g_daily_tick_seq;
    g_mapicons_synced_tick_seq = 0u;
}

bool IsSkippingVisualFrame() noexcept {
    return g_skip_visual_this_frame;
}

FrameGovStats GetFrameGovStats() noexcept {
    FrameGovStats st{};
    st.present_hooked        = g_present_hooked;
    st.decouple_hooks        = g_decouple_hooks;
    st.fastfwd_render_hooked = g_fastfwd_render_hooked;
    st.present_calls         = g_present_calls.load(std::memory_order_relaxed);
    st.present_vsync_skipped = g_present_vsync_skipped.load(std::memory_order_relaxed);
    st.frames_skipped        = g_frames_skipped.load(std::memory_order_relaxed);
    st.gui_hover_skipped     = g_gui_hover_skipped.load(std::memory_order_relaxed);
    st.mapicons_skipped      = g_mapicons_skipped.load(std::memory_order_relaxed);
    st.uigrid_skipped        = g_uigrid_skipped.load(std::memory_order_relaxed);
    st.midtick_blocked         = g_midtick_blocked.load(std::memory_order_relaxed);
    st.fastfwd_render_skips    = g_fastfwd_render_skips.load(std::memory_order_relaxed);
    st.map_graphics_skipped    = g_map_graphics_skipped.load(std::memory_order_relaxed);
    st.entity_graphics_skipped = g_entity_graphics_skipped.load(std::memory_order_relaxed);
    st.topbar_skipped          = g_topbar_skipped.load(std::memory_order_relaxed);
    st.particle_skipped        = g_particle_skipped.load(std::memory_order_relaxed);
    st.entity_scene_skipped    = g_entity_scene_skipped.load(std::memory_order_relaxed);
    st.steam_skipped           = g_steam_skipped.load(std::memory_order_relaxed);
    st.steam_cloud_skipped     = g_steam_cloud_skipped.load(std::memory_order_relaxed);
    return st;
}

} // namespace stellaris_frame

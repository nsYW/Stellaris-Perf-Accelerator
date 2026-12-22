#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include "stellaris_frame_gov.h"
#include "stellaris_deep_accel.h"
#include "stellaris_sigs.h"
#include "frame_governor_core.h"
#include "hook_util.h"
#include <atomic>

namespace stellaris_frame {

namespace {

FrameGovConfig                  g_cfg{};
ckit::frame::GovernorCore       g_gov{};
ckit::frame::TickCadenceTracker g_cadence{};

using FnSwapChainPresent = uint8_t(__fastcall*)(void* d3d_dev);
using FnIsTimeToRender   = uint8_t(__fastcall*)(void* app, double bias);
using FnAppDoRender      = void(__fastcall*)(void* app, uint8_t check_fps);
using FnFastFwdRender    = void(__fastcall*)(void* rcx, void* rdx, uint32_t r8d, uint8_t force_flag);
using FnPumpMidTickFrame = void(__fastcall*)(void* a1, void* a2);

FnSwapChainPresent g_orig_present            = nullptr;
FnIsTimeToRender   g_orig_is_time_to_render  = nullptr;
FnAppDoRender      g_orig_do_render          = nullptr;
FnFastFwdRender    g_orig_fastfwd_render     = nullptr;
FnPumpMidTickFrame g_orig_pump_midtick_frame = nullptr;
const void* const* g_loading_screen_slot     = nullptr;

uint32_t             g_off_present_vsync     = 0x50u;
bool                 g_present_hooked        = false;
uint32_t             g_decouple_hooks        = 0u;
bool                 g_fastfwd_render_hooked = false;
int64_t              g_qpc_freq_hz           = 0;
std::atomic<int64_t> g_last_fastfwd_render_qpc{0};

std::atomic<bool> g_seen_first_tick{false};
std::atomic<bool> g_in_active_game{false};
alignas(64) std::atomic<uint64_t> g_present_calls{0};
alignas(64) std::atomic<uint64_t> g_present_vsync_skipped{0};
alignas(64) std::atomic<uint64_t> g_frames_skipped{0};
alignas(64) std::atomic<uint64_t> g_midtick_blocked{0};
alignas(64) std::atomic<uint64_t> g_fastfwd_render_skips{0};

double   g_last_render_start_ms = 0.0;
double   g_last_render_done_ms  = 0.0;
double   g_last_interactive_ms  = 0.0;
double   g_last_menu_present_ms = 0.0;
uint64_t g_renders_completed    = 0ULL;

bool     g_tsc_invariant = false;
uint64_t g_cal_start_tsc = 0ULL;
double   g_cal_start_ms  = 0.0;
double   g_tsc_per_ms    = 0.0;
alignas(64) std::atomic<uint64_t> g_midtick_skip_from_tsc{0ULL};
alignas(64) std::atomic<uint64_t> g_midtick_skip_delta_tsc{0ULL};
thread_local bool     t_in_app_do_render      = false;
thread_local uint32_t t_midtick_blocked_local = 0u;

__forceinline void IncMainCounter(std::atomic<uint64_t>& c) noexcept {
    c.store(c.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
}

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

double ComputeForegroundIdleTargetMs() noexcept {
    if ((g_cadence.EmaPeriodMs() >= 35.0 || g_cadence.EmaWorkMs() >= 15.0) &&
        g_cfg.fg_speed5_lategame_render_ms > g_cfg.fg_speed5_render_ms) {
        return g_cfg.fg_speed5_lategame_render_ms;
    }
    return g_cfg.fg_speed5_render_ms;
}

double EffectiveRenderIntervalMs(double now_ms) noexcept {
    if (!g_gov.IsGameForegroundCached(now_ms, 100.0)) {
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
    const uint32_t paced_ms = g_gov.ComputeAdaptiveIntervalMs(
        g_gov.NowUs(), target_u32, target_u32, 16u, hold_us, 500000ULL, 20u);
    return static_cast<double>(paced_ms);
}

bool ShouldSkipVisualFrame(double now_ms) noexcept {
    if (!g_cfg.fg_speed5_decouple) return false;
    if (!g_seen_first_tick.load(std::memory_order_relaxed)) return false;
    if (!g_cadence.IsSpeed5Active()) return false;
    if (!g_gov.IsSimRecentlyActive(now_ms, 4000.0)) return false;
    if (g_last_render_start_ms <= 0.0) return false;

    if (g_gov.IsUserInteractiveZeroHook(now_ms, g_cfg.fg_input_grace_ms, true)) {
        g_last_interactive_ms = now_ms;
        return false;
    }
    const double target_ms = EffectiveRenderIntervalMs(now_ms);
    if (target_ms <= 0.0) return false;
    return (now_ms - g_last_render_start_ms) < target_ms;
}

bool ShouldSkipMidTickVisualFrame(double now_ms, double* out_rem_ms = nullptr) noexcept {
    if (!g_cfg.fg_speed5_decouple) return false;
    if (!g_seen_first_tick.load(std::memory_order_relaxed)) return false;
    if (!g_cadence.IsSpeed5Active()) return false;
    if (!g_gov.IsSimRecentlyActive(now_ms, 4000.0)) return false;
    if (g_last_render_start_ms <= 0.0) return false;

    if (g_gov.IsUserInteractiveZeroHook(now_ms, g_cfg.fg_input_grace_ms, true)) {
        g_last_interactive_ms = now_ms;
        return false;
    }
    const bool fg = g_gov.IsGameForegroundCached(now_ms, 100.0);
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
        if (g_last_interactive_ms > 0.0 && target_mid > 16.0) {
            const double since_grace_ms = now_ms - g_last_interactive_ms;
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

void PaceMainMenuFrame(double target_ms) noexcept {
    if (target_ms <= 0.0) return;
    double now_ms = g_gov.NowMs();
    if (g_last_menu_present_ms > 0.0) {
        const double elapsed_ms = now_ms - g_last_menu_present_ms;
        if (elapsed_ms >= 0.0 && elapsed_ms < target_ms) {
            const double rem_ms = target_ms - elapsed_ms;
            if (rem_ms > 2.0) {
                const DWORD sleep_ms = static_cast<DWORD>(rem_ms - 1.5);
                if (sleep_ms > 0u) {
                    Sleep(sleep_ms);
                }
            }
            for (;;) {
                now_ms = g_gov.NowMs();
                if ((now_ms - g_last_menu_present_ms) >= target_ms) break;
                _mm_pause();
            }
        }
    }
    g_last_menu_present_ms = now_ms;
}

uint8_t __fastcall DetourSwapChainPresent(void* d3d_dev) {
    stellaris_deep::PollSessionTransition();
    g_present_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!d3d_dev) {
        return g_orig_present(d3d_dev);
    }

    const double now_ms = g_gov.NowMs();
    const bool in_loading = (g_loading_screen_slot != nullptr && *g_loading_screen_slot != nullptr);
    const bool in_game    = g_in_active_game.load(std::memory_order_relaxed);
    const bool in_fast_sim = in_game &&
                             g_cadence.IsSpeed5Active() &&
                             g_gov.IsSimRecentlyActive(now_ms, 4000.0);

    if (g_cfg.startup_skip_vsync && g_off_present_vsync != 0u && (in_loading || in_fast_sim)) {
        auto* vsync_byte = reinterpret_cast<uint8_t*>(d3d_dev) + g_off_present_vsync;
        const uint8_t saved = *vsync_byte;
        if (saved != 0u) {
            *vsync_byte = 0u;
            const uint8_t ret = g_orig_present(d3d_dev);
            *vsync_byte = saved;
            g_present_vsync_skipped.fetch_add(1u, std::memory_order_relaxed);
            g_last_menu_present_ms = 0.0;
            return ret;
        }
    }

    if (!in_loading && !in_game && g_cfg.menu_fps_cap > 0u) {
        const bool vsync_on = (g_off_present_vsync != 0u) &&
                              (*reinterpret_cast<const uint8_t*>(
                                   reinterpret_cast<const uint8_t*>(d3d_dev) + g_off_present_vsync) != 0u);
        if (!vsync_on) {
            PaceMainMenuFrame(1000.0 / static_cast<double>(g_cfg.menu_fps_cap));
        } else {
            g_last_menu_present_ms = 0.0;
        }
    } else {
        g_last_menu_present_ms = 0.0;
    }

    return g_orig_present(d3d_dev);
}

uint8_t __fastcall DetourIsTimeToRenderFrame(void* app, double bias) {
    if (g_cfg.fg_speed5_decouple && !t_in_app_do_render) {
        if (g_gov.HasPendingUserInputMessage()) {
            ClearMidTickTscFastPath();
            const double now_ms = g_gov.NowMs();
            g_last_interactive_ms = now_ms;
            g_gov.NotifyCameraInput(now_ms);
            return g_orig_is_time_to_render(app, bias);
        }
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
    const double   pump_start_ms  = g_gov.NowMs();
    g_orig_pump_midtick_frame(a1, a2);
    if (g_renders_completed == renders_before && !g_orig_do_render) {
        g_last_render_start_ms = pump_start_ms;
        g_last_render_done_ms  = g_gov.NowMs();
        MaybeCalibrateTsc(g_last_render_done_ms);
    }
}

void __fastcall DetourAppDoRender(void* app, uint8_t check_fps) {
    stellaris_deep::PollSessionTransition();
    if (g_cfg.fg_speed5_decouple) {
        const double now_ms = g_gov.NowMs();
        if (ShouldSkipVisualFrame(now_ms)) {
            IncMainCounter(g_frames_skipped);
            return;
        }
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
    stellaris_deep::PollSessionTransition();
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

}

bool InitFrameGovernor(uintptr_t host_base, const FrameGovConfig& cfg) {
    g_cfg                        = cfg;
    g_cfg.fg_invasive_scene_skip = false;
    if (g_cfg.fg_speed5_midtick_render_ms < 16.0) {
        g_cfg.fg_speed5_midtick_render_ms = 16.0;
    } else if (g_cfg.fg_speed5_midtick_render_ms > 250.0) {
        g_cfg.fg_speed5_midtick_render_ms = 250.0;
    }
    if (g_cfg.menu_fps_cap > 0u && g_cfg.menu_fps_cap < 15u) {
        g_cfg.menu_fps_cap = 15u;
    } else if (g_cfg.menu_fps_cap > 1000u) {
        g_cfg.menu_fps_cap = 1000u;
    }
    g_decouple_hooks        = 0u;
    g_fastfwd_render_hooked = false;
    g_last_menu_present_ms  = 0.0;
    g_cadence.Reset();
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
    if (s.rva_loading_screen_ptr) {
        g_loading_screen_slot = reinterpret_cast<const void* const*>(host_base + s.rva_loading_screen_ptr);
    }

    if ((cfg.startup_skip_vsync || g_cfg.menu_fps_cap > 0u) &&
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
    }

    if (cfg.enable_fastfwd_render_throttle && g_loading_screen_slot != nullptr) {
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
    g_seen_first_tick.store(true, std::memory_order_relaxed);
    g_in_active_game.store(true, std::memory_order_relaxed);
    g_gov.NotifySimActiveAt(tick_end_ms);
    MaybeCalibrateTsc(tick_end_ms);

    const bool was_speed5 = g_cadence.IsSpeed5Active();
    const bool is_speed5  = g_cadence.OnTick(tick_start_ms, tick_end_ms);
    if (was_speed5 && !is_speed5) {
        ClearMidTickTscFastPath();
    }
}

void NotifySessionReset() noexcept {
    g_in_active_game.store(false, std::memory_order_relaxed);
    g_cadence.Reset();
    ClearMidTickTscFastPath();
    g_last_render_start_ms = 0.0;
    g_last_render_done_ms  = 0.0;
    g_last_menu_present_ms = 0.0;
}

bool IsSkippingVisualFrame() noexcept {
    return false;
}

FrameGovStats GetFrameGovStats() noexcept {
    FrameGovStats st{};
    st.present_hooked        = g_present_hooked;
    st.decouple_hooks        = g_decouple_hooks;
    st.fastfwd_render_hooked = g_fastfwd_render_hooked;
    st.present_calls         = g_present_calls.load(std::memory_order_relaxed);
    st.present_vsync_skipped = g_present_vsync_skipped.load(std::memory_order_relaxed);
    st.frames_skipped        = g_frames_skipped.load(std::memory_order_relaxed);
    st.midtick_blocked       = g_midtick_blocked.load(std::memory_order_relaxed);
    st.fastfwd_render_skips  = g_fastfwd_render_skips.load(std::memory_order_relaxed);
    return st;
}

}

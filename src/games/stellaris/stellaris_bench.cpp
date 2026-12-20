#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "stellaris_bench.h"
#include "stellaris_sigs.h"
#include "stellaris_startup.h"
#include "stellaris_save_accel.h"
#include "stellaris_frame_gov.h"
#include "stellaris_threadpool.h"
#include "stellaris_sim_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_deep_accel.h"
#include "stellaris_engine_accel.h"
#include "stellaris_sim_deep_accel.h"
#include "stellaris_io_accel.h"
#include "stellaris_2322_main_accel.h"
#include "stellaris_2322_worker_accel.h"
#include "stellaris_lategame_ext_accel.h"
#include "stellaris_ultra_accel.h"
#include "stellaris_version.h"
#include "hook_util.h"
#include "slab_alloc.h"
#include "os_tune.h"
#include "fpu_guard.h"
#include "async_log.h"
#include "x64_len_dec.h"
#include "merkle_oos_hasher.h"
#include "zlib_ng_bridge.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

namespace stellaris_bench {

namespace {

using FnDailyUpdate = void(__fastcall*)(void* game_state);
FnDailyUpdate g_orig_daily_update = nullptr;

bool     g_log_bench          = true;
bool     g_merkle_oos_enabled = false;
uint32_t g_auto_exit_days     = 0;
char     g_dll_dir[MAX_PATH]{};
uint32_t g_csv_ch             = eng::log::kInvalidChannel;
bool     g_drain_started      = false;
void   (*g_on_first_tick)()   = nullptr;
std::unique_ptr<ckit::oos::MerkleOosLocator> g_merkle_oos;
ckit::oos::DayMerkleSnapshot                 g_last_merkle_snap{};

double              g_plugin_init_ms      = 0.0;
double              g_first_tick_ms       = 0.0;
double              g_prev_tick_end       = 0.0;
const void* const*  g_gamestate_slot      = nullptr;
const void* const*  g_loading_screen_slot = nullptr;
const void*         g_last_gs_ptr         = nullptr;
int32_t             g_last_daily_days     = -1;
int32_t             g_last_seen_days      = -1;
bool                g_saw_loading_screen  = false;
bool                g_session_initialized = false;
std::atomic<uint32_t> g_reset_reentry{0u};

void TriggerAllSessionResets() noexcept {
    if (g_reset_reentry.exchange(1u, std::memory_order_acquire) != 0u) return;
    stellaris_sim::NotifySessionReset();
    stellaris_lategame::NotifySessionReset();
    stellaris_deep::NotifySessionReset();
    stellaris_engine::NotifySessionReset();
    stellaris_sim_deep::NotifySessionReset();
    stellaris_main2322::NotifySessionReset();
    stellaris_worker2322::NotifySessionReset();
    stellaris_lgext::NotifySessionReset();
    stellaris_ultra::NotifySessionReset();
    stellaris_frame::NotifySessionReset();
    stellaris_io::NotifySessionReset();
    if (g_merkle_oos) {
        g_merkle_oos->Reset();
        g_last_merkle_snap = ckit::oos::DayMerkleSnapshot{};
    }
    g_reset_reentry.store(0u, std::memory_order_release);
}

int32_t CheckSessionTransition(const void* gs_override, bool from_daily_tick) noexcept {
    const uint32_t main_tid = stellaris_deep::GetMainThreadId();
    if (!from_daily_tick && main_tid != 0u && GetCurrentThreadId() != main_tid) {
        return -1;
    }

    const void* cur_gs = gs_override;
    if (!cur_gs && g_gamestate_slot) {
        cur_gs = *g_gamestate_slot;
    }
    const bool in_loading = (g_loading_screen_slot != nullptr && *g_loading_screen_slot != nullptr);

    int32_t date_days = -1;
    if (cur_gs) {
        if (from_daily_tick) {
            date_days = *reinterpret_cast<const int32_t*>(
                reinterpret_cast<const uint8_t*>(cur_gs) + 0xC4u);
        } else {
            int32_t tmp_days = -1;
            if (eng::patch::SafeReadBytes(reinterpret_cast<uintptr_t>(cur_gs) + 0xC4u, &tmp_days, sizeof(tmp_days))) {
                date_days = tmp_days;
            }
        }
    }

    bool need_reset = false;
    if (in_loading != g_saw_loading_screen) {
        g_saw_loading_screen = in_loading;
        need_reset = true;
    }
    if (cur_gs != g_last_gs_ptr) {
        need_reset = true;
    } else if (cur_gs != nullptr && date_days >= 0) {
        if (from_daily_tick) {
            if (!g_session_initialized ||
                (g_last_daily_days >= 0 && date_days != g_last_daily_days + 1)) {
                need_reset = true;
            }
        } else {
            if (g_last_seen_days >= 0 &&
                (date_days < g_last_seen_days || date_days > g_last_seen_days + 1)) {
                need_reset = true;
            }
        }
    }

    if (need_reset) {
        TriggerAllSessionResets();
        g_last_gs_ptr         = cur_gs;
        g_last_daily_days     = -1;
        g_last_seen_days      = (cur_gs != nullptr) ? date_days : -1;
        g_session_initialized = (cur_gs != nullptr);
    }

    if (cur_gs != nullptr) {
        if (from_daily_tick) {
            g_last_daily_days     = date_days;
            g_last_seen_days      = date_days;
            g_session_initialized = true;
        } else if (g_last_seen_days < 0 && date_days >= 0) {
            g_last_seen_days = date_days;
        }
    }
    return date_days;
}

void PollSessionTransitionCb() noexcept {
    CheckSessionTransition(nullptr, false);
}

std::atomic<uint64_t> g_total_days{0};
double   g_total_work_ms   = 0.0;
double   g_max_day_ms      = 0.0;
double   g_max_month1_ms   = 0.0;

std::vector<double> g_day_wall_samples;
std::vector<double> g_day_work_samples;
std::vector<double> g_month1_work_samples;

double Percentile(std::vector<double> vals, double p) {
    if (vals.empty()) return 0.0;
    std::sort(vals.begin(), vals.end());
    const size_t idx = static_cast<size_t>(p * static_cast<double>(vals.size() - 1));
    return vals[std::min(idx, vals.size() - 1)];
}

void __fastcall DetourDailyUpdate(void* game_state) {
    if (!g_drain_started) {
        g_drain_started = true;
        if (g_on_first_tick) {
            g_on_first_tick();
        }
        eng::log::StartBackgroundDrainThread();
    }

    const int32_t date_days = CheckSessionTransition(game_state, true);

    const double t0 = stellaris_frame::NowMs();
    eng::fpu::EnsureDeterministicMxcsr();
    if (g_first_tick_ms <= 0.0) {
        g_first_tick_ms = t0;
        g_prev_tick_end = t0;
    }

    stellaris_sim::NotifyDailyTick();
    stellaris_lategame::NotifyDailyTick();
    stellaris_deep::NotifyDailyTick();
    stellaris_worker2322::NotifyDailyTick();
    stellaris_lgext::NotifyDailyTick();
    stellaris_ultra::NotifyDailyTick();
    stellaris_tp::SetDailyTickActive(true);
    g_orig_daily_update(game_state);
    stellaris_tp::SetDailyTickActive(false);

    const double t1 = stellaris_frame::NowMs();
    const double work_ms = (t1 > t0) ? (t1 - t0) : 0.0;
    const double wall_ms = (t1 > g_prev_tick_end) ? (t1 - g_prev_tick_end) : work_ms;
    g_prev_tick_end = t1;

    stellaris_frame::NotifyDailyTick(t0, t1);

    const uint64_t day_num = g_total_days.fetch_add(1u, std::memory_order_relaxed) + 1u;
    g_total_work_ms += work_ms;
    if (work_ms > g_max_day_ms) g_max_day_ms = work_ms;

    const bool is_month1 = (date_days >= 0) ? ((date_days % 30) == 0) : ((day_num % 30u) == 1u);
    if (is_month1) {
        if (work_ms > g_max_month1_ms) g_max_month1_ms = work_ms;
        if (g_month1_work_samples.size() < 4000u) {
            g_month1_work_samples.push_back(work_ms);
        }
    }

    if (g_day_wall_samples.size() < 20000u) {
        g_day_wall_samples.push_back(wall_ms);
        g_day_work_samples.push_back(work_ms);
    }

    if (g_merkle_oos && game_state) {
        struct CanonicalDayStamp {
            int32_t  date_days;
            uint32_t pad;
            uint64_t day_seq;
        } stamp{ date_days, 0u, day_num };
        g_merkle_oos->UpdateEntity(ckit::oos::SubsysId::TriggersEvents, 0u, &stamp, sizeof(stamp));
        uint8_t gs_hdr[32]{};
        if (eng::patch::SafeReadBytes(reinterpret_cast<uintptr_t>(game_state) + 0xC0u, gs_hdr, sizeof(gs_hdr))) {
            g_merkle_oos->UpdateEntity(ckit::oos::SubsysId::RngState, 0u, gs_hdr, sizeof(gs_hdr));
        }
        g_last_merkle_snap = g_merkle_oos->CommitDay(date_days >= 0 ? date_days : static_cast<int32_t>(day_num));
    }

    if (g_log_bench && g_csv_ch != eng::log::kInvalidChannel) {
        char line[192];
        if (g_merkle_oos) {
            _snprintf_s(line, sizeof(line), _TRUNCATE, "%llu,%d,%.3f,%.3f,%016llX%016llX",
                        static_cast<unsigned long long>(day_num),
                        is_month1 ? 1 : 0,
                        wall_ms,
                        work_ms,
                        static_cast<unsigned long long>(g_last_merkle_snap.root.hi),
                        static_cast<unsigned long long>(g_last_merkle_snap.root.lo));
        } else {
            _snprintf_s(line, sizeof(line), _TRUNCATE, "%llu,%d,%.3f,%.3f",
                        static_cast<unsigned long long>(day_num),
                        is_month1 ? 1 : 0,
                        wall_ms,
                        work_ms);
        }
        eng::log::AppendLine(g_csv_ch, line);
    }

    if (g_auto_exit_days > 0u && day_num >= g_auto_exit_days) {
        WriteSummaryReport(g_dll_dir, "auto_exit_days reached");
        eng::log::FlushAll();
        ExitProcess(0);
    }
}

}

bool InitDailyBench(uintptr_t host_base, const BenchConfig& cfg, double plugin_init_ms) {
    g_log_bench          = cfg.log_bench;
    g_merkle_oos_enabled = cfg.merkle_oos_locator;
    g_auto_exit_days     = cfg.auto_exit_days;
    g_plugin_init_ms     = plugin_init_ms;
    g_on_first_tick      = cfg.on_first_tick;
    strncpy_s(g_dll_dir, sizeof(g_dll_dir), cfg.dll_dir ? cfg.dll_dir : "", _TRUNCATE);

    if (g_merkle_oos_enabled && !g_merkle_oos) {
        g_merkle_oos = std::make_unique<ckit::oos::MerkleOosLocator>();
        g_merkle_oos->Reset();
    }

    if (g_log_bench && g_dll_dir[0]) {
        char csv_path[MAX_PATH]{};
        _snprintf_s(csv_path, sizeof(csv_path), _TRUNCATE, "%sstellaris_perf_accel_days.csv", g_dll_dir);
        DeleteFileA(csv_path);
        g_csv_ch = eng::log::RegisterChannel(csv_path);
        if (g_csv_ch != eng::log::kInvalidChannel) {
            eng::log::AppendLine(g_csv_ch, g_merkle_oos ? "day,is_month1,wall_ms,daily_work_ms,merkle_root128"
                                                        : "day,is_month1,wall_ms,daily_work_ms");
        }
    }

    const auto& s = stellaris_sigs::g_sigs;
    if (s.rva_gamestate_ptr) {
        g_gamestate_slot = reinterpret_cast<const void* const*>(host_base + s.rva_gamestate_ptr);
    }
    if (s.rva_loading_screen_ptr) {
        g_loading_screen_slot = reinterpret_cast<const void* const*>(host_base + s.rva_loading_screen_ptr);
    }
    stellaris_deep::RegisterSessionTransitionCallback(&PollSessionTransitionCb);
    if (!s.rva_daily_update || s.near_daily_update < 5u) return false;

    const uintptr_t addr = host_base + s.rva_daily_update;
    const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
    void* orig = nullptr;
    if (!eng::patch::InstallInlineAuto("STELLARIS_DailyUpdate",
                                       addr,
                                       s.near_daily_update,
                                       abs_len ? abs_len : 14u,
                                       reinterpret_cast<void*>(&DetourDailyUpdate),
                                       &orig)) {
        return false;
    }
    g_orig_daily_update = reinterpret_cast<FnDailyUpdate>(orig);
    return true;
}

void WriteSummaryReport(const char* dll_dir, const char* pe_summary) {
    if (!g_log_bench || !dll_dir || !dll_dir[0]) return;
    char path[MAX_PATH]{};
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%sstellaris_perf_accel_summary.txt", dll_dir);
    FILE* f = nullptr;
    if (fopen_s(&f, path, "wb") != 0 || !f) return;

    const auto days  = g_total_days.load(std::memory_order_relaxed);
    const auto slab  = eng::slab::GetSlabStats();
    const auto st    = stellaris_startup::GetStartupAccelStats();
    const auto sv    = stellaris_save::GetSaveAccelStats();
    const auto tp    = stellaris_tp::GetThreadPoolStats();
    const auto fg    = stellaris_frame::GetFrameGovStats();
    const auto sim   = stellaris_sim::GetSimAccelStats();
    const auto lg    = stellaris_lategame::GetLateGameAccelStats();
    const auto dp    = stellaris_deep::GetDeepAccelStats();
    const auto eng   = stellaris_engine::GetEngineAccelStats();
    const auto io    = stellaris_io::GetIoAccelStats();
    const auto lgext = stellaris_lgext::GetLateGameExtStats();
    const auto ultra = stellaris_ultra::GetUltraAccelStats();
    const auto zng   = ckit::zng::GetZlibBridgeStats();
    const auto hst   = eng::patch::GetHookStats();

    const double startup_s = (g_first_tick_ms > g_plugin_init_ms)
                                 ? ((g_first_tick_ms - g_plugin_init_ms) / 1000.0)
                                 : 0.0;
    const double avg_day_ms = (days > 0u) ? (g_total_work_ms / static_cast<double>(days)) : 0.0;

    std::fprintf(f, "============================================================\n");
    std::fprintf(f, "  %s v%s Session Summary\n", STELLARIS_PERF_PRODUCT_NAME, STELLARIS_PERF_VERSION_STR);
    std::fprintf(f, "  Host : %s\n", pe_summary ? pe_summary : "stellaris.exe");
    std::fprintf(f, "  CPU  : %s\n", eng::os::GetTopologyInfo().summary);
    std::fprintf(f, "============================================================\n");
    std::fprintf(f, "  Time to 1st Tick : %.2f s\n", startup_s);
    std::fprintf(f, "  Simulated Days   : %llu\n", static_cast<unsigned long long>(days));
    std::fprintf(f, "  Daily Work (ms)  : avg=%.2f  p50=%.2f  p90=%.2f  p99=%.2f  max=%.2f\n",
                 avg_day_ms,
                 Percentile(g_day_work_samples, 0.50),
                 Percentile(g_day_work_samples, 0.90),
                 Percentile(g_day_work_samples, 0.99),
                 g_max_day_ms);
    std::fprintf(f, "  Daily Wall (ms)  : p50=%.2f  p90=%.2f  p99=%.2f\n",
                 Percentile(g_day_wall_samples, 0.50),
                 Percentile(g_day_wall_samples, 0.90),
                 Percentile(g_day_wall_samples, 0.99));
    std::fprintf(f, "  Month-1 (ms)     : count=%zu  p50=%.2f  p90=%.2f  max=%.2f\n",
                 g_month1_work_samples.size(),
                 Percentile(g_month1_work_samples, 0.50),
                 Percentile(g_month1_work_samples, 0.90),
                 g_max_month1_ms);
    std::fprintf(f, "------------------------------------------------------------\n");
    std::fprintf(f, "  mimalloc Slab    : active=%d allocs=%llu frees=%llu sizes=%llu peak=%llu MB\n",
                 slab.active ? 1 : 0,
                 static_cast<unsigned long long>(slab.alloc_hits),
                 static_cast<unsigned long long>(slab.free_hits),
                 static_cast<unsigned long long>(slab.size_hits),
                 static_cast<unsigned long long>(slab.peak_commit_mb));
    std::fprintf(f, "  Startup Accel    : dxbc(on=%d hits=%llu miss=%llu) pfs_clamp=%llu(%llu MB) vfs_dirs=%u prefetch=%llu(%llu MB)\n",
                 st.shader_cache_active ? 1 : 0,
                 static_cast<unsigned long long>(st.shader_hits),
                 static_cast<unsigned long long>(st.shader_misses),
                 static_cast<unsigned long long>(st.physfs_clamped),
                 static_cast<unsigned long long>(st.physfs_bytes_saved >> 20u),
                 st.vfs_peak_dirs,
                 static_cast<unsigned long long>(st.prefetch_files),
                 static_cast<unsigned long long>(st.prefetch_mb));
    std::fprintf(f, "  Async Save Spool : active=%d hooks=%u saves=%llu(%llu MB) barriers=%llu\n",
                 sv.active ? 1 : 0, sv.hooks_installed,
                 static_cast<unsigned long long>(sv.spooled_saves),
                 static_cast<unsigned long long>(sv.spooled_bytes >> 20u),
                 static_cast<unsigned long long>(sv.barrier_flushes));
    std::fprintf(f, "  zlib-ng Bridge   : hooks=%u deflate=%llu inflate=%llu\n",
                 zng.hooks_installed,
                 static_cast<unsigned long long>(zng.deflate_inits),
                 static_cast<unsigned long long>(zng.inflate_inits));
    std::fprintf(f, "  ThreadPool Tamer : wait_fast=%llu/%llu fast_pop=%llu wake_gate=%d/%d waitpkg=%llu pin(P=%u E=%u) cap(norm=%d->%d low=%d->%d)\n",
                 static_cast<unsigned long long>(tp.wait_fast_hits),
                 static_cast<unsigned long long>(tp.wait_calls),
                 static_cast<unsigned long long>(tp.fast_pop_hits),
                 tp.wake_fn_hooked ? 1 : 0, tp.wake_gate_hooked ? 1 : 0,
                 static_cast<unsigned long long>(tp.waitpkg_spins),
                 tp.pinned_perf, tp.pinned_eff,
                 tp.norm_orig, tp.norm_clamped, tp.low_orig, tp.low_clamped);
    std::fprintf(f, "  Frame Governor   : present=%d decouple=%u calls=%llu vsync_skip=%llu frame_skip=%llu hover_skip=%llu map_skip=%llu ui_skip=%llu midtick_blk=%llu\n",
                 fg.present_hooked ? 1 : 0,
                 fg.decouple_hooks,
                 static_cast<unsigned long long>(fg.present_calls),
                 static_cast<unsigned long long>(fg.present_vsync_skipped),
                 static_cast<unsigned long long>(fg.frames_skipped),
                 static_cast<unsigned long long>(fg.gui_hover_skipped),
                 static_cast<unsigned long long>(fg.mapicons_skipped),
                 static_cast<unsigned long long>(fg.uigrid_skipped),
                 static_cast<unsigned long long>(fg.midtick_blocked));
    std::fprintf(f, "  Sim Accel        : qpc_patched=%u mod_get=%llu econ_1e5=%llu econ_twin=%llu moddef_neg=%llu rvar=%llu dref_skip=%llu rh192=%llu trig_fast=%llu scope_elided=%llu varval_uaf_guard=%d varval_uaf_nulled=%llu\n",
                 sim.qpc_sites_patched,
                 static_cast<unsigned long long>(sim.mod_getvalue_calls),
                 static_cast<unsigned long long>(sim.econ_1e5_calls),
                 static_cast<unsigned long long>(sim.econ_twin_calls),
                 static_cast<unsigned long long>(sim.moddef_neg_fast_hits),
                 static_cast<unsigned long long>(sim.reader_var_fast_hits),
                 static_cast<unsigned long long>(sim.deferred_ref_fast_skips),
                 static_cast<unsigned long long>(sim.rh192_calls),
                 static_cast<unsigned long long>(sim.trigger_fast_evals),
                 static_cast<unsigned long long>(sim.trigger_scope_elided),
                 sim.varval_uaf_guard_hooked ? 1 : 0,
                 static_cast<unsigned long long>(sim.varval_uaf_nulled));
    std::fprintf(f, "  4-Algo & W^X JIT : jit(compiled=%llu hits=%llu dual=%d) sfold(flat=%llu mtth_c=%llu mtth_e=%llu) jzmc_rej=%llu kswi(bloom=%llu flags=%llu)\n",
                 static_cast<unsigned long long>(sim.trigger_jit_compiled),
                 static_cast<unsigned long long>(sim.trigger_jit_hits),
                 sim.jit_wx_dual_mapped ? 1 : 0,
                 static_cast<unsigned long long>(sim.sfold_nodes_flattened),
                 static_cast<unsigned long long>(sim.mtth_const_folded),
                 static_cast<unsigned long long>(sim.mtth_empty_trig_elided),
                 static_cast<unsigned long long>(sim.jzmc_zero_rejects),
                 static_cast<unsigned long long>(sim.kswi_bloom_rejects),
                 static_cast<unsigned long long>(sim.kswi_flag_evals));
    std::fprintf(f, "  LateGame Accel   : fc=%u mesi=%u cmod=%u tech=%d sa=%d csf=%d aabb=%d rot=%d dhs=%d leaf=%u rel=%d ss=%d clk=%d aura=%d sc=%d\n",
                 lg.fleet_copy_patches, lg.moddef_mesi_patched, lg.cmod_opt_count,
                 lg.tech_dag_hooked ? 1 : 0, lg.sys_access_patched ? 1 : 0,
                 lg.can_see_fleet_patched ? 1 : 0, lg.fleet_combat_patched ? 1 : 0,
                 lg.smooth_rot_hooked ? 1 : 0, lg.dirty_hashset_hooked ? 1 : 0,
                 lg.leaf_patches_count, lg.country_rel_hooked ? 1 : 0,
                 lg.shipsize_mod_hooked ? 1 : 0, lg.cloak_shared_patched ? 1 : 0,
                 lg.aura_check_hooked ? 1 : 0, lg.strike_craft_hooked ? 1 : 0);
    std::fprintf(f, "  Deep Accel       : sd=%u sv=%u ec=%u wh=%d au=%d cp=%d op=%d cb=%u mh=%u sn=%d fc=%u sm=%u am=%d dp=%d ob=%u qd=%u\n",
                 dp.ship_design_hooks, dp.sensor_vis_patches, dp.econ_trig_patches,
                 dp.ship_wep_hooked ? 1 : 0, dp.aura_dedup_patched ? 1 : 0,
                 dp.cmod_copy_hooked ? 1 : 0, dp.opinion_hooked ? 1 : 0,
                 dp.cb_patches, dp.murmur3_patches, dp.sin_taylor_hooked ? 1 : 0,
                 dp.fleet_combat_hooks, dp.ship_mov_patches,
                 dp.apply_mov_patched ? 1 : 0, dp.dec_prereq_patched ? 1 : 0,
                 dp.orbit_valid_hooks, dp.quad_patches);
    std::fprintf(f, "  Engine Accel     : fc=%u cmv=%d err=%d/%d(%llu skips) mch=%u bfs=%d tch=%d tw=%u red=%u mfw=%d fxm=%u iv=%u sc=%d rst=%u sr=%u ep=%u cr=%d\n",
                 eng.g1_fc_cache_patches, eng.g3b_check_mod_val ? 1 : 0, eng.g4_scope_err_dedup ? 1 : 0,
                 eng.error_log_dedup_hooked ? 1 : 0, static_cast<unsigned long long>(eng.error_log_dedup_skips),
                 eng.g5_mod_children_hooks, eng.g6_sensor_bfs_dials ? 1 : 0, eng.g7_tech_can_research ? 1 : 0,
                 eng.g8_econ_twin_patches, eng.g9_econ_red_patches, eng.g10_memfile_write ? 1 : 0,
                 eng.g11_fixed_math_hooks, eng.a1_isvalid_lut_count, eng.a2_event_scope_copy ? 1 : 0,
                 eng.a3_staging_resets, eng.a4_sensor_parfor_hooks, eng.a5_econ_pop_hooks, eng.a6_strip_cr_fast ? 1 : 0);
    std::fprintf(f, "  LateGame Ext     : hooks=%u pop=%llu techmod=%llu rules=%llu pre_civ=%llu trait=%llu path_hf=%llu micro=%llu arm_pop=%llu ff_skips=%llu\n",
                 lgext.hooks_installed,
                 static_cast<unsigned long long>(lgext.r5_pop_fast_hits),
                 static_cast<unsigned long long>(lgext.r7b_hits),
                 static_cast<unsigned long long>(lgext.r8b_hits),
                 static_cast<unsigned long long>(lgext.r12_hits),
                 static_cast<unsigned long long>(lgext.r13_hits),
                 static_cast<unsigned long long>(lgext.r14_hits),
                 static_cast<unsigned long long>(lgext.r15_hits),
                 static_cast<unsigned long long>(lgext.r16_hits),
                 static_cast<unsigned long long>(fg.fastfwd_render_skips));
    std::fprintf(f, "  Ultra Accel      : hooks=%u patches=%u op=%llu ord=%llu cln=%llu dip=%llu dag=%llu cb=%llu sg=%llu eth=%llu sp=%llu mic=%llu\n",
                 ultra.hooks_installed, ultra.patches_installed,
                 static_cast<unsigned long long>(ultra.n4b_const_hits),
                 static_cast<unsigned long long>(ultra.n5_fast_hits),
                 static_cast<unsigned long long>(ultra.n6_clone_hits),
                 static_cast<unsigned long long>(ultra.n9_memo_hits),
                 static_cast<unsigned long long>(ultra.n10_fast_skips),
                 static_cast<unsigned long long>(ultra.n11_cb_skips),
                 static_cast<unsigned long long>(ultra.n12b_fast_paths),
                 static_cast<unsigned long long>(ultra.n14_ethic_hits),
                 static_cast<unsigned long long>(ultra.n15_species_hits),
                 static_cast<unsigned long long>(ultra.n16_fast_hits));
    std::fprintf(f, "  Parser/IO Accel  : lexer=%d toktable=%d writer=%u reader=%u\n",
                 io.p1_lexer_hooked ? 1 : 0, io.p2_toktable_hooked ? 1 : 0,
                 io.p3_writer_hooks, io.p4_reader_hooks);
    std::fprintf(f, "  Hooks (W^X)      : near5=%zu abs14=%zu patches=%zu wx_sealed=%d\n",
                 hst.inline_near5_hooks, hst.inline_abs14_hooks,
                 hst.code_bytes_patches, hst.pool_is_wx_sealed ? 1 : 0);
    if (g_merkle_oos) {
        std::fprintf(f, "  Merkle OOS (4L)  : active=1 hw_pclmul=%d last_day=%d root=%016llX%016llX\n",
                     ckit::oos::HasHardwareCrc32cPclmul() ? 1 : 0,
                     g_last_merkle_snap.day,
                     static_cast<unsigned long long>(g_last_merkle_snap.root.hi),
                     static_cast<unsigned long long>(g_last_merkle_snap.root.lo));
    }
    std::fprintf(f, "============================================================\n");
    std::fclose(f);
}

}

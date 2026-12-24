#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "stellaris_version.h"
#include "stellaris_sigs.h"
#include "stellaris_startup.h"
#include "stellaris_save_accel.h"
#include "stellaris_mp_accel.h"
#include "stellaris_threadpool.h"
#include "stellaris_frame_gov.h"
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
#include "stellaris_bench.h"
#include "cpu_features.h"
#include "os_tune.h"
#include "async_log.h"
#include "compat_shield.h"
#include "config_ini.h"
#include "crash_dump.h"
#include "deferred_mt_init.h"
#include "health_report.h"
#include "hook_util.h"
#include "jit_x64.h"
#include "slab_alloc.h"
#include "large_page_alloc.h"
#include "mimalloc.h"
#include "physfs_vfs_cache.h"
#include "zlib_ng_bridge.h"
#include <atomic>
#include <cstdio>
#include <cstring>

namespace {

bool g_initialized = false;
std::atomic<bool> g_shutdown_done{false};
std::atomic<bool> g_in_dllmain_attach{false};
char g_dll_dir[MAX_PATH]{};
char g_pe_summary[256]{};
uint32_t g_log_ch = eng::log::kInvalidChannel;
ckit::vfs::PhysfsVfsCache* g_startup_vfs_cache = nullptr;

void ReclaimStartupVfsOnFirstTick() {
    stellaris_startup::OnFirstGameplayTick();
    if (g_startup_vfs_cache) {
        g_startup_vfs_cache->ReclaimAfterStartup();
    }
    ckit::vfs::DetachStartupSeqReadHintIat();
    ckit::vfs::DetachStartupFindFirstAccelIat();
}

void GetDllDirectory(HMODULE hMod, char* out, size_t out_sz) {
    char path[MAX_PATH]{};
    GetModuleFileNameA(hMod, path, MAX_PATH);
    char* slash = strrchr(path, '\\');
    if (slash) *(slash + 1) = '\0';
    else path[0] = '\0';
    strncpy_s(out, out_sz, path, _TRUNCATE);
}

void GetDllDirectoryW(HMODULE hMod, wchar_t* out, size_t out_sz) {
    wchar_t path[4096]{};
    GetModuleFileNameW(hMod, path, 4096);
    wchar_t* slash = wcsrchr(path, L'\\');
    if (slash) *(slash + 1) = L'\0';
    else path[0] = L'\0';
    wcsncpy_s(out, out_sz, path, _TRUNCATE);
}

void LogLine(const char* msg) {
    if (g_log_ch != eng::log::kInvalidChannel) {
        eng::log::AppendLine(g_log_ch, msg);
    }
}

using RemoveAllDistrictsFn = void(__fastcall*)(void* effect, void* scope);
using ScopeGetPlanetFn     = void*(__fastcall*)(void* scope);

RemoveAllDistrictsFn  g_orig_remove_all_districts = nullptr;
ScopeGetPlanetFn      g_rad_scope_get_planet      = nullptr;
uintptr_t             g_rad_district_db_addr      = 0u;
uint32_t              g_rad_flag_off              = 0u;
uint32_t              g_rad_data_off              = 0u;
uint32_t              g_rad_count_off             = 0u;
std::atomic<uint64_t> g_rad_crashes_prevented{0};

void __fastcall DetourRemoveAllDistricts(void* effect, void* scope) {
    if (!effect || !scope) return;
    if (*reinterpret_cast<const uint8_t*>(reinterpret_cast<uintptr_t>(effect) + g_rad_flag_off) == 0u) {
        return;
    }
    if (g_rad_scope_get_planet) {
        void* planet = g_rad_scope_get_planet(scope);
        if (!planet) {
            g_rad_crashes_prevented.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        void* iface = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(planet) + 8u);
        void** vtbl = *reinterpret_cast<void***>(iface);
        if (!vtbl || !vtbl[1]) return;
        using IsValidFn = uint8_t(__fastcall*)(void*);
        if (reinterpret_cast<IsValidFn>(vtbl[1])(iface) == 0u) {
            return;
        }
        const int32_t count = *reinterpret_cast<const int32_t*>(
            reinterpret_cast<uintptr_t>(planet) + g_rad_count_off);
        const uint32_t* data = *reinterpret_cast<const uint32_t* const*>(
            reinterpret_cast<uintptr_t>(planet) + g_rad_data_off);
        if (count <= 0 || !data) {
            g_rad_crashes_prevented.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        if (g_rad_district_db_addr) {
            const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_rad_district_db_addr);
            if (!db) {
                g_rad_crashes_prevented.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            const uint32_t cap = *reinterpret_cast<const uint32_t*>(db + 0x20u);
            const uint8_t* arr = *reinterpret_cast<const uint8_t* const*>(db + 0x18u);
            if (!arr || cap == 0u) {
                g_rad_crashes_prevented.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            const int32_t check_n = (count > 256) ? 256 : count;
            for (int32_t i = 0; i < check_n; ++i) {
                const uint32_t id  = data[i];
                const uint32_t idx = id & 0x00FFFFFFu;
                if (idx >= cap) {
                    g_rad_crashes_prevented.fetch_add(1u, std::memory_order_relaxed);
                    return;
                }
                const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(
                    arr + (static_cast<size_t>(idx) * 16u) + 8u);
                if (!obj || *reinterpret_cast<const uint32_t*>(obj + 8u) != id) {
                    g_rad_crashes_prevented.fetch_add(1u, std::memory_order_relaxed);
                    return;
                }
            }
        }
    }
    g_orig_remove_all_districts(effect, scope);
}

bool InstallRemoveAllDistrictsGuard(uintptr_t host_base, const stellaris_sigs::ResolvedSigs& s) {
    if (!s.rva_remove_all_districts_fn || s.near_remove_all_districts_fn < 5u ||
        !s.rva_rad_get_target_fn || !s.rva_district_db_ptr ||
        !s.off_rad_flag || !s.off_rad_data || !s.off_rad_count) {
        return false;
    }
    g_rad_scope_get_planet = reinterpret_cast<ScopeGetPlanetFn>(host_base + s.rva_rad_get_target_fn);
    g_rad_district_db_addr = host_base + s.rva_district_db_ptr;
    g_rad_flag_off         = s.off_rad_flag;
    g_rad_data_off         = s.off_rad_data;
    g_rad_count_off        = s.off_rad_count;
    if (!eng::patch::InstallNear5Detour(
            "remove_all_districts_guard",
            host_base + s.rva_remove_all_districts_fn,
            s.near_remove_all_districts_fn,
            &DetourRemoveAllDistricts,
            &g_orig_remove_all_districts) || !g_orig_remove_all_districts) {
        return false;
    }
    return true;
}

void InitPlugin(HMODULE hMod, bool outside_loader_lock) {
    if (g_initialized) return;
    g_initialized = true;

    GetDllDirectory(hMod, g_dll_dir, sizeof(g_dll_dir));
    wchar_t wdir[4096]{};
    GetDllDirectoryW(hMod, wdir, sizeof(wdir) / sizeof(wdir[0]));

    wchar_t wini[4096]{};
    _snwprintf_s(wini, 4096, _TRUNCATE, L"%sstellaris_perf_accel.ini", wdir);
    eng::ini::IniDoc ini_doc;
    ini_doc.LoadFromFileW(wini);

    if (!ini_doc.GetBool("general", "enabled", true)) {
        return;
    }

    uintptr_t host_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    if (!host_base) return;

    char host_path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, host_path, MAX_PATH);
    const char* exe_name = strrchr(host_path, '\\');
    exe_name = exe_name ? (exe_name + 1) : host_path;
    if (_stricmp(exe_name, "stellaris.exe") != 0) {
        return;
    }

    eng::log::InitAsyncLogger();
    char log_path[MAX_PATH]{};
    _snprintf_s(log_path, sizeof(log_path), _TRUNCATE, "%sstellaris_perf_accel.log", g_dll_dir);
    DeleteFileA(log_path);
    g_log_ch = eng::log::RegisterChannel(log_path);

    eng::os::InitOsTune();
    auto pe_id = eng::compat::InitCompatShield(host_base, reinterpret_cast<uintptr_t>(hMod), "stellaris_perf_accel.dll");
    _snprintf_s(g_pe_summary, sizeof(g_pe_summary), _TRUNCATE,
                "stellaris.exe(img=0x%X, ts=0x%08X)", pe_id.size_of_image, pe_id.timestamp);

    char msg[2048];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[INIT] %s v%s | %s | mode=%s | %s",
                STELLARIS_PERF_PRODUCT_NAME, STELLARIS_PERF_VERSION_STR,
                g_pe_summary,
                outside_loader_lock ? "deferred_mt" : "dllmain_sync",
                eng::os::GetTopologyInfo().summary);
    LogLine(msg);

    bool crash_dump_armed = false;
    if (outside_loader_lock && ini_doc.GetBool("general", "crash_dump", true)) {
        wchar_t dump_dir[4096]{};
        _snwprintf_s(dump_dir, 4096, _TRUNCATE, L"%sdumps", wdir);
        eng::diag::CrashDumpConfig cd_cfg{};
        cd_cfg.dump_dir           = dump_dir;
        cd_cfg.file_prefix        = L"stellaris_perf_accel";
        cd_cfg.log_path           = log_path;
        cd_cfg.host_base          = host_base;
        cd_cfg.self_base          = reinterpret_cast<uintptr_t>(hMod);
        cd_cfg.plugin_label       = STELLARIS_PERF_VERSION_STR;
        cd_cfg.max_retained_dumps = 5u;
        cd_cfg.write_triage_txt   = true;
        crash_dump_armed = eng::diag::InstallCrashDumpHandler(cd_cfg);
    }

    const bool use_sig_disk_cache = ini_doc.GetBool("general", "sig_disk_cache", true);
    const uint8_t body_contract_mode = static_cast<uint8_t>(
        ini_doc.GetIntClamped("general", "body_contract_mode", 1, 0, 2));
    if (!stellaris_sigs::ResolveStellarisSigs(host_base, use_sig_disk_cache, wdir,
                                              stellaris_sigs::g_sigs, body_contract_mode, outside_loader_lock)) {
        LogLine("[ERR ] 0-RVA semantic resolution failed for stellaris.exe; plugin staying inactive.");
        eng::log::FlushAll();
        wchar_t health_path[4096]{};
        _snwprintf_s(health_path, 4096, _TRUNCATE, L"%shealth.json", wdir);
        eng::diag::HealthReport hr{};
        hr.game               = "stellaris";
        hr.plugin_version     = STELLARIS_PERF_VERSION_STR;
        hr.init_mode          = outside_loader_lock ? "deferred_mt" : "dllmain_sync";
        hr.host_pe_summary    = g_pe_summary;
        hr.pe_timestamp       = pe_id.timestamp;
        hr.pe_size_of_image   = pe_id.size_of_image;
        hr.parallel_sig_solve = outside_loader_lock;
        hr.foreign_modules    = eng::compat::GetDetectedForeignModsSummary();
        hr.ini_had_bom        = ini_doc.HadBom();
        hr.crash_dump_armed   = crash_dump_armed;
        hr.degraded_reason    = "sig_resolution_failed";
        eng::diag::WriteHealthReportJson(health_path, hr);
        return;
    }

    const auto& s = stellaris_sigs::g_sigs;
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[SIGS] Resolved in %.2fms (%s): daily=0x%X present=0x%X wait=0x%X trypop=0x%X addw=0x%X qpc_dead=%u mod=0x%X econ=0x%X moddef=0x%X rh192=0x%X trig=0x%X/0x%X/0x%X/0x%X zlib=0x%X/0x%X",
                s.solve_ms, s.from_disk_cache ? "disk_cache" : "cold_0rva",
                s.rva_daily_update, s.rva_swapchain_present,
                s.rva_task_wait, s.rva_worker_try_pop, s.rva_task_add_workers,
                s.dead_qpc_count,
                s.rva_modifier_get_value, s.rva_econ_mod_1e5, s.rva_moddef_read_member,
                s.rva_robin_hood_192_find,
                s.rva_trigger_eval_profiled, s.rva_and_trigger_eval,
                s.rva_or_trigger_eval, s.rva_nor_trigger_eval,
                s.rva_zlib_deflate, s.rva_zlib_inflate);
    LogLine(msg);
    if (s.body_contracts_checked > 0u) {
        if (s.body_contracts_slept > 0u) {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                        "[CONTRACT] Auto-sleep guard (mode=%u): %u/%u verified, %u safely sleeping [%s]",
                        static_cast<unsigned>(body_contract_mode),
                        s.body_contracts_checked - s.body_contracts_slept,
                        s.body_contracts_checked,
                        s.body_contracts_slept,
                        s.body_contract_slept_names);
        } else {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                        "[CONTRACT] Auto-sleep guard (mode=%u): %u/%u verified (0 slept)",
                        static_cast<unsigned>(body_contract_mode),
                        s.body_contracts_checked, s.body_contracts_checked);
        }
        LogLine(msg);
    }
    if (s.auto_wildcard_rescued > 0u) {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "[SIGS] auto_wildcard_rescued=%u", s.auto_wildcard_rescued);
        LogLine(msg);
    }
    if (s.override_loaded) {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "[OVERRIDE] stellaris_overrides.json active: syms=%u offs=%u disabled_subsystems=%u",
                    s.override_syms_applied, s.override_offs_applied, s.override_subsystems_disabled);
        LogLine(msg);
        const size_t n_ov = stellaris_sigs::GetOverrideAppliedLogCount();
        for (size_t oi = 0u; oi < n_ov; ++oi) {
            if (const char* line = stellaris_sigs::GetOverrideAppliedLogLine(oi)) {
                LogLine(line);
            }
        }
    }

    if (stellaris_sigs::IsSubsystemForceDisabled("all")) {
        LogLine("[OVERRIDE] Master kill-switch (\"all\") active; aborting all hook and patch installation.");
        eng::log::FlushAll();
        return;
    }

    auto sub_disabled = [](const char* a, const char* b = nullptr) noexcept -> bool {
        if (stellaris_sigs::IsSubsystemForceDisabled("all")) return true;
        return stellaris_sigs::IsSubsystemForceDisabled(a) ||
               (b && stellaris_sigs::IsSubsystemForceDisabled(b));
    };
    const bool dis_threadpool   = sub_disabled("threadpool");
    const bool dis_mt_parfor    = sub_disabled("mt_parfor");
    const bool dis_startup      = sub_disabled("startup", "loading");
    const bool dis_save         = sub_disabled("save", "saving");
    const bool dis_mp           = sub_disabled("mp", "mp_transfer");
    const bool dis_render       = sub_disabled("render", "frame_governor");
    const bool dis_sim_cache    = sub_disabled("sim_cache", "sim_accel");
    const bool dis_script_accel = sub_disabled("script_accel");
    const bool dis_modifier     = sub_disabled("modifier");
    const bool dis_lategame     = sub_disabled("lategame", "lategame_accel");
    const bool dis_deep         = sub_disabled("deep", "deep_accel");
    const bool dis_engine       = sub_disabled("engine", "engine_accel");
    const bool dis_sim_deep     = sub_disabled("sim_deep", "sim_deep_accel");
    const bool dis_io           = sub_disabled("io", "io_accel");
    const bool dis_main2322     = sub_disabled("main2322", "lategame_2322_main");
    const bool dis_worker2322   = sub_disabled("worker2322", "lategame_2322_worker");
    const bool dis_lgext        = sub_disabled("lategame_ext", "lategame_ext_accel");
    const bool dis_ultra        = sub_disabled("ultra", "ultra_accel");
    const bool dis_zlib         = sub_disabled("zlib", "compression");
    const bool dis_bench        = sub_disabled("bench");
    const bool dis_memory       = sub_disabled("memory", "mimalloc");
    const bool dis_crash_guard  = sub_disabled("crash_guard");

    const bool pin_hybrid = !dis_threadpool &&
                            ini_doc.GetBool("threadpool", "pin_hybrid_cores", true);
    if (pin_hybrid && eng::os::IsAsymmetricTopology()) {
        eng::os::SteerSimThreadToPerfCores(true);
    }
    if (!dis_threadpool &&
        ini_doc.GetBool("threadpool", "anti_bg_throttle", true) &&
        !eng::os::GetTopologyInfo().is_wine_proton) {
        eng::os::DisableBackgroundTimerThrottleAndBoostPriority();
    }

    bool slab_ok = false;
    const int slab_max_bytes_cfg = ini_doc.GetInt("memory", "mimalloc_small_only_max_bytes", 0);
    const size_t slab_max_bytes = (slab_max_bytes_cfg > 0) ? static_cast<size_t>(slab_max_bytes_cfg) : 0u;
    if (!dis_memory && ini_doc.GetBool("memory", "mimalloc_slab", false)) {
        if (engine_core::TryEnableLockMemoryPrivilege()) {
            mi_option_set(mi_option_allow_large_os_pages, 1);
        }
        slab_ok = eng::slab::InitSlabAllocatorAutoIat(
            host_base, "stellaris.exe", "stellaris", log_path, slab_max_bytes, false);
    }

    bool vfs_ok = false;
    bool seq_ok = false;
    bool ff_ok  = false;
    if (!dis_startup && ini_doc.GetBool("loading", "startup_vfs_cache", true)) {
        if (dis_bench || s.rva_daily_update == 0u || s.near_daily_update < 5u) {
            LogLine("[STARTUP] daily_update unavailable -> disabling startup_vfs_cache to prevent memory retention");
        } else {
            g_startup_vfs_cache = new ckit::vfs::PhysfsVfsCache();
            ckit::vfs::VfsPathPolicy pol{};
            char game_dir[MAX_PATH]{};
            strncpy_s(game_dir, sizeof(game_dir), host_path, _TRUNCATE);
            if (char* sl = strrchr(game_dir, '\\')) *(sl + 1) = '\0';
            pol.game_dir_lower     = game_dir;
            pol.workshop_marker    = "\\workshop\\content\\281990\\";
            pol.user_mod_marker    = "\\stellaris\\mod\\";
            pol.user_root_marker   = "\\stellaris\\";
            pol.allow_readonly_dds = true;
            g_startup_vfs_cache->Configure(pol);
            vfs_ok = ckit::vfs::InstallStartupFileAttrCacheIat(host_base, g_startup_vfs_cache, true);
            if (ini_doc.GetBool("loading", "startup_seq_read_hint", true)) {
                seq_ok = ckit::vfs::InstallStartupSeqReadHintIat(host_base, g_startup_vfs_cache, true);
            }
            if (ini_doc.GetBool("loading", "startup_findfirst_accel", true)) {
                ff_ok = ckit::vfs::InstallStartupFindFirstAccelIat(host_base, g_startup_vfs_cache, true);
            }
        }
    }

    ckit::jit::SetJitCodeAnchor(host_base);
    eng::patch::InitNearPool(host_base);
    eng::patch::BeginHookBatch();

    char host_exe_dir[MAX_PATH]{};
    strncpy_s(host_exe_dir, sizeof(host_exe_dir), host_path, _TRUNCATE);
    if (char* sl = strrchr(host_exe_dir, '\\')) *(sl + 1) = '\0';

    bool startup_ok = false;
    bool startup_owns_set_buffer = false;
    if (!dis_startup) {
        stellaris_startup::StartupAccelConfig st_cfg{};
        st_cfg.shader_disk_cache      = ini_doc.GetBool("loading", "shader_disk_cache", true);
        st_cfg.physfs_adaptive_buffer = ini_doc.GetBool("loading", "physfs_adaptive_buffer", true);
        st_cfg.physfs_freeze_config   = ini_doc.GetBool("loading", "physfs_freeze_config", false);
        st_cfg.physfs_neg_vfs_cache   = ini_doc.GetBool("loading", "physfs_neg_vfs_cache", true);
        st_cfg.asset_spinlock_backoff = ini_doc.GetBool("loading", "asset_spinlock_backoff", true);
        st_cfg.loading_pump_throttle  = ini_doc.GetBool("loading", "loading_pump_throttle", true);
        st_cfg.startup_prefetch       = ini_doc.GetBool("loading", "startup_prefetch", true);
        st_cfg.dll_dir_a              = g_dll_dir;
        st_cfg.dll_dir_w              = wdir;
        st_cfg.host_exe_dir_a         = host_exe_dir;
        st_cfg.log_path_a             = log_path;
        st_cfg.pe_timestamp           = s.pe_timestamp;
        st_cfg.pe_size_of_image       = s.pe_size_of_image;
        st_cfg.vfs_cache              = g_startup_vfs_cache;
        startup_ok = stellaris_startup::InitStartupAccel(host_base, st_cfg);
        startup_owns_set_buffer = startup_ok && st_cfg.physfs_adaptive_buffer &&
                                  s.rva_physfs_set_buffer != 0u && s.rva_physfs_file_length != 0u;
    }

    bool save_ok = false;
    if (!dis_save) {
        stellaris_save::SaveAccelConfig save_cfg{};
        save_cfg.async_save_spool     = ini_doc.GetBool("saving", "async_save_spool", true);
        save_cfg.skip_set_buffer_hook = startup_owns_set_buffer;
        save_cfg.is_mp_active_fn      = &stellaris_mp::IsMpTransferRecentlyActive;
        save_ok = stellaris_save::InitSaveAccel(host_base, save_cfg);
    }

    bool mp_ok = false;
    if (!dis_mp) {
        stellaris_mp::MpAccelConfig mp_cfg{};
        mp_cfg.enabled         = ini_doc.GetBool("mp_transfer", "enabled", true);
        mp_cfg.steam_chunk_kb  = static_cast<uint32_t>(ini_doc.GetInt("mp_transfer", "steam_chunk_kb", 64));
        mp_cfg.nakama_chunk_kb = static_cast<uint32_t>(ini_doc.GetInt("mp_transfer", "nakama_chunk_kb", 64));
        mp_cfg.steam_window    = static_cast<uint32_t>(ini_doc.GetInt("mp_transfer", "steam_window", 10));
        mp_cfg.nakama_window   = static_cast<uint32_t>(ini_doc.GetInt("mp_transfer", "nakama_window", 24));
        mp_cfg.timeout_sec     = static_cast<double>(ini_doc.GetInt("mp_transfer", "timeout_sec", 3));
        mp_cfg.log_channel     = g_log_ch;
        mp_ok = stellaris_mp::InitMpAccel(host_base, mp_cfg);
    }
    (void)mp_ok;

    bool tp_ok = false;
    if (!dis_threadpool) {
        stellaris_tp::ThreadPoolConfig tp_cfg{};
        tp_cfg.task_wait_backoff   = ini_doc.GetBool("threadpool", "task_wait_backoff", true);
        tp_cfg.worker_scout_yield  = ini_doc.GetBool("threadpool", "worker_scout_yield", true);
        tp_cfg.worker_wake_gate    = ini_doc.GetBool("threadpool", "worker_wake_gate", true);
        tp_cfg.worker_spin_hold_us = static_cast<uint32_t>(ini_doc.GetInt("threadpool", "worker_spin_hold_us", 120));
        tp_cfg.normal_worker_cap   = static_cast<int32_t>(ini_doc.GetInt("threadpool", "normal_worker_cap", 0));
        tp_cfg.low_worker_cap      = static_cast<int32_t>(ini_doc.GetInt("threadpool", "low_worker_cap", 0));
        tp_cfg.pin_hybrid_cores    = pin_hybrid;
        tp_cfg.parfor_grain_refine = !dis_mt_parfor &&
                                     ini_doc.GetBool("threadpool", "parfor_grain_refine", true);
        tp_ok = stellaris_tp::InitThreadPoolAccel(host_base, tp_cfg, g_log_ch);
    }

    bool fg_ok = false;
    if (!dis_render) {
        stellaris_frame::FrameGovConfig fg_cfg{};
        fg_cfg.fg_speed5_decouple           = ini_doc.GetBool("frame_governor", "fg_speed5_decouple", true);
        fg_cfg.fg_invasive_scene_skip       = false;
        fg_cfg.fg_speed5_render_ms          = static_cast<double>(ini_doc.GetInt("frame_governor", "fg_speed5_render_ms", 16));
        fg_cfg.fg_speed5_lategame_render_ms = static_cast<double>(ini_doc.GetInt("frame_governor", "fg_speed5_lategame_render_ms", 16));
        fg_cfg.fg_speed5_midtick_render_ms  = static_cast<double>(ini_doc.GetInt("frame_governor", "fg_speed5_midtick_render_ms", 50));
        fg_cfg.fg_input_grace_ms            = static_cast<double>(ini_doc.GetInt("frame_governor", "fg_input_grace_ms", 300));
        fg_cfg.bg_render_interval_ms        = static_cast<double>(ini_doc.GetInt("frame_governor", "bg_render_interval_ms", 350));
        fg_cfg.startup_skip_vsync             = ini_doc.GetBool("frame_governor", "startup_skip_vsync", true);
        fg_cfg.enable_fastfwd_render_throttle = ini_doc.GetBool("frame_governor", "fastfwd_render_throttle", true);
        fg_cfg.menu_fps_cap                   = static_cast<uint32_t>(ini_doc.GetInt("frame_governor", "menu_fps_cap", 60));
        fg_ok = stellaris_frame::InitFrameGovernor(host_base, fg_cfg);
    }

    stellaris_sim::SimAccelConfig sim_cfg{};
    sim_cfg.qpc_dead_store_bypass  = ini_doc.GetBool("sim_accel", "qpc_dead_store_bypass", true);
    sim_cfg.modifier_getvalue_simd = !dis_modifier && ini_doc.GetBool("sim_accel", "modifier_getvalue_simd", true);
    sim_cfg.jzmc_modifier_shadow   = !dis_modifier && ini_doc.GetBool("sim_accel", "jzmc_modifier_shadow", true);
    sim_cfg.econ_mod_1e5_simd      = !dis_modifier && ini_doc.GetBool("sim_accel", "econ_mod_1e5_simd", true);
    sim_cfg.econ_mod_twin_simd     = !dis_modifier && ini_doc.GetBool("sim_accel", "econ_mod_twin_simd", true);
    sim_cfg.moddef_lookup_index    = !dis_modifier && ini_doc.GetBool("sim_accel", "moddef_lookup_index", true);
    sim_cfg.register_moddef_index  = !dis_modifier && ini_doc.GetBool("sim_accel", "register_moddef_index", true);
    sim_cfg.robin_hood_192_accel   = ini_doc.GetBool("sim_accel", "robin_hood_192_accel", true);
    sim_cfg.trigger_jit_accel      = !dis_script_accel && ini_doc.GetBool("sim_accel", "trigger_jit_accel", true);
    sim_cfg.mtth_sfold_accel       = !dis_script_accel && ini_doc.GetBool("sim_accel", "mtth_sfold_accel", true);
    sim_cfg.kswi_flag_sse2         = !dis_script_accel && ini_doc.GetBool("sim_accel", "kswi_flag_sse2", true);
    sim_cfg.atomic_zero_skip       = ini_doc.GetBool("sim_accel", "atomic_zero_skip", true);
    sim_cfg.clog_fast_newline      = ini_doc.GetBool("sim_accel", "clog_fast_newline", true);
    sim_cfg.reader_var_index       = !dis_script_accel && ini_doc.GetBool("sim_accel", "reader_var_index", true);
    sim_cfg.deferred_ref_index     = ini_doc.GetBool("sim_accel", "deferred_ref_index", true);
    sim_cfg.startup_name_indexes   = !dis_startup && ini_doc.GetBool("sim_accel", "startup_name_indexes", true);
    sim_cfg.ptr_array_remove_sse2  = ini_doc.GetBool("sim_accel", "ptr_array_remove_sse2", true);
    sim_cfg.hyperlane_sssp_accel   = ini_doc.GetBool("sim_accel", "hyperlane_sssp_accel", true);
    sim_cfg.loc_dup_index          = !dis_startup && ini_doc.GetBool("sim_accel", "loc_dup_index", true);
    sim_cfg.parfor_wait_backoff    = !dis_mt_parfor && ini_doc.GetBool("sim_accel", "parfor_wait_backoff", true);
    sim_cfg.fast_isqrt64_accel     = ini_doc.GetBool("sim_accel", "fast_isqrt64_accel", true);
    sim_cfg.mapicon_prune_o_n      = ini_doc.GetBool("sim_accel", "mapicon_prune_o_n", true);
    sim_cfg.varval_uaf_guard       = !dis_crash_guard && (ini_doc.HasKey("general", "varval_uaf_guard")
                                        ? ini_doc.GetBool("general", "varval_uaf_guard", true)
                                        : ini_doc.GetBool("sim_accel", "varval_uaf_guard", true));
    sim_cfg.log_channel            = g_log_ch;
    if (!dis_sim_cache && ini_doc.GetBool("sim_accel", "iat_dblclick_cache", true)) {
        (void)eng::os::InstallGetDoubleClickTimeIatCache(host_base, s.iat_get_dblclick);
    }
    stellaris_lategame::LateGameAccelConfig lg_cfg{};
    lg_cfg.fleet_cache_zero_copy   = ini_doc.GetBool("lategame_accel", "fleet_cache_zero_copy", true);
    lg_cfg.moddef_mesi_guard       = !dis_modifier && ini_doc.GetBool("lategame_accel", "moddef_mesi_guard", true);
    lg_cfg.cmod_fast_merge         = !dis_modifier && ini_doc.GetBool("lategame_accel", "cmod_fast_merge", true);
    lg_cfg.tech_dag_memo           = ini_doc.GetBool("lategame_accel", "tech_dag_memo", true);
    lg_cfg.sys_access_owner_memo   = ini_doc.GetBool("lategame_accel", "sys_access_owner_memo", true);
    lg_cfg.can_see_fleet_uncloaked = ini_doc.GetBool("lategame_accel", "can_see_fleet_uncloaked", true);
    lg_cfg.fleet_combat_aabb       = ini_doc.GetBool("lategame_accel", "fleet_combat_aabb", true);
    lg_cfg.smooth_rot_fast_div     = ini_doc.GetBool("lategame_accel", "smooth_rot_fast_div", true);
    lg_cfg.dirty_hashset_fast      = ini_doc.GetBool("lategame_accel", "dirty_hashset_fast", true);
    lg_cfg.ship_alive_and_swap     = ini_doc.GetBool("lategame_accel", "ship_alive_and_swap", true);
    lg_cfg.country_rel_spec_idx    = ini_doc.GetBool("lategame_accel", "country_rel_spec_idx", true);
    lg_cfg.shipsize_mod_simd       = !dis_modifier && ini_doc.GetBool("lategame_accel", "shipsize_mod_simd", true);
    lg_cfg.cloak_shared_invert     = ini_doc.GetBool("lategame_accel", "cloak_shared_invert", true);
    lg_cfg.aura_check_fast_hash    = ini_doc.GetBool("lategame_accel", "aura_check_fast_hash", true);
    lg_cfg.strike_craft_full_simd  = ini_doc.GetBool("lategame_accel", "strike_craft_full_simd", true);
    lg_cfg.sys_fleet_summary_opt   = ini_doc.GetBool("lategame_accel", "sys_fleet_summary_opt", true);

    if (!dis_lategame && lg_cfg.strike_craft_full_simd && s.rva_mod_def_db_ptr && s.rva_strike_craft_launch &&
        s.rva_combat_regen_def && s.rva_econ_mod_twin && s.near_econ_mod_twin >= 5u) {
        sim_cfg.econ_mod_twin_simd = false;
    }

    const bool sim_ok  = !dis_sim_cache && stellaris_sim::InitSimAccel(host_base, sim_cfg);
    const bool lg_ok   = !dis_lategame && stellaris_lategame::InitLateGameAccel(host_base, lg_cfg);

    stellaris_main2322::Main2322Config m23_cfg{};
    m23_cfg.effbtn_visual_gate     = ini_doc.GetBool("lategame_2322_accel", "effbtn_visual_gate", true);
    m23_cfg.guipos_serial_fast     = !dis_mt_parfor && ini_doc.GetBool("lategame_2322_accel", "guipos_serial_fast", true);
    m23_cfg.gui_render_devirt      = !dis_render && ini_doc.GetBool("lategame_2322_accel", "gui_render_devirt", true);
    m23_cfg.aura_scratch_and_full  = ini_doc.GetBool("lategame_2322_accel", "aura_scratch_and_full", true);
    m23_cfg.graph_pos_hash_index   = ini_doc.GetBool("lategame_2322_accel", "graph_pos_hash_index", true);
    m23_cfg.entities_in_scenes_opt = ini_doc.GetBool("lategame_2322_accel", "entities_in_scenes_opt", true);
    m23_cfg.fleet_combat_m8_opt    = ini_doc.GetBool("lategame_2322_accel", "fleet_combat_m8_opt", true);
    m23_cfg.mapicon_worker_hoist   = ini_doc.GetBool("lategame_2322_accel", "mapicon_worker_hoist", true);
    m23_cfg.eigen_bloat_cleanup    = ini_doc.GetBool("lategame_2322_accel", "eigen_bloat_cleanup", false);

    stellaris_worker2322::Worker2322Config w23_cfg{};
    w23_cfg.opinion_bilinear_opt   = ini_doc.GetBool("lategame_2322_accel", "opinion_bilinear_opt", true);
    w23_cfg.casus_belli_outer_opt  = ini_doc.GetBool("lategame_2322_accel", "casus_belli_outer_opt", true);
    w23_cfg.decision_owner_memo    = ini_doc.GetBool("lategame_2322_accel", "decision_owner_memo", true);
    w23_cfg.vis_fleets_csr_index   = ini_doc.GetBool("lategame_2322_accel", "vis_fleets_csr_index", true);
    w23_cfg.scope_link_fast_path   = !dis_script_accel && ini_doc.GetBool("lategame_2322_accel", "scope_link_fast_path", true);
    w23_cfg.ship_movement_fast     = ini_doc.GetBool("lategame_2322_accel", "ship_movement_fast", true);
    w23_cfg.known_obj_bitset       = ini_doc.GetBool("lategame_2322_accel", "known_obj_bitset", true);
    w23_cfg.collect_known_rel_fast = ini_doc.GetBool("lategame_2322_accel", "collect_known_rel_fast", true);
    w23_cfg.ship_regen_fused_simd  = ini_doc.GetBool("lategame_2322_accel", "ship_regen_fused_simd", true);
    w23_cfg.spy_network_fast       = ini_doc.GetBool("lategame_2322_accel", "spy_network_fast", true);
    w23_cfg.has_starbase_epoch     = ini_doc.GetBool("lategame_2322_accel", "has_starbase_epoch", true);
    w23_cfg.cloak_det_lookup_fast   = ini_doc.GetBool("lategame_2322_accel", "cloak_det_lookup_fast", true);
    w23_cfg.decision_is_allowed_opt = ini_doc.GetBool("lategame_2322_accel", "decision_is_allowed_opt", true);
    w23_cfg.modnode_read_first_lock = !dis_modifier && ini_doc.GetBool("lategame_2322_accel", "modnode_read_first_lock", false);

    stellaris_deep::DeepAccelConfig dp_cfg{};
    dp_cfg.ship_design_turbo        = ini_doc.GetBool("deep_accel", "ship_design_turbo", true);
    dp_cfg.sensor_visibility_turbo  = ini_doc.GetBool("deep_accel", "sensor_visibility_turbo", true);
    dp_cfg.econ_triggered_mod_simd  = !dis_modifier && ini_doc.GetBool("deep_accel", "econ_triggered_mod_simd", true);
    dp_cfg.ship_wep_hangar_fast     = ini_doc.GetBool("deep_accel", "ship_wep_hangar_fast", true);
    dp_cfg.aura_sources_dedup_o1    = ini_doc.GetBool("deep_accel", "aura_sources_dedup_o1", true);
    dp_cfg.cmod_copy_scaled_fast    = !dis_modifier && ini_doc.GetBool("deep_accel", "cmod_copy_scaled_fast", true);
    dp_cfg.opinion_worker_cache     = ini_doc.GetBool("deep_accel", "opinion_worker_cache", true);
    dp_cfg.casus_belli_fast         = ini_doc.GetBool("deep_accel", "casus_belli_fast", true);
    dp_cfg.murmur3_dirty_hash_fast  = ini_doc.GetBool("deep_accel", "murmur3_dirty_hash_fast", true);
    dp_cfg.sin_taylor_fast          = ini_doc.GetBool("deep_accel", "sin_taylor_fast", true);
    dp_cfg.fleet_combat_main_fast   = ini_doc.GetBool("deep_accel", "fleet_combat_main_fast", true);
    dp_cfg.ship_movement_commit     = ini_doc.GetBool("deep_accel", "ship_movement_commit", true);
    dp_cfg.apply_mov_flag_reorder   = ini_doc.GetBool("deep_accel", "apply_mov_flag_reorder", true);
    dp_cfg.decision_prereq_memo     = ini_doc.GetBool("deep_accel", "decision_prereq_memo", false);
    dp_cfg.orbit_target_valid_fast  = ini_doc.GetBool("deep_accel", "orbit_target_valid_fast", true);
    dp_cfg.arr2d_and_vis_quad_fast  = ini_doc.GetBool("deep_accel", "arr2d_and_vis_quad_fast", true);
    dp_cfg.tok_get_or_create_cache  = ini_doc.GetBool("deep_accel", "tok_get_or_create_cache", true);
    dp_cfg.opinion_main_scoped      = ini_doc.GetBool("deep_accel", "opinion_main_scoped", true);
    dp_cfg.loop2_ship_prefetch      = ini_doc.GetBool("deep_accel", "loop2_ship_prefetch", true);
    dp_cfg.experimental_ship_planet = ini_doc.GetBool("deep_accel", "experimental_ship_planet", false);

    if (!dis_main2322 && m23_cfg.aura_scratch_and_full && s.rva_collect_aura_sources_fn && s.near_collect_aura_sources_fn >= 5u) {
        dp_cfg.aura_sources_dedup_o1 = false;
    }
    if (!dis_worker2322 && w23_cfg.ship_movement_fast && s.rva_ship_mov_par_fn && s.near_ship_mov_par_fn >= 5u) {
        dp_cfg.skip_ship_mov_early_patch = true;
    }
    const bool dp_ok   = !dis_deep && stellaris_deep::InitDeepAccel(host_base, dp_cfg);

    stellaris_engine::EngineAccelConfig eng_cfg{};
    eng_cfg.fleet_combat_cache_opt  = ini_doc.GetBool("engine_accel", "fleet_combat_cache_opt", true);
    eng_cfg.check_mod_val_fuse      = !dis_script_accel && !dis_modifier && ini_doc.GetBool("engine_accel", "check_mod_val_fuse", true);
    eng_cfg.scope_switch_err_dedup  = !dis_script_accel && ini_doc.GetBool("engine_accel", "scope_switch_err_dedup", true);
    eng_cfg.mod_children_devirt     = !dis_modifier && ini_doc.GetBool("engine_accel", "mod_children_devirt", true);
    eng_cfg.sensor_bfs_dials        = ini_doc.GetBool("engine_accel", "sensor_bfs_dials", true);
    eng_cfg.tech_can_research_opt   = ini_doc.GetBool("engine_accel", "tech_can_research_opt", true);
    eng_cfg.econ_twin_simd_patch    = !dis_modifier && ini_doc.GetBool("engine_accel", "econ_twin_simd_patch", true);
    eng_cfg.econ_red_zero_skip      = ini_doc.GetBool("engine_accel", "econ_red_zero_skip", true);
    eng_cfg.memfile_write_fast      = ini_doc.GetBool("engine_accel", "memfile_write_fast", true);
    eng_cfg.fixed_math_fast         = ini_doc.GetBool("engine_accel", "fixed_math_fast", true);
    eng_cfg.event_scope_isvalid_lut = !dis_script_accel && ini_doc.GetBool("engine_accel", "event_scope_isvalid_lut", true);
    eng_cfg.event_scope_copy_fast   = !dis_script_accel && ini_doc.GetBool("engine_accel", "event_scope_copy_fast", true);
    eng_cfg.staging_mov_reset_opt   = ini_doc.GetBool("engine_accel", "staging_mov_reset_opt", false);
    eng_cfg.sensor_rules_tls_cache  = !dis_mt_parfor && ini_doc.GetBool("engine_accel", "sensor_rules_tls_cache", true);
    eng_cfg.econ_scaled_pop_sum     = !dis_modifier && ini_doc.GetBool("engine_accel", "econ_scaled_pop_sum", true);
    eng_cfg.strip_cr_fast           = ini_doc.GetBool("engine_accel", "strip_cr_fast", true);
    eng_cfg.enable_error_log_dedup  = ini_doc.GetBool("engine_accel", "error_log_dedup", true);
    const bool eng_ok = !dis_engine && stellaris_engine::InitEngineAccel(host_base, eng_cfg);

    stellaris_sim_deep::SimDeepAccelConfig sd_cfg{};
    sd_cfg.modnode_inval_opt     = !dis_modifier && ini_doc.GetBool("sim_deep_accel", "modnode_inval_opt", false);
    sd_cfg.varval_bitset_fast    = !dis_script_accel && ini_doc.GetBool("sim_deep_accel", "varval_bitset_fast", true);
    sd_cfg.event_scope_lifecycle = !dis_script_accel && ini_doc.GetBool("sim_deep_accel", "event_scope_lifecycle", true);
    sd_cfg.galaxy_dist_cache     = ini_doc.GetBool("sim_deep_accel", "galaxy_dist_cache", false);
    sd_cfg.hyperlane_cost_div    = ini_doc.GetBool("sim_deep_accel", "hyperlane_cost_div", true);
    sd_cfg.pop_scale_div         = ini_doc.GetBool("sim_deep_accel", "pop_scale_div", true);
    sd_cfg.combat_hab_mod_simd   = !dis_modifier && ini_doc.GetBool("sim_deep_accel", "combat_hab_mod_simd", true);
    sd_cfg.event_scope_getowner  = !dis_script_accel && ini_doc.GetBool("sim_deep_accel", "event_scope_getowner", true);
    sd_cfg.arr2e_clear_fast      = ini_doc.GetBool("sim_deep_accel", "arr2e_clear_fast", false);
    sd_cfg.loc_db_hash_sidecar   = ini_doc.GetBool("sim_deep_accel", "loc_db_hash_sidecar", true);
    sd_cfg.gui_find_child_fast   = ini_doc.GetBool("sim_deep_accel", "gui_find_child_fast", true);
    sd_cfg.gui_batch_delete_opt  = ini_doc.GetBool("sim_deep_accel", "gui_batch_delete_opt", true);
    sd_cfg.timer_dtor_o1_index   = ini_doc.GetBool("sim_deep_accel", "timer_dtor_o1_index", false);
    const bool sd_ok = !dis_sim_deep && stellaris_sim_deep::InitSimDeepAccel(host_base, sd_cfg);
    if (sd_ok && sd_cfg.modnode_inval_opt && s.rva_modnode_add_dep_fn && s.near_modnode_add_dep_fn >= 5u &&
        s.rva_modsys_dirty_ins_fn && s.rva_modnode_inval_dep_fn && s.near_modnode_inval_dep_fn >= 5u &&
        s.rva_modmgr_ptr && s.rva_modnode_mark_rec_fn &&
        stellaris_sim_deep::GetSimDeepAccelStats().d1_modnode_hooks >= 2u) {
        w23_cfg.modnode_read_first_lock = false;
    }

    bool io_ok = false;
    if (!dis_io) {
        stellaris_io::IoAccelConfig io_cfg{};
        io_cfg.lexer_fast_ram    = ini_doc.GetBool("io_accel", "lexer_fast_ram", true);
        io_cfg.toktable_hash     = ini_doc.GetBool("io_accel", "toktable_hash", true);
        io_cfg.writer_fast_fmt   = ini_doc.GetBool("io_accel", "writer_fast_fmt", true);
        io_cfg.reader_fast_parse = ini_doc.GetBool("io_accel", "reader_fast_parse", true);
        io_cfg.writer_ext_fuse   = ini_doc.GetBool("io_accel", "writer_ext_fuse", true);
        io_cfg.reader_ext_parse  = ini_doc.GetBool("io_accel", "reader_ext_parse", true);
        io_cfg.binary_array_io   = ini_doc.GetBool("io_accel", "binary_array_io", true);
        io_cfg.save_indent_cap   = static_cast<int32_t>(ini_doc.GetInt("io_accel", "save_indent_cap", 8));
        io_ok = stellaris_io::InitIoAccel(host_base, io_cfg);
    }

    const bool m23_ok = !dis_main2322 && stellaris_main2322::InitMain2322Accel(host_base, m23_cfg);
    const bool w23_ok = !dis_worker2322 && stellaris_worker2322::InitWorker2322Accel(host_base, w23_cfg);

    if (!dis_lgext) {
        stellaris_lgext::LateGameExtConfig lgext_cfg{};
        lgext_cfg.enable_pop_group_count   = ini_doc.GetBool("lategame_ext_accel", "pop_group_count", true);
        lgext_cfg.enable_tech_and_mod_trig = !dis_script_accel && ini_doc.GetBool("lategame_ext_accel", "tech_and_mod_trig", true);
        lgext_cfg.enable_gamerules_cache   = ini_doc.GetBool("lategame_ext_accel", "gamerules_cache", true);
        lgext_cfg.enable_prereqs_and_civic = ini_doc.GetBool("lategame_ext_accel", "prereqs_and_civic", false);
        lgext_cfg.enable_trait_sse2        = ini_doc.GetBool("lategame_ext_accel", "trait_sse2", true);
        lgext_cfg.enable_path_and_hostile  = ini_doc.GetBool("lategame_ext_accel", "path_and_hostile", true);
        lgext_cfg.enable_main_micro_opts   = ini_doc.GetBool("lategame_ext_accel", "main_micro_opts", true);
        lgext_cfg.enable_army_and_pop_mod  = !dis_modifier && ini_doc.GetBool("lategame_ext_accel", "army_and_pop_mod", true);
        stellaris_lgext::InstallLateGameExtAccel(host_base, lgext_cfg);
    }

    if (!dis_ultra) {
        stellaris_ultra::UltraAccelConfig ultra_cfg{};
        ultra_cfg.enable_n4b_opmod_val         = ini_doc.GetBool("ultra_accel", "n4b_opmod_val", true);
        ultra_cfg.enable_n5_fleet_order_prog   = ini_doc.GetBool("ultra_accel", "n5_fleet_order_prog", true);
        ultra_cfg.enable_n6_pooled_mod_cache   = !dis_modifier && ini_doc.GetBool("ultra_accel", "n6_pooled_mod_cache", true);
        ultra_cfg.enable_n9_diplo_acc          = ini_doc.GetBool("ultra_accel", "n9_diplo_acc", false);
        ultra_cfg.enable_n10_dag_and_fleet_mov = ini_doc.GetBool("ultra_accel", "n10_dag_and_fleet_mov", true);
        ultra_cfg.enable_n11_cb_and_devirt     = ini_doc.GetBool("ultra_accel", "n11_cb_and_devirt", true);
        ultra_cfg.enable_n12b_stargraph_astar  = ini_doc.GetBool("ultra_accel", "n12b_stargraph_astar", false);
        ultra_cfg.enable_n14_ethic_and_ship    = ini_doc.GetBool("ultra_accel", "n14_ethic_and_ship", true);
        ultra_cfg.enable_n15_hab_and_species   = ini_doc.GetBool("ultra_accel", "n15_hab_and_species", true);
        ultra_cfg.enable_n16_micro_batch       = ini_doc.GetBool("ultra_accel", "n16_micro_batch", true);
        ultra_cfg.enable_u9_mod_recalc_cache   = !dis_modifier && ini_doc.GetBool("ultra_accel", "u9_mod_recalc_cache", true);
        ultra_cfg.enable_u10_popgroup_suite    = ini_doc.GetBool("ultra_accel", "u10_popgroup_suite", true);
        ultra_cfg.enable_u11_shared_leaves     = ini_doc.GetBool("ultra_accel", "u11_shared_leaves", false);
        ultra_cfg.enable_t123_stargraph_nav    = ini_doc.GetBool("ultra_accel", "t123_stargraph_nav", false);
        ultra_cfg.enable_c2_res_is_visible     = ini_doc.GetBool("ultra_accel", "c2_res_is_visible", false);
        ultra_cfg.enable_c5_devirt_expand      = ini_doc.GetBool("ultra_accel", "c5_devirt_expand", false);
        ultra_cfg.enable_c7_econ_tbl_simd      = ini_doc.GetBool("ultra_accel", "c7_econ_tbl_simd", true);
        ultra_cfg.enable_c8_surveyed_sys_cache = ini_doc.GetBool("ultra_accel", "c8_surveyed_sys_cache", true);
        ultra_cfg.enable_c9_micro_suite        = ini_doc.GetBool("ultra_accel", "c9_micro_suite", true);
        ultra_cfg.enable_endgame_deep_ultra    = ini_doc.GetBool("ultra_accel", "endgame_deep_ultra", true);
        stellaris_ultra::InitUltraAccel(host_base, ultra_cfg);
    }

    uint32_t zng_hooks = 0u;
    if (!dis_zlib && ini_doc.GetBool("compression", "zlib_ng_bridge", true)) {
        ckit::zng::ZlibTargetAddresses za{};
        if (s.rva_zlib_deflate_init2) za.deflate_init2 = host_base + s.rva_zlib_deflate_init2;
        if (s.rva_zlib_deflate)       za.deflate       = host_base + s.rva_zlib_deflate;
        if (s.rva_zlib_deflate_end)   za.deflate_end   = host_base + s.rva_zlib_deflate_end;
        if (s.rva_zlib_deflate_reset) za.deflate_reset = host_base + s.rva_zlib_deflate_reset;
        if (s.rva_zlib_inflate_init2) za.inflate_init2 = host_base + s.rva_zlib_inflate_init2;
        if (s.rva_zlib_inflate_init)  za.inflate_init  = host_base + s.rva_zlib_inflate_init;
        if (s.rva_zlib_inflate)       za.inflate       = host_base + s.rva_zlib_inflate;
        if (s.rva_zlib_inflate_end)   za.inflate_end   = host_base + s.rva_zlib_inflate_end;
        if (s.rva_zlib_inflate_reset) za.inflate_reset = host_base + s.rva_zlib_inflate_reset;
        if (s.rva_zlib_crc32_little)  za.crc32         = host_base + s.rva_zlib_crc32_little;
        ckit::zng::ZlibBridgeConfig zcfg{};
        zcfg.deflate_level_cap     = static_cast<int32_t>(ini_doc.GetInt("compression", "deflate_level_cap", 0));
        zcfg.require_inflate_reset = true;
        zng_hooks = ckit::zng::InstallZlibNgBridgeHooks(za, zcfg);
    }

    bool bench_ok = false;
    if (!dis_bench) {
        stellaris_bench::BenchConfig b_cfg{};
        b_cfg.log_bench          = ini_doc.GetBool("general", "log_bench", true);
        b_cfg.merkle_oos_locator = ini_doc.GetBool("general", "merkle_oos_locator", false);
        b_cfg.auto_exit_days     = static_cast<uint32_t>(ini_doc.GetInt("general", "auto_exit_days", 0));
        b_cfg.dll_dir        = g_dll_dir;
        b_cfg.on_first_tick  = &ReclaimStartupVfsOnFirstTick;
        bench_ok = stellaris_bench::InitDailyBench(host_base, b_cfg, stellaris_frame::NowMs());
    }

    bool rad_guard_ok = false;
    if (!dis_crash_guard && ini_doc.GetBool("general", "crash_guard_remove_districts", true)) {
        rad_guard_ok = InstallRemoveAllDistrictsGuard(host_base, s);
    }

    eng::patch::EndHookBatch();
    eng::patch::SealNearPool();

    if (ini_doc.HadBom()) {
        LogLine("[INI ] Stripped UTF-8/UTF-16 BOM from stellaris_perf_accel.ini automatically.");
    }
    {
        char unk_keys[320]{};
        if (const size_t unk_n = ini_doc.FormatUnknownKeys(unk_keys, sizeof(unk_keys)); unk_n > 0u) {
            char umsg[420]{};
            _snprintf_s(umsg, sizeof(umsg), _TRUNCATE,
                        "[WARN] [INI] %zu unrecognized key(s) in stellaris_perf_accel.ini: %s",
                        unk_n, unk_keys);
            LogLine(umsg);
        }
    }

    const size_t n_conflicts = eng::patch::GetHookConflictCount();
    for (size_t ci = 0; ci < n_conflicts; ++ci) {
        eng::patch::HookConflict cf{};
        if (eng::patch::GetHookConflict(ci, &cf)) {
            char cmsg[320]{};
            _snprintf_s(cmsg, sizeof(cmsg), _TRUNCATE,
                        "[WARN] [HOOK-GUARD] Skipped overlapping hook '%s' (RVA 0x%llX, len %zu): overlaps active '%s' (RVA 0x%llX, len %zu)",
                        cf.rejected_name ? cf.rejected_name : "<unnamed>",
                        static_cast<unsigned long long>(cf.rejected_addr >= host_base ? (cf.rejected_addr - host_base) : cf.rejected_addr),
                        cf.rejected_len,
                        cf.existing_name ? cf.existing_name : "<unnamed>",
                        static_cast<unsigned long long>(cf.existing_addr >= host_base ? (cf.existing_addr - host_base) : cf.existing_addr),
                        cf.existing_len);
            LogLine(cmsg);
        }
    }

    const auto hst = eng::patch::GetHookStats();
    const auto sst = stellaris_startup::GetStartupAccelStats();
    const auto simst = stellaris_sim::GetSimAccelStats();
    const auto lgst  = stellaris_lategame::GetLateGameAccelStats();
    const auto dpst  = stellaris_deep::GetDeepAccelStats();
    const auto engst = stellaris_engine::GetEngineAccelStats();
    const auto sdst  = stellaris_sim_deep::GetSimDeepAccelStats();
    const auto iost  = stellaris_io::GetIoAccelStats();
    const auto tpst  = stellaris_tp::GetThreadPoolStats();
    const auto fgst  = stellaris_frame::GetFrameGovStats();
    const auto m23st   = stellaris_main2322::GetMain2322Stats();
    const auto w23st   = stellaris_worker2322::GetWorker2322Stats();
    const auto lgextst = stellaris_lgext::GetLateGameExtStats();
    const auto ultrast = stellaris_ultra::GetUltraAccelStats();
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[READY] %s v%s active: mimalloc=%d vfs=%d seq=%d ff=%d startup=%d(shd=%d pfs=%d neg=%d/%d spin=%d pump=%d pref=%d/%d) save=%d zng=%u tp=%d(wg=%d/%d gr=%u) fg=%d(dc=%u ff=%d) sim=%d(qpc=%u mod=%d jzmc=%u econ=%d/%d mdef=%d/%d rh192=%d trig=%u mtth=%d/%d kswi=%d atom=%u clog=%d rvar=%d dref=%d sidx=%d/%u/%d prem=%d hl=%d loc=%u pf=%u sqrt=%u) lg=%d(fc=%u mesi=%u cm=%u tech=%d sa=%d csf=%d aabb=%d rot=%d dhs=%d lf=%u rel=%d ss=%d clk=%d aura=%d sc=%d sfs=%u/%d) dp=%d(sd=%u sv=%u ec=%u wh=%d au=%d cp=%d op=%d/%u cb=%u mh=%u sn=%d fc=%u sm=%u am=%d dpr=%d ob=%u qd=%u tk=%d l2=%d) eng=%d(fc=%u cmv=%d err=%d/%d/%u mch=%u bfs=%d tch=%d tw=%u red=%u mfw=%d fxm=%u iv=%u sc=%d rst=%u sr=%u ep=%u cr=%d) sd=%d(mn=%u vv=%u sl=%u gd=%u hl=%d ps=%u ch=%u go=%u a2=%d loc=%d gui=%d gd5=%d tm6=%d) io=%d(lex=%d tt=%d wr=%u/%u rd=%u/%u bin=%u) m23=%d(eb=%u gp=%d gr=%u au=%u gpos=%u ent=%d m8=%u mi=%u eig=%u/%u) w23=%d(op=%u cb=%u dec=%d/%d vis=%u sc=%u sm=%u ko=%u kr=%d rg=%d spy=%d/%d sb=%d clk=%d rw=%d) ext=%u ultra=%u/%u(dv=%u) radg=%d varval_uaf_guard=%d bench=%d | off=%u/6 dlt=0x%X/0x%X | hooks(near5=%zu abs14=%zu patch=%zu dup=%zu wx=%d)",
                STELLARIS_PERF_PRODUCT_NAME, STELLARIS_PERF_VERSION_STR,
                slab_ok ? 1 : 0, vfs_ok ? 1 : 0, seq_ok ? 1 : 0, ff_ok ? 1 : 0, startup_ok ? 1 : 0,
                sst.shader_cache_active ? 1 : 0, sst.physfs_buf_hooked ? 1 : 0,
                sst.physfs_neg_open_hooked ? 1 : 0, sst.physfs_neg_stat_hooked ? 1 : 0,
                sst.asset_spin_patched ? 1 : 0, sst.loading_pump_throttled ? 1 : 0,
                sst.prefetch_armed ? 1 : 0, sst.prefetch_learning ? 1 : 0,
                save_ok ? 1 : 0, zng_hooks, tp_ok ? 1 : 0,
                tpst.wake_fn_hooked ? 1 : 0, tpst.wake_gate_hooked ? 1 : 0, tpst.parfor_grain_patched,
                fg_ok ? 1 : 0, fgst.decouple_hooks, fgst.fastfwd_render_hooked ? 1 : 0, sim_ok ? 1 : 0,
                simst.qpc_sites_patched, simst.mod_getvalue_hooked ? 1 : 0, simst.jzmc_mutators_hooked,
                simst.econ_1e5_hooked ? 1 : 0, simst.econ_twin_patched ? 1 : 0,
                simst.moddef_index_hooked ? 1 : 0, simst.reg_moddef_patched ? 1 : 0,
                simst.rh192_hooked ? 1 : 0, simst.trigger_hooks_count,
                simst.mtth_sfold_hooked ? 1 : 0, simst.mtth_list_hooked ? 1 : 0,
                simst.kswi_flag_patched ? 1 : 0,
                simst.atomic_zero_skip_count, simst.clog_fast_nl_patched ? 1 : 0,
                simst.reader_var_patched ? 1 : 0, simst.deferred_ref_hooked ? 1 : 0,
                simst.mod_id_by_tok_hooked ? 1 : 0, simst.static_mod_hooks_count, simst.mod_contains_hooked ? 1 : 0,
                simst.ptr_remove_patched ? 1 : 0, simst.hyperlane_sssp_hooked ? 1 : 0,
                simst.loc_dup_hooks_count, simst.parfor_sites_patched, simst.isqrt_sites_patched,
                lg_ok ? 1 : 0, lgst.fleet_copy_patches, lgst.moddef_mesi_patched, lgst.cmod_opt_count,
                lgst.tech_dag_hooked ? 1 : 0, lgst.sys_access_patched ? 1 : 0,
                lgst.can_see_fleet_patched ? 1 : 0, lgst.fleet_combat_patched ? 1 : 0,
                lgst.smooth_rot_hooked ? 1 : 0, lgst.dirty_hashset_hooked ? 1 : 0,
                lgst.leaf_patches_count, lgst.country_rel_hooked ? 1 : 0,
                lgst.shipsize_mod_hooked ? 1 : 0, lgst.cloak_shared_patched ? 1 : 0,
                lgst.aura_check_hooked ? 1 : 0, lgst.strike_craft_hooked ? 1 : 0,
                lgst.sys_summary_hooks, lgst.upd_sys_vis_hooked ? 1 : 0,
                dp_ok ? 1 : 0, dpst.ship_design_hooks, dpst.sensor_vis_patches, dpst.econ_trig_patches,
                dpst.ship_wep_hooked ? 1 : 0, dpst.aura_dedup_patched ? 1 : 0,
                dpst.cmod_copy_hooked ? 1 : 0, dpst.opinion_hooked ? 1 : 0, dpst.opinion_scope_hooks,
                dpst.cb_patches, dpst.murmur3_patches, dpst.sin_taylor_hooked ? 1 : 0,
                dpst.fleet_combat_hooks, dpst.ship_mov_patches,
                dpst.apply_mov_patched ? 1 : 0, dpst.dec_prereq_patched ? 1 : 0,
                dpst.orbit_valid_hooks, dpst.quad_patches,
                dpst.tok_create_hooked ? 1 : 0, dpst.loop2_prefetch_patched ? 1 : 0,
                eng_ok ? 1 : 0, engst.g1_fc_cache_patches, engst.g3b_check_mod_val ? 1 : 0,
                engst.g4_scope_err_dedup ? 1 : 0, engst.error_log_dedup_hooked ? 1 : 0, engst.error_log_layer1_sites,
                engst.g5_mod_children_hooks,
                engst.g6_sensor_bfs_dials ? 1 : 0, engst.g7_tech_can_research ? 1 : 0,
                engst.g8_econ_twin_patches, engst.g9_econ_red_patches,
                engst.g10_memfile_write ? 1 : 0, engst.g11_fixed_math_hooks,
                engst.a1_isvalid_lut_count, engst.a2_event_scope_copy ? 1 : 0,
                engst.a3_staging_resets, engst.a4_sensor_parfor_hooks,
                engst.a5_econ_pop_hooks, engst.a6_strip_cr_fast ? 1 : 0,
                sd_ok ? 1 : 0, sdst.d1_modnode_hooks, sdst.d2_varval_hooks, sdst.d3_scope_life_hooks,
                sdst.d4_galaxy_dist_hooks, sdst.d5_hl_cost_hooked ? 1 : 0, sdst.d6_pop_scale_hooks,
                sdst.d7_combat_hab_hooks, sdst.d8_getowner_cases, sdst.d9_arr2e_hooked ? 1 : 0,
                sdst.u1_loc_db_hooked ? 1 : 0, sdst.u2_gui_find_hooked ? 1 : 0,
                sdst.g5_gui_del_hooked ? 1 : 0, sdst.g6_timer_o1_hooked ? 1 : 0,
                io_ok ? 1 : 0, iost.p1_lexer_hooked ? 1 : 0, iost.p2_toktable_hooked ? 1 : 0,
                iost.p3_writer_hooks, iost.i_writer_ext_hooks,
                iost.p4_reader_hooks, iost.i_reader_ext_hooks, iost.i_binary_array_hooks,
                m23_ok ? 1 : 0, m23st.m2_effbtn_hooks, m23st.m3a_guipos_patched ? 1 : 0,
                m23st.m4_gui_devirt_hooks, m23st.m5_aura_hooks, m23st.m6_graph_pos_hooks,
                m23st.m7_ent_scenes_hooked ? 1 : 0, m23st.m8_fc_patches,
                m23st.w12_mapicon_hooks, m23st.w14_eigen_patches, m23st.w14_eigen_hooks,
                w23_ok ? 1 : 0, w23st.w1b_opinion_hooks, w23st.w2a_cb_hooks,
                w23st.w2b_dec_hooked ? 1 : 0, w23st.w2b_dec_allowed_hooked ? 1 : 0,
                w23st.w3_vis_csr_hooks, w23st.w4_scope_hooks,
                w23st.w5_ship_mov_hooks, w23st.w6_known_obj_hooks, w23st.w7_known_rel_hooked ? 1 : 0,
                w23st.w8_ship_regen_hooked ? 1 : 0, w23st.w9_spy_net_hooked ? 1 : 0, w23st.w9_intel_entry_hooked ? 1 : 0,
                w23st.w10_starbase_hooked ? 1 : 0, w23st.w13_cloak_det_hooked ? 1 : 0,
                w23st.w11_modnode_rw_hooked ? 1 : 0,
                lgextst.hooks_installed,
                ultrast.hooks_installed, ultrast.patches_installed, ultrast.u11_devirt_sites,
                rad_guard_ok ? 1 : 0, simst.varval_uaf_guard_hooked ? 1 : 0, bench_ok ? 1 : 0,
                s.struct_offsets_resolved, s.off_country_hi_delta, s.off_ship_alive_vslot,
                hst.inline_near5_hooks, hst.inline_abs14_hooks,
                hst.code_bytes_patches, hst.duplicate_rejected, hst.pool_is_wx_sealed ? 1 : 0);
    LogLine(msg);
    {
        char unk_keys_h[320]{};
        const size_t unk_n_h = ini_doc.FormatUnknownKeys(unk_keys_h, sizeof(unk_keys_h));
        wchar_t health_path[4096]{};
        _snwprintf_s(health_path, 4096, _TRUNCATE, L"%shealth.json", wdir);
        eng::diag::HealthReport hr{};
        hr.game                       = "stellaris";
        hr.plugin_version             = STELLARIS_PERF_VERSION_STR;
        hr.init_mode                  = outside_loader_lock ? "deferred_mt" : "dllmain_sync";
        hr.host_pe_summary            = g_pe_summary;
        hr.pe_timestamp               = pe_id.timestamp;
        hr.pe_size_of_image           = pe_id.size_of_image;
        hr.parallel_sig_solve         = outside_loader_lock;
        hr.sig_from_cache             = s.from_disk_cache;
        hr.sig_solve_ms               = s.solve_ms;
        hr.body_contracts_checked     = s.body_contracts_checked;
        hr.body_contracts_slept       = s.body_contracts_slept;
        hr.body_contracts_slept_names = s.body_contract_slept_names;
        hr.hooks_near5                = hst.inline_near5_hooks;
        hr.hooks_abs14                = hst.inline_abs14_hooks;
        hr.hooks_patches              = hst.code_bytes_patches;
        hr.hooks_wx_sealed            = hst.pool_is_wx_sealed;
        hr.hook_conflicts             = eng::patch::GetHookConflictCount();
        hr.foreign_modules            = eng::compat::GetDetectedForeignModsSummary();
        hr.ini_had_bom                = ini_doc.HadBom();
        hr.ini_unknown_key_count      = unk_n_h;
        hr.ini_unknown_keys           = unk_keys_h;
        hr.crash_dump_armed           = crash_dump_armed;
        hr.slab_active                = slab_ok;
        eng::diag::WriteHealthReportJson(health_path, hr);
    }
    eng::log::FlushAll();
}

void DeferredInitEntry(void* ctx) {
    const bool outside_loader_lock = !g_in_dllmain_attach.load(std::memory_order_acquire);
    InitPlugin(reinterpret_cast<HMODULE>(ctx), outside_loader_lock);
}

void ShutdownPlugin(bool process_terminating, bool in_dllmain) {
    eng::startup::CancelDeferredStartup();
    if (!g_initialized) return;
    if (g_shutdown_done.exchange(true, std::memory_order_acq_rel)) return;
    eng::diag::UninstallCrashDumpHandler(process_terminating || in_dllmain);
    const bool no_thread_join = process_terminating || in_dllmain;
    stellaris_main2322::NotifyProcessShutdown();
    if (no_thread_join) {
        eng::log::NotifyProcessTerminating();
    }
    stellaris_mp::ShutdownMpAccel(no_thread_join);
    stellaris_save::ShutdownSaveAccel(no_thread_join);
    const uint64_t rad_prevented = g_rad_crashes_prevented.load(std::memory_order_relaxed);
    if (rad_prevented > 0u) {
        char gmsg[160]{};
        _snprintf_s(gmsg, sizeof(gmsg), _TRUNCATE,
                    "[GUARD] remove_all_districts empty-array guard prevented %llu vanilla crash(es)",
                    static_cast<unsigned long long>(rad_prevented));
        LogLine(gmsg);
    }
    const auto final_simst = stellaris_sim::GetSimAccelStats();
    if (final_simst.varval_uaf_nulled > 0u) {
        char umsg[160]{};
        _snprintf_s(umsg, sizeof(umsg), _TRUNCATE,
                    "[GUARD] varval_uaf_guard neutralized %llu dangling CVariableValue deferred modifier link(s)",
                    static_cast<unsigned long long>(final_simst.varval_uaf_nulled));
        LogLine(umsg);
    }
    stellaris_bench::WriteSummaryReport(g_dll_dir, g_pe_summary);
    eng::log::FlushAll();
    stellaris_sim::ShutdownSimAccel(no_thread_join);
    stellaris_startup::ShutdownStartupAccel(no_thread_join);
    if (!process_terminating && !in_dllmain) {
        ckit::vfs::DetachStartupFileAttrCacheIat();
        ckit::vfs::DetachStartupSeqReadHintIat();
        ckit::vfs::DetachStartupFindFirstAccelIat();
        delete g_startup_vfs_cache;
        g_startup_vfs_cache = nullptr;
        eng::patch::UninstallAllHooks();
        eng::slab::ShutdownSlabAllocator();
    } else if (!process_terminating) {
        ckit::vfs::DetachStartupFileAttrCacheIat();
        ckit::vfs::DetachStartupSeqReadHintIat();
        ckit::vfs::DetachStartupFindFirstAccelIat();
    }
    eng::compat::ShutdownCompatShield(no_thread_join);
    eng::log::ShutdownAsyncLogger(no_thread_join);
}

}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        wchar_t host_w[MAX_PATH]{};
        GetModuleFileNameW(nullptr, host_w, MAX_PATH);
        const wchar_t* exe_w = wcsrchr(host_w, L'\\');
        exe_w = exe_w ? (exe_w + 1) : host_w;
        if (_wcsicmp(exe_w, L"stellaris.exe") == 0) {
            g_in_dllmain_attach.store(true, std::memory_order_release);
            const bool scheduled = eng::startup::ScheduleDeferredStartup(&DeferredInitEntry, hinstDLL);
            g_in_dllmain_attach.store(false, std::memory_order_release);
            if (!scheduled) {
                InitPlugin(hinstDLL, false);
            }
        }
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        ShutdownPlugin(lpvReserved != nullptr, true);
    }
    return TRUE;
}

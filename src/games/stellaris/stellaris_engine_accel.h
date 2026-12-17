#pragma once
#include <cstdint>

namespace stellaris_engine {

struct EngineAccelConfig {
    bool fleet_combat_cache_opt  = true;
    bool check_mod_val_fuse      = true;
    bool scope_switch_err_dedup  = true;
    bool mod_children_devirt     = true;
    bool sensor_bfs_dials        = true;
    bool tech_can_research_opt   = true;
    bool econ_twin_simd_patch    = true;
    bool econ_red_zero_skip      = true;
    bool memfile_write_fast      = true;
    bool fixed_math_fast         = true;
    bool event_scope_isvalid_lut = true;
    bool event_scope_copy_fast   = true;
    bool staging_mov_reset_opt   = true;
    bool sensor_rules_tls_cache  = true;
    bool econ_scaled_pop_sum     = true;
    bool strip_cr_fast           = true;
    bool enable_error_log_dedup  = true;
};

struct EngineAccelStats {
    uint32_t g1_fc_cache_patches   = 0;
    bool     g3b_check_mod_val     = false;
    bool     g4_scope_err_dedup    = false;
    uint32_t g5_mod_children_hooks = 0;
    bool     g6_sensor_bfs_dials   = false;
    bool     g7_tech_can_research  = false;
    uint32_t g8_econ_twin_patches  = 0;
    uint32_t g9_econ_red_patches   = 0;
    bool     g10_memfile_write     = false;
    uint32_t g11_fixed_math_hooks  = 0;
    uint32_t a1_isvalid_lut_count  = 0;
    bool     a2_event_scope_copy   = false;
    uint32_t a3_staging_resets     = 0;
    uint32_t a4_sensor_parfor_hooks = 0;
    uint32_t a5_econ_pop_hooks     = 0;
    bool     a6_strip_cr_fast      = false;
    bool     error_log_dedup_hooked = false;
    uint32_t error_log_layer1_sites = 0;
    uint64_t error_log_dedup_skips  = 0;
};

bool InitEngineAccel(uintptr_t host_base, const EngineAccelConfig& cfg);
void NotifySessionReset() noexcept;
EngineAccelStats GetEngineAccelStats() noexcept;

uint32_t GetParForMtEpoch() noexcept;
bool     IsParForMtActive() noexcept;
void     EnterParForMtScope() noexcept;
void     LeaveParForMtScope() noexcept;

uintptr_t GetEventScopeIsValidDetourAddr() noexcept;

bool FixedVec2DivExactFast(int64_t x, int64_t y, int64_t d, int64_t* out_x, int64_t* out_y) noexcept;

}

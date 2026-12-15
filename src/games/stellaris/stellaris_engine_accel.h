#pragma once
#include <cstdint>

namespace stellaris_engine {

struct EngineAccelConfig {
    bool fleet_combat_cache_opt  = true; // Empty SObj0xAA insert skip + pre-reserve skip + miss static empty + POD move-ctor
    bool check_mod_val_fuse      = true; // CCheckModifierValueTrigger::GetValue fast fuse
    bool scope_switch_err_dedup  = true; // CScopeSwitchTrigger ErrorLog lock-free once-dedup
    bool mod_children_devirt     = true; // CModifierChildren::Clear + CopyChildren devirtualization
    bool sensor_bfs_dials        = true; // CCountry::ExpandSensorBFS Dial's O(V+E) buckets
    bool tech_can_research_opt   = true; // CTechnology::CanResearch cheap-checks-first reorder
    bool econ_twin_simd_patch    = true; // 8 EconCategory twins (24 scans) + sibling 0x04641CE
    bool econ_red_zero_skip      = true; // ParallelEconResourceReduce 6 zero-skip atomic stubs
    bool memfile_write_fast      = true; // CMemoryFile::Write fast EOF append + geometric grow
    bool fixed_math_fast         = true; // FixedVec2::operator/= + CalcQuadModDiff1e5 fused SIMD
    bool event_scope_isvalid_lut = true; // CEventScope::IsValid auto-decoded O(1) tzcnt LUT
    bool event_scope_copy_fast   = true; // CEventScope::CopyCtor shallow POD fast path
    bool staging_mov_reset_opt   = true; // ApplyMovementSerial + UpdateMovementParallel in-place reset
    bool sensor_rules_tls_cache  = true; // HasFullSensorRange TLS cache + ParFor MT scope tracker
    bool econ_scaled_pop_sum     = true; // AddEconScaledMod + SumPlanetPopModifiers 3-way SIMD
    bool strip_cr_fast           = true; // StripCRToCString zero-temp-malloc fast path
    bool enable_error_log_dedup  = true; // 2-layer ErrorLog mutex storm elimination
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

// Shared ParallelFor MT scope epoch & active flag for worker-thread caches
uint32_t GetParForMtEpoch() noexcept;
bool     IsParForMtActive() noexcept;
void     EnterParForMtScope() noexcept;
void     LeaveParForMtScope() noexcept;

// Direct address of DetourEventScopeIsValid when A1 LUT hook is installed (0 otherwise)
uintptr_t GetEventScopeIsValidDetourAddr() noexcept;

bool FixedVec2DivExactFast(int64_t x, int64_t y, int64_t d, int64_t* out_x, int64_t* out_y) noexcept;

} // namespace stellaris_engine

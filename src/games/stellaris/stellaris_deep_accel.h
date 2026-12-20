#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_deep {

struct DeepAccelConfig {
    bool ship_design_turbo       = true;
    bool sensor_visibility_turbo = true;
    bool econ_triggered_mod_simd = true;
    bool ship_wep_hangar_fast    = true;
    bool aura_sources_dedup_o1   = true;
    bool cmod_copy_scaled_fast   = true;
    bool opinion_worker_cache    = true;
    bool casus_belli_fast        = true;
    bool murmur3_dirty_hash_fast = true;
    bool sin_taylor_fast         = true;
    bool fleet_combat_main_fast  = true;
    bool ship_movement_commit    = true;
    bool skip_ship_mov_early_patch = false;
    bool apply_mov_flag_reorder  = true;
    bool decision_prereq_memo    = true;
    bool orbit_target_valid_fast = true;
    bool arr2d_and_vis_quad_fast = true;
    bool tok_get_or_create_cache = true;
    bool opinion_main_scoped     = true;
    bool loop2_ship_prefetch     = false;
    bool experimental_ship_planet = false;
};

struct DeepAccelStats {
    uint32_t ship_design_hooks   = 0;
    uint32_t sensor_vis_patches  = 0;
    uint32_t econ_trig_patches   = 0;
    bool     ship_wep_hooked     = false;
    bool     aura_dedup_patched  = false;
    bool     cmod_copy_hooked    = false;
    bool     opinion_hooked      = false;
    uint32_t cb_patches          = 0;
    uint32_t murmur3_patches     = 0;
    bool     sin_taylor_hooked   = false;
    uint32_t fleet_combat_hooks  = 0;
    uint32_t ship_mov_patches    = 0;
    bool     apply_mov_patched   = false;
    bool     dec_prereq_patched  = false;
    uint32_t orbit_valid_hooks   = 0;
    uint32_t quad_patches        = 0;
    bool     tok_create_hooked   = false;
    uint32_t opinion_scope_hooks = 0;
    bool     loop2_prefetch_patched = false;
};

bool InitDeepAccel(uintptr_t host_base, const DeepAccelConfig& cfg);
void NotifyDailyTick() noexcept;
void NotifyParForBarrierDone() noexcept;
void NotifySessionReset() noexcept;
DeepAccelStats GetDeepAccelStats() noexcept;

uint32_t GetDeepEpoch() noexcept;
uint32_t GetOpinionEpoch() noexcept;
uint32_t GetHostileEpoch() noexcept;
uint32_t GetMainThreadId() noexcept;
void     EnterMainParForScope() noexcept;
void     LeaveMainParForScope() noexcept;
void     EnterReadOnlyParForScope() noexcept;
void     LeaveReadOnlyParForScope() noexcept;
bool     IsInReadOnlyParForContext() noexcept;
bool     IsInOpinionReadOnlyContext() noexcept;
using    FnSessionTransitionCb = void(*)() noexcept;
void     RegisterSessionTransitionCallback(FnSessionTransitionCb cb) noexcept;
void     PollSessionTransition() noexcept;
int32_t __fastcall FindEconModKeyFast(const uint8_t* mod, int32_t target_id) noexcept;
void     PopulateForceVisibleStorms(uint8_t* country) noexcept;
void     GetStormForceVisIds(const uint32_t*& out_ptr, size_t& out_count) noexcept;

int64_t  SinTaylorFastExact(int64_t x) noexcept;
uint32_t MurmurHash3OneShotFast(uint32_t seed, const void* data, int32_t len) noexcept;

struct CbPairKeyTest {
    const void* cb;
    const void* target;
};
void    NotifyCbLoop2EnterForTest() noexcept;
uint8_t ExistingCbContainsForTest(const CbPairKeyTest* arr, int32_t cnt, const void* cb, const void* target) noexcept;

}

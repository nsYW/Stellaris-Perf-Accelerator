#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_lategame {

struct LateGameAccelConfig {
    bool fleet_cache_zero_copy   = true;
    bool moddef_mesi_guard       = true;
    bool cmod_fast_merge         = true;
    bool tech_dag_memo           = true;
    bool sys_access_owner_memo   = true;
    bool can_see_fleet_uncloaked = true;
    bool fleet_combat_aabb       = true;
    bool smooth_rot_fast_div     = true;
    bool dirty_hashset_fast      = true;
    bool ship_alive_and_swap     = true;
    bool country_rel_spec_idx    = true;
    bool shipsize_mod_simd       = true;
    bool cloak_shared_invert     = true;
    bool aura_check_fast_hash    = true;
    bool strike_craft_full_simd  = true;
    bool sys_fleet_summary_opt   = true;
};

struct LateGameAccelStats {
    uint32_t fleet_copy_patches     = 0;
    uint32_t moddef_mesi_patched    = 0;
    uint32_t cmod_opt_count         = 0;
    bool     tech_dag_hooked        = false;
    bool     sys_access_patched     = false;
    bool     can_see_fleet_patched  = false;
    bool     fleet_combat_patched   = false;
    bool     smooth_rot_hooked      = false;
    bool     dirty_hashset_hooked   = false;
    uint32_t leaf_patches_count     = 0;
    bool     country_rel_hooked     = false;
    bool     shipsize_mod_hooked    = false;
    bool     cloak_shared_patched   = false;
    bool     aura_check_hooked      = false;
    bool     strike_craft_hooked    = false;
    uint32_t sys_summary_hooks      = 0;
    bool     upd_sys_vis_hooked     = false;
};

bool InitLateGameAccel(uintptr_t host_base, const LateGameAccelConfig& cfg);
void NotifyDailyTick() noexcept;
void NotifyParForBarrierDone() noexcept;
void NotifySessionReset() noexcept;
LateGameAccelStats GetLateGameAccelStats() noexcept;

int32_t  LookupShipSizeModAliasFast(const uint8_t* ship_size, int32_t mod_id) noexcept;
int64_t  ClampMod1e5Fast(int64_t val, const uint8_t* mod_def_db, int32_t mod_id) noexcept;
bool     LookupCloakDetTls(const void* map_ptr, uint32_t sys_id, uint32_t& out_val) noexcept;
uint32_t GetCModMutGen(const void* cmod_ptr) noexcept;
void     BumpCModMutGen(const void* cmod_ptr) noexcept;
bool     CModifierAddPreFiltered(uint8_t* dst, const uint16_t* keys, const int64_t* vals, int32_t cnt, int64_t scale) noexcept;

int64_t  CalcSmoothShipRotationFast(int64_t target, int64_t cur, int64_t max_turn, int64_t two_pi, int64_t threshold) noexcept;
uint32_t MurmurHash3U32ArrayExact(const uint32_t* data, int32_t count) noexcept;
bool     FleetPairsInRangeSweepForTest(const int64_t* x1, const int64_t* y1, int32_t n1,
                                       const int64_t* x2, const int64_t* y2, int32_t n2,
                                       int64_t max_dist_sq) noexcept;
int32_t  CountryRelLookupFastForTest(const uint32_t* keys, int32_t len, uint32_t target_id) noexcept;

}

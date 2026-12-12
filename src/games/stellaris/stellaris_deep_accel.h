#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_deep {

struct DeepAccelConfig {
    bool ship_design_turbo       = true; // Auto Ship Designer reorder + scoped ai_weight/prereq memo (7.8s freeze -> <0.1s)
    bool sensor_visibility_turbo = true; // Storm rule hoist + empty force_vis guard + CanSeeSystem fast-path + double-intel dedup
    bool econ_triggered_mod_simd = true; // TryGetTriggeredModifier J-ZMC Bloom + SSE2 + 4 caller secondary scans
    bool ship_wep_hangar_fast    = true; // CShip::UpdateWeaponAndHangarComponents fast-path (zero-set & out-of-combat)
    bool aura_sources_dedup_o1   = true; // CollectFleetAuraSources O(F*S^2) -> O(F*S) TLS hash dedup
    bool cmod_copy_scaled_fast   = true; // CModifier::CopyScaled L1 field_9C bitset + branchless register copy
    bool opinion_worker_cache    = true; // CCountry::GetOpinionOf read-only ParallelFor worker TLS cache
    bool casus_belli_fast        = true; // UpdateCasusBelli loop-invariant war-flag hoist + O(1) existing-CB dedup
    bool murmur3_dirty_hash_fast = true; // Zero-call one-shot MurmurHash3_x86_32 + twin 16B dirty-hash fast path
    bool sin_taylor_fast         = true; // CFixedPoint::SinTaylor 12-cycle branchless magic multiply (0 idiv, 0 dead x^7)
    bool fleet_combat_main_fast  = true; // CFleetCombat::Update peaceful fast-exit + UpdateCombatCenter idiv/lookup elim
    bool ship_movement_commit    = true; // CommitShipMovement dirty-before-IsAlive + UpdateMovementParallel bit 5/8 early-out
    bool skip_ship_mov_early_patch = false; // Set true when full 0x0DB9930 detour supersedes 0x0DB994F
    bool apply_mov_flag_reorder  = true; // ApplyMovementSerial bit-9 check before 6-cacheline IsInactiveOrCannotMove
    bool decision_prereq_memo    = true; // CPlanetDecision::Potential country-level CPrerequisites TLS memo
    bool orbit_target_valid_fast = true; // COrbitTarget::IsValid tick-scoped TLS cache during FleetMovement
    bool arr2d_and_vis_quad_fast = true; // 2D CPdxArray 0B-memcpy elim + 0xE8ED70 uncloaked skip + 0x7BC250 surveyed O(1)
    bool tok_get_or_create_cache = true; // CTokenDatabase::GetOrCreateToken TLS hash cache
    bool opinion_main_scoped     = true; // Main-thread scoped GetOpinionOf cache (FocusDailyUpdate / AiStratWar)
    bool loop2_ship_prefetch     = false; // Loop 2 ship update mid-function prefetch stub
    bool experimental_ship_planet = false; // Opt-in: experimental TechTier/StrikeCraft/ShipRepair/PlanetDaily stubs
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

// Shared epoch & helper accessors for sibling engine acceleration modules
uint32_t GetDeepEpoch() noexcept;
uint32_t GetOpinionEpoch() noexcept;
uint32_t GetMainThreadId() noexcept;
void     EnterMainParForScope() noexcept;
void     LeaveMainParForScope() noexcept;
bool     IsInReadOnlyParForContext() noexcept;
bool     IsInOpinionReadOnlyContext() noexcept;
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

} // namespace stellaris_deep

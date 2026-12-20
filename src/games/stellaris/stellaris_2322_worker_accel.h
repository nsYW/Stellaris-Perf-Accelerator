#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_worker2322 {

struct Worker2322Config {
    bool opinion_bilinear_opt   = true;
    bool casus_belli_outer_opt  = true;
    bool decision_owner_memo    = true;
    bool vis_fleets_csr_index   = true;
    bool scope_link_fast_path   = true;
    bool ship_movement_fast     = true;
    bool known_obj_bitset       = true;
    bool collect_known_rel_fast = true;
    bool ship_regen_fused_simd  = true;
    bool spy_network_fast       = true;
    bool has_starbase_epoch     = true;
    bool cloak_det_lookup_fast  = true;
    bool decision_is_allowed_opt = true;
    bool modnode_read_first_lock = true;
};

struct Worker2322Stats {
    uint32_t w1b_opinion_hooks     = 0;
    uint32_t w2a_cb_hooks          = 0;
    bool     w2b_dec_hooked        = false;
    uint32_t w3_vis_csr_hooks      = 0;
    uint32_t w4_scope_hooks        = 0;
    uint32_t w5_ship_mov_hooks     = 0;
    uint32_t w6_known_obj_hooks    = 0;
    bool     w7_known_rel_hooked   = false;
    bool     w8_ship_regen_hooked  = false;
    bool     w9_spy_net_hooked     = false;
    bool     w10_starbase_hooked   = false;
    bool     w11_modnode_rw_hooked = false;
    bool     w13_cloak_det_hooked   = false;
    bool     w2b_dec_allowed_hooked = false;
    bool     w9_intel_entry_hooked  = false;
};

bool InitWorker2322Accel(uintptr_t host_base, const Worker2322Config& cfg);
void NotifyDailyTick() noexcept;
void NotifySessionReset() noexcept;
Worker2322Stats GetWorker2322Stats() noexcept;

uint32_t GetScopeTokenThis() noexcept;
uint32_t GetScopeTokenRoot() noexcept;
uint32_t GetScopeTokenFrom() noexcept;
uint32_t GetScopeTokenOwner() noexcept;

int32_t ScanIntelGe3Sse2ForTest(const uint8_t* intel, int32_t len, uint32_t* out_idx, int32_t out_cap) noexcept;
uint8_t HasKnownObjBitsetForTest(const int32_t* types, const uint32_t* ids, int32_t count,
                                 int32_t query_type, uint32_t query_id) noexcept;
int64_t UpdateRegenMathExactForTest(int64_t max_val, int64_t pct_mult, int64_t flat_val) noexcept;
int32_t CountMutualRivalsBitsetForTest(const uint64_t* a_words, const uint64_t* b_words, size_t n_words) noexcept;
bool VerifyScopeFromFromParityForTest() noexcept;

}

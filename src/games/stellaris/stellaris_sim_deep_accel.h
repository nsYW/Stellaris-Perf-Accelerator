#pragma once
#include <cstdint>

namespace stellaris_sim_deep {

struct SimDeepAccelConfig {
    bool modnode_inval_opt     = true; // CModifierNode::InvalidateDependents + MarkNodeDirty fast paths
    bool varval_bitset_fast    = true; // CVariableValue 5-fn dynamic 4KB scope-change bitset + constant leaf
    bool event_scope_lifecycle = true; // CEventScope ~CSmallArray / ~CEventScope / op= / ctors leaf fast paths
    bool galaxy_dist_cache     = true; // CGalaxy zero-lock L1+sharded-L2 hyperlane distance cache
    bool hyperlane_cost_div    = true; // CStarGraph::GetHyperlaneEdgeCost cached magic division
    bool pop_scale_div         = true; // PopCountToScale + WorkforceToScale cached magic division
    bool combat_hab_mod_simd   = true; // Combat weapon/dmg-red + CalcHabitability SSE2 CModifier scans
    bool event_scope_getowner  = true; // CEventScope::GetOwner auto-decoded O(1) bsf jump table
    bool arr2e_clear_fast      = true; // CArray<T_0x2E>::Clear empty leaf + stride add
    bool loc_db_hash_sidecar   = true; // CLocalisationDatabase::Find O(1) flat hash sidecar
    bool gui_find_child_fast   = true; // CContainerWindow::FindChildByName zero-alloca ASCII fast scan
    bool gui_batch_delete_opt  = true; // CGui::Update O(K*N)->O(N+K) batch deferred window removal
    bool timer_dtor_o1_index   = false; // CTimer::~CTimer O(N)->O(1) linked-list node hash index (opt-in)
};

struct SimDeepAccelStats {
    uint32_t d1_modnode_hooks    = 0;
    uint32_t d2_varval_hooks     = 0;
    uint32_t d3_scope_life_hooks = 0;
    uint32_t d4_galaxy_dist_hooks = 0;
    bool     d5_hl_cost_hooked   = false;
    uint32_t d6_pop_scale_hooks  = 0;
    uint32_t d7_combat_hab_hooks = 0;
    uint32_t d8_getowner_cases   = 0;
    bool     d9_arr2e_hooked     = false;
    bool     u1_loc_db_hooked    = false;
    bool     u2_gui_find_hooked  = false;
    bool     g5_gui_del_hooked   = false;
    bool     g6_timer_o1_hooked  = false;
    uint64_t g5_gui_batch_dels   = 0;
    uint64_t g6_timer_o1_unlinks = 0;
};

bool InitSimDeepAccel(uintptr_t host_base, const SimDeepAccelConfig& cfg);
void NotifySessionReset() noexcept;
SimDeepAccelStats GetSimDeepAccelStats() noexcept;

struct MagicDivS64 {
    int64_t  divisor = 0;
    uint64_t abs_d   = 0;
    uint64_t magic   = 0;
    uint8_t  shift   = 0;
    uint8_t  add_ind = 0;
};

void      BuildMagicDivS64(int64_t d, MagicDivS64& out) noexcept;
int64_t   ApplyMagicDivS64(int64_t n, const MagicDivS64& m) noexcept;
uint32_t  ComputeEventScopeSeedHash(uint32_t seed) noexcept;
uintptr_t TraceScopeBstCaseForTest(uintptr_t fn_base, size_t fn_size, uintptr_t bst_start_va, uint64_t init_rax) noexcept;
bool      IsScopeBstDispatchOpcode(const uint8_t* bytes4) noexcept;

} // namespace stellaris_sim_deep

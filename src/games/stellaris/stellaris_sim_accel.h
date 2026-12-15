#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_sim {

struct SimAccelConfig {
    bool qpc_dead_store_bypass  = true;
    bool modifier_getvalue_simd = true;
    bool jzmc_modifier_shadow   = true;
    bool econ_mod_1e5_simd      = true;
    bool econ_mod_twin_simd     = true;
    bool moddef_lookup_index    = true;
    bool register_moddef_index  = true;
    bool robin_hood_192_accel   = true;
    bool trigger_jit_accel      = true;
    bool mtth_sfold_accel       = true;
    bool kswi_flag_sse2         = true;
    bool atomic_zero_skip       = true;
    bool clog_fast_newline      = true;
    bool reader_var_index       = true;
    bool deferred_ref_index     = true;
    bool startup_name_indexes   = true;
    bool ptr_array_remove_sse2  = true;
    bool hyperlane_sssp_accel   = true;
    bool loc_dup_index          = true;
    bool parfor_wait_backoff    = true;
    bool     fast_isqrt64_accel     = true;
    bool     mapicon_prune_o_n      = true;
    bool     varval_uaf_guard       = true;
    uint32_t log_channel            = 0xFFFFFFFFu;
};

struct SimAccelStats {
    uint32_t qpc_sites_patched      = 0;
    bool     mod_getvalue_hooked    = false;
    uint32_t jzmc_mutators_hooked   = 0;
    bool     econ_1e5_hooked        = false;
    bool     econ_twin_patched      = false;
    bool     moddef_index_hooked    = false;
    bool     reg_moddef_patched     = false;
    bool     rh192_hooked           = false;
    uint32_t trigger_hooks_count    = 0;
    bool     mtth_sfold_hooked      = false;
    bool     kswi_flag_patched      = false;
    uint32_t atomic_zero_skip_count = 0;
    bool     clog_fast_nl_patched   = false;
    bool     reader_var_patched      = false;
    bool     deferred_ref_hooked     = false;
    bool     mtth_list_hooked        = false;
    bool     mod_id_by_tok_hooked    = false;
    uint32_t static_mod_hooks_count  = 0;
    bool     mod_contains_hooked     = false;
    bool     ptr_remove_patched      = false;
    bool     hyperlane_sssp_hooked   = false;
    uint32_t loc_dup_hooks_count     = 0;
    uint32_t parfor_sites_patched    = 0;
    uint32_t isqrt_sites_patched     = 0;
    uint32_t mapicon_prune_patched   = 0;
    bool     varval_uaf_guard_hooked = false;
    uint64_t mod_getvalue_calls     = 0;
    uint64_t jzmc_zero_rejects      = 0;
    uint64_t kswi_bloom_rejects     = 0;
    uint64_t kswi_flag_evals        = 0;
    uint64_t econ_1e5_calls         = 0;
    uint64_t econ_twin_calls        = 0;
    uint64_t moddef_neg_fast_hits   = 0;
    uint64_t reg_moddef_calls       = 0;
    uint64_t rh192_calls            = 0;
    uint64_t trigger_fast_evals     = 0;
    uint64_t trigger_scope_elided   = 0;
    uint64_t trigger_jit_compiled   = 0;
    uint64_t trigger_jit_hits       = 0;
    uint64_t sfold_nodes_flattened  = 0;
    uint64_t mtth_const_folded      = 0;
    uint64_t mtth_empty_trig_elided = 0;
    uint64_t clog_fast_nl_calls     = 0;
    uint64_t reader_var_fast_hits   = 0;
    uint64_t deferred_ref_fast_skips = 0;
    uint64_t hyperlane_sssp_runs     = 0;
    uint64_t hyperlane_cache_hits    = 0;
    uint64_t mapicon_prune_calls     = 0;
    uint64_t mapicon_prune_removed   = 0;
    uint64_t varval_uaf_nulled       = 0;
    bool     jit_wx_dual_mapped      = false;
};

bool InitSimAccel(uintptr_t host_base, const SimAccelConfig& cfg);
bool IsParForLauncherHooked(uint32_t rva) noexcept;
void NotifyDailyTick() noexcept;
void NotifySessionReset() noexcept;
void NotifyModifierBarrier() noexcept;
uint32_t GetSessionResetEpoch() noexcept;
void ShutdownSimAccel(bool process_terminating) noexcept;
SimAccelStats GetSimAccelStats() noexcept;

// SSE2 4-wide unaligned int32 key scan returning index in [0, count-1] or -1.
int32_t FindInt32KeySimd(const int32_t* keys, int32_t count, int32_t target) noexcept;

// Single-pass SSE2 4-wide dual-key scan for econ 1e5 modifier lookup.
void FindDualInt32KeySimd(const int32_t* keys,
                          int32_t count,
                          int32_t key_a,
                          int32_t key_b,
                          int32_t& out_idx_a,
                          int32_t& out_idx_b) noexcept;

// Bit-exact O(N^2)->O(N) batch prune compaction for CMapIconManager::UpdateIconArray<T>
using FnMapIconPoolInsert = void(__fastcall*)(void* pool_arr, int32_t idx, void** elem);
int32_t PruneMapIconArrayFast(uint8_t* icon_arr,
                              uint8_t* pool_arr,
                              uint8_t* all_icons,
                              FnMapIconPoolInsert pool_insert) noexcept;

// Bit-exact CModifier::GetValue (0x02D3F00) SIMD kernel
int64_t ModifierGetValueSimd(const int32_t* keys,
                             int32_t count,
                             const int64_t* values_pair,
                             const uint8_t* mod_def_db,
                             int32_t mod_id) noexcept;

// Bit-exact 1e5 fixed-point economic modifier calculation (0x0BBDF40)
int32_t EconMod1e5CalcSimd(int32_t base_int,
                           const int32_t* keys,
                           int32_t count,
                           const int64_t* values_pair,
                           int64_t min_clamp_val,
                           uint32_t flags_a,
                           uint32_t flags_b,
                           int32_t mod_id_a,
                           int32_t mod_id_b) noexcept;

// Bit-exact scalar reference for 0x0BBDF40 (used by offline parity fuzzer)
int32_t EconMod1e5CalcScalarRef(int32_t base_int,
                                const int32_t* keys,
                                int32_t count,
                                const int64_t* values_pair,
                                int64_t min_clamp_val,
                                uint32_t flags_a,
                                uint32_t flags_b,
                                int32_t mod_id_a,
                                int32_t mod_id_b) noexcept;

// Bit-exact RobinHood192::Find (0x03516C0)
const uint8_t* RobinHood192FindFast(const uint8_t* buckets,
                                    int32_t mask,
                                    uint8_t max_dist,
                                    uint32_t key) noexcept;

// Pure-logic decoder for constant-mask v[14] leaf functions
bool TryDecodeConstMaskLeaf(const uint8_t* code, size_t max_len, uint64_t& out_mask) noexcept;

// Pure-logic single-pass O(N) '\n' -> "\r\n" backward expander (used by CLog::Write fast path & tests)
size_t CountNewlinesFast(const char* buf, size_t len) noexcept;
void ExpandNewlinesBackward(char* buf, size_t orig_len, size_t nl_count) noexcept;

// Pure-logic 8-wide unaligned SSE2 uint16_t scan (CHasFlagBaseTrigger::Evaluate)
uint8_t FindUint16KeySse2(const uint16_t* arr, int32_t count, uint16_t target) noexcept;

// Pure-logic overflow-guarded 1e5 fixed-point multiply (MTTH op == 3, 0x03D54A8)
int64_t Mul1e5Exact(int64_t a, int64_t b) noexcept;

// Pure-logic J-ZMC + K-SWI presence test exposed for offline parity tests
bool JzmcMayContainKey(const void* mod_owner, const int32_t* keys, int32_t count, int32_t mod_id) noexcept;
bool JzmcMayContainAny2(const void* owner, const int32_t* keys, int32_t count, int32_t k0, int32_t k1) noexcept;
bool JzmcMayContainAny3(const void* owner, const int32_t* keys, int32_t count, int32_t k0, int32_t k1, int32_t k2) noexcept;
void JzmcInvalidateOwner(const void* mod_owner) noexcept;

// Pure-logic ReaderVar O(1) index & DeferredRef O(1) presence test exposed for offline parity tests
int32_t ReaderVarFindIndexedForTest(const void* owner_arr, const uint8_t* data, int32_t count, int32_t var_id) noexcept;
bool    DeferredRefMayContainForTest(const void* owner_arr, const uint8_t* data, int32_t count, uint64_t key) noexcept;

// Pure-logic baseline-SSE2 pointer array search (GlobalRegistry::Remove 0x0043C010)
int32_t FindPtrIndexSse2(const void* const* arr, int32_t count, const void* target) noexcept;

// Pure-logic Hyperlane SSSP Dijkstra with exact (dist, hops) tie-breaking for offline parity tests
struct HyperlaneTestEdge {
    int16_t dst;
    int64_t cost;
};
bool HyperlaneSsspRunForTest(int32_t num_stars,
                             int16_t start_id,
                             const HyperlaneTestEdge* const* adj_lists,
                             const int32_t* adj_counts,
                             int64_t* out_dist,
                             uint16_t* out_hops) noexcept;

// Pure-logic 64-bit exact floor(sqrt(x)) & W^X stub emitter exposed for offline verification
int64_t FastIsqrt64Exact(int64_t x) noexcept;
size_t  EmitIsqrt64StubForTest(uint8_t* out_buf, size_t cap, uint8_t reg_kind) noexcept;

// Pure-logic localization duplicate lookup exposed for offline parity tests
int32_t LocAddFindIndexedForTest(const void* table, const uint8_t* data, int32_t count, uint64_t key_hash, int32_t file_idx) noexcept;

// Vanilla CVariableValue Deferred Modifier Link UAF Guard test harness (exercises live detours directly)
struct VarValDeferredPtrArray {
    void*   vtable;    // +0x00
    void**  data;      // +0x08: SDeferredModifierLink**
    int32_t capacity;  // +0x10
    int32_t count;     // +0x14
};
using FnVarValDtorForTest  = void(__fastcall*)(void* self);
using FnVarValClearForTest = void(__fastcall*)(void* arr);

void     VarValUafConfigureForTest(VarValDeferredPtrArray* const* slot,
                                   FnVarValDtorForTest orig_dtor,
                                   FnVarValClearForTest orig_clear) noexcept;
void     VarValUafInvokeDtorForTest(void* self) noexcept;
void     VarValUafInvokeClearForTest(void* arr) noexcept;
int32_t  VarValUafGetIndexedCountForTest() noexcept;
size_t   VarValUafGetMapSizeForTest() noexcept;
uint64_t VarValUafGetNulledCountForTest() noexcept;
void     VarValUafResetForTest() noexcept;

// Shared Trigger JIT & script-profiler helpers for main/worker accelerators
bool    IsScriptProfilerOffExport() noexcept;
uint8_t FastEvalChildDirect(void* child, void* scope) noexcept;
uint8_t FastEvalAndDirect(void* and_trig, void* scope) noexcept;
uint8_t FastEvalAndDirectKnownValid(const void* trig, const void* scope) noexcept;
// Returns TriggerKind (0=Generic, 1=And, 2=Or, 3=Nor, 4=Scripted) and fills v[2]/v[3]
uint8_t InspectTriggerVtable(uintptr_t vtbl, uintptr_t& out_v2, uintptr_t& out_v3) noexcept;
bool    TryGetLeafTriggerJitInfo(void* child, uintptr_t& out_eval_fn, uint64_t& out_scope_mask, uintptr_t& out_opt_fn) noexcept;

} // namespace stellaris_sim

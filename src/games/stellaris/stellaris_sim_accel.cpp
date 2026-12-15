#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include "stellaris_sim_accel.h"
#include "stellaris_common.h"
#include "stellaris_engine_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_deep_accel.h"
#include "stellaris_sigs.h"
#include "async_log.h"
#include "compat_shield.h"
#include "correlated_predicate_opt.h"
#include "cpu_features.h"
#include "csr_dijkstra.h"
#include "fast_primitives.h"
#include "hook_util.h"
#include "jit_x64.h"
#include "kswi_bitset.h"
#include "sorted_table_search.h"
#include "virtual_arena.h"
#include "waitpkg_wait.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <malloc.h>
#include <unordered_map>
#include <vector>

namespace stellaris_sim {

namespace {

const uint8_t* const* g_mod_def_db_slot          = nullptr;
const int32_t*        g_mod_def_cnt_slot         = nullptr;
const uint8_t*        g_script_prof_slot         = nullptr;
const uint8_t* const* g_static_mod_db_slot       = nullptr;
uint8_t* const*       g_static_mod_invalid_slot  = nullptr;
const uint8_t* const* g_galactic_obj_db_slot     = nullptr;
const uint8_t* const* g_invalid_galactic_slot    = nullptr;
const uint8_t* const* g_loc_string_pool_slot     = nullptr;

uint32_t g_parfor_off_task_impl  = 0x10u;
uint32_t g_parfor_off_task_state = 0x4Cu;
uint64_t g_parfor_tsc_per_us     = 3500ULL;
bool     g_parfor_has_waitpkg    = false;

uint32_t g_econ_mod_id_a    = 0x1C1u;
uint32_t g_econ_mod_id_b    = 0x1C0u;
uint32_t g_econ_twin_mod_id = 0x1BFu;
uint32_t g_off_econ_min     = 0x13550u;
uint32_t g_off_econ_flag_a  = 0x13558u;
uint32_t g_off_econ_flag_b  = 0x134A8u;
uint32_t g_moddef_skip_a    = 0x1Bu;
uint32_t g_moddef_skip_b    = 0xF0u;
uint32_t g_econ_cat_inv_id  = 0x25Fu;
uint32_t g_country_hi_delta = 0u;

uintptr_t g_sim_host_base            = 0u;
uintptr_t g_addr_trig_eval_prof      = 0u;
uintptr_t g_addr_trig_check_scp      = 0u;
uintptr_t g_addr_and_trig_eval       = 0u;
uintptr_t g_addr_or_trig_eval        = 0u;
uintptr_t g_addr_nor_trig_eval       = 0u;
uintptr_t g_addr_scripted_trig       = 0u;
uintptr_t g_addr_if_trig_eval        = 0u;
uintptr_t g_addr_scope_change_eval   = 0u;
uintptr_t g_addr_is_ai_trig          = 0u;
uintptr_t g_addr_has_tech_trig       = 0u;
uintptr_t g_addr_has_flag_base_eval  = 0u;
uintptr_t g_addr_event_scope_isvalid = 0u;
uintptr_t g_addr_mtth_eval           = 0u;
alignas(64) std::atomic<uintptr_t> g_cached_detour_isvalid{0u}; // 0=unprobed, 1=none, >1=DetourEventScopeIsValid VA
ckit::jit::TriggerJitRuntimeEnv g_trig_jit_env{};

struct PlanetClassJitEnv {
    uintptr_t eval_v3_va          = 0u; // CIsPlanetClassTrigger::Evaluate (0x1B0AA60)
    uintptr_t switch_start_va     = 0u; // First cmp after `mov ecx, [rcx+0xE8]`
    uintptr_t dynamic_target_va   = 0u; // Dynamic scope-link resolution block
    uintptr_t static_target_va    = 0u; // `mov rcx, rdi; call GetPlanet`
    uintptr_t get_planet_fn_va    = 0u; // CEventScope::GetPlanet (0x0B04F50)
    uintptr_t planet_pool_slot_va = 0u; // &g_PlanetPool
    uintptr_t null_planet_slot_va = 0u; // &g_NullPlanet
};
PlanetClassJitEnv g_pclass_jit_env{};

using FnParForLauncher = uint64_t(__fastcall*)(uint64_t, uint64_t, uint64_t, uint64_t,
                                               uint64_t, uint64_t, uint64_t, uint64_t);
constexpr size_t kMaxParForLaunchers = 24u;
FnParForLauncher      g_orig_parfor_launchers[kMaxParForLaunchers]{};
uint32_t              g_parfor_launcher_rvas[kMaxParForLaunchers]{};
uint32_t              g_parfor_launchers_hooked = 0u;
uint32_t              g_async_ai_dispatch_rva   = 0u;
thread_local uint32_t t_parfor_launcher_depth   = 0u;

template <size_t Idx>
uint64_t __fastcall DetourParForLauncher(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                         uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    const bool track_mt = (g_async_ai_dispatch_rva != 0u && g_parfor_launcher_rvas[Idx] == g_async_ai_dispatch_rva);
    ++t_parfor_launcher_depth;
    if (track_mt) stellaris_engine::EnterParForMtScope();
    stellaris_deep::EnterMainParForScope();
    const uint64_t r = g_orig_parfor_launchers[Idx](a1, a2, a3, a4, a5, a6, a7, a8);
    stellaris_deep::LeaveMainParForScope();
    if (track_mt) stellaris_engine::LeaveParForMtScope();
    if (--t_parfor_launcher_depth == 0u) {
        NotifyModifierBarrier();
        stellaris_lategame::NotifyParForBarrierDone();
        stellaris_deep::NotifyParForBarrierDone();
    }
    return r;
}

constexpr FnParForLauncher kParForLauncherDetours[kMaxParForLaunchers] = {
    &DetourParForLauncher<0>,  &DetourParForLauncher<1>,  &DetourParForLauncher<2>,  &DetourParForLauncher<3>,
    &DetourParForLauncher<4>,  &DetourParForLauncher<5>,  &DetourParForLauncher<6>,  &DetourParForLauncher<7>,
    &DetourParForLauncher<8>,  &DetourParForLauncher<9>,  &DetourParForLauncher<10>, &DetourParForLauncher<11>,
    &DetourParForLauncher<12>, &DetourParForLauncher<13>, &DetourParForLauncher<14>, &DetourParForLauncher<15>,
    &DetourParForLauncher<16>, &DetourParForLauncher<17>, &DetourParForLauncher<18>, &DetourParForLauncher<19>,
    &DetourParForLauncher<20>, &DetourParForLauncher<21>, &DetourParForLauncher<22>, &DetourParForLauncher<23>
};

using FnModGetValue       = int64_t*(__fastcall*)(const uint8_t* self, int64_t* out_val, int32_t mod_id);
using FnEconMod1e5        = int32_t(__fastcall*)(int32_t base_int, const uint8_t* modifier);
using FnModReadMember     = uint8_t(__fastcall*)(void* self, void* reader, int32_t token_id);
using FnRh192Find         = const uint8_t**(__fastcall*)(const uint8_t* table, const uint8_t** out_it, const uint32_t* key_ptr);
using FnTrigEval          = uint8_t(__fastcall*)(void* self, void* scope);
using FnScopeIsValid      = uint8_t(__fastcall*)(void* scope);
using FnCStringAppend     = void*(__fastcall*)(void* cstr, const char* src, size_t len);
using FnMtthEval          = uint8_t(__fastcall*)(uint8_t* self, int64_t* acc, void* scope);
using FnMtthEvalList      = int64_t*(__fastcall*)(const uint8_t* self, int64_t* out_val, void* scope);
using FnMtthEvalSv        = void*(__fastcall*)(const uint8_t* sv, int64_t* out_val, void* scope);
using FnMtthApplyOp       = uint8_t(__fastcall*)(int64_t* acc, int64_t val, uint32_t op, const void* aux);
using FnCModKeysPush      = int32_t*(__fastcall*)(uint8_t* arr, const int32_t* val);
using FnCModAddSingle     = void(__fastcall*)(uint8_t* mod, const void* entry);
using FnCModAddScaled     = void(__fastcall*)(uint8_t* mod, const void* entry, int64_t scale);
using FnDeferredRemove    = void(__fastcall*)(uint8_t* arr, uint64_t key);
using FnDeferredInsert    = void*(__fastcall*)(uint8_t* arr, int32_t idx, const uint8_t* entry);
using FnFindModIdByTok    = int32_t(__fastcall*)(int32_t tok);
using FnStaticModFind     = uint8_t*(__fastcall*)(const uint8_t* db, const uint8_t* name_wrap);
using FnStaticModFindRef  = void(__fastcall*)(uint8_t* out_ref, const uint8_t* name_wrap);
using FnModContainsName   = uint8_t(__fastcall*)(const uint8_t* arr, const uint8_t* name_wrap);
using FnHyperlaneAStar     = int64_t*(__fastcall*)(int64_t* out_ret, const uint8_t* start, const uint8_t* goal, int64_t* out_dist, uint8_t* dist_mat, const uint8_t* heur_mat, uint8_t* jumps_mat);
using FnHyperlaneRowParFor = void(__fastcall*)(uint8_t* ctx);
using FnEconCatTrigMod     = uint8_t(__fastcall*)(const uint8_t* econ_cat, int32_t* out_mod_id, const uint8_t* modifier, int32_t entry_idx, void* scope, const uint8_t* res_obj, uint8_t cat_type, uint8_t sub_idx);

FnModGetValue      g_orig_mod_get_value     = nullptr;
FnEconMod1e5       g_orig_econ_mod_1e5      = nullptr;
FnModReadMember    g_orig_mod_read_member   = nullptr;
FnRh192Find        g_orig_rh192_find        = nullptr;
FnTrigEval         g_orig_trig_eval_prof    = nullptr;
FnTrigEval         g_orig_and_trig_eval     = nullptr;
FnTrigEval         g_orig_or_trig_eval      = nullptr;
FnTrigEval         g_orig_nor_trig_eval     = nullptr;
FnCStringAppend    g_fn_cstring_append      = nullptr;
FnMtthEval         g_orig_mtth_eval         = nullptr;
FnMtthEvalList     g_orig_mtth_eval_list    = nullptr;
FnMtthEvalSv       g_fn_mtth_eval_sv        = nullptr;
FnMtthApplyOp      g_fn_mtth_apply_op       = nullptr;
FnCModKeysPush     g_orig_cmod_keys_push    = nullptr;
FnCModAddSingle    g_orig_cmod_add_single   = nullptr;
FnCModAddScaled    g_orig_cmod_add_scaled   = nullptr;
FnDeferredRemove   g_orig_deferred_remove   = nullptr;
FnDeferredInsert   g_orig_deferred_insert   = nullptr;
FnFindModIdByTok   g_orig_find_mod_id_tok   = nullptr;
FnStaticModFind    g_orig_static_mod_find   = nullptr;
FnStaticModFindRef g_orig_static_mod_ref_a  = nullptr;
FnStaticModFindRef g_orig_static_mod_ref_b  = nullptr;
FnModContainsName  g_orig_mod_contains_name = nullptr;
FnHyperlaneAStar     g_orig_hyperlane_astar      = nullptr;
FnHyperlaneRowParFor g_orig_hyperlane_row_parfor = nullptr;
FnEconCatTrigMod     g_orig_econ_cat_trig_mod    = nullptr;

// Telemetry (cache-line padded + 64-batched TLS updates = zero bus-lock contention!)
uint32_t g_qpc_sites_patched      = 0u;
bool     g_mod_getvalue_hooked    = false;
uint32_t g_jzmc_mutators_hooked   = 0u;
bool     g_jzmc_enabled           = false;
bool     g_econ_1e5_hooked        = false;
bool     g_econ_twin_patched      = false;
bool     g_moddef_index_hooked    = false;
bool     g_reg_moddef_patched     = false;
bool     g_rh192_hooked           = false;
uint32_t g_trigger_hooks_cnt      = 0u;
bool     g_mtth_sfold_hooked      = false;
bool     g_mtth_list_hooked       = false;
bool     g_kswi_flag_patched      = false;
uint32_t g_atomic_zero_skip_cnt   = 0u;
bool     g_clog_fast_nl_patched   = false;
bool     g_reader_var_patched     = false;
bool     g_deferred_ref_hooked    = false;
bool     g_mod_id_by_tok_hooked   = false;
uint32_t g_static_mod_hooks_cnt   = 0u;
bool     g_mod_contains_hooked    = false;
bool     g_ptr_remove_patched     = false;
bool     g_hyperlane_sssp_hooked  = false;
bool     g_hyperlane_allpairs_csr = false;
uint32_t g_loc_dup_hooks_cnt      = 0u;
uint32_t g_parfor_sites_patched   = 0u;
uint32_t g_isqrt_sites_patched    = 0u;
uint32_t g_mapicon_prune_patched  = 0u;
FnMapIconPoolInsert g_fn_mapicon_pool_insert = nullptr;
alignas(64) std::atomic<uint64_t> g_mapicon_prune_calls{0};
alignas(64) std::atomic<uint64_t> g_mapicon_prune_removed{0};

// Vanilla CVariableValue Deferred Modifier Link UAF Guard (variable_value.cpp)
// Paradox forgot to unregister `this` from `g_pDeferredModifierLinks` inside
// `CVariableValue::~CVariableValue`, even though the resolve loop already skips
// `link->m_pVarVal == nullptr`. Nulling dead pointers on destruction is 100%
// bit-exact for live objects and 0-byte RAM after `ClearDeferredModifierLinks`.
using FnVarValDtor  = void(__fastcall*)(void* self);
using FnVarValClear = void(__fastcall*)(void* arr);

struct ScopedSrwExclusive {
    SRWLOCK* lock;
    explicit ScopedSrwExclusive(SRWLOCK* l) noexcept : lock(l) { AcquireSRWLockExclusive(lock); }
    ~ScopedSrwExclusive() noexcept { ReleaseSRWLockExclusive(lock); }
    ScopedSrwExclusive(const ScopedSrwExclusive&) = delete;
    ScopedSrwExclusive& operator=(const ScopedSrwExclusive&) = delete;
};

uint32_t                              g_sim_log_ch                     = eng::log::kInvalidChannel;
bool                                  g_varval_uaf_guard_hooked        = false;
VarValDeferredPtrArray* const*        g_varval_deferred_slot           = nullptr;
FnVarValDtor                          g_orig_varval_dtor               = nullptr;
FnVarValClear                         g_orig_clear_deferred_links      = nullptr;
alignas(64) SRWLOCK                   g_varval_uaf_lock                = SRWLOCK_INIT;
const VarValDeferredPtrArray*         g_varval_indexed_list            = nullptr;
int32_t                               g_varval_indexed_cnt             = 0;
std::atomic<int32_t>                  g_varval_indexed_cnt_atomic{0};
std::atomic<uint32_t>                 g_varval_clearing_depth{0u};
alignas(64) std::atomic<uint64_t>     g_uaf_links_nulled{0u};
std::unordered_map<void*, std::vector<void**>> g_varval_to_links;

void VarValUafResetMapLocked() noexcept {
    std::unordered_map<void*, std::vector<void**>>().swap(g_varval_to_links);
    g_varval_indexed_cnt  = 0;
    g_varval_indexed_list = nullptr;
    g_varval_indexed_cnt_atomic.store(0, std::memory_order_release);
}

void VarValUafOnDestroy(void* self) noexcept {
    ScopedSrwExclusive guard(&g_varval_uaf_lock);
    if (g_varval_clearing_depth.load(std::memory_order_acquire) != 0u) {
        return;
    }
    const VarValDeferredPtrArray* const list = g_varval_deferred_slot ? *g_varval_deferred_slot : nullptr;
    if (!list || list->count <= 0 || !list->data) {
        if (g_varval_indexed_cnt != 0 || !g_varval_to_links.empty()) {
            VarValUafResetMapLocked();
        }
        return;
    }
    try {
        const int32_t cnt = list->count;
        if (list != g_varval_indexed_list || cnt < g_varval_indexed_cnt) {
            g_varval_to_links.clear();
            g_varval_indexed_cnt  = 0;
            g_varval_indexed_list = list;
        }
        void** const data = list->data;
        for (int32_t idx = g_varval_indexed_cnt; idx < cnt; ++idx) {
            void** const link_ptr = static_cast<void**>(data[idx]);
            if (!link_ptr) continue;
            void* const owner = *link_ptr;
            if (!owner) continue;
            g_varval_to_links[owner].push_back(link_ptr);
        }
        g_varval_indexed_cnt  = cnt;
        g_varval_indexed_list = list;
        g_varval_indexed_cnt_atomic.store(cnt, std::memory_order_release);

        auto it = g_varval_to_links.find(self);
        if (it != g_varval_to_links.end()) {
            uint64_t nulled_here = 0u;
            for (void** link_ptr : it->second) {
                if (link_ptr && *link_ptr == self) {
                    *link_ptr = nullptr;
                    ++nulled_here;
                }
            }
            if (nulled_here > 0u) {
                g_uaf_links_nulled.fetch_add(nulled_here, std::memory_order_relaxed);
            }
            g_varval_to_links.erase(it);
        }
    } catch (...) {
        // Destructor hook must never throw; preserve safety by failing open on OOM.
    }
}

void __fastcall DetourVarValDtor(void* self) {
    if (self && g_varval_deferred_slot &&
        g_varval_clearing_depth.load(std::memory_order_acquire) == 0u) {
        const VarValDeferredPtrArray* const list = *g_varval_deferred_slot;
        if ((list && list->count > 0) ||
            g_varval_indexed_cnt_atomic.load(std::memory_order_relaxed) > 0) {
            VarValUafOnDestroy(self);
        }
    }
    if (g_orig_varval_dtor) {
        g_orig_varval_dtor(self);
    }
}

void __fastcall DetourClearDeferredVarValModLinks(void* arr) {
    const bool is_target = (g_varval_deferred_slot != nullptr &&
                            arr != nullptr &&
                            arr == static_cast<void*>(*g_varval_deferred_slot));
    if (is_target) {
        {
            ScopedSrwExclusive guard(&g_varval_uaf_lock);
            g_varval_clearing_depth.fetch_add(1u, std::memory_order_acq_rel);
            VarValUafResetMapLocked();
        }
        if (g_orig_clear_deferred_links) {
            g_orig_clear_deferred_links(arr);
        }
        {
            ScopedSrwExclusive guard(&g_varval_uaf_lock);
            VarValUafResetMapLocked();
            g_varval_clearing_depth.fetch_sub(1u, std::memory_order_acq_rel);
        }
        if (g_sim_log_ch != eng::log::kInvalidChannel) {
            const uint64_t nulled = g_uaf_links_nulled.load(std::memory_order_relaxed);
            char lbuf[192]{};
            _snprintf_s(lbuf, sizeof(lbuf), _TRUNCATE,
                        "[GUARD] varval_uaf_guard: ClearDeferredModifierLinks finished (varval_uaf_nulled=%llu); index reclaimed to 0 B",
                        static_cast<unsigned long long>(nulled));
            eng::log::AppendLine(g_sim_log_ch, lbuf);
        }
        return;
    }
    if (g_orig_clear_deferred_links) {
        g_orig_clear_deferred_links(arr);
    }
}

alignas(64) std::atomic<uint64_t> g_mod_getvalue_calls{0};
alignas(64) std::atomic<uint64_t> g_jzmc_zero_rejects{0};
alignas(64) std::atomic<uint64_t> g_kswi_bloom_rejects{0};
alignas(64) std::atomic<uint64_t> g_kswi_flag_evals{0};
alignas(64) std::atomic<uint64_t> g_econ_1e5_calls{0};
alignas(64) std::atomic<uint64_t> g_econ_twin_calls{0};
alignas(64) std::atomic<uint64_t> g_moddef_neg_fast_hits{0};
alignas(64) std::atomic<uint64_t> g_reg_moddef_calls{0};
alignas(64) std::atomic<uint64_t> g_rh192_calls{0};
alignas(64) std::atomic<uint64_t> g_trigger_fast_evals{0};
alignas(64) std::atomic<uint64_t> g_trigger_scope_elided{0};
alignas(64) std::atomic<uint64_t> g_trigger_jit_hits{0};
alignas(64) std::atomic<uint64_t> g_sfold_nodes_flattened{0};
alignas(64) std::atomic<uint64_t> g_mtth_const_folded{0};
alignas(64) std::atomic<uint64_t> g_mtth_empty_trig_elided{0};
alignas(64) std::atomic<uint64_t> g_clog_fast_nl_calls{0};
alignas(64) std::atomic<uint64_t> g_reader_var_fast_hits{0};
alignas(64) std::atomic<uint64_t> g_deferred_ref_fast_skips{0};
alignas(64) std::atomic<uint64_t> g_hyperlane_sssp_runs{0};
alignas(64) std::atomic<uint64_t> g_hyperlane_cache_hits{0};
alignas(64) std::atomic<uint64_t> g_trig_purity_reordered{0};

// J-ZMC 65536x128B lock-free odd-seq CAS 768-bit 3-hash Bloom shadow: only rejects misses (always reads
// live vals on hit); 768-bit Bloom cuts late-game/modded 150-modifier FP rate from 62.5% -> 8.7%.
constexpr uint32_t kJzmcSlots      = 65536u;
constexpr uint32_t kJzmcMask       = kJzmcSlots - 1u;
constexpr uint32_t kJzmcBloomWords = 12u; // 768 bits = 96 B -> 128 B exact 2-cache-line slot

struct alignas(64) JzmcShadowSlot {
    std::atomic<uint32_t>  seq{0u};
    uint32_t               epoch     = 0u;
    std::atomic<uintptr_t> owner{0u};
    const int32_t*         keys_ptr  = nullptr;
    int32_t                count     = 0;
    int32_t                snap_last = 0;
    uint64_t               bloom[kJzmcBloomWords]{};
};
static_assert(sizeof(JzmcShadowSlot) == 128u, "JzmcShadowSlot must be 128 bytes");

alignas(64) std::atomic<uint32_t> g_jzmc_epoch{1u};
alignas(64) std::atomic<uint32_t> g_session_reset_epoch{1u};
alignas(64) std::atomic<uint32_t> g_cmod_barrier_gen{1u};

bool g_sim_has_avx2 = false;

struct alignas(64) CModMutStripe {
    std::atomic<uint32_t> ver{1u};
};
CModMutStripe g_cmod_mut_stripes[1024]{};

__forceinline uint32_t CModStripeIndex(const void* mod_owner) noexcept {
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(mod_owner) >> 6u) & 1023u;
}

alignas(64) JzmcShadowSlot        g_jzmc_slots[kJzmcSlots]{};

__forceinline uint64_t MixKey64(uint32_t k) noexcept {
    uint64_t h = static_cast<uint64_t>(k) * 0x9E3779B97F4A7C15ULL;
    h ^= (h >> 33u);
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= (h >> 33u);
    return h;
}

__forceinline uint64_t MixKeyU64(uint64_t k) noexcept {
    return stellaris_common::MixHash64(k);
}

__forceinline uint32_t JzmcSlotIndex(const void* owner) noexcept {
    const uintptr_t p = reinterpret_cast<uintptr_t>(owner);
    return static_cast<uint32_t>((p >> 5u) ^ (p >> 21u)) & kJzmcMask;
}

// 768-bit 3-hash Bloom split across 3 x 256-bit sectors (zero modulo, pure bit-shifts)
__forceinline void JzmcBloomSet(uint64_t bl[kJzmcBloomWords], uint32_t k) noexcept {
    const uint64_t h  = MixKey64(k);
    const uint32_t b0 = static_cast<uint32_t>(h) & 255u;
    const uint32_t b1 = static_cast<uint32_t>(h >> 8u) & 255u;
    const uint32_t b2 = static_cast<uint32_t>(h >> 16u) & 255u;
    bl[0u + (b0 >> 6u)] |= (1ULL << (b0 & 63u));
    bl[4u + (b1 >> 6u)] |= (1ULL << (b1 & 63u));
    bl[8u + (b2 >> 6u)] |= (1ULL << (b2 & 63u));
}

__forceinline bool JzmcBloomTest(const uint64_t bl[kJzmcBloomWords], uint32_t k) noexcept {
    const uint64_t h  = MixKey64(k);
    const uint32_t b0 = static_cast<uint32_t>(h) & 255u;
    const uint32_t b1 = static_cast<uint32_t>(h >> 8u) & 255u;
    const uint32_t b2 = static_cast<uint32_t>(h >> 16u) & 255u;
    return (((bl[0u + (b0 >> 6u)] >> (b0 & 63u)) &
             (bl[4u + (b1 >> 6u)] >> (b1 & 63u)) &
             (bl[8u + (b2 >> 6u)] >> (b2 & 63u)) & 1ULL) != 0ULL);
}

template <typename TestFn>
__forceinline bool JzmcCheckOrBuild(const void* mod_owner,
                                    const int32_t* keys,
                                    int32_t count,
                                    TestFn&& test_fn) noexcept {
    if (!mod_owner || !keys || count <= 0) return false;
    const uintptr_t owner_u = reinterpret_cast<uintptr_t>(mod_owner);
    const uint32_t  epoch   = g_jzmc_epoch.load(std::memory_order_relaxed);
    const int32_t   last_k  = keys[count - 1];
    auto& slot = g_jzmc_slots[JzmcSlotIndex(mod_owner)];

    // Single seqlock read path (acquire fences on BOTH sides of payload reads)
    const uint32_t s0 = slot.seq.load(std::memory_order_acquire);
    if ((s0 & 1u) == 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uintptr_t s_owner = slot.owner.load(std::memory_order_relaxed);
        const uint32_t  s_ep    = slot.epoch;
        const int32_t*  s_keys  = slot.keys_ptr;
        const int32_t   s_cnt   = slot.count;
        const int32_t   s_last  = slot.snap_last;
        uint64_t bl[kJzmcBloomWords];
        for (uint32_t wi = 0u; wi < kJzmcBloomWords; ++wi) bl[wi] = slot.bloom[wi];
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_relaxed) == s0 &&
            s_owner == owner_u && s_ep == epoch &&
            s_keys == keys && s_cnt == count && s_last == last_k) {
            return test_fn(bl);
        }
    }

    // Lock-free per-slot CAS populate (2 cache lines = 128B)
    uint32_t s = s0;
    if ((s & 1u) == 0u &&
        slot.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
        slot.owner.store(0u, std::memory_order_relaxed);
        uint64_t bl[kJzmcBloomWords]{};
        for (int32_t i = 0; i < count; ++i) {
            JzmcBloomSet(bl, static_cast<uint32_t>(keys[i]));
        }
        for (uint32_t wi = 0u; wi < kJzmcBloomWords; ++wi) slot.bloom[wi] = bl[wi];
        slot.epoch     = epoch;
        slot.count     = count;
        slot.keys_ptr  = keys;
        slot.snap_last = last_k;
        slot.owner.store(owner_u, std::memory_order_relaxed);
        slot.seq.store(s + 2u, std::memory_order_release);
        return test_fn(bl);
    }
    return true;
}

int32_t* __fastcall DetourCModKeysPush(uint8_t* arr, const int32_t* val) {
    int32_t* ret = g_orig_cmod_keys_push(arr, val);
    if (arr) JzmcInvalidateOwner(arr - 8u);
    return ret;
}

void __fastcall DetourCModAddSingle(uint8_t* mod, const void* entry) {
    if (!mod || !entry || !g_mod_def_db_slot) {
        if (mod) JzmcInvalidateOwner(mod);
        g_orig_cmod_add_single(mod, entry);
        return;
    }
    const uint8_t* db = *g_mod_def_db_slot;
    if (!db) {
        JzmcInvalidateOwner(mod);
        g_orig_cmod_add_single(mod, entry);
        return;
    }
    const auto* ent = reinterpret_cast<const uint8_t*>(entry);
    const int32_t mod_id = *reinterpret_cast<const int32_t*>(ent + 8u);
    if (mod_id < 0 || (g_mod_def_cnt_slot && mod_id >= *g_mod_def_cnt_slot)) {
        JzmcInvalidateOwner(mod);
        g_orig_cmod_add_single(mod, entry);
        return;
    }

    // 1. Scope-mask check BEFORE JzmcInvalidateOwner (matches 0x002C8F52..0x002C8F61)
    const uint32_t db_mask = *reinterpret_cast<const uint32_t*>(
        db + static_cast<int64_t>(mod_id) * 0xB0LL + 0x9CLL);
    if ((*reinterpret_cast<const uint32_t*>(mod + 0xACu) & db_mask) == 0u) {
        return;
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    auto* keys = *reinterpret_cast<int32_t**>(mod + 0x10u);
    if (count > 0 && keys) {
        const int32_t idx = FindInt32KeySimd(keys, count, mod_id);
        if (idx >= 0) {
            auto* vals = *reinterpret_cast<uint8_t**>(mod + 0x38u);
            if (vals) {
                *reinterpret_cast<int64_t*>(vals + static_cast<size_t>(idx) * 16u) +=
                    *reinterpret_cast<const int64_t*>(ent);
                JzmcInvalidateOwner(mod);
                return;
            }
        }
    }

    // 2. Miss fast-path: inline-append when both m_Keys (+0x18/+0x1C) and m_Vals (+0x40/+0x44)
    // have spare capacity (skips dead std::rotate in 0x002D3BA0 & 0x002C9010).
    const int32_t k_cap  = *reinterpret_cast<const int32_t*>(mod + 0x18u);
    const int32_t v_cap  = *reinterpret_cast<const int32_t*>(mod + 0x40u);
    const int32_t v_size = *reinterpret_cast<const int32_t*>(mod + 0x44u);
    auto* vals = *reinterpret_cast<uint8_t**>(mod + 0x38u);
    if (count >= 0 && count < k_cap && v_size >= 0 && v_size < v_cap && keys && vals) {
        keys[count] = mod_id;
        *reinterpret_cast<int32_t*>(mod + 0x1Cu) = count + 1;

        uint8_t* v_slot = vals + static_cast<size_t>(v_size) * 16u;
        *reinterpret_cast<int64_t*>(v_slot + 0x00u)  = *reinterpret_cast<const int64_t*>(ent);
        *reinterpret_cast<int32_t*>(v_slot + 0x08u)  = mod_id;
        *reinterpret_cast<uint32_t*>(v_slot + 0x0Cu) = 0u;
        *reinterpret_cast<int32_t*>(mod + 0x44u)     = v_size + 1;

        // Test-before-set db[mod_id * 0xB0 + 0xA8] |= 0x20000000 (avoids MESI RFO storm)
        auto* flags_ptr = reinterpret_cast<uint32_t*>(
            const_cast<uint8_t*>(db) + static_cast<int64_t>(mod_id) * 0xB0LL + 0xA8LL);
        if ((*flags_ptr & 0x20000000u) == 0u) {
            *flags_ptr |= 0x20000000u;
        }
        JzmcInvalidateOwner(mod);
        return;
    }

    JzmcInvalidateOwner(mod);
    g_orig_cmod_add_single(mod, entry);
}

void __fastcall DetourCModAddScaled(uint8_t* mod, const void* entry, int64_t scale) {
    g_orig_cmod_add_scaled(mod, entry, scale);
    if (mod) JzmcInvalidateOwner(mod);
}

__forceinline void BatchInc64(std::atomic<uint64_t>& dst, uint32_t& local) noexcept {
    const uint32_t n = ++local;
    if (n == 1u) {
        dst.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        dst.fetch_add(64u, std::memory_order_relaxed);
        local = 1u;
    }
}

// Exact signed division by 100,000 matching MSVC magic multiplier 0x29F16B11C6D1E109 + sar 14
__forceinline int64_t Div100000Trunc(int64_t x) noexcept {
    return x / 100000LL;
}

// 1. CModifier::GetValue (0x02D3F00) + CEconomicCategory::TryGetTriggeredModifier (0x0464440)
// 2nd-Call Generation-Stamped TLS Sparse Index + SSE2 4-Wide SIMD Detour
struct CModTlsSparseIndex {
    static constexpr uint32_t kMaxId = 16384u;
    uint32_t*      gen          = nullptr;
    int16_t*       pos          = nullptr;
    uint32_t       cur_gen      = 0u;
    const int32_t* built_keys   = nullptr;
    int32_t        built_count  = 0;
    int32_t        built_k0     = 0;
    int32_t        built_kmid   = 0;
    int32_t        built_klast  = 0;
    uint32_t       built_ver    = 0u;
    uint32_t       built_epoch  = 0u;
    const int32_t* prev_keys    = nullptr;
    int32_t        prev_count   = 0;
    uint32_t       prev_ver     = 0u;

    CModTlsSparseIndex() noexcept = default;
    ~CModTlsSparseIndex() noexcept {
        if (gen) { _aligned_free(gen); gen = nullptr; }
        if (pos) { _aligned_free(pos); pos = nullptr; }
    }
    CModTlsSparseIndex(const CModTlsSparseIndex&) = delete;
    CModTlsSparseIndex& operator=(const CModTlsSparseIndex&) = delete;
};

thread_local CModTlsSparseIndex t_cmod_sparse;

__declspec(noinline) bool BuildCModTlsSparseIndex(CModTlsSparseIndex& st,
                                                  const int32_t* keys,
                                                  int32_t count,
                                                  uint32_t ver,
                                                  uint32_t epoch) noexcept {
    if (!st.gen) {
        void* p = _aligned_malloc(sizeof(uint32_t) * CModTlsSparseIndex::kMaxId, 64u);
        if (!p) return false;
        std::memset(p, 0, sizeof(uint32_t) * CModTlsSparseIndex::kMaxId);
        st.gen = static_cast<uint32_t*>(p);
    }
    if (!st.pos) {
        void* p = _aligned_malloc(sizeof(int16_t) * CModTlsSparseIndex::kMaxId, 64u);
        if (!p) return false;
        st.pos = static_cast<int16_t*>(p);
    }
    uint32_t g = ++st.cur_gen;
    if (g == 0u) {
        std::memset(st.gen, 0, sizeof(uint32_t) * CModTlsSparseIndex::kMaxId);
        g = 1u;
        st.cur_gen = 1u;
    }
    uint32_t* gen_arr = st.gen;
    int16_t*  pos_arr = st.pos;
    for (int32_t i = 0; i < count; ++i) {
        const uint32_t k = static_cast<uint32_t>(keys[i]);
        if (k < CModTlsSparseIndex::kMaxId && gen_arr[k] != g) {
            gen_arr[k] = g;
            pos_arr[k] = static_cast<int16_t>(i);
        }
    }
    st.built_keys  = keys;
    st.built_count = count;
    st.built_k0    = keys[0];
    st.built_kmid  = keys[count >> 1];
    st.built_klast = keys[count - 1];
    st.built_ver   = ver;
    st.built_epoch = epoch;
    return true;
}

__forceinline int32_t FindModKeyWithTlsSparse(const uint8_t* self,
                                              const int32_t* keys,
                                              int32_t count,
                                              int32_t mod_id) noexcept {
    if (count >= 24 && count <= 32767) {
        auto& st = t_cmod_sparse;
        const uint32_t ver   = g_cmod_mut_stripes[CModStripeIndex(self)].ver.load(std::memory_order_relaxed);
        const uint32_t epoch = g_jzmc_epoch.load(std::memory_order_relaxed) ^
                               (g_cmod_barrier_gen.load(std::memory_order_relaxed) * 0x9E3779B1u);
        if (st.built_keys == keys && st.built_count == count &&
            st.built_ver == ver && st.built_epoch == epoch &&
            keys[0] == st.built_k0 && keys[count >> 1] == st.built_kmid && keys[count - 1] == st.built_klast) {
            const uint32_t uid = static_cast<uint32_t>(mod_id);
            if (uid < CModTlsSparseIndex::kMaxId) {
                return (st.gen[uid] == st.cur_gen) ? static_cast<int32_t>(st.pos[uid]) : -1;
            }
            return FindInt32KeySimd(keys, count, mod_id);
        }
        if (st.prev_keys == keys && st.prev_count == count && st.prev_ver == ver) {
            if (BuildCModTlsSparseIndex(st, keys, count, ver, epoch)) {
                const uint32_t uid = static_cast<uint32_t>(mod_id);
                if (uid < CModTlsSparseIndex::kMaxId) {
                    return (st.gen[uid] == st.cur_gen) ? static_cast<int32_t>(st.pos[uid]) : -1;
                }
                return FindInt32KeySimd(keys, count, mod_id);
            }
        } else {
            st.prev_keys  = keys;
            st.prev_count = count;
            st.prev_ver   = ver;
        }
    }
    if (g_jzmc_enabled && count >= 64 && !JzmcMayContainKey(self, keys, count, mod_id)) {
        return -1;
    }
    return FindInt32KeySimd(keys, count, mod_id);
}

int64_t* __fastcall DetourModGetValue(const uint8_t* self, int64_t* out_val, int32_t mod_id) {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x1Cu);
    if (count <= 0) {
        *out_val = 0LL;
        return out_val;
    }
    const auto* keys = *reinterpret_cast<const int32_t* const*>(self + 0x10u);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(self + 0x38u);
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!keys || !vals || !db) {
        return g_orig_mod_get_value(self, out_val, mod_id);
    }

    const int32_t idx = FindModKeyWithTlsSparse(self, keys, count, mod_id);
    if (idx < 0) {
        *out_val = 0LL;
        return out_val;
    }
    int64_t val = vals[static_cast<size_t>(idx) * 2u];
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(
        db + static_cast<int64_t>(mod_id) * 0xB0LL + 0xA8LL);
    if ((flags >> 5u) & 1u) {
        if (val < 0LL) val = 0LL;
        else if (val > 100000LL) val = 100000LL;
    }
    *out_val = val;
    return out_val;
}

uint8_t __fastcall DetourEconCatTrigMod(const uint8_t* econ_cat,
                                        int32_t* out_mod_id,
                                        const uint8_t* modifier,
                                        int32_t entry_idx,
                                        void* scope,
                                        const uint8_t* res_obj,
                                        uint8_t cat_type,
                                        uint8_t sub_idx) {
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!econ_cat || !out_mod_id || !modifier || !res_obj || !db) {
        return g_orig_econ_cat_trig_mod(econ_cat, out_mod_id, modifier, entry_idx, scope, res_obj, cat_type, sub_idx);
    }

    const size_t r10 = static_cast<size_t>(cat_type) * 3u;
    const uint8_t* entry_base = *reinterpret_cast<const uint8_t* const*>(econ_cat + r10 * 8u + 0x110u);
    const uint8_t* entry = entry_base + static_cast<int64_t>(entry_idx) * 0x138LL;
    const int64_t res_id = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(res_obj + 8u));
    const uint8_t* mod_id_tbl = *reinterpret_cast<const uint8_t* const*>(entry + 0x48u);
    const int32_t target_id = *reinterpret_cast<const int32_t*>(
        mod_id_tbl + res_id * 8LL + static_cast<size_t>(sub_idx) * 4u);

    const int32_t count = *reinterpret_cast<const int32_t*>(modifier + 0x1Cu);
    if (count <= 0) {
        *out_mod_id = static_cast<int32_t>(g_econ_cat_inv_id);
        return 0u;
    }
    const auto* keys = *reinterpret_cast<const int32_t* const*>(modifier + 0x10u);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(modifier + 0x38u);
    if (!keys || !vals) {
        return g_orig_econ_cat_trig_mod(econ_cat, out_mod_id, modifier, entry_idx, scope, res_obj, cat_type, sub_idx);
    }

    const int32_t idx = FindModKeyWithTlsSparse(modifier, keys, count, target_id);
    if (idx < 0) {
        *out_mod_id = static_cast<int32_t>(g_econ_cat_inv_id);
        return 0u;
    }

    int64_t val = vals[static_cast<size_t>(idx) * 2u];
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(
        db + static_cast<int64_t>(target_id) * 0xB0LL + 0xA8LL);
    if ((flags >> 5u) & 1u) {
        if (val < 0LL) val = 0LL;
        else if (val > 100000LL) val = 100000LL;
    }
    if (val == 0LL) {
        *out_mod_id = static_cast<int32_t>(g_econ_cat_inv_id);
        return 0u;
    }

    if (g_script_prof_slot && (*g_script_prof_slot == 0u)) {
        const uint8_t* trig = entry + 0x58u;
        const uintptr_t tvt = *reinterpret_cast<const uintptr_t*>(trig);
        using FnTrigV1 = uint8_t(__fastcall*)(const void*, void*);
        const auto fn_v1 = *reinterpret_cast<const FnTrigV1*>(tvt + 8u);
        if (fn_v1(trig, scope)) {
            *out_mod_id = target_id;
            return 1u;
        }
        *out_mod_id = static_cast<int32_t>(g_econ_cat_inv_id);
        return 0u;
    }
    return g_orig_econ_cat_trig_mod(econ_cat, out_mod_id, modifier, entry_idx, scope, res_obj, cat_type, sub_idx);
}

// 2. 1e5 Fixed-Point Economic Modifier Calc (0x0BBDF40) — Single-Pass Dual-Key SSE2
int32_t __fastcall DetourEconMod1e5(int32_t base_int, const uint8_t* modifier) {
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!modifier || !db) {
        return g_orig_econ_mod_1e5(base_int, modifier);
    }

    int32_t count = *reinterpret_cast<const int32_t*>(modifier + 0x1Cu);
    const auto* keys = (count > 0) ? *reinterpret_cast<const int32_t* const*>(modifier + 0x10u) : nullptr;
    const auto* vals = (count > 0) ? *reinterpret_cast<const int64_t* const*>(modifier + 0x38u) : nullptr;
    if (g_jzmc_enabled && count >= 256 && keys &&
        !JzmcMayContainAny2(modifier, keys, count,
                            static_cast<int32_t>(g_econ_mod_id_a),
                            static_cast<int32_t>(g_econ_mod_id_b))) {
        count = 0; // J-ZMC single-probe fast zero-miss reject for both economic modifier keys
    }

    const int64_t  min_clamp = *reinterpret_cast<const int64_t*>(db + g_off_econ_min);
    const uint32_t flags_a   = *reinterpret_cast<const uint32_t*>(db + g_off_econ_flag_a);
    const uint32_t flags_b   = *reinterpret_cast<const uint32_t*>(db + g_off_econ_flag_b);

    return EconMod1e5CalcSimd(base_int,
                              keys,
                              count,
                              vals,
                              min_clamp,
                              flags_a,
                              flags_b,
                              static_cast<int32_t>(g_econ_mod_id_a),
                              static_cast<int32_t>(g_econ_mod_id_b));
}

// g_ModDefDB O(1) incremental token->index map (for ReadMember 0x02D3CD0 & RegisterModDef 0x0403370).
struct ModDefTokenMap {
    SRWLOCK               lock = SRWLOCK_INIT;
    const uint8_t*        snap_data = nullptr;
    int32_t               snap_cnt  = 0;
    uint32_t              mask      = 0u;
    eng::algo::Bitset256  kswi_bloom{};
    std::vector<int32_t>  tok_slots;
    std::vector<int32_t>  idx_slots;
    std::vector<uint8_t>  used;

    void InsertOneLocked(int32_t tok, int32_t def_idx) noexcept {
        kswi_bloom.BloomInsert(MixKey64(static_cast<uint32_t>(tok)));
        uint32_t slot = (static_cast<uint32_t>(tok) * 0x9E3779B1u) & mask;
        while (used[slot]) {
            if (tok_slots[slot] == tok) return; // keep FIRST matching index (matches linear scan!)
            slot = (slot + 1u) & mask;
        }
        used[slot]      = 1u;
        tok_slots[slot] = tok;
        idx_slots[slot] = def_idx;
    }

    void RebuildLocked(const uint8_t* data, int32_t cnt) {
        snap_data = data;
        snap_cnt  = cnt;
        kswi_bloom.Clear();
        if (!data || cnt <= 0) {
            mask = 0u;
            tok_slots.clear();
            idx_slots.clear();
            used.clear();
            return;
        }
        uint32_t cap = 64u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 3u + 32u;
        while (cap < need && cap < (1u << 24u)) cap <<= 1u;
        mask = cap - 1u;
        tok_slots.assign(cap, 0);
        idx_slots.assign(cap, -1);
        used.assign(cap, 0u);

        for (int32_t i = 0; i < cnt; ++i) {
            const int32_t tok = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * 0xB0u + 0x90u);
            InsertOneLocked(tok, i);
        }
    }

    void SyncLocked(const uint8_t* data, int32_t cnt) {
        if (!data || cnt <= 0) {
            RebuildLocked(data, cnt);
            return;
        }
        // Fast O(1) incremental sync when g_ModDefDB appended new entries without reallocating
        if (snap_data == data && cnt > snap_cnt && mask != 0u &&
            static_cast<uint64_t>(cnt) * 10ULL < static_cast<uint64_t>(mask + 1u) * 6ULL) {
            for (int32_t i = snap_cnt; i < cnt; ++i) {
                const int32_t tok = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * 0xB0u + 0x90u);
                InsertOneLocked(tok, i);
            }
            snap_cnt = cnt;
            return;
        }
        RebuildLocked(data, cnt);
    }

    int32_t FindIndex(const uint8_t* data, int32_t cnt, int32_t tok) {
        if (!data || cnt <= 0) return -1;
        AcquireSRWLockShared(&lock);
        if (snap_data == data && snap_cnt == cnt && mask != 0u) {
            // K-SWI L0 32-byte L1 Bloom reject before touching open-addressed hash table
            if (!kswi_bloom.BloomMayContain(MixKey64(static_cast<uint32_t>(tok)))) {
                ReleaseSRWLockShared(&lock);
                thread_local uint32_t t_br = 0u;
                BatchInc64(g_kswi_bloom_rejects, t_br);
                return -1;
            }
            uint32_t slot = (static_cast<uint32_t>(tok) * 0x9E3779B1u) & mask;
            while (used[slot]) {
                if (tok_slots[slot] == tok) {
                    const int32_t res = idx_slots[slot];
                    ReleaseSRWLockShared(&lock);
                    return res;
                }
                slot = (slot + 1u) & mask;
            }
            ReleaseSRWLockShared(&lock);
            return -1;
        }
        ReleaseSRWLockShared(&lock);

        AcquireSRWLockExclusive(&lock);
        if (snap_data != data || snap_cnt != cnt) {
            SyncLocked(data, cnt);
        }
        int32_t res = -1;
        if (mask != 0u) {
            uint32_t slot = (static_cast<uint32_t>(tok) * 0x9E3779B1u) & mask;
            while (used[slot]) {
                if (tok_slots[slot] == tok) { res = idx_slots[slot]; break; }
                slot = (slot + 1u) & mask;
            }
        }
        ReleaseSRWLockExclusive(&lock);
        return res;
    }

    bool Contains(const uint8_t* data, int32_t cnt, int32_t tok) {
        return FindIndex(data, cnt, tok) >= 0;
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        snap_data = nullptr;
        snap_cnt  = 0;
        ReleaseSRWLockExclusive(&lock);
    }
};

ModDefTokenMap g_moddef_tokens;

// Helper called by W^X mid-function stub inside RegisterModifierDefinition (0x0403370)
uint8_t* __fastcall HelperRegisterModDefLookup(uint32_t tok, int32_t* out_cnt) {
    thread_local uint32_t t_cnt = 0u;
    BatchInc64(g_reg_moddef_calls, t_cnt);

    const uint8_t* data = g_mod_def_db_slot  ? *g_mod_def_db_slot  : nullptr;
    const int32_t  cnt  = g_mod_def_cnt_slot ? *g_mod_def_cnt_slot : 0;
    if (out_cnt) *out_cnt = cnt;
    if (!data || cnt <= 0) return nullptr;

    const int32_t idx = g_moddef_tokens.FindIndex(data, cnt, static_cast<int32_t>(tok));
    if (idx < 0 || idx >= cnt) return nullptr;
    // Paranoid verification against live entry before returning mutable pointer
    uint8_t* entry = const_cast<uint8_t*>(data) + static_cast<size_t>(idx) * 0xB0u;
    if (*reinterpret_cast<const uint32_t*>(entry + 0x90u) == tok) {
        return entry;
    }
    g_moddef_tokens.Invalidate();
    const int32_t idx2 = g_moddef_tokens.FindIndex(data, cnt, static_cast<int32_t>(tok));
    if (idx2 >= 0 && idx2 < cnt) {
        uint8_t* entry2 = const_cast<uint8_t*>(data) + static_cast<size_t>(idx2) * 0xB0u;
        if (*reinterpret_cast<const uint32_t*>(entry2 + 0x90u) == tok) {
            return entry2;
        }
    }
    return nullptr;
}

// Helper called by W^X mid-function stub inside pdxmodifier.inl CModifier::ReadMember (0x02D3CFB)
// Accelerates BOTH hits and misses in O(1) with live token verification!
int32_t __fastcall HelperModReadFindIndex(int32_t token_id) {
    const uint8_t* data = g_mod_def_db_slot  ? *g_mod_def_db_slot  : nullptr;
    const int32_t  cnt  = g_mod_def_cnt_slot ? *g_mod_def_cnt_slot : 0;
    if (!data || cnt <= 0) {
        thread_local uint32_t t_neg = 0u;
        BatchInc64(g_moddef_neg_fast_hits, t_neg);
        return -1;
    }
    int32_t idx = g_moddef_tokens.FindIndex(data, cnt, token_id);
    if (idx >= 0 && idx < cnt) {
        if (*reinterpret_cast<const int32_t*>(data + static_cast<size_t>(idx) * 0xB0u + 0x90u) == token_id) {
            return idx;
        }
        g_moddef_tokens.Invalidate();
        idx = g_moddef_tokens.FindIndex(data, cnt, token_id);
        if (idx >= 0 && idx < cnt &&
            *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(idx) * 0xB0u + 0x90u) == token_id) {
            return idx;
        }
    }
    thread_local uint32_t t_neg = 0u;
    BatchInc64(g_moddef_neg_fast_hits, t_neg);
    return -1;
}

// reader.cpp scripted-variable O(1) index (0x1D6BE50, stride 0x158, key @ +0x30) with live verification.
constexpr uint32_t kReaderVarSlots  = 16u;
constexpr uint32_t kReaderVarMask   = kReaderVarSlots - 1u;
constexpr size_t   kReaderVarStride = 0x158u;
constexpr size_t   kReaderVarKeyOff = 0x30u;

struct alignas(64) ReaderVarSlot {
    SRWLOCK              lock       = SRWLOCK_INIT;
    const void*          snap_owner = nullptr;
    const uint8_t*       snap_data  = nullptr;
    int32_t              snap_cnt   = 0;
    int32_t              snap_first = 0;
    int32_t              snap_mid   = 0;
    int32_t              snap_last  = 0;
    uint32_t             mask       = 0u;
    eng::algo::Bitset256 kswi_bloom{};
    std::vector<int32_t> key_slots;
    std::vector<int32_t> idx_slots;
    std::vector<uint8_t> used;

    static __forceinline int32_t ReadKeyAt(const uint8_t* data, int32_t i) noexcept {
        return *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * kReaderVarStride + kReaderVarKeyOff);
    }

    void InsertOneLocked(int32_t key, int32_t idx) noexcept {
        kswi_bloom.BloomInsert(MixKey64(static_cast<uint32_t>(key)));
        uint32_t slot = (static_cast<uint32_t>(key) * 0x9E3779B1u) & mask;
        while (used[slot]) {
            if (key_slots[slot] == key) return; // keep FIRST matching index (matches linear scan!)
            slot = (slot + 1u) & mask;
        }
        used[slot]      = 1u;
        key_slots[slot] = key;
        idx_slots[slot] = idx;
    }

    void RebuildLocked(const void* owner, const uint8_t* data, int32_t cnt) {
        snap_owner = owner;
        snap_data  = data;
        snap_cnt   = cnt;
        kswi_bloom.Clear();
        if (!data || cnt <= 0) {
            mask = 0u;
            snap_first = snap_mid = snap_last = 0;
            key_slots.clear();
            idx_slots.clear();
            used.clear();
            return;
        }
        snap_first = ReadKeyAt(data, 0);
        snap_mid   = ReadKeyAt(data, cnt >> 1);
        snap_last  = ReadKeyAt(data, cnt - 1);

        uint32_t cap = 64u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 3u + 32u;
        while (cap < need && cap < (1u << 22u)) cap <<= 1u;
        mask = cap - 1u;
        key_slots.assign(cap, 0);
        idx_slots.assign(cap, -1);
        used.assign(cap, 0u);

        for (int32_t i = 0; i < cnt; ++i) {
            InsertOneLocked(ReadKeyAt(data, i), i);
        }
    }

    int32_t ProbeLocked(int32_t key) const noexcept {
        if (mask == 0u) return -1;
        if (!kswi_bloom.BloomMayContain(MixKey64(static_cast<uint32_t>(key)))) {
            return -1;
        }
        uint32_t slot = (static_cast<uint32_t>(key) * 0x9E3779B1u) & mask;
        while (used[slot]) {
            if (key_slots[slot] == key) return idx_slots[slot];
            slot = (slot + 1u) & mask;
        }
        return -1;
    }

    int32_t FindIndex(const void* owner, const uint8_t* data, int32_t cnt, int32_t var_id) {
        if (!data || cnt <= 0) return -1;
        const int32_t first_k = ReadKeyAt(data, 0);
        const int32_t mid_k   = ReadKeyAt(data, cnt >> 1);
        const int32_t last_k  = ReadKeyAt(data, cnt - 1);

        AcquireSRWLockShared(&lock);
        if (snap_owner == owner && snap_data == data && snap_cnt == cnt &&
            snap_first == first_k && snap_mid == mid_k && snap_last == last_k && mask != 0u) {
            const int32_t idx = ProbeLocked(var_id);
            ReleaseSRWLockShared(&lock);
            if (idx >= 0 && idx < cnt && ReadKeyAt(data, idx) == var_id) {
                return idx;
            }
            if (idx < 0) return -1;
            // Live key mismatch -> fall through to exclusive rebuild!
        } else {
            ReleaseSRWLockShared(&lock);
        }

        AcquireSRWLockExclusive(&lock);
        // Fast incremental append if same buffer grew and prefix is intact
        if (snap_owner == owner && snap_data == data && cnt > snap_cnt && snap_cnt > 0 &&
            snap_first == first_k && snap_last == ReadKeyAt(data, snap_cnt - 1) && mask != 0u &&
            static_cast<uint64_t>(cnt) * 10ULL < static_cast<uint64_t>(mask + 1u) * 6ULL) {
            for (int32_t i = snap_cnt; i < cnt; ++i) {
                InsertOneLocked(ReadKeyAt(data, i), i);
            }
            snap_cnt  = cnt;
            snap_mid  = mid_k;
            snap_last = last_k;
        } else if (snap_owner != owner || snap_data != data || snap_cnt != cnt ||
                   snap_first != first_k || snap_mid != mid_k || snap_last != last_k || mask == 0u) {
            RebuildLocked(owner, data, cnt);
        }
        int32_t idx = ProbeLocked(var_id);
        if (idx >= 0 && (idx >= cnt || ReadKeyAt(data, idx) != var_id)) {
            RebuildLocked(owner, data, cnt);
            idx = ProbeLocked(var_id);
        }
        ReleaseSRWLockExclusive(&lock);
        return (idx >= 0 && idx < cnt && ReadKeyAt(data, idx) == var_id) ? idx : -1;
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        snap_owner = nullptr;
        snap_data  = nullptr;
        snap_cnt   = 0;
        ReleaseSRWLockExclusive(&lock);
    }
};

ReaderVarSlot g_reader_var_slots[kReaderVarSlots]{};

int32_t FindReaderVarIndexedImpl(const void* owner_arr, const uint8_t* data, int32_t cnt, int32_t var_id) noexcept {
    if (!data || cnt <= 0) return -1;
    if (cnt < 16) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (ReaderVarSlot::ReadKeyAt(data, i) == var_id) return i;
        }
        return -1;
    }
    const uintptr_t p = reinterpret_cast<uintptr_t>(owner_arr);
    const uint32_t si = static_cast<uint32_t>((p >> 4u) ^ (p >> 12u)) & kReaderVarMask;
    const int32_t res = g_reader_var_slots[si].FindIndex(owner_arr, data, cnt, var_id);
    thread_local uint32_t t_rv = 0u;
    BatchInc64(g_reader_var_fast_hits, t_rv);
    return res;
}

int32_t __fastcall HelperReaderVarFindIndex(int32_t var_id, const uint8_t* var_arr) noexcept {
    if (!var_arr) return -1;
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(var_arr + 0x14u);
    if (cnt <= 0) return -1;
    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(var_arr + 0x08u);
    return FindReaderVarIndexedImpl(var_arr, data, cnt, var_id);
}

// Deferred-Ref O(1) key-count index (0x1D74400 + 0x1D749F0): zero FN via mutator hook + recursion guard.
constexpr size_t kDefRefStride = 0xA8u;
constexpr size_t kDefRefKeyOff = 0x60u;

struct DeferredRefKeyIndex {
    SRWLOCK               lock       = SRWLOCK_INIT;
    const void*           snap_arr   = nullptr;
    const uint8_t*        snap_data  = nullptr;
    int32_t               snap_cnt   = 0;
    uint64_t              snap_first = 0ULL;
    uint64_t              snap_last  = 0ULL;
    uint64_t              mut_seq    = 0ULL;
    bool                  dirty      = true;
    uint32_t              mask       = 0u;
    uint32_t              used_slots = 0u;
    eng::algo::Bitset256  kswi_bloom{};
    std::vector<uint64_t> keys;
    std::vector<uint32_t> counts;
    std::vector<uint8_t>  states; // 0=empty, 1=occupied (count may be 0 as tombstone)

    static __forceinline uint64_t ReadKeyAt(const uint8_t* data, int32_t i) noexcept {
        return *reinterpret_cast<const uint64_t*>(data + static_cast<size_t>(i) * kDefRefStride + kDefRefKeyOff);
    }

    void InsertKeyLocked(uint64_t k) noexcept {
        kswi_bloom.BloomInsert(MixKeyU64(k));
        uint32_t slot = static_cast<uint32_t>(MixKeyU64(k)) & mask;
        while (states[slot]) {
            if (keys[slot] == k) {
                ++counts[slot];
                return;
            }
            slot = (slot + 1u) & mask;
        }
        states[slot] = 1u;
        keys[slot]   = k;
        counts[slot] = 1u;
        ++used_slots;
    }

    uint32_t LookupCountLocked(uint64_t k, uint32_t* out_slot = nullptr) const noexcept {
        if (mask == 0u) return 0u;
        if (!kswi_bloom.BloomMayContain(MixKeyU64(k))) {
            return 0u;
        }
        uint32_t slot = static_cast<uint32_t>(MixKeyU64(k)) & mask;
        while (states[slot]) {
            if (keys[slot] == k) {
                if (out_slot) *out_slot = slot;
                return counts[slot];
            }
            slot = (slot + 1u) & mask;
        }
        return 0u;
    }

    void RebuildLocked(const void* arr, const uint8_t* data, int32_t cnt) {
        snap_arr   = arr;
        snap_data  = data;
        snap_cnt   = cnt;
        dirty      = false;
        used_slots = 0u;
        kswi_bloom.Clear();
        if (!data || cnt <= 0) {
            mask = 0u;
            snap_first = snap_last = 0ULL;
            keys.clear();
            counts.clear();
            states.clear();
            return;
        }
        snap_first = ReadKeyAt(data, 0);
        snap_last  = ReadKeyAt(data, cnt - 1);

        uint32_t cap = 128u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 3u + 64u;
        while (cap < need && cap < (1u << 23u)) cap <<= 1u;
        mask = cap - 1u;
        keys.assign(cap, 0ULL);
        counts.assign(cap, 0u);
        states.assign(cap, 0u);

        for (int32_t i = 0; i < cnt; ++i) {
            InsertKeyLocked(ReadKeyAt(data, i));
        }
    }

    void OnInsert(const uint8_t* arr, uint64_t key) {
        AcquireSRWLockExclusive(&lock);
        ++mut_seq;
        if (!dirty && arr == snap_arr && mask != 0u) {
            const int32_t  new_cnt  = *reinterpret_cast<const int32_t*>(arr + 0x14u);
            const uint8_t* new_data = *reinterpret_cast<const uint8_t* const*>(arr + 0x08u);
            if (new_data && new_cnt == snap_cnt + 1 &&
                static_cast<uint64_t>(used_slots + 1u) * 10ULL < static_cast<uint64_t>(mask + 1u) * 6ULL) {
                InsertKeyLocked(key);
                snap_data  = new_data;
                snap_cnt   = new_cnt;
                snap_first = ReadKeyAt(new_data, 0);
                snap_last  = ReadKeyAt(new_data, new_cnt - 1);
                ReleaseSRWLockExclusive(&lock);
                return;
            }
        }
        dirty = true;
        ReleaseSRWLockExclusive(&lock);
    }

    // Returns 0 if key is provably absent (caller can skip O(N) reverse scan safely!),
    // otherwise returns expected live count (>0) and writes mut_seq for post-remove O(1) update.
    uint32_t CheckOrRebuildBeforeRemove(const void* arr,
                                        const uint8_t* data,
                                        int32_t cnt,
                                        uint64_t key,
                                        uint64_t& out_seq) {
        const uint64_t first_k = ReadKeyAt(data, 0);
        const uint64_t last_k  = ReadKeyAt(data, cnt - 1);

        AcquireSRWLockShared(&lock);
        if (!dirty && snap_arr == arr && snap_data == data && snap_cnt == cnt &&
            snap_first == first_k && snap_last == last_k && mask != 0u) {
            const uint32_t c = LookupCountLocked(key);
            out_seq = mut_seq;
            ReleaseSRWLockShared(&lock);
            return c;
        }
        ReleaseSRWLockShared(&lock);

        AcquireSRWLockExclusive(&lock);
        if (dirty || snap_arr != arr || snap_data != data || snap_cnt != cnt ||
            snap_first != first_k || snap_last != last_k || mask == 0u) {
            RebuildLocked(arr, data, cnt);
        }
        const uint32_t c = LookupCountLocked(key);
        out_seq = mut_seq;
        ReleaseSRWLockExclusive(&lock);
        return c;
    }

    void OnAfterRemove(const uint8_t* arr, uint64_t key, int32_t old_cnt, uint32_t expected_removed, uint64_t seq0) {
        AcquireSRWLockExclusive(&lock);
        if (!dirty && arr == snap_arr && mut_seq == seq0 && mask != 0u) {
            const int32_t  new_cnt  = *reinterpret_cast<const int32_t*>(arr + 0x14u);
            const uint8_t* new_data = *reinterpret_cast<const uint8_t* const*>(arr + 0x08u);
            if (new_cnt == old_cnt - static_cast<int32_t>(expected_removed)) {
                uint32_t slot = 0u;
                if (LookupCountLocked(key, &slot) == expected_removed) {
                    counts[slot] = 0u;
                    snap_data    = new_data;
                    snap_cnt     = new_cnt;
                    snap_first   = (new_data && new_cnt > 0) ? ReadKeyAt(new_data, 0) : 0ULL;
                    snap_last    = (new_data && new_cnt > 0) ? ReadKeyAt(new_data, new_cnt - 1) : 0ULL;
                    ++mut_seq;
                    ReleaseSRWLockExclusive(&lock);
                    return;
                }
            }
        }
        dirty = true;
        ++mut_seq;
        ReleaseSRWLockExclusive(&lock);
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        dirty = true;
        ++mut_seq;
        ReleaseSRWLockExclusive(&lock);
    }
};

DeferredRefKeyIndex         g_defref_index;
std::atomic<uint32_t>       g_defref_in_orig{0u};

void* __fastcall DetourDeferredRefInsert(uint8_t* arr, int32_t idx, const uint8_t* entry) {
    const uint64_t key = entry ? *reinterpret_cast<const uint64_t*>(entry + kDefRefKeyOff) : 0ULL;
    void* ret = g_orig_deferred_insert(arr, idx, entry);
    if (arr && entry) {
        g_defref_index.OnInsert(arr, key);
    } else {
        g_defref_index.Invalidate();
    }
    return ret;
}

void __fastcall DetourDeferredRefRemove(uint8_t* arr, uint64_t key) {
    if (!arr) return;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (cnt <= 0) return;

    // Never touch index during nested recursive destructor calls or tiny arrays
    if (cnt < 16 || g_defref_in_orig.load(std::memory_order_acquire) != 0u) {
        g_defref_in_orig.fetch_add(1u, std::memory_order_acq_rel);
        g_orig_deferred_remove(arr, key);
        g_defref_in_orig.fetch_sub(1u, std::memory_order_release);
        g_defref_index.Invalidate();
        return;
    }

    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(arr + 0x08u);
    if (!data) {
        g_orig_deferred_remove(arr, key);
        g_defref_index.Invalidate();
        return;
    }

    uint64_t seq0 = 0ULL;
    const uint32_t match_cnt = g_defref_index.CheckOrRebuildBeforeRemove(arr, data, cnt, key, seq0);
    if (match_cnt == 0u) {
        thread_local uint32_t t_skip = 0u;
        BatchInc64(g_deferred_ref_fast_skips, t_skip);
        return;
    }

    g_defref_in_orig.fetch_add(1u, std::memory_order_acq_rel);
    g_orig_deferred_remove(arr, key);
    g_defref_in_orig.fetch_sub(1u, std::memory_order_release);
    g_defref_index.OnAfterRemove(arr, key, cnt, match_cnt, seq0);
}

// Startup O(1) name/token indexes (FindModIdByToken, StaticModDB, ModContainsName, GlobalRegistry::Remove).
int32_t __fastcall DetourFindModIdByToken(int32_t tok) {
    const uint8_t* data = g_mod_def_db_slot  ? *g_mod_def_db_slot  : nullptr;
    const int32_t  cnt  = g_mod_def_cnt_slot ? *g_mod_def_cnt_slot : 0;
    if (!data || cnt <= 0) return 0x7FFFFFFF;

    int32_t idx = g_moddef_tokens.FindIndex(data, cnt, tok);
    if (idx >= 0 && idx < cnt) {
        const uint8_t* entry = data + static_cast<size_t>(idx) * 0xB0u;
        if (*reinterpret_cast<const int32_t*>(entry + 0x90u) == tok) {
            return *reinterpret_cast<const int32_t*>(entry + 0x94u);
        }
        g_moddef_tokens.Invalidate();
        idx = g_moddef_tokens.FindIndex(data, cnt, tok);
        if (idx >= 0 && idx < cnt) {
            const uint8_t* entry2 = data + static_cast<size_t>(idx) * 0xB0u;
            if (*reinterpret_cast<const int32_t*>(entry2 + 0x90u) == tok) {
                return *reinterpret_cast<const int32_t*>(entry2 + 0x94u);
            }
        }
    }
    return 0x7FFFFFFF;
}

__forceinline uint64_t HashStrFnv1a64(const char* s, size_t len) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0u; i < len; ++i) {
        h ^= static_cast<uint8_t>(s[i]);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

__forceinline void ReadMsvcStdString(const uint8_t* s_ptr, const char*& out_data, size_t& out_len) noexcept {
    out_len = *reinterpret_cast<const size_t*>(s_ptr + 0x10u);
    const size_t cap = *reinterpret_cast<const size_t*>(s_ptr + 0x18u);
    out_data = (cap >= 0x10u) ? *reinterpret_cast<const char* const*>(s_ptr)
                              : reinterpret_cast<const char*>(s_ptr);
}

struct StaticModNameIndex {
    SRWLOCK                lock       = SRWLOCK_INIT;
    const void*            snap_db    = nullptr;
    uint8_t* const*        snap_data  = nullptr;
    int32_t                snap_cnt   = 0;
    uint8_t*               snap_first = nullptr;
    uint8_t*               snap_last  = nullptr;
    uint32_t               mask       = 0u;
    std::vector<uint64_t>  hashes;
    std::vector<int32_t>   indices;

    void InsertOneLocked(uint8_t* const* data, int32_t i) noexcept {
        uint8_t* obj = data[i];
        if (!obj) return;
        const char* s = nullptr;
        size_t slen = 0u;
        ReadMsvcStdString(obj + 0x20u, s, slen);
        const uint64_t h = HashStrFnv1a64(s, slen);
        uint32_t slot = static_cast<uint32_t>(h ^ (h >> 32u)) & mask;
        while (hashes[slot] != 0ULL) {
            if (hashes[slot] == h) {
                uint8_t* ex = data[indices[slot]];
                const char* es = nullptr;
                size_t elen = 0u;
                ReadMsvcStdString(ex + 0x20u, es, elen);
                if (elen == slen && (slen == 0u || std::memcmp(es, s, slen) == 0)) {
                    return; // keep first match
                }
            }
            slot = (slot + 1u) & mask;
        }
        hashes[slot]  = h;
        indices[slot] = i;
    }

    void RebuildLocked(const void* db, uint8_t* const* data, int32_t cnt) {
        snap_db   = db;
        snap_data = data;
        snap_cnt  = cnt;
        if (!data || cnt <= 0) {
            mask = 0u;
            snap_first = snap_last = nullptr;
            hashes.clear();
            indices.clear();
            return;
        }
        snap_first = data[0];
        snap_last  = data[cnt - 1];
        uint32_t cap = 64u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 3u + 32u;
        while (cap < need && cap < (1u << 22u)) cap <<= 1u;
        mask = cap - 1u;
        hashes.assign(cap, 0ULL);
        indices.assign(cap, -1);
        for (int32_t i = 0; i < cnt; ++i) {
            InsertOneLocked(data, i);
        }
    }

    uint8_t* ProbeLocked(uint8_t* const* data, int32_t cnt, const char* key, size_t klen, uint64_t h) const noexcept {
        if (mask == 0u) return nullptr;
        uint32_t slot = static_cast<uint32_t>(h ^ (h >> 32u)) & mask;
        while (hashes[slot] != 0ULL) {
            if (hashes[slot] == h) {
                const int32_t idx = indices[slot];
                if (idx >= 0 && idx < cnt) {
                    uint8_t* obj = data[idx];
                    if (obj) {
                        const char* os = nullptr;
                        size_t olen = 0u;
                        ReadMsvcStdString(obj + 0x20u, os, olen);
                        if (olen == klen && (klen == 0u || std::memcmp(os, key, klen) == 0)) {
                            return obj;
                        }
                    }
                }
            }
            slot = (slot + 1u) & mask;
        }
        return nullptr;
    }

    uint8_t* Find(const void* db, uint8_t* const* data, int32_t cnt, const char* key, size_t klen) {
        if (!data || cnt <= 0) return nullptr;
        const uint64_t h = HashStrFnv1a64(key, klen);
        uint8_t* const f0 = data[0];
        uint8_t* const fl = data[cnt - 1];

        AcquireSRWLockShared(&lock);
        if (snap_db == db && snap_data == data && snap_cnt == cnt &&
            snap_first == f0 && snap_last == fl && mask != 0u) {
            uint8_t* res = ProbeLocked(data, cnt, key, klen, h);
            ReleaseSRWLockShared(&lock);
            return res;
        }
        ReleaseSRWLockShared(&lock);

        AcquireSRWLockExclusive(&lock);
        if (snap_db == db && snap_data == data && cnt > snap_cnt && snap_cnt > 0 &&
            snap_first == f0 && snap_last == data[snap_cnt - 1] && mask != 0u &&
            static_cast<uint64_t>(cnt) * 10ULL < static_cast<uint64_t>(mask + 1u) * 6ULL) {
            for (int32_t i = snap_cnt; i < cnt; ++i) {
                InsertOneLocked(data, i);
            }
            snap_cnt  = cnt;
            snap_last = fl;
        } else if (snap_db != db || snap_data != data || snap_cnt != cnt ||
                   snap_first != f0 || snap_last != fl || mask == 0u) {
            RebuildLocked(db, data, cnt);
        }
        uint8_t* res = ProbeLocked(data, cnt, key, klen, h);
        ReleaseSRWLockExclusive(&lock);
        return res;
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        snap_db   = nullptr;
        snap_data = nullptr;
        snap_cnt  = 0;
        ReleaseSRWLockExclusive(&lock);
    }
};

StaticModNameIndex g_static_mod_names;

__forceinline uint8_t* FindStaticModByNameFast(const uint8_t* db, const uint8_t* name_wrap) {
    uint8_t* const inv = g_static_mod_invalid_slot ? *g_static_mod_invalid_slot : nullptr;
    if (!db || !name_wrap) return inv;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(db + 0x64u);
    if (cnt <= 0) return inv;
    uint8_t* const* data = *reinterpret_cast<uint8_t* const* const*>(db + 0x58u);
    if (!data) return inv;

    const char* key = nullptr;
    size_t klen = 0u;
    ReadMsvcStdString(name_wrap + 0x10u, key, klen);

    uint8_t* obj = nullptr;
    if (cnt < 16) {
        for (int32_t i = 0; i < cnt; ++i) {
            uint8_t* cand = data[i];
            if (!cand) continue;
            const char* os = nullptr;
            size_t olen = 0u;
            ReadMsvcStdString(cand + 0x20u, os, olen);
            if (olen == klen && (klen == 0u || std::memcmp(os, key, klen) == 0)) {
                obj = cand;
                break;
            }
        }
    } else {
        obj = g_static_mod_names.Find(db, data, cnt, key, klen);
    }
    if (obj && obj[0x71u] == 0u) {
        return obj;
    }
    return inv;
}

uint8_t* __fastcall DetourStaticModFindByName(const uint8_t* db, const uint8_t* name_wrap) {
    if (!g_static_mod_invalid_slot) {
        return g_orig_static_mod_find(db, name_wrap);
    }
    return FindStaticModByNameFast(db, name_wrap);
}

void __fastcall DetourStaticModFindRefA(uint8_t* out_ref, const uint8_t* name_wrap) {
    const uint8_t* db = g_static_mod_db_slot ? *g_static_mod_db_slot : nullptr;
    if (!db || !out_ref || !g_static_mod_invalid_slot) {
        g_orig_static_mod_ref_a(out_ref, name_wrap);
        return;
    }
    uint8_t* obj = FindStaticModByNameFast(db, name_wrap);
    auto** slot = *reinterpret_cast<uint8_t***>(out_ref + 8u);
    *slot = obj;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(obj);
    reinterpret_cast<void(__fastcall*)(void*)>(*reinterpret_cast<const uintptr_t*>(vtbl + 8u))(obj);
}

void __fastcall DetourStaticModFindRefB(uint8_t* out_ref, const uint8_t* name_wrap) {
    const uint8_t* db = g_static_mod_db_slot ? *g_static_mod_db_slot : nullptr;
    if (!db || !out_ref || !g_static_mod_invalid_slot) {
        g_orig_static_mod_ref_b(out_ref, name_wrap);
        return;
    }
    uint8_t* obj = FindStaticModByNameFast(db, name_wrap);
    auto* base = *reinterpret_cast<uint8_t**>(out_ref + 8u);
    *reinterpret_cast<uint8_t**>(base + 0x78u) = obj;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(obj);
    reinterpret_cast<void(__fastcall*)(void*)>(*reinterpret_cast<const uintptr_t*>(vtbl + 8u))(obj);
}

// ModContainsName (0x004070C0) O(1) snapshot-verified hash index
struct ModContainsIndex {
    SRWLOCK                lock       = SRWLOCK_INIT;
    const void*            snap_arr   = nullptr;
    const uint8_t* const*  snap_data  = nullptr;
    int32_t                snap_cnt   = 0;
    const uint8_t*         snap_first = nullptr;
    const uint8_t*         snap_last  = nullptr;
    uint32_t               mask       = 0u;
    std::vector<uint64_t>  hashes;
    std::vector<int32_t>   indices;

    static __forceinline bool ReadEntryStr(const uint8_t* e, const char*& out_s, size_t& out_len) noexcept {
        if (!e || e[8] == 0u) return false;
        const uint8_t* p = *reinterpret_cast<const uint8_t* const*>(e);
        if (!p) return false;
        ReadMsvcStdString(p - 0x58u, out_s, out_len);
        return true;
    }

    void RebuildLocked(const void* arr, const uint8_t* const* data, int32_t cnt) {
        snap_arr  = arr;
        snap_data = data;
        snap_cnt  = cnt;
        if (!data || cnt <= 0) {
            mask = 0u;
            snap_first = snap_last = nullptr;
            hashes.clear();
            indices.clear();
            return;
        }
        snap_first = data[0];
        snap_last  = data[cnt - 1];
        uint32_t cap = 64u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 3u + 32u;
        while (cap < need && cap < (1u << 22u)) cap <<= 1u;
        mask = cap - 1u;
        hashes.assign(cap, 0ULL);
        indices.assign(cap, -1);
        for (int32_t i = 0; i < cnt; ++i) {
            const char* s = nullptr;
            size_t slen = 0u;
            if (!ReadEntryStr(data[i], s, slen)) continue;
            const uint64_t h = HashStrFnv1a64(s, slen);
            uint32_t slot = static_cast<uint32_t>(h ^ (h >> 32u)) & mask;
            while (hashes[slot] != 0ULL) {
                slot = (slot + 1u) & mask;
            }
            hashes[slot]  = h;
            indices[slot] = i;
        }
    }

    bool ProbeLocked(const uint8_t* const* data, int32_t cnt, const char* key, size_t klen, uint64_t h) const noexcept {
        if (mask == 0u) return false;
        uint32_t slot = static_cast<uint32_t>(h ^ (h >> 32u)) & mask;
        while (hashes[slot] != 0ULL) {
            if (hashes[slot] == h) {
                const int32_t idx = indices[slot];
                if (idx >= 0 && idx < cnt) {
                    const char* os = nullptr;
                    size_t olen = 0u;
                    if (ReadEntryStr(data[idx], os, olen) &&
                        olen == klen && (klen == 0u || std::memcmp(os, key, klen) == 0)) {
                        return true;
                    }
                }
            }
            slot = (slot + 1u) & mask;
        }
        return false;
    }

    bool Contains(const void* arr, const uint8_t* const* data, int32_t cnt, const char* key, size_t klen) {
        if (!data || cnt <= 0) return false;
        const uint64_t h = HashStrFnv1a64(key, klen);
        const uint8_t* const f0 = data[0];
        const uint8_t* const fl = data[cnt - 1];

        AcquireSRWLockShared(&lock);
        if (snap_arr == arr && snap_data == data && snap_cnt == cnt &&
            snap_first == f0 && snap_last == fl && mask != 0u) {
            const bool hit = ProbeLocked(data, cnt, key, klen, h);
            ReleaseSRWLockShared(&lock);
            return hit;
        }
        ReleaseSRWLockShared(&lock);

        AcquireSRWLockExclusive(&lock);
        if (snap_arr != arr || snap_data != data || snap_cnt != cnt ||
            snap_first != f0 || snap_last != fl || mask == 0u) {
            RebuildLocked(arr, data, cnt);
        }
        const bool hit = ProbeLocked(data, cnt, key, klen, h);
        ReleaseSRWLockExclusive(&lock);
        return hit;
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        snap_arr  = nullptr;
        snap_data = nullptr;
        snap_cnt  = 0;
        ReleaseSRWLockExclusive(&lock);
    }
};

ModContainsIndex g_mod_contains_idx;

uint8_t __fastcall DetourModContainsName(const uint8_t* arr, const uint8_t* name_wrap) {
    if (!arr || !name_wrap) return 0u;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (cnt <= 0) return 0u;
    const auto* data = *reinterpret_cast<const uint8_t* const* const*>(arr + 8u);
    if (!data) return 0u;
    if (cnt < 16) {
        return g_orig_mod_contains_name(arr, name_wrap);
    }
    const char* key = nullptr;
    size_t klen = 0u;
    ReadMsvcStdString(name_wrap + 0x10u, key, klen);
    return g_mod_contains_idx.Contains(arr, data, cnt, key, klen) ? 1u : 0u;
}

// GlobalRegistry::Remove (0x0043C010) baseline-SSE2 pointer search + memmove helper
void __fastcall HelperPtrArrayRemoveFast(uint8_t* reg, const void* target) noexcept {
    if (!reg) return;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(reg + 0x14u);
    if (cnt <= 0) return;
    void** arr = *reinterpret_cast<void***>(reg + 0x08u);
    if (!arr) return;

    const int32_t idx = FindPtrIndexSse2(arr, cnt, target);
    if (idx < 0) return;

    const int32_t tail = *reinterpret_cast<const int32_t*>(reg + 0x68u);
    if (idx >= cnt - tail) {
        *reinterpret_cast<int32_t*>(reg + 0x68u) = tail - 1;
    }
    const int32_t move_cnt = cnt - idx - 1;
    if (move_cnt > 0) {
        std::memmove(arr + idx, arr + idx + 1, static_cast<size_t>(move_cnt) * sizeof(void*));
    }
    *reinterpret_cast<int32_t*>(reg + 0x14u) = cnt - 1;
}

// Hyperlane A* (0x00B4BDD0) -> generation-stamped single-source Dijkstra.
constexpr int64_t kHyperlaneUnreachable = -100000LL;

struct HyperlaneSsspTls {
    int32_t                       cached_V          = 0;
    int32_t                       cached_start_id   = -1;
    int32_t                       cached_last_goal  = -1;
    const void*                   cached_dist_mat   = nullptr;
    const int64_t*                cached_dist_data  = nullptr;
    const void*                   cached_jumps_mat  = nullptr;
    const uint16_t*               cached_jumps_data = nullptr;
    uint64_t                      cached_tsc        = 0ULL;
    uint64_t                      probe_idx         = ~0ULL;
    int64_t                       probe_val         = kHyperlaneUnreachable;

    algo_core::CsrDijkstraScratch dijkstra{};
    std::vector<const uint8_t*>   star_ptrs;

    void EnsureCapacity(int32_t v) {
        const uint32_t nu = static_cast<uint32_t>(v);
        dijkstra.EnsureCapacity(nu);
        if (star_ptrs.size() < static_cast<size_t>(nu)) {
            star_ptrs.resize(static_cast<size_t>(nu));
        }
    }
};

thread_local HyperlaneSsspTls t_hl_sssp;
uint64_t g_hl_cache_ttl_tsc = 150000000ULL; // ~50 ms @ 3 GHz

__forceinline size_t TriMatrixIdx(const uint32_t* row_off, int32_t a, int32_t b) noexcept {
    const uint32_t lo = static_cast<uint32_t>((a < b) ? a : b);
    const uint32_t hi = static_cast<uint32_t>((a < b) ? b : a);
    return static_cast<size_t>(row_off[lo] - lo - 1u + hi);
}

bool RunHyperlaneDijkstra(HyperlaneSsspTls& st,
                          const uint8_t* db,
                          const uint8_t* invalid_obj,
                          const uint8_t* start,
                          int32_t start_id,
                          int32_t num_stars,
                          uint32_t& out_ep) noexcept {
    const uint32_t db_cap   = *reinterpret_cast<const uint32_t*>(db + 0x20u);
    const uint8_t* db_slots = *reinterpret_cast<const uint8_t* const*>(db + 0x18u);
    if (!db_slots) return false;

    st.EnsureCapacity(num_stars);
    auto& dj = st.dijkstra;
    const uint32_t ep = dj.NextEpoch();
    out_ep = ep;

    uint32_t*       seen      = dj.seen_epoch.data();
    uint8_t*        settled   = dj.settled.data();
    int64_t*        dist      = dj.dist.data();
    uint32_t*       hops      = dj.hops.data();
    int32_t*        heap_pos  = dj.heap_pos.data();
    const uint8_t** star_ptrs = st.star_ptrs.data();

    const uint32_t su = static_cast<uint32_t>(start_id);
    seen[su]      = ep;
    settled[su]   = 0u;
    dist[su]      = 0LL;
    hops[su]      = 0u;
    heap_pos[su]  = -1;
    star_ptrs[su] = start;
    int32_t heap_sz = 0;
    dj.PushOrDecrease(su, 0LL, 0u, heap_sz);

    while (heap_sz > 0) {
        const algo_core::CsrDijkstraScratch::HeapItem top = dj.PopMin(heap_sz);
        const uint32_t u = top.node;
        if (settled[u]) continue;
        settled[u] = 1u;

        const uint8_t* u_star = star_ptrs[u];
        if (!u_star) continue;

        const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(u_star + 0x65Cu);
        if (edge_cnt <= 0) continue;
        const uint8_t* edges = *reinterpret_cast<const uint8_t* const*>(u_star + 0x650u);
        if (!edges) continue;

        const int64_t  u_dist = top.dist;
        const uint32_t nh     = top.hops + 1u;
        for (int32_t e = 0; e < edge_cnt; ++e) {
            const uint8_t* ep_ptr = edges + static_cast<size_t>(e) * 0x20u;
            const uint32_t raw_id = *reinterpret_cast<const uint32_t*>(ep_ptr + 8u);
            const int64_t  w_cost = *reinterpret_cast<const int64_t*>(ep_ptr + 0x10u);
            if (w_cost < 0LL) {
                return false;
            }

            const uint32_t idx = raw_id & 0xFFFFFFu;
            const uint8_t* nbr = invalid_obj;
            if (idx < db_cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    db_slots + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 8u) == raw_id) {
                    nbr = cand;
                }
            }
            const int32_t v = static_cast<int32_t>(
                static_cast<int16_t>(*reinterpret_cast<const uint16_t*>(nbr + 8u)));
            if (v < 0 || v >= num_stars) continue;

            const uint32_t vu = static_cast<uint32_t>(v);
            const int64_t  nd = u_dist + w_cost;
            if (seen[vu] != ep) {
                seen[vu]      = ep;
                settled[vu]   = 0u;
                dist[vu]      = nd;
                hops[vu]      = nh;
                heap_pos[vu]  = -1;
                star_ptrs[vu] = nbr;
                dj.PushOrDecrease(vu, nd, nh, heap_sz);
            } else if (!settled[vu] && (nd < dist[vu] || (nd == dist[vu] && nh < hops[vu]))) {
                dist[vu]      = nd;
                hops[vu]      = nh;
                star_ptrs[vu] = nbr;
                dj.PushOrDecrease(vu, nd, nh, heap_sz);
            }
        }
    }
    return true;
}

// Single-claim Hyperlane Row ParFor (0x00B4D4E0): first worker claims [start_b..total) and runs Dijkstra once.
void __fastcall DetourHyperlaneRowParFor(uint8_t* ctx) {
    if (!ctx || !g_galactic_obj_db_slot || !g_invalid_galactic_slot) {
        g_orig_hyperlane_row_parfor(ctx);
        return;
    }
    const int32_t total = *reinterpret_cast<const int32_t*>(ctx + 0x18u);
    if (total <= 0) return;

    const uint8_t* db          = *g_galactic_obj_db_slot;
    const uint8_t* invalid_obj = *g_invalid_galactic_slot;
    const uint8_t* payload     = *reinterpret_cast<const uint8_t* const*>(ctx + 0x28u);
    if (!db || !invalid_obj || !payload) {
        g_orig_hyperlane_row_parfor(ctx);
        return;
    }
    uint8_t*       dist_mat   = *reinterpret_cast<uint8_t* const*>(payload + 0x00u);
    const uint8_t* heur_mat   = *reinterpret_cast<const uint8_t* const*>(payload + 0x08u);
    uint8_t*       jumps_mat  = *reinterpret_cast<uint8_t* const*>(payload + 0x10u);
    const uint8_t* stars_arr  = *reinterpret_cast<const uint8_t* const*>(payload + 0x18u);
    const uint8_t* start_star = *reinterpret_cast<const uint8_t* const*>(payload + 0x20u);
    if (!dist_mat || !jumps_mat || !stars_arr || !start_star) {
        g_orig_hyperlane_row_parfor(ctx);
        return;
    }

    const int32_t num_stars = *reinterpret_cast<const int32_t*>(db + 0x24u) + 1;
    const int32_t start_id  = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(start_star + 8u) & 0xFFFFFFu);
    if (num_stars <= 0 || num_stars > 32767 || start_id < 0 || start_id >= num_stars) {
        g_orig_hyperlane_row_parfor(ctx);
        return;
    }

    int64_t*        dist_data  = *reinterpret_cast<int64_t**>(dist_mat + 8u);
    const uint32_t* dist_rows  = *reinterpret_cast<const uint32_t* const*>(dist_mat + 0x20u);
    uint16_t*       jumps_data = *reinterpret_cast<uint16_t**>(jumps_mat + 8u);
    const uint32_t* jumps_rows = *reinterpret_cast<const uint32_t* const*>(jumps_mat + 0x20u);
    const uint8_t* const* stars_data = *reinterpret_cast<const uint8_t* const* const*>(stars_arr + 8u);
    if (!dist_data || !dist_rows || !jumps_data || !jumps_rows || !stars_data) {
        g_orig_hyperlane_row_parfor(ctx);
        return;
    }

    // Atomically claim the entire remaining row [start_b .. total).
    // Workers #2..#7 see prev >= total and exit immediately (ParallelFor barrier still waits for Worker #1!).
    const int32_t start_b = static_cast<int32_t>(
        _InterlockedExchange(reinterpret_cast<volatile LONG*>(ctx), static_cast<LONG>(total)));
    if (start_b >= total) {
        return;
    }

    if (*reinterpret_cast<const int32_t*>(start_star + 0x65Cu) <= 0) {
        return; // isolated start star: all targets remain kHyperlaneUnreachable (-100000)
    }

    int64_t* const dist_row = dist_data + dist_rows[start_id];
    const int32_t  base_idx = start_id + 1;

    // Quick pre-scan: skip Dijkstra entirely if no goal in [start_b..total) needs computation
    bool any_pending = false;
    for (int32_t b = start_b; b < total; ++b) {
        const uint8_t* goal = stars_data[base_idx + b];
        if (!goal || *reinterpret_cast<const int32_t*>(goal + 0x65Cu) == 0) continue;
        const int32_t goal_id = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(goal + 8u) & 0xFFFFFFu);
        if (dist_row[goal_id - start_id - 1] == kHyperlaneUnreachable) {
            any_pending = true;
            break;
        }
    }
    if (!any_pending) {
        return;
    }

    auto& st = t_hl_sssp;
    uint32_t ep = 0u;
    if (!RunHyperlaneDijkstra(st, db, invalid_obj, start_star, start_id, num_stars, ep)) {
        // Fallback (e.g. negative edge weight): evaluate remaining claimed items via original A*
        st.cached_start_id = -1;
        for (int32_t b = start_b; b < total; ++b) {
            const uint8_t* goal = stars_data[base_idx + b];
            if (!goal || *reinterpret_cast<const int32_t*>(goal + 0x65Cu) == 0) continue;
            const int32_t goal_id = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(goal + 8u) & 0xFFFFFFu);
            int64_t* slot_ptr = dist_row + (goal_id - start_id - 1);
            if (*slot_ptr == kHyperlaneUnreachable) {
                int64_t tmp_ret = 0LL;
                if (g_orig_hyperlane_astar) {
                    g_orig_hyperlane_astar(&tmp_ret, start_star, goal, slot_ptr, dist_mat, heur_mat, jumps_mat);
                }
            }
        }
        return;
    }
    g_hyperlane_sssp_runs.fetch_add(1u, std::memory_order_relaxed);

    const uint32_t* seen = st.dijkstra.seen_epoch.data();
    const int64_t*  dist = st.dijkstra.dist.data();
    const uint32_t* hops = st.dijkstra.hops.data();
    for (int32_t b = start_b; b < total; ++b) {
        const uint8_t* goal = stars_data[base_idx + b];
        if (!goal || *reinterpret_cast<const int32_t*>(goal + 0x65Cu) == 0) continue;
        const int32_t goal_id = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(goal + 8u) & 0xFFFFFFu);
        int64_t* slot_ptr = dist_row + (goal_id - start_id - 1);
        if (*slot_ptr != kHyperlaneUnreachable) continue;
        if (goal_id >= 0 && goal_id < num_stars && seen[goal_id] == ep) {
            const int64_t  best_d = dist[goal_id];
            const uint16_t best_h = static_cast<uint16_t>(hops[goal_id]);
            const size_t d_idx = TriMatrixIdx(dist_rows, start_id, goal_id);
            const size_t j_idx = TriMatrixIdx(jumps_rows, start_id, goal_id);
            dist_data[d_idx]  = best_d;
            jumps_data[j_idx] = best_h;
            *slot_ptr         = best_d;
        }
    }
}

int64_t* __fastcall DetourHyperlaneAStar(int64_t* out_ret,
                                         const uint8_t* start,
                                         const uint8_t* goal,
                                         int64_t* out_dist,
                                         uint8_t* dist_mat,
                                         const uint8_t* heur_mat,
                                         uint8_t* jumps_mat) {
    if (!out_ret || !out_dist || !start || !goal || !dist_mat || !jumps_mat ||
        !g_galactic_obj_db_slot || !g_invalid_galactic_slot) {
        return g_orig_hyperlane_astar(out_ret, start, goal, out_dist, dist_mat, heur_mat, jumps_mat);
    }
    const uint8_t* db = *g_galactic_obj_db_slot;
    const uint8_t* invalid_obj = *g_invalid_galactic_slot;
    if (!db || !invalid_obj) {
        return g_orig_hyperlane_astar(out_ret, start, goal, out_dist, dist_mat, heur_mat, jumps_mat);
    }

    const int32_t num_stars = *reinterpret_cast<const int32_t*>(db + 0x24u) + 1;
    const int32_t start_id  = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(start + 8u) & 0xFFFFFFu);
    const int32_t goal_id   = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(goal + 8u) & 0xFFFFFFu);
    if (num_stars <= 0 || num_stars > 32767) {
        return g_orig_hyperlane_astar(out_ret, start, goal, out_dist, dist_mat, heur_mat, jumps_mat);
    }
    if (start_id >= num_stars) {
        *out_dist = kHyperlaneUnreachable;
        *out_ret  = kHyperlaneUnreachable;
        return out_ret;
    }
    if (start == goal || start_id == goal_id) {
        *out_dist = 0LL;
        *out_ret  = 0LL;
        return out_ret;
    }
    if (goal_id >= num_stars) {
        *out_dist = kHyperlaneUnreachable;
        *out_ret  = kHyperlaneUnreachable;
        return out_ret;
    }

    int64_t*        dist_data  = *reinterpret_cast<int64_t**>(dist_mat + 8u);
    const uint32_t* dist_rows  = *reinterpret_cast<const uint32_t* const*>(dist_mat + 0x20u);
    uint16_t*       jumps_data = *reinterpret_cast<uint16_t**>(jumps_mat + 8u);
    const uint32_t* jumps_rows = *reinterpret_cast<const uint32_t* const*>(jumps_mat + 0x20u);
    if (!dist_data || !dist_rows || !jumps_data || !jumps_rows) {
        return g_orig_hyperlane_astar(out_ret, start, goal, out_dist, dist_mat, heur_mat, jumps_mat);
    }

    auto& st = t_hl_sssp;
    const uint64_t now_tsc = __rdtsc();
    bool cache_valid = (st.dijkstra.epoch != 0u &&
                        st.cached_start_id == start_id &&
                        st.cached_V == num_stars &&
                        st.cached_dist_mat == dist_mat &&
                        st.cached_dist_data == dist_data &&
                        st.cached_jumps_mat == jumps_mat &&
                        st.cached_jumps_data == jumps_data &&
                        goal_id > st.cached_last_goal &&
                        now_tsc >= st.cached_tsc &&
                        (now_tsc - st.cached_tsc) <= g_hl_cache_ttl_tsc);
    if (cache_valid && st.probe_idx != ~0ULL && dist_data[st.probe_idx] != st.probe_val) {
        cache_valid = false; // matrix was cleared/rebuilt
    }

    if (!cache_valid) {
        uint32_t ep = 0u;
        if (!RunHyperlaneDijkstra(st, db, invalid_obj, start, start_id, num_stars, ep)) {
            st.cached_start_id = -1;
            return g_orig_hyperlane_astar(out_ret, start, goal, out_dist, dist_mat, heur_mat, jumps_mat);
        }

        st.cached_V          = num_stars;
        st.cached_start_id   = start_id;
        st.cached_dist_mat   = dist_mat;
        st.cached_dist_data  = dist_data;
        st.cached_jumps_mat  = jumps_mat;
        st.cached_jumps_data = jumps_data;
        st.cached_tsc        = now_tsc;
        st.probe_idx         = ~0ULL;
        st.probe_val         = kHyperlaneUnreachable;
        g_hyperlane_sssp_runs.fetch_add(1u, std::memory_order_relaxed);
    } else {
        thread_local uint32_t t_hc = 0u;
        BatchInc64(g_hyperlane_cache_hits, t_hc);
    }

    st.cached_last_goal = goal_id;

    if (st.dijkstra.seen_epoch[goal_id] != st.dijkstra.epoch) {
        *out_dist = kHyperlaneUnreachable;
        *out_ret  = kHyperlaneUnreachable;
        return out_ret;
    }

    const int64_t  best_d = st.dijkstra.dist[goal_id];
    const uint16_t best_h = static_cast<uint16_t>(st.dijkstra.hops[goal_id]);
    const size_t d_idx = TriMatrixIdx(dist_rows, start_id, goal_id);
    const size_t j_idx = TriMatrixIdx(jumps_rows, start_id, goal_id);
    dist_data[d_idx]  = best_d;
    jumps_data[j_idx] = best_h;
    if (st.probe_idx == ~0ULL) {
        st.probe_idx = d_idx;
        st.probe_val = best_d;
    }
    *out_dist = best_d;
    *out_ret  = best_d;
    return out_ret;
}

// Outer Hyperlane all-pairs matrix (0x00B4FC70): flat CSR + 128-bit snapshot cache + parallel Dijkstra.
struct HlHash128 {
    uint64_t h0 = 0ULL;
    uint64_t h1 = 0ULL;
    bool operator==(const HlHash128& o) const noexcept { return h0 == o.h0 && h1 == o.h1; }
};

__forceinline void HlHash128Mix(HlHash128& h, uint64_t x) noexcept {
    h.h0 = stellaris_common::SplitMix64(h.h0 ^ x);

    uint64_t b = h.h1 ^ ((x * 0xD6E8FEB86659FD93ULL) + 0x517CC1B727220A95ULL);
    b = (b ^ (b >> 32u)) * 0xD6E8FEB86659FD93ULL;
    b = (b ^ (b >> 32u)) * 0xA0761D6478BD642FULL;
    h.h1 = b ^ (b >> 32u);
}

struct HlAllPairsJob {
    const uint32_t*             csr_off        = nullptr;
    const algo_core::CsrEdge64* csr_edges      = nullptr;
    uint32_t                    num_edges      = 0u;
    const uint8_t*              active_star    = nullptr;
    const int32_t*              active_sources = nullptr;
    const int32_t*              suffix_active  = nullptr;
    int64_t*                    dist_data      = nullptr;
    const uint32_t*             dist_rows      = nullptr;
    uint16_t*                   jumps_data     = nullptr;
    int32_t                     num_stars      = 0;
    int32_t                     num_sources    = 0;
    std::atomic<int32_t>        next_src_idx{0};
};

class HyperlaneAllPairsEngine {
public:
    static constexpr uint32_t kMaxBgWorkers  = 15u;
    static constexpr uint32_t kTotalSlots    = kMaxBgWorkers + 1u;
    static constexpr int32_t  kChunkRows     = 16;
    static constexpr size_t   kCacheMaxBytes = 192u * 1024u * 1024u;

    struct WorkerStartParam {
        HyperlaneAllPairsEngine* self;
        uint32_t                 slot_idx;
    };

    SRWLOCK            api_lock_       = SRWLOCK_INIT;
    SRWLOCK            pool_lock_      = SRWLOCK_INIT;
    CONDITION_VARIABLE cv_work_        = CONDITION_VARIABLE_INIT;
    CONDITION_VARIABLE cv_done_        = CONDITION_VARIABLE_INIT;
    bool               pool_inited_    = false;
    bool               shutdown_req_   = false;
    uint32_t           num_bg_workers_ = 0u;
    uint32_t           active_workers_ = 0u;
    uint64_t           job_gen_        = 0ULL;
    HANDLE             threads_[kMaxBgWorkers]{};
    WorkerStartParam   params_[kMaxBgWorkers]{};

    algo_core::CsrDijkstraScratch slots_[kTotalSlots]{};
    HlAllPairsJob                 job_{};

    std::vector<const uint8_t*>      node_ptr_;
    std::vector<uint8_t>             active_star_;
    std::vector<int32_t>             active_sources_;
    std::vector<int32_t>             suffix_active_;
    std::vector<uint32_t>            csr_off_;
    std::vector<algo_core::CsrEdge64> csr_edges_;
    std::vector<uint32_t>            discover_q_;

    bool                  cache_valid_ = false;
    HlHash128             cache_hash_{};
    int32_t               cache_V_     = 0;
    size_t                cache_tri_   = 0u;
    size_t                cache_edges_ = 0u;
    std::vector<int64_t>  cache_dist_;
    std::vector<uint16_t> cache_jumps_;

    void InitPoolLocked() noexcept {
        if (pool_inited_) return;
        pool_inited_ = true;

        // Pin DLL module before spawning persistent worker threads so FreeLibrary can never unmap code
        HMODULE self_mod = nullptr;
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&WorkerThreadProc),
            &self_mod);

        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        const uint32_t cpus = si.dwNumberOfProcessors;
        uint32_t want = (cpus > 1u) ? (cpus - 1u) : 0u;
        if (want > kMaxBgWorkers) want = kMaxBgWorkers;

        uint32_t started = 0u;
        for (uint32_t i = 0u; i < want; ++i) {
            params_[started].self     = this;
            params_[started].slot_idx = started + 1u; // slot 0 = Main thread
            HANDLE h = CreateThread(nullptr, 0u, &WorkerThreadProc, &params_[started], 0u, nullptr);
            if (h) {
                threads_[started] = h;
                ++started;
            }
        }
        num_bg_workers_ = started;
    }

    static DWORD WINAPI WorkerThreadProc(LPVOID param) {
        const auto* p = static_cast<const WorkerStartParam*>(param);
        p->self->WorkerMain(p->slot_idx);
        return 0u;
    }

    void WorkerMain(uint32_t slot_idx) noexcept {
        uint64_t my_gen = 0ULL;
        for (;;) {
            AcquireSRWLockExclusive(&pool_lock_);
            while (!shutdown_req_ && job_gen_ == my_gen) {
                SleepConditionVariableSRW(&cv_work_, &pool_lock_, INFINITE, 0u);
            }
            if (shutdown_req_) {
                ReleaseSRWLockExclusive(&pool_lock_);
                return;
            }
            my_gen = job_gen_;
            ReleaseSRWLockExclusive(&pool_lock_);

            RunWorkerChunks(slot_idx);

            AcquireSRWLockExclusive(&pool_lock_);
            if (--active_workers_ == 0u) {
                WakeAllConditionVariable(&cv_done_);
            }
            ReleaseSRWLockExclusive(&pool_lock_);
        }
    }

    void RunWorkerChunks(uint32_t slot_idx) noexcept {
        algo_core::CsrDijkstraScratch& st = slots_[slot_idx];
        const algo_core::CsrGraph g{
            job_.csr_off,
            job_.csr_edges,
            static_cast<uint32_t>(job_.num_stars),
            job_.num_edges
        };
        const uint8_t* const  active     = job_.active_star;
        const int32_t* const  sources    = job_.active_sources;
        const int32_t* const  suf_active = job_.suffix_active;
        int64_t* const        dist_data  = job_.dist_data;
        const uint32_t* const dist_rows  = job_.dist_rows;
        uint16_t* const       jumps_data = job_.jumps_data;
        const int32_t         V          = job_.num_stars;
        const int32_t         num_src    = job_.num_sources;

        for (;;) {
            const int32_t begin = job_.next_src_idx.fetch_add(kChunkRows, std::memory_order_relaxed);
            if (begin >= num_src) break;
            const int32_t end = (begin + kChunkRows < num_src) ? (begin + kChunkRows) : num_src;

            for (int32_t si = begin; si < end; ++si) {
                const int32_t u = sources[si];
                const int32_t rem_gt = suf_active[u + 1];
                if (rem_gt <= 0) continue;

                uint32_t ep = 0u;
                if (!algo_core::RunCsrDijkstraFrom(g, static_cast<uint32_t>(u), active, rem_gt, st, true, &ep)) {
                    continue;
                }

                const uint32_t* const seen = st.seen_epoch.data();
                const int64_t* const  dist = st.dist.data();
                const uint32_t* const hops = st.hops.data();
                const uint32_t row_base = dist_rows[u];
                int64_t* const  d_row = dist_data + row_base;
                uint16_t* const j_row = jumps_data + row_base;
                for (int32_t v = u + 1; v < V; ++v) {
                    if (active[v] && seen[v] == ep) {
                        const size_t col = static_cast<size_t>(v - u - 1);
                        d_row[col] = dist[v];
                        j_row[col] = static_cast<uint16_t>(hops[v]);
                    }
                }
            }
        }
    }

    uint8_t RunAllPairs(uint8_t* dist_mat, uint8_t* jumps_mat, const uint8_t* stars_arr) noexcept {
        if (!dist_mat || !jumps_mat || !stars_arr ||
            !g_galactic_obj_db_slot || !g_invalid_galactic_slot) {
            return 0u;
        }
        const uint8_t* db          = *g_galactic_obj_db_slot;
        const uint8_t* invalid_obj = *g_invalid_galactic_slot;
        if (!db || !invalid_obj) return 0u;

        const int32_t num_stars = *reinterpret_cast<const int32_t*>(stars_arr + 0x14u);
        if (num_stars <= 1) return 1u;
        if (num_stars > 32767) return 0u;

        const int32_t db_num_stars = *reinterpret_cast<const int32_t*>(db + 0x24u) + 1;
        if (db_num_stars != num_stars) return 0u;

        const uint32_t db_cap   = *reinterpret_cast<const uint32_t*>(db + 0x20u);
        const uint8_t* db_slots = *reinterpret_cast<const uint8_t* const*>(db + 0x18u);
        const uint8_t* const* stars_data = *reinterpret_cast<const uint8_t* const* const*>(stars_arr + 8u);
        if (!db_slots || !stars_data) return 0u;

        int64_t*        dist_data     = *reinterpret_cast<int64_t**>(dist_mat + 8u);
        const int32_t   dist_size     = *reinterpret_cast<const int32_t*>(dist_mat + 0x14u);
        const uint32_t* dist_rows     = *reinterpret_cast<const uint32_t* const*>(dist_mat + 0x20u);
        const int32_t   dist_rows_cnt = *reinterpret_cast<const int32_t*>(dist_mat + 0x2Cu);
        uint16_t*       jumps_data    = *reinterpret_cast<uint16_t**>(jumps_mat + 8u);
        const int32_t   jumps_size    = *reinterpret_cast<const int32_t*>(jumps_mat + 0x14u);
        const uint32_t* jumps_rows    = *reinterpret_cast<const uint32_t* const*>(jumps_mat + 0x20u);
        const int32_t   jumps_rows_cnt = *reinterpret_cast<const int32_t*>(jumps_mat + 0x2Cu);
        if (!dist_data || !dist_rows || !jumps_data || !jumps_rows) return 0u;

        const int64_t expected_tri = (static_cast<int64_t>(num_stars) * static_cast<int64_t>(num_stars - 1)) / 2LL;
        if (dist_rows_cnt != num_stars - 1 || jumps_rows_cnt != num_stars - 1 ||
            static_cast<int64_t>(dist_size) != expected_tri ||
            static_cast<int64_t>(jumps_size) != expected_tri) {
            return 0u;
        }

        // Verify canonical write-disjoint upper-triangular layout for both matrices
        uint32_t acc_off = 0u;
        for (int32_t u = 0; u < num_stars - 1; ++u) {
            if (dist_rows[u] != acc_off || jumps_rows[u] != acc_off) return 0u;
            acc_off += static_cast<uint32_t>(num_stars - 1 - u);
        }
        if (static_cast<int64_t>(acc_off) != expected_tri) return 0u;

        AcquireSRWLockExclusive(&api_lock_);
        uint8_t ok = 0u;
        try {
            ok = RunAllPairsLocked(db_cap, db_slots, invalid_obj,
                                   stars_data, num_stars, static_cast<size_t>(expected_tri),
                                   dist_data, dist_rows, jumps_data);
        } catch (...) {
            ok = 0u;
        }
        ReleaseSRWLockExclusive(&api_lock_);
        return ok;
    }

    uint8_t RunAllPairsLocked(uint32_t db_cap,
                              const uint8_t* db_slots,
                              const uint8_t* invalid_obj,
                              const uint8_t* const* stars_data,
                              int32_t num_stars,
                              size_t tri_elems,
                              int64_t* dist_data,
                              const uint32_t* dist_rows,
                              uint16_t* jumps_data) {
        const size_t V = static_cast<size_t>(num_stars);
        node_ptr_.resize(V);
        active_star_.resize(V);
        active_sources_.clear();
        suffix_active_.resize(V + 1u);

        for (int32_t u = 0; u < num_stars; ++u) {
            const uint8_t* sp = stars_data[u];
            node_ptr_[static_cast<size_t>(u)] = sp;
            if (sp) {
                const uint32_t id = *reinterpret_cast<const uint32_t*>(sp + 8u) & 0xFFFFFFu;
                if (id != static_cast<uint32_t>(u)) return 0u;
                const int32_t ec = *reinterpret_cast<const int32_t*>(sp + 0x65Cu);
                if (ec < 0) return 0u;
                const uint8_t act = (ec > 0) ? 1u : 0u;
                active_star_[static_cast<size_t>(u)] = act;
                if (act && u < num_stars - 1) {
                    active_sources_.push_back(u);
                }
            } else {
                active_star_[static_cast<size_t>(u)] = 0u;
            }
        }

        if (active_sources_.empty()) {
            return 1u;
        }

        suffix_active_[V] = 0;
        for (int32_t u = num_stars - 1; u >= 0; --u) {
            suffix_active_[static_cast<size_t>(u)] =
                suffix_active_[static_cast<size_t>(u) + 1u] + static_cast<int32_t>(active_star_[static_cast<size_t>(u)]);
        }

        // Build flat CSR adjacency list in one fast pass; if any edge references a valid db star
        // outside stars_data, expand node_ptr_ via BFS closure and rebuild CSR cleanly.
        auto build_csr_pass = [&](bool allow_discover) -> int {
            csr_off_.resize(V + 1u);
            csr_edges_.clear();
            discover_q_.clear();
            csr_off_[0] = 0u;
            bool found_new = false;

            for (int32_t u = 0; u < num_stars; ++u) {
                const uint8_t* u_star = node_ptr_[static_cast<size_t>(u)];
                if (u_star) {
                    const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(u_star + 0x65Cu);
                    if (edge_cnt < 0) return -1;
                    if (edge_cnt > 0) {
                        const uint8_t* edges = *reinterpret_cast<const uint8_t* const*>(u_star + 0x650u);
                        if (!edges) return -1;
                        for (int32_t e = 0; e < edge_cnt; ++e) {
                            const uint8_t* ep_ptr = edges + static_cast<size_t>(e) * 0x20u;
                            const uint32_t raw_id = *reinterpret_cast<const uint32_t*>(ep_ptr + 8u);
                            const int64_t  w_cost = *reinterpret_cast<const int64_t*>(ep_ptr + 0x10u);
                            if (w_cost < 0LL) return -1;

                            const uint32_t idx = raw_id & 0xFFFFFFu;
                            const uint8_t* nbr = invalid_obj;
                            if (idx < db_cap) {
                                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                                    db_slots + static_cast<size_t>(idx) * 16u + 8u);
                                if (cand && *reinterpret_cast<const uint32_t*>(cand + 8u) == raw_id) {
                                    nbr = cand;
                                }
                            }
                            const int32_t v = static_cast<int32_t>(
                                static_cast<int16_t>(*reinterpret_cast<const uint16_t*>(nbr + 8u)));
                            if (v < 0 || v >= num_stars) continue;

                            const uint8_t* cur_ptr = node_ptr_[static_cast<size_t>(v)];
                            if (cur_ptr == nullptr) {
                                if (!allow_discover) return -1;
                                node_ptr_[static_cast<size_t>(v)] = nbr;
                                discover_q_.push_back(static_cast<uint32_t>(v));
                                found_new = true;
                            } else if (cur_ptr != nbr) {
                                return -1;
                            }
                            csr_edges_.push_back(algo_core::CsrEdge64{w_cost, static_cast<uint32_t>(v), 0u});
                        }
                    }
                }
                csr_off_[static_cast<size_t>(u) + 1u] = static_cast<uint32_t>(csr_edges_.size());
            }
            return found_new ? 1 : 0;
        };

        const int pass_rc = build_csr_pass(true);
        if (pass_rc < 0) return 0u;
        if (pass_rc > 0) {
            // Complete BFS closure of any extra db-only stars before final CSR pass
            size_t q_head = 0u;
            while (q_head < discover_q_.size()) {
                const uint32_t u = discover_q_[q_head++];
                const uint8_t* u_star = node_ptr_[u];
                if (!u_star) continue;
                const int32_t edge_cnt = *reinterpret_cast<const int32_t*>(u_star + 0x65Cu);
                if (edge_cnt < 0) return 0u;
                if (edge_cnt == 0) continue;
                const uint8_t* edges = *reinterpret_cast<const uint8_t* const*>(u_star + 0x650u);
                if (!edges) return 0u;
                for (int32_t e = 0; e < edge_cnt; ++e) {
                    const uint8_t* ep_ptr = edges + static_cast<size_t>(e) * 0x20u;
                    const uint32_t raw_id = *reinterpret_cast<const uint32_t*>(ep_ptr + 8u);
                    const int64_t  w_cost = *reinterpret_cast<const int64_t*>(ep_ptr + 0x10u);
                    if (w_cost < 0LL) return 0u;
                    const uint32_t idx = raw_id & 0xFFFFFFu;
                    const uint8_t* nbr = invalid_obj;
                    if (idx < db_cap) {
                        const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                            db_slots + static_cast<size_t>(idx) * 16u + 8u);
                        if (cand && *reinterpret_cast<const uint32_t*>(cand + 8u) == raw_id) {
                            nbr = cand;
                        }
                    }
                    const int32_t v = static_cast<int32_t>(
                        static_cast<int16_t>(*reinterpret_cast<const uint16_t*>(nbr + 8u)));
                    if (v < 0 || v >= num_stars) continue;
                    const uint8_t* cur_ptr = node_ptr_[static_cast<size_t>(v)];
                    if (cur_ptr == nullptr) {
                        node_ptr_[static_cast<size_t>(v)] = nbr;
                        discover_q_.push_back(static_cast<uint32_t>(v));
                    } else if (cur_ptr != nbr) {
                        return 0u;
                    }
                }
            }
            if (build_csr_pass(false) != 0) return 0u;
        }

        // Compute 128-bit graph hash over (V, tri, E, active_star, csr_off, csr_edges)
        const size_t E = csr_edges_.size();
        HlHash128 h{};
        HlHash128Mix(h, static_cast<uint64_t>(num_stars));
        HlHash128Mix(h, static_cast<uint64_t>(tri_elems));
        HlHash128Mix(h, static_cast<uint64_t>(E));
        for (size_t i = 0u; i < V; i += 8u) {
            uint64_t pack = 0ULL;
            const size_t rem = (V - i < 8u) ? (V - i) : 8u;
            for (size_t k = 0u; k < rem; ++k) {
                pack |= static_cast<uint64_t>(active_star_[i + k]) << (k * 8u);
            }
            HlHash128Mix(h, pack);
        }
        for (size_t i = 0u; i <= V; i += 2u) {
            uint64_t pack = static_cast<uint64_t>(csr_off_[i]);
            if (i + 1u <= V) {
                pack |= static_cast<uint64_t>(csr_off_[i + 1u]) << 32u;
            }
            HlHash128Mix(h, pack);
        }
        for (size_t e = 0u; e < E; ++e) {
            HlHash128Mix(h, static_cast<uint64_t>(csr_edges_[e].w));
            HlHash128Mix(h, static_cast<uint64_t>(csr_edges_[e].to));
        }

        const size_t dist_bytes  = tri_elems * sizeof(int64_t);
        const size_t jumps_bytes = tri_elems * sizeof(uint16_t);
        const bool   cacheable   = (dist_bytes + jumps_bytes) <= kCacheMaxBytes;

        if (cacheable && cache_valid_ && cache_hash_ == h &&
            cache_V_ == num_stars && cache_tri_ == tri_elems && cache_edges_ == E &&
            cache_dist_.size() == tri_elems && cache_jumps_.size() == tri_elems) {
            std::memcpy(dist_data, cache_dist_.data(), dist_bytes);
            std::memcpy(jumps_data, cache_jumps_.data(), jumps_bytes);
            g_hyperlane_cache_hits.fetch_add(1u, std::memory_order_relaxed);
            return 1u;
        }

        // Lazy-init persistent Win7 worker pool and preallocate all worker scratch BEFORE writing matrices
        const int32_t num_sources = static_cast<int32_t>(active_sources_.size());
        if (num_sources >= 32) {
            InitPoolLocked();
        }
        const uint32_t use_bg = (num_sources >= 32) ? num_bg_workers_ : 0u;
        for (uint32_t s = 0u; s <= use_bg; ++s) {
            slots_[s].EnsureCapacity(static_cast<uint32_t>(num_stars));
        }

        job_.csr_off        = csr_off_.data();
        job_.csr_edges      = csr_edges_.data();
        job_.num_edges      = static_cast<uint32_t>(E);
        job_.active_star    = active_star_.data();
        job_.active_sources = active_sources_.data();
        job_.suffix_active  = suffix_active_.data();
        job_.dist_data      = dist_data;
        job_.dist_rows      = dist_rows;
        job_.jumps_data     = jumps_data;
        job_.num_stars      = num_stars;
        job_.num_sources    = num_sources;
        job_.next_src_idx.store(0, std::memory_order_relaxed);

        if (use_bg > 0u) {
            AcquireSRWLockExclusive(&pool_lock_);
            active_workers_ = use_bg;
            ++job_gen_;
            ReleaseSRWLockExclusive(&pool_lock_);
            WakeAllConditionVariable(&cv_work_);

            RunWorkerChunks(0u); // Main thread participates as Worker #0

            AcquireSRWLockExclusive(&pool_lock_);
            while (active_workers_ > 0u) {
                SleepConditionVariableSRW(&cv_done_, &pool_lock_, INFINITE, 0u);
            }
            ReleaseSRWLockExclusive(&pool_lock_);
        } else {
            RunWorkerChunks(0u);
        }

        g_hyperlane_sssp_runs.fetch_add(static_cast<uint64_t>(num_sources), std::memory_order_relaxed);

        if (cacheable) {
            try {
                cache_dist_.resize(tri_elems);
                cache_jumps_.resize(tri_elems);
                std::memcpy(cache_dist_.data(), dist_data, dist_bytes);
                std::memcpy(cache_jumps_.data(), jumps_data, jumps_bytes);
                cache_hash_  = h;
                cache_V_     = num_stars;
                cache_tri_   = tri_elems;
                cache_edges_ = E;
                cache_valid_ = true;
            } catch (...) {
                cache_valid_ = false;
                cache_dist_.clear();
                cache_jumps_.clear();
            }
        } else {
            cache_valid_ = false;
        }
        return 1u;
    }

    void InvalidateCache() noexcept {
        AcquireSRWLockExclusive(&api_lock_);
        cache_valid_ = false;
        cache_dist_.clear();
        cache_jumps_.clear();
        ReleaseSRWLockExclusive(&api_lock_);
    }

    void Shutdown(bool process_terminating) noexcept {
        if (process_terminating) return;
        // Never WaitForMultipleObjects here (may run under DllMain Loader Lock); DLL is pinned
        // via GET_MODULE_HANDLE_EX_FLAG_PIN so waking workers and closing handles is deadlock-free.
        AcquireSRWLockExclusive(&api_lock_);
        if (pool_inited_ && num_bg_workers_ > 0u) {
            AcquireSRWLockExclusive(&pool_lock_);
            shutdown_req_ = true;
            ++job_gen_;
            ReleaseSRWLockExclusive(&pool_lock_);
            WakeAllConditionVariable(&cv_work_);
            for (uint32_t i = 0u; i < num_bg_workers_; ++i) {
                if (threads_[i]) {
                    CloseHandle(threads_[i]);
                    threads_[i] = nullptr;
                }
            }
            num_bg_workers_ = 0u;
            pool_inited_    = false;
        }
        cache_valid_ = false;
        cache_dist_.clear();
        cache_jumps_.clear();
        ReleaseSRWLockExclusive(&api_lock_);
    }
};

HyperlaneAllPairsEngine g_hl_allpairs_engine;

uint8_t __fastcall HelperHyperlaneAllPairsCsr(uint8_t* dist_mat,
                                              uint8_t* jumps_mat,
                                              const uint8_t* stars_arr) noexcept {
    return g_hl_allpairs_engine.RunAllPairs(dist_mat, jumps_mat, stars_arr);
}

// Startup Localization O(D*N) -> O(1) Indexes (0x01D559D8 & 0x01D561B4)
// Eliminates 35.2s of linear scans over 500k+ 24B localization entries!
constexpr size_t kLocEntryStride = 24u;

struct LocAddDupIndex {
    SRWLOCK               lock       = SRWLOCK_INIT;
    const void*           snap_tbl   = nullptr;
    const uint8_t*        snap_data  = nullptr;
    int32_t               snap_cnt   = 0;
    uint64_t              snap_first = 0ULL;
    uint64_t              snap_last  = 0ULL;
    uint32_t              mask       = 0u;
    std::vector<uint64_t> key_hashes;
    std::vector<int32_t>  file_ids;
    std::vector<int32_t>  indices;
    std::vector<uint8_t>  used;

    static __forceinline uint64_t ReadHash(const uint8_t* data, int32_t i) noexcept {
        return *reinterpret_cast<const uint64_t*>(data + static_cast<size_t>(i) * kLocEntryStride);
    }
    static __forceinline int32_t ReadFileId(const uint8_t* data, int32_t i) noexcept {
        return *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * kLocEntryStride + 0x10u);
    }
    static __forceinline uint64_t MixPair(uint64_t kh, int32_t fid) noexcept {
        return MixKeyU64(kh ^ (static_cast<uint64_t>(static_cast<uint32_t>(fid)) * 0x9E3779B97F4A7C15ULL));
    }

    void InsertOneLocked(uint64_t kh, int32_t fid, int32_t idx) noexcept {
        uint32_t slot = static_cast<uint32_t>(MixPair(kh, fid)) & mask;
        while (used[slot]) {
            if (key_hashes[slot] == kh && file_ids[slot] == fid) return; // keep FIRST matching index
            slot = (slot + 1u) & mask;
        }
        used[slot]       = 1u;
        key_hashes[slot] = kh;
        file_ids[slot]   = fid;
        indices[slot]    = idx;
    }

    void RebuildLocked(const void* tbl, const uint8_t* data, int32_t cnt) {
        snap_tbl  = tbl;
        snap_data = data;
        snap_cnt  = cnt;
        if (!data || cnt <= 0) {
            mask = 0u;
            snap_first = snap_last = 0ULL;
            key_hashes.clear();
            file_ids.clear();
            indices.clear();
            used.clear();
            return;
        }
        snap_first = ReadHash(data, 0);
        snap_last  = ReadHash(data, cnt - 1);
        uint32_t cap = 256u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 3u + 64u;
        while (cap < need && cap < (1u << 24u)) cap <<= 1u;
        mask = cap - 1u;
        key_hashes.assign(cap, 0ULL);
        file_ids.assign(cap, 0);
        indices.assign(cap, -1);
        used.assign(cap, 0u);
        for (int32_t i = 0; i < cnt; ++i) {
            InsertOneLocked(ReadHash(data, i), ReadFileId(data, i), i);
        }
    }

    int32_t ProbeLocked(uint64_t kh, int32_t fid) const noexcept {
        if (mask == 0u) return -1;
        uint32_t slot = static_cast<uint32_t>(MixPair(kh, fid)) & mask;
        while (used[slot]) {
            if (key_hashes[slot] == kh && file_ids[slot] == fid) return indices[slot];
            slot = (slot + 1u) & mask;
        }
        return -1;
    }

    int32_t FindIndex(const void* tbl, const uint8_t* data, int32_t cnt, uint64_t kh, int32_t fid) {
        if (!data || cnt <= 0) return -1;
        const uint64_t f0 = ReadHash(data, 0);
        const uint64_t fl = ReadHash(data, cnt - 1);

        AcquireSRWLockShared(&lock);
        if (snap_tbl == tbl && snap_data == data && snap_cnt == cnt &&
            snap_first == f0 && snap_last == fl && mask != 0u) {
            const int32_t idx = ProbeLocked(kh, fid);
            ReleaseSRWLockShared(&lock);
            if (idx >= 0 && idx < cnt && ReadHash(data, idx) == kh && ReadFileId(data, idx) == fid) {
                return idx;
            }
            if (idx < 0) return -1;
        } else {
            ReleaseSRWLockShared(&lock);
        }

        AcquireSRWLockExclusive(&lock);
        if (snap_tbl == tbl && snap_data == data && cnt > snap_cnt && snap_cnt > 0 &&
            snap_first == f0 && snap_last == ReadHash(data, snap_cnt - 1) && mask != 0u &&
            static_cast<uint64_t>(cnt) * 10ULL < static_cast<uint64_t>(mask + 1u) * 6ULL) {
            for (int32_t i = snap_cnt; i < cnt; ++i) {
                InsertOneLocked(ReadHash(data, i), ReadFileId(data, i), i);
            }
            snap_cnt  = cnt;
            snap_last = fl;
        } else if (snap_tbl != tbl || snap_data != data || snap_cnt != cnt ||
                   snap_first != f0 || snap_last != fl || mask == 0u) {
            RebuildLocked(tbl, data, cnt);
        }
        int32_t idx = ProbeLocked(kh, fid);
        if (idx >= 0 && (idx >= cnt || ReadHash(data, idx) != kh || ReadFileId(data, idx) != fid)) {
            RebuildLocked(tbl, data, cnt);
            idx = ProbeLocked(kh, fid);
        }
        ReleaseSRWLockExclusive(&lock);
        return (idx >= 0 && idx < cnt && ReadHash(data, idx) == kh && ReadFileId(data, idx) == fid) ? idx : -1;
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        snap_tbl  = nullptr;
        snap_data = nullptr;
        snap_cnt  = 0;
        ReleaseSRWLockExclusive(&lock);
    }
};

LocAddDupIndex g_loc_add_idx;

int32_t __fastcall HelperLocAddFindIndex(const uint8_t* tbl, uint64_t key_hash, int32_t file_idx) noexcept {
    if (!tbl) return -1;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tbl + 0x5Cu);
    if (cnt <= 0) return -1;
    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(tbl + 0x50u);
    if (!data) return -1;
    if (cnt < 32) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (LocAddDupIndex::ReadHash(data, i) == key_hash &&
                LocAddDupIndex::ReadFileId(data, i) == file_idx) {
                return i;
            }
        }
        return -1;
    }
    return g_loc_add_idx.FindIndex(tbl, data, cnt, key_hash, file_idx);
}

// CSR Hash Bucket Index for CLocalisationTable::CheckDuplicates (0x01D561B4)
struct LocDupBucketIndex {
    SRWLOCK               lock       = SRWLOCK_INIT;
    const void*           snap_tbl   = nullptr;
    const uint8_t*        snap_data  = nullptr;
    int32_t               snap_cnt   = 0;
    uint32_t              mask       = 0u;
    std::vector<int32_t>  head; // head[bucket] = first entry index in chain or -1
    std::vector<int32_t>  next; // next[entry_idx] = next entry index in bucket chain (preserves reverse->forward order)

    void EnsureBuilt(const void* tbl, const uint8_t* data, int32_t cnt) {
        if (snap_tbl == tbl && snap_data == data && snap_cnt == cnt && mask != 0u) {
            return;
        }
        snap_tbl  = tbl;
        snap_data = data;
        snap_cnt  = cnt;
        if (!data || cnt <= 0) {
            mask = 0u;
            head.clear();
            next.clear();
            return;
        }
        uint32_t cap = 256u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 2u + 64u;
        while (cap < need && cap < (1u << 23u)) cap <<= 1u;
        mask = cap - 1u;
        head.assign(cap, -1);
        next.assign(static_cast<size_t>(cnt), -1);
        // Insert in REVERSE order (cnt-1 down to 0) so chain traversal visits indices in exact ascending order 0..cnt-1!
        for (int32_t i = cnt - 1; i >= 0; --i) {
            const uint64_t kh = LocAddDupIndex::ReadHash(data, i);
            const uint32_t b  = static_cast<uint32_t>(MixKeyU64(kh)) & mask;
            next[static_cast<size_t>(i)] = head[b];
            head[b] = i;
        }
    }

    void Invalidate() {
        AcquireSRWLockExclusive(&lock);
        snap_tbl  = nullptr;
        snap_data = nullptr;
        snap_cnt  = 0;
        mask      = 0u;
        head.clear();
        head.shrink_to_fit();
        next.clear();
        next.shrink_to_fit();
        ReleaseSRWLockExclusive(&lock);
    }
};

LocDupBucketIndex g_loc_dup_buckets;

int32_t __fastcall HelperLocDupCollect(const uint8_t* tbl,
                                       uint64_t key_hash,
                                       int32_t max_out,
                                       const char** out_keys,
                                       const char** out_vals,
                                       const char** out_files) noexcept {
    if (!tbl || max_out <= 0 || !out_keys || !out_vals || !out_files || !g_loc_string_pool_slot) {
        return 0;
    }
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tbl + 0x5Cu);
    if (cnt <= 0) return 0;
    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(tbl + 0x50u);
    const uint8_t* pool_obj = *g_loc_string_pool_slot;
    if (!data || !pool_obj) return 0;
    const char* str_base = *reinterpret_cast<const char* const*>(pool_obj + 0x28u);
    const uint8_t* file_arr = *reinterpret_cast<const uint8_t* const*>(tbl + 0x68u);

    AcquireSRWLockExclusive(&g_loc_dup_buckets.lock);
    g_loc_dup_buckets.EnsureBuilt(tbl, data, cnt);
    int32_t out_n = 0;
    if (g_loc_dup_buckets.mask != 0u) {
        const uint32_t b = static_cast<uint32_t>(MixKeyU64(key_hash)) & g_loc_dup_buckets.mask;
        for (int32_t i = g_loc_dup_buckets.head[b]; i >= 0 && out_n < max_out; i = g_loc_dup_buckets.next[static_cast<size_t>(i)]) {
            const uint8_t* ent = data + static_cast<size_t>(i) * kLocEntryStride;
            if (*reinterpret_cast<const uint64_t*>(ent) != key_hash) continue;
            const int32_t k_off = *reinterpret_cast<const int32_t*>(ent + 0x08u);
            const int32_t v_off = *reinterpret_cast<const int32_t*>(ent + 0x0Cu);
            const int32_t f_idx = *reinterpret_cast<const int32_t*>(ent + 0x10u);
            out_keys[out_n] = str_base + static_cast<int64_t>(k_off);
            out_vals[out_n] = str_base + static_cast<int64_t>(v_off);
            const char* fname = nullptr;
            if (f_idx != -1 && file_arr) {
                const uint8_t* fs = file_arr + 0x10u + static_cast<int64_t>(f_idx) * 0x30LL;
                const size_t cap = *reinterpret_cast<const size_t*>(fs + 0x18u);
                fname = (cap >= 0x10u) ? *reinterpret_cast<const char* const*>(fs)
                                       : reinterpret_cast<const char*>(fs);
            }
            out_files[out_n] = fname;
            ++out_n;
        }
    }
    ReleaseSRWLockExclusive(&g_loc_dup_buckets.lock);
    return out_n;
}

// ParallelFor main-thread wait backoff: WAITPKG _umwait/PAUSE + 500 Hz UI/timer pump throttle.
thread_local uint64_t t_parfor_last_pump_tsc = 0ULL;

uint8_t __fastcall HelperParForWaitOrPump(const uint8_t* const* task_slot) noexcept {
    const uint64_t now0 = __rdtsc();
    const uint64_t pump_interval = g_parfor_tsc_per_us * 2000ULL; // 2 ms (500 Hz UI/render pump)
    if (now0 - t_parfor_last_pump_tsc >= pump_interval) {
        t_parfor_last_pump_tsc = now0;
        return 1u; // run UI pump
    }

    if (task_slot && *task_slot) {
        const uint8_t* impl = *reinterpret_cast<const uint8_t* const*>(*task_slot + g_parfor_off_task_impl);
        if (impl) {
            const auto* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_parfor_off_task_state);
            const uint64_t deadline = now0 + g_parfor_tsc_per_us * 250ULL; // bounded 250 us wait
            uint32_t spins = 0u;
            while (static_cast<uint8_t>(*state_ptr - 2u) > 1u) {
                const uint64_t cur = __rdtsc();
                if (cur >= deadline) break;
                if (g_parfor_has_waitpkg) {
                    _umonitor(const_cast<uint8_t*>(state_ptr));
                    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
                    (void)_umwait(0u /* C0.2 power-saving wake */, deadline);
                } else {
                    _mm_pause();
                    if (++spins >= 64u) {
                        spins = 0u;
                        SwitchToThread();
                    }
                }
            }
            if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                return 0u; // task completed! re-check loop immediately without QPC pump!
            }
        }
    }

    const uint64_t now1 = __rdtsc();
    if (now1 - t_parfor_last_pump_tsc >= pump_interval) {
        t_parfor_last_pump_tsc = now1;
        return 1u;
    }
    return 0u;
}

// Helper called by W^X mid-function stub inside Twin 1e5 EconMod (0x072E280)
int32_t __fastcall HelperEconTwinFindKey(const uint8_t* modifier) noexcept {
    if (!modifier) return -1;
    const int32_t count = *reinterpret_cast<const int32_t*>(modifier + 0x1Cu);
    if (count <= 0) return -1;
    const auto* keys = *reinterpret_cast<const int32_t* const*>(modifier + 0x10u);
    if (!keys) return -1;
    if (g_jzmc_enabled && count >= 256 &&
        !JzmcMayContainKey(modifier, keys, count, static_cast<int32_t>(g_econ_twin_mod_id))) {
        return -1;
    }
    return FindInt32KeySimd(keys, count, static_cast<int32_t>(g_econ_twin_mod_id));
}

// Helper called by W^X mid-function stub inside CHasFlagBaseTrigger::Evaluate (0x1B08450)
uint8_t __fastcall HelperHasFlagSse2(const uint8_t* flags_obj, uint16_t flag_id) noexcept {
    if (!flags_obj) return 0u;
    const int32_t count = *reinterpret_cast<const int32_t*>(flags_obj + 0x1Cu);
    if (count <= 0) return 0u;
    const auto* arr = *reinterpret_cast<const uint16_t* const*>(flags_obj + 0x10u);
    return FindUint16KeySse2(arr, count, flag_id);
}

bool EmitRel32Jmp(uint8_t*& p, uintptr_t dst) noexcept;

bool InstallHasFlagSse2Stub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[6] = {0x48u, 0x63u, 0x48u, 0x1Cu, 0x85u, 0xC9u};
    uint8_t orig[6]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC1u; // mov rcx, rax (CFlags*)
    *p++ = 0x0Fu; *p++ = 0xB7u; *p++ = 0x13u; // movzx edx, word ptr [rbx] (saved bx = flag_id)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperHasFlagSse2
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperHasFlagSse2);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (returns uint8_t in al)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_HasFlag_SSE2", site_addr, orig, sizeof(orig), stub);
}

// Helper called by W^X mid-function stub inside CLog::Write (0x1CFA690)
struct PdxCString {
    int32_t flags;
    int32_t pad0;
    uint64_t pad1;
    union {
        char  sso[16];
        char* ptr;
    } u;
    size_t len;
    size_t cap;
};
static_assert(offsetof(PdxCString, u)   == 0x10u, "PdxCString::u offset mismatch");
static_assert(offsetof(PdxCString, len) == 0x20u, "PdxCString::len offset mismatch");
static_assert(offsetof(PdxCString, cap) == 0x28u, "PdxCString::cap offset mismatch");

void __fastcall HelperCLogExpandNewlines(PdxCString* s) {
    thread_local uint32_t t_cnt = 0u;
    BatchInc64(g_clog_fast_nl_calls, t_cnt);

    if (!s || s->flags != 0 || s->len == 0u || !g_fn_cstring_append) return;
    const char* cur = (s->cap >= 16u) ? s->u.ptr : s->u.sso;
    if (!cur) return;

    const size_t orig_len = s->len;
    const size_t nl_count = CountNewlinesFast(cur, orig_len);
    if (nl_count == 0u) return;

    const size_t new_len = orig_len + nl_count;
    if (new_len > s->cap) {
        static char kPadSpaces[1024];
        static bool kPadInit = []() { std::memset(kPadSpaces, ' ', sizeof(kPadSpaces)); return true; }();
        (void)kPadInit;
        size_t rem = nl_count;
        while (rem > 0u) {
            const size_t chunk = (rem > sizeof(kPadSpaces)) ? sizeof(kPadSpaces) : rem;
            g_fn_cstring_append(s, kPadSpaces, chunk);
            rem -= chunk;
        }
        if (s->len != new_len) return; // fail-safe guard
    } else {
        s->len = new_len;
    }

    char* dst = (s->cap >= 16u) ? s->u.ptr : s->u.sso;
    if (!dst) return;
    ExpandNewlinesBackward(dst, orig_len, nl_count);
}

bool EmitRel32Jmp(uint8_t*& p, uintptr_t dst) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, dst)) return false;
    p += 5u;
    return true;
}

bool InstallRegisterModDefStub(uintptr_t site_addr, uintptr_t found_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x63u || orig[2] != 0x05u) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x30u; // sub rsp, 0x30 (shadow + [rsp+0x20]=local_cnt)
    *p++ = 0x8Bu; *p++ = 0x0Bu; // mov ecx, dword ptr [rbx] (saved ebx = tok)
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x54u; *p++ = 0x24u; *p++ = 0x20u; // lea rdx, [rsp + 0x20]
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperRegisterModDefLookup
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperRegisterModDefLookup);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0x4Cu; *p++ = 0x24u; *p++ = 0x20u; // movsxd rcx, dword ptr [rsp + 0x20]
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    // rcx still on stack at [rsp]; rax = entry ptr or nullptr, rcx = sign-extended db_cnt
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    *p++ = 0x74u; *p++ = 0x09u; // jz +9 (3B mov r8,rax + 1B pop rcx + 5B jmp found_tgt)
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xC0u; // mov r8, rax
    *p++ = 0x59u;
    if (!EmitRel32Jmp(p, found_tgt)) return false;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC8u; // mov rax, rcx
    *p++ = 0x59u;
    if (!EmitRel32Jmp(p, miss_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_RegModDef_O1", site_addr, orig, sizeof(orig), stub);
}

bool InstallModReadMemberStub(uintptr_t site_addr, uintptr_t found_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x4Cu || orig[1] != 0x63u || orig[2] != 0x0Du) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x44u; *p++ = 0x89u; *p++ = 0xC1u; // mov ecx, r8d (token_id)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperModReadFindIndex
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperModReadFindIndex);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (returns int32_t idx or -1)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x85u; *p++ = 0xC0u; // test eax, eax
    *p++ = 0x78u; *p++ = 0x07u; // js +7 (2B mov edi,eax + 5B jmp found_tgt)
    *p++ = 0x89u; *p++ = 0xC7u; // mov edi, eax
    if (!EmitRel32Jmp(p, found_tgt)) return false;
    if (!EmitRel32Jmp(p, miss_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ModReadMember_O1", site_addr, orig, sizeof(orig), stub);
}

bool InstallReaderVarLookupStub(uintptr_t site_addr, uintptr_t found_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[7] = {0x4Cu, 0x8Bu, 0x42u, 0x08u, 0x4Cu, 0x8Bu, 0xD0u};
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    // ecx = var_id, rdx = var_arr are already in place!
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperReaderVarFindIndex
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperReaderVarFindIndex);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (returns int32_t idx or -1)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x85u; *p++ = 0xC0u; // test eax, eax
    *p++ = 0x78u; *p++ = 0x0Cu; // js +12 (4B mov r8,[rdx+8] + 3B mov r9d,eax + 5B jmp found_tgt)
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0x42u; *p++ = 0x08u; // mov r8, qword ptr [rdx + 8]
    *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xC1u; // mov r9d, eax
    if (!EmitRel32Jmp(p, found_tgt)) return false;
    if (!EmitRel32Jmp(p, miss_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ReaderVar_O1", site_addr, orig, sizeof(orig), stub);
}

bool InstallEconTwinStub(uintptr_t site_addr, uintptr_t found_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[6]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x63u || orig[2] != 0x40u || orig[3] != 0x1Cu) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE9u; // mov rcx, rbp (CModifier*)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperEconTwinFindKey
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperEconTwinFindKey);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x85u; *p++ = 0xC0u; // test eax, eax
    *p++ = 0x78u; *p++ = 0x08u; // js +8 (3B mov r9d,eax + 5B jmp found_tgt)
    *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xC1u; // mov r9d, eax
    if (!EmitRel32Jmp(p, found_tgt)) return false;
    if (!EmitRel32Jmp(p, miss_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconTwin_SSE2", site_addr, orig, sizeof(orig), stub);
}

bool InstallAtomicXaddZeroSkipStub(const char* name, uintptr_t site_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 32u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x49u, 0x8Bu, 0x0Cu, 0xC1u, 0xF0u, 0x49u, 0x0Fu, 0xC1u, 0x08u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0x0Cu; *p++ = 0xC1u;
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC9u;
    *p++ = 0x74u; *p++ = 0x05u;
    *p++ = 0xF0u; *p++ = 0x49u; *p++ = 0x0Fu; *p++ = 0xC1u; *p++ = 0x08u;
    if (!EmitRel32Jmp(p, site_addr + 9u)) return false;

    return perf_hook::InstallRawNear5Jump(name, site_addr, orig, sizeof(orig), stub);
}

bool InstallAtomicXchgZeroSkipStub(uintptr_t site_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 32u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x4Eu, 0x8Du, 0x04u, 0xC8u, 0x33u, 0xC0u, 0x49u, 0x87u, 0x00u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x4Eu; *p++ = 0x8Du; *p++ = 0x04u; *p++ = 0xC8u;
    *p++ = 0x33u; *p++ = 0xC0u;
    *p++ = 0x49u; *p++ = 0x83u; *p++ = 0x38u; *p++ = 0x00u;
    *p++ = 0x74u; *p++ = 0x03u;
    *p++ = 0x49u; *p++ = 0x87u; *p++ = 0x00u;
    if (!EmitRel32Jmp(p, site_addr + 9u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_AtomicXchg_ZeroSkip", site_addr, orig, sizeof(orig), stub);
}

bool InstallCLogFastNewlineStub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x48u, 0x8Bu, 0xDFu, 0x41u, 0xBDu, 0x01u, 0x00u, 0x00u, 0x00u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x40u;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC1u; // mov rcx, rax
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperCLogExpandNewlines
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperCLogExpandNewlines);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CLog_FastNewline", site_addr, orig, sizeof(orig), stub);
}

bool InstallPtrArrayRemoveStub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x85u || orig[1] != 0xD2u || orig[2] != 0x7Eu ||
        orig[4] != 0x48u || orig[5] != 0x8Bu || orig[6] != 0x41u || orig[7] != 0x08u) {
        return false;
    }

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x0Bu; // mov rcx, qword ptr [rbx] (saved rbx = registry*)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xFAu; // mov rdx, rdi (target elem*)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperPtrArrayRemoveFast
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperPtrArrayRemoveFast);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_PtrArrayRemove_SSE2", site_addr, orig, sizeof(orig), stub);
}

bool InstallFindModIdByTokStub(uintptr_t site_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 32u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x8Bu || orig[2] != 0x05u) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, &DetourFindModIdByToken
    const uint64_t fn = reinterpret_cast<uint64_t>(&DetourFindModIdByToken);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xE0u; // jmp rax (leaf tail-call, zero trampoline!)
    return perf_hook::InstallRawNear5Jump("STELLARIS_FindModIdByTok", site_addr, orig, sizeof(orig), stub);
}

bool InstallLocAddStub(uintptr_t site_addr, uintptr_t hit_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x45u, 0x85u, 0xC0u, 0x7Eu, 0x4Du, 0x4Cu, 0x8Bu, 0x4Fu, 0x50u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u; // mov rcx, rdi (table*)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF2u; // mov rdx, rsi (key_hash)
    *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xE8u; // mov r8d, ebp (file_idx)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperLocAddFindIndex
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperLocAddFindIndex);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (returns idx or -1)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x85u; *p++ = 0xC0u; // test eax, eax
    *p++ = 0x78u; *p++ = 0x0Eu; // js +14 (2B mov ecx,eax + 3B movsxd rdx,eax + 4B mov r9,[rdi+0x50] + 5B jmp hit_tgt)
    *p++ = 0x89u; *p++ = 0xC1u; // mov ecx, eax
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0xD0u; // movsxd rdx, eax
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0x4Fu; *p++ = 0x50u; // mov r9, [rdi + 0x50]
    if (!EmitRel32Jmp(p, hit_tgt)) return false;
    // miss: set ecx = [rdi + 0x5c] so `cmp ecx, [rdi + 0x5c]` takes equal (append) branch!
    *p++ = 0x8Bu; *p++ = 0x4Fu; *p++ = 0x5Cu; // mov ecx, dword ptr [rdi + 0x5c]
    if (!EmitRel32Jmp(p, miss_tgt)) return false;
    return perf_hook::InstallRawNear5Jump("STELLARIS_LocAdd_O1", site_addr, orig, sizeof(orig), stub);
}

bool InstallLocDupStub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 144u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x45u, 0x85u, 0xDBu, 0x0Fu, 0x8Eu, 0x9Eu, 0x00u, 0x00u, 0x00u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x30u; // sub rsp, 0x30 (shadow + arg5 + arg6)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u; // mov rcx, rdi (table*)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF2u; // mov rdx, rsi (key_hash)
    *p++ = 0x45u; *p++ = 0x89u; *p++ = 0xF0u; // mov r8d, r14d (max_out)
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0x4Du; *p++ = 0x40u; // mov r9, [rbp + 0x40] (out_keys)
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0x6Cu; *p++ = 0x24u; *p++ = 0x20u; // mov [rsp + 0x20], r13 (out_vals)
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0x64u; *p++ = 0x24u; *p++ = 0x28u; // mov [rsp + 0x28], r12 (out_files)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperLocDupCollect
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperLocDupCollect);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (returns match count in eax)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xC1u; // mov r9d, eax (4th arg to 0x1d4faf0!)
    if (!EmitRel32Jmp(p, done_tgt)) return false;
    return perf_hook::InstallRawNear5Jump("STELLARIS_LocDup_O1", site_addr, orig, sizeof(orig), stub);
}

bool InstallParForWaitStub(uintptr_t site_addr, uintptr_t loop_tgt, uintptr_t pump_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[5] = {0x48u, 0x3Bu, 0xCAu, 0x74u, 0x45u};
    uint8_t orig[5]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Fast path: if rcx != rdx (more tasks to steal!), jump straight back to site_addr + 5!
    *p++ = 0x48u; *p++ = 0x3Bu; *p++ = 0xCAu;
    *p++ = 0x74u; *p++ = 0x05u; // je +5 (fall through to slow wait)
    if (!EmitRel32Jmp(p, site_addr + 5u)) return false;

    // Slow path (all tasks running on workers): wait on [rdi]->impl->state via WAITPKG / PAUSE
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u; // mov rcx, rdi (CTask** slot)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperParForWaitOrPump
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperParForWaitOrPump);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (1 = run UI pump, 0 = recheck loop)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x84u; *p++ = 0xC0u; // test al, al
    *p++ = 0x75u; *p++ = 0x05u; // jnz +5 -> pump_tgt
    if (!EmitRel32Jmp(p, loop_tgt)) return false;
    if (!EmitRel32Jmp(p, pump_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ParFor_WaitBackoff", site_addr, orig, sizeof(orig), stub);
}

// Emits hardware `sqrtsd` + exact +-1 verify (reg_kind 0: r8, 1: rcx); preserves xmm0 on stack.
size_t EmitIsqrt64Body(uint8_t* buf, size_t cap, uint8_t reg_kind) noexcept {
    if (!buf || cap < 112u) return 0u;
    uint8_t* p = buf;
    uint8_t* patch_jle_done = nullptr;

    if (reg_kind == 0u) {
        *p++ = 0x49u; *p++ = 0x83u; *p++ = 0xF8u; *p++ = 0x01u;
        *p++ = 0x7Eu; patch_jle_done = p++;
        *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x10u;
        *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x7Fu; *p++ = 0x04u; *p++ = 0x24u;
        *p++ = 0xF2u; *p++ = 0x49u; *p++ = 0x0Fu; *p++ = 0x2Au; *p++ = 0xC0u;
        *p++ = 0xF2u; *p++ = 0x0Fu; *p++ = 0x51u; *p++ = 0xC0u;
        *p++ = 0xF2u; *p++ = 0x48u; *p++ = 0x0Fu; *p++ = 0x2Cu; *p++ = 0xC8u;
        *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x6Fu; *p++ = 0x04u; *p++ = 0x24u;
        *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x10u;
        *p++ = 0xB8u; *p++ = 0x33u; *p++ = 0xF3u; *p++ = 0x04u; *p++ = 0xB5u;
        *p++ = 0x48u; *p++ = 0x39u; *p++ = 0xC1u;
        *p++ = 0x48u; *p++ = 0x0Fu; *p++ = 0x47u; *p++ = 0xC8u;
        // lbl_down: mov r9, rcx; imul r9, rcx; cmp r9, r8; jle lbl_up; dec rcx; jmp lbl_down
        uint8_t* lbl_down = p;
        *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xC9u;
        *p++ = 0x4Cu; *p++ = 0x0Fu; *p++ = 0xAFu; *p++ = 0xC9u;
        *p++ = 0x4Du; *p++ = 0x39u; *p++ = 0xC1u;
        *p++ = 0x7Eu; uint8_t* patch_jle_up = p++;
        *p++ = 0x48u; *p++ = 0xFFu; *p++ = 0xC9u;
        *p++ = 0xEBu; *p++ = static_cast<uint8_t>(static_cast<int8_t>(lbl_down - (p + 1)));
        uint8_t* lbl_up = p;
        *patch_jle_up = static_cast<uint8_t>(static_cast<int8_t>(lbl_up - (patch_jle_up + 1)));
        *p++ = 0x48u; *p++ = 0x39u; *p++ = 0xC1u;
        *p++ = 0x73u; uint8_t* patch_jae_st = p++;
        *p++ = 0x4Cu; *p++ = 0x8Du; *p++ = 0x49u; *p++ = 0x01u;
        *p++ = 0x4Du; *p++ = 0x0Fu; *p++ = 0xAFu; *p++ = 0xC9u;
        *p++ = 0x4Du; *p++ = 0x39u; *p++ = 0xC1u;
        *p++ = 0x7Fu; uint8_t* patch_jg_st = p++;
        *p++ = 0x48u; *p++ = 0xFFu; *p++ = 0xC1u;
        *p++ = 0xEBu; *p++ = static_cast<uint8_t>(static_cast<int8_t>(lbl_up - (p + 1)));
        // lbl_store: mov r8, rcx
        uint8_t* lbl_store = p;
        *patch_jae_st = static_cast<uint8_t>(static_cast<int8_t>(lbl_store - (patch_jae_st + 1)));
        *patch_jg_st  = static_cast<uint8_t>(static_cast<int8_t>(lbl_store - (patch_jg_st + 1)));
        *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xC8u;
    } else {
        *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xF9u; *p++ = 0x01u;
        *p++ = 0x7Eu; patch_jle_done = p++;
        *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x10u;
        *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x7Fu; *p++ = 0x04u; *p++ = 0x24u;
        *p++ = 0xF2u; *p++ = 0x48u; *p++ = 0x0Fu; *p++ = 0x2Au; *p++ = 0xC1u;
        *p++ = 0xF2u; *p++ = 0x0Fu; *p++ = 0x51u; *p++ = 0xC0u;
        *p++ = 0xF2u; *p++ = 0x4Cu; *p++ = 0x0Fu; *p++ = 0x2Cu; *p++ = 0xC0u;
        *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x6Fu; *p++ = 0x04u; *p++ = 0x24u;
        *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x10u;
        *p++ = 0xB8u; *p++ = 0x33u; *p++ = 0xF3u; *p++ = 0x04u; *p++ = 0xB5u;
        *p++ = 0x49u; *p++ = 0x39u; *p++ = 0xC0u;
        *p++ = 0x4Cu; *p++ = 0x0Fu; *p++ = 0x47u; *p++ = 0xC0u;
        // lbl_down: mov r9, r8; imul r9, r8; cmp r9, rcx; jle lbl_up; dec r8; jmp lbl_down
        uint8_t* lbl_down = p;
        *p++ = 0x4Du; *p++ = 0x89u; *p++ = 0xC1u;
        *p++ = 0x4Du; *p++ = 0x0Fu; *p++ = 0xAFu; *p++ = 0xC8u;
        *p++ = 0x49u; *p++ = 0x39u; *p++ = 0xC9u;
        *p++ = 0x7Eu; uint8_t* patch_jle_up = p++;
        *p++ = 0x49u; *p++ = 0xFFu; *p++ = 0xC8u;
        *p++ = 0xEBu; *p++ = static_cast<uint8_t>(static_cast<int8_t>(lbl_down - (p + 1)));
        uint8_t* lbl_up = p;
        *patch_jle_up = static_cast<uint8_t>(static_cast<int8_t>(lbl_up - (patch_jle_up + 1)));
        *p++ = 0x49u; *p++ = 0x39u; *p++ = 0xC0u;
        *p++ = 0x73u; uint8_t* patch_jae_st = p++;
        *p++ = 0x4Du; *p++ = 0x8Du; *p++ = 0x48u; *p++ = 0x01u;
        *p++ = 0x4Du; *p++ = 0x0Fu; *p++ = 0xAFu; *p++ = 0xC9u;
        *p++ = 0x49u; *p++ = 0x39u; *p++ = 0xC9u;
        *p++ = 0x7Fu; uint8_t* patch_jg_st = p++;
        *p++ = 0x49u; *p++ = 0xFFu; *p++ = 0xC0u;
        *p++ = 0xEBu; *p++ = static_cast<uint8_t>(static_cast<int8_t>(lbl_up - (p + 1)));
        // lbl_store: mov rcx, r8
        uint8_t* lbl_store = p;
        *patch_jae_st = static_cast<uint8_t>(static_cast<int8_t>(lbl_store - (patch_jae_st + 1)));
        *patch_jg_st  = static_cast<uint8_t>(static_cast<int8_t>(lbl_store - (patch_jg_st + 1)));
        *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xC1u;
    }

    *patch_jle_done = static_cast<uint8_t>(static_cast<int8_t>(p - (patch_jle_done + 1)));
    return static_cast<size_t>(p - buf);
}

bool InstallIsqrt64Stub(uintptr_t site_addr, uintptr_t resume_addr, uint8_t reg_kind) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[6]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (reg_kind == 0u) {
        if (orig[0] != 0x49u || orig[1] != 0x83u || orig[2] != 0xF8u || orig[3] != 0x01u || orig[4] != 0x7Eu) return false;
    } else {
        if (orig[0] != 0x48u || orig[1] != 0x83u || orig[2] != 0xF9u || orig[3] != 0x01u || orig[4] != 0x7Eu) return false;
    }

    const size_t body_len = EmitIsqrt64Body(stub, 112u, reg_kind);
    if (body_len == 0u) return false;
    uint8_t* p = stub + body_len;
    if (!EmitRel32Jmp(p, resume_addr)) return false;
    return perf_hook::InstallRawNear5Jump("STELLARIS_FastIsqrt64", site_addr, orig, sizeof(orig), stub);
}

bool InstallHyperlaneAllPairsCsrStub(uintptr_t fn_base) {
    // Scan [fn_base..+0x350] for outer row-loop header (`mov eax,[rbp+0x14]; dec eax; ...; jle`).
    uint8_t fn_buf[0x350]{};
    if (!perf_hook::SafeReadBytes(fn_base, fn_buf, sizeof(fn_buf))) return false;

    static constexpr uint8_t kLoopPat[13] = {
        0x8Bu, 0x45u, 0x14u, 0xFFu, 0xC8u, 0x49u, 0x8Bu, 0xDFu, 0x48u, 0x63u, 0xF8u, 0x85u, 0xC0u
    };
    static constexpr uint8_t kEdgeCntPat[7] = {
        0x83u, 0xBAu, 0x5Cu, 0x06u, 0x00u, 0x00u, 0x00u
    };

    uintptr_t loop_entry = 0u;
    uintptr_t loop_exit  = 0u;
    uint8_t   orig[5]{};

    for (size_t i = 0x100u; i + sizeof(kLoopPat) + 10u < sizeof(fn_buf); ++i) {
        if (std::memcmp(fn_buf + i, kLoopPat, sizeof(kLoopPat)) != 0) continue;
        const size_t j = i + sizeof(kLoopPat);
        size_t body_off = 0u;
        int32_t rel = 0;
        if (fn_buf[j] == 0x7Eu) {
            rel = static_cast<int8_t>(fn_buf[j + 1u]);
            body_off = j + 2u;
        } else if (fn_buf[j] == 0x0Fu && fn_buf[j + 1u] == 0x8Eu) {
            std::memcpy(&rel, fn_buf + j + 2u, 4u);
            body_off = j + 6u;
        } else {
            continue;
        }
        if (rel <= 0x30 || rel >= 0x200) continue;
        const size_t exit_off = body_off + static_cast<size_t>(rel);
        if (exit_off >= sizeof(fn_buf)) continue;

        // Verify loop body starts with `mov rax, [rbp + 8]` (stars_arr.data) and references
        // star hyperlane count (+0x65C), r12 (dist_mat), and r13 (jumps_mat).
        if (fn_buf[body_off] != 0x48u || fn_buf[body_off + 1u] != 0x8Bu ||
            fn_buf[body_off + 2u] != 0x45u || fn_buf[body_off + 3u] != 0x08u) {
            continue;
        }
        bool has_edge_cnt = false;
        bool has_r12_store = false;
        bool has_r13_store = false;
        for (size_t k = body_off; k + 3u < exit_off; ++k) {
            if (!has_edge_cnt && k + sizeof(kEdgeCntPat) <= exit_off &&
                std::memcmp(fn_buf + k, kEdgeCntPat, sizeof(kEdgeCntPat)) == 0) {
                has_edge_cnt = true;
            }
            if (fn_buf[k] == 0x4Cu && fn_buf[k + 1u] == 0x89u) {
                if (fn_buf[k + 2u] == 0x65u) has_r12_store = true; // mov [rbp+disp8], r12
                if (fn_buf[k + 2u] == 0x6Du) has_r13_store = true; // mov [rbp+disp8], r13
            }
        }
        if (!has_edge_cnt || !has_r12_store || !has_r13_store) continue;

        loop_entry = fn_base + i;
        loop_exit  = fn_base + exit_off;
        std::memcpy(orig, fn_buf + i, sizeof(orig));
        break;
    }
    if (!loop_entry || !loop_exit) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(loop_entry, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE1u; // mov rcx, r12 (dist_mat*)
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xEAu; // mov rdx, r13 (jumps_mat*)
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xE8u; // mov r8, rbp (stars_arr*)
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, HelperHyperlaneAllPairsCsr
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperHyperlaneAllPairsCsr);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax (returns 1=done, 0=fallback)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x84u; *p++ = 0xC0u; // test al, al
    *p++ = 0x75u; *p++ = 0x0Au; // jnz +10 (skip 5B displaced orig + 5B fallback jmp)
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!EmitRel32Jmp(p, loop_entry + sizeof(orig))) return false;
    if (!EmitRel32Jmp(p, loop_exit)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_Hyperlane_AllPairsCsr", loop_entry, orig, sizeof(orig), stub);
}

int32_t __fastcall HelperPruneMapIconArrayFast(uint8_t* icon_arr,
                                               uint8_t* pool_arr,
                                               uint8_t* all_icons) noexcept {
    return PruneMapIconArrayFast(icon_arr, pool_arr, all_icons, g_fn_mapicon_pool_insert);
}

bool InstallMapIconPruneStub(uintptr_t fn_base) {
    const uintptr_t patch_addr  = fn_base + 0x24u;
    const uintptr_t resume_addr = fn_base + 0x123u;
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(patch_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x44u || orig[1] != 0x8Du || orig[2] != 0x78u || orig[3] != 0xFFu ||
        orig[4] != 0x45u || orig[5] != 0x85u || orig[6] != 0xFFu) {
        return false;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(patch_addr, 64u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE9u;
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xEAu;
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xF8u;
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperPruneMapIconArrayFast);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;
    *p++ = 0x5Bu;
    if (!EmitRel32Jmp(p, resume_addr)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_MapIcon_PruneO_N", patch_addr, orig, sizeof(orig), stub);
}

uint8_t __fastcall DetourModReadMember(void* self, void* reader, int32_t token_id) {
    if (static_cast<uint32_t>(token_id) != g_moddef_skip_a &&
        static_cast<uint32_t>(token_id) != g_moddef_skip_b &&
        g_mod_def_db_slot && g_mod_def_cnt_slot) {
        const uint8_t* data = *g_mod_def_db_slot;
        const int32_t  cnt  = *g_mod_def_cnt_slot;
        if (cnt <= 0 || !g_moddef_tokens.Contains(data, cnt, token_id)) {
            thread_local uint32_t t_neg = 0u;
            BatchInc64(g_moddef_neg_fast_hits, t_neg);
            return 0u;
        }
    }
    return g_orig_mod_read_member(self, reader, token_id);
}

// 4. RobinHood192::Find (0x03516C0) — Fast Unrolled FNV-1a + Prefetch
const uint8_t** __fastcall DetourRh192Find(const uint8_t* table,
                                          const uint8_t** out_it,
                                          const uint32_t* key_ptr) {
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(table + 0x08u);
    const int32_t  mask    = *reinterpret_cast<const int32_t*>(table + 0x14u);
    const uint8_t  max_d   = *reinterpret_cast<const uint8_t*>(table + 0x18u);
    *out_it = RobinHood192FindFast(buckets, mask, max_d, *key_ptr);
    return out_it;
}

// /GR- Trigger devirtualized dispatch + 32KB L1D vtable cache (active when g_script_profiler == 0).
constexpr uint32_t kVtblCacheSize  = 2048u; // 2048 * 16B = 32 KB (fits in L1D!)
constexpr uint32_t kVtblCacheMask  = kVtblCacheSize - 1u;
constexpr uint32_t kVtblMaxProbe   = 24u;

enum class TriggerKind : uint8_t {
    Generic      = 0,
    AndTrig      = 1,
    OrTrig       = 2,
    NorTrig      = 3,
    ScriptedTrig = 4,
    IfTrig       = 5
};

struct TriggerVtableEntry {
    // vtbl_rva: 0 = empty, 1 = claiming, >= 2 = (vtbl - g_sim_host_base)
    std::atomic<uint32_t> vtbl_rva{0u};
    // [25:0]=fn_eval_rva (0=>vtbl[3]), [26]=const_mask, [27]=base_check, [28]=base_wrap, [31:29]=TriggerKind
    uint32_t              eval_rva_flags = 0u;
    uint64_t              const_mask     = 0ULL;

    static constexpr uint32_t kEvalRvaMask    = 0x03FFFFFFu;
    static constexpr uint32_t kFlagConstMask  = 1u << 26u;
    static constexpr uint32_t kFlagBaseCheck  = 1u << 27u;
    static constexpr uint32_t kFlagBaseWrap   = 1u << 28u;

    __forceinline uint32_t    EvalRva() const noexcept       { return eval_rva_flags & kEvalRvaMask; }
    __forceinline bool        HasConstMask() const noexcept  { return (eval_rva_flags & kFlagConstMask) != 0u; }
    __forceinline bool        UsesBaseCheck() const noexcept { return (eval_rva_flags & kFlagBaseCheck) != 0u; }
    __forceinline bool        UsesBaseWrap() const noexcept  { return (eval_rva_flags & kFlagBaseWrap) != 0u; }
    __forceinline TriggerKind Kind() const noexcept          { return static_cast<TriggerKind>(eval_rva_flags >> 29u); }
};
static_assert(sizeof(TriggerVtableEntry) == 16u, "TriggerVtableEntry must be 16 bytes");

alignas(64) TriggerVtableEntry g_vtbl_cache[kVtblCacheSize];

// Fast 5-pointer inline cache for canonical composite & scope-change vtables
uintptr_t g_fast_vtbl_and          = 0u;
uintptr_t g_fast_vtbl_or           = 0u;
uintptr_t g_fast_vtbl_nor          = 0u;
uintptr_t g_fast_vtbl_scripted     = 0u;
uintptr_t g_fast_vtbl_scope_change = 0u;

__forceinline uintptr_t GetCachedDetourIsValid() noexcept {
    uintptr_t va = g_cached_detour_isvalid.load(std::memory_order_relaxed);
    if (va == 0u) [[unlikely]] {
        const uintptr_t probed = stellaris_engine::GetEventScopeIsValidDetourAddr();
        va = probed ? probed : 1u;
        g_cached_detour_isvalid.store(va, std::memory_order_relaxed);
    }
    return (va > 1u) ? va : 0u;
}

__forceinline uint32_t VtblCacheIndex(uint32_t vtbl_rva) noexcept {
    return static_cast<uint32_t>(((static_cast<uint64_t>(vtbl_rva) >> 3u) * 11400714819323198485ULL) >> 53u);
}

__forceinline uintptr_t ResolveVtblEvalImpl(uintptr_t vtbl, const TriggerVtableEntry* meta) noexcept {
    const uint32_t rva = meta->EvalRva();
    return (rva != 0u) ? (g_sim_host_base + static_cast<uintptr_t>(rva))
                       : *reinterpret_cast<const uintptr_t*>(vtbl + 0x18u);
}

__declspec(noinline) const TriggerVtableEntry* AnalyzeVtableSlow(uintptr_t vtbl, uint32_t vtbl_rva, uint32_t base_idx) noexcept {
    const auto* vslots = reinterpret_cast<const uintptr_t*>(vtbl);
    const uintptr_t fn_v2  = vslots[2];  // EvaluateProfiled
    const uintptr_t fn_v3  = vslots[3];  // EvaluateImpl
    const uintptr_t fn_v14 = vslots[14]; // GetSupportedScopesMask (+0x70)
    const uintptr_t fn_v23 = vslots[23]; // CheckScope (+0xB8)

    uint64_t mask = 0ULL;
    const bool has_const = (fn_v14 >= 0x10000ULL) &&
                           TryDecodeConstMaskLeaf(reinterpret_cast<const uint8_t*>(fn_v14), 16u, mask);

    TriggerKind kind = TriggerKind::Generic;
    if (fn_v3 == g_addr_and_trig_eval)                             kind = TriggerKind::AndTrig;
    else if (fn_v3 == g_addr_or_trig_eval)                         kind = TriggerKind::OrTrig;
    else if (fn_v3 == g_addr_nor_trig_eval)                        kind = TriggerKind::NorTrig;
    else if (g_addr_scripted_trig && fn_v3 == g_addr_scripted_trig) kind = TriggerKind::ScriptedTrig;
    else if (g_addr_if_trig_eval && fn_v3 == g_addr_if_trig_eval)  kind = TriggerKind::IfTrig;

    const bool uses_base_check = (fn_v23 == g_addr_trig_check_scp);
    const bool uses_base_wrap  = (fn_v2 == g_addr_trig_eval_prof);

    // Record canonical scope-agnostic composite & scope-change vtables for zero-hash fast check
    if (uses_base_wrap && uses_base_check && has_const && mask == 0ULL) {
        if (kind == TriggerKind::AndTrig && g_fast_vtbl_and == 0u)                g_fast_vtbl_and      = vtbl;
        else if (kind == TriggerKind::OrTrig && g_fast_vtbl_or == 0u)             g_fast_vtbl_or       = vtbl;
        else if (kind == TriggerKind::NorTrig && g_fast_vtbl_nor == 0u)           g_fast_vtbl_nor      = vtbl;
        else if (kind == TriggerKind::ScriptedTrig && g_fast_vtbl_scripted == 0u) g_fast_vtbl_scripted = vtbl;
    } else if (!uses_base_wrap && g_addr_scope_change_eval != 0u &&
               fn_v2 == g_addr_scope_change_eval && g_fast_vtbl_scope_change == 0u) {
        g_fast_vtbl_scope_change = vtbl;
    }

    uint32_t eval_rva = 0u;
    if (g_sim_host_base != 0u && fn_v3 >= g_sim_host_base) {
        const uint64_t delta = static_cast<uint64_t>(fn_v3 - g_sim_host_base);
        if (delta > 0ULL && delta <= TriggerVtableEntry::kEvalRvaMask) {
            eval_rva = static_cast<uint32_t>(delta);
        }
    }

    const uint32_t packed_flags = eval_rva |
        (has_const ? TriggerVtableEntry::kFlagConstMask : 0u) |
        (uses_base_check ? TriggerVtableEntry::kFlagBaseCheck : 0u) |
        (uses_base_wrap ? TriggerVtableEntry::kFlagBaseWrap : 0u) |
        (static_cast<uint32_t>(kind) << 29u);

    // Lock-free linear-probed publish under claiming sentinel (1u) with release/acquire ordering
    for (uint32_t p = 0u; p < kVtblMaxProbe; ++p) {
        auto& e = g_vtbl_cache[(base_idx + p) & kVtblCacheMask];
        uint32_t cur = e.vtbl_rva.load(std::memory_order_acquire);
        if (cur == vtbl_rva) return &e;
        if (cur == 1u) {
            for (uint32_t sp = 0u; sp < 64u && cur == 1u; ++sp) {
                _mm_pause();
                cur = e.vtbl_rva.load(std::memory_order_acquire);
            }
            if (cur == vtbl_rva) return &e;
        }
        if (cur == 0u) {
            uint32_t expected = 0u;
            if (e.vtbl_rva.compare_exchange_strong(expected, 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                e.const_mask     = mask;
                e.eval_rva_flags = packed_flags;
                e.vtbl_rva.store(vtbl_rva, std::memory_order_release);
                return &e;
            }
            if (expected == vtbl_rva) return &e;
        }
    }
    return nullptr;
}

__forceinline const TriggerVtableEntry* LookupOrAnalyzeVtable(uintptr_t vtbl) noexcept {
    const uintptr_t base = g_sim_host_base;
    if (base == 0u || vtbl <= base + 1u) return nullptr;
    const uintptr_t delta = vtbl - base;
    if (delta > 0xFFFFFFFFULL) return nullptr;
    const uint32_t vtbl_rva = static_cast<uint32_t>(delta);
    const uint32_t idx = VtblCacheIndex(vtbl_rva);
    const uint32_t a0 = g_vtbl_cache[idx].vtbl_rva.load(std::memory_order_acquire);
    if (a0 == vtbl_rva) {
        return &g_vtbl_cache[idx];
    }
    if (a0 != 0u) {
        for (uint32_t p = 1u; p < kVtblMaxProbe; ++p) {
            const uint32_t s = (idx + p) & kVtblCacheMask;
            const uint32_t a = g_vtbl_cache[s].vtbl_rva.load(std::memory_order_acquire);
            if (a == vtbl_rva) return &g_vtbl_cache[s];
            if (a == 0u) break;
        }
    }
    return AnalyzeVtableSlow(vtbl, vtbl_rva, idx);
}

__forceinline bool IsScriptProfilerOff() noexcept {
    return g_script_prof_slot && (*g_script_prof_slot == 0u);
}

uint8_t FastEvalChildVirtual(void* self, void* scope, uint32_t depth, bool& scope_valid_known) noexcept;
uint8_t FastEvalBaseWithMeta(void* self,
                             void* scope,
                             uintptr_t vtbl,
                             const TriggerVtableEntry* meta,
                             uint32_t depth,
                             bool& scope_valid_known) noexcept;

// W^X dual-mapped x86-64 Trigger Micro-JIT: AST flattening, hot leaf inlines, init_svk
// propagation (r8d: -1 unknown, 1 valid), 2048x4 TLS L1 + 65536x4 global L2 seqlock cache.
using JitBoolTriggerFn = uint8_t(__fastcall*)(const void* self, const void* scope, int32_t init_svk);

constexpr uint32_t kTrigJitSets       = 65536u;
constexpr uint32_t kTrigJitSetMask    = kTrigJitSets - 1u;
constexpr uint32_t kTrigJitWays       = 4u;
constexpr uint32_t kTrigJitThreshold  = 32u;
constexpr uint32_t kTrigJitMaxCompile = 131072u;
constexpr uint8_t  kTrigModeIf        = 3u; // And=0, Nor=1, Or=2, If=3 (fits in 2-bit cnt_mode)

__forceinline JitBoolTriggerFn TrigJitNonCompilableSentinel() noexcept {
    return reinterpret_cast<JitBoolTriggerFn>(static_cast<uintptr_t>(1u));
}

__forceinline bool IsValidTrigJitFn(JitBoolTriggerFn fn) noexcept {
    return fn != nullptr && fn != TrigJitNonCompilableSentinel();
}

__forceinline uint32_t PackTrigCountMode(int32_t count, uint8_t mode_u8) noexcept {
    return (static_cast<uint32_t>(count) << 2u) | (static_cast<uint32_t>(mode_u8) & 3u);
}

struct StTrigJitSlab {
    eng::mem::WxDualMap mem{};
    uint8_t*            rw_base   = nullptr;
    uint8_t*            rx_base   = nullptr;
    size_t              cap       = 0u;
    size_t              used      = 0u;
    bool                wx_dual   = false;
    PVOID               grow_tbl  = nullptr;
    RUNTIME_FUNCTION*   rf_arr    = nullptr;
    DWORD               rf_cnt    = 0u;
    DWORD               rf_max    = 0u;
    uint32_t            uw_trig_rva     = 0u;
    uint32_t            uw_leaf_rva     = 0u;
    uint32_t            uw_trig_r15_rva = 0u;
};

struct StUnwindInfoTrig {
    uint8_t  ver_flags;
    uint8_t  prolog_sz;
    uint8_t  code_cnt;
    uint8_t  frame_reg;
    uint16_t codes[4];
};
struct StUnwindInfoTrigR15 {
    uint8_t  ver_flags;
    uint8_t  prolog_sz;
    uint8_t  code_cnt;
    uint8_t  frame_reg;
    uint16_t codes[6]; // 5 active codes + 1 alignment pad
};
struct StUnwindInfoLeaf {
    uint8_t ver_flags;
    uint8_t prolog_sz;
    uint8_t code_cnt;
    uint8_t frame_reg;
};

using FnStRtlAddGft  = DWORD(NTAPI*)(PVOID*, PRUNTIME_FUNCTION, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
using FnStRtlGrowGft = VOID(NTAPI*)(PVOID, DWORD);
using FnStRtlDelGft  = VOID(NTAPI*)(PVOID);

SRWLOCK                     g_st_jit_code_lock = SRWLOCK_INIT;
StTrigJitSlab*              g_st_jit_cur_slab  = nullptr;
std::vector<StTrigJitSlab*> g_st_jit_slabs;
std::atomic<uint64_t>       g_st_jit_compiled{0ULL};
std::atomic<bool>           g_st_jit_wx_dual{false};
FnStRtlAddGft               g_st_rtl_add_gft  = nullptr;
FnStRtlGrowGft              g_st_rtl_grow_gft = nullptr;
FnStRtlDelGft               g_st_rtl_del_gft  = nullptr;
bool                        g_st_rtl_probed   = false;

constexpr size_t kStJitSlabBytes    = 2u * 1024u * 1024u;
constexpr size_t kStJitMaxSlabs     = 32u; // Hard 64 MB cap across process lifetime
constexpr DWORD  kStJitMaxFuncsSlab = 16384u;

__forceinline uint16_t MakeStUnwindCode(uint8_t prolog_off, uint8_t op, uint8_t info) noexcept {
    return static_cast<uint16_t>(prolog_off) |
           static_cast<uint16_t>((op & 0x0Fu) << 8u) |
           static_cast<uint16_t>((info & 0x0Fu) << 12u);
}

void ProbeStRtlGftLocked() noexcept {
    if (g_st_rtl_probed) return;
    g_st_rtl_probed = true;
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (hNt) {
        g_st_rtl_add_gft  = reinterpret_cast<FnStRtlAddGft>(GetProcAddress(hNt, "RtlAddGrowableFunctionTable"));
        g_st_rtl_grow_gft = reinterpret_cast<FnStRtlGrowGft>(GetProcAddress(hNt, "RtlGrowFunctionTable"));
        g_st_rtl_del_gft  = reinterpret_cast<FnStRtlDelGft>(GetProcAddress(hNt, "RtlDeleteGrowableFunctionTable"));
    }
}

StTrigJitSlab* CreateStJitSlabLocked(size_t min_bytes) noexcept {
    if (g_st_jit_slabs.size() >= kStJitMaxSlabs) {
        return nullptr;
    }
    const size_t sz = (min_bytes > kStJitSlabBytes) ? ((min_bytes + 65535u) & ~size_t(65535u)) : kStJitSlabBytes;

    // Strictly require true W^X dual mapping (separate RW write view + permanent RX execute view).
    // Never fall back to VirtualProtect(PAGE_READWRITE) toggling on pages containing live executable triggers!
    eng::mem::WxDualMap reg{};
    if (!eng::mem::AllocWxDualMap(sz, true, reg, true) || !reg.wx_dual || !reg.rx_base || !reg.rw_base) {
        return nullptr;
    }

    auto* slab    = new StTrigJitSlab();
    slab->mem     = reg;
    slab->rw_base = reg.rw_base;
    slab->rx_base = reg.rx_base;
    slab->cap     = reg.size;
    slab->wx_dual = reg.wx_dual;

    // 13-byte prologue matching ENDBR64 (4) + push rbx (1) + push r13 (2) + push r14 (2) + sub rsp, 0x20 (4)
    StUnwindInfoTrig uit{};
    uit.ver_flags = 1u;
    uit.prolog_sz = 13u;
    uit.code_cnt  = 4u;
    uit.frame_reg = 0u;
    uit.codes[0]  = MakeStUnwindCode(13u, 2u, (0x20u / 8u) - 1u);
    uit.codes[1]  = MakeStUnwindCode(9u,  0u, 14u);
    uit.codes[2]  = MakeStUnwindCode(7u,  0u, 13u);
    uit.codes[3]  = MakeStUnwindCode(5u,  0u, 3u);

    StUnwindInfoLeaf uil{};
    uil.ver_flags = 1u;
    uil.prolog_sz = 0u;
    uil.code_cnt  = 0u;
    uil.frame_reg = 0u;

    // 15-byte prologue: ENDBR64 (4) + push rbx (5) + push r13 (7) + push r14 (9) + push r15 (11) + sub rsp, 0x28 (15)
    StUnwindInfoTrigR15 uir{};
    uir.ver_flags = 1u;
    uir.prolog_sz = 15u;
    uir.code_cnt  = 5u;
    uir.frame_reg = 0u;
    uir.codes[0]  = MakeStUnwindCode(15u, 2u, (0x28u / 8u) - 1u);
    uir.codes[1]  = MakeStUnwindCode(11u, 0u, 15u);
    uir.codes[2]  = MakeStUnwindCode(9u,  0u, 14u);
    uir.codes[3]  = MakeStUnwindCode(7u,  0u, 13u);
    uir.codes[4]  = MakeStUnwindCode(5u,  0u, 3u);
    uir.codes[5]  = 0u;

    slab->uw_trig_rva = 0u;
    std::memcpy(slab->rw_base + 0u, &uit, sizeof(uit));
    slab->uw_leaf_rva = 16u;
    std::memcpy(slab->rw_base + 16u, &uil, sizeof(uil));
    slab->uw_trig_r15_rva = 32u;
    std::memcpy(slab->rw_base + 32u, &uir, sizeof(uir));
    slab->used = 64u;

    eng::compat::RegisterSelfCodeRange(reinterpret_cast<uintptr_t>(slab->rx_base), slab->cap);

    ProbeStRtlGftLocked();
    if (g_st_rtl_add_gft) {
        slab->rf_arr = new RUNTIME_FUNCTION[kStJitMaxFuncsSlab]{};
        slab->rf_max = kStJitMaxFuncsSlab;
        slab->rf_cnt = 0u;
        const uintptr_t rx_u = reinterpret_cast<uintptr_t>(slab->rx_base);
        if (g_st_rtl_add_gft(&slab->grow_tbl, slab->rf_arr, 0u, slab->rf_max, rx_u, rx_u + slab->cap) != 0u) {
            delete[] slab->rf_arr;
            slab->rf_arr   = nullptr;
            slab->grow_tbl = nullptr;
        }
    }

    g_st_jit_slabs.push_back(slab);
    g_st_jit_wx_dual.store(true, std::memory_order_release);
    return slab;
}

void* CommitStTrigJitCodeEx(const uint8_t* code_bytes, size_t len, uint8_t uw_kind) noexcept {
    AcquireSRWLockExclusive(&g_st_jit_code_lock);
    size_t aligned = g_st_jit_cur_slab ? ((g_st_jit_cur_slab->used + 31u) & ~size_t(31u)) : 0u;
    if (!g_st_jit_cur_slab || aligned + len > g_st_jit_cur_slab->cap ||
        (g_st_jit_cur_slab->grow_tbl && g_st_jit_cur_slab->rf_cnt >= g_st_jit_cur_slab->rf_max)) {
        g_st_jit_cur_slab = CreateStJitSlabLocked(len + 128u);
        if (!g_st_jit_cur_slab) {
            ReleaseSRWLockExclusive(&g_st_jit_code_lock);
            return nullptr;
        }
        aligned = (g_st_jit_cur_slab->used + 31u) & ~size_t(31u);
    }

    uint8_t* rw_dst = g_st_jit_cur_slab->rw_base + aligned;
    uint8_t* rx_dst = g_st_jit_cur_slab->rx_base + aligned;
    std::memcpy(rw_dst, code_bytes, len);
    eng::mem::FlushCodeView(g_st_jit_cur_slab->mem, aligned, len);
    g_st_jit_cur_slab->used = aligned + len;

    if (g_st_jit_cur_slab->grow_tbl && g_st_jit_cur_slab->rf_arr &&
        g_st_jit_cur_slab->rf_cnt < g_st_jit_cur_slab->rf_max) {
        RUNTIME_FUNCTION& rf = g_st_jit_cur_slab->rf_arr[g_st_jit_cur_slab->rf_cnt++];
        rf.BeginAddress = static_cast<DWORD>(aligned);
        rf.EndAddress   = static_cast<DWORD>(aligned + len);
        rf.UnwindData   = (uw_kind == 1u) ? g_st_jit_cur_slab->uw_leaf_rva
                        : (uw_kind == 2u) ? g_st_jit_cur_slab->uw_trig_r15_rva
                                          : g_st_jit_cur_slab->uw_trig_rva;
        if (g_st_rtl_grow_gft) {
            g_st_rtl_grow_gft(g_st_jit_cur_slab->grow_tbl, g_st_jit_cur_slab->rf_cnt);
        }
    }

    ReleaseSRWLockExclusive(&g_st_jit_code_lock);
    g_st_jit_compiled.fetch_add(1u, std::memory_order_relaxed);
    return rx_dst;
}

void* CommitStTrigJitCode(const uint8_t* code_bytes, size_t len, bool is_leaf) noexcept {
    return CommitStTrigJitCodeEx(code_bytes, len, is_leaf ? 1u : 0u);
}

enum class StInlineKind : uint8_t {
    None             = 0,
    IsCountryType    = 1, // CIsCountryTypeTrigger (0x1B37A60): GetCountry->+0x2EE8 == imm64
    IsAi             = 2, // CIsAiTrigger (0x1B69960): ((GetCountry->+0x2EF0 >> 11) & 1) == (u8)imm64
    HasTechnology    = 3, // CHasTechnologyTrigger (0x1B06480): GetCountry tech_idx -> level >= min_level
    StaticGlobalFlag = 4, // CHasFlagBaseTrigger global (0x1B08450): HelperHasFlagSse2(*slot + off, flag_id)
    StaticObjFlag    = 5, // CHasFlagBaseTrigger object (0x1B08450): HelperHasFlagSse2(get_flags(scope), flag_id)
    IsPlanetClass    = 6  // CIsPlanetClassTrigger (0x1B0AA60): static Planet pool +0x148 == expected_pclass
};

bool DecodePlanetClassJitEnv(uintptr_t eval_va, PlanetClassJitEnv& out) noexcept {
    out = {};
    if (eval_va < 0x10000ULL) return false;
    uint8_t b[0x500u]{};
    if (!perf_hook::SafeReadBytes(eval_va, b, sizeof(b))) return false;

    // 1. Verify PopGroup scope check (`cmp qword ptr [rdx+8], 0x8000000`) near entry
    bool has_popgrp_cmp = false;
    for (size_t i = 0u; i + 8u <= 0x28u; ++i) {
        if (b[i] == 0x48u && b[i + 1u] == 0x81u && b[i + 2u] == 0x7Au && b[i + 3u] == 0x08u &&
            b[i + 4u] == 0x00u && b[i + 5u] == 0x00u && b[i + 6u] == 0x00u && b[i + 7u] == 0x08u) {
            has_popgrp_cmp = true;
            break;
        }
    }
    if (!has_popgrp_cmp) return false;

    // 2. Locate `cmp byte ptr [rcx+0x218], 0; mov rbx, [rcx+0x220]; jne dyn; cmp dword ptr [rcx+0x214], 0; jne dyn; mov ecx, [rcx+0xE8]`
    uintptr_t dyn_va = 0u;
    uintptr_t sw_va  = 0u;
    for (size_t i = 0x30u; i + 40u <= 0x90u; ++i) {
        if (b[i] == 0x80u && b[i + 1u] == 0xB9u && b[i + 2u] == 0x18u && b[i + 3u] == 0x02u &&
            b[i + 4u] == 0x00u && b[i + 5u] == 0x00u && b[i + 6u] == 0x00u &&
            b[i + 7u] == 0x48u && b[i + 8u] == 0x8Bu && b[i + 9u] == 0x99u &&
            b[i + 10u] == 0x20u && b[i + 11u] == 0x02u && b[i + 12u] == 0x00u && b[i + 13u] == 0x00u &&
            b[i + 14u] == 0x0Fu && b[i + 15u] == 0x85u &&
            b[i + 20u] == 0x83u && b[i + 21u] == 0xB9u && b[i + 22u] == 0x14u && b[i + 23u] == 0x02u &&
            b[i + 24u] == 0x00u && b[i + 25u] == 0x00u && b[i + 26u] == 0x00u &&
            b[i + 27u] == 0x0Fu && b[i + 28u] == 0x85u &&
            b[i + 33u] == 0x8Bu && b[i + 34u] == 0x89u && b[i + 35u] == 0xE8u &&
            b[i + 36u] == 0x00u && b[i + 37u] == 0x00u && b[i + 38u] == 0x00u) {
            int32_t rel1 = 0, rel2 = 0;
            std::memcpy(&rel1, b + i + 16u, 4u);
            std::memcpy(&rel2, b + i + 29u, 4u);
            const uintptr_t d1 = static_cast<uintptr_t>(static_cast<int64_t>(eval_va + i + 20u) + rel1);
            const uintptr_t d2 = static_cast<uintptr_t>(static_cast<int64_t>(eval_va + i + 33u) + rel2);
            if (d1 == d2 && d1 > eval_va + i + 39u && d1 < eval_va + sizeof(b) - 0x40u) {
                dyn_va = d1;
                sw_va  = eval_va + i + 39u;
                break;
            }
        }
    }
    if (!dyn_va || !sw_va) return false;

    // 3. Locate static comparison block after dyn_va:
    // `mov rcx, rdi; call GetPlanet; test rax, rax; je ...; cmp rbx, [rax+0x128]; sete al`
    uintptr_t sta_va = 0u;
    uintptr_t gp_va  = 0u;
    const size_t dyn_off = static_cast<size_t>(dyn_va - eval_va);
    for (size_t i = dyn_off; i + 23u <= sizeof(b); ++i) {
        if (b[i] == 0x48u && b[i + 1u] == 0x8Bu && b[i + 2u] == 0xCFu &&
            b[i + 3u] == 0xE8u &&
            b[i + 8u] == 0x48u && b[i + 9u] == 0x85u && b[i + 10u] == 0xC0u &&
            b[i + 11u] == 0x74u &&
            b[i + 13u] == 0x48u && b[i + 14u] == 0x3Bu && b[i + 15u] == 0x98u &&
            b[i + 16u] == 0x28u && b[i + 17u] == 0x01u && b[i + 18u] == 0x00u && b[i + 19u] == 0x00u &&
            b[i + 20u] == 0x0Fu && b[i + 21u] == 0x94u && b[i + 22u] == 0xC0u) {
            int32_t rel = 0;
            std::memcpy(&rel, b + i + 4u, 4u);
            sta_va = eval_va + i;
            gp_va  = static_cast<uintptr_t>(static_cast<int64_t>(eval_va + i + 8u) + rel);
            break;
        }
    }
    if (!sta_va || gp_va < 0x10000ULL) return false;

    // 4. Verify CEventScope::GetPlanet (0x0B04F50) Planet (stype == 2) pool lookup & extract global slots
    uint8_t gp[0x60u]{};
    if (!perf_hook::SafeReadBytes(gp_va, gp, sizeof(gp))) return false;
    if (gp[0x04u] != 0x48u || gp[0x05u] != 0x8Bu || gp[0x06u] != 0x41u || gp[0x07u] != 0x08u ||
        gp[0x08u] != 0x48u || gp[0x09u] != 0x83u || gp[0x0Au] != 0xF8u || gp[0x0Bu] != 0x02u ||
        gp[0x0Cu] != 0x75u ||
        gp[0x0Eu] != 0x4Cu || gp[0x0Fu] != 0x8Bu || gp[0x10u] != 0x05u ||
        gp[0x15u] != 0x8Bu || gp[0x16u] != 0x41u || gp[0x17u] != 0x10u ||
        gp[0x25u] != 0x41u || gp[0x26u] != 0x3Bu || gp[0x27u] != 0x48u || gp[0x28u] != 0x20u ||
        gp[0x2Du] != 0x49u || gp[0x2Eu] != 0x8Bu || gp[0x2Fu] != 0x48u || gp[0x30u] != 0x18u ||
        gp[0x3Eu] != 0x39u || gp[0x3Fu] != 0x41u || gp[0x40u] != 0x18u ||
        gp[0x43u] != 0x48u || gp[0x44u] != 0x8Bu || gp[0x45u] != 0x0Du ||
        gp[0x4Cu] != 0x48u || gp[0x4Du] != 0x8Du || gp[0x4Eu] != 0x41u || gp[0x4Fu] != 0x20u) {
        return false;
    }

    int32_t pool_disp = 0, null_disp = 0;
    std::memcpy(&pool_disp, gp + 0x11u, 4u);
    std::memcpy(&null_disp, gp + 0x46u, 4u);
    out.eval_v3_va          = eval_va;
    out.switch_start_va     = sw_va;
    out.dynamic_target_va   = dyn_va;
    out.static_target_va    = sta_va;
    out.get_planet_fn_va    = gp_va;
    out.planet_pool_slot_va = static_cast<uintptr_t>(static_cast<int64_t>(gp_va + 0x15u) + pool_disp);
    out.null_planet_slot_va = static_cast<uintptr_t>(static_cast<int64_t>(gp_va + 0x4Au) + null_disp);
    return true;
}

// Evaluates CIsPlanetClassTrigger::Evaluate's token switch; returns true only if `tok`
// routes straight to `static_target_va`.
bool IsPlanetClassStaticToken(uint32_t tok) noexcept {
    const auto& env = g_pclass_jit_env;
    if (!env.switch_start_va || !env.dynamic_target_va || !env.static_target_va) return false;
    uintptr_t pc = env.switch_start_va;
    uint32_t ecx = tok;
    bool zf = false, sf = false, of = false, cf = false;

    auto eval_jcc = [&](uint8_t cc) noexcept -> bool {
        switch (cc & 0x0Fu) {
            case 0x2u: return cf;                  // jb
            case 0x3u: return !cf;                 // jae
            case 0x4u: return zf;                  // je
            case 0x5u: return !zf;                 // jne
            case 0x6u: return cf || zf;            // jbe
            case 0x7u: return !cf && !zf;          // ja
            case 0xCu: return sf != of;            // jl
            case 0xDu: return sf == of;            // jge
            case 0xEu: return zf || (sf != of);    // jle
            case 0xFu: return !zf && (sf == of);   // jg
            default:   return false;
        }
    };

    for (uint32_t step = 0u; step < 64u; ++step) {
        if (pc == env.static_target_va)  return true;
        if (pc == env.dynamic_target_va) return false;
        if (pc < env.switch_start_va || pc > env.static_target_va) return false;

        uint8_t b[32]{};
        if (!perf_hook::SafeReadBytes(pc, b, sizeof(b))) return false;
        const uint8_t op = b[0];

        if ((op == 0x81u || op == 0x83u) && (b[1] == 0xF9u || b[1] == 0xE9u)) {
            uint32_t imm = 0u;
            size_t ilen = 0u;
            if (op == 0x81u) {
                std::memcpy(&imm, b + 2u, 4u);
                ilen = 6u;
            } else {
                imm = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(b[2])));
                ilen = 3u;
            }
            const uint32_t res = ecx - imm;
            zf = (res == 0u);
            cf = (ecx < imm);
            sf = (res & 0x80000000u) != 0u;
            of = (((ecx ^ imm) & (ecx ^ res)) & 0x80000000u) != 0u;
            if (b[1] == 0xE9u) ecx = res;
            pc += ilen;
        } else if (op >= 0x72u && op <= 0x7Fu && op != 0x78u && op != 0x79u && op != 0x7Au && op != 0x7Bu) {
            const int8_t rel = static_cast<int8_t>(b[1]);
            pc = static_cast<uintptr_t>(static_cast<int64_t>(pc + 2u) + (eval_jcc(op) ? rel : 0));
        } else if (op == 0x0Fu && b[1] >= 0x82u && b[1] <= 0x8Fu &&
                   b[1] != 0x88u && b[1] != 0x89u && b[1] != 0x8Au && b[1] != 0x8Bu) {
            int32_t rel = 0;
            std::memcpy(&rel, b + 2u, 4u);
            pc = static_cast<uintptr_t>(static_cast<int64_t>(pc + 6u) + (eval_jcc(b[1]) ? rel : 0));
        } else if (op == 0xEBu) {
            pc = static_cast<uintptr_t>(static_cast<int64_t>(pc + 2u) + static_cast<int8_t>(b[1]));
        } else if (op == 0xE9u) {
            int32_t rel = 0;
            std::memcpy(&rel, b + 1u, 4u);
            pc = static_cast<uintptr_t>(static_cast<int64_t>(pc + 5u) + rel);
        } else if (b[0] == 0x48u && b[1] == 0x63u && b[2] == 0xC1u &&
                   b[3] == 0x48u && b[4] == 0x8Du && b[5] == 0x15u &&
                   b[10] == 0x0Fu && b[11] == 0xB6u && b[12] == 0x84u && b[13] == 0x02u &&
                   b[18] == 0x8Bu && b[19] == 0x8Cu && b[20] == 0x82u &&
                   b[25] == 0x48u && b[26] == 0x03u && b[27] == 0xCAu &&
                   b[28] == 0xFFu && b[29] == 0xE1u) {
            int32_t disp_base = 0, idx_tbl = 0, off_tbl = 0;
            std::memcpy(&disp_base, b + 6u, 4u);
            std::memcpy(&idx_tbl, b + 14u, 4u);
            std::memcpy(&off_tbl, b + 21u, 4u);
            const uintptr_t rdx = static_cast<uintptr_t>(static_cast<int64_t>(pc + 10u) + disp_base);
            const int64_t   rax = static_cast<int64_t>(static_cast<int32_t>(ecx));
            uint8_t  idx = 0u;
            uint32_t off = 0u;
            const uintptr_t idx_va = static_cast<uintptr_t>(static_cast<int64_t>(rdx) + rax + static_cast<int64_t>(idx_tbl));
            if (!perf_hook::SafeReadBytes(idx_va, &idx, 1u)) return false;
            const uintptr_t off_va = static_cast<uintptr_t>(static_cast<int64_t>(rdx) + static_cast<int64_t>(idx) * 4LL + static_cast<int64_t>(off_tbl));
            if (!perf_hook::SafeReadBytes(off_va, &off, 4u)) return false;
            pc = rdx + static_cast<uintptr_t>(off);
        } else {
            return false;
        }
    }
    return false;
}

struct StTrigChildDesc {
    uintptr_t    child_ptr    = 0u;
    uintptr_t    eval_fn      = 0u;
    uint64_t     scope_mask   = 0ULL;
    uintptr_t    v23_fallback = 0u;
    uint64_t     imm64_a      = 0ULL; // expected_type / expected_ai / (tech_idx<<32 | min_level) / global_slot_va / get_flags_va
    uint64_t     imm64_b      = 0ULL; // flag_id / (add_off<<32 | flag_id)
    StInlineKind inline_kind  = StInlineKind::None;
    bool         invert       = false;
};

using StX64Buf = ckit::jit::X64Buf;

void EmitInlineGetCountry(StX64Buf& a, const ckit::jit::TriggerJitRuntimeEnv& env) {
    // Cold 1: slow_get_country (scope_bits != 4)
    const size_t cold_slow_get = a.cold.size();
    a.CB(0x48u, 0x89u, 0xD9u);                           // mov rcx, rbx
    a.CB(0x48u, 0xB8u); a.CU64(env.get_country_fn_va);   // mov rax, get_country_fn_va
    a.CB(0xFFu, 0xD0u);                                  // call rax
    const size_t fix_slow = a.hc_fixups.size();
    a.EmitColdJmpToHot(0u);

    // Cold 2: null_country (pool lookup miss)
    const size_t cold_null_ctry = a.cold.size();
    a.CB(0x48u, 0xB8u); a.CU64(env.null_country_slot_va);
    a.CB(0x48u, 0x8Bu, 0x00u);                           // mov rax, [rax]
    const size_t fix_null = a.hc_fixups.size();
    a.EmitColdJmpToHot(0u);

    // Hot: verify scope_bits == 4, check cached ptr [rbx+0x1C], then inline CountryPool lookup
    a.B(0x48u, 0x83u, 0x7Bu, 0x08u, 0x04u);              // cmp qword ptr [rbx + 0x08], 4
    a.EmitHotJccToCold(0x85u, cold_slow_get);            // jne cold_slow_get
    a.B(0x48u, 0x8Bu, 0x43u, 0x1Cu);                     // mov rax, [rbx + 0x1C]
    a.B(0x48u, 0x85u, 0xC0u);
    a.GuardJccBoundary(6u);
    a.B(0x0Fu, 0x85u);                                   // jnz rel32 hot_have_country
    const size_t jnz_have = a.code.size();
    a.I32(0);

    a.B(0x48u, 0xB8u); a.U64(env.country_pool_slot_va);
    a.B(0x48u, 0x8Bu, 0x00u);                            // mov rax, [rax]
    a.B(0x48u, 0x85u, 0xC0u);
    a.EmitHotJccToCold(0x84u, cold_null_ctry);           // jz cold_null_ctry
    a.B(0x8Bu, 0x53u, 0x10u);                            // mov edx, [rbx + 0x10]
    a.B(0x8Bu, 0xCAu);                                   // mov ecx, edx
    a.B(0x81u, 0xE1u); a.I32(0x00FFFFFF);                // and ecx, 0x00FFFFFF
    a.B(0x3Bu, 0x48u, 0x20u);                            // cmp ecx, [rax + 0x20]
    a.EmitHotJccToCold(0x83u, cold_null_ctry);           // jae cold_null_ctry
    a.B(0x48u, 0x8Bu, 0x40u, 0x18u);                     // mov rax, [rax + 0x18]
    a.B(0x48u, 0x03u, 0xC9u);                            // add rcx, rcx
    a.B(0x48u, 0x8Bu, 0x44u, 0xC8u, 0x08u);              // mov rax, [rax + rcx*8 + 8]
    a.B(0x48u, 0x85u, 0xC0u);
    a.EmitHotJccToCold(0x84u, cold_null_ctry);           // jz cold_null_ctry
    a.B(0x39u, 0x50u, 0x20u);                            // cmp [rax + 0x20], edx
    a.EmitHotJccToCold(0x85u, cold_null_ctry);           // jne cold_null_ctry

    const size_t hot_have = a.code.size();
    a.hc_fixups[fix_slow].target_off = hot_have;
    a.hc_fixups[fix_null].target_off = hot_have;
    const int32_t rel_hc = static_cast<int32_t>(
        static_cast<intptr_t>(hot_have) - static_cast<intptr_t>(jnz_have + 4u));
    std::memcpy(a.code.data() + jnz_have, &rel_hc, 4u);
}

JitBoolTriggerFn CompileStellarisBoolTriggerToX64(const StTrigChildDesc* children,
                                                  uint32_t count,
                                                  ckit::jit::TrigBoolMode mode) noexcept {
    if (count > 64u) return nullptr;
    if (count > 0u && !children) return nullptr;

    const bool default_true = (mode != ckit::jit::TrigBoolMode::Or);
    const bool skip_if_nz   = (mode == ckit::jit::TrigBoolMode::And);

    StX64Buf a(ckit::jit::NeedsIntelJccErratumPad());
    if (count == 0u) {
        a.B(0xF3u, 0x0Fu, 0x1Eu, 0xFAu); // ENDBR64
        if (default_true) { a.B(0xB8u); a.I32(1); }
        else              { a.B(0x31u, 0xC0u); }
        a.B(0xC3u);
        void* mem = CommitStTrigJitCode(a.code.data(), a.code.size(), true);
        return reinterpret_cast<JitBoolTriggerFn>(mem);
    }

    const bool has_ctry_env = (g_trig_jit_env.get_country_fn_va != 0u &&
                               g_trig_jit_env.country_pool_slot_va != 0u &&
                               g_trig_jit_env.null_country_slot_va != 0u);
    const bool has_pclass_env = (g_pclass_jit_env.eval_v3_va != 0u &&
                                 g_pclass_jit_env.planet_pool_slot_va != 0u &&
                                 g_pclass_jit_env.null_planet_slot_va != 0u);

    // Resolve accelerated DetourEventScopeIsValid directly (cached once, fallback to host IsValid)
    const uintptr_t detour_iv = GetCachedDetourIsValid();
    const uintptr_t direct_iv = detour_iv ? detour_iv : g_addr_event_scope_isvalid;

    bool any_scope_mask  = false;
    bool any_cold        = false;
    uint32_t ctry_leaves = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        const auto& ch = children[i];
        if (ch.inline_kind == StInlineKind::None && (!ch.child_ptr || !ch.eval_fn)) return nullptr;
        if (ch.scope_mask != 0ULL) { any_scope_mask = true; any_cold = true; }
        if (ch.inline_kind == StInlineKind::IsCountryType ||
            ch.inline_kind == StInlineKind::IsAi ||
            ch.inline_kind == StInlineKind::HasTechnology) {
            if (!has_ctry_env) return nullptr;
            any_cold = true;
            ++ctry_leaves;
        } else if (ch.inline_kind == StInlineKind::IsPlanetClass) {
            if (!has_pclass_env || !ch.child_ptr || !ch.eval_fn) return nullptr;
            any_cold = true;
        }
    }
    const bool use_r15_ctry_cse = (ctry_leaves >= 2u);

    a.code.reserve(64u + static_cast<size_t>(count) * 112u);
    if (any_cold) a.cold.reserve(static_cast<size_t>(count) * 80u);

    if (use_r15_ctry_cse) {
        // 15-byte prologue matching StUnwindInfoTrigR15 (16-byte stack aligned)
        a.B(0xF3u, 0x0Fu, 0x1Eu, 0xFAu); // ENDBR64 (4)
        a.B(0x53u);                      // push rbx (5)
        a.B(0x41u, 0x55u);               // push r13 (7)
        a.B(0x41u, 0x56u);               // push r14 (9)
        a.B(0x41u, 0x57u);               // push r15 (11)
        a.B(0x48u, 0x83u, 0xECu, 0x28u); // sub rsp, 0x28 (15)
        a.B(0x45u, 0x31u, 0xFFu);        // xor r15d, r15d (lazy cached Country* = nullptr)
    } else {
        // 13-byte prologue matching StUnwindInfoTrig (16-byte stack aligned)
        a.B(0xF3u, 0x0Fu, 0x1Eu, 0xFAu); // ENDBR64 (4)
        a.B(0x53u);                      // push rbx (5)
        a.B(0x41u, 0x55u);               // push r13 (7)
        a.B(0x41u, 0x56u);               // push r14 (9)
        a.B(0x48u, 0x83u, 0xECu, 0x20u); // sub rsp, 0x20 (13)
    }
    a.B(0x48u, 0x89u, 0xD3u);            // mov rbx, rdx (scope_ctx)

    if (any_scope_mask) {
        a.B(0x45u, 0x31u, 0xEDu);
        a.B(0x45u, 0x31u, 0xF6u);             // xor r14d, r14d
        a.B(0x48u, 0x85u, 0xDBu);             // test rbx, rbx
        a.B(0x74u, 0x07u);                    // jz +7
        a.B(0x4Cu, 0x8Bu, 0x6Bu, 0x08u);      // mov r13, [rbx + 0x08]
        a.B(0x45u, 0x89u, 0xC6u);             // mov r14d, r8d (init_svk: -1 unknown, 1 valid)
    } else {
        a.B(0x45u, 0x89u, 0xC6u);             // mov r14d, r8d (propagate init_svk to nested JIT callees)
    }

    std::vector<size_t> early_disp32s;
    early_disp32s.reserve(count);

    // Lazy r15 Country CSE state: avoids repeating ~70B GetCountry lookup on sibling country leaves!
    bool ctry_guaranteed_cached = false;
    bool ctry_maybe_cached      = false;
    auto emit_get_country_hoisted = [&](const StTrigChildDesc& ch) {
        if (!use_r15_ctry_cse) {
            EmitInlineGetCountry(a, g_trig_jit_env);
            return;
        }
        if (ctry_guaranteed_cached) {
            a.B(0x4Cu, 0x89u, 0xF8u); // mov rax, r15 (3 bytes, zero branches!)
            return;
        }
        if (!ctry_maybe_cached) {
            EmitInlineGetCountry(a, g_trig_jit_env);
            a.B(0x49u, 0x89u, 0xC7u); // mov r15, rax
            if (ch.scope_mask == 0ULL) ctry_guaranteed_cached = true;
            else                       ctry_maybe_cached      = true;
            return;
        }
        // Earlier country leaf was guarded by scope_mask: check r15 lazily before re-resolving.
        a.B(0x4Cu, 0x89u, 0xF8u);             // mov rax, r15
        a.B(0x48u, 0x85u, 0xC0u);             // test rax, rax
        a.GuardJccBoundary(6u);
        a.B(0x0Fu, 0x85u);                    // jnz rel32 have_r15
        const size_t jnz_r15 = a.code.size();
        a.I32(0);
        EmitInlineGetCountry(a, g_trig_jit_env);
        a.B(0x49u, 0x89u, 0xC7u);             // mov r15, rax
        const size_t have_r15 = a.code.size();
        const int32_t rel_r15 = static_cast<int32_t>(
            static_cast<intptr_t>(have_r15) - static_cast<intptr_t>(jnz_r15 + 4u));
        std::memcpy(a.code.data() + jnz_r15, &rel_r15, 4u);
        if (ch.scope_mask == 0ULL) ctry_guaranteed_cached = true;
    };

    auto emit_child_eval = [&](const StTrigChildDesc& c) {
        switch (c.inline_kind) {
            case StInlineKind::IsCountryType: {
                emit_get_country_hoisted(c);
                const uint32_t ct_off = g_trig_jit_env.country_type_off
                                            ? g_trig_jit_env.country_type_off
                                            : (0x2EE8u + g_country_hi_delta);
                a.B(0x48u, 0xB9u); a.U64(c.imm64_a);              // mov rcx, expected_type
                a.B(0x48u, 0x39u, 0x88u); a.I32(static_cast<int32_t>(ct_off)); // cmp [rax + ct_off], rcx
                a.B(0x0Fu, 0x94u, 0xC0u);                         // sete al
                break;
            }
            case StInlineKind::IsAi: {
                emit_get_country_hoisted(c);
                if (c.imm64_a <= 1ULL) {
                    a.B(0xF7u, 0x80u); a.I32(static_cast<int32_t>(0x2EF0u + g_country_hi_delta)); a.I32(0x800); // test dword ptr [rax + 0x2EF0 + delta], 0x800
                    a.B(0x0Fu, (c.imm64_a == 0ULL) ? 0x94u : 0x95u, 0xC0u); // sete/setne al
                } else {
                    a.B(0x31u, 0xC0u);
                }
                break;
            }
            case StInlineKind::HasTechnology: {
                emit_get_country_hoisted(c);
                const int32_t tech_idx  = static_cast<int32_t>(c.imm64_a >> 32u);
                const int32_t min_level = static_cast<int32_t>(c.imm64_a & 0xFFFFFFFFULL);
                a.B(0x31u, 0xC9u);                                // xor ecx, ecx
                a.B(0x81u, 0xB8u); a.I32(0x1AE4); a.I32(tech_idx); // cmp dword ptr [rax+0x1AE4], tech_idx
                const size_t jle_done = a.EmitJcc8(0x7Eu);        // jle done
                a.B(0x48u, 0x8Bu, 0x90u); a.I32(0x1AD8);          // mov rdx, [rax+0x1AD8]
                a.B(0x48u, 0x63u, 0x92u); a.I32(tech_idx * 4);    // movsxd rdx, dword ptr [rdx + tech_idx*4]
                a.B(0x85u, 0xD2u);                                // test edx, edx
                const size_t js_done = a.EmitJcc8(0x78u);         // js done
                a.B(0x48u, 0x8Bu, 0x80u); a.I32(0x1AC0);          // mov rax, [rax+0x1AC0]
                a.B(0x48u, 0x8Du, 0x14u, 0x92u);                  // lea rdx, [rdx + rdx*4]
                a.B(0x81u, 0x7Cu, 0xD0u, 0x08u); a.I32(min_level); // cmp dword ptr [rax + rdx*8 + 8], min_level
                a.B(0x0Fu, 0x9Du, 0xC1u);                         // setge cl
                a.Patch8(jle_done);
                a.Patch8(js_done);
                a.B(0x89u, 0xC8u);                                // mov eax, ecx
                break;
            }
            case StInlineKind::StaticGlobalFlag: {
                const uint32_t add_off = static_cast<uint32_t>(c.imm64_b >> 32u);
                const uint32_t flag_id = static_cast<uint32_t>(c.imm64_b & 0xFFFFULL);
                a.B(0x48u, 0xB9u); a.U64(c.imm64_a);              // mov rcx, global_slot_va
                a.B(0x48u, 0x8Bu, 0x09u);                         // mov rcx, [rcx]
                a.B(0x48u, 0x81u, 0xC1u); a.I32(static_cast<int32_t>(add_off)); // add rcx, add_off
                a.B(0xBAu); a.I32(static_cast<int32_t>(flag_id)); // mov edx, flag_id
                a.B(0x48u, 0xB8u); a.U64(reinterpret_cast<uintptr_t>(&HelperHasFlagSse2));
                a.B(0xFFu, 0xD0u);                                // call rax
                break;
            }
            case StInlineKind::StaticObjFlag: {
                const uint32_t flag_id = static_cast<uint32_t>(c.imm64_b & 0xFFFFULL);
                a.B(0x48u, 0x89u, 0xD9u);                         // mov rcx, rbx (scope)
                a.B(0x48u, 0xB8u); a.U64(c.imm64_a);              // mov rax, get_flags_va
                a.B(0xFFu, 0xD0u);                                // call rax
                a.B(0x48u, 0x89u, 0xC1u);                         // mov rcx, rax
                a.B(0xBAu); a.I32(static_cast<int32_t>(flag_id)); // mov edx, flag_id
                a.B(0x48u, 0xB8u); a.U64(reinterpret_cast<uintptr_t>(&HelperHasFlagSse2));
                a.B(0xFFu, 0xD0u);                                // call rax
                break;
            }
            case StInlineKind::IsPlanetClass: {
                // Cold 1: stype != 2 (PopGroup 0x8000000 / Deposit / etc.) -> call exact v[3] fallback
                const size_t cold_slow_pc = a.cold.size();
                a.CB(0x48u, 0xB9u); a.CU64(c.child_ptr);              // mov rcx, child_ptr
                a.CB(0x48u, 0x89u, 0xDAu);                            // mov rdx, rbx
                a.CB(0x48u, 0xB8u); a.CU64(c.eval_fn);                // mov rax, eval_fn
                a.CB(0xFFu, 0xD0u);                                   // call rax
                const size_t fix_slow_pc = a.hc_fixups.size();
                a.EmitColdJmpToHot(0u);                               // jmp hot_pc_done

                // Cold 2: pool lookup miss -> load *g_NullPlanet; if null -> 0, else compare [rax+0x148]
                const size_t cold_null_pl = a.cold.size();
                a.CB(0x48u, 0xB8u); a.CU64(g_pclass_jit_env.null_planet_slot_va);
                a.CB(0x48u, 0x8Bu, 0x00u);                            // mov rax, [rax]
                a.CB(0x48u, 0x85u, 0xC0u);
                const size_t fix_null_cmp = a.hc_fixups.size();
                a.EmitColdJccToHot(0x85u, 0u);                        // jnz hot_pc_cmp
                a.CB(0x31u, 0xC0u);
                const size_t fix_null_zero = a.hc_fixups.size();
                a.EmitColdJmpToHot(0u);                               // jmp hot_pc_done

                // Hot: direct Planet (stype == 2) pool lookup + [planet + 0x148] == expected_pclass
                a.B(0x48u, 0x83u, 0x7Bu, 0x08u, 0x02u);               // cmp qword ptr [rbx + 0x08], 2
                a.EmitHotJccToCold(0x85u, cold_slow_pc);              // jne cold_slow_pc
                a.B(0x48u, 0xB8u); a.U64(g_pclass_jit_env.planet_pool_slot_va);
                a.B(0x48u, 0x8Bu, 0x00u);                             // mov rax, [rax]
                a.B(0x48u, 0x85u, 0xC0u);
                a.EmitHotJccToCold(0x84u, cold_null_pl);              // jz cold_null_pl
                a.B(0x8Bu, 0x53u, 0x10u);                             // mov edx, [rbx + 0x10]
                a.B(0x8Bu, 0xCAu);                                    // mov ecx, edx
                a.B(0x81u, 0xE1u); a.I32(0x00FFFFFF);                 // and ecx, 0x00FFFFFF
                a.B(0x3Bu, 0x48u, 0x20u);                             // cmp ecx, [rax + 0x20]
                a.EmitHotJccToCold(0x83u, cold_null_pl);              // jae cold_null_pl
                a.B(0x48u, 0x8Bu, 0x40u, 0x18u);                      // mov rax, [rax + 0x18]
                a.B(0x48u, 0x03u, 0xC9u);                             // add rcx, rcx
                a.B(0x48u, 0x8Bu, 0x44u, 0xC8u, 0x08u);               // mov rax, [rax + rcx*8 + 8]
                a.B(0x48u, 0x85u, 0xC0u);
                a.EmitHotJccToCold(0x84u, cold_null_pl);              // jz cold_null_pl
                a.B(0x39u, 0x50u, 0x18u);                             // cmp [rax + 0x18], edx
                a.EmitHotJccToCold(0x85u, cold_null_pl);              // jne cold_null_pl

                const size_t hot_pc_cmp = a.code.size();
                a.hc_fixups[fix_null_cmp].target_off = hot_pc_cmp;
                a.B(0x48u, 0xB9u); a.U64(c.imm64_a);                  // mov rcx, expected_pclass
                a.B(0x48u, 0x39u, 0x88u); a.I32(0x148);               // cmp [rax + 0x148], rcx
                a.B(0x0Fu, 0x94u, 0xC0u);                             // sete al

                const size_t hot_pc_done = a.code.size();
                a.hc_fixups[fix_slow_pc].target_off   = hot_pc_done;
                a.hc_fixups[fix_null_zero].target_off = hot_pc_done;
                break;
            }
            case StInlineKind::None:
            default: {
                a.B(0x48u, 0xB9u); a.U64(c.child_ptr);            // mov rcx, child_ptr
                a.B(0x48u, 0x89u, 0xDAu);                         // mov rdx, rbx
                a.B(0x45u, 0x89u, 0xF0u);                         // mov r8d, r14d (live svk for nested JIT/bridge)
                a.B(0x48u, 0xB8u); a.U64(c.eval_fn);              // mov rax, eval_fn
                a.B(0xFFu, 0xD0u);                                // call rax
                break;
            }
        }
    };

    for (uint32_t i = 0u; i < count; ++i) {
        const auto& c = children[i];
        const bool child_skip_nz = skip_if_nz ^ c.invert;

        if (c.scope_mask != 0ULL) {
            const size_t cold_call_iv = a.cold.size();
            a.CB(0x48u, 0x89u, 0xD9u);             // mov rcx, rbx
            if (direct_iv != 0u) {
                // Direct call to DetourEventScopeIsValid (or host IsValid fallback), skipping vtable + hook thunk!
                a.CB(0x48u, 0xB8u); a.CU64(direct_iv);
                a.CB(0xFFu, 0xD0u);                // call rax
            } else {
                a.CB(0x48u, 0x8Bu, 0x03u);         // mov rax, [rbx]
                a.CB(0xFFu, 0x50u, 0x38u);         // call [rax + 0x38]
            }
            a.CB(0x44u, 0x0Fu, 0xB6u, 0xF0u);      // movzx r14d, al
            a.CB(0x45u, 0x85u, 0xF6u);             // test r14d, r14d
            const size_t fix_iv_ok = a.hc_fixups.size();
            a.EmitColdJccToHot(0x85u, 0u);         // jnz hot_scope_ok

            const size_t cold_scope_fail = a.cold.size();
            size_t fix_v23_ok    = SIZE_MAX;
            size_t fix_null_done = SIZE_MAX;
            if (c.v23_fallback != 0u) {
                a.CB(0x31u, 0xC0u);
                a.CB(0x48u, 0x85u, 0xDBu);         // test rbx, rbx
                fix_null_done = a.hc_fixups.size();
                a.EmitColdJccToHot(0x84u, 0u);     // jz hot_eval_done
                a.CB(0x48u, 0xB9u); a.CU64(c.child_ptr);
                a.CB(0x48u, 0x89u, 0xDAu);
                a.CB(0x48u, 0xB8u); a.CU64(c.v23_fallback);
                a.CB(0xFFu, 0xD0u);
                a.CB(0x84u, 0xC0u);
                fix_v23_ok = a.hc_fixups.size();
                a.EmitColdJccToHot(0x85u, 0u);
            } else {
                a.CB(0x31u, 0xC0u);
            }
            const size_t fix_fail_done = a.hc_fixups.size();
            a.EmitColdJmpToHot(0u);

            if (c.scope_mask <= 0x7FFFFFFFULL) {
                a.B(0x49u, 0xF7u, 0xC5u);
                a.I32(static_cast<int32_t>(c.scope_mask)); // test r13, imm32
            } else {
                a.B(0x48u, 0xB8u); a.U64(c.scope_mask);    // mov rax, imm64
                a.B(0x4Cu, 0x85u, 0xE8u);                  // test rax, r13
            }
            a.EmitHotJccToCold(0x84u, cold_scope_fail);
            a.B(0x45u, 0x85u, 0xF6u);
            a.EmitHotJccToCold(0x84u, cold_scope_fail);
            a.EmitHotJccToCold(0x88u, cold_call_iv);

            const size_t hot_scope_ok = a.code.size();
            a.hc_fixups[fix_iv_ok].target_off = hot_scope_ok;
            if (fix_v23_ok != SIZE_MAX) a.hc_fixups[fix_v23_ok].target_off = hot_scope_ok;

            emit_child_eval(c);

            const size_t hot_eval_done = a.code.size();
            a.hc_fixups[fix_fail_done].target_off = hot_eval_done;
            if (fix_null_done != SIZE_MAX) a.hc_fixups[fix_null_done].target_off = hot_eval_done;
        } else {
            emit_child_eval(c);
        }

        a.B(0x84u, 0xC0u);                         // test al, al
        a.GuardJccBoundary(6u);
        a.B(0x0Fu, child_skip_nz ? 0x84u : 0x85u); // jz / jnz early_ret
        early_disp32s.push_back(a.code.size());
        a.I32(0);
    }

    if (default_true) {
        a.B(0xB8u); a.I32(1);   // mov eax, 1
        a.B(0xEBu, 0x02u);      // jmp epi
    } else {
        a.B(0x31u, 0xC0u);
        a.B(0xEBu, 0x05u);      // jmp epi
    }

    const size_t early_off = a.code.size();
    for (size_t d_off : early_disp32s) {
        const int32_t rel_e = static_cast<int32_t>(
            static_cast<intptr_t>(early_off) - static_cast<intptr_t>(d_off + 4u));
        std::memcpy(a.code.data() + d_off, &rel_e, 4u);
    }
    if (default_true) { a.B(0x31u, 0xC0u); }
    else              { a.B(0xB8u); a.I32(1); }

    if (use_r15_ctry_cse) {
        a.B(0x48u, 0x83u, 0xC4u, 0x28u); // add rsp, 0x28
        a.B(0x41u, 0x5Fu);               // pop r15
        a.B(0x41u, 0x5Eu);               // pop r14
        a.B(0x41u, 0x5Du);               // pop r13
        a.B(0x5Bu);                      // pop rbx
        a.B(0xC3u);
    } else {
        a.B(0x48u, 0x83u, 0xC4u, 0x20u); // add rsp, 0x20
        a.B(0x41u, 0x5Eu);               // pop r14
        a.B(0x41u, 0x5Du);               // pop r13
        a.B(0x5Bu);
        a.B(0xC3u);
    }

    a.FinalizeColdSplit();
    if (a.overflowed) return nullptr;
    void* mem = CommitStTrigJitCodeEx(a.code.data(), a.code.size(), use_r15_ctry_cse ? 2u : 0u);
    return reinterpret_cast<JitBoolTriggerFn>(mem);
}

JitBoolTriggerFn CompileStellarisIfBranchToX64(uintptr_t limit_ptr,
                                               uintptr_t limit_fn,
                                               uintptr_t then_ptr,
                                               uintptr_t then_fn,
                                               bool then_always_true,
                                               uintptr_t else_ptr,
                                               uintptr_t else_fn) noexcept {
    if (!limit_ptr || !limit_fn) return nullptr;
    if (!then_always_true && (!then_ptr || !then_fn)) return nullptr;
    if (else_ptr && !else_fn) return nullptr;

    StX64Buf a(ckit::jit::NeedsIntelJccErratumPad());
    a.code.reserve(144u);
    // 13-byte prologue matching StUnwindInfoTrig
    a.B(0xF3u, 0x0Fu, 0x1Eu, 0xFAu); // ENDBR64 (4)
    a.B(0x53u);                      // push rbx (5)
    a.B(0x41u, 0x55u);               // push r13 (7)
    a.B(0x41u, 0x56u);               // push r14 (9)
    a.B(0x48u, 0x83u, 0xECu, 0x20u); // sub rsp, 0x20 (13)
    a.B(0x48u, 0x89u, 0xD3u);        // mov rbx, rdx (scope)
    a.B(0x45u, 0x89u, 0xC6u);        // mov r14d, r8d (init_svk)

    // Evaluate limit(limit_ptr, rbx, r14d)
    a.B(0x48u, 0xB9u); a.U64(limit_ptr);
    a.B(0x48u, 0x89u, 0xDAu);
    a.B(0x45u, 0x89u, 0xF0u);        // mov r8d, r14d
    a.B(0x48u, 0xB8u); a.U64(limit_fn);
    a.B(0xFFu, 0xD0u);
    a.B(0x84u, 0xC0u);               // test al, al
    a.GuardJccBoundary(6u);
    a.B(0x0Fu, 0x84u);               // jz rel32 do_else
    const size_t jz_else = a.code.size();
    a.I32(0);

    if (then_always_true) {
        a.B(0xB8u); a.I32(1);
    } else {
        a.B(0x48u, 0xB9u); a.U64(then_ptr);
        a.B(0x48u, 0x89u, 0xDAu);
        a.B(0x45u, 0x89u, 0xF0u);    // mov r8d, r14d
        a.B(0x48u, 0xB8u); a.U64(then_fn);
        a.B(0xFFu, 0xD0u);
    }
    a.GuardJccBoundary(5u);
    a.B(0xE9u);                      // jmp rel32 epi
    const size_t jmp_epi = a.code.size();
    a.I32(0);

    const size_t else_off = a.code.size();
    const int32_t rel_else = static_cast<int32_t>(
        static_cast<intptr_t>(else_off) - static_cast<intptr_t>(jz_else + 4u));
    std::memcpy(a.code.data() + jz_else, &rel_else, 4u);

    if (!else_ptr) {
        a.B(0xB8u); a.I32(1);        // no else -> return true (exact CIfTrigger parity!)
    } else {
        a.B(0x48u, 0xB9u); a.U64(else_ptr);
        a.B(0x48u, 0x89u, 0xDAu);
        a.B(0x45u, 0x89u, 0xF0u);    // mov r8d, r14d
        a.B(0x48u, 0xB8u); a.U64(else_fn);
        a.B(0xFFu, 0xD0u);
    }

    const size_t epi_off = a.code.size();
    const int32_t rel_epi = static_cast<int32_t>(
        static_cast<intptr_t>(epi_off) - static_cast<intptr_t>(jmp_epi + 4u));
    std::memcpy(a.code.data() + jmp_epi, &rel_epi, 4u);

    a.B(0x48u, 0x83u, 0xC4u, 0x20u);
    a.B(0x41u, 0x5Eu);
    a.B(0x41u, 0x5Du);
    a.B(0x5Bu);
    a.B(0xC3u);

    if (a.overflowed) return nullptr;
    void* mem = CommitStTrigJitCode(a.code.data(), a.code.size(), false);
    return reinterpret_cast<JitBoolTriggerFn>(mem);
}

// L2 Seqlock Cache (65536 x 4 = 262,144 slots, VirtualAlloc-backed) &
// 2048 x 4 (8,192 slots, 128KB) Read-Only-Hit TLS L1 + 4096 x 4 Warmup Table
struct TriggerJitSlot {
    std::atomic<uint32_t>            seq{0u};
    uint32_t                         epoch        = 0u;
    uintptr_t                        trig_ptr     = 0u;
    uintptr_t                        children_ptr = 0u;
    uint64_t                         child_fp     = 0ULL;
    JitBoolTriggerFn                 jit_fn       = nullptr;
    uint32_t                         cnt_mode     = 0u;
    uint32_t                         pad0         = 0u;
};

__forceinline uint64_t FingerprintStellarisBoolChildren(const uint8_t* self,
                                                        uintptr_t ch_ptr,
                                                        int32_t count,
                                                        uint8_t mode_u8) noexcept {
    if (!self) return 0ULL;
    uint64_t h = 0xCBF29CE484222325ULL ^
                 (static_cast<uint64_t>(static_cast<uint32_t>(count)) << 8u) ^
                 static_cast<uint64_t>(mode_u8);
    h = stellaris_common::MixHash64(h ^ *reinterpret_cast<const uintptr_t*>(self));
    if (count > 0) {
        if (ch_ptr < 0x10000ULL) return 0ULL;
        const auto* arr = reinterpret_cast<const uint8_t* const*>(ch_ptr);
        for (int32_t i = 0; i < count; ++i) {
            const uint8_t* ch = arr[i];
            const uintptr_t cp = reinterpret_cast<uintptr_t>(ch);
            if (cp < 0x10000ULL) return 0ULL;
            h = stellaris_common::MixHash64(h ^ cp);
            h = stellaris_common::MixHash64(h ^ *reinterpret_cast<const uintptr_t*>(ch));
        }
    }
    if (mode_u8 == kTrigModeIf) {
        const uint8_t* limit_node = self + 0xC0u;
        const uintptr_t lim_ch  = *reinterpret_cast<const uintptr_t*>(limit_node + 0x80u);
        const int32_t   lim_cnt = *reinterpret_cast<const int32_t*>(limit_node + 0x8Cu);
        const uint8_t*  else_nd = *reinterpret_cast<const uint8_t* const*>(self + 0x180u);
        h = stellaris_common::MixHash64(h ^ *reinterpret_cast<const uintptr_t*>(limit_node));
        h = stellaris_common::MixHash64(h ^ lim_ch ^ static_cast<uint64_t>(static_cast<uint32_t>(lim_cnt)));
        h = stellaris_common::MixHash64(h ^ reinterpret_cast<uintptr_t>(else_nd));
        if (reinterpret_cast<uintptr_t>(else_nd) >= 0x10000ULL) {
            h = stellaris_common::MixHash64(h ^ *reinterpret_cast<const uintptr_t*>(else_nd));
        }
    }
    return h ? h : 1ULL;
}

bool FingerprintStellarisBoolChildrenSafe(uintptr_t trig_ptr,
                                          uintptr_t ch_ptr,
                                          int32_t count,
                                          uint8_t mode_u8,
                                          uint64_t& out_fp) noexcept {
    uintptr_t self_vt = 0u;
    if (trig_ptr < 0x10000ULL || count < 0 || count > 64 ||
        !perf_hook::SafeReadBytes(trig_ptr, &self_vt, sizeof(self_vt))) {
        return false;
    }
    uint64_t h = 0xCBF29CE484222325ULL ^
                 (static_cast<uint64_t>(static_cast<uint32_t>(count)) << 8u) ^
                 static_cast<uint64_t>(mode_u8);
    h = stellaris_common::MixHash64(h ^ self_vt);
    if (count > 0) {
        if (ch_ptr < 0x10000ULL) return false;
        uintptr_t child_ptrs[64]{};
        if (!perf_hook::SafeReadBytes(ch_ptr, child_ptrs, static_cast<size_t>(count) * sizeof(uintptr_t))) {
            return false;
        }
        for (int32_t i = 0; i < count; ++i) {
            const uintptr_t cp = child_ptrs[i];
            uintptr_t cvt = 0u;
            if (cp < 0x10000ULL || !perf_hook::SafeReadBytes(cp, &cvt, sizeof(cvt))) {
                return false;
            }
            h = stellaris_common::MixHash64(h ^ cp);
            h = stellaris_common::MixHash64(h ^ cvt);
        }
    }
    if (mode_u8 == kTrigModeIf) {
        uintptr_t lim_vt = 0u, lim_ch = 0u, else_ptr = 0u;
        int32_t lim_cnt = 0;
        if (!perf_hook::SafeReadBytes(trig_ptr + 0xC0u, &lim_vt, sizeof(lim_vt)) ||
            !perf_hook::SafeReadBytes(trig_ptr + 0x140u, &lim_ch, sizeof(lim_ch)) ||
            !perf_hook::SafeReadBytes(trig_ptr + 0x14Cu, &lim_cnt, sizeof(lim_cnt)) ||
            !perf_hook::SafeReadBytes(trig_ptr + 0x180u, &else_ptr, sizeof(else_ptr))) {
            return false;
        }
        h = stellaris_common::MixHash64(h ^ lim_vt);
        h = stellaris_common::MixHash64(h ^ lim_ch ^ static_cast<uint64_t>(static_cast<uint32_t>(lim_cnt)));
        h = stellaris_common::MixHash64(h ^ else_ptr);
        if (else_ptr >= 0x10000ULL) {
            uintptr_t evt = 0u;
            if (!perf_hook::SafeReadBytes(else_ptr, &evt, sizeof(evt))) return false;
            h = stellaris_common::MixHash64(h ^ evt);
        }
    }
    out_fp = h ? h : 1ULL;
    return true;
}

struct alignas(64) TriggerJitSet {
    TriggerJitSlot ways[kTrigJitWays]{};
};

// Compact 16B L1 way: 4 ways = 64B (1 cache line per set), NO alignas(64) on TLS/value struct!
struct TrigJitL1Way {
    uintptr_t        key_with_mode = 0u; // (trig_ptr & ~3) | (mode & 3)
    JitBoolTriggerFn fn            = nullptr;
};
static_assert(sizeof(TrigJitL1Way) == 16u, "TrigJitL1Way must be 16 bytes");

struct TrigJitL1Set {
    TrigJitL1Way ways[4]{};
};
static_assert(sizeof(TrigJitL1Set) == 64u, "TrigJitL1Set must be 64 bytes");

struct TrigJitWarmupSet {
    uint64_t ways[4]{}; // packed (tag56 << 8) | count
};
static_assert(sizeof(TrigJitWarmupSet) == 32u, "TrigJitWarmupSet must be 32 bytes");

struct TrigJitL1Tls {
    static constexpr uint32_t kSets       = 2048u; // 2048 sets x 4 ways = 8,192 entries (128 KB per thread)
    static constexpr uint32_t kMask       = kSets - 1u;
    static constexpr uint32_t kWarmupSets = 4096u; // 4096 sets x 4 ways = 16,384 warmup slots (128 KB)
    static constexpr uint32_t kWarmupMask = kWarmupSets - 1u;
    TrigJitL1Set*     sets      = nullptr;
    TrigJitWarmupSet* warmup    = nullptr;
    uint32_t          tls_epoch = 0u;
    uint32_t          hit_batch = 0u;

    TrigJitL1Tls() noexcept = default;
    ~TrigJitL1Tls() noexcept {
        if (sets)   { _aligned_free(sets);   sets   = nullptr; }
        if (warmup) { _aligned_free(warmup); warmup = nullptr; }
    }
    TrigJitL1Tls(const TrigJitL1Tls&) = delete;
    TrigJitL1Tls& operator=(const TrigJitL1Tls&) = delete;

    __declspec(noinline) bool ResetForEpoch(uint32_t epoch) noexcept {
        if (!sets) {
            void* p = _aligned_malloc(sizeof(TrigJitL1Set) * kSets, 64u);
            if (!p) return false;
            sets = static_cast<TrigJitL1Set*>(p);
        }
        if (!warmup) {
            void* w = _aligned_malloc(sizeof(TrigJitWarmupSet) * kWarmupSets, 64u);
            if (!w) return false;
            warmup = static_cast<TrigJitWarmupSet*>(w);
        }
        std::memset(sets,   0, sizeof(TrigJitL1Set) * kSets);
        std::memset(warmup, 0, sizeof(TrigJitWarmupSet) * kWarmupSets);
        tls_epoch = epoch;
        return true;
    }
};

alignas(64) std::atomic<uint32_t>       g_trig_jit_epoch{1u};
alignas(64) std::atomic<uint32_t>       g_trig_jit_count{0u};
alignas(64) SRWLOCK                     g_trig_jit_lock = SRWLOCK_INIT;
alignas(64) std::atomic<TriggerJitSet*> g_trig_jit_cache{nullptr};
thread_local TrigJitL1Tls               t_trig_jit_l1;

// Active compilation stack (guarded exclusively by g_trig_jit_lock) keyed by (ptr, mode_u8)
struct TrigCompileFrame {
    uintptr_t ptr;
    uint8_t   mode_u8;
};
TrigCompileFrame g_trig_compiling_stack[16]{};
uint32_t         g_trig_compiling_depth = 0u;

TriggerJitSet* EnsureTrigJitCacheAllocated() noexcept {
    TriggerJitSet* cur = g_trig_jit_cache.load(std::memory_order_acquire);
    if (cur) return cur;
    AcquireSRWLockExclusive(&g_trig_jit_lock);
    cur = g_trig_jit_cache.load(std::memory_order_relaxed);
    if (!cur) {
        const size_t bytes = sizeof(TriggerJitSet) * kTrigJitSets;
        void* mem = VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mem) {
            cur = static_cast<TriggerJitSet*>(mem);
            g_trig_jit_cache.store(cur, std::memory_order_release);
        }
    }
    ReleaseSRWLockExclusive(&g_trig_jit_lock);
    return cur;
}

void ShutdownStellarisTrigJit(bool process_terminating) noexcept {
    if (process_terminating) return;

    AcquireSRWLockExclusive(&g_trig_jit_lock);
    TriggerJitSet* cache = g_trig_jit_cache.exchange(nullptr, std::memory_order_acq_rel);
    ReleaseSRWLockExclusive(&g_trig_jit_lock);
    if (cache) {
        VirtualFree(cache, 0u, MEM_RELEASE);
    }

    std::vector<StTrigJitSlab*> slabs;
    AcquireSRWLockExclusive(&g_st_jit_code_lock);
    slabs.swap(g_st_jit_slabs);
    g_st_jit_cur_slab = nullptr;
    g_st_jit_wx_dual.store(false, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_st_jit_code_lock);

    for (StTrigJitSlab* slab : slabs) {
        if (!slab) continue;
        if (slab->grow_tbl && g_st_rtl_del_gft) {
            g_st_rtl_del_gft(slab->grow_tbl);
            slab->grow_tbl = nullptr;
        }
        delete[] slab->rf_arr;
        slab->rf_arr = nullptr;
        eng::mem::FreeWxDualMap(slab->mem);
        delete slab;
    }
}

// Revalidate L2 JIT entries on session reset: keep immutable startup CTrigger* code,
// clear freed/mutated entries and NonCompilable sentinels without leaking 2MB slabs.
void ResetTrigJitForSession() noexcept {
    uint32_t new_ep = g_trig_jit_epoch.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    if (new_ep == 0u) {
        new_ep = g_trig_jit_epoch.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    }

    AcquireSRWLockExclusive(&g_trig_jit_lock);
    TriggerJitSet* sets = g_trig_jit_cache.load(std::memory_order_acquire);
    uint32_t survived = 0u;
    if (sets) {
        for (uint32_t si = 0u; si < kTrigJitSets; ++si) {
            auto& set = sets[si];
            for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
                auto& sl = set.ways[w];
                const auto fn = sl.jit_fn;
                if (!fn) continue;
                bool keep = false;
                if (IsValidTrigJitFn(fn) && sl.trig_ptr >= 0x10000ULL) {
                    uintptr_t live_ch  = 0u;
                    int32_t   live_cnt = -1;
                    if (perf_hook::SafeReadBytes(sl.trig_ptr + 0x80u, &live_ch, sizeof(live_ch)) &&
                        perf_hook::SafeReadBytes(sl.trig_ptr + 0x8Cu, &live_cnt, sizeof(live_cnt))) {
                        const uint8_t mode_u8 = static_cast<uint8_t>(sl.cnt_mode & 3u);
                        uint64_t live_fp = 0ULL;
                        if (live_ch == sl.children_ptr &&
                            PackTrigCountMode(live_cnt, mode_u8) == sl.cnt_mode &&
                            sl.child_fp != 0ULL &&
                            FingerprintStellarisBoolChildrenSafe(sl.trig_ptr, live_ch, live_cnt, mode_u8, live_fp) &&
                            live_fp == sl.child_fp) {
                            keep = true;
                        }
                    }
                }
                const uint32_t cur_seq = sl.seq.load(std::memory_order_relaxed);
                sl.seq.store(cur_seq + 1u, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_acq_rel);
                if (keep) {
                    sl.epoch = new_ep;
                    ++survived;
                } else {
                    sl.trig_ptr     = 0u;
                    sl.children_ptr = 0u;
                    sl.child_fp     = 0ULL;
                    sl.cnt_mode     = 0u;
                    sl.epoch        = 0u;
                    sl.jit_fn       = nullptr;
                }
                sl.seq.store(cur_seq + 2u, std::memory_order_release);
            }
        }
    }
    g_trig_jit_count.store(survived, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_trig_jit_lock);
}

__forceinline uint32_t TrigJitSetIndex(uintptr_t t_ptr) noexcept {
    return static_cast<uint32_t>(((static_cast<uint64_t>(t_ptr) >> 4u) * 11400714819323198485ULL) >> 48u); // 65536 sets
}

__forceinline uint32_t TrigJitL1SetIndex(uintptr_t t_ptr) noexcept {
    return static_cast<uint32_t>(((static_cast<uint64_t>(t_ptr) >> 4u) * 11400714819323198485ULL) >> 53u); // 2048 sets
}

__forceinline void StoreTrigJitL1(TrigJitL1Set& set,
                                  uintptr_t packed_key,
                                  JitBoolTriggerFn fn) noexcept {
    if (set.ways[0].key_with_mode == packed_key) {
        set.ways[0].fn = fn;
        return;
    }
    if (set.ways[1].key_with_mode == packed_key) {
        set.ways[1] = set.ways[0];
        set.ways[0] = {packed_key, fn};
        return;
    }
    if (set.ways[2].key_with_mode == packed_key) {
        set.ways[2] = set.ways[1];
        set.ways[1] = set.ways[0];
        set.ways[0] = {packed_key, fn};
        return;
    }
    // Move-to-front LRU insert: shift 0..2 -> 1..3 (evicts way 3 or updates matching way 3)
    set.ways[3] = set.ways[2];
    set.ways[2] = set.ways[1];
    set.ways[1] = set.ways[0];
    set.ways[0] = {packed_key, fn};
}

// Called only while holding g_trig_jit_lock exclusively!
JitBoolTriggerFn FindInCacheLocked(TriggerJitSet* sets,
                                   uintptr_t t_ptr,
                                   uintptr_t ch_ptr,
                                   uint64_t child_fp,
                                   uint32_t cnt_mode,
                                   uint32_t epoch) noexcept {
    const auto& set = sets[TrigJitSetIndex(t_ptr)];
    for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
        const auto& sl = set.ways[w];
        if (sl.trig_ptr == t_ptr && sl.children_ptr == ch_ptr &&
            sl.child_fp == child_fp && child_fp != 0ULL &&
            sl.cnt_mode == cnt_mode && sl.epoch == epoch && sl.jit_fn != nullptr) {
            return sl.jit_fn;
        }
    }
    return nullptr;
}

// Called only while holding g_trig_jit_lock exclusively!
void PublishCompiledToCacheLocked(TriggerJitSet* sets,
                                  uintptr_t t_ptr,
                                  uintptr_t ch_ptr,
                                  uint64_t child_fp,
                                  uint32_t cnt_mode,
                                  uint32_t epoch,
                                  JitBoolTriggerFn fn) noexcept {
    auto& set = sets[TrigJitSetIndex(t_ptr)];
    int32_t target_w = -1;
    for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
        const auto& sl = set.ways[w];
        if (sl.trig_ptr == t_ptr && sl.children_ptr == ch_ptr &&
            sl.child_fp == child_fp && sl.cnt_mode == cnt_mode && sl.epoch == epoch) {
            target_w = static_cast<int32_t>(w);
            break;
        }
    }
    if (target_w < 0) {
        for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
            const auto& sl = set.ways[w];
            if (sl.trig_ptr == 0u || sl.epoch != epoch || sl.jit_fn == nullptr) {
                target_w = static_cast<int32_t>(w);
                break;
            }
        }
    }
    if (target_w < 0) {
        // Evict way 3 instead of dropping/poisoning hot triggers
        target_w = static_cast<int32_t>(kTrigJitWays - 1u);
    }

    auto& sl = set.ways[target_w];
    const uint32_t cur_seq = sl.seq.load(std::memory_order_relaxed);
    sl.seq.store(cur_seq + 1u, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_acq_rel);
    sl.trig_ptr     = t_ptr;
    sl.children_ptr = ch_ptr;
    sl.child_fp     = child_fp;
    sl.cnt_mode     = cnt_mode;
    sl.epoch        = epoch;
    sl.jit_fn       = fn;
    sl.seq.store(cur_seq + 2u, std::memory_order_release);
}

uint8_t __fastcall StellarisJitChildEvalBridge(void* child, void* scope, int32_t init_svk) noexcept {
    bool svk = (init_svk > 0);
    return FastEvalChildVirtual(child, scope, 0u, svk);
}

// Per-thread lazily allocated CorrelatedProfileRing table (64 slots) used ONLY during
// pre-JIT warm-up calls (w_cnt < kTrigJitThreshold) to capture real joint condition masks
// for pure inline predicates, then fed into ScheduleConjunctionWithPurityLattice (SOS DP).
struct TrigCorrProfSlot {
    uintptr_t                        root_ptr = 0u;
    uint32_t                         epoch    = 0u;
    uint8_t                          mode_u8  = 0u;
    uint8_t                          count    = 0u;
    uint16_t                         pad      = 0u;
    algo_core::CorrelatedProfileRing ring{};
};

struct TrigCorrProfTls {
    static constexpr uint32_t kSlots = 64u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    TrigCorrProfSlot* slots = nullptr;

    ~TrigCorrProfTls() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline TrigCorrProfSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) TrigCorrProfSlot[kSlots]();
        return slots;
    }
};

thread_local TrigCorrProfTls t_trig_corr_prof;

__forceinline bool IsPureLeafTriggerObj(void* ch) noexcept {
    if (!ch) return false;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(ch);
    if (vtbl < 0x10000ULL) return false;
    const uintptr_t eval_fn = *reinterpret_cast<const uintptr_t*>(vtbl + 0x18u);
    return (g_trig_jit_env.is_country_type_v3_va != 0u && eval_fn == g_trig_jit_env.is_country_type_v3_va) ||
           (g_addr_is_ai_trig != 0u && eval_fn == g_addr_is_ai_trig) ||
           (g_addr_has_tech_trig != 0u && eval_fn == g_addr_has_tech_trig) ||
           (g_addr_has_flag_base_eval != 0u && eval_fn == g_addr_has_flag_base_eval) ||
           (g_pclass_jit_env.eval_v3_va != 0u && eval_fn == g_pclass_jit_env.eval_v3_va);
}

__forceinline uint32_t TrigCorrSlotIndex(uintptr_t root_ptr, uint8_t mode_u8) noexcept {
    const uint64_t h = stellaris_common::MixHash64(static_cast<uint64_t>(root_ptr) ^
                                                   (static_cast<uint64_t>(mode_u8) << 56u));
    return static_cast<uint32_t>(h) & TrigCorrProfTls::kMask;
}

__declspec(noinline) uint8_t FastEvalWarmupProfiled(uint8_t* self,
                                                    void* scope,
                                                    int32_t count,
                                                    uint8_t mode_u8,
                                                    uint32_t depth,
                                                    bool& scope_valid_known) noexcept {
    void* const* children = *reinterpret_cast<void* const* const*>(self + 0x80u);
    const bool is_and = (mode_u8 == static_cast<uint8_t>(ckit::jit::TrigBoolMode::And));
    const bool is_or  = (mode_u8 == static_cast<uint8_t>(ckit::jit::TrigBoolMode::Or));

    uint64_t cont_mask = 0ULL; // bit i = 1 iff child i did NOT short-circuit
    bool short_circuited = false;
    uint8_t final_res = is_or ? 0u : 1u;

    for (int32_t i = 0; i < count; ++i) {
        if (!short_circuited) {
            const uint8_t ev = FastEvalChildVirtual(children[i], scope, depth + 1u, scope_valid_known);
            const bool cont = is_and ? (ev != 0u) : (ev == 0u);
            if (cont) {
                cont_mask |= (1ULL << static_cast<uint32_t>(i));
            } else {
                short_circuited = true;
                final_res = is_or ? 1u : 0u;
            }
        } else if (IsPureLeafTriggerObj(children[i])) {
            // Unbiased shadow probe on proven-pure read-only leaf ONLY (zero side effects, zero OOS risk)
            const uint8_t ev = FastEvalChildVirtual(children[i], scope, depth + 1u, scope_valid_known);
            const bool cont = is_and ? (ev != 0u) : (ev == 0u);
            if (cont) cont_mask |= (1ULL << static_cast<uint32_t>(i));
        } else {
            // Stop probing at first opaque barrier so side-effecting triggers are NEVER shadow-evaluated
            break;
        }
    }

    if (TrigCorrProfSlot* tbl = t_trig_corr_prof.Ensure()) {
        const uintptr_t rp = reinterpret_cast<uintptr_t>(self);
        const uint32_t  ep = g_trig_jit_epoch.load(std::memory_order_relaxed);
        TrigCorrProfSlot& sl = tbl[TrigCorrSlotIndex(rp, mode_u8)];
        if (sl.root_ptr != rp || sl.epoch != ep || sl.mode_u8 != mode_u8 || sl.count != static_cast<uint8_t>(count)) {
            sl.root_ptr = rp;
            sl.epoch    = ep;
            sl.mode_u8  = mode_u8;
            sl.count    = static_cast<uint8_t>(count);
            sl.ring.Reset();
        }
        sl.ring.RecordSampleWaitFree(cont_mask);
    }
    return final_res;
}

JitBoolTriggerFn CompileCompositeTriggerJit(TriggerJitSet* sets,
                                            uint8_t* root,
                                            ckit::jit::TrigBoolMode mode,
                                            uint32_t recurse_depth) noexcept;
JitBoolTriggerFn CompileIfTriggerJit(TriggerJitSet* sets,
                                     uint8_t* if_node,
                                     uint32_t recurse_depth) noexcept;

void ClassifyLeafInlineDesc(void* cur, uintptr_t vtbl, StTrigChildDesc& desc) noexcept {
    const auto* cb = reinterpret_cast<const uint8_t*>(cur);
    if (g_trig_jit_env.is_country_type_v3_va != 0u &&
        desc.eval_fn == g_trig_jit_env.is_country_type_v3_va) {
        desc.inline_kind = StInlineKind::IsCountryType;
        desc.imm64_a     = *reinterpret_cast<const uint64_t*>(cb + 0x78u);
        return;
    }
    if (g_addr_is_ai_trig != 0u && desc.eval_fn == g_addr_is_ai_trig) {
        desc.inline_kind = StInlineKind::IsAi;
        desc.imm64_a     = static_cast<uint64_t>(cb[0x220u]);
        return;
    }
    if (g_addr_has_tech_trig != 0u && desc.eval_fn == g_addr_has_tech_trig) {
        const uint8_t* tech_def = *reinterpret_cast<const uint8_t* const*>(cb + 0x230u);
        if (tech_def) {
            const int32_t tech_idx  = *reinterpret_cast<const int32_t*>(tech_def + 8u);
            const int32_t min_level = *reinterpret_cast<const int32_t*>(cb + 0x228u);
            if (tech_idx >= 0 && tech_idx <= 0x1FFFFFFF) {
                desc.inline_kind = StInlineKind::HasTechnology;
                desc.imm64_a     = (static_cast<uint64_t>(static_cast<uint32_t>(tech_idx)) << 32u) |
                                   static_cast<uint64_t>(static_cast<uint32_t>(min_level));
                return;
            }
        }
    }
    if (g_addr_has_flag_base_eval != 0u && desc.eval_fn == g_addr_has_flag_base_eval &&
        *reinterpret_cast<const uint64_t*>(cb + 0x248u) == 0ULL) {
        // Static flag trigger (no dynamic @root interpolation): decode v[31] (+0xF8)
        const uintptr_t v31 = *reinterpret_cast<const uintptr_t*>(vtbl + 0xF8u);
        uint8_t fbytes[16]{};
        if (v31 >= 0x10000ULL && perf_hook::SafeReadBytes(v31, fbytes, sizeof(fbytes))) {
            const uint16_t flag_id = *reinterpret_cast<const uint16_t*>(cb + 0x220u);
            // Global flag: 48 8B 05 <disp32> 48 05 <imm32> C3 (mov rax,[rip+d]; add rax,imm32; ret)
            if (fbytes[0] == 0x48u && fbytes[1] == 0x8Bu && fbytes[2] == 0x05u &&
                fbytes[7] == 0x48u && fbytes[8] == 0x05u && fbytes[13] == 0xC3u) {
                int32_t disp32 = 0;
                uint32_t add_off = 0u;
                std::memcpy(&disp32,  fbytes + 3u, 4u);
                std::memcpy(&add_off, fbytes + 9u, 4u);
                desc.inline_kind = StInlineKind::StaticGlobalFlag;
                desc.imm64_a     = static_cast<uintptr_t>(static_cast<int64_t>(v31 + 7u) + disp32);
                desc.imm64_b     = (static_cast<uint64_t>(add_off) << 32u) | static_cast<uint64_t>(flag_id);
                return;
            }
            // Object flag: 48 8B CA E9 <rel32> (mov rcx, rdx; jmp CEventScope::GetFlags)
            if (fbytes[0] == 0x48u && fbytes[1] == 0x8Bu && fbytes[2] == 0xCAu && fbytes[3] == 0xE9u) {
                int32_t rel32 = 0;
                std::memcpy(&rel32, fbytes + 4u, 4u);
                desc.inline_kind = StInlineKind::StaticObjFlag;
                desc.imm64_a     = static_cast<uintptr_t>(static_cast<int64_t>(v31 + 8u) + rel32);
                desc.imm64_b     = static_cast<uint64_t>(flag_id);
                return;
            }
        }
    }
    if (g_pclass_jit_env.eval_v3_va != 0u && desc.eval_fn == g_pclass_jit_env.eval_v3_va) {
        if (cb[0x218u] == 0u && *reinterpret_cast<const int32_t*>(cb + 0x214u) == 0) {
            const uint32_t tok = *reinterpret_cast<const uint32_t*>(cb + 0xE8u);
            if (IsPlanetClassStaticToken(tok)) {
                desc.inline_kind = StInlineKind::IsPlanetClass;
                desc.imm64_a     = *reinterpret_cast<const uint64_t*>(cb + 0x220u);
                return;
            }
        }
    }
}

bool CollectFlattenedChildren(TriggerJitSet* sets,
                              uint8_t* node,
                              ckit::jit::TrigBoolMode parent_mode,
                              std::vector<StTrigChildDesc>& out_descs,
                              uint32_t recurse_depth) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(node + 0x8Cu);
    if (count < 0 || count > 64) return false;
    if (count == 0) return true;
    void* const* children = *reinterpret_cast<void* const* const*>(node + 0x80u);
    if (!children) return false;
    const uint32_t epoch = g_trig_jit_epoch.load(std::memory_order_relaxed);

    for (int32_t i = 0; i < count; ++i) {
        void* cur = children[i];
        if (!cur) return false;
        bool cur_invert = false;
        uintptr_t vtbl = 0u;
        const TriggerVtableEntry* meta = nullptr;

        // S-FOLD v1: unwrap scope-agnostic CScriptedTrigger (=yes/=no) & 1-child composite chains!
        for (uint32_t hop = 0u; hop < 8u; ++hop) {
            vtbl = *reinterpret_cast<const uintptr_t*>(cur);
            meta = LookupOrAnalyzeVtable(vtbl);
            if (!meta || !meta->UsesBaseWrap() || !meta->UsesBaseCheck() ||
                !meta->HasConstMask() || meta->const_mask != 0ULL) {
                break;
            }
            auto* cb = reinterpret_cast<uint8_t*>(cur);
            const TriggerKind mk = meta->Kind();
            if (mk == TriggerKind::ScriptedTrig) {
                void* inner = *reinterpret_cast<void* const*>(cb + 0xD0u);
                const uint8_t smode = cb[0xE8u];
                const uint8_t exp   = cb[0xE0u];
                if (inner && smode == 1u && exp <= 1u) {
                    cur = inner;
                    if (exp == 0u) cur_invert = !cur_invert;
                    g_sfold_nodes_flattened.fetch_add(1u, std::memory_order_relaxed);
                    continue;
                }
            } else if (mk == TriggerKind::AndTrig &&
                       cb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(cb + 0x30u) == 0u &&
                       *reinterpret_cast<const int32_t*>(cb + 0x8Cu) == 1) {
                void* const* sub = *reinterpret_cast<void* const* const*>(cb + 0x80u);
                if (sub && sub[0]) { cur = sub[0]; continue; }
            } else if (mk == TriggerKind::OrTrig &&
                       *reinterpret_cast<const int32_t*>(cb + 0x8Cu) == 1) {
                void* const* sub = *reinterpret_cast<void* const* const*>(cb + 0x80u);
                if (sub && sub[0]) { cur = sub[0]; continue; }
            } else if (mk == TriggerKind::NorTrig &&
                       *reinterpret_cast<const int32_t*>(cb + 0x8Cu) == 1) {
                void* const* sub = *reinterpret_cast<void* const* const*>(cb + 0x80u);
                if (sub && sub[0]) { cur = sub[0]; cur_invert = !cur_invert; continue; }
            }
            break;
        }

        // S-FOLD v1 + De Morgan: recursively flatten nested AND/NOR/OR trees (including multi-child NOR inside AND!)
        if (meta && meta->UsesBaseWrap() && meta->UsesBaseCheck() &&
            meta->HasConstMask() && meta->const_mask == 0ULL && recurse_depth < 6u) {
            auto* cb = reinterpret_cast<uint8_t*>(cur);
            const TriggerKind mk = meta->Kind();
            bool do_flatten = false;
            bool flip_sub   = false;
            ckit::jit::TrigBoolMode sub_flatten_mode = parent_mode;

            if (parent_mode == ckit::jit::TrigBoolMode::And) {
                if (!cur_invert && mk == TriggerKind::AndTrig &&
                    cb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(cb + 0x30u) == 0u) {
                    do_flatten       = true;
                    sub_flatten_mode = ckit::jit::TrigBoolMode::And;
                } else if (!cur_invert && mk == TriggerKind::NorTrig) {
                    // De Morgan: AND(..., NOR(c0, c1, ...)) == AND(..., !c0, !c1, ...)
                    do_flatten       = true;
                    flip_sub         = true;
                    sub_flatten_mode = ckit::jit::TrigBoolMode::Nor;
                } else if (cur_invert && mk == TriggerKind::OrTrig) {
                    // De Morgan: AND(..., !OR(c0, c1, ...)) == AND(..., !c0, !c1, ...)
                    do_flatten       = true;
                    flip_sub         = true;
                    sub_flatten_mode = ckit::jit::TrigBoolMode::Or;
                }
            } else { // Or or Nor
                if (!cur_invert && mk == TriggerKind::OrTrig) {
                    do_flatten       = true;
                    sub_flatten_mode = parent_mode;
                } else if (cur_invert && mk == TriggerKind::AndTrig &&
                           cb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(cb + 0x30u) == 0u) {
                    // De Morgan: OR/NOR(..., !AND(c0, c1, ...)) == OR/NOR(..., !c0, !c1, ...)
                    do_flatten       = true;
                    flip_sub         = true;
                    sub_flatten_mode = ckit::jit::TrigBoolMode::And;
                } else if (cur_invert && mk == TriggerKind::NorTrig) {
                    // De Morgan: OR/NOR(..., !NOR(c0, c1, ...)) == OR/NOR(..., c0, c1, ...)
                    do_flatten       = true;
                    sub_flatten_mode = ckit::jit::TrigBoolMode::Or;
                }
            }

            if (do_flatten) {
                const int32_t sub_cnt = *reinterpret_cast<const int32_t*>(cb + 0x8Cu);
                if (sub_cnt >= 0 && out_descs.size() + static_cast<size_t>(sub_cnt) <= 64u) {
                    const size_t base_sz = out_descs.size();
                    if (CollectFlattenedChildren(sets, cb, sub_flatten_mode, out_descs, recurse_depth + 1u)) {
                        if (flip_sub) {
                            for (size_t k = base_sz; k < out_descs.size(); ++k) {
                                out_descs[k].invert = !out_descs[k].invert;
                            }
                        }
                        g_sfold_nodes_flattened.fetch_add(1u, std::memory_order_relaxed);
                        continue;
                    }
                    out_descs.resize(base_sz);
                }
            }
        }

        if (out_descs.size() >= 64u) return false;

        StTrigChildDesc desc{};
        desc.child_ptr = reinterpret_cast<uintptr_t>(cur);
        desc.invert    = cur_invert;

        if (meta && meta->UsesBaseWrap() && meta->UsesBaseCheck() && meta->HasConstMask()) {
            const TriggerKind mk = meta->Kind();
            if (meta->const_mask == 0ULL) {
                auto* cb = reinterpret_cast<uint8_t*>(cur);
                JitBoolTriggerFn sub_jit = nullptr;
                ckit::jit::TrigBoolMode sub_mode = ckit::jit::TrigBoolMode::And;
                bool is_eligible_sub = false;
                if (mk == TriggerKind::AndTrig &&
                    cb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(cb + 0x30u) == 0u) {
                    sub_mode = ckit::jit::TrigBoolMode::And;
                    is_eligible_sub = true;
                } else if (mk == TriggerKind::OrTrig) {
                    sub_mode = ckit::jit::TrigBoolMode::Or;
                    is_eligible_sub = true;
                } else if (mk == TriggerKind::NorTrig) {
                    sub_mode = ckit::jit::TrigBoolMode::Nor;
                    is_eligible_sub = true;
                }

                if (is_eligible_sub) {
                    const uintptr_t sub_ptr = reinterpret_cast<uintptr_t>(cb);
                    const uintptr_t sub_ch  = *reinterpret_cast<const uintptr_t*>(cb + 0x80u);
                    const int32_t   sub_cnt = *reinterpret_cast<const int32_t*>(cb + 0x8Cu);
                    if (sub_cnt >= 0 && sub_cnt <= 64) {
                        const uint32_t sub_cm = PackTrigCountMode(sub_cnt, static_cast<uint8_t>(sub_mode));
                        const uint64_t sub_fp = FingerprintStellarisBoolChildren(cb, sub_ch, sub_cnt, static_cast<uint8_t>(sub_mode));
                        const auto cached = FindInCacheLocked(sets, sub_ptr, sub_ch, sub_fp, sub_cm, epoch);
                        if (IsValidTrigJitFn(cached)) {
                            sub_jit = cached;
                        } else if (cached == nullptr && sub_fp != 0ULL && recurse_depth < 4u &&
                                   g_trig_jit_count.load(std::memory_order_relaxed) < kTrigJitMaxCompile) {
                            // Eagerly compile sub-composite under a hot parent (eliminates permanent bridge!)
                            sub_jit = CompileCompositeTriggerJit(sets, cb, sub_mode, recurse_depth + 1u);
                        }
                    }
                } else if (mk == TriggerKind::IfTrig) {
                    const uintptr_t sub_ptr = reinterpret_cast<uintptr_t>(cb);
                    const uintptr_t sub_ch  = *reinterpret_cast<const uintptr_t*>(cb + 0x80u);
                    const int32_t   sub_cnt = *reinterpret_cast<const int32_t*>(cb + 0x8Cu);
                    const uint32_t  sub_cm  = PackTrigCountMode(sub_cnt, kTrigModeIf);
                    const uint64_t  sub_fp  = FingerprintStellarisBoolChildren(cb, sub_ch, sub_cnt, kTrigModeIf);
                    const auto cached = FindInCacheLocked(sets, sub_ptr, sub_ch, sub_fp, sub_cm, epoch);
                    if (IsValidTrigJitFn(cached)) {
                        sub_jit = cached;
                    } else if (cached == nullptr && sub_fp != 0ULL && recurse_depth < 4u &&
                               g_trig_jit_count.load(std::memory_order_relaxed) < kTrigJitMaxCompile) {
                        sub_jit = CompileIfTriggerJit(sets, cb, recurse_depth + 1u);
                    }
                }

                if (sub_jit) {
                    desc.eval_fn = reinterpret_cast<uintptr_t>(sub_jit);
                } else if (mk == TriggerKind::Generic || mk == TriggerKind::ScriptedTrig) {
                    const uintptr_t ev = ResolveVtblEvalImpl(vtbl, meta);
                    desc.eval_fn = ev ? ev : reinterpret_cast<uintptr_t>(&StellarisJitChildEvalBridge);
                } else if (mk == TriggerKind::AndTrig && g_orig_and_trig_eval &&
                           (cb[0x08u] != 0u || *reinterpret_cast<const uintptr_t*>(cb + 0x30u) != 0u)) {
                    desc.eval_fn = reinterpret_cast<uintptr_t>(g_orig_and_trig_eval);
                } else if (mk == TriggerKind::IfTrig && g_addr_if_trig_eval) {
                    desc.eval_fn = g_addr_if_trig_eval;
                } else {
                    desc.eval_fn = reinterpret_cast<uintptr_t>(&StellarisJitChildEvalBridge);
                }
            } else if (mk == TriggerKind::Generic) {
                const uintptr_t ev = ResolveVtblEvalImpl(vtbl, meta);
                if (ev) {
                    desc.eval_fn      = ev;
                    desc.scope_mask   = meta->const_mask;
                    desc.v23_fallback = g_addr_trig_check_scp;
                } else {
                    desc.eval_fn = reinterpret_cast<uintptr_t>(&StellarisJitChildEvalBridge);
                }
            } else {
                desc.eval_fn = reinterpret_cast<uintptr_t>(&StellarisJitChildEvalBridge);
            }
        } else if (meta && meta->UsesBaseWrap()) {
            desc.eval_fn = reinterpret_cast<uintptr_t>(&StellarisJitChildEvalBridge);
        } else {
            // Direct dispatch for custom v[2] triggers (e.g. CScopeChangeTrigger -> DetourScopeChangeEval)
            desc.eval_fn = *reinterpret_cast<const uintptr_t*>(vtbl + 0x10u);
        }

        if (!desc.eval_fn) return false;
        ClassifyLeafInlineDesc(cur, vtbl, desc);
        out_descs.push_back(desc);
    }
    return true;
}

JitBoolTriggerFn CompileSingleChildTarget(TriggerJitSet* sets,
                                          uint8_t* node,
                                          uint32_t recurse_depth,
                                          bool& out_always_true) noexcept {
    out_always_true = false;
    if (!node) return nullptr;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(node);
    const TriggerVtableEntry* meta = LookupOrAnalyzeVtable(vtbl);
    if (meta && meta->UsesBaseWrap() && meta->UsesBaseCheck() &&
        meta->HasConstMask() && meta->const_mask == 0ULL) {
        const TriggerKind mk = meta->Kind();
        if (mk == TriggerKind::AndTrig &&
            node[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(node + 0x30u) == 0u) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(node + 0x8Cu);
            if (cnt == 0) { out_always_true = true; return nullptr; }
            if (cnt > 0 && cnt <= 64 && recurse_depth < 4u) {
                auto fn = CompileCompositeTriggerJit(sets, node, ckit::jit::TrigBoolMode::And, recurse_depth + 1u);
                if (fn) return fn;
            }
        } else if (mk == TriggerKind::OrTrig) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(node + 0x8Cu);
            if (cnt > 0 && cnt <= 64 && recurse_depth < 4u) {
                auto fn = CompileCompositeTriggerJit(sets, node, ckit::jit::TrigBoolMode::Or, recurse_depth + 1u);
                if (fn) return fn;
            }
        } else if (mk == TriggerKind::NorTrig) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(node + 0x8Cu);
            if (cnt == 0) { out_always_true = true; return nullptr; }
            if (cnt > 0 && cnt <= 64 && recurse_depth < 4u) {
                auto fn = CompileCompositeTriggerJit(sets, node, ckit::jit::TrigBoolMode::Nor, recurse_depth + 1u);
                if (fn) return fn;
            }
        } else if (mk == TriggerKind::IfTrig && recurse_depth < 4u) {
            auto fn = CompileIfTriggerJit(sets, node, recurse_depth + 1u);
            if (fn) return fn;
        } else if (mk == TriggerKind::Generic) {
            const uintptr_t ev = ResolveVtblEvalImpl(vtbl, meta);
            if (ev) return reinterpret_cast<JitBoolTriggerFn>(ev);
        }
    }
    if (meta && !meta->UsesBaseWrap()) {
        return reinterpret_cast<JitBoolTriggerFn>(*reinterpret_cast<const uintptr_t*>(vtbl + 0x10u));
    }
    return reinterpret_cast<JitBoolTriggerFn>(&StellarisJitChildEvalBridge);
}

JitBoolTriggerFn CompileIfTriggerJit(TriggerJitSet* sets,
                                     uint8_t* if_node,
                                     uint32_t recurse_depth) noexcept {
    if (!sets || !if_node || !g_addr_if_trig_eval) return nullptr;
    const uintptr_t t_ptr    = reinterpret_cast<uintptr_t>(if_node);
    const uintptr_t ch_ptr   = *reinterpret_cast<const uintptr_t*>(if_node + 0x80u);
    const int32_t   count    = *reinterpret_cast<const int32_t*>(if_node + 0x8Cu);
    const uint32_t  epoch    = g_trig_jit_epoch.load(std::memory_order_relaxed);
    const uint32_t  cnt_mode = PackTrigCountMode(count, kTrigModeIf);
    const uint64_t  child_fp = FingerprintStellarisBoolChildren(if_node, ch_ptr, count, kTrigModeIf);
    if (child_fp == 0ULL) return nullptr;

    const auto existing = FindInCacheLocked(sets, t_ptr, ch_ptr, child_fp, cnt_mode, epoch);
    if (IsValidTrigJitFn(existing)) return existing;
    if (existing == TrigJitNonCompilableSentinel()) return nullptr;
    if (g_trig_jit_count.load(std::memory_order_relaxed) >= kTrigJitMaxCompile) return nullptr;

    for (uint32_t i = 0u; i < g_trig_compiling_depth; ++i) {
        if (g_trig_compiling_stack[i].ptr == t_ptr && g_trig_compiling_stack[i].mode_u8 == kTrigModeIf) {
            return nullptr;
        }
    }
    if (g_trig_compiling_depth >= 16u) return nullptr;

    g_trig_compiling_stack[g_trig_compiling_depth++] = {t_ptr, kTrigModeIf};

    uint8_t* limit_node = if_node + 0xC0u;
    uint8_t* else_node  = *reinterpret_cast<uint8_t* const*>(if_node + 0x180u);

    bool limit_always_true = false;
    auto limit_fn = CompileSingleChildTarget(sets, limit_node, recurse_depth, limit_always_true);

    bool then_always_true = false;
    JitBoolTriggerFn then_fn = nullptr;
    if (if_node[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(if_node + 0x30u) == 0u) {
        if (count == 0) {
            then_always_true = true;
        } else if (count > 0 && count <= 64) {
            then_fn = CompileCompositeTriggerJit(sets, if_node, ckit::jit::TrigBoolMode::And, recurse_depth + 1u);
        }
    }
    if (!then_always_true && !then_fn) {
        then_fn = reinterpret_cast<JitBoolTriggerFn>(g_orig_and_trig_eval);
    }

    JitBoolTriggerFn fn = nullptr;
    if (limit_always_true) {
        // Empty limit CAndTrigger is unconditionally true -> CIfTrigger simplifies directly to `then`!
        if (then_always_true) {
            fn = CompileStellarisBoolTriggerToX64(nullptr, 0u, ckit::jit::TrigBoolMode::And);
        } else {
            fn = then_fn;
        }
    } else if (limit_fn) {
        bool else_always_true = false;
        JitBoolTriggerFn else_fn = nullptr;
        if (else_node) {
            else_fn = CompileSingleChildTarget(sets, else_node, recurse_depth, else_always_true);
            if (else_always_true) {
                else_node = nullptr;
                else_fn   = nullptr;
            }
        }
        fn = CompileStellarisIfBranchToX64(
            reinterpret_cast<uintptr_t>(limit_node),
            reinterpret_cast<uintptr_t>(limit_fn),
            t_ptr,
            reinterpret_cast<uintptr_t>(then_fn),
            then_always_true,
            reinterpret_cast<uintptr_t>(else_node),
            reinterpret_cast<uintptr_t>(else_fn));
    }

    --g_trig_compiling_depth;

    if (fn) {
        g_trig_jit_count.fetch_add(1u, std::memory_order_relaxed);
        if (recurse_depth > 0u) {
            PublishCompiledToCacheLocked(sets, t_ptr, ch_ptr, child_fp, cnt_mode, epoch, fn);
        }
    }
    return fn;
}

JitBoolTriggerFn CompileCompositeTriggerJit(TriggerJitSet* sets,
                                            uint8_t* root,
                                            ckit::jit::TrigBoolMode mode,
                                            uint32_t recurse_depth) noexcept {
    if (!sets || !root) return nullptr;
    const uintptr_t t_ptr    = reinterpret_cast<uintptr_t>(root);
    const uintptr_t ch_ptr   = *reinterpret_cast<const uintptr_t*>(root + 0x80u);
    const int32_t   count    = *reinterpret_cast<const int32_t*>(root + 0x8Cu);
    const uint32_t  epoch    = g_trig_jit_epoch.load(std::memory_order_relaxed);
    const uint8_t   mode_u8  = static_cast<uint8_t>(mode);
    const uint32_t  cnt_mode = PackTrigCountMode(count, mode_u8);
    const uint64_t  child_fp = FingerprintStellarisBoolChildren(root, ch_ptr, count, mode_u8);
    if (child_fp == 0ULL) return nullptr;

    const auto existing = FindInCacheLocked(sets, t_ptr, ch_ptr, child_fp, cnt_mode, epoch);
    if (IsValidTrigJitFn(existing)) return existing;
    if (existing == TrigJitNonCompilableSentinel()) return nullptr;
    if (g_trig_jit_count.load(std::memory_order_relaxed) >= kTrigJitMaxCompile) return nullptr;

    for (uint32_t i = 0u; i < g_trig_compiling_depth; ++i) {
        if (g_trig_compiling_stack[i].ptr == t_ptr && g_trig_compiling_stack[i].mode_u8 == mode_u8) {
            return nullptr;
        }
    }
    if (g_trig_compiling_depth >= 16u) return nullptr;

    g_trig_compiling_stack[g_trig_compiling_depth++] = {t_ptr, mode_u8};
    std::vector<StTrigChildDesc> descs;
    descs.reserve(16u);
    const bool collected = CollectFlattenedChildren(sets, root, mode, descs, recurse_depth);
    --g_trig_compiling_depth;
    if (!collected) {
        return nullptr;
    }
    // For 1-child composites, only compile if the single child is directly compilable (not a bridge bounce)
    if (count == 1 && descs.size() == 1u &&
        descs[0].inline_kind == StInlineKind::None &&
        descs[0].eval_fn == reinterpret_cast<uintptr_t>(&StellarisJitChildEvalBridge)) {
        return nullptr;
    }
    // Purity-Lattice Partial-Order Reordering (Book 23 Sec 3.2):
    // All 6 inline read-only leaf kinds are statically P0_StrictPure; any opaque virtual call (None)
    // is a hard P2_TempWriteBarrier so side-effecting / temp-scope-writing triggers are NEVER crossed.
    if (descs.size() >= 2u && descs.size() <= 64u) {
        const uint32_t n = static_cast<uint32_t>(descs.size());
        algo_core::PredicatePurity purity[64]{};
        uint32_t weights[64]{};
        uint32_t pure_run = 0u;
        bool has_pure_pair = false;
        for (uint32_t i = 0u; i < n; ++i) {
            switch (descs[i].inline_kind) {
                case StInlineKind::IsAi:             purity[i] = algo_core::PredicatePurity::P0_StrictPure; weights[i] = 4u;  ++pure_run; break;
                case StInlineKind::IsCountryType:    purity[i] = algo_core::PredicatePurity::P0_StrictPure; weights[i] = 6u;  ++pure_run; break;
                case StInlineKind::IsPlanetClass:    purity[i] = algo_core::PredicatePurity::P0_StrictPure; weights[i] = 8u;  ++pure_run; break;
                case StInlineKind::StaticGlobalFlag: purity[i] = algo_core::PredicatePurity::P0_StrictPure; weights[i] = 14u; ++pure_run; break;
                case StInlineKind::HasTechnology:    purity[i] = algo_core::PredicatePurity::P0_StrictPure; weights[i] = 18u; ++pure_run; break;
                case StInlineKind::StaticObjFlag:    purity[i] = algo_core::PredicatePurity::P0_StrictPure; weights[i] = 24u; ++pure_run; break;
                default:                             purity[i] = algo_core::PredicatePurity::P2_TempWriteBarrier; weights[i] = 100u; pure_run = 0u; break;
            }
            if (pure_run >= 2u) has_pure_pair = true;
        }
        if (has_pure_pair) {
            uint64_t prof_samples[algo_core::CorrelatedProfileRing::kRingSize]{};
            uint32_t prof_count = 0u;
            // Use real warm-up joint probability samples when child indices match 1:1 (no nested flattening)
            if (recurse_depth == 0u && n == static_cast<uint32_t>(count) && n <= 12u) {
                if (TrigCorrProfSlot* tbl = t_trig_corr_prof.slots) {
                    const TrigCorrProfSlot& sl = tbl[TrigCorrSlotIndex(t_ptr, mode_u8)];
                    if (sl.root_ptr == t_ptr && sl.epoch == epoch &&
                        sl.mode_u8 == mode_u8 && sl.count == static_cast<uint8_t>(n)) {
                        prof_count = sl.ring.SnapshotSamples(prof_samples, algo_core::CorrelatedProfileRing::kRingSize);
                    }
                }
            }
            uint32_t order[64]{};
            if (algo_core::ScheduleConjunctionWithPurityLattice(
                    n, purity, nullptr,
                    prof_count > 0u ? prof_samples : nullptr,
                    prof_count, weights, order, 4u)) {
                bool changed = false;
                for (uint32_t i = 0u; i < n; ++i) {
                    if (order[i] != i) { changed = true; break; }
                }
                if (changed) {
                    std::vector<StTrigChildDesc> reordered(n);
                    for (uint32_t i = 0u; i < n; ++i) reordered[i] = descs[order[i]];
                    descs.swap(reordered);
                    g_trig_purity_reordered.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }

    auto fn = CompileStellarisBoolTriggerToX64(
        descs.empty() ? nullptr : descs.data(),
        static_cast<uint32_t>(descs.size()),
        mode);
    if (fn) {
        g_trig_jit_count.fetch_add(1u, std::memory_order_relaxed);
        if (recurse_depth > 0u) {
            PublishCompiledToCacheLocked(sets, t_ptr, ch_ptr, child_fp, cnt_mode, epoch, fn);
        }
    }
    return fn;
}

__declspec(noinline) JitBoolTriggerFn ResolveCompositeJitMissCold(uint8_t* self,
                                                                  uint8_t mode_u8,
                                                                  int32_t count) noexcept {
    TriggerJitSet* l2_sets = g_trig_jit_cache.load(std::memory_order_acquire);
    if (!l2_sets) [[unlikely]] {
        l2_sets = EnsureTrigJitCacheAllocated();
        if (!l2_sets) return nullptr;
    }

    const uint32_t epoch = g_trig_jit_epoch.load(std::memory_order_relaxed);
    auto& l1 = t_trig_jit_l1;
    if (l1.tls_epoch != epoch) [[unlikely]] {
        if (!l1.ResetForEpoch(epoch)) return nullptr;
    }

    const uintptr_t t_ptr      = reinterpret_cast<uintptr_t>(self);
    const uintptr_t packed_key = (t_ptr & ~uintptr_t(3u)) | static_cast<uintptr_t>(mode_u8 & 3u);
    const uintptr_t ch_ptr     = *reinterpret_cast<const uintptr_t*>(self + 0x80u);
    const uint32_t  cnt_mode   = PackTrigCountMode(count, mode_u8);
    const uint64_t  child_fp   = FingerprintStellarisBoolChildren(self, ch_ptr, count, mode_u8);
    if (child_fp == 0ULL) return nullptr;
    const uint32_t  l2_idx     = TrigJitSetIndex(t_ptr);
    const uint32_t  l1_idx     = TrigJitL1SetIndex(t_ptr);
    auto& l1_set = l1.sets[l1_idx];

    // 1. Global 65536x4 (262,144-slot) Fibonacci L2 seqlock cache (acquire fences on BOTH sides!)
    auto& set = l2_sets[l2_idx];
    for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
        const auto& slot = set.ways[w];
        const uint32_t s1 = slot.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) == 0u) {
            std::atomic_thread_fence(std::memory_order_acquire);
            const uintptr_t stp = slot.trig_ptr;
            const uintptr_t scp = slot.children_ptr;
            const uint64_t  sfp = slot.child_fp;
            const uint32_t  se  = slot.epoch;
            const uint32_t  scm = slot.cnt_mode;
            const auto      fn  = slot.jit_fn;
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t s2 = slot.seq.load(std::memory_order_relaxed);
            if (s1 == s2 && se == epoch && fn != nullptr) {
                if (stp == t_ptr && scp == ch_ptr && sfp == child_fp && scm == cnt_mode) {
                    StoreTrigJitL1(l1_set, packed_key, fn);
                    if (fn == TrigJitNonCompilableSentinel()) {
                        return nullptr;
                    }
                    const uint32_t hb = ++l1.hit_batch;
                    if (hb == 1u) {
                        g_trigger_jit_hits.fetch_add(1u, std::memory_order_relaxed);
                    } else if ((hb & 4095u) == 0u) {
                        g_trigger_jit_hits.fetch_add(4096u, std::memory_order_relaxed);
                    }
                    return fn;
                }
            }
        }
    }

    // 2. Lock-free fast-reject ONLY when global compile cap is reached (never poison on full L2 set!)
    if (g_trig_jit_count.load(std::memory_order_relaxed) >= kTrigJitMaxCompile) {
        StoreTrigJitL1(l1_set, packed_key, TrigJitNonCompilableSentinel());
        return nullptr;
    }

    // 3. 4-way (4096 x 4 = 16,384 slots) lock-free TLS warmup table (kills 1-way eviction starvation!)
    // Packed 64-bit entry: (tag56 << 8) | count
    const uint64_t tag56 = ((static_cast<uint64_t>(t_ptr) >> 3u) & 0x003FFFFFFFFFFFFFULL) |
                           (static_cast<uint64_t>(mode_u8 & 3u) << 54u);
    auto& wset = l1.warmup[l2_idx & TrigJitL1Tls::kWarmupMask];
    int32_t  hit_w    = -1;
    int32_t  victim_w = 0;
    uint32_t min_cnt  = 0xFFFFFFFFu;
    for (uint32_t w = 0u; w < 4u; ++w) {
        const uint64_t e = wset.ways[w];
        if (e == 0ULL) {
            if (min_cnt > 0u) {
                min_cnt  = 0u;
                victim_w = static_cast<int32_t>(w);
            }
            continue;
        }
        if ((e >> 8u) == tag56) {
            hit_w = static_cast<int32_t>(w);
            break;
        }
        const uint32_t c = static_cast<uint32_t>(e & 0xFFu);
        if (c < min_cnt) {
            min_cnt  = c;
            victim_w = static_cast<int32_t>(w);
        }
    }
    if (hit_w < 0) {
        wset.ways[victim_w] = (tag56 << 8u) | 1ULL;
        return nullptr;
    }
    const uint32_t w_cnt = static_cast<uint32_t>(wset.ways[hit_w] & 0xFFu) + 1u;
    if (w_cnt < kTrigJitThreshold) {
        wset.ways[hit_w] = (tag56 << 8u) | static_cast<uint64_t>(w_cnt);
        return nullptr;
    }

    // 4. Compile under TryAcquireSRWLockExclusive (zero worker spin!)
    if (!TryAcquireSRWLockExclusive(&g_trig_jit_lock)) {
        const uint32_t backoff = (kTrigJitThreshold > 2u) ? (kTrigJitThreshold - 2u) : 1u;
        wset.ways[hit_w] = (tag56 << 8u) | static_cast<uint64_t>(backoff);
        return nullptr;
    }

    JitBoolTriggerFn compiled = nullptr;
    bool mark_non_compilable = false;

    int32_t match_w = -1;
    for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
        const auto& sl = set.ways[w];
        if (sl.trig_ptr == t_ptr && sl.children_ptr == ch_ptr &&
            sl.child_fp == child_fp && sl.cnt_mode == cnt_mode &&
            sl.epoch == epoch && sl.jit_fn != nullptr) {
            match_w = static_cast<int32_t>(w);
            break;
        }
    }

    if (match_w >= 0) {
        const auto existing = set.ways[match_w].jit_fn;
        if (existing == TrigJitNonCompilableSentinel()) {
            mark_non_compilable = true;
        } else {
            compiled = existing;
        }
    } else {
        int32_t l2_victim = -1;
        for (uint32_t w = 0u; w < kTrigJitWays; ++w) {
            const auto& sl = set.ways[w];
            if (sl.trig_ptr == 0u || sl.epoch != epoch || sl.jit_fn == nullptr) {
                l2_victim = static_cast<int32_t>(w);
                break;
            }
        }
        if (l2_victim < 0) {
            // Evict way 3 instead of poisoning hot triggers on a full L2 set!
            l2_victim = static_cast<int32_t>(kTrigJitWays - 1u);
        }
        compiled = (mode_u8 == kTrigModeIf)
            ? CompileIfTriggerJit(l2_sets, self, 0u)
            : CompileCompositeTriggerJit(l2_sets, self, static_cast<ckit::jit::TrigBoolMode>(mode_u8), 0u);
        const auto pub_fn = compiled ? compiled : TrigJitNonCompilableSentinel();
        auto& slot = set.ways[l2_victim];
        const uint32_t cur_seq = slot.seq.load(std::memory_order_relaxed);
        slot.seq.store(cur_seq + 1u, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        slot.trig_ptr     = t_ptr;
        slot.children_ptr = ch_ptr;
        slot.child_fp     = child_fp;
        slot.cnt_mode     = cnt_mode;
        slot.epoch        = epoch;
        slot.jit_fn       = pub_fn;
        slot.seq.store(cur_seq + 2u, std::memory_order_release);
        if (!compiled) mark_non_compilable = true;
    }
    ReleaseSRWLockExclusive(&g_trig_jit_lock);

    // Clear warmup slot once compiled or marked non-compilable so other triggers can use it
    wset.ways[hit_w] = 0ULL;

    if (compiled) {
        StoreTrigJitL1(l1_set, packed_key, compiled);
        return compiled;
    }
    if (mark_non_compilable) {
        StoreTrigJitL1(l1_set, packed_key, TrigJitNonCompilableSentinel());
    }
    return nullptr;
}

// Pure-leaf read-only L1 lookup (zero writes on hit keeps cache lines clean & enables tail-jump!)
__forceinline JitBoolTriggerFn LookupCompositeJitL1Only(uint8_t* self, uint8_t mode_u8) noexcept {
    const uint32_t epoch = g_trig_jit_epoch.load(std::memory_order_relaxed);
    const auto& l1 = t_trig_jit_l1;
    if (l1.tls_epoch == epoch) [[likely]] {
        const uintptr_t t_ptr      = reinterpret_cast<uintptr_t>(self);
        const uintptr_t packed_key = (t_ptr & ~uintptr_t(3u)) | static_cast<uintptr_t>(mode_u8 & 3u);
        const auto& set = l1.sets[TrigJitL1SetIndex(t_ptr)];
        if (set.ways[0].key_with_mode == packed_key) [[likely]] return set.ways[0].fn;
        if (set.ways[1].key_with_mode == packed_key) return set.ways[1].fn;
        if (set.ways[2].key_with_mode == packed_key) return set.ways[2].fn;
        if (set.ways[3].key_with_mode == packed_key) return set.ways[3].fn;
    }
    return nullptr;
}

__declspec(noinline) uint8_t FastEvalAndBody(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known) noexcept {
    void* const* children = *reinterpret_cast<void* const* const*>(self + 0x80u);
    if (count == 1) {
        return FastEvalChildVirtual(children[0], scope, depth + 1u, scope_valid_known);
    }
    for (int32_t i = 0; i < count; ++i) {
        if (!FastEvalChildVirtual(children[i], scope, depth + 1u, scope_valid_known)) {
            return 0u;
        }
    }
    return 1u;
}

__declspec(noinline) uint8_t FastEvalAndSlow(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known) noexcept {
    if (depth <= 8u && count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(self, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And), count);
        if (IsValidTrigJitFn(fn)) {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (depth == 0u && count >= 2 && count <= 12) {
            return FastEvalWarmupProfiled(self, scope, count, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And), depth, scope_valid_known);
        }
    }
    return FastEvalAndBody(self, scope, count, depth, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalAnd(uint8_t* self, void* scope, uint32_t depth, bool& scope_valid_known) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x8Cu);
    if (count <= 0) return 1u;
    if (depth <= 8u && count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(self, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And));
        if (IsValidTrigJitFn(fn)) [[likely]] {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalAndBody(self, scope, count, depth, scope_valid_known);
        }
    }
    return FastEvalAndSlow(self, scope, count, depth, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalOrBody(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known) noexcept {
    void* const* children = *reinterpret_cast<void* const* const*>(self + 0x80u);
    if (count == 1) {
        return FastEvalChildVirtual(children[0], scope, depth + 1u, scope_valid_known);
    }
    for (int32_t i = 0; i < count; ++i) {
        if (FastEvalChildVirtual(children[i], scope, depth + 1u, scope_valid_known)) {
            return 1u;
        }
    }
    return 0u;
}

__declspec(noinline) uint8_t FastEvalOrSlow(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known) noexcept {
    if (depth <= 8u && count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(self, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Or), count);
        if (IsValidTrigJitFn(fn)) {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (depth == 0u && count >= 2 && count <= 12) {
            return FastEvalWarmupProfiled(self, scope, count, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Or), depth, scope_valid_known);
        }
    }
    return FastEvalOrBody(self, scope, count, depth, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalOr(uint8_t* self, void* scope, uint32_t depth, bool& scope_valid_known) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x8Cu);
    if (count <= 0) return 0u;
    if (depth <= 8u && count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(self, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Or));
        if (IsValidTrigJitFn(fn)) [[likely]] {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalOrBody(self, scope, count, depth, scope_valid_known);
        }
    }
    return FastEvalOrSlow(self, scope, count, depth, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalNorBody(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known) noexcept {
    void* const* children = *reinterpret_cast<void* const* const*>(self + 0x80u);
    if (count == 1) {
        return (FastEvalChildVirtual(children[0], scope, depth + 1u, scope_valid_known) == 1u) ? 0u : 1u;
    }
    for (int32_t i = 0; i < count; ++i) {
        if (FastEvalChildVirtual(children[i], scope, depth + 1u, scope_valid_known) == 1u) {
            return 0u;
        }
    }
    return 1u;
}

__declspec(noinline) uint8_t FastEvalNorSlow(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known) noexcept {
    if (depth <= 8u && count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(self, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Nor), count);
        if (IsValidTrigJitFn(fn)) {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (depth == 0u && count >= 2 && count <= 12) {
            return FastEvalWarmupProfiled(self, scope, count, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Nor), depth, scope_valid_known);
        }
    }
    return FastEvalNorBody(self, scope, count, depth, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalNor(uint8_t* self, void* scope, uint32_t depth, bool& scope_valid_known) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x8Cu);
    if (count <= 0) return 1u;
    if (depth <= 8u && count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(self, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Nor));
        if (IsValidTrigJitFn(fn)) [[likely]] {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalNorBody(self, scope, count, depth, scope_valid_known);
        }
    }
    return FastEvalNorSlow(self, scope, count, depth, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalIfSlow(uint8_t* self, void* scope, int32_t count, uint32_t depth, bool& scope_valid_known, bool try_jit) noexcept {
    if (try_jit && depth <= 8u && count >= 0 && count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(self, kTrigModeIf, count);
        if (IsValidTrigJitFn(fn)) {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
    }
    if (FastEvalChildVirtual(self + 0xC0u, scope, depth + 1u, scope_valid_known)) {
        if (self[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(self + 0x30u) == 0u) {
            return FastEvalAnd(self, scope, depth + 1u, scope_valid_known);
        }
        return g_orig_and_trig_eval(self, scope);
    }
    void* else_ptr = *reinterpret_cast<void* const*>(self + 0x180u);
    if (!else_ptr) return 1u;
    return FastEvalChildVirtual(else_ptr, scope, depth + 1u, scope_valid_known);
}

__declspec(noinline) uint8_t FastEvalIf(uint8_t* self, void* scope, uint32_t depth, bool& scope_valid_known) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x8Cu);
    if (depth <= 8u && count >= 0 && count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(self, kTrigModeIf);
        if (IsValidTrigJitFn(fn)) [[likely]] {
            return fn(self, scope, scope_valid_known ? 1 : -1);
        }
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalIfSlow(self, scope, count, depth, scope_valid_known, false);
        }
    }
    return FastEvalIfSlow(self, scope, count, depth, scope_valid_known, true);
}

__declspec(noinline) uint8_t FastEvalAndDirectSlow(uint8_t* sb, void* scope, int32_t count, bool init_svk) noexcept {
    bool svk = init_svk;
    if (count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And), count);
        if (IsValidTrigJitFn(fn)) {
            return fn(sb, scope, init_svk ? 1 : -1);
        }
    }
    return FastEvalAndBody(sb, scope, count, 0u, svk);
}

__declspec(noinline) uint8_t FastEvalAndDirectNonComp(uint8_t* sb, void* scope, int32_t count, bool init_svk) noexcept {
    bool svk = init_svk;
    return FastEvalAndBody(sb, scope, count, 0u, svk);
}

__declspec(noinline) uint8_t FastEvalOrDirectSlow(uint8_t* sb, void* scope, int32_t count, bool try_jit) noexcept {
    bool svk = false;
    if (try_jit && count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Or), count);
        if (IsValidTrigJitFn(fn)) {
            return fn(sb, scope, -1);
        }
    }
    return FastEvalOrBody(sb, scope, count, 0u, svk);
}

__declspec(noinline) uint8_t FastEvalNorDirectSlow(uint8_t* sb, void* scope, int32_t count, bool try_jit) noexcept {
    bool svk = false;
    if (try_jit && count <= 64) {
        const auto fn = ResolveCompositeJitMissCold(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Nor), count);
        if (IsValidTrigJitFn(fn)) {
            return fn(sb, scope, -1);
        }
    }
    return FastEvalNorBody(sb, scope, count, 0u, svk);
}

// CMeanTimeToHappen::EvaluateModifierNode (0x03D6CF0) & Evaluate (0x003D7FC0):
// CAndTrigger fast-path + per-MTTH last_non_mul_idx zero short-circuit.
constexpr uint32_t kMtthTailSlots = 2048u;
constexpr uint32_t kMtthTailMask  = kMtthTailSlots - 1u;

struct MtthTailSlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch            = 0u;
    uintptr_t             mtth_ptr         = 0u;
    uintptr_t             cur_ptr          = 0u;
    int32_t               cnt              = 0;
    int32_t               last_non_mul_idx = 0;
};
static_assert(sizeof(MtthTailSlot) == 32u, "MtthTailSlot must be 32 bytes");

alignas(64) MtthTailSlot g_mtth_tail_cache[kMtthTailSlots]{};

__declspec(noinline) int32_t LookupOrComputeMtthLastNonMul(const uint8_t* self,
                                                           uint8_t* const* cur,
                                                           int32_t cnt) noexcept {
    const uintptr_t mp = reinterpret_cast<uintptr_t>(self);
    const uintptr_t cp = reinterpret_cast<uintptr_t>(cur);
    const uint32_t  ep = g_session_reset_epoch.load(std::memory_order_relaxed);
    const uint32_t  si = static_cast<uint32_t>(((static_cast<uint64_t>(mp) >> 4u) * 11400714819323198485ULL) >> 53u) & kMtthTailMask;
    auto& sl = g_mtth_tail_cache[si];

    const uint32_t s1 = sl.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t  s_ep   = sl.epoch;
        const uintptr_t s_mp   = sl.mtth_ptr;
        const uintptr_t s_cp   = sl.cur_ptr;
        const int32_t   s_cnt  = sl.cnt;
        const int32_t   s_last = sl.last_non_mul_idx;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (sl.seq.load(std::memory_order_relaxed) == s1 &&
            s_ep == ep && s_mp == mp && s_cp == cp && s_cnt == cnt) {
            return s_last;
        }
    }

    // Compute exact smallest index k in [0, cnt] such that every node j in [k, cnt-1]
    // is either disabled (node[0x4E4] == 2) or standard multiply (op == 3, 0 * x == 0).
    int32_t last_non_mul = cnt;
    for (int32_t j = cnt - 1; j >= 0; --j) {
        const uint8_t* node = cur[j];
        const uintptr_t nvtbl = *reinterpret_cast<const uintptr_t*>(node);
        const uintptr_t fn_v4 = *reinterpret_cast<const uintptr_t*>(nvtbl + 0x20u);
        if (fn_v4 != g_addr_mtth_eval) {
            break;
        }
        if (node[0x4E4u] != 2u && *reinterpret_cast<const uint32_t*>(node + 0x4E0u) != 3u) {
            break;
        }
        last_non_mul = j;
    }

    uint32_t s = s1;
    if ((s & 1u) == 0u &&
        sl.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
        sl.epoch            = ep;
        sl.mtth_ptr         = mp;
        sl.cur_ptr          = cp;
        sl.cnt              = cnt;
        sl.last_non_mul_idx = last_non_mul;
        sl.seq.store(s + 2u, std::memory_order_release);
    }
    return last_non_mul;
}

__forceinline uint8_t EvalMtthNodeInline(uint8_t* self, int64_t* acc, void* scope, bool& scope_valid_known) noexcept {
    if (self[0x4E4u] == 2u) {
        return 0u;
    }

    uint8_t* trig = self + 0x38u;
    const uintptr_t tvtbl = *reinterpret_cast<const uintptr_t*>(trig);
    if (g_fast_vtbl_and != 0u && tvtbl == g_fast_vtbl_and) [[likely]] {
        // Single-pointer fast path for embedded CAndTrigger (~99% of MTTH nodes!)
        if (trig[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(trig + 0x30u) == 0u) {
            if (*reinterpret_cast<const int32_t*>(trig + 0x8Cu) > 0) {
                if (!FastEvalAnd(trig, scope, 0u, scope_valid_known)) {
                    return 0u;
                }
            }
        } else {
            if (!g_orig_and_trig_eval(trig, scope)) {
                return 0u;
            }
        }
    } else {
        const TriggerVtableEntry* tmeta = LookupOrAnalyzeVtable(tvtbl);
        if (tmeta && tmeta->UsesBaseWrap()) {
            if (tmeta->UsesBaseCheck() && tmeta->HasConstMask() && tmeta->const_mask == 0ULL &&
                tmeta->Kind() == TriggerKind::AndTrig &&
                trig[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(trig + 0x30u) == 0u &&
                *reinterpret_cast<const int32_t*>(trig + 0x8Cu) <= 0) {
                // S-FOLD v2: unconditionally true empty CAndTrigger -> elide entire call!
            } else {
                if (!FastEvalBaseWithMeta(trig, scope, tvtbl, tmeta, 0u, scope_valid_known)) {
                    return 0u;
                }
            }
        } else {
            auto fn_v2 = *reinterpret_cast<FnTrigEval const*>(tvtbl + 0x10u);
            if (!fn_v2(trig, scope)) {
                return 0u;
            }
        }
    }

    const uint8_t* sv = self + 0x110u;
    int64_t val = 0LL;
    if (*reinterpret_cast<const uint64_t*>(sv + 0x3B8u) == 0ULL) {
        // S-FOLD v2: constant CScriptValue -> skip 2,221B EvalScriptValue call frame!
        val = *reinterpret_cast<const int64_t*>(sv + 0x3C8u);
    } else {
        g_fn_mtth_eval_sv(sv, &val, scope);
    }

    const uint32_t op = *reinterpret_cast<const uint32_t*>(self + 0x4E0u);
    switch (op) {
        case 0u: *acc = val; return 1u;
        case 1u: *acc += val; return 1u;
        case 2u: *acc -= val; return 1u;
        case 3u: *acc = Mul1e5Exact(*acc, val); return 1u;
        default: return g_fn_mtth_apply_op(acc, val, op, self + 0x78u);
    }
}

uint8_t __fastcall DetourMtthEval(uint8_t* self, int64_t* acc, void* scope) {
    if (!self || !acc || !scope || !IsScriptProfilerOff()) {
        return g_orig_mtth_eval(self, acc, scope);
    }
    bool svk = false;
    return EvalMtthNodeInline(self, acc, scope, svk);
}

int64_t* __fastcall DetourMtthEvalList(const uint8_t* self, int64_t* out_val, void* scope) {
    if (!self || !out_val) {
        return g_orig_mtth_eval_list(self, out_val, scope);
    }
    *out_val = *reinterpret_cast<const int64_t*>(self + 0x10u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(self + 0x2Cu);
    if (cnt <= 0) {
        return out_val;
    }
    if (!scope || !IsScriptProfilerOff() || !g_mtth_sfold_hooked) {
        return g_orig_mtth_eval_list(self, out_val, scope);
    }
    bool svk = false;
    int32_t last_non_mul = -1; // lazily resolved only if *out_val == 0LL
    uint8_t* const* cur = *reinterpret_cast<uint8_t* const* const*>(self + 0x20u);
    for (int32_t i = 0; i < cnt; ++i) {
        if (*out_val == 0LL) {
            if (last_non_mul < 0) {
                last_non_mul = LookupOrComputeMtthLastNonMul(self, cur, cnt);
            }
            if (i >= last_non_mul) {
                break; // All remaining nodes are pure multiply (op == 3) or disabled: 0 * x == 0!
            }
        }
        if (i + 2 < cnt) {
            const char* pf = reinterpret_cast<const char*>(cur[i + 2]);
            _mm_prefetch(pf, _MM_HINT_T0);
            _mm_prefetch(pf + 0x38, _MM_HINT_T0);
        }
        uint8_t* node = cur[i];
        const uintptr_t nvtbl = *reinterpret_cast<const uintptr_t*>(node);
        const uintptr_t fn_v4 = *reinterpret_cast<const uintptr_t*>(nvtbl + 0x20u);
        if (fn_v4 == g_addr_mtth_eval) {
            EvalMtthNodeInline(node, out_val, scope, svk);
        } else {
            reinterpret_cast<FnMtthEval>(fn_v4)(node, out_val, scope);
        }
    }
    return out_val;
}

// Base CTrigger::EvaluateProfiled (0x03DBBC0) with resolved metadata; never dispatches back to v[2].
uint8_t FastEvalBaseWithMeta(void* self,
                             void* scope,
                             uintptr_t vtbl,
                             const TriggerVtableEntry* meta,
                             uint32_t depth,
                             bool& scope_valid_known) noexcept {
    // Inline CTrigger::CheckScope (0x03DC300) when v[14] is a compile-time constant mask!
    if (meta->UsesBaseCheck() && meta->HasConstMask()) {
        if (meta->const_mask != 0ULL) {
            const uint64_t scope_bits = *reinterpret_cast<const uint64_t*>(
                reinterpret_cast<const uint8_t*>(scope) + 0x08u);
            if ((scope_bits & meta->const_mask) != 0ULL) {
                if (!scope_valid_known) {
                    const uintptr_t svtbl   = *reinterpret_cast<const uintptr_t*>(scope);
                    const uintptr_t fn_v7   = *reinterpret_cast<const uintptr_t*>(svtbl + 0x38u);
                    const uintptr_t fast_iv = GetCachedDetourIsValid();
                    const auto fn_is_valid  = (fast_iv != 0u && fn_v7 == g_addr_event_scope_isvalid)
                                                  ? reinterpret_cast<FnScopeIsValid>(fast_iv)
                                                  : reinterpret_cast<FnScopeIsValid>(fn_v7);
                    if (fn_is_valid(scope)) {
                        scope_valid_known = true;
                    } else {
                        auto fn_v23 = *reinterpret_cast<FnTrigEval const*>(vtbl + 0xB8u);
                        if (!fn_v23(self, scope)) return 0u;
                    }
                }
            } else {
                auto fn_v23 = *reinterpret_cast<FnTrigEval const*>(vtbl + 0xB8u);
                if (!fn_v23(self, scope)) return 0u;
            }
        }
    } else {
        auto fn_v23 = *reinterpret_cast<FnTrigEval const*>(vtbl + 0xB8u);
        if (!fn_v23(self, scope)) return 0u;
    }

    auto* sb = reinterpret_cast<uint8_t*>(self);
    switch (meta->Kind()) {
        case TriggerKind::AndTrig:
            if (sb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(sb + 0x30u) == 0u) {
                return FastEvalAnd(sb, scope, depth, scope_valid_known);
            }
            return g_orig_and_trig_eval(self, scope);
        case TriggerKind::OrTrig:
            return FastEvalOr(sb, scope, depth, scope_valid_known);
        case TriggerKind::NorTrig:
            return FastEvalNor(sb, scope, depth, scope_valid_known);
        case TriggerKind::ScriptedTrig: {
            void* child = *reinterpret_cast<void* const*>(sb + 0xD0u);
            if (!child) return 0u;
            if (sb[0xE8u] == 1u) {
                const uint8_t exp = sb[0xE0u];
                if (exp <= 1u) {
                    const uint8_t r = FastEvalChildVirtual(child, scope, depth + 1u, scope_valid_known);
                    return (r == exp) ? 1u : 0u;
                }
            }
            return reinterpret_cast<FnTrigEval>(ResolveVtblEvalImpl(vtbl, meta))(self, scope);
        }
        case TriggerKind::IfTrig:
            return FastEvalIf(sb, scope, depth, scope_valid_known);
        case TriggerKind::Generic:
        default:
            return reinterpret_cast<FnTrigEval>(ResolveVtblEvalImpl(vtbl, meta))(self, scope);
    }
}

// Executes virtual child->v[2](child, scope): 5-pointer composite/scope-change fast check before vtable cache hash!
uint8_t FastEvalChildVirtual(void* self, void* scope, uint32_t depth, bool& scope_valid_known) noexcept {
    if (!self || !scope) return 0u;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(self);
    if (depth < 64u) [[likely]] {
        if (vtbl == g_fast_vtbl_and && g_fast_vtbl_and != 0u) {
            auto* sb = reinterpret_cast<uint8_t*>(self);
            if (sb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(sb + 0x30u) == 0u) {
                return FastEvalAnd(sb, scope, depth, scope_valid_known);
            }
            return g_orig_and_trig_eval(self, scope);
        }
        if (vtbl == g_fast_vtbl_scope_change && g_fast_vtbl_scope_change != 0u) {
            return reinterpret_cast<FnTrigEval>(g_addr_scope_change_eval)(self, scope);
        }
        if (vtbl == g_fast_vtbl_or && g_fast_vtbl_or != 0u) {
            return FastEvalOr(reinterpret_cast<uint8_t*>(self), scope, depth, scope_valid_known);
        }
        if (vtbl == g_fast_vtbl_nor && g_fast_vtbl_nor != 0u) {
            return FastEvalNor(reinterpret_cast<uint8_t*>(self), scope, depth, scope_valid_known);
        }
        if (vtbl == g_fast_vtbl_scripted && g_fast_vtbl_scripted != 0u) {
            auto* sb = reinterpret_cast<uint8_t*>(self);
            void* child = *reinterpret_cast<void* const*>(sb + 0xD0u);
            if (!child) return 0u;
            if (sb[0xE8u] == 1u) {
                const uint8_t exp = sb[0xE0u];
                if (exp <= 1u) {
                    const uint8_t r = FastEvalChildVirtual(child, scope, depth + 1u, scope_valid_known);
                    return (r == exp) ? 1u : 0u;
                }
            }
            return reinterpret_cast<FnTrigEval>(g_addr_scripted_trig)(self, scope);
        }
        const TriggerVtableEntry* meta = LookupOrAnalyzeVtable(vtbl);
        if (meta && meta->UsesBaseWrap()) {
            return FastEvalBaseWithMeta(self, scope, vtbl, meta, depth, scope_valid_known);
        }
    }
    auto fn_v2 = *reinterpret_cast<FnTrigEval const*>(vtbl + 0x10u);
    return fn_v2(self, scope);
}

uint8_t __fastcall DetourTrigEvalProfiled(void* self, void* scope) {
    if (!IsScriptProfilerOff() || !self || !scope) {
        return g_orig_trig_eval_prof(self, scope);
    }
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(self);
    if (vtbl == g_fast_vtbl_and && g_fast_vtbl_and != 0u) {
        auto* sb = reinterpret_cast<uint8_t*>(self);
        if (sb[0x08u] == 0u && *reinterpret_cast<const uintptr_t*>(sb + 0x30u) == 0u) {
            const int32_t count = *reinterpret_cast<const int32_t*>(sb + 0x8Cu);
            if (count <= 0) return 1u;
            if (count <= 64) [[likely]] {
                const auto fn = LookupCompositeJitL1Only(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And));
                if (IsValidTrigJitFn(fn)) [[likely]] return fn(sb, scope, -1);
                if (fn == TrigJitNonCompilableSentinel()) {
                    return FastEvalAndDirectNonComp(sb, scope, count, false);
                }
            }
            return FastEvalAndDirectSlow(sb, scope, count, false);
        }
        return g_orig_and_trig_eval(self, scope);
    }
    const TriggerVtableEntry* meta = LookupOrAnalyzeVtable(vtbl);
    if (!meta) {
        return g_orig_trig_eval_prof(self, scope);
    }
    bool svk = false;
    return FastEvalBaseWithMeta(self, scope, vtbl, meta, 0u, svk);
}

uint8_t __fastcall DetourAndTrigEval(void* self, void* scope) {
    auto* sb = reinterpret_cast<uint8_t*>(self);
    if (!IsScriptProfilerOff() || !self || !scope ||
        sb[0x08u] != 0u || *reinterpret_cast<const uintptr_t*>(sb + 0x30u) != 0u) {
        return g_orig_and_trig_eval(self, scope);
    }
    const int32_t count = *reinterpret_cast<const int32_t*>(sb + 0x8Cu);
    if (count <= 0) return 1u;
    if (count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And));
        if (IsValidTrigJitFn(fn)) [[likely]] return fn(sb, scope, -1);
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalAndDirectNonComp(sb, scope, count, false);
        }
    }
    return FastEvalAndDirectSlow(sb, scope, count, false);
}

uint8_t __fastcall DetourOrTrigEval(void* self, void* scope) {
    if (!IsScriptProfilerOff() || !self || !scope) {
        return g_orig_or_trig_eval(self, scope);
    }
    auto* sb = reinterpret_cast<uint8_t*>(self);
    const int32_t count = *reinterpret_cast<const int32_t*>(sb + 0x8Cu);
    if (count <= 0) return 0u;
    if (count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Or));
        if (IsValidTrigJitFn(fn)) [[likely]] return fn(sb, scope, -1);
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalOrDirectSlow(sb, scope, count, false);
        }
    }
    return FastEvalOrDirectSlow(sb, scope, count, true);
}

uint8_t __fastcall DetourNorTrigEval(void* self, void* scope) {
    if (!IsScriptProfilerOff() || !self || !scope) {
        return g_orig_nor_trig_eval(self, scope);
    }
    auto* sb = reinterpret_cast<uint8_t*>(self);
    const int32_t count = *reinterpret_cast<const int32_t*>(sb + 0x8Cu);
    if (count <= 0) return 1u;
    if (count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::Nor));
        if (IsValidTrigJitFn(fn)) [[likely]] return fn(sb, scope, -1);
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalNorDirectSlow(sb, scope, count, false);
        }
    }
    return FastEvalNorDirectSlow(sb, scope, count, true);
}

__declspec(noinline) int32_t FindInt32KeySimdAvx2(const int32_t* keys, int32_t count, int32_t target) noexcept {
    const __m256i vtarget = _mm256_set1_epi32(target);
    int32_t i = 0;
    for (; i + 16 <= count; i += 16) {
        const __m256i v0   = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(keys + i));
        const __m256i v1   = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(keys + i + 8));
        const __m256i c0   = _mm256_cmpeq_epi32(v0, vtarget);
        const __m256i c1   = _mm256_cmpeq_epi32(v1, vtarget);
        const __m256i both = _mm256_or_si256(c0, c1);
        if (_mm256_movemask_ps(_mm256_castsi256_ps(both)) != 0) {
            const int m0 = _mm256_movemask_ps(_mm256_castsi256_ps(c0));
            if (m0 != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(m0));
                _mm256_zeroupper();
                return i + static_cast<int32_t>(bit);
            }
            const int m1 = _mm256_movemask_ps(_mm256_castsi256_ps(c1));
            unsigned long bit = 0;
            _BitScanForward(&bit, static_cast<unsigned long>(m1));
            _mm256_zeroupper();
            return i + 8 + static_cast<int32_t>(bit);
        }
    }
    for (; i + 8 <= count; i += 8) {
        const __m256i v   = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(keys + i));
        const __m256i cmp = _mm256_cmpeq_epi32(v, vtarget);
        const int mask    = _mm256_movemask_ps(_mm256_castsi256_ps(cmp));
        if (mask != 0) {
            unsigned long bit = 0;
            _BitScanForward(&bit, static_cast<unsigned long>(mask));
            _mm256_zeroupper();
            return i + static_cast<int32_t>(bit);
        }
    }
    _mm256_zeroupper();
    for (; i < count; ++i) {
        if (keys[i] == target) return i;
    }
    return -1;
}

} // namespace

int32_t FindInt32KeySimd(const int32_t* keys, int32_t count, int32_t target) noexcept {
    if (!keys || count <= 0) return -1;
    if (count >= 32 && g_sim_has_avx2) {
        return FindInt32KeySimdAvx2(keys, count, target);
    }
    const __m128i vtarget = _mm_set1_epi32(target);
    int32_t i = 0;
    for (; i + 8 <= count; i += 8) {
        const __m128i v0   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
        const __m128i v1   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i + 4));
        const __m128i c0   = _mm_cmpeq_epi32(v0, vtarget);
        const __m128i c1   = _mm_cmpeq_epi32(v1, vtarget);
        const __m128i both = _mm_or_si128(c0, c1);
        if (_mm_movemask_ps(_mm_castsi128_ps(both)) != 0) {
            const int m0 = _mm_movemask_ps(_mm_castsi128_ps(c0));
            if (m0 != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(m0));
                return i + static_cast<int32_t>(bit);
            }
            const int m1 = _mm_movemask_ps(_mm_castsi128_ps(c1));
            unsigned long bit = 0;
            _BitScanForward(&bit, static_cast<unsigned long>(m1));
            return i + 4 + static_cast<int32_t>(bit);
        }
    }
    for (; i + 4 <= count; i += 4) {
        const __m128i v   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
        const __m128i cmp = _mm_cmpeq_epi32(v, vtarget);
        const int mask    = _mm_movemask_ps(_mm_castsi128_ps(cmp));
        if (mask != 0) {
            unsigned long bit = 0;
            _BitScanForward(&bit, static_cast<unsigned long>(mask));
            return i + static_cast<int32_t>(bit);
        }
    }
    for (; i < count; ++i) {
        if (keys[i] == target) return i;
    }
    return -1;
}

void FindDualInt32KeySimd(const int32_t* keys,
                          int32_t count,
                          int32_t key_a,
                          int32_t key_b,
                          int32_t& out_idx_a,
                          int32_t& out_idx_b) noexcept {
    out_idx_a = -1;
    out_idx_b = -1;
    if (!keys || count <= 0) return;

    const __m128i va = _mm_set1_epi32(key_a);
    const __m128i vb = _mm_set1_epi32(key_b);
    int32_t i = 0;
    for (; i + 8 <= count; i += 8) {
        const __m128i v0  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
        const __m128i v1  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i + 4));
        const __m128i ca0 = _mm_cmpeq_epi32(v0, va);
        const __m128i ca1 = _mm_cmpeq_epi32(v1, va);
        const __m128i cb0 = _mm_cmpeq_epi32(v0, vb);
        const __m128i cb1 = _mm_cmpeq_epi32(v1, vb);
        const __m128i any = _mm_or_si128(_mm_or_si128(ca0, ca1), _mm_or_si128(cb0, cb1));
        if (_mm_movemask_ps(_mm_castsi128_ps(any)) != 0) {
            if (out_idx_a < 0) {
                const int ma0 = _mm_movemask_ps(_mm_castsi128_ps(ca0));
                if (ma0 != 0) {
                    unsigned long bit = 0;
                    _BitScanForward(&bit, static_cast<unsigned long>(ma0));
                    out_idx_a = i + static_cast<int32_t>(bit);
                } else {
                    const int ma1 = _mm_movemask_ps(_mm_castsi128_ps(ca1));
                    if (ma1 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(ma1));
                        out_idx_a = i + 4 + static_cast<int32_t>(bit);
                    }
                }
            }
            if (out_idx_b < 0) {
                const int mb0 = _mm_movemask_ps(_mm_castsi128_ps(cb0));
                if (mb0 != 0) {
                    unsigned long bit = 0;
                    _BitScanForward(&bit, static_cast<unsigned long>(mb0));
                    out_idx_b = i + static_cast<int32_t>(bit);
                } else {
                    const int mb1 = _mm_movemask_ps(_mm_castsi128_ps(cb1));
                    if (mb1 != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(mb1));
                        out_idx_b = i + 4 + static_cast<int32_t>(bit);
                    }
                }
            }
            if (out_idx_a >= 0 && out_idx_b >= 0) return;
        }
    }
    for (; i + 4 <= count; i += 4) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
        if (out_idx_a < 0) {
            const int ma = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, va)));
            if (ma != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(ma));
                out_idx_a = i + static_cast<int32_t>(bit);
            }
        }
        if (out_idx_b < 0) {
            const int mb = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, vb)));
            if (mb != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(mb));
                out_idx_b = i + static_cast<int32_t>(bit);
            }
        }
        if (out_idx_a >= 0 && out_idx_b >= 0) return;
    }
    for (; i < count; ++i) {
        if (out_idx_a < 0 && keys[i] == key_a) out_idx_a = i;
        if (out_idx_b < 0 && keys[i] == key_b) out_idx_b = i;
    }
}

int64_t ModifierGetValueSimd(const int32_t* keys,
                             int32_t count,
                             const int64_t* values_pair,
                             const uint8_t* mod_def_db,
                             int32_t mod_id) noexcept {
    const int32_t idx = FindInt32KeySimd(keys, count, mod_id);
    if (idx < 0) return 0LL;

    int64_t val = values_pair[static_cast<size_t>(idx) * 2u];
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(
        mod_def_db + static_cast<int64_t>(mod_id) * 0xB0LL + 0xA8LL);
    if ((flags >> 5u) & 1u) {
        if (val < 0LL) return 0LL;
        if (val > 100000LL) return 100000LL;
    }
    return val;
}

int32_t EconMod1e5CalcSimd(int32_t base_int,
                           const int32_t* keys,
                           int32_t count,
                           const int64_t* values_pair,
                           int64_t min_clamp_val,
                           uint32_t flags_a,
                           uint32_t flags_b,
                           int32_t mod_id_a,
                           int32_t mod_id_b) noexcept {
    int32_t idx_a = -1;
    int32_t idx_b = -1;
    if (count > 0 && keys && values_pair) {
        FindDualInt32KeySimd(keys, count, mod_id_a, mod_id_b, idx_a, idx_b);
    }

    int64_t val_a = 0LL;
    if (idx_a >= 0) {
        val_a = values_pair[static_cast<size_t>(idx_a) * 2u];
        if ((flags_a >> 5u) & 1u) {
            if (val_a < 0LL) val_a = 0LL;
            else if (val_a > 100000LL) val_a = 100000LL;
        }
    }

    const int64_t r8_in = static_cast<int64_t>(base_int) * 100000LL;
    int64_t r11 = val_a + 100000LL;
    if (min_clamp_val > r11) r11 = min_clamp_val;

    // Exact overflow-guarded fixed-point multiply `(r8_in * r11) / 100000`
    constexpr uint64_t kHalfBias  = 0x00000000B504F333ULL;
    constexpr uint64_t kRangeMax  = 0x000000016A09E666ULL;
    int64_t prod = 0LL;
    if ((static_cast<uint64_t>(r8_in) + kHalfBias) <= kRangeMax &&
        (static_cast<uint64_t>(r11)   + kHalfBias) <= kRangeMax) {
        prod = Div100000Trunc(r11 * r8_in);
    } else {
        int64_t hi = (r11 < r8_in) ? r8_in : r11;
        int64_t lo = (r11 > r8_in) ? r8_in : r11;
        const int64_t q = Div100000Trunc(hi);
        const int64_t rem = hi - q * 100000LL;
        prod = q * lo + Div100000Trunc(rem * lo);
    }

    int64_t val_b = 0LL;
    if (idx_b >= 0) {
        val_b = values_pair[static_cast<size_t>(idx_b) * 2u];
        if ((flags_b >> 5u) & 1u) {
            if (val_b < 0LL) val_b = 0LL;
            else if (val_b > 100000LL) val_b = 100000LL;
        }
    }

    const int64_t sum = prod + val_b;
    int64_t q = Div100000Trunc(sum);
    if (sum - q * 100000LL != 0LL && sum < 0LL) {
        --q; // exact match to `shr r8, 0x3f; sub rdx, r8` (floor toward -inf!)
    }
    return static_cast<int32_t>(q);
}

int32_t EconMod1e5CalcScalarRef(int32_t base_int,
                                const int32_t* keys,
                                int32_t count,
                                const int64_t* values_pair,
                                int64_t min_clamp_val,
                                uint32_t flags_a,
                                uint32_t flags_b,
                                int32_t mod_id_a,
                                int32_t mod_id_b) noexcept {
    int64_t val_a = 0LL;
    for (int32_t i = 0; i < count; ++i) {
        if (keys[i] == mod_id_a) {
            val_a = values_pair[static_cast<size_t>(i) * 2u];
            if ((flags_a >> 5u) & 1u) {
                if (val_a < 0LL) val_a = 0LL;
                else if (val_a > 100000LL) val_a = 100000LL;
            }
            break;
        }
    }
    const int64_t r8_in = static_cast<int64_t>(base_int) * 100000LL;
    int64_t r11 = val_a + 100000LL;
    if (min_clamp_val > r11) r11 = min_clamp_val;

    constexpr uint64_t kHalfBias = 0x00000000B504F333ULL;
    constexpr uint64_t kRangeMax = 0x000000016A09E666ULL;
    int64_t prod = 0LL;
    if ((static_cast<uint64_t>(r8_in) + kHalfBias) <= kRangeMax &&
        (static_cast<uint64_t>(r11)   + kHalfBias) <= kRangeMax) {
        prod = (r11 * r8_in) / 100000LL;
    } else {
        int64_t hi = (r11 < r8_in) ? r8_in : r11;
        int64_t lo = (r11 > r8_in) ? r8_in : r11;
        const int64_t q = hi / 100000LL;
        const int64_t rem = hi - q * 100000LL;
        prod = q * lo + (rem * lo) / 100000LL;
    }

    int64_t val_b = 0LL;
    for (int32_t i = 0; i < count; ++i) {
        if (keys[i] == mod_id_b) {
            val_b = values_pair[static_cast<size_t>(i) * 2u];
            if ((flags_b >> 5u) & 1u) {
                if (val_b < 0LL) val_b = 0LL;
                else if (val_b > 100000LL) val_b = 100000LL;
            }
            break;
        }
    }
    const int64_t sum = prod + val_b;
    int64_t q = sum / 100000LL;
    if (sum - q * 100000LL != 0LL && sum < 0LL) --q;
    return static_cast<int32_t>(q);
}

const uint8_t* RobinHood192FindFast(const uint8_t* buckets,
                                    int32_t mask,
                                    uint8_t max_dist,
                                    uint32_t key) noexcept {
    if (!buckets) return nullptr;
    const int64_t end_idx = static_cast<int64_t>(static_cast<int32_t>(max_dist) + 1 + mask);
    if (mask <= 0) {
        return buckets + end_idx * 0xC0LL;
    }

    // Exact 4-byte FNV-1a (little-endian bytes of uint32_t key)
    uint32_t h = (0x811C9DC5u ^ (key & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 8u)  & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 16u) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 24u) & 0xFFu)) * 0x01000193u;

    const int64_t slot_idx = static_cast<int64_t>(static_cast<int32_t>(h)) & static_cast<int64_t>(mask);
    const uint8_t* cur = buckets + slot_idx * 0xC0LL;
    _mm_prefetch(reinterpret_cast<const char*>(cur + 0xC0), _MM_HINT_T0);

    uint8_t psl = 1u;
    while (cur[4] != 0xFFu && static_cast<int8_t>(cur[4]) >= static_cast<int8_t>(psl)) {
        if (*reinterpret_cast<const uint32_t*>(cur + 8u) == key) {
            return cur;
        }
        cur += 0xC0u;
        ++psl;
        if (psl >= 0x7Fu) break;
    }

    return buckets + end_idx * 0xC0LL;
}

bool TryDecodeConstMaskLeaf(const uint8_t* code, size_t max_len, uint64_t& out_mask) noexcept {
    if (!code || max_len < 3u) return false;
    // Pattern 1: `xor eax, eax; ret` (33 C0 C3 or 31 C0 C3)
    if ((code[0] == 0x33u || code[0] == 0x31u) && code[1] == 0xC0u && code[2] == 0xC3u) {
        out_mask = 0ULL;
        return true;
    }
    // Pattern 2: `mov eax, imm32; ret` (B8 <imm32> C3)
    if (max_len >= 6u && code[0] == 0xB8u && code[5] == 0xC3u) {
        uint32_t v = 0u;
        std::memcpy(&v, code + 1u, 4u);
        out_mask = static_cast<uint64_t>(v);
        return true;
    }
    // Pattern 3: `mov rax, imm64; ret` (48 B8 <imm64> C3)
    if (max_len >= 11u && code[0] == 0x48u && code[1] == 0xB8u && code[10] == 0xC3u) {
        uint64_t v = 0ULL;
        std::memcpy(&v, code + 2u, 8u);
        out_mask = v;
        return true;
    }
    // Pattern 4: `mov rax, signext imm32; ret` (48 C7 C0 <imm32> C3)
    if (max_len >= 8u && code[0] == 0x48u && code[1] == 0xC7u && code[2] == 0xC0u && code[7] == 0xC3u) {
        int32_t v = 0;
        std::memcpy(&v, code + 3u, 4u);
        out_mask = static_cast<uint64_t>(static_cast<int64_t>(v));
        return true;
    }
    // Pattern 5: `or rax, -1; ret` (48 83 C8 FF C3)
    if (max_len >= 5u && code[0] == 0x48u && code[1] == 0x83u && code[2] == 0xC8u && code[3] == 0xFFu && code[4] == 0xC3u) {
        out_mask = ~0ULL;
        return true;
    }
    return false;
}

bool InitSimAccel(uintptr_t host_base, const SimAccelConfig& cfg) {
    g_sim_host_base = host_base;
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;
    if (s.rva_mod_def_db_ptr)         g_mod_def_db_slot         = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_mod_def_db_ptr);
    if (s.rva_mod_def_db_cnt)         g_mod_def_cnt_slot        = reinterpret_cast<const int32_t*>(host_base + s.rva_mod_def_db_cnt);
    if (s.rva_script_profiler_flag)   g_script_prof_slot        = reinterpret_cast<const uint8_t*>(host_base + s.rva_script_profiler_flag);
    if (s.rva_static_mod_db_ptr)      g_static_mod_db_slot      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_static_mod_db_ptr);
    if (s.rva_static_mod_invalid_ptr) g_static_mod_invalid_slot = reinterpret_cast<uint8_t* const*>(host_base + s.rva_static_mod_invalid_ptr);
    if (s.rva_galactic_obj_db)        g_galactic_obj_db_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_galactic_obj_db);
    if (s.rva_invalid_galactic_obj)   g_invalid_galactic_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_invalid_galactic_obj);
    if (s.rva_loc_string_pool)        g_loc_string_pool_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_loc_string_pool);
    if (s.off_task_impl)              g_parfor_off_task_impl    = s.off_task_impl;
    if (s.off_task_state)             g_parfor_off_task_state   = s.off_task_state;
    g_parfor_has_waitpkg = eng::waitpkg::HasWaitpkg();
    g_sim_has_avx2       = eng::cpu::HasFullAvx2();
    {
        LARGE_INTEGER freq{}, q0{}, q1{};
        if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
            QueryPerformanceCounter(&q0);
            const uint64_t t0 = __rdtsc();
            const int64_t tgt = q0.QuadPart + (freq.QuadPart / 1000LL);
            do { _mm_pause(); QueryPerformanceCounter(&q1); } while (q1.QuadPart < tgt);
            const uint64_t t1 = __rdtsc();
            const double us = static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000000.0 / static_cast<double>(freq.QuadPart);
            if (us > 10.0 && t1 > t0) {
                const uint64_t pu = static_cast<uint64_t>(static_cast<double>(t1 - t0) / us);
                g_parfor_tsc_per_us = std::clamp<uint64_t>(pu, 1000ULL, 10000ULL);
                g_hl_cache_ttl_tsc  = g_parfor_tsc_per_us * 50000ULL; // 50 ms
            }
        }
    }

    if (s.econ_mod_id_a)   g_econ_mod_id_a   = s.econ_mod_id_a;
    if (s.econ_mod_id_b)   g_econ_mod_id_b   = s.econ_mod_id_b;
    if (s.off_econ_min_val) g_off_econ_min   = s.off_econ_min_val;
    if (s.off_econ_flag_a) g_off_econ_flag_a = s.off_econ_flag_a;
    if (s.off_econ_flag_b) g_off_econ_flag_b = s.off_econ_flag_b;
    if (s.moddef_skip_tok_a) g_moddef_skip_a = s.moddef_skip_tok_a;
    if (s.moddef_skip_tok_b) g_moddef_skip_b = s.moddef_skip_tok_b;
    if (s.econ_twin_mod_id)  g_econ_twin_mod_id = s.econ_twin_mod_id;
    if (s.add_econ_invalid_id) g_econ_cat_inv_id = s.add_econ_invalid_id;
    if (s.rva_econ_trig_miss_tgt) {
        uint8_t mb[7]{};
        if (perf_hook::SafeReadBytes(host_base + s.rva_econ_trig_miss_tgt, mb, sizeof(mb)) &&
            mb[0] == 0x41u && mb[1] == 0xC7u && mb[2] == 0x07u) {
            uint32_t inv_id = 0u;
            std::memcpy(&inv_id, mb + 3u, 4u);
            if (inv_id != 0u) g_econ_cat_inv_id = inv_id;
        }
    }
    if (s.rva_cstring_append) g_fn_cstring_append = reinterpret_cast<FnCStringAppend>(host_base + s.rva_cstring_append);

    bool any_ok = false;

    // 1. Dead-store QPC bypass: replace verified 6B `FF 15 <disp32>` with `mov eax, 1; nop` (returns BOOL TRUE)
    if (cfg.qpc_dead_store_bypass && s.dead_qpc_count > 0u) {
        static constexpr uint8_t kMovEax1Nop[6] = {0xB8u, 0x01u, 0x00u, 0x00u, 0x00u, 0x90u};
        uint32_t patched = 0u;
        for (uint32_t i = 0u; i < s.dead_qpc_count; ++i) {
            const uint32_t rva = s.dead_qpc_sites[i].call_rva;
            if (!rva) continue;
            const auto* code = reinterpret_cast<const uint8_t*>(host_base + rva);
            if (code[0] != 0xFFu || code[1] != 0x15u) continue;
            if (eng::patch::InstallCodeBytesPatch("STELLARIS_DeadQpc",
                                                  host_base + rva,
                                                  code,
                                                  kMovEax1Nop,
                                                  sizeof(kMovEax1Nop))) {
                ++patched;
            }
        }
        g_qpc_sites_patched = patched;
        if (patched > 0u) any_ok = true;
    }

    // 2. CModifier::GetValue (0x02D3F00) + CEconomicCategory::TryGetTriggeredModifier (0x0464440)
    if (cfg.modifier_getvalue_simd && s.rva_modifier_get_value && s.near_modifier_get_value >= 5u && g_mod_def_db_slot) {
        const uintptr_t addr = host_base + s.rva_modifier_get_value;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_ModGetValue",
                                          addr, s.near_modifier_get_value, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourModGetValue), &orig)) {
            g_orig_mod_get_value  = reinterpret_cast<FnModGetValue>(orig);
            g_mod_getvalue_hooked = true;
            any_ok = true;
        }
        if (s.rva_econ_cat_trig_mod_fn && s.near_econ_cat_trig_mod_fn >= 5u) {
            const uintptr_t ec_addr = host_base + s.rva_econ_cat_trig_mod_fn;
            const size_t ec_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(ec_addr), 24u, 14u);
            void* ec_orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_EconCatTrigMod",
                                              ec_addr, s.near_econ_cat_trig_mod_fn, ec_abs ? ec_abs : 14u,
                                              reinterpret_cast<void*>(&DetourEconCatTrigMod), &ec_orig)) {
                g_orig_econ_cat_trig_mod = reinterpret_cast<FnEconCatTrigMod>(ec_orig);
                any_ok = true;
            }
        }
    }

    // 3. 1e5 Fixed-Point Economic Modifier Calc Single-Pass Dual-Key SSE2
    if (cfg.econ_mod_1e5_simd && s.rva_econ_mod_1e5 && s.near_econ_mod_1e5 >= 5u &&
        g_mod_def_db_slot && s.off_econ_min_val && s.off_econ_flag_a && s.off_econ_flag_b) {
        const uintptr_t addr = host_base + s.rva_econ_mod_1e5;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_EconMod1e5",
                                          addr, s.near_econ_mod_1e5, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourEconMod1e5), &orig)) {
            g_orig_econ_mod_1e5 = reinterpret_cast<FnEconMod1e5>(orig);
            g_econ_1e5_hooked   = true;
            any_ok = true;
        }
    }

    // 4. pdxmodifier.inl O(1) ModDefDB Hit+Miss Hash Index (mid-function W^X stub; prologue fallback)
    if (cfg.moddef_lookup_index && g_mod_def_db_slot && g_mod_def_cnt_slot) {
        if (s.rva_moddef_scan_site && s.rva_moddef_found_tgt && s.rva_moddef_miss_tgt &&
            InstallModReadMemberStub(host_base + s.rva_moddef_scan_site,
                                     host_base + s.rva_moddef_found_tgt,
                                     host_base + s.rva_moddef_miss_tgt)) {
            g_moddef_index_hooked = true;
            any_ok = true;
        } else if (s.rva_moddef_read_member && s.near_moddef_read_member >= 5u) {
            const uintptr_t addr = host_base + s.rva_moddef_read_member;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_ModReadMember",
                                              addr, s.near_moddef_read_member, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourModReadMember), &orig)) {
                g_orig_mod_read_member = reinterpret_cast<FnModReadMember>(orig);
                g_moddef_index_hooked  = true;
                any_ok = true;
            }
        }
    }

    // 5. RobinHood192::Find Unrolled FNV-1a + Prefetch
    if (cfg.robin_hood_192_accel && s.rva_robin_hood_192_find && s.near_robin_hood_192_find >= 5u) {
        const uintptr_t addr = host_base + s.rva_robin_hood_192_find;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_RobinHood192",
                                          addr, s.near_robin_hood_192_find, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourRh192Find), &orig)) {
            g_orig_rh192_find = reinterpret_cast<FnRh192Find>(orig);
            g_rh192_hooked    = true;
            any_ok = true;
        }
    }

    // 6. /GR- Trigger Cluster Devirtualized Direct-Dispatch
    if (cfg.trigger_jit_accel && g_script_prof_slot &&
        s.rva_trigger_eval_profiled && s.near_trigger_eval_profiled >= 5u &&
        s.rva_trigger_check_scope) {
        g_addr_trig_eval_prof      = host_base + s.rva_trigger_eval_profiled;
        g_addr_trig_check_scp      = host_base + s.rva_trigger_check_scope;
        g_addr_event_scope_isvalid = s.rva_event_scope_isvalid_fn ? (host_base + s.rva_event_scope_isvalid_fn) : 0u;
        if (s.rva_and_trigger_eval)      g_addr_and_trig_eval     = host_base + s.rva_and_trigger_eval;
        if (s.rva_or_trigger_eval)       g_addr_or_trig_eval      = host_base + s.rva_or_trigger_eval;
        if (s.rva_nor_trigger_eval)      g_addr_nor_trig_eval     = host_base + s.rva_nor_trigger_eval;
        if (s.rva_scripted_trigger_eval) g_addr_scripted_trig     = host_base + s.rva_scripted_trigger_eval;
        if (s.rva_scope_change_eval_fn)  g_addr_scope_change_eval = host_base + s.rva_scope_change_eval_fn;

        // Pre-allocate 65536x4 (262,144-slot) VirtualAlloc-backed trigger JIT L2 cache
        EnsureTrigJitCacheAllocated();

        // Decode CIsCountryTypeTrigger::Evaluate + CEventScope::GetCountry + CountryPool/NullCountry
        g_trig_jit_env        = {};
        g_pclass_jit_env      = {};
        g_addr_is_ai_trig     = 0u;
        g_addr_has_tech_trig  = 0u;
        g_addr_if_trig_eval   = 0u;
        g_addr_has_flag_base_eval = 0u;
        if (s.rva_is_country_type_trig_fn) {
            const uintptr_t is_ct_va = host_base + s.rva_is_country_type_trig_fn;
            uint8_t ct_bytes[0x24u]{};
            const bool ct_read = perf_hook::SafeReadBytes(is_ct_va, ct_bytes, sizeof(ct_bytes));
            uint32_t ct_off = 0u;
            if (ct_read) std::memcpy(&ct_off, ct_bytes + 0x16u, 4u);
            if (ct_read &&
                ct_bytes[0x0Au] == 0xE8u &&
                ct_bytes[0x0Fu] == 0x49u && ct_bytes[0x10u] == 0x8Bu && ct_bytes[0x11u] == 0x48u && ct_bytes[0x12u] == 0x78u &&
                ct_bytes[0x13u] == 0x48u && ct_bytes[0x14u] == 0x39u && ct_bytes[0x15u] == 0x88u &&
                ct_off == 0x2EE8u + g_country_hi_delta &&
                ct_bytes[0x1Au] == 0x0Fu && ct_bytes[0x1Bu] == 0x94u && ct_bytes[0x1Cu] == 0xC0u) {
                int32_t call_rel = 0;
                std::memcpy(&call_rel, ct_bytes + 0x0Bu, 4u);
                const uintptr_t get_ctry_va = is_ct_va + 0x0Fu + static_cast<intptr_t>(call_rel);
                uint8_t gc_bytes[0x70u]{};
                if (perf_hook::SafeReadBytes(get_ctry_va, gc_bytes, sizeof(gc_bytes)) &&
                    gc_bytes[0x00u] == 0x48u && gc_bytes[0x01u] == 0x8Bu && gc_bytes[0x02u] == 0x51u && gc_bytes[0x03u] == 0x1Cu &&
                    gc_bytes[0x09u] == 0x48u && gc_bytes[0x0Au] == 0x83u && gc_bytes[0x0Bu] == 0x79u && gc_bytes[0x0Cu] == 0x08u && gc_bytes[0x0Du] == 0x04u &&
                    gc_bytes[0x0Eu] == 0x48u && gc_bytes[0x0Fu] == 0x8Bu && gc_bytes[0x10u] == 0x05u &&
                    gc_bytes[0x32u] == 0x48u && gc_bytes[0x33u] == 0x8Bu && gc_bytes[0x34u] == 0x05u &&
                    gc_bytes[0x4Du] == 0x3Bu && gc_bytes[0x4Eu] == 0x48u && gc_bytes[0x4Fu] == 0x20u &&
                    gc_bytes[0x52u] == 0x48u && gc_bytes[0x53u] == 0x8Bu && gc_bytes[0x54u] == 0x40u && gc_bytes[0x55u] == 0x18u &&
                    gc_bytes[0x63u] == 0x39u && gc_bytes[0x64u] == 0x50u && gc_bytes[0x65u] == 0x20u) {
                    int32_t null_disp = 0;
                    int32_t pool_disp = 0;
                    std::memcpy(&null_disp, gc_bytes + 0x11u, 4u);
                    std::memcpy(&pool_disp, gc_bytes + 0x35u, 4u);
                    const uintptr_t null_slot_va = get_ctry_va + 0x15u + static_cast<intptr_t>(null_disp);
                    const uintptr_t pool_slot_va = get_ctry_va + 0x39u + static_cast<intptr_t>(pool_disp);
                    const bool sigs_ok =
                        (!s.rva_country_pool_ptr || pool_slot_va == host_base + s.rva_country_pool_ptr) &&
                        (!s.rva_null_country_ptr || null_slot_va == host_base + s.rva_null_country_ptr);
                    if (sigs_ok) {
                        g_trig_jit_env.is_country_type_v3_va = is_ct_va;
                        g_trig_jit_env.get_country_fn_va     = get_ctry_va;
                        g_trig_jit_env.country_pool_slot_va  = pool_slot_va;
                        g_trig_jit_env.null_country_slot_va  = null_slot_va;
                        g_trig_jit_env.country_type_off      = ct_off;
                    }
                }
            }
        }
        // Verify CIsAiTrigger::v[3] (0x1B69960) exact machine logic before enabling inline JIT
        if (s.rva_is_ai_trig_fn && g_trig_jit_env.get_country_fn_va != 0u) {
            const uintptr_t va = host_base + s.rva_is_ai_trig_fn;
            uint8_t b[0x2Cu]{};
            const bool ai_read = perf_hook::SafeReadBytes(va, b, sizeof(b));
            uint32_t ai_off = 0u;
            if (ai_read) std::memcpy(&ai_off, b + 0x11u, 4u);
            if (ai_read &&
                b[0x0Au] == 0xE8u &&
                b[0x0Fu] == 0x8Bu && b[0x10u] == 0x90u && ai_off == 0x2EF0u + g_country_hi_delta &&
                b[0x15u] == 0xC1u && b[0x16u] == 0xEAu && b[0x17u] == 0x0Bu &&
                b[0x18u] == 0x80u && b[0x19u] == 0xE2u && b[0x1Au] == 0x01u &&
                b[0x1Bu] == 0x41u && b[0x1Cu] == 0x3Au && b[0x1Du] == 0x90u && b[0x1Eu] == 0x20u && b[0x1Fu] == 0x02u && b[0x20u] == 0x00u && b[0x21u] == 0x00u &&
                b[0x22u] == 0x0Fu && b[0x23u] == 0x94u && b[0x24u] == 0xC0u) {
                int32_t rel = 0;
                std::memcpy(&rel, b + 0x0Bu, 4u);
                if (va + 0x0Fu + static_cast<intptr_t>(rel) == g_trig_jit_env.get_country_fn_va) {
                    g_addr_is_ai_trig = va;
                }
            }
        }
        // Verify CHasTechnologyTrigger::v[3] (0x1B06480) exact machine logic before enabling inline JIT
        if (s.rva_has_tech_trig_fn && g_trig_jit_env.get_country_fn_va != 0u) {
            const uintptr_t va = host_base + s.rva_has_tech_trig_fn;
            uint8_t b[0x60u]{};
            if (perf_hook::SafeReadBytes(va, b, sizeof(b)) &&
                b[0x0Au] == 0xE8u &&
                b[0x0Fu] == 0x45u && b[0x10u] == 0x8Bu && b[0x11u] == 0x91u && b[0x12u] == 0x28u && b[0x13u] == 0x02u &&
                b[0x19u] == 0x8Bu && b[0x1Au] == 0x80u && b[0x1Bu] == 0xE4u && b[0x1Cu] == 0x1Au &&
                b[0x23u] == 0x49u && b[0x24u] == 0x8Bu && b[0x25u] == 0x89u && b[0x26u] == 0x30u && b[0x27u] == 0x02u &&
                b[0x2Au] == 0x48u && b[0x2Bu] == 0x63u && b[0x2Cu] == 0x51u && b[0x2Du] == 0x08u &&
                b[0x36u] == 0x49u && b[0x37u] == 0x8Bu && b[0x38u] == 0x80u && b[0x39u] == 0xD8u && b[0x3Au] == 0x1Au &&
                b[0x45u] == 0x49u && b[0x46u] == 0x8Bu && b[0x47u] == 0x80u && b[0x48u] == 0xC0u && b[0x49u] == 0x1Au &&
                b[0x50u] == 0x44u && b[0x51u] == 0x39u && b[0x52u] == 0x54u && b[0x53u] == 0xC8u && b[0x54u] == 0x08u &&
                b[0x55u] == 0x0Fu && b[0x56u] == 0x9Du && b[0x57u] == 0xC0u) {
                int32_t rel = 0;
                std::memcpy(&rel, b + 0x0Bu, 4u);
                if (va + 0x0Fu + static_cast<intptr_t>(rel) == g_trig_jit_env.get_country_fn_va) {
                    g_addr_has_tech_trig = va;
                }
            }
        }
        // Verify CIfTrigger::v[3] (0x1B45590) exact machine logic before enabling fast eval & JIT
        if (s.rva_if_trig_fn && g_addr_and_trig_eval != 0u) {
            const uintptr_t va = host_base + s.rva_if_trig_fn;
            uint8_t b[0x64u]{};
            if (perf_hook::SafeReadBytes(va, b, sizeof(b)) &&
                b[0x10u] == 0x48u && b[0x11u] == 0x81u && b[0x12u] == 0xC1u && b[0x13u] == 0xC0u && b[0x14u] == 0x00u &&
                b[0x1Au] == 0xFFu && b[0x1Bu] == 0x50u && b[0x1Cu] == 0x10u &&
                b[0x21u] == 0x48u && b[0x22u] == 0x8Bu && b[0x23u] == 0x8Bu && b[0x24u] == 0x80u && b[0x25u] == 0x01u &&
                b[0x41u] == 0xB0u && b[0x42u] == 0x01u &&
                b[0x5Eu] == 0xE9u) {
                int32_t rel = 0;
                std::memcpy(&rel, b + 0x5Fu, 4u);
                if (va + 0x63u + static_cast<intptr_t>(rel) == g_addr_and_trig_eval) {
                    g_addr_if_trig_eval = va;
                }
            }
        }
        // Verify CHasFlagBaseTrigger::v[3] (0x1B08450) exact offsets for static flag JIT inlining
        if (s.rva_has_flag_base_eval) {
            const uintptr_t va = host_base + s.rva_has_flag_base_eval;
            uint8_t b[0x68u]{};
            if (perf_hook::SafeReadBytes(va, b, sizeof(b)) &&
                b[0x06u] == 0x48u && b[0x07u] == 0x83u && b[0x08u] == 0xB9u && b[0x09u] == 0x48u && b[0x0Au] == 0x02u && b[0x0Du] == 0x00u &&
                b[0x4Du] == 0x0Fu && b[0x4Eu] == 0xB7u && b[0x4Fu] == 0x99u && b[0x50u] == 0x20u && b[0x51u] == 0x02u &&
                b[0x5Du] == 0xFFu && b[0x5Eu] == 0x90u && b[0x5Fu] == 0xF8u && b[0x60u] == 0x00u) {
                g_addr_has_flag_base_eval = va;
            }
        }
        // Verify CIsPlanetClassTrigger::v[3] (0x1B0AA60) + CEventScope::GetPlanet (0x0B04F50) for static JIT inlining
        if (s.rva_is_planet_class_trig_fn) {
            DecodePlanetClassJitEnv(host_base + s.rva_is_planet_class_trig_fn, g_pclass_jit_env);
        }

        uint32_t th = 0u;
        {
            const uintptr_t addr = g_addr_trig_eval_prof;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_TrigEvalProfiled",
                                              addr, s.near_trigger_eval_profiled, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourTrigEvalProfiled), &orig)) {
                g_orig_trig_eval_prof = reinterpret_cast<FnTrigEval>(orig);
                ++th;
            }
        }
        if (th > 0u && s.rva_and_trigger_eval && s.near_and_trigger_eval >= 5u) {
            const uintptr_t addr = g_addr_and_trig_eval;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_CAndTrigger",
                                              addr, s.near_and_trigger_eval, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourAndTrigEval), &orig)) {
                g_orig_and_trig_eval = reinterpret_cast<FnTrigEval>(orig);
                ++th;
            }
        }
        if (th > 0u && s.rva_or_trigger_eval && s.near_or_trigger_eval >= 5u) {
            const uintptr_t addr = g_addr_or_trig_eval;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_COrTrigger",
                                              addr, s.near_or_trigger_eval, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourOrTrigEval), &orig)) {
                g_orig_or_trig_eval = reinterpret_cast<FnTrigEval>(orig);
                ++th;
            }
        }
        if (th > 0u && s.rva_nor_trigger_eval && s.near_nor_trigger_eval >= 5u) {
            const uintptr_t addr = g_addr_nor_trig_eval;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_CNorTrigger",
                                              addr, s.near_nor_trigger_eval, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourNorTrigEval), &orig)) {
                g_orig_nor_trig_eval = reinterpret_cast<FnTrigEval>(orig);
                ++th;
            }
        }
        g_trigger_hooks_cnt = th;
        if (th > 0u) any_ok = true;
    }

    // 7. RegisterModifierDefinition O(N^2) -> O(1) incremental hash map (0x0403370)
    if (cfg.register_moddef_index && g_mod_def_db_slot && g_mod_def_cnt_slot &&
        s.rva_reg_mod_scan_site && s.rva_reg_mod_found_tgt && s.rva_reg_mod_miss_tgt) {
        if (InstallRegisterModDefStub(host_base + s.rva_reg_mod_scan_site,
                                      host_base + s.rva_reg_mod_found_tgt,
                                      host_base + s.rva_reg_mod_miss_tgt)) {
            g_reg_moddef_patched = true;
            any_ok = true;
        }
    }

    // 8. Twin 1e5 Economic Modifier SSE2 key scan (0x072E280)
    if (cfg.econ_mod_twin_simd && s.econ_twin_mod_id &&
        s.rva_econ_twin_scan_site && s.rva_econ_twin_found_tgt && s.rva_econ_twin_miss_tgt) {
        if (InstallEconTwinStub(host_base + s.rva_econ_twin_scan_site,
                                host_base + s.rva_econ_twin_found_tgt,
                                host_base + s.rva_econ_twin_miss_tgt)) {
            g_econ_twin_patched = true;
            any_ok = true;
        }
    }

    // 9. Zero-skip atomic reduce (eliminates cross-core MESI RFO storms on zero deltas)
    if (cfg.atomic_zero_skip) {
        uint32_t ac = 0u;
        if (s.rva_atomic_xadd_site_a &&
            InstallAtomicXaddZeroSkipStub("STELLARIS_AtomicXaddA_ZeroSkip", host_base + s.rva_atomic_xadd_site_a)) {
            ++ac;
        }
        if (s.rva_atomic_xadd_site_b &&
            InstallAtomicXaddZeroSkipStub("STELLARIS_AtomicXaddB_ZeroSkip", host_base + s.rva_atomic_xadd_site_b)) {
            ++ac;
        }
        if (s.rva_atomic_xchg_site &&
            InstallAtomicXchgZeroSkipStub(host_base + s.rva_atomic_xchg_site)) {
            ++ac;
        }
        g_atomic_zero_skip_cnt = ac;
        if (ac > 0u) any_ok = true;
    }

    // 10. CLog::Write O(N^2) -> O(N) single-pass '\n' -> "\r\n" expansion (0x1CFA690)
    if (cfg.clog_fast_newline && g_fn_cstring_append &&
        s.rva_clog_nl_loop_site && s.rva_clog_nl_done_tgt) {
        if (InstallCLogFastNewlineStub(host_base + s.rva_clog_nl_loop_site,
                                       host_base + s.rva_clog_nl_done_tgt)) {
            g_clog_fast_nl_patched = true;
            any_ok = true;
        }
    }

    // 11. J-ZMC CModifier write-path invalidation hooks (KeysPushBack / AddSingle / AddScaled)
    if (cfg.jzmc_modifier_shadow && s.rva_cmod_keys_push && s.near_cmod_keys_push >= 5u) {
        uint32_t mh = 0u;
        {
            const uintptr_t addr = host_base + s.rva_cmod_keys_push;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_JZMC_KeysPush",
                                              addr, s.near_cmod_keys_push, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourCModKeysPush), &orig)) {
                g_orig_cmod_keys_push = reinterpret_cast<FnCModKeysPush>(orig);
                ++mh;
            }
        }
        if (s.rva_cmod_add_single && s.near_cmod_add_single >= 5u) {
            const uintptr_t addr = host_base + s.rva_cmod_add_single;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_JZMC_AddSingle",
                                              addr, s.near_cmod_add_single, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourCModAddSingle), &orig)) {
                g_orig_cmod_add_single = reinterpret_cast<FnCModAddSingle>(orig);
                ++mh;
            }
        }
        if (s.rva_cmod_add_scaled && s.near_cmod_add_scaled >= 5u) {
            const uintptr_t addr = host_base + s.rva_cmod_add_scaled;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_JZMC_AddScaled",
                                              addr, s.near_cmod_add_scaled, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourCModAddScaled), &orig)) {
                g_orig_cmod_add_scaled = reinterpret_cast<FnCModAddScaled>(orig);
                ++mh;
            }
        }
        g_jzmc_mutators_hooked = mh;
        if (mh > 0u) {
            g_jzmc_enabled = true;
            any_ok = true;
        }
    }

    // 12. S-FOLD v2 on CMeanTimeToHappen::EvaluateModifierNode (0x03D6CF0) & Evaluate (0x003D7FC0)
    if (cfg.mtth_sfold_accel && g_script_prof_slot &&
        s.rva_mtth_eval && s.near_mtth_eval >= 5u &&
        s.rva_mtth_eval_sv && s.rva_mtth_apply_op) {
        g_addr_mtth_eval   = host_base + s.rva_mtth_eval;
        g_fn_mtth_eval_sv  = reinterpret_cast<FnMtthEvalSv>(host_base + s.rva_mtth_eval_sv);
        g_fn_mtth_apply_op = reinterpret_cast<FnMtthApplyOp>(host_base + s.rva_mtth_apply_op);
        const uintptr_t addr = g_addr_mtth_eval;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_MTTH_SFold",
                                          addr, s.near_mtth_eval, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourMtthEval), &orig)) {
            g_orig_mtth_eval    = reinterpret_cast<FnMtthEval>(orig);
            g_mtth_sfold_hooked = true;
            any_ok = true;
        }
        if (g_mtth_sfold_hooked && s.rva_mtth_eval_list && s.near_mtth_eval_list >= 5u) {
            const uintptr_t laddr = host_base + s.rva_mtth_eval_list;
            const size_t labs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(laddr), 24u, 14u);
            void* lorig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_MTTH_EvalList",
                                              laddr, s.near_mtth_eval_list, labs_len ? labs_len : 14u,
                                              reinterpret_cast<void*>(&DetourMtthEvalList), &lorig)) {
                g_orig_mtth_eval_list = reinterpret_cast<FnMtthEvalList>(lorig);
                g_mtth_list_hooked    = true;
            }
        }
    }

    // 13. CHasFlagBaseTrigger::Evaluate 8-wide unaligned SSE2 (0x1B08450)
    if (cfg.kswi_flag_sse2 && s.rva_has_flag_scan_site && s.rva_has_flag_done_tgt) {
        if (InstallHasFlagSse2Stub(host_base + s.rva_has_flag_scan_site,
                                   host_base + s.rva_has_flag_done_tgt)) {
            g_kswi_flag_patched = true;
            any_ok = true;
        }
    }

    // 14. reader.cpp Scripted-Variable O(1) Index (0x1D6BE50)
    if (cfg.reader_var_index &&
        s.rva_reader_var_scan_site && s.rva_reader_var_found_tgt && s.rva_reader_var_miss_tgt) {
        if (InstallReaderVarLookupStub(host_base + s.rva_reader_var_scan_site,
                                       host_base + s.rva_reader_var_found_tgt,
                                       host_base + s.rva_reader_var_miss_tgt)) {
            g_reader_var_patched = true;
            any_ok = true;
        }
    }

    // 15. Deferred-Ref Reverse-Scan Cleanup O(1) Key-Count Index (0x1D74400 + 0x1D749F0)
    if (cfg.deferred_ref_index &&
        s.rva_deferred_ref_remove && s.near_deferred_ref_remove >= 5u &&
        s.rva_deferred_ref_insert && s.near_deferred_ref_insert >= 5u) {
        const uintptr_t ins_addr = host_base + s.rva_deferred_ref_insert;
        const size_t ins_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(ins_addr), 24u, 14u);
        void* ins_orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_DefRef_Insert",
                                          ins_addr, s.near_deferred_ref_insert, ins_abs ? ins_abs : 14u,
                                          reinterpret_cast<void*>(&DetourDeferredRefInsert), &ins_orig)) {
            g_orig_deferred_insert = reinterpret_cast<FnDeferredInsert>(ins_orig);
            const uintptr_t rem_addr = host_base + s.rva_deferred_ref_remove;
            const size_t rem_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(rem_addr), 24u, 14u);
            void* rem_orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_DefRef_Remove",
                                              rem_addr, s.near_deferred_ref_remove, rem_abs ? rem_abs : 14u,
                                              reinterpret_cast<void*>(&DetourDeferredRefRemove), &rem_orig)) {
                g_orig_deferred_remove = reinterpret_cast<FnDeferredRemove>(rem_orig);
                g_deferred_ref_hooked  = true;
                any_ok = true;
            }
        }
    }

    // 16. Startup 100% O(N^2) -> O(1) Name & Token Indexes
    if (cfg.startup_name_indexes) {
        if (g_mod_def_db_slot && g_mod_def_cnt_slot && s.rva_find_mod_id_by_tok) {
            if (InstallFindModIdByTokStub(host_base + s.rva_find_mod_id_by_tok)) {
                g_mod_id_by_tok_hooked = true;
                any_ok = true;
            }
        }
        if (g_static_mod_invalid_slot) {
            uint32_t sh = 0u;
            if (s.rva_static_mod_find_by_name && s.near_static_mod_find_name >= 5u) {
                const uintptr_t addr = host_base + s.rva_static_mod_find_by_name;
                const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
                void* orig = nullptr;
                if (eng::patch::InstallInlineAuto("STELLARIS_StaticModFindByName",
                                                  addr, s.near_static_mod_find_name, abs_len ? abs_len : 14u,
                                                  reinterpret_cast<void*>(&DetourStaticModFindByName), &orig)) {
                    g_orig_static_mod_find = reinterpret_cast<FnStaticModFind>(orig);
                    ++sh;
                }
            }
            if (g_static_mod_db_slot && s.rva_static_mod_find_ref_a && s.near_static_mod_find_ref_a >= 5u) {
                const uintptr_t addr = host_base + s.rva_static_mod_find_ref_a;
                const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
                void* orig = nullptr;
                if (eng::patch::InstallInlineAuto("STELLARIS_StaticModFindRefA",
                                                  addr, s.near_static_mod_find_ref_a, abs_len ? abs_len : 14u,
                                                  reinterpret_cast<void*>(&DetourStaticModFindRefA), &orig)) {
                    g_orig_static_mod_ref_a = reinterpret_cast<FnStaticModFindRef>(orig);
                    ++sh;
                }
            }
            if (g_static_mod_db_slot && s.rva_static_mod_find_ref_b && s.near_static_mod_find_ref_b >= 5u) {
                const uintptr_t addr = host_base + s.rva_static_mod_find_ref_b;
                const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
                void* orig = nullptr;
                if (eng::patch::InstallInlineAuto("STELLARIS_StaticModFindRefB",
                                                  addr, s.near_static_mod_find_ref_b, abs_len ? abs_len : 14u,
                                                  reinterpret_cast<void*>(&DetourStaticModFindRefB), &orig)) {
                    g_orig_static_mod_ref_b = reinterpret_cast<FnStaticModFindRef>(orig);
                    ++sh;
                }
            }
            g_static_mod_hooks_cnt = sh;
            if (sh > 0u) any_ok = true;
        }
        if (s.rva_mod_contains_name && s.near_mod_contains_name >= 5u) {
            const uintptr_t addr = host_base + s.rva_mod_contains_name;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_ModContainsName",
                                              addr, s.near_mod_contains_name, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourModContainsName), &orig)) {
                g_orig_mod_contains_name = reinterpret_cast<FnModContainsName>(orig);
                g_mod_contains_hooked    = true;
                any_ok = true;
            }
        }
    }

    // 17. GlobalRegistry::Remove baseline-SSE2 pointer search + memmove (0x0043C010)
    if (cfg.ptr_array_remove_sse2 && s.rva_ptr_array_remove_site && s.rva_ptr_array_remove_done) {
        if (InstallPtrArrayRemoveStub(host_base + s.rva_ptr_array_remove_site,
                                      host_base + s.rva_ptr_array_remove_done)) {
            g_ptr_remove_patched = true;
            any_ok = true;
        }
    }

    // 18. All-Pairs Hyperlane A* -> Generation-Stamped Single-Source Dijkstra (0x00B4BDD0)
    // + Single-Claim Row ParFor (0x00B4D4E0) eliminating 7x duplicate per-row Dijkstra!
    if (cfg.hyperlane_sssp_accel && g_galactic_obj_db_slot && g_invalid_galactic_slot &&
        s.rva_hyperlane_astar && s.near_hyperlane_astar >= 5u) {
        const uintptr_t addr = host_base + s.rva_hyperlane_astar;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_Hyperlane_SSSP",
                                          addr, s.near_hyperlane_astar, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourHyperlaneAStar), &orig)) {
            g_orig_hyperlane_astar  = reinterpret_cast<FnHyperlaneAStar>(orig);
            g_hyperlane_sssp_hooked = true;
            any_ok = true;
        }
        if (g_hyperlane_sssp_hooked && s.rva_hyperlane_row_parfor_fn && s.near_hyperlane_row_parfor_fn >= 5u) {
            const uintptr_t raddr = host_base + s.rva_hyperlane_row_parfor_fn;
            const size_t rabs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(raddr), 24u, 14u);
            void* rorig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_Hyperlane_RowParFor",
                                              raddr, s.near_hyperlane_row_parfor_fn, rabs ? rabs : 14u,
                                              reinterpret_cast<void*>(&DetourHyperlaneRowParFor), &rorig)) {
                g_orig_hyperlane_row_parfor = reinterpret_cast<FnHyperlaneRowParFor>(rorig);
                any_ok = true;
            }
        }
    }
    if (cfg.hyperlane_sssp_accel && g_galactic_obj_db_slot && g_invalid_galactic_slot &&
        s.rva_hyperlane_allpairs_fn) {
        if (InstallHyperlaneAllPairsCsrStub(host_base + s.rva_hyperlane_allpairs_fn)) {
            g_hyperlane_allpairs_csr = true;
            any_ok = true;
        }
    }

    // 19. Startup Localization O(D*N) -> O(1) Duplicate/Override Indexes (0x01D559D8 & 0x01D561B4)
    if (cfg.loc_dup_index) {
        uint32_t lc = 0u;
        if (s.rva_loc_add_scan_site && s.rva_loc_add_hit_tgt && s.rva_loc_add_miss_tgt &&
            InstallLocAddStub(host_base + s.rva_loc_add_scan_site,
                              host_base + s.rva_loc_add_hit_tgt,
                              host_base + s.rva_loc_add_miss_tgt)) {
            ++lc;
        }
        if (g_loc_string_pool_slot && s.rva_loc_dup_scan_site && s.rva_loc_dup_done_tgt &&
            InstallLocDupStub(host_base + s.rva_loc_dup_scan_site,
                              host_base + s.rva_loc_dup_done_tgt)) {
            ++lc;
        }
        g_loc_dup_hooks_cnt = lc;
        if (lc > 0u) any_ok = true;
    }

    // 20. ParallelFor Main-Thread Busy-Spin + QPC Storm Eliminator + Launcher Barrier Scope Wrappers
    if (cfg.parfor_wait_backoff && s.parfor_count > 0u) {
        uint32_t pc = 0u;
        uint32_t seen_rvas[kMaxParForLaunchers]{};
        uint8_t  seen_nears[kMaxParForLaunchers]{};
        uint32_t uniq_cnt = 0u;
        auto add_unique_launcher = [&](uint32_t fn_rva, uint8_t near_len) {
            if (!fn_rva || near_len < 5u || uniq_cnt >= kMaxParForLaunchers) return;
            for (uint32_t k = 0u; k < uniq_cnt; ++k) {
                if (seen_rvas[k] == fn_rva) return;
            }
            seen_rvas[uniq_cnt]  = fn_rva;
            seen_nears[uniq_cnt] = near_len;
            ++uniq_cnt;
        };

        for (uint32_t i = 0u; i < s.parfor_count; ++i) {
            const auto& pf = s.parfor_sites[i];
            if (pf.site_rva && pf.loop_rva && pf.pump_rva &&
                InstallParForWaitStub(host_base + pf.site_rva,
                                      host_base + pf.loop_rva,
                                      host_base + pf.pump_rva)) {
                ++pc;
            }
            add_unique_launcher(pf.fn_rva, pf.near_fn);
        }
        // Also wrap CAIManager::ParallelUpdate so single-threaded & parallel AI phases share the barrier scope
        add_unique_launcher(s.rva_ai_par_update_fn, s.near_ai_par_update_fn);

        g_async_ai_dispatch_rva = s.rva_async_ai_dispatch_fn;
        uint32_t lh = 0u;
        for (uint32_t k = 0u; k < uniq_cnt; ++k) {
            const uintptr_t addr = host_base + seen_rvas[k];
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_ParForLauncher",
                                              addr, seen_nears[k], abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(kParForLauncherDetours[lh]), &orig)) {
                g_orig_parfor_launchers[lh] = reinterpret_cast<FnParForLauncher>(orig);
                g_parfor_launcher_rvas[lh]  = seen_rvas[k];
                ++lh;
            }
        }
        g_parfor_launchers_hooked = lh;
        g_parfor_sites_patched = pc;
        if (pc > 0u || lh > 0u) any_ok = true;
    }

    // 21. Inlined 64-bit idiv Newton-Raphson Integer-Sqrt -> Hardware sqrtsd + Exact +-1 Verification
    if (cfg.fast_isqrt64_accel && s.isqrt_count > 0u) {
        uint32_t sc = 0u;
        for (uint32_t i = 0u; i < s.isqrt_count; ++i) {
            const auto& sq = s.isqrt_sites[i];
            if (sq.site_rva && sq.resume_rva &&
                InstallIsqrt64Stub(host_base + sq.site_rva,
                                   host_base + sq.resume_rva,
                                   sq.reg_kind)) {
                ++sc;
            }
        }
        g_isqrt_sites_patched = sc;
        if (sc > 0u) any_ok = true;
    }

    g_sim_log_ch = cfg.log_channel;

    if (cfg.mapicon_prune_o_n && s.mapicon_prune_count > 0u && s.rva_mapicon_pool_insert_fn != 0u) {
        g_fn_mapicon_pool_insert = reinterpret_cast<FnMapIconPoolInsert>(host_base + s.rva_mapicon_pool_insert_fn);
        uint32_t mc = 0u;
        for (uint32_t i = 0u; i < s.mapicon_prune_count; ++i) {
            const uint32_t rva = s.mapicon_prune_sites[i];
            if (rva && InstallMapIconPruneStub(host_base + rva)) {
                ++mc;
            }
        }
        g_mapicon_prune_patched = mc;
        if (mc > 0u) any_ok = true;
    }

    // 23. Vanilla CVariableValue Deferred Modifier Link UAF Guard (0-RVA, Body-Contract gated)
    if (cfg.varval_uaf_guard &&
        s.rva_varval_dtor && s.near_varval_dtor >= 5u &&
        s.rva_deferred_varval_mod_links_slot &&
        s.rva_clear_deferred_varval_mod_links && s.near_clear_deferred_varval_mod_links >= 5u) {
        g_varval_deferred_slot = reinterpret_cast<VarValDeferredPtrArray* const*>(
            host_base + s.rva_deferred_varval_mod_links_slot);
        const uintptr_t dtor_va = host_base + s.rva_varval_dtor;
        const size_t dtor_abs = sig_x64::AutoComputeNearLen(
            reinterpret_cast<const uint8_t*>(dtor_va), 24u, 14u);
        void* orig_dtor = nullptr;
        const bool dtor_ok = eng::patch::InstallInlineAuto(
            "STELLARIS_VarValDtorUafGuard",
            dtor_va, s.near_varval_dtor, dtor_abs ? dtor_abs : 14u,
            reinterpret_cast<void*>(&DetourVarValDtor), &orig_dtor);

        const uintptr_t clr_va = host_base + s.rva_clear_deferred_varval_mod_links;
        const size_t clr_abs = sig_x64::AutoComputeNearLen(
            reinterpret_cast<const uint8_t*>(clr_va), 24u, 14u);
        void* orig_clr = nullptr;
        const bool clr_ok = dtor_ok && eng::patch::InstallInlineAuto(
            "STELLARIS_ClearDeferredVarValModLinks",
            clr_va, s.near_clear_deferred_varval_mod_links, clr_abs ? clr_abs : 14u,
            reinterpret_cast<void*>(&DetourClearDeferredVarValModLinks), &orig_clr);

        if (dtor_ok && clr_ok && orig_dtor && orig_clr) {
            g_orig_varval_dtor          = reinterpret_cast<FnVarValDtor>(orig_dtor);
            g_orig_clear_deferred_links = reinterpret_cast<FnVarValClear>(orig_clr);
            g_varval_uaf_guard_hooked   = true;
            any_ok = true;
        } else {
            if (dtor_ok) {
                eng::patch::UninstallPatchByTarget(dtor_va);
            }
            g_varval_deferred_slot      = nullptr;
            g_orig_varval_dtor          = nullptr;
            g_orig_clear_deferred_links = nullptr;
            g_varval_uaf_guard_hooked   = false;
        }
    }

    return any_ok;
}

uint8_t FindUint16KeySse2(const uint16_t* arr, int32_t count, uint16_t target) noexcept {
    if (!arr || count <= 0) return 0u;
    const __m128i vtarget = _mm_set1_epi16(static_cast<short>(target));
    int32_t i = 0;
    for (; i + 8 <= count; i += 8) {
        const __m128i v   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i cmp = _mm_cmpeq_epi16(v, vtarget);
        if (_mm_movemask_epi8(cmp) != 0) {
            return 1u;
        }
    }
    for (; i < count; ++i) {
        if (arr[i] == target) return 1u;
    }
    return 0u;
}

int64_t Mul1e5Exact(int64_t a, int64_t b) noexcept {
    if (b == 0LL || a == 0LL) return 0LL;
    constexpr uint64_t kHalfBias = 0x00000000B504F333ULL;
    constexpr uint64_t kRangeMax = 0x000000016A09E666ULL;
    if ((static_cast<uint64_t>(a) + kHalfBias) <= kRangeMax &&
        (static_cast<uint64_t>(b) + kHalfBias) <= kRangeMax) {
        return Div100000Trunc(a * b);
    }
    const int64_t hi = (b < a) ? a : b;
    const int64_t lo = (b > a) ? a : b;
    const int64_t q  = Div100000Trunc(hi);
    const int64_t rem = hi - q * 100000LL;
    return q * lo + Div100000Trunc(rem * lo);
}

void JzmcInvalidateOwner(const void* mod_owner) noexcept {
    if (!mod_owner) return;
    g_cmod_mut_stripes[CModStripeIndex(mod_owner)].ver.fetch_add(1u, std::memory_order_release);
    auto& slot = g_jzmc_slots[JzmcSlotIndex(mod_owner)];
    const uintptr_t owner_u = reinterpret_cast<uintptr_t>(mod_owner);
    if (slot.owner.load(std::memory_order_relaxed) != owner_u) {
        return;
    }
    // Bounded spin-retry on single-slot CAS before falling back to global g_jzmc_epoch wipe
    for (uint32_t tries = 0u; tries < 64u; ++tries) {
        uint32_t s = slot.seq.load(std::memory_order_relaxed);
        if ((s & 1u) == 0u) {
            if (slot.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
                if (slot.owner.load(std::memory_order_relaxed) == owner_u) {
                    slot.owner.store(0u, std::memory_order_relaxed);
                    slot.count = 0;
                }
                slot.seq.store(s + 2u, std::memory_order_release);
                return;
            }
        }
        if (slot.owner.load(std::memory_order_relaxed) != owner_u) {
            return;
        }
        _mm_pause();
    }
    // Extreme contention fallback: bump global epoch (lock-free, 100% safe!)
    g_jzmc_epoch.fetch_add(1u, std::memory_order_release);
}

bool JzmcMayContainKey(const void* mod_owner, const int32_t* keys, int32_t count, int32_t mod_id) noexcept {
    const uint32_t uid = static_cast<uint32_t>(mod_id);
    return JzmcCheckOrBuild(mod_owner, keys, count, [uid](const uint64_t bl[kJzmcBloomWords]) noexcept {
        return JzmcBloomTest(bl, uid);
    });
}

bool JzmcMayContainAny2(const void* owner, const int32_t* keys, int32_t count, int32_t k0, int32_t k1) noexcept {
    const uint32_t u0 = static_cast<uint32_t>(k0);
    const uint32_t u1 = static_cast<uint32_t>(k1);
    return JzmcCheckOrBuild(owner, keys, count, [u0, u1](const uint64_t bl[kJzmcBloomWords]) noexcept {
        return JzmcBloomTest(bl, u0) || JzmcBloomTest(bl, u1);
    });
}

bool JzmcMayContainAny3(const void* owner, const int32_t* keys, int32_t count, int32_t k0, int32_t k1, int32_t k2) noexcept {
    const uint32_t u0 = static_cast<uint32_t>(k0);
    const uint32_t u1 = static_cast<uint32_t>(k1);
    const uint32_t u2 = static_cast<uint32_t>(k2);
    return JzmcCheckOrBuild(owner, keys, count, [u0, u1, u2](const uint64_t bl[kJzmcBloomWords]) noexcept {
        return JzmcBloomTest(bl, u0) || JzmcBloomTest(bl, u1) || JzmcBloomTest(bl, u2);
    });
}

size_t CountNewlinesFast(const char* buf, size_t len) noexcept {
    if (!buf || len == 0u) return 0u;
    size_t count = 0u;
    const char* cur = buf;
    const char* const end = buf + len;
    while (cur < end) {
        const void* hit = std::memchr(cur, '\n', static_cast<size_t>(end - cur));
        if (!hit) break;
        ++count;
        cur = static_cast<const char*>(hit) + 1;
    }
    return count;
}

void ExpandNewlinesBackward(char* buf, size_t orig_len, size_t nl_count) noexcept {
    if (!buf || nl_count == 0u) return;
    size_t rd = orig_len;
    size_t wr = orig_len + nl_count;
    buf[wr] = '\0';
    while (rd > 0u) {
        const char c = buf[--rd];
        buf[--wr] = c;
        if (c == '\n') {
            buf[--wr] = '\r';
        }
    }
}

int32_t ReaderVarFindIndexedForTest(const void* owner_arr, const uint8_t* data, int32_t count, int32_t var_id) noexcept {
    return FindReaderVarIndexedImpl(owner_arr, data, count, var_id);
}

bool DeferredRefMayContainForTest(const void* owner_arr, const uint8_t* data, int32_t count, uint64_t key) noexcept {
    if (!owner_arr || !data || count <= 0) return false;
    uint64_t seq0 = 0ULL;
    return g_defref_index.CheckOrRebuildBeforeRemove(owner_arr, data, count, key, seq0) > 0u;
}

int32_t FindPtrIndexSse2(const void* const* arr, int32_t count, const void* target) noexcept {
    if (!arr || count <= 0) return -1;
    const __m128i vt = _mm_set1_epi64x(static_cast<long long>(reinterpret_cast<uintptr_t>(target)));
    int32_t i = 0;
    for (; i + 8 <= count; i += 8) {
        const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 2));
        const __m128i v2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 4));
        const __m128i v3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 6));
        const int m0 = _mm_movemask_epi8(_mm_cmpeq_epi32(v0, vt));
        if ((m0 & 0x00FF) == 0x00FF) return i;
        if ((m0 & 0xFF00) == 0xFF00) return i + 1;
        const int m1 = _mm_movemask_epi8(_mm_cmpeq_epi32(v1, vt));
        if ((m1 & 0x00FF) == 0x00FF) return i + 2;
        if ((m1 & 0xFF00) == 0xFF00) return i + 3;
        const int m2 = _mm_movemask_epi8(_mm_cmpeq_epi32(v2, vt));
        if ((m2 & 0x00FF) == 0x00FF) return i + 4;
        if ((m2 & 0xFF00) == 0xFF00) return i + 5;
        const int m3 = _mm_movemask_epi8(_mm_cmpeq_epi32(v3, vt));
        if ((m3 & 0x00FF) == 0x00FF) return i + 6;
        if ((m3 & 0xFF00) == 0xFF00) return i + 7;
    }
    for (; i < count; ++i) {
        if (arr[i] == target) return i;
    }
    return -1;
}

bool HyperlaneSsspRunForTest(int32_t num_stars,
                             int16_t start_id,
                             const HyperlaneTestEdge* const* adj_lists,
                             const int32_t* adj_counts,
                             int64_t* out_dist,
                             uint16_t* out_hops) noexcept {
    if (num_stars <= 0 || num_stars > 32767 || start_id < 0 || start_id >= num_stars ||
        !adj_lists || !adj_counts || !out_dist || !out_hops) {
        return false;
    }

    algo_core::CsrGraphData csr;
    csr.offsets.resize(static_cast<size_t>(num_stars) + 1u);
    csr.offsets[0] = 0u;
    for (int32_t u = 0; u < num_stars; ++u) {
        const int32_t ec = adj_counts[u];
        const HyperlaneTestEdge* edges = adj_lists[u];
        for (int32_t e = 0; e < ec; ++e) {
            const int16_t v = edges[e].dst;
            const int64_t w = edges[e].cost;
            if (v < 0 || v >= num_stars || w < 0LL) continue;
            csr.edges.push_back(algo_core::CsrEdge64{w, static_cast<uint32_t>(v), 0u});
        }
        csr.offsets[static_cast<size_t>(u) + 1u] = static_cast<uint32_t>(csr.edges.size());
    }

    auto& st = t_hl_sssp;
    uint32_t ep = 0u;
    if (!algo_core::RunCsrDijkstraFrom(csr.View(), static_cast<uint32_t>(start_id), nullptr, 0, st.dijkstra, false, &ep)) {
        return false;
    }

    for (int32_t i = 0; i < num_stars; ++i) {
        const uint32_t u = static_cast<uint32_t>(i);
        if (st.dijkstra.Reached(u)) {
            out_dist[i] = st.dijkstra.Dist(u);
            out_hops[i] = static_cast<uint16_t>(st.dijkstra.Hops(u));
        } else {
            out_dist[i] = kHyperlaneUnreachable;
            out_hops[i] = 0u;
        }
    }
    return true;
}

int64_t FastIsqrt64Exact(int64_t x) noexcept {
    if (x <= 1LL) return x;
    return static_cast<int64_t>(eng::algo::ExactISqrt64(static_cast<uint64_t>(x)));
}

size_t EmitIsqrt64StubForTest(uint8_t* out_buf, size_t cap, uint8_t reg_kind) noexcept {
    return EmitIsqrt64Body(out_buf, cap, reg_kind);
}

int32_t LocAddFindIndexedForTest(const void* table, const uint8_t* data, int32_t count, uint64_t key_hash, int32_t file_idx) noexcept {
    return g_loc_add_idx.FindIndex(table, data, count, key_hash, file_idx);
}

void VarValUafConfigureForTest(VarValDeferredPtrArray* const* slot,
                               FnVarValDtorForTest orig_dtor,
                               FnVarValClearForTest orig_clear) noexcept {
    ScopedSrwExclusive guard(&g_varval_uaf_lock);
    VarValUafResetMapLocked();
    g_varval_clearing_depth.store(0u, std::memory_order_release);
    g_uaf_links_nulled.store(0u, std::memory_order_release);
    g_varval_deferred_slot      = slot;
    g_orig_varval_dtor          = orig_dtor;
    g_orig_clear_deferred_links = orig_clear;
}

void VarValUafInvokeDtorForTest(void* self) noexcept {
    DetourVarValDtor(self);
}

void VarValUafInvokeClearForTest(void* arr) noexcept {
    DetourClearDeferredVarValModLinks(arr);
}

int32_t VarValUafGetIndexedCountForTest() noexcept {
    ScopedSrwExclusive guard(&g_varval_uaf_lock);
    return g_varval_indexed_cnt;
}

size_t VarValUafGetMapSizeForTest() noexcept {
    ScopedSrwExclusive guard(&g_varval_uaf_lock);
    return g_varval_to_links.size();
}

uint64_t VarValUafGetNulledCountForTest() noexcept {
    return g_uaf_links_nulled.load(std::memory_order_relaxed);
}

void VarValUafResetForTest() noexcept {
    ScopedSrwExclusive guard(&g_varval_uaf_lock);
    VarValUafResetMapLocked();
    g_varval_clearing_depth.store(0u, std::memory_order_release);
    g_uaf_links_nulled.store(0u, std::memory_order_release);
    g_varval_deferred_slot      = nullptr;
    g_orig_varval_dtor          = nullptr;
    g_orig_clear_deferred_links = nullptr;
}

void NotifyModifierBarrier() noexcept {
    g_cmod_barrier_gen.fetch_add(1u, std::memory_order_release);
}

void NotifyDailyTick() noexcept {
    // All 4 modifier mutators (KeysPush/AddSingle/AddScaled/AddModifier) already call JzmcInvalidateOwner;
    // do not wipe the entire J-ZMC shadow table on every daily tick!
    NotifyModifierBarrier();
}

void NotifySessionReset() noexcept {
    g_session_reset_epoch.fetch_add(1u, std::memory_order_release);
    NotifyModifierBarrier();
    g_moddef_tokens.Invalidate();
    for (uint32_t i = 0u; i < kReaderVarSlots; ++i) {
        g_reader_var_slots[i].Invalidate();
    }
    g_defref_index.Invalidate();
    g_static_mod_names.Invalidate();
    g_mod_contains_idx.Invalidate();
    g_loc_add_idx.Invalidate();
    g_loc_dup_buckets.Invalidate();
    g_hl_allpairs_engine.InvalidateCache();
    g_jzmc_epoch.fetch_add(1u, std::memory_order_release);
    ResetTrigJitForSession();
}

uint32_t GetSessionResetEpoch() noexcept {
    return g_session_reset_epoch.load(std::memory_order_relaxed);
}

void ShutdownSimAccel(bool process_terminating) noexcept {
    g_hl_allpairs_engine.Shutdown(process_terminating);
    ShutdownStellarisTrigJit(process_terminating);
    ckit::jit::ShutdownJit(process_terminating);
}

SimAccelStats GetSimAccelStats() noexcept {
    SimAccelStats st{};
    st.qpc_sites_patched      = g_qpc_sites_patched;
    st.mod_getvalue_hooked    = g_mod_getvalue_hooked;
    st.jzmc_mutators_hooked   = g_jzmc_mutators_hooked;
    st.econ_1e5_hooked        = g_econ_1e5_hooked;
    st.econ_twin_patched      = g_econ_twin_patched;
    st.moddef_index_hooked    = g_moddef_index_hooked;
    st.reg_moddef_patched     = g_reg_moddef_patched;
    st.rh192_hooked           = g_rh192_hooked;
    st.trigger_hooks_count    = g_trigger_hooks_cnt;
    st.mtth_sfold_hooked      = g_mtth_sfold_hooked;
    st.mtth_list_hooked       = g_mtth_list_hooked;
    st.kswi_flag_patched      = g_kswi_flag_patched;
    st.atomic_zero_skip_count = g_atomic_zero_skip_cnt;
    st.clog_fast_nl_patched   = g_clog_fast_nl_patched;
    st.reader_var_patched     = g_reader_var_patched;
    st.deferred_ref_hooked    = g_deferred_ref_hooked;
    st.mod_id_by_tok_hooked   = g_mod_id_by_tok_hooked;
    st.static_mod_hooks_count = g_static_mod_hooks_cnt;
    st.mod_contains_hooked    = g_mod_contains_hooked;
    st.ptr_remove_patched     = g_ptr_remove_patched;
    st.hyperlane_sssp_hooked  = g_hyperlane_sssp_hooked || g_hyperlane_allpairs_csr;
    st.loc_dup_hooks_count    = g_loc_dup_hooks_cnt;
    st.parfor_sites_patched   = g_parfor_sites_patched;
    st.isqrt_sites_patched     = g_isqrt_sites_patched;
    st.mapicon_prune_patched   = g_mapicon_prune_patched;
    st.varval_uaf_guard_hooked = g_varval_uaf_guard_hooked;
    st.mod_getvalue_calls      = g_mod_getvalue_calls.load(std::memory_order_relaxed);
    st.jzmc_zero_rejects      = g_jzmc_zero_rejects.load(std::memory_order_relaxed);
    st.kswi_bloom_rejects     = g_kswi_bloom_rejects.load(std::memory_order_relaxed);
    st.kswi_flag_evals        = g_kswi_flag_evals.load(std::memory_order_relaxed);
    st.econ_1e5_calls         = g_econ_1e5_calls.load(std::memory_order_relaxed);
    st.econ_twin_calls        = g_econ_twin_calls.load(std::memory_order_relaxed);
    st.moddef_neg_fast_hits   = g_moddef_neg_fast_hits.load(std::memory_order_relaxed);
    st.reg_moddef_calls       = g_reg_moddef_calls.load(std::memory_order_relaxed);
    st.rh192_calls            = g_rh192_calls.load(std::memory_order_relaxed);
    st.trigger_fast_evals     = g_trigger_fast_evals.load(std::memory_order_relaxed);
    st.trigger_scope_elided   = g_trigger_scope_elided.load(std::memory_order_relaxed);
    st.trigger_jit_compiled   = ckit::jit::GetJitTrigCompiledCount() + g_st_jit_compiled.load(std::memory_order_relaxed);
    st.trigger_jit_hits       = g_trigger_jit_hits.load(std::memory_order_relaxed);
    st.sfold_nodes_flattened  = g_sfold_nodes_flattened.load(std::memory_order_relaxed);
    st.mtth_const_folded      = g_mtth_const_folded.load(std::memory_order_relaxed);
    st.mtth_empty_trig_elided  = g_mtth_empty_trig_elided.load(std::memory_order_relaxed);
    st.clog_fast_nl_calls      = g_clog_fast_nl_calls.load(std::memory_order_relaxed);
    st.reader_var_fast_hits    = g_reader_var_fast_hits.load(std::memory_order_relaxed);
    st.deferred_ref_fast_skips = g_deferred_ref_fast_skips.load(std::memory_order_relaxed);
    st.hyperlane_sssp_runs     = g_hyperlane_sssp_runs.load(std::memory_order_relaxed);
    st.hyperlane_cache_hits    = g_hyperlane_cache_hits.load(std::memory_order_relaxed);
    st.mapicon_prune_calls     = g_mapicon_prune_calls.load(std::memory_order_relaxed);
    st.mapicon_prune_removed   = g_mapicon_prune_removed.load(std::memory_order_relaxed);
    st.varval_uaf_nulled       = g_uaf_links_nulled.load(std::memory_order_relaxed);
    st.jit_wx_dual_mapped      = g_st_jit_wx_dual.load(std::memory_order_acquire) || ckit::jit::IsJitWxDualMapped();
    return st;
}

bool IsParForLauncherHooked(uint32_t rva) noexcept {
    if (!rva) return false;
    for (uint32_t i = 0u; i < g_parfor_launchers_hooked && i < kMaxParForLaunchers; ++i) {
        if (g_parfor_launcher_rvas[i] == rva) return true;
    }
    return false;
}

int32_t PruneMapIconArrayFast(uint8_t* icon_arr,
                              uint8_t* pool_arr,
                              uint8_t* all_icons,
                              FnMapIconPoolInsert pool_insert) noexcept {
    if (!icon_arr) return 0;
    const int32_t init_sz = *reinterpret_cast<const int32_t*>(icon_arr + 0x14u);
    if (init_sz <= 0) return init_sz;

    g_mapicon_prune_calls.fetch_add(1u, std::memory_order_relaxed);

    thread_local std::vector<void*> t_removed;
    t_removed.clear();

    using FnShouldRemove = uint8_t(__fastcall*)(void*);
    using FnHide         = void(__fastcall*)(void*);

    for (int32_t i = init_sz - 1; i >= 0; --i) {
        void** const data = *reinterpret_cast<void***>(icon_arr + 8u);
        if (!data) break;
        void* icon = data[i];
        if (!icon) continue;
        const uintptr_t* const vt = *reinterpret_cast<const uintptr_t* const*>(icon);
        if (reinterpret_cast<FnShouldRemove>(vt[0x20u / 8u])(icon) == 0u) {
            continue;
        }
        reinterpret_cast<FnHide>(vt[0x58u / 8u])(icon);
        if (pool_arr && pool_insert) {
            const int32_t pool_sz = *reinterpret_cast<const int32_t*>(pool_arr + 0x14u);
            pool_insert(pool_arr, pool_sz, &icon);
        }
        try {
            t_removed.push_back(icon);
        } catch (...) {
            if (all_icons) {
                const int32_t ac = *reinterpret_cast<const int32_t*>(all_icons + 0x14u);
                void** const ad = *reinterpret_cast<void***>(all_icons + 8u);
                if (ac > 0 && ad) {
                    void* single = icon;
                    const int32_t w = eng::algo::CompactPtrArrayExcluding(ad, ac, &single, 1u);
                    if (w < ac) *reinterpret_cast<int32_t*>(all_icons + 0x14u) = w;
                }
            }
        }
        const int32_t cur_sz = *reinterpret_cast<const int32_t*>(icon_arr + 0x14u);
        if (cur_sz > 0) {
            void** const cur_data = *reinterpret_cast<void***>(icon_arr + 8u);
            cur_data[i] = cur_data[cur_sz - 1];
            *reinterpret_cast<int32_t*>(icon_arr + 0x14u) = cur_sz - 1;
        }
    }

    const size_t rem_n = t_removed.size();
    if (rem_n > 0u) {
        g_mapicon_prune_removed.fetch_add(static_cast<uint64_t>(rem_n), std::memory_order_relaxed);
        if (all_icons) {
            const int32_t all_cnt = *reinterpret_cast<const int32_t*>(all_icons + 0x14u);
            void** const all_data = *reinterpret_cast<void***>(all_icons + 8u);
            if (all_cnt > 0 && all_data) {
                const int32_t w = eng::algo::CompactPtrArrayExcluding(all_data, all_cnt, t_removed.data(), rem_n);
                if (w < all_cnt) {
                    *reinterpret_cast<int32_t*>(all_icons + 0x14u) = w;
                }
            }
        }
    }
    return *reinterpret_cast<const int32_t*>(icon_arr + 0x14u);
}

bool IsScriptProfilerOffExport() noexcept {
    return IsScriptProfilerOff();
}

uint8_t FastEvalChildDirect(void* child, void* scope) noexcept {
    if (!child || !scope) return 0u;
    bool svk = false;
    return FastEvalChildVirtual(child, scope, 0u, svk);
}

uint8_t FastEvalAndDirect(void* and_trig, void* scope) noexcept {
    if (!and_trig || !scope) return 0u;
    auto* sb = static_cast<uint8_t*>(and_trig);
    const int32_t count = *reinterpret_cast<const int32_t*>(sb + 0x8Cu);
    if (count <= 0) return 1u;
    if (count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And));
        if (IsValidTrigJitFn(fn)) [[likely]] {
            return fn(sb, scope, -1);
        }
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalAndDirectNonComp(sb, scope, count, false);
        }
    }
    return FastEvalAndDirectSlow(sb, scope, count, false);
}

uint8_t FastEvalAndDirectKnownValid(const void* trig, const void* scope) noexcept {
    if (!trig || !scope) return 0u;
    auto* sb = const_cast<uint8_t*>(static_cast<const uint8_t*>(trig));
    const int32_t count = *reinterpret_cast<const int32_t*>(sb + 0x8Cu);
    if (count <= 0) return 1u;
    if (count <= 64) [[likely]] {
        const auto fn = LookupCompositeJitL1Only(sb, static_cast<uint8_t>(ckit::jit::TrigBoolMode::And));
        if (IsValidTrigJitFn(fn)) [[likely]] {
            return fn(sb, scope, 1);
        }
        if (fn == TrigJitNonCompilableSentinel()) {
            return FastEvalAndDirectNonComp(sb, const_cast<void*>(scope), count, true);
        }
    }
    return FastEvalAndDirectSlow(sb, const_cast<void*>(scope), count, true);
}

uint8_t InspectTriggerVtable(uintptr_t vtbl, uintptr_t& out_v2, uintptr_t& out_v3) noexcept {
    out_v2 = 0u;
    out_v3 = 0u;
    if (vtbl < 0x10000ULL) return 0u;
    const auto* vslots = reinterpret_cast<const uintptr_t*>(vtbl);
    out_v2 = vslots[2];
    out_v3 = vslots[3];
    const auto* meta = LookupOrAnalyzeVtable(vtbl);
    return meta ? static_cast<uint8_t>(meta->Kind()) : 0u;
}

bool TryGetLeafTriggerJitInfo(void* child,
                              uintptr_t& out_eval_fn,
                              uint64_t& out_scope_mask,
                              uintptr_t& out_opt_fn) noexcept {
    out_eval_fn    = 0u;
    out_scope_mask = 0ULL;
    out_opt_fn     = 0u;
    if (!child) return false;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(child);
    if (vtbl < 0x10000ULL) return false;
    const TriggerVtableEntry* meta = LookupOrAnalyzeVtable(vtbl);
    if (!meta || !meta->UsesBaseWrap() || !meta->UsesBaseCheck() || !meta->HasConstMask()) {
        return false;
    }
    if (meta->Kind() != TriggerKind::Generic) return false;
    const uintptr_t ev = ResolveVtblEvalImpl(vtbl, meta);
    if (!ev) return false;
    out_eval_fn    = ev;
    out_scope_mask = meta->const_mask;
    out_opt_fn     = 0u;
    return true;
}

} // namespace stellaris_sim

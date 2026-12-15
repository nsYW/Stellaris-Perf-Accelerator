#include "stellaris_2322_worker_accel.h"

#include "stellaris_common.h"
#include "stellaris_deep_accel.h"
#include "stellaris_engine_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_sigs.h"
#include "stellaris_sim_accel.h"

#include "hook_util.h"
#include "jit_x64.h"
#include "sig_engine.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <emmintrin.h>
#include <intrin.h>
#include <new>
#include <vector>

namespace stellaris_worker2322 {
namespace {

uintptr_t       g_host_base        = 0u;
uint32_t        g_country_hi_delta = 0u;
Worker2322Stats g_stats{};

// Host PE .text / .pdata index via sig_engine::RuntimePdataIndex
sig_engine::RuntimePdataIndex g_pdata_index;

using perf_hook::InstallNear5Detour;
using perf_hook::InstallNear5LeafDetour;
using stellaris_common::Fnv1a32U32;
using stellaris_common::IsSimpleEventScopeFast;
using stellaris_common::LightEventScope;
using stellaris_common::PopCount64Swar;

static __forceinline bool AppendRel32Jmp(uint8_t*& p, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, target)) return false;
    p += 5u;
    return true;
}

static __forceinline bool AppendRel32Jcc(uint8_t*& p, uint8_t cc, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jcc(p, cc, target)) return false;
    p += 6u;
    return true;
}

static inline uint8_t* ResolvePool(uintptr_t pool_slot_va,
                                   uint32_t id,
                                   size_t gen_off,
                                   uintptr_t null_slot_va) noexcept {
    return const_cast<uint8_t*>(
        stellaris_common::ResolvePoolObj(pool_slot_va, id, static_cast<uint32_t>(gen_off), null_slot_va));
}

static inline uint8_t* ResolvePoolHitOnly(uintptr_t pool_slot_va,
                                          uint32_t id,
                                          size_t gen_off) noexcept {
    return const_cast<uint8_t*>(
        stellaris_common::ResolvePoolHitOnly(pool_slot_va, id, static_cast<uint32_t>(gen_off)));
}

static inline bool CallVtableBool(const void* obj, size_t vtbl_off) noexcept {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(obj);
    using Fn = uint8_t(__fastcall*)(const void*);
    return reinterpret_cast<Fn>(*reinterpret_cast<const uintptr_t*>(vt + vtbl_off))(obj) != 0u;
}

// Shared Conservative Bilinear Trigger AST Classifier (W1b, W2a, W2b)
uintptr_t g_addr_scope_change_eval  = 0u;
uintptr_t g_addr_exists_trig_eval   = 0u;
uintptr_t g_addr_trig_eval_profiled = 0u;
uintptr_t g_addr_trig_check_scope   = 0u;
uintptr_t g_addr_and_trig_eval      = 0u;
uintptr_t g_addr_or_trig_eval       = 0u;
uintptr_t g_addr_nor_trig_eval      = 0u;
uintptr_t g_addr_scripted_trig_eval = 0u;
uintptr_t g_addr_is_planet_class_trig = 0u;
uintptr_t g_addr_has_flag_base_eval   = 0u;
uintptr_t g_addr_has_modifier_trig    = 0u;
const uint8_t* g_script_prof_flag_ptr = nullptr;
uint32_t  g_rva_scope_get_country_fn  = 0u;
uint32_t  g_rva_gamerules_ptr         = 0u;

static __forceinline bool IsScriptProfilerOffFast() noexcept {
    return g_script_prof_flag_ptr ? (*g_script_prof_flag_ptr == 0u) : stellaris_sim::IsScriptProfilerOffExport();
}
using FnCrtNew = void*(__fastcall*)(size_t);
FnCrtNew  g_fn_crt_new                = nullptr;
uintptr_t g_addr_scope_vtbl_a       = 0u;
uintptr_t g_addr_scope_vtbl_b       = 0u;
uintptr_t g_addr_icf_ret_true       = 0u;
uintptr_t g_ship_pool_slot          = 0u;
uintptr_t g_null_ship_slot          = 0u;
uintptr_t g_planet_pool_slot        = 0u;
uintptr_t g_null_planet_slot        = 0u;
uintptr_t g_gamestate_slot          = 0u;
uintptr_t g_country_pool_slot       = 0u;
uintptr_t g_null_country_slot       = 0u;
uintptr_t g_planet_sys_pool_slot    = 0u;
uintptr_t g_null_planet_sys_slot    = 0u;
uintptr_t g_popgroup_pool_slot      = 0u;
uintptr_t g_null_popgroup_slot      = 0u;
uintptr_t g_null_rel_holder_slot    = 0u;
uintptr_t g_null_country_rel_slot   = 0u;
uintptr_t g_sb_obj_pool_slot        = 0u;
uintptr_t g_null_sb_obj_slot        = 0u;
uintptr_t g_gal_pool_slot           = 0u;
uintptr_t g_null_gal_slot           = 0u;

// Disallowed call targets for a pure scope-local leaf trigger
constexpr size_t kBadCalleeMax = 16u;
uint32_t g_bad_callee_rvas[kBadCalleeMax]{};
size_t   g_bad_callee_cnt = 0u;

static inline bool IsBadCalleeRva(uint32_t rva) noexcept {
    for (size_t i = 0; i < g_bad_callee_cnt; ++i) {
        if (g_bad_callee_rvas[i] == rva) return true;
    }
    return false;
}

// 4096-slot lock-free seqlock cache for leaf v[3] static purity proof
struct alignas(16) LeafPuritySlot {
    std::atomic<uint32_t> seq{0u};
    uint8_t               is_pure{0u};
    uint8_t               pad[3]{};
    uintptr_t             v3_addr{0u};
};
alignas(64) LeafPuritySlot g_leaf_purity_cache[4096u]{};

// Structural proof: leaf extracts country only via GetCountry(rdx), ignores
// scope+0x30..0x48, and compares CGameRules::<Rule>(g_pGameRules, country) to [this+0x220].
static bool IsPureSingleCountryGameRuleLeaf(const uint8_t* base, uint32_t b, uint32_t e) noexcept {
    if (!g_rva_scope_get_country_fn || !g_rva_gamerules_ptr) return false;
    if (e <= b || (e - b) > 256u) return false;

    bool found_get_country = false;
    bool found_gamerules   = false;
    bool found_cmp220      = false;
    uint32_t first_e8_rva  = 0u;

    for (uint32_t p = b; p + 5u <= e; ++p) {
        if (base[p] == 0xE8u && first_e8_rva == 0u) {
            int32_t rel = 0;
            std::memcpy(&rel, base + p + 1u, 4u);
            const int64_t tgt64 = static_cast<int64_t>(p) + 5 + static_cast<int64_t>(rel);
            if (tgt64 >= 0 && g_pdata_index.IsInText(static_cast<uint32_t>(tgt64))) {
                first_e8_rva = static_cast<uint32_t>(tgt64);
                // Verify `mov rcx, rdx` (48 8B CA) immediately precedes GetCountry call
                if (first_e8_rva == g_rva_scope_get_country_fn && p >= b + 3u &&
                    base[p - 3u] == 0x48u && base[p - 2u] == 0x8Bu && base[p - 1u] == 0xCAu) {
                    found_get_country = true;
                }
            }
            break;
        }
    }
    if (!found_get_country) return false;

    for (uint32_t p = b; p + 15u <= e; ++p) {
        // Match: mov rcx, [rip+g_pGameRules]; mov rdx, rdi; call CGameRules::<Rule>
        if (base[p] == 0x48u && base[p + 1u] == 0x8Bu && base[p + 2u] == 0x0Du &&
            base[p + 7u] == 0x48u && base[p + 8u] == 0x8Bu && base[p + 9u] == 0xD7u &&
            base[p + 10u] == 0xE8u) {
            int32_t disp = 0;
            std::memcpy(&disp, base + p + 3u, 4u);
            const int64_t gr_va = static_cast<int64_t>(p) + 7 + static_cast<int64_t>(disp);
            if (gr_va == static_cast<int64_t>(g_rva_gamerules_ptr)) {
                found_gamerules = true;
                // Check trailing `38 83 20 02 00 00` (cmp byte ptr [rbx+0x220], al)
                if (p + 21u <= e &&
                    base[p + 15u] == 0x38u && base[p + 16u] == 0x83u &&
                    base[p + 17u] == 0x20u && base[p + 18u] == 0x02u &&
                    base[p + 19u] == 0x00u && base[p + 20u] == 0x00u) {
                    found_cmp220 = true;
                }
                break;
            }
        }
    }
    return found_gamerules && found_cmp220;
}

bool ScanFnPureRec(uint32_t fn_rva, int depth) noexcept {
    if (IsBadCalleeRva(fn_rva)) return false;
    if (!g_pdata_index.IsInText(fn_rva)) return false;
    // CEventScope::GetCountry is a leaf function without .pdata that only reads scope+0x08/0x10/0x1C
    if (g_rva_scope_get_country_fn != 0u && fn_rva == g_rva_scope_get_country_fn) return true;
    uint32_t b = 0u, e = 0u;
    if (!g_pdata_index.LookupRange(fn_rva, b, e)) return false;
    if ((e - b) > 2048u) return false;

    const uint8_t* base = reinterpret_cast<const uint8_t*>(g_host_base);
    // Depth 0: check for direct nested trigger vcall `call [reg+0x10]` or direct [rdx+0x30/38/40/48]
    if (depth == 0) {
        for (uint32_t p = b; p + 3u <= e; ++p) {
            const uint8_t op0 = base[p];
            // FF 50..57 10 (call qword ptr [rax..rdi + 0x10])
            if (op0 == 0xFFu && (base[p + 1u] >= 0x50u && base[p + 1u] <= 0x57u) && base[p + 2u] == 0x10u) {
                return false;
            }
            // 48/4C 8B xx {30,38,40,48} reading [rdx+0x30..0x48] (mod=01, rm=010 -> (modrm & 0xC7) == 0x42)
            if ((op0 == 0x48u || op0 == 0x4Cu) && base[p + 1u] == 0x8Bu && p + 4u <= e) {
                const uint8_t modrm = base[p + 2u];
                const uint8_t disp  = base[p + 3u];
                if ((modrm & 0xC7u) == 0x42u && (disp == 0x30u || disp == 0x38u || disp == 0x40u || disp == 0x48u)) {
                    return false;
                }
            }
        }
        if (IsPureSingleCountryGameRuleLeaf(base, b, e)) {
            return true;
        }
    }

    // Check direct E8 call targets up to depth 2 (3 hops total)
    for (uint32_t p = b; p + 5u <= e; ++p) {
        if (base[p] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, base + p + 1u, 4u);
            const int64_t tgt64 = static_cast<int64_t>(p) + 5 + static_cast<int64_t>(rel);
            if (tgt64 >= 0 && g_pdata_index.IsInText(static_cast<uint32_t>(tgt64))) {
                const uint32_t tgt = static_cast<uint32_t>(tgt64);
                if (IsBadCalleeRva(tgt)) return false;
                if (g_rva_scope_get_country_fn != 0u && tgt == g_rva_scope_get_country_fn) continue;
                if (depth < 2 && tgt != b) {
                    if (!ScanFnPureRec(tgt, depth + 1)) return false;
                }
            }
        }
    }
    return true;
}

bool IsLeafV3ScopeLocalPure(uintptr_t v3_addr) noexcept {
    if (v3_addr <= g_host_base) return false;
    const uint32_t idx = static_cast<uint32_t>((v3_addr * 11400714819323198485ull) >> 52) & 4095u;
    LeafPuritySlot& slot = g_leaf_purity_cache[idx];
    const uint32_t s1 = slot.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uintptr_t ka = slot.v3_addr;
        const uint8_t   ip = slot.is_pure;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_relaxed) == s1 && ka == v3_addr) {
            return ip != 0u;
        }
    }

    const uint32_t rva = static_cast<uint32_t>(v3_addr - g_host_base);
    const bool pure = ScanFnPureRec(rva, 0);

    uint32_t cur = slot.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && slot.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        slot.v3_addr = v3_addr;
        slot.is_pure = pure ? 1u : 0u;
        slot.seq.store(cur + 2u, std::memory_order_release);
    }
    return pure;
}

// Write-once lock-free memo for CScriptedTrigger (kind == 4) purity proof
struct alignas(16) ScriptedPureSlot {
    std::atomic<const void*> trig{nullptr};
    std::atomic<uint8_t>     res{0u}; // 0=empty/pending, 1=impure, 2=pure
};
constexpr uint32_t kScriptedPureSlots = 4096u;
alignas(64) ScriptedPureSlot g_scripted_pure_memo[kScriptedPureSlots]{};

// Auto-decoded runtime scope-link token IDs from ResolveScopeLink (0xFFFFFFFFu = fail-closed)
uint32_t g_rt_tok_this     = 0xFFFFFFFFu;
uint32_t g_rt_tok_root     = 0xFFFFFFFFu;
uint32_t g_rt_tok_prev     = 0xFFFFFFFFu;
uint32_t g_rt_tok_from     = 0xFFFFFFFFu;
uint32_t g_rt_tok_owner    = 0xFFFFFFFFu;
uint32_t g_rt_tok_fromfrom = 0xFFFFFFFFu;
uint32_t g_rt_tok_prev2    = 0xFFFFFFFFu;
uint32_t g_rt_tok_prev3    = 0xFFFFFFFFu;
uint32_t g_rt_tok_prev4    = 0xFFFFFFFFu;

// Verified read-only unary scope hops that ONLY inspect `this` scope (auto-decoded):
static inline bool IsUnaryPureScopeToken(uint32_t tok) noexcept {
    if (tok == 0xFFFFFFFFu) return false;
    return tok == g_rt_tok_this || tok == g_rt_tok_owner;
}

static inline bool IsUnaryPureScopeLink(const uint8_t* link) noexcept {
    if (!link) return false;
    int hops = 0;
    for (const uint8_t* cur = link; cur != nullptr; cur = *reinterpret_cast<const uint8_t* const*>(cur + 0x188u)) {
        if (++hops > 4) return false;
        const uint32_t tok = *reinterpret_cast<const uint32_t*>(cur + 0x68u);
        if (!IsUnaryPureScopeToken(tok)) return false;
    }
    return true;
}

// Recursively verifies that a trigger subtree ONLY inspects its current `this` scope
// (including read-only unary hops: owner, federation, overlord, capital_scope)
bool IsSubtreeScopeLocalPure(const uint8_t* trig, int depth) noexcept {
    if (!trig || depth > 8) return false;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0u) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);

    // Accept read-only unary CScopeChangeTrigger hops (owner/federation/overlord/capital_scope)
    if (g_addr_scope_change_eval != 0u && v2 == g_addr_scope_change_eval) {
        if (depth >= 8) return false;
        const uint8_t* link = *reinterpret_cast<const uint8_t* const*>(trig + 0xC8u);
        if (!IsUnaryPureScopeLink(link)) return false;
        const uint8_t* const* ich = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t icnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (icnt < 0 || icnt > 48) return false;
        for (int32_t i = 0; i < icnt; ++i) {
            if (!IsSubtreeScopeLocalPure(ich[i], depth + 1)) return false;
        }
        return true;
    }

    if (v2 != g_addr_trig_eval_profiled) return false;

    if (kind == 1u || kind == 2u || kind == 3u) {
        // CAndTrigger / COrTrigger / CNorTrigger: recurse over children
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > 48) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsSubtreeScopeLocalPure(ch[i], depth + 1)) return false;
        }
        return true;
    }
    if (kind == 4u) {
        // CScriptedTrigger (verified 0x01AF9BF0): mode == 1 evaluates inner = *(trig + 0xD0)
        // on the exact same scope and compares result to trig[0xE0].
        if (depth >= 8) return false;
        if (trig[0xE8u] != 1u) return false;
        const uint8_t* inner = *reinterpret_cast<const uint8_t* const*>(trig + 0xD0u);
        if (!inner) return false;

        const uint32_t h = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(trig) * 11400714819323198485ull) >> 52) & (kScriptedPureSlots - 1u);
        ScriptedPureSlot& slot = g_scripted_pure_memo[h];
        const void* cached_t = slot.trig.load(std::memory_order_acquire);
        if (cached_t == trig) {
            const uint8_t r = slot.res.load(std::memory_order_acquire);
            if (r != 0u) return (r == 2u);
        }

        const bool pure = IsSubtreeScopeLocalPure(inner, depth + 1);
        const void* expected = nullptr;
        if (cached_t == nullptr && slot.trig.compare_exchange_strong(expected, trig, std::memory_order_acq_rel)) {
            slot.res.store(pure ? 2u : 1u, std::memory_order_release);
        }
        return pure;
    }
    // Accept `exists = <unary-pure-link>` (e.g. exists = overlord / federation / capital_scope)
    if (g_addr_exists_trig_eval != 0u && v3 == g_addr_exists_trig_eval) {
        return IsUnaryPureScopeLink(trig + 0x78u);
    }
    return IsLeafV3ScopeLocalPure(v3);
}

// Recursively verifies that a trigger subtree depends ONLY on `from` (e.g. pure-B OR/NOR clauses)
bool IsSubtreePureFrom(const uint8_t* trig, int depth) noexcept {
    if (!trig || depth > 6) return false;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0u) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);

    if (g_addr_scope_change_eval != 0u && v2 == g_addr_scope_change_eval) {
        const uint8_t* link = *reinterpret_cast<const uint8_t* const*>(trig + 0xC8u);
        if (!link) return false;
        const uint32_t tok_from = g_rt_tok_from;
        if (tok_from == 0xFFFFFFFFu || *reinterpret_cast<const uint32_t*>(link + 0x68u) != tok_from) return false; // must start with `from`
        const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(link + 0x188u);
        if (nxt && !IsUnaryPureScopeLink(nxt)) return false;
        const uint8_t* const* ich = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t icnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (icnt < 0 || icnt > 48) return false;
        for (int32_t i = 0; i < icnt; ++i) {
            if (!IsSubtreeScopeLocalPure(ich[i], depth + 1)) return false;
        }
        return true;
    }

    if (v2 != g_addr_trig_eval_profiled) return false;

    if (kind == 1u || kind == 2u || kind == 3u) {
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt <= 0 || cnt > 48) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsSubtreePureFrom(ch[i], depth + 1)) return false;
        }
        return true;
    }
    if (kind == 4u) {
        if (trig[0xE8u] != 1u) return false;
        const uint8_t* inner = *reinterpret_cast<const uint8_t* const*>(trig + 0xD0u);
        return inner && IsSubtreePureFrom(inner, depth + 1);
    }
    if (g_addr_exists_trig_eval != 0u && v3 == g_addr_exists_trig_eval) {
        const uint8_t* link = trig + 0x78u;
        const uint32_t tok_from = g_rt_tok_from;
        if (tok_from == 0xFFFFFFFFu || *reinterpret_cast<const uint32_t*>(link + 0x68u) != tok_from) return false;
        const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(link + 0x188u);
        return (!nxt || IsUnaryPureScopeLink(nxt));
    }
    return false;
}

// Bilinear AST classification plan for a top-level CAndTrigger
// Kind tags per child: 0 = pure_A (current scope), 1 = pure_B (from={...}), 2 = pure_owner (owner={...}), 3 = mixed
constexpr int32_t  kMaxBilinearChildren = 48;
constexpr uint32_t kPlanArenaCap        = 32768u;
constexpr uint32_t kPlanL2Cap           = 65536u;
constexpr uint32_t kPlanL2Mask          = kPlanL2Cap - 1u;
constexpr uint32_t kPlanL1Cap           = 2048u;
constexpr uint32_t kPlanL1Mask          = kPlanL1Cap - 1u;

struct BilinearPlan {
    const void* trig_ptr = nullptr;
    const void* children_ptr = nullptr;
    int32_t     child_count = 0;
    uint32_t    reset_gen = 0u;
    uint8_t     valid = 0u;
    uint8_t     pure_a_cnt = 0u;
    uint8_t     pure_b_cnt = 0u;
    uint8_t     pure_owner_cnt = 0u;
    uint8_t     mixed_cnt = 0u;
    uint8_t     pure_a_prefix_cnt = 0u;
    uint8_t     pure_a_idx[kMaxBilinearChildren]{};
    uint8_t     pure_b_idx[kMaxBilinearChildren]{};
    uint8_t     pure_owner_idx[kMaxBilinearChildren]{};
    uint8_t     mixed_idx[kMaxBilinearChildren]{};
    uint8_t     pure_b_pos_of_child[kMaxBilinearChildren]{};
    uint64_t    pure_b_wrap_mask = 0ULL; // bit k == 1 => pure_b_idx[k] needs a wrapper scope with from = sc_b
    uint64_t    pure_b_child_mask = 0ULL; // bit ci == 1 => child ci is in pure_b
    mutable std::atomic<uint32_t>                    residual_hits{0u};
    mutable std::atomic<ckit::jit::JitBoolTriggerFn> residual_jit{nullptr};
    mutable std::atomic<uint64_t>                    residual_scope_bit{0ULL};
    mutable std::atomic<uint32_t>                    residual_am_hits{0u};
    mutable std::atomic<ckit::jit::JitBoolTriggerFn> residual_am_jit{nullptr};
    mutable std::atomic<uint64_t>                    residual_am_scope_bit{0ULL};

    BilinearPlan() noexcept = default;
    BilinearPlan(const BilinearPlan& o) noexcept { *this = o; }
    BilinearPlan& operator=(const BilinearPlan& o) noexcept {
        if (this != &o) {
            trig_ptr       = o.trig_ptr;
            children_ptr   = o.children_ptr;
            child_count    = o.child_count;
            reset_gen      = o.reset_gen;
            valid          = o.valid;
            pure_a_cnt     = o.pure_a_cnt;
            pure_b_cnt     = o.pure_b_cnt;
            pure_owner_cnt = o.pure_owner_cnt;
            mixed_cnt      = o.mixed_cnt;
            pure_a_prefix_cnt = o.pure_a_prefix_cnt;
            std::memcpy(pure_a_idx, o.pure_a_idx, sizeof(pure_a_idx));
            std::memcpy(pure_b_idx, o.pure_b_idx, sizeof(pure_b_idx));
            std::memcpy(pure_owner_idx, o.pure_owner_idx, sizeof(pure_owner_idx));
            std::memcpy(mixed_idx, o.mixed_idx, sizeof(mixed_idx));
            std::memcpy(pure_b_pos_of_child, o.pure_b_pos_of_child, sizeof(pure_b_pos_of_child));
            pure_b_wrap_mask  = o.pure_b_wrap_mask;
            pure_b_child_mask = o.pure_b_child_mask;
            residual_hits.store(0u, std::memory_order_relaxed);
            residual_jit.store(nullptr, std::memory_order_relaxed);
            residual_scope_bit.store(0ULL, std::memory_order_relaxed);
            residual_am_hits.store(0u, std::memory_order_relaxed);
            residual_am_jit.store(nullptr, std::memory_order_relaxed);
            residual_am_scope_bit.store(0ULL, std::memory_order_relaxed);
        }
        return *this;
    }
};

constexpr uint32_t kResJitHotThreshold = 128u;
constexpr uint32_t kResJitMaxCompile   = 3072u;
SRWLOCK                  g_res_jit_lock = SRWLOCK_INIT;
std::atomic<uint32_t>    g_res_jit_compiled_cnt{0u};

static inline ckit::jit::JitBoolTriggerFn ResJitFailedSentinel() noexcept {
    return reinterpret_cast<ckit::jit::JitBoolTriggerFn>(static_cast<uintptr_t>(1u));
}

ckit::jit::JitBoolTriggerFn TryCompileBilinearResidualJitEx(const uint8_t* root_trig,
                                                            const BilinearPlan* plan,
                                                            bool include_pure_b,
                                                            uint64_t known_scope_bit) noexcept {
    if (!root_trig || !plan) return nullptr;
    auto& slot_jit   = include_pure_b ? plan->residual_jit : plan->residual_am_jit;
    auto& slot_scope = include_pure_b ? plan->residual_scope_bit : plan->residual_am_scope_bit;

    const uint32_t res_cnt = static_cast<uint32_t>(plan->pure_a_cnt) +
                             (include_pure_b ? static_cast<uint32_t>(plan->pure_b_cnt) : 0u) +
                             static_cast<uint32_t>(plan->mixed_cnt);
    if (res_cnt < 2u || res_cnt > 64u) {
        slot_jit.store(ResJitFailedSentinel(), std::memory_order_release);
        return nullptr;
    }
    if (!TryAcquireSRWLockExclusive(&g_res_jit_lock)) {
        return nullptr; // Never block hot worker threads on JIT compile lock
    }
    ckit::jit::JitBoolTriggerFn existing = slot_jit.load(std::memory_order_acquire);
    if (existing != nullptr) {
        ReleaseSRWLockExclusive(&g_res_jit_lock);
        return (existing == ResJitFailedSentinel()) ? nullptr : existing;
    }
    if (g_res_jit_compiled_cnt.load(std::memory_order_relaxed) >= kResJitMaxCompile) {
        slot_jit.store(ResJitFailedSentinel(), std::memory_order_release);
        ReleaseSRWLockExclusive(&g_res_jit_lock);
        return nullptr;
    }

    void* const* ch = *reinterpret_cast<void* const* const*>(root_trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (!ch || cnt <= 0) {
        slot_jit.store(ResJitFailedSentinel(), std::memory_order_release);
        ReleaseSRWLockExclusive(&g_res_jit_lock);
        return nullptr;
    }

    ckit::jit::BoolTriggerChildDesc descs[64]{};
    uint32_t n = 0u;
    bool ok = true;

    auto append_slice = [&](const uint8_t* idx_list, uint8_t idx_cnt) noexcept {
        for (uint8_t i = 0u; ok && i < idx_cnt; ++i) {
            const int32_t ci = static_cast<int32_t>(idx_list[i]);
            if (ci >= cnt || !ch[ci] || n >= 64u) { ok = false; return; }
            void* c = ch[ci];
            const auto* cb = static_cast<const uint8_t*>(c);
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(c);
            uintptr_t v2 = 0u, v3 = 0u;
            stellaris_sim::InspectTriggerVtable(vt, v2, v3);

            ckit::jit::BoolTriggerChildDesc d{};
            d.child_ptr = reinterpret_cast<uintptr_t>(c);
            d.opt_fn    = 0u;
            d.invert    = false;

            const bool clean_leaf = (cb[0x08u] == 0u && *reinterpret_cast<const uint64_t*>(cb + 0x30u) == 0u);
            uintptr_t leaf_eval = 0u, leaf_opt = 0u;
            uint64_t  leaf_mask = 1ULL;
            if (clean_leaf &&
                stellaris_sim::TryGetLeafTriggerJitInfo(c, leaf_eval, leaf_mask, leaf_opt) &&
                leaf_eval != 0u &&
                (leaf_mask == 0ULL || (known_scope_bit != 0ULL && (leaf_mask & known_scope_bit) != 0ULL))) {
                // Direct v[3] call: scope mask proven satisfied for known_scope_bit!
                d.eval_fn = leaf_eval;
                d.opt_fn  = leaf_opt;
            } else if (v2 != g_addr_trig_eval_profiled) {
                if (!v2) { ok = false; return; }
                d.eval_fn = v2;
            } else {
                d.eval_fn = reinterpret_cast<uintptr_t>(&stellaris_sim::FastEvalChildDirect);
            }
            descs[n++] = d;
        }
    };

    append_slice(plan->pure_a_idx, plan->pure_a_cnt);
    if (include_pure_b) {
        append_slice(plan->pure_b_idx, plan->pure_b_cnt);
    }
    append_slice(plan->mixed_idx, plan->mixed_cnt);

    ckit::jit::JitBoolTriggerFn fn = nullptr;
    if (ok && n == res_cnt) {
        fn = ckit::jit::CompileBoolTriggerToX64(descs, n, ckit::jit::TrigBoolMode::And);
    }
    if (fn) {
        g_res_jit_compiled_cnt.fetch_add(1u, std::memory_order_relaxed);
        slot_scope.store(known_scope_bit, std::memory_order_release);
        slot_jit.store(fn, std::memory_order_release);
    } else {
        slot_jit.store(ResJitFailedSentinel(), std::memory_order_release);
    }
    ReleaseSRWLockExclusive(&g_res_jit_lock);
    return fn;
}

// Session reset generation counter (bumped in NotifySessionReset to cleanly invalidate TLS/L2)
alignas(64) std::atomic<uint32_t>            g_worker2322_reset_gen{1u};
// Immutable BilinearPlan arena + write-once lock-free Global L2 (0-byte copy, 0 seqlock on read!)
BilinearPlan                                 g_plan_arena[kPlanArenaCap]{};
alignas(64) std::atomic<uint32_t>            g_plan_arena_next{0u};
alignas(64) std::atomic<const BilinearPlan*> g_plan_l2[kPlanL2Cap]{};

struct PlanTlsSlot {
    const void*         trig = nullptr;
    const BilinearPlan* plan = nullptr;
};
struct PlanTlsCache {
    uint32_t    reset_gen = 0u;
    PlanTlsSlot slots[kPlanL1Cap]{};
};
thread_local PlanTlsCache t_plan_l1{};

// Populates `p` for a validated top-level CAndTrigger; returns false if trigger is not eligible
bool BuildBilinearPlanInto(const uint8_t* root_trig, uint32_t reset_gen, BilinearPlan& p) noexcept {
    if (!root_trig) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(root_trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (kind != 1u || v2 != g_addr_trig_eval_profiled) return false;
    if (root_trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(root_trig + 0x30u) != 0u) return false;

    const uint8_t* const* children = *reinterpret_cast<const uint8_t* const* const*>(root_trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (cnt < 0 || cnt > kMaxBilinearChildren) return false;

    p = BilinearPlan{};
    p.trig_ptr     = root_trig;
    p.children_ptr = children;
    p.child_count  = cnt;
    p.reset_gen    = reset_gen;
    p.valid        = 1u;

    bool in_a_prefix = true;
    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* c = children[i];
        if (!c) {
            in_a_prefix = false;
            p.mixed_idx[p.mixed_cnt++] = static_cast<uint8_t>(i);
            continue;
        }
        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c);
        uintptr_t cv2 = 0u, cv3 = 0u;
        stellaris_sim::InspectTriggerVtable(cvt, cv2, cv3);

        if (cv2 == g_addr_scope_change_eval &&
            c[0x08u] == 0u && *reinterpret_cast<const uint64_t*>(c + 0x30u) == 0u) {
            const uint8_t* link = *reinterpret_cast<const uint8_t* const*>(c + 0xC8u);
            if (link && *reinterpret_cast<const void* const*>(link + 0x188u) == nullptr) {
                const uint32_t tok = *reinterpret_cast<const uint32_t*>(link + 0x68u);
                if (tok != 0xFFFFFFFFu && (tok == g_rt_tok_from || tok == g_rt_tok_owner)) {
                    // Check inner children of CScopeChangeTrigger (which inherits CAndTrigger at +0x80/+0x8C)
                    const uint8_t* const* ich = *reinterpret_cast<const uint8_t* const* const*>(c + 0x80u);
                    const int32_t icnt = *reinterpret_cast<const int32_t*>(c + 0x8Cu);
                    bool all_inner_pure = (icnt >= 0 && icnt <= kMaxBilinearChildren);
                    for (int32_t j = 0; all_inner_pure && j < icnt; ++j) {
                        if (!IsSubtreeScopeLocalPure(ich[j], 1)) all_inner_pure = false;
                    }
                    if (all_inner_pure) {
                        in_a_prefix = false;
                        if (tok == g_rt_tok_from) {
                            const uint8_t bpos = p.pure_b_cnt++;
                            p.pure_b_idx[bpos] = static_cast<uint8_t>(i);
                            p.pure_b_child_mask |= (1ULL << static_cast<uint32_t>(i));
                            p.pure_b_pos_of_child[i] = bpos;
                        } else {
                            p.pure_owner_idx[p.pure_owner_cnt++] = static_cast<uint8_t>(i);
                        }
                        continue;
                    }
                }
            }
            if (IsSubtreeScopeLocalPure(c, 0)) {
                p.pure_a_idx[p.pure_a_cnt++] = static_cast<uint8_t>(i);
                if (in_a_prefix) ++p.pure_a_prefix_cnt;
            } else if (IsSubtreePureFrom(c, 0)) {
                in_a_prefix = false;
                const uint8_t bpos = p.pure_b_cnt++;
                p.pure_b_idx[bpos] = static_cast<uint8_t>(i);
                p.pure_b_wrap_mask |= (1ULL << bpos);
                p.pure_b_child_mask |= (1ULL << static_cast<uint32_t>(i));
                p.pure_b_pos_of_child[i] = bpos;
            } else {
                in_a_prefix = false;
                p.mixed_idx[p.mixed_cnt++] = static_cast<uint8_t>(i);
            }
        } else if (IsSubtreeScopeLocalPure(c, 0)) {
            p.pure_a_idx[p.pure_a_cnt++] = static_cast<uint8_t>(i);
            if (in_a_prefix) ++p.pure_a_prefix_cnt;
        } else if (IsSubtreePureFrom(c, 0)) {
            in_a_prefix = false;
            const uint8_t bpos = p.pure_b_cnt++;
            p.pure_b_idx[bpos] = static_cast<uint8_t>(i);
            p.pure_b_wrap_mask |= (1ULL << bpos);
            p.pure_b_child_mask |= (1ULL << static_cast<uint32_t>(i));
            p.pure_b_pos_of_child[i] = bpos;
        } else {
            in_a_prefix = false;
            p.mixed_idx[p.mixed_cnt++] = static_cast<uint8_t>(i);
        }
    }
    return true;
}

const BilinearPlan* GetOrBuildBilinearPlan(const uint8_t* root_trig) noexcept {
    if (!root_trig) return nullptr;
    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    if (t_plan_l1.reset_gen != cur_gen) {
        std::memset(t_plan_l1.slots, 0, sizeof(t_plan_l1.slots));
        t_plan_l1.reset_gen = cur_gen;
    }

    const uint64_t kh     = reinterpret_cast<uintptr_t>(root_trig) * 11400714819323198485ull;
    const uint32_t l1_idx = static_cast<uint32_t>(kh >> 53) & kPlanL1Mask;
    PlanTlsSlot& l1 = t_plan_l1.slots[l1_idx];
    if (l1.trig == root_trig) {
        const BilinearPlan* lp = l1.plan;
        if (lp && lp->reset_gen == cur_gen) {
            const void* cur_ch = *reinterpret_cast<const void* const*>(root_trig + 0x80u);
            const int32_t cur_cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
            if (lp->children_ptr == cur_ch && lp->child_count == cur_cnt) {
                return lp;
            }
        }
    }

    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(root_trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (kind != 1u || v2 != g_addr_trig_eval_profiled) return nullptr;
    if (root_trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(root_trig + 0x30u) != 0u) return nullptr;

    const void*   children = *reinterpret_cast<const void* const*>(root_trig + 0x80u);
    const int32_t cnt      = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (cnt < 0 || cnt > kMaxBilinearChildren) return nullptr;

    // Global L2 write-once linear probe (up to 8 slots, acquire load -> 0-byte copy!)
    const uint32_t l2_base = static_cast<uint32_t>(kh >> 48) & kPlanL2Mask;
    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        const BilinearPlan* p = g_plan_l2[(l2_base + probe) & kPlanL2Mask].load(std::memory_order_acquire);
        if (!p) break;
        if (p->trig_ptr == root_trig && p->reset_gen == cur_gen &&
            p->children_ptr == children && p->child_count == cnt) {
            l1.trig = root_trig;
            l1.plan = p;
            return p;
        }
    }

    // Build on stack, allocate immutable arena slot, publish pointer with memory_order_release
    if (g_plan_arena_next.load(std::memory_order_relaxed) >= kPlanArenaCap) return nullptr;
    BilinearPlan tmp{};
    if (!BuildBilinearPlanInto(root_trig, cur_gen, tmp)) return nullptr;

    const uint32_t aidx = g_plan_arena_next.fetch_add(1u, std::memory_order_relaxed);
    if (aidx >= kPlanArenaCap) return nullptr;
    g_plan_arena[aidx] = tmp;
    const BilinearPlan* pub = &g_plan_arena[aidx];

    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        std::atomic<const BilinearPlan*>& cell = g_plan_l2[(l2_base + probe) & kPlanL2Mask];
        const BilinearPlan* expected = nullptr;
        if (cell.compare_exchange_strong(expected, pub, std::memory_order_release, std::memory_order_acquire)) {
            l1.trig = root_trig;
            l1.plan = pub;
            return pub;
        }
        if (expected && expected->trig_ptr == root_trig && expected->reset_gen == cur_gen &&
            expected->children_ptr == children && expected->child_count == cnt) {
            l1.trig = root_trig;
            l1.plan = expected;
            return expected;
        }
    }

    // Probe window full: arena slot is still immutable for the session -> cache in TLS L1
    l1.trig = root_trig;
    l1.plan = pub;
    return pub;
}

static inline void InitCountryScopePod(LightEventScope& out, uint32_t country_id) noexcept {
    uint8_t* const b = out.bytes();
    std::memset(b, 0, 0x170u);
    *reinterpret_cast<uintptr_t*>(b + 0x00u) = g_addr_scope_vtbl_a;
    *reinterpret_cast<uint64_t*>(b + 0x08u)  = 4ull;
    *reinterpret_cast<uint32_t*>(b + 0x10u)  = country_id;
    *reinterpret_cast<uint32_t*>(b + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(b + 0x30u)     = b;
    *reinterpret_cast<void**>(b + 0x38u)     = b;
    *reinterpret_cast<void**>(b + 0x40u)     = b;
    *reinterpret_cast<uintptr_t*>(b + 0x70u) = g_addr_scope_vtbl_b;
    *reinterpret_cast<void**>(b + 0x78u)     = b + 0x88u;
    *reinterpret_cast<int32_t*>(b + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(b + 0x84u)   = 0;
}

using FnEventScopeDtor = void(__fastcall*)(void* scope);
FnEventScopeDtor g_fn_event_scope_dtor = nullptr;

static inline void TeardownLightScopeBytes(uint8_t* b) noexcept {
    stellaris_common::TeardownLightScope(b, g_fn_event_scope_dtor);
}

static inline void TeardownLightScope(LightEventScope& sc) noexcept {
    stellaris_common::TeardownLightScope(sc, g_fn_event_scope_dtor);
}

static inline bool CleanPoolScopeSlot(uint8_t* cb) noexcept {
    const uintptr_t any_ptr =
        *reinterpret_cast<const uintptr_t*>(cb + 0x48u) |
        *reinterpret_cast<const uintptr_t*>(cb + 0x50u) |
        *reinterpret_cast<const uintptr_t*>(cb + 0x58u) |
        *reinterpret_cast<const uintptr_t*>(cb + 0x60u);
    const int32_t arr_cnt = *reinterpret_cast<const int32_t*>(cb + 0x84u);
    const void*   arr_ptr = *reinterpret_cast<const void* const*>(cb + 0x78u);
    if (any_ptr != 0u || arr_cnt != 0 || arr_ptr != (cb + 0x88u)) [[unlikely]] {
        if (g_fn_event_scope_dtor) g_fn_event_scope_dtor(cb);
        return false;
    }
    return true;
}

static inline bool IsSimpleEventScope(const uint8_t* sc) noexcept {
    return stellaris_common::IsSimpleEventScopeFast(sc);
}

// Evaluate a slice of child indices of a CAndTrigger directly
static inline bool EvalChildIndices(const uint8_t* root_trig,
                                    const uint8_t* idx_list,
                                    uint8_t idx_cnt,
                                    void* scope) noexcept {
    void* const* ch = *reinterpret_cast<void* const* const*>(root_trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (!ch || cnt <= 0) return true;
    for (uint8_t i = 0; i < idx_cnt; ++i) {
        const int32_t ci = static_cast<int32_t>(idx_list[i]);
        if (ci >= cnt) return false;
        if (stellaris_sim::FastEvalChildDirect(ch[ci], scope) == 0u) return false;
    }
    return true;
}

static inline uint8_t EvalSingleChildKnownScope(void* child,
                                                void* scope,
                                                uint64_t known_scope_bit) noexcept {
    if (!child) return 0u;
    if (known_scope_bit != 0ULL) {
        const auto* cb = static_cast<const uint8_t*>(child);
        if (cb[0x08u] == 0u && *reinterpret_cast<const uint64_t*>(cb + 0x30u) == 0u) {
            uintptr_t leaf_eval = 0u, leaf_opt = 0u;
            uint64_t  leaf_mask = 1ULL;
            if (stellaris_sim::TryGetLeafTriggerJitInfo(child, leaf_eval, leaf_mask, leaf_opt) &&
                leaf_eval != 0u &&
                (leaf_mask == 0ULL || (leaf_mask & known_scope_bit) != 0ULL)) {
                using FnLeafEval = uint8_t(__fastcall*)(void*, void*);
                return reinterpret_cast<FnLeafEval>(leaf_eval)(child, scope);
            }
        }
    }
    return stellaris_sim::FastEvalChildDirect(child, scope);
}

static inline uint8_t EvalBilinearResidual(const uint8_t* root_trig,
                                           const BilinearPlan* plan,
                                           void* scope,
                                           uint64_t known_scope_bit = 0ULL) noexcept {
    const uint32_t res_cnt = static_cast<uint32_t>(plan->pure_a_cnt) +
                             static_cast<uint32_t>(plan->pure_b_cnt) +
                             static_cast<uint32_t>(plan->mixed_cnt);
    if (res_cnt == 0u) return 1u;
    if (res_cnt == 1u) {
        void* const* ch = *reinterpret_cast<void* const* const*>(root_trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
        if (!ch || cnt <= 0) return 1u;
        const int32_t ci = (plan->pure_a_cnt > 0u) ? static_cast<int32_t>(plan->pure_a_idx[0])
                         : (plan->pure_b_cnt > 0u) ? static_cast<int32_t>(plan->pure_b_idx[0])
                                                   : static_cast<int32_t>(plan->mixed_idx[0]);
        if (ci >= cnt) return 0u;
        return EvalSingleChildKnownScope(ch[ci], scope, known_scope_bit);
    }
    if (res_cnt >= 2u && res_cnt <= 64u) {
        ckit::jit::JitBoolTriggerFn fn = plan->residual_jit.load(std::memory_order_acquire);
        if (fn != nullptr) {
            if (fn != ResJitFailedSentinel()) {
                const uint64_t compiled_sb = plan->residual_scope_bit.load(std::memory_order_acquire);
                if (compiled_sb == 0ULL || compiled_sb == known_scope_bit) {
                    return fn(root_trig, scope);
                }
            }
        } else {
            const uint32_t hits = plan->residual_hits.fetch_add(1u, std::memory_order_relaxed) + 1u;
            if (hits == kResJitHotThreshold) {
                ckit::jit::JitBoolTriggerFn compiled = TryCompileBilinearResidualJitEx(root_trig, plan, true, known_scope_bit);
                if (compiled) return compiled(root_trig, scope);
            }
        }
    }
    if (plan->pure_a_cnt > 0u && !EvalChildIndices(root_trig, plan->pure_a_idx, plan->pure_a_cnt, scope)) return 0u;
    if (plan->pure_b_cnt > 0u && !EvalChildIndices(root_trig, plan->pure_b_idx, plan->pure_b_cnt, scope)) return 0u;
    if (plan->mixed_cnt > 0u && !EvalChildIndices(root_trig, plan->mixed_idx, plan->mixed_cnt, scope)) return 0u;
    return 1u;
}

// Residual evaluator when BOTH pure_owner AND pure_b are already hoisted (evaluates pure_a + mixed)
static inline uint8_t EvalBilinearResidualNoCountry(const uint8_t* root_trig,
                                                    const BilinearPlan* plan,
                                                    void* scope,
                                                    uint64_t known_scope_bit = 0ULL) noexcept {
    const uint32_t res_cnt = static_cast<uint32_t>(plan->pure_a_cnt) +
                             static_cast<uint32_t>(plan->mixed_cnt);
    if (res_cnt == 0u) return 1u;
    if (res_cnt == 1u) {
        void* const* ch = *reinterpret_cast<void* const* const*>(root_trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
        if (!ch || cnt <= 0) return 1u;
        const int32_t ci = (plan->pure_a_cnt > 0u) ? static_cast<int32_t>(plan->pure_a_idx[0])
                                                   : static_cast<int32_t>(plan->mixed_idx[0]);
        if (ci >= cnt) return 0u;
        return EvalSingleChildKnownScope(ch[ci], scope, known_scope_bit);
    }
    if (res_cnt >= 2u && res_cnt <= 64u) {
        ckit::jit::JitBoolTriggerFn fn = plan->residual_am_jit.load(std::memory_order_acquire);
        if (fn != nullptr) {
            if (fn != ResJitFailedSentinel()) {
                const uint64_t compiled_sb = plan->residual_am_scope_bit.load(std::memory_order_acquire);
                if (compiled_sb == 0ULL || compiled_sb == known_scope_bit) {
                    return fn(root_trig, scope);
                }
            }
        } else {
            const uint32_t hits = plan->residual_am_hits.fetch_add(1u, std::memory_order_relaxed) + 1u;
            if (hits == kResJitHotThreshold) {
                ckit::jit::JitBoolTriggerFn compiled = TryCompileBilinearResidualJitEx(root_trig, plan, false, known_scope_bit);
                if (compiled) return compiled(root_trig, scope);
            }
        }
    }
    if (plan->pure_a_cnt > 0u && !EvalChildIndices(root_trig, plan->pure_a_idx, plan->pure_a_cnt, scope)) return 0u;
    if (plan->mixed_cnt > 0u && !EvalChildIndices(root_trig, plan->mixed_idx, plan->mixed_cnt, scope)) return 0u;
    return 1u;
}

// Evaluate inner children of pure_B / pure_owner CScopeChangeTrigger clauses directly on target scope
static inline bool EvalScopedInnerIndices(const uint8_t* root_trig,
                                          const uint8_t* idx_list,
                                          uint8_t idx_cnt,
                                          void* target_scope) noexcept {
    const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(root_trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (!ch || cnt <= 0) return true;
    for (uint8_t i = 0; i < idx_cnt; ++i) {
        const int32_t ci = static_cast<int32_t>(idx_list[i]);
        if (ci >= cnt) return false;
        void* sc_trig = const_cast<uint8_t*>(ch[ci]);
        if (stellaris_sim::FastEvalAndDirect(sc_trig, target_scope) == 0u) return false;
    }
    return true;
}

// Evaluate pure_B clauses (supports BOTH direct `from={...}` and wrapped pure-B `OR`/`NOR`/chained `from`!)
static inline bool EvalPureBIndices(const uint8_t* root_trig,
                                    const BilinearPlan* plan,
                                    uint8_t* sc_b_bytes) noexcept {
    if (!plan || plan->pure_b_cnt == 0u) return true;
    if (plan->pure_b_wrap_mask == 0ULL) {
        return EvalScopedInnerIndices(root_trig, plan->pure_b_idx, plan->pure_b_cnt, sc_b_bytes);
    }
    const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(root_trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (!ch || cnt <= 0) return true;

    LightEventScope sc_wrap;
    bool wrap_init = false;
    bool ok = true;
    for (uint8_t i = 0u; i < plan->pure_b_cnt; ++i) {
        const int32_t ci = static_cast<int32_t>(plan->pure_b_idx[i]);
        if (ci >= cnt) { ok = false; break; }
        void* child = const_cast<uint8_t*>(ch[ci]);
        if ((plan->pure_b_wrap_mask & (1ULL << i)) == 0ULL) {
            if (stellaris_sim::FastEvalAndDirect(child, sc_b_bytes) == 0u) { ok = false; break; }
        } else {
            if (!wrap_init) {
                const uint32_t b_cid = *reinterpret_cast<const uint32_t*>(sc_b_bytes + 0x10u);
                InitCountryScopePod(sc_wrap, b_cid);
                *reinterpret_cast<void**>(sc_wrap.bytes() + 0x38u) = sc_b_bytes; // from = sc_b (!= sc_wrap)
                *reinterpret_cast<uint32_t*>(sc_wrap.bytes() + 0x24u) = *reinterpret_cast<const uint32_t*>(sc_b_bytes + 0x24u);
                *reinterpret_cast<uint32_t*>(sc_wrap.bytes() + 0x68u) = *reinterpret_cast<const uint32_t*>(sc_b_bytes + 0x68u);
                wrap_init = true;
            }
            if (stellaris_sim::FastEvalChildDirect(child, sc_wrap.bytes()) == 0u) { ok = false; break; }
        }
    }
    if (wrap_init) TeardownLightScope(sc_wrap);
    return ok;
}

// COpinionModifier::EvaluateTrigger + 0x007D6A57 Bilinear Opinion Loop
using FnOpModEvalTrig = uint8_t(__fastcall*)(const uint8_t* mod, void* scope);
using FnOpModEvalVal  = int64_t*(__fastcall*)(const uint8_t* mod, int64_t* out_val, void* scope);

FnOpModEvalTrig g_orig_opmod_eval_trig = nullptr;
FnOpModEvalVal  g_fn_opmod_eval_val    = nullptr;
uintptr_t       g_opmod_db_slot        = 0u;

// Per-epoch lock-free unary bitmask caches for up to 2048 countries x 1024 opinion modifiers
constexpr uint32_t kOpCountryCap   = 2048u;
constexpr uint32_t kRivalBitWords  = kOpCountryCap / 64u;
constexpr int32_t  kOpModBitCap    = 1024;
constexpr int32_t  kOpModBitWords  = kOpModBitCap / 64;
constexpr int32_t  kOpModFlatCap   = 1024;
static_assert(kOpCountryCap == kRivalBitWords * 64u, "kOpCountryCap must be a multiple of 64");
static_assert(kOpModBitCap == kOpModBitWords * 64, "kOpModBitCap must be a multiple of 64");

// Direct-indexed flat plan cache for opinion modifiers (0=empty, 1=building, 2=ready, 3=ineligible)
BilinearPlan                                 g_opmod_plans[kOpModFlatCap]{};
alignas(64) std::atomic<uint8_t>             g_opmod_plan_state[kOpModFlatCap]{};
// 0 = uninitialized, 1 = ineligible sentinel, else = immutable const BilinearPlan* for session
alignas(64) std::atomic<const BilinearPlan*> g_opmod_plan_fast[kOpModFlatCap]{};
bool                                         g_opmod_zero_mtth_fold = false;

static __forceinline const BilinearPlan* OpModPlanIneligibleSentinel() noexcept {
    return reinterpret_cast<const BilinearPlan*>(static_cast<uintptr_t>(1u));
}

// 0-RVA verify that COpinionModifier::GetValue (0x0077AD70) delegates to MTTH_EvalList(mod+0x80, out, scope)
static bool VerifyOpModZeroMtthFold(uintptr_t opmod_val_va, uintptr_t mtth_eval_va) noexcept {
    if (!opmod_val_va || !mtth_eval_va) return false;
    uint8_t buf[0x180u]{};
    if (!perf_hook::SafeReadBytes(opmod_val_va, buf, sizeof(buf))) return false;
    for (size_t i = 0x100u; i + 18u <= sizeof(buf); ++i) {
        // 48 8D 8E 80 00 00 00 ... E8 <rel32>
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Eu &&
            buf[i + 3u] == 0x80u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
            for (size_t j = i + 7u; j + 5u <= sizeof(buf) && j < i + 20u; ++j) {
                if (buf[j] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + j + 1u, 4u);
                    if (opmod_val_va + j + 5u + static_cast<intptr_t>(rel) == mtth_eval_va) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

const BilinearPlan* GetOrBuildOpModPlan(int32_t idx, const uint8_t* trig) noexcept {
    if (!trig) return nullptr;
    if (idx < 0 || idx >= kOpModFlatCap) return GetOrBuildBilinearPlan(trig);

    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    const uint8_t st = g_opmod_plan_state[idx].load(std::memory_order_acquire);
    if (st == 2u) {
        const BilinearPlan& p = g_opmod_plans[idx];
        if (p.trig_ptr == trig && p.reset_gen == cur_gen &&
            p.children_ptr == *reinterpret_cast<const void* const*>(trig + 0x80u) &&
            p.child_count == *reinterpret_cast<const int32_t*>(trig + 0x8Cu)) {
            g_opmod_plan_fast[idx].store(&p, std::memory_order_release);
            return &p;
        }
        return GetOrBuildBilinearPlan(trig);
    }
    if (st == 3u) {
        if (g_opmod_plans[idx].trig_ptr == trig && g_opmod_plans[idx].reset_gen == cur_gen) {
            g_opmod_plan_fast[idx].store(OpModPlanIneligibleSentinel(), std::memory_order_release);
            return nullptr;
        }
        return GetOrBuildBilinearPlan(trig);
    }
    if (st == 0u) {
        uint8_t expected = 0u;
        if (g_opmod_plan_state[idx].compare_exchange_strong(expected, 1u, std::memory_order_acq_rel)) {
            if (BuildBilinearPlanInto(trig, cur_gen, g_opmod_plans[idx])) {
                g_opmod_plan_state[idx].store(2u, std::memory_order_release);
                g_opmod_plan_fast[idx].store(&g_opmod_plans[idx], std::memory_order_release);
                return &g_opmod_plans[idx];
            }
            g_opmod_plans[idx].trig_ptr  = trig;
            g_opmod_plans[idx].reset_gen = cur_gen;
            g_opmod_plan_state[idx].store(3u, std::memory_order_release);
            g_opmod_plan_fast[idx].store(OpModPlanIneligibleSentinel(), std::memory_order_release);
            return nullptr;
        }
    }
    return GetOrBuildBilinearPlan(trig);
}

static __forceinline const BilinearPlan* GetOpModPlanFastInline(int32_t idx, const uint8_t* trig) noexcept {
    const BilinearPlan* p = g_opmod_plan_fast[idx].load(std::memory_order_acquire);
    if (!p) {
        p = trig ? GetOrBuildOpModPlan(idx, trig) : nullptr;
        if (!p) {
            g_opmod_plan_fast[idx].store(OpModPlanIneligibleSentinel(), std::memory_order_release);
            return nullptr;
        }
        return p;
    }
    return (p == OpModPlanIneligibleSentinel()) ? nullptr : p;
}

struct alignas(64) OpUnaryMaskEntry {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              country_id{0u};
    uint32_t              pad{0u};
    uint64_t              mask[kOpModBitWords]{};
};
OpUnaryMaskEntry* g_op_mask_a = nullptr;
OpUnaryMaskEntry* g_op_mask_b = nullptr;

// CountAllyRivals (0x007FCB00): counts eff_ally = holder(ally)->+0x10 in holder(A)
// where (rel(eff_ally -> B)+0x120) & 0x60 != 0.
using FnCountAllyRivals = int32_t(__fastcall*)(const uint8_t* country_a, const uint8_t* country_b);
FnCountAllyRivals g_orig_count_ally_rivals = nullptr;

constexpr uint32_t kAllyListInlineMax = 32u;

struct alignas(64) Rival60OutBitsetEntry {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              country_id{0u};
    uint8_t               overflow{0u};
    uint8_t               has_any{0u};
    uint16_t              pad{0u};
    uint64_t              bits[kRivalBitWords]{};
};

struct alignas(64) AllyListEntry {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              country_id{0u};
    uint8_t               overflow{0u};
    uint8_t               count{0u};
    uint16_t              pad{0u};
    uint32_t              eff_ally_ids[kAllyListInlineMax]{};
};

struct alignas(32) AllyRivalsL2Slot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              a_id{0u};
    uint32_t              b_id{0u};
    int32_t               count{0};
    uint32_t              pad[3]{};
};

Rival60OutBitsetEntry* g_rival60_out_table = nullptr;
AllyListEntry*         g_ally_list_table   = nullptr;
alignas(64) AllyRivalsL2Slot g_ally_rivals_l2[4096u]{};

bool TestRival60OutBit(uint32_t eff_cid,
                       uint32_t ep,
                       uint32_t b_word,
                       uint64_t b_bit,
                       bool& out_hit) noexcept {
    const uint32_t cidx = eff_cid & 0xFFFFFFu;
    if (cidx >= kOpCountryCap || !g_rival60_out_table || !g_country_pool_slot) return false;

    Rival60OutBitsetEntry& e = g_rival60_out_table[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee  = e.epoch;
        const uint32_t ec  = e.country_id;
        const uint8_t  ov  = e.overflow;
        const uint8_t  any = e.has_any;
        const uint64_t bw  = (ov == 0u && any != 0u) ? e.bits[b_word] : 0ull;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) == s1 && ee == ep && ec == eff_cid) {
            if (ov != 0u) return false;
            out_hit = (any != 0u && ((bw & b_bit) != 0ull));
            return true;
        }
    }

    const uint8_t* country = ResolvePoolHitOnly(g_country_pool_slot, eff_cid, 0x20u);
    if (!country) return false;

    uint64_t local_bits[kRivalBitWords]{};
    uint8_t  overflow = 0u;
    uint8_t  has_any  = 0u;

    const int32_t rel_cnt = *reinterpret_cast<const int32_t*>(country + 0x3024u + g_country_hi_delta);
    const int32_t key_cnt = *reinterpret_cast<const int32_t*>(country + 0x306Cu + g_country_hi_delta);
    if (rel_cnt < 0 || rel_cnt != key_cnt) {
        overflow = 1u;
    } else if (rel_cnt > 0) {
        const uint8_t* const* rels = *reinterpret_cast<const uint8_t* const* const*>(country + 0x3018u + g_country_hi_delta);
        const uint32_t*       keys = *reinterpret_cast<const uint32_t* const*>(country + 0x3060u + g_country_hi_delta);
        const uint8_t*        self_owner = *reinterpret_cast<const uint8_t* const*>(country + 0x3008u + g_country_hi_delta);
        if (!rels || !keys || self_owner != country) {
            overflow = 1u;
        } else {
            for (int32_t i = 0; i < rel_cnt; ++i) {
                const uint8_t* rel = rels[i];
                if (!rel) { overflow = 1u; break; }
                // Verified 0x007FCBC6: test byte ptr [rax + 0x120], 0x60
                if (((*reinterpret_cast<const uint8_t*>(rel + 0x120u)) & 0x60u) == 0u) continue;
                const uint32_t tid = *reinterpret_cast<const uint32_t*>(rel + 0x0Cu);
                if (keys[i] != tid) { overflow = 1u; break; }
                const uint8_t* target = ResolvePoolHitOnly(g_country_pool_slot, tid, 0x20u);
                if (!target) { overflow = 1u; break; }
                if (target == country) continue; // self-exclusion matching 0x0BC22B5
                const uint32_t tidx = tid & 0xFFFFFFu;
                if (tidx >= kOpCountryCap) { overflow = 1u; break; }
                local_bits[tidx >> 6u] |= (1ull << (tidx & 63u));
                has_any = 1u;
            }
        }
    }

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch      = ep;
        e.country_id = eff_cid;
        e.overflow   = overflow;
        e.has_any    = has_any;
        if (overflow == 0u && has_any != 0u) {
            std::memcpy(e.bits, local_bits, sizeof(local_bits));
        }
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }

    if (overflow != 0u) return false;
    out_hit = (has_any != 0u && ((local_bits[b_word] & b_bit) != 0ull));
    return true;
}

bool GetOrBuildAllyList(const uint8_t* country_a,
                        uint32_t ep,
                        uint32_t out_eff_ids[kAllyListInlineMax],
                        uint8_t& out_cnt) noexcept {
    if (!country_a || !g_ally_list_table || !g_country_pool_slot || !g_null_rel_holder_slot) return false;
    const uint32_t cid  = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
    const uint32_t cidx = cid & 0xFFFFFFu;
    if (cidx >= kOpCountryCap) return false;

    AllyListEntry& e = g_ally_list_table[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee = e.epoch;
        const uint32_t ec = e.country_id;
        const uint8_t  ov = e.overflow;
        const uint8_t  cn = e.count;
        uint32_t local_ids[kAllyListInlineMax]{};
        if (ee == ep && ec == cid && ov == 0u && cn > 0u && cn <= kAllyListInlineMax) {
            std::memcpy(local_ids, e.eff_ally_ids, static_cast<size_t>(cn) * sizeof(uint32_t));
        }
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) == s1 && ee == ep && ec == cid && cn <= kAllyListInlineMax) {
            if (ov != 0u) return false;
            out_cnt = cn;
            if (cn > 0u) std::memcpy(out_eff_ids, local_ids, static_cast<size_t>(cn) * sizeof(uint32_t));
            return true;
        }
    }

    uint32_t local_ids[kAllyListInlineMax]{};
    uint8_t  overflow = 0u;
    uint8_t  out_n    = 0u;

    const uint8_t* holder_a = *reinterpret_cast<const uint8_t* const*>(country_a + 0x2F10u + g_country_hi_delta);
    if (!holder_a || !CallVtableBool(holder_a, 0x88u)) {
        holder_a = *reinterpret_cast<const uint8_t* const*>(g_null_rel_holder_slot);
    }
    if (!holder_a) {
        overflow = 1u;
    } else {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(holder_a + 0x34u);
        if (cnt < 0 || cnt > static_cast<int32_t>(kAllyListInlineMax)) {
            overflow = 1u;
        } else if (cnt > 0) {
            const uint32_t* ids = *reinterpret_cast<const uint32_t* const*>(holder_a + 0x28u);
            if (!ids) {
                overflow = 1u;
            } else {
                for (int32_t i = 0; i < cnt; ++i) {
                    const uint8_t* ally = ResolvePoolHitOnly(g_country_pool_slot, ids[i], 0x20u);
                    if (!ally) { overflow = 1u; break; }
                    const uint8_t* ha = *reinterpret_cast<const uint8_t* const*>(ally + 0x2F10u + g_country_hi_delta);
                    if (!ha || !CallVtableBool(ha, 0x88u)) {
                        ha = *reinterpret_cast<const uint8_t* const*>(g_null_rel_holder_slot);
                    }
                    const uint8_t* eff = ha ? *reinterpret_cast<const uint8_t* const*>(ha + 0x10u) : nullptr;
                    if (!eff) { overflow = 1u; break; }
                    const uint32_t eff_cid = *reinterpret_cast<const uint32_t*>(eff + 0x20u);
                    if ((eff_cid & 0xFFFFFFu) >= kOpCountryCap ||
                        ResolvePoolHitOnly(g_country_pool_slot, eff_cid, 0x20u) != eff) {
                        overflow = 1u;
                        break;
                    }
                    local_ids[out_n++] = eff_cid;
                }
            }
        }
    }

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch      = ep;
        e.country_id = cid;
        e.overflow   = overflow;
        e.count      = out_n;
        if (overflow == 0u && out_n > 0u) {
            std::memcpy(e.eff_ally_ids, local_ids, static_cast<size_t>(out_n) * sizeof(uint32_t));
        }
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }

    if (overflow != 0u) return false;
    out_cnt = out_n;
    if (out_n > 0u) std::memcpy(out_eff_ids, local_ids, static_cast<size_t>(out_n) * sizeof(uint32_t));
    return true;
}

int32_t __fastcall DetourCountAllyRivals(const uint8_t* country_a, const uint8_t* country_b) noexcept {
    if (!country_a || !country_b || !g_rival60_out_table || !g_ally_list_table ||
        !g_country_pool_slot || !g_null_rel_holder_slot || !g_null_country_rel_slot) {
        return g_orig_count_ally_rivals(country_a, country_b);
    }
    if (!stellaris_deep::IsInOpinionReadOnlyContext()) {
        return g_orig_count_ally_rivals(country_a, country_b);
    }

    // Guard against null relation ever having 0x60 bits set (always 0 in vanilla)
    const uint8_t* null_rel = *reinterpret_cast<const uint8_t* const*>(g_null_country_rel_slot);
    if (null_rel && (((*reinterpret_cast<const uint8_t*>(null_rel + 0x120u)) & 0x60u) != 0u)) {
        return g_orig_count_ally_rivals(country_a, country_b);
    }

    const uint32_t a_id  = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
    const uint32_t b_id  = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);
    const uint32_t b_idx = b_id & 0xFFFFFFu;
    if ((a_id & 0xFFFFFFu) >= kOpCountryCap || b_idx >= kOpCountryCap) {
        return g_orig_count_ally_rivals(country_a, country_b);
    }
    if (ResolvePoolHitOnly(g_country_pool_slot, b_id, 0x20u) != country_b) {
        return g_orig_count_ally_rivals(country_a, country_b);
    }

    const uint32_t ep = stellaris_deep::GetOpinionEpoch();
    const uint32_t h  = ((a_id * 2654435761u) ^ (b_id * 2246822519u) ^ (b_id >> 8u)) & 4095u;
    AllyRivalsL2Slot& l2 = g_ally_rivals_l2[h];
    {
        const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) == 0u && s1 != 0u) {
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t lep = l2.epoch;
            const uint32_t la  = l2.a_id;
            const uint32_t lb  = l2.b_id;
            const int32_t  lc  = l2.count;
            std::atomic_thread_fence(std::memory_order_acquire);
            if (l2.seq.load(std::memory_order_relaxed) == s1 &&
                lep == ep && la == a_id && lb == b_id) {
                return lc;
            }
        }
    }

    uint32_t eff_allies[kAllyListInlineMax]{};
    uint8_t  ally_cnt = 0u;
    if (!GetOrBuildAllyList(country_a, ep, eff_allies, ally_cnt)) {
        return g_orig_count_ally_rivals(country_a, country_b);
    }

    int32_t sum = 0;
    if (ally_cnt > 0u) {
        const uint32_t b_word = b_idx >> 6u;
        const uint64_t b_bit  = 1ull << (b_idx & 63u);
        for (uint8_t i = 0u; i < ally_cnt; ++i) {
            if (eff_allies[i] == b_id) continue; // self-exclusion matching 0x0BC22B5
            bool hit = false;
            if (!TestRival60OutBit(eff_allies[i], ep, b_word, b_bit, hit)) {
                return g_orig_count_ally_rivals(country_a, country_b);
            }
            if (hit) ++sum;
        }
    }

    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.epoch = ep; l2.a_id = a_id; l2.b_id = b_id; l2.count = sum;
        std::atomic_thread_fence(std::memory_order_release);
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    return sum;
}

// Per-country rival bitset cache for CountMutualRivals (0x0076B9F0)
// Dynamically heap-allocated (2048 entries x 320B = 640KB, zero .bss bloat)
using FnCountMutualRivals = int32_t(__fastcall*)(const uint8_t* rel_holder_a, const uint8_t* country_b);
FnCountMutualRivals g_orig_count_mutual_rivals = nullptr;

struct alignas(64) RivalBitsetEntry {
    std::atomic<uint32_t> seq{0u};       // odd = writer active, even (!=0) = valid snapshot
    uint32_t              epoch{0u};
    uint32_t              country_id{0u};
    uint8_t               overflow{0u};  // 1 if rival idx >= kOpCountryCap, unresolved, dup, or non-parallel
    uint8_t               has_any{0u};   // 1 if at least one rival bit is set
    uint16_t              pad{0u};
    uint64_t              bits[kRivalBitWords]{};
};
RivalBitsetEntry* g_rival_bitset_table = nullptr;

bool GetOrBuildRivalBitset(const uint8_t* country,
                           uint32_t ep,
                           uint64_t out_bits[kRivalBitWords],
                           bool& out_has_any) noexcept {
    if (!country || !g_rival_bitset_table || !g_country_pool_slot) return false;
    const uint32_t cid  = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    const uint32_t cidx = cid & 0xFFFFFFu;
    if (cidx >= kOpCountryCap) return false;

    RivalBitsetEntry& e = g_rival_bitset_table[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee  = e.epoch;
        const uint32_t ec  = e.country_id;
        const uint8_t  ov  = e.overflow;
        const uint8_t  any = e.has_any;
        if (ee == ep && ec == cid) {
            if (ov != 0u) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) return false;
            } else if (any == 0u) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) {
                    out_has_any = false;
                    return true;
                }
            } else {
                uint64_t local_bits[kRivalBitWords];
                std::memcpy(local_bits, e.bits, sizeof(local_bits));
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) {
                    std::memcpy(out_bits, local_bits, sizeof(local_bits));
                    out_has_any = true;
                    return true;
                }
            }
        }
    }

    uint64_t local_bits[kRivalBitWords]{};
    uint8_t  overflow = 0u;
    uint8_t  has_any  = 0u;

    const int32_t rel_cnt = *reinterpret_cast<const int32_t*>(country + 0x3024u + g_country_hi_delta);
    const int32_t key_cnt = *reinterpret_cast<const int32_t*>(country + 0x306Cu + g_country_hi_delta);
    if (rel_cnt < 0 || rel_cnt != key_cnt) {
        overflow = 1u;
    } else if (rel_cnt > 0) {
        const uint8_t* const* rels = *reinterpret_cast<const uint8_t* const* const*>(country + 0x3018u + g_country_hi_delta);
        const uint32_t*       keys = *reinterpret_cast<const uint32_t* const*>(country + 0x3060u + g_country_hi_delta);
        const uint8_t*        self_owner = *reinterpret_cast<const uint8_t* const*>(country + 0x3008u + g_country_hi_delta);
        if (!rels || !keys || self_owner != country) {
            overflow = 1u;
        } else {
            for (int32_t i = 0; i < rel_cnt; ++i) {
                const uint8_t* rel = rels[i];
                if (!rel) { overflow = 1u; break; }
                // Bit 5 (0x20) of CRelation+0x120 is the rival flag (verified 0x076BA79 / 0x076BAD0)
                if (((*reinterpret_cast<const uint32_t*>(rel + 0x120u)) & 0x20u) == 0u) continue;
                const uint32_t tid = *reinterpret_cast<const uint32_t*>(rel + 0x0Cu);
                if (keys[i] != tid) { overflow = 1u; break; }
                const uint8_t* target = ResolvePoolHitOnly(g_country_pool_slot, tid, 0x20u);
                if (!target) { overflow = 1u; break; }
                if (target == country) continue; // self-exclusion (0x076BA74 & 0x0BC22B5)
                const uint32_t tidx = tid & 0xFFFFFFu;
                if (tidx >= kOpCountryCap) { overflow = 1u; break; }
                const uint64_t mask = 1ull << (tidx & 63u);
                if ((local_bits[tidx >> 6u] & mask) != 0ull) { overflow = 1u; break; }
                local_bits[tidx >> 6u] |= mask;
                has_any = 1u;
            }
        }
    }

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch      = ep;
        e.country_id = cid;
        e.overflow   = overflow;
        e.has_any    = has_any;
        if (overflow == 0u && has_any != 0u) {
            std::memcpy(e.bits, local_bits, sizeof(local_bits));
        }
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }

    if (overflow != 0u) return false;
    out_has_any = (has_any != 0u);
    if (out_has_any) std::memcpy(out_bits, local_bits, sizeof(local_bits));
    return true;
}

int32_t __fastcall DetourCountMutualRivals(const uint8_t* rel_holder_a, const uint8_t* country_b) noexcept {
    if (!rel_holder_a || !country_b || !g_rival_bitset_table ||
        !g_country_pool_slot || !g_null_rel_holder_slot || !g_null_country_rel_slot) {
        return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    }
    if (!stellaris_deep::IsInOpinionReadOnlyContext()) {
        return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    }

    // Quick empty exit matching 0x076BA1E (country_b has zero relations)
    if (*reinterpret_cast<const int32_t*>(country_b + 0x3024u + g_country_hi_delta) <= 0) return 0;

    // Guard against null relation ever having rival bit set (always 0 in vanilla)
    const uint8_t* null_rel = *reinterpret_cast<const uint8_t* const*>(g_null_country_rel_slot);
    if (null_rel && (((*reinterpret_cast<const uint32_t*>(null_rel + 0x120u)) & 0x20u) != 0u)) {
        return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    }

    const uint32_t ep = stellaris_deep::GetOpinionEpoch();
    uint64_t bits_b[kRivalBitWords];
    bool     has_b = false;
    if (!GetOrBuildRivalBitset(country_b, ep, bits_b, has_b)) {
        return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    }
    if (!has_b) return 0;

    // Resolve effective_country_a verbatim per 0x076BA87..0x076BAAF
    const uint8_t* owner_a = *reinterpret_cast<const uint8_t* const*>(rel_holder_a + 0x10u);
    if (!owner_a) return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    const uint8_t* holder_a = *reinterpret_cast<const uint8_t* const*>(owner_a + 0x2F10u + g_country_hi_delta);
    if (!holder_a || !CallVtableBool(holder_a, 0x88u)) {
        holder_a = *reinterpret_cast<const uint8_t* const*>(g_null_rel_holder_slot);
    }
    const uint8_t* eff_a = holder_a ? *reinterpret_cast<const uint8_t* const*>(holder_a + 0x10u) : nullptr;
    if (!eff_a) return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    if (*reinterpret_cast<const int32_t*>(eff_a + 0x3024u + g_country_hi_delta) <= 0) return 0;

    uint64_t bits_a[kRivalBitWords];
    bool     has_a = false;
    if (!GetOrBuildRivalBitset(eff_a, ep, bits_a, has_a)) {
        return g_orig_count_mutual_rivals(rel_holder_a, country_b);
    }
    if (!has_a) return 0;

    uint32_t sum = 0u;
    for (uint32_t w = 0u; w < kRivalBitWords; ++w) {
        const uint64_t both = bits_a[w] & bits_b[w];
        if (both != 0ull) sum += PopCount64Swar(both);
    }
    return static_cast<int32_t>(sum);
}

// CRelationHolder::CountMutualPactPartners (0x0076BC00): counts C != B in B->relations
// where (B, owner_a in holder(C)) || (C in holder(owner_a) && C in holder(B)).
using FnCountMutualPacts = int32_t(__fastcall*)(const uint8_t* rel_holder_a, const uint8_t* country_b);
FnCountMutualPacts g_orig_count_mutual_pacts = nullptr;

struct alignas(64) PactOutBitsetEntry {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              country_id{0u};
    uint8_t               overflow{0u};
    uint8_t               has_any{0u};
    uint16_t              pad{0u};
    uint64_t              bits[kRivalBitWords]{};
};

struct alignas(64) PactRelBitsetEntry {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              country_id{0u};
    uint8_t               overflow{0u};
    uint8_t               rev_has_any{0u};
    uint16_t              pad{0u};
    uint64_t              rel_bits[kRivalBitWords]{};
    uint64_t              rev_bits[kRivalBitWords]{};
};

struct alignas(32) MutualPactL2Slot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    uint32_t              a_id{0u};
    uint32_t              b_id{0u};
    int32_t               count{0};
    uint32_t              pad[3]{};
};

PactOutBitsetEntry* g_pact_out_table = nullptr;
PactRelBitsetEntry* g_pact_rel_table = nullptr;
alignas(64) MutualPactL2Slot g_mutual_pact_l2[4096u]{};

bool GetOrBuildPactOutBitset(const uint8_t* country,
                             uint32_t ep,
                             uint64_t out_bits[kRivalBitWords],
                             bool& out_has_any) noexcept {
    if (!country || !g_pact_out_table || !g_country_pool_slot || !g_null_rel_holder_slot) return false;
    const uint32_t cid  = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    const uint32_t cidx = cid & 0xFFFFFFu;
    if (cidx >= kOpCountryCap) return false;

    PactOutBitsetEntry& e = g_pact_out_table[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee  = e.epoch;
        const uint32_t ec  = e.country_id;
        const uint8_t  ov  = e.overflow;
        const uint8_t  any = e.has_any;
        if (ee == ep && ec == cid) {
            if (ov != 0u) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) return false;
            } else if (any == 0u) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) {
                    out_has_any = false;
                    return true;
                }
            } else {
                uint64_t local_bits[kRivalBitWords];
                std::memcpy(local_bits, e.bits, sizeof(local_bits));
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) {
                    std::memcpy(out_bits, local_bits, sizeof(local_bits));
                    out_has_any = true;
                    return true;
                }
            }
        }
    }

    uint64_t local_bits[kRivalBitWords]{};
    uint8_t  overflow = 0u;
    uint8_t  has_any  = 0u;

    const uint8_t* holder = *reinterpret_cast<const uint8_t* const*>(country + 0x2F10u + g_country_hi_delta);
    if (!holder || !CallVtableBool(holder, 0x88u)) {
        holder = *reinterpret_cast<const uint8_t* const*>(g_null_rel_holder_slot);
    }
    if (!holder) {
        overflow = 1u;
    } else {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(holder + 0x34u);
        if (cnt < 0) {
            overflow = 1u;
        } else if (cnt > 0) {
            const uint32_t* ids = *reinterpret_cast<const uint32_t* const*>(holder + 0x28u);
            if (!ids) {
                overflow = 1u;
            } else {
                for (int32_t i = 0; i < cnt; ++i) {
                    const uint32_t tid = ids[i];
                    if (ResolvePoolHitOnly(g_country_pool_slot, tid, 0x20u) == nullptr) continue;
                    const uint32_t tidx = tid & 0xFFFFFFu;
                    if (tidx >= kOpCountryCap) { overflow = 1u; break; }
                    local_bits[tidx >> 6u] |= (1ull << (tidx & 63u));
                    has_any = 1u;
                }
            }
        }
    }

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch      = ep;
        e.country_id = cid;
        e.overflow   = overflow;
        e.has_any    = has_any;
        if (overflow == 0u && has_any != 0u) {
            std::memcpy(e.bits, local_bits, sizeof(local_bits));
        }
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }

    if (overflow != 0u) return false;
    out_has_any = (has_any != 0u);
    if (out_has_any) std::memcpy(out_bits, local_bits, sizeof(local_bits));
    return true;
}

bool GetOrBuildPactRelBitset(const uint8_t* country_b,
                             uint32_t ep,
                             uint64_t out_rel_bits[kRivalBitWords],
                             uint64_t out_rev_bits[kRivalBitWords],
                             bool& out_rev_has_any) noexcept {
    if (!country_b || !g_pact_rel_table || !g_country_pool_slot) return false;
    const uint32_t bid  = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);
    const uint32_t bidx = bid & 0xFFFFFFu;
    if (bidx >= kOpCountryCap) return false;

    PactRelBitsetEntry& e = g_pact_rel_table[bidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee  = e.epoch;
        const uint32_t ec  = e.country_id;
        const uint8_t  ov  = e.overflow;
        const uint8_t  rev = e.rev_has_any;
        if (ee == ep && ec == bid) {
            if (ov != 0u) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) return false;
            } else {
                uint64_t lr[kRivalBitWords];
                uint64_t lv[kRivalBitWords];
                std::memcpy(lr, e.rel_bits, sizeof(lr));
                if (rev != 0u) std::memcpy(lv, e.rev_bits, sizeof(lv));
                std::atomic_thread_fence(std::memory_order_acquire);
                if (e.seq.load(std::memory_order_relaxed) == s1) {
                    std::memcpy(out_rel_bits, lr, sizeof(lr));
                    if (rev != 0u) std::memcpy(out_rev_bits, lv, sizeof(lv));
                    out_rev_has_any = (rev != 0u);
                    return true;
                }
            }
        }
    }

    uint64_t local_rel[kRivalBitWords]{};
    uint64_t local_rev[kRivalBitWords]{};
    uint8_t  overflow    = 0u;
    uint8_t  rev_has_any = 0u;

    const int32_t rel_cnt = *reinterpret_cast<const int32_t*>(country_b + 0x3024u + g_country_hi_delta);
    if (rel_cnt < 0) {
        overflow = 1u;
    } else if (rel_cnt > 0) {
        const uint8_t* const* rels = *reinterpret_cast<const uint8_t* const* const*>(country_b + 0x3018u + g_country_hi_delta);
        if (!rels) {
            overflow = 1u;
        } else {
            const uint32_t b_word = bidx >> 6u;
            const uint64_t b_bit  = 1ull << (bidx & 63u);
            for (int32_t i = 0; i < rel_cnt; ++i) {
                const uint8_t* rel = rels[i];
                if (!rel) { overflow = 1u; break; }
                const uint32_t cid = *reinterpret_cast<const uint32_t*>(rel + 0x0Cu);
                const uint8_t* cobj = ResolvePoolHitOnly(g_country_pool_slot, cid, 0x20u);
                if (!cobj) { overflow = 1u; break; }
                if (cobj == country_b) continue;
                const uint32_t cidx = cid & 0xFFFFFFu;
                if (cidx >= kOpCountryCap) { overflow = 1u; break; }
                const uint64_t mask = 1ull << (cidx & 63u);
                if ((local_rel[cidx >> 6u] & mask) != 0ull) { overflow = 1u; break; }
                local_rel[cidx >> 6u] |= mask;

                uint64_t c_out[kRivalBitWords]{};
                bool c_has = false;
                if (!GetOrBuildPactOutBitset(cobj, ep, c_out, c_has)) {
                    overflow = 1u;
                    break;
                }
                if (c_has && ((c_out[b_word] & b_bit) != 0ull)) {
                    local_rev[cidx >> 6u] |= mask;
                    rev_has_any = 1u;
                }
            }
        }
    }

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch       = ep;
        e.country_id  = bid;
        e.overflow    = overflow;
        e.rev_has_any = rev_has_any;
        if (overflow == 0u) {
            std::memcpy(e.rel_bits, local_rel, sizeof(local_rel));
            if (rev_has_any != 0u) std::memcpy(e.rev_bits, local_rev, sizeof(local_rev));
        }
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }

    if (overflow != 0u) return false;
    std::memcpy(out_rel_bits, local_rel, sizeof(local_rel));
    out_rev_has_any = (rev_has_any != 0u);
    if (out_rev_has_any) std::memcpy(out_rev_bits, local_rev, sizeof(local_rev));
    return true;
}

static inline bool TestPactOutBitByIdx(uint32_t cidx,
                                       uint32_t ep,
                                       uint32_t a_word,
                                       uint64_t a_bit,
                                       bool& out_set) noexcept {
    const PactOutBitsetEntry& e = g_pact_out_table[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee  = e.epoch;
        const uint8_t  ov  = e.overflow;
        const uint8_t  any = e.has_any;
        const uint64_t bw  = (any != 0u) ? e.bits[a_word] : 0ull;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) == s1 && ee == ep && ov == 0u) {
            out_set = ((bw & a_bit) != 0ull);
            return true;
        }
    }
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_country_pool_slot);
    if (!pool || cidx >= *reinterpret_cast<const uint32_t*>(pool + 0x20u)) return false;
    const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(pool + 0x18u);
    const uint8_t* cobj = *reinterpret_cast<const uint8_t* const*>(entries + static_cast<size_t>(cidx) * 16u + 8u);
    if (!cobj) return false;
    uint64_t c_out[kRivalBitWords]{};
    bool c_has = false;
    if (!GetOrBuildPactOutBitset(cobj, ep, c_out, c_has)) return false;
    out_set = (c_has && ((c_out[a_word] & a_bit) != 0ull));
    return true;
}

int32_t __fastcall DetourCountMutualPacts(const uint8_t* rel_holder_a, const uint8_t* country_b) noexcept {
    if (!rel_holder_a || !country_b || !g_pact_out_table || !g_pact_rel_table ||
        !g_country_pool_slot || !g_null_rel_holder_slot) {
        return g_orig_count_mutual_pacts(rel_holder_a, country_b);
    }
    if (!stellaris_deep::IsInOpinionReadOnlyContext()) {
        return g_orig_count_mutual_pacts(rel_holder_a, country_b);
    }
    if (*reinterpret_cast<const int32_t*>(country_b + 0x3024u + g_country_hi_delta) <= 0) return 0;

    const uint8_t* const owner_a = *reinterpret_cast<const uint8_t* const*>(rel_holder_a + 0x10u);
    if (!owner_a) return g_orig_count_mutual_pacts(rel_holder_a, country_b);

    const uint32_t a_id  = *reinterpret_cast<const uint32_t*>(owner_a + 0x20u);
    const uint32_t b_id  = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);
    const uint32_t a_idx = a_id & 0xFFFFFFu;
    const uint32_t b_idx = b_id & 0xFFFFFFu;
    if (a_idx >= kOpCountryCap || b_idx >= kOpCountryCap) {
        return g_orig_count_mutual_pacts(rel_holder_a, country_b);
    }
    if (ResolvePoolHitOnly(g_country_pool_slot, a_id, 0x20u) != owner_a ||
        ResolvePoolHitOnly(g_country_pool_slot, b_id, 0x20u) != country_b) {
        return g_orig_count_mutual_pacts(rel_holder_a, country_b);
    }

    const uint32_t ep = stellaris_deep::GetOpinionEpoch();
    const uint32_t h  = ((a_id * 2654435761u) ^ (b_id * 2246822519u) ^ (a_id >> 8u)) & 4095u;
    MutualPactL2Slot& l2 = g_mutual_pact_l2[h];
    {
        const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) == 0u && s1 != 0u) {
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t lep = l2.epoch;
            const uint32_t la  = l2.a_id;
            const uint32_t lb  = l2.b_id;
            const int32_t  lc  = l2.count;
            std::atomic_thread_fence(std::memory_order_acquire);
            if (l2.seq.load(std::memory_order_relaxed) == s1 &&
                lep == ep && la == a_id && lb == b_id) {
                return lc;
            }
        }
    }

    uint64_t rel_bits[kRivalBitWords]{};
    uint64_t rev_bits[kRivalBitWords]{};
    bool rev_has_any = false;
    if (!GetOrBuildPactRelBitset(country_b, ep, rel_bits, rev_bits, rev_has_any)) {
        return g_orig_count_mutual_pacts(rel_holder_a, country_b);
    }

    uint64_t out_a[kRivalBitWords]{};
    uint64_t out_b[kRivalBitWords]{};
    bool a_has = false;
    bool b_has = false;
    if (!GetOrBuildPactOutBitset(owner_a, ep, out_a, a_has) ||
        !GetOrBuildPactOutBitset(country_b, ep, out_b, b_has)) {
        return g_orig_count_mutual_pacts(rel_holder_a, country_b);
    }

    uint32_t sum = 0u;
    uint64_t cand2[kRivalBitWords]{};
    if (a_has && b_has) {
        for (uint32_t w = 0u; w < kRivalBitWords; ++w) {
            const uint64_t m = rel_bits[w] & out_b[w] & out_a[w];
            cand2[w] = m;
            if (m != 0ull) sum += PopCount64Swar(m);
        }
    }

    if (rev_has_any) {
        const uint32_t a_word = a_idx >> 6u;
        const uint64_t a_bit  = 1ull << (a_idx & 63u);
        for (uint32_t w = 0u; w < kRivalBitWords; ++w) {
            uint64_t rem = rev_bits[w] & ~cand2[w];
            while (rem != 0ull) {
                unsigned long bit = 0;
                _BitScanForward64(&bit, rem);
                rem &= (rem - 1ull);
                const uint32_t cidx = (w << 6u) + static_cast<uint32_t>(bit);
                bool a_in_c = false;
                if (!TestPactOutBitByIdx(cidx, ep, a_word, a_bit, a_in_c)) {
                    return g_orig_count_mutual_pacts(rel_holder_a, country_b);
                }
                if (a_in_c) ++sum;
            }
        }
    }

    const int32_t res = static_cast<int32_t>(sum);
    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.epoch = ep; l2.a_id = a_id; l2.b_id = b_id; l2.count = res;
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    return res;
}

// CDiplomaticAction::IsPossible (0x00A4D9E0) Memo +
// CActionMakeRival::IsPossible (0x00AEAA50) Cheap-Checks-First Reorder
using FnDiploActionPossible = uint8_t(__fastcall*)(const uint8_t* action);
using FnMakeRivalPossible   = uint8_t(__fastcall*)(const uint8_t* action, int32_t roll_arg);
using FnRelLookup           = const uint8_t*(__fastcall*)(const uint8_t* rel_mgr, const uint8_t* other);
using FnRivalCanTarget      = uint8_t(__fastcall*)(const uint8_t* country_a, const uint8_t* country_b);
using FnAiDiploEntry        = const uint8_t*(__fastcall*)(const uint8_t* ai_diplo, uint32_t recip_id);
using FnAiDiploAtt          = int32_t(__fastcall*)(const uint8_t* ai_diplo, const uint32_t* recip_id_ptr);

FnDiploActionPossible g_orig_diplo_action_possible  = nullptr;
FnDiploActionPossible g_fn_diplo_action_entry       = nullptr;
FnMakeRivalPossible   g_orig_make_rival_possible    = nullptr;
FnRelLookup           g_fn_make_rival_rel_lookup    = nullptr;
FnRivalCanTarget      g_fn_rival_can_target         = nullptr;
FnAiDiploEntry        g_fn_ai_diplo_entry           = nullptr;
FnAiDiploAtt          g_fn_ai_diplo_att             = nullptr;

struct DiploPossTlsSlot {
    const void* action_type = nullptr;
    uint32_t    actor_id    = 0u;
    uint32_t    recip_id    = 0u;
    uint32_t    epoch       = 0u;
    uint8_t     res         = 0u;
    uint8_t     pad[3]{};
};
thread_local DiploPossTlsSlot t_diplo_poss_tls[1024u]{};

struct alignas(32) DiploPossL2Slot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    const void*           action_type{nullptr};
    uint32_t              actor_id{0u};
    uint32_t              recip_id{0u};
    uint8_t               res{0u};
    uint8_t               pad[7]{};
};
alignas(64) DiploPossL2Slot g_diplo_poss_l2[4096u]{};

// Verified 0x00A4D9E0..0x00A4DD26: reads ONLY action+0x20 (actor_id), action+0x24 (recip_id),
uint8_t __fastcall DetourDiploActionPossible(const uint8_t* action) noexcept {
    if (!action) return g_orig_diplo_action_possible(action);
    if (!stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_diplo_action_possible(action);
    }
    const uint8_t* const action_type = *reinterpret_cast<const uint8_t* const*>(action + 0x40u);
    if (!action_type) return g_orig_diplo_action_possible(action);

    // Zero-modifier fast-out (0x00A4DC1F..0x00A4DC57)
    if (*reinterpret_cast<const int32_t*>(action_type + 0x61Cu) == 0) {
        return (*reinterpret_cast<const int64_t*>(action_type + 0x600u) > 0) ? 1u : 0u;
    }

    if (!stellaris_deep::IsInReadOnlyParForContext()) {
        return g_orig_diplo_action_possible(action);
    }

    const uint32_t actor_id = *reinterpret_cast<const uint32_t*>(action + 0x20u);
    const uint32_t recip_id = *reinterpret_cast<const uint32_t*>(action + 0x24u);
    const uint32_t ep       = stellaris_deep::GetDeepEpoch();
    const uintptr_t h_raw   = (reinterpret_cast<uintptr_t>(action_type) >> 6u) ^
                              (static_cast<uintptr_t>(actor_id) * 2654435761ull) ^
                              (static_cast<uintptr_t>(recip_id) * 0x9E3779B97F4A7C15ull);

    DiploPossTlsSlot& tsl = t_diplo_poss_tls[h_raw & 1023u];
    if (tsl.epoch == ep && tsl.action_type == action_type &&
        tsl.actor_id == actor_id && tsl.recip_id == recip_id) {
        return tsl.res;
    }

    DiploPossL2Slot& l2 = g_diplo_poss_l2[h_raw & 4095u];
    const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t lep = l2.epoch;
        const void*    lat = l2.action_type;
        const uint32_t la  = l2.actor_id;
        const uint32_t lr  = l2.recip_id;
        const uint8_t  lrs = l2.res;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (l2.seq.load(std::memory_order_relaxed) == s1 &&
            lep == ep && lat == action_type && la == actor_id && lr == recip_id) {
            tsl.action_type = action_type; tsl.actor_id = actor_id; tsl.recip_id = recip_id;
            tsl.epoch = ep; tsl.res = lrs;
            return lrs;
        }
    }

    const uint8_t res = g_orig_diplo_action_possible(action);
    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.epoch = ep; l2.action_type = action_type; l2.actor_id = actor_id; l2.recip_id = recip_id; l2.res = res;
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    tsl.action_type = action_type; tsl.actor_id = actor_id; tsl.recip_id = recip_id;
    tsl.epoch = ep; tsl.res = res;
    return res;
}

static bool DecodeMakeRivalHelpers(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x460u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;
    uintptr_t can_tgt = 0u;
    uintptr_t ai_ent  = 0u;
    uintptr_t ai_att  = 0u;
    for (size_t i = 0x200u; i + 20u <= sizeof(buf); ++i) {
        // 0x00AEACFB: 49 8B D1 49 8B C8 E8 <rel32> 84 C0
        if (!can_tgt &&
            buf[i] == 0x49u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xD1u &&
            buf[i + 3u] == 0x49u && buf[i + 4u] == 0x8Bu && buf[i + 5u] == 0xC8u &&
            buf[i + 6u] == 0xE8u && buf[i + 11u] == 0x84u && buf[i + 12u] == 0xC0u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 7u, 4u);
            can_tgt = fn_addr + i + 11u + static_cast<intptr_t>(rel);
        }
        // 0x00AEAD4B: 48 8B 89 A8 1F 00 00 8B 56 24 E8 <rel32> 80 B8 8A 00 00 00 00
        if (!ai_ent &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x89u &&
            buf[i + 3u] == 0xA8u && buf[i + 4u] == 0x1Fu && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 7u] == 0x8Bu && buf[i + 8u] == 0x56u && buf[i + 9u] == 0x24u &&
            buf[i + 10u] == 0xE8u && buf[i + 15u] == 0x80u && buf[i + 16u] == 0xB8u && buf[i + 17u] == 0x8Au) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 11u, 4u);
            ai_ent = fn_addr + i + 15u + static_cast<intptr_t>(rel);
        }
        // 0x00AEAE2D: 48 8B 89 A8 1F 00 00 48 8D 56 24 E8 <rel32> 83 F8 02
        if (!ai_att &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x89u &&
            buf[i + 3u] == 0xA8u && buf[i + 4u] == 0x1Fu && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Du && buf[i + 9u] == 0x56u && buf[i + 10u] == 0x24u &&
            buf[i + 11u] == 0xE8u && buf[i + 16u] == 0x83u && buf[i + 17u] == 0xF8u && buf[i + 18u] == 0x02u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 12u, 4u);
            ai_att = fn_addr + i + 16u + static_cast<intptr_t>(rel);
        }
    }
    if (!can_tgt || !ai_ent || !ai_att) return false;
    g_fn_rival_can_target = reinterpret_cast<FnRivalCanTarget>(can_tgt);
    g_fn_ai_diplo_entry   = reinterpret_cast<FnAiDiploEntry>(ai_ent);
    g_fn_ai_diplo_att     = reinterpret_cast<FnAiDiploAtt>(ai_att);
    return true;
}

// Verified 0x00AEAA50..0x00AEAED9: runs pure read-only O(1) rejections BEFORE 0x00A4D9E0 & 0x007FD7E0!
uint8_t __fastcall DetourMakeRivalPossible(const uint8_t* action, int32_t roll_arg) noexcept {
    if (!action || !stellaris_sim::IsScriptProfilerOffExport() ||
        !g_country_pool_slot || !g_null_country_slot || !g_null_rel_holder_slot || !g_gamestate_slot ||
        !g_fn_make_rival_rel_lookup || !g_fn_rival_can_target || !g_fn_ai_diplo_entry || !g_fn_ai_diplo_att ||
        (!g_orig_diplo_action_possible && !g_fn_diplo_action_entry)) {
        return g_orig_make_rival_possible(action, roll_arg);
    }

    const uint32_t actor_id = *reinterpret_cast<const uint32_t*>(action + 0x20u);
    const uint32_t recip_id = *reinterpret_cast<const uint32_t*>(action + 0x24u);
    const uint8_t* const country_a = ResolvePool(g_country_pool_slot, actor_id, 0x20u, g_null_country_slot);
    const uint8_t* const country_b = ResolvePool(g_country_pool_slot, recip_id, 0x20u, g_null_country_slot);

    const uint8_t* holder_b = *reinterpret_cast<const uint8_t* const*>(country_b + 0x2F10u + g_country_hi_delta);
    if (!holder_b || !CallVtableBool(holder_b, 0x88u)) {
        holder_b = *reinterpret_cast<const uint8_t* const*>(g_null_rel_holder_slot);
    }
    const uint8_t* const owner_b = *reinterpret_cast<const uint8_t* const*>(holder_b + 0x10u);
    const uint8_t* const rel     = g_fn_make_rival_rel_lookup(owner_b + 0x3000u + g_country_hi_delta, country_a);

    const bool a_flag7    = (((*reinterpret_cast<const uint32_t*>(country_a + 0x2EF0u + g_country_hi_delta)) >> 7u) & 1u) != 0u;
    const bool rel_flag14 = (((*reinterpret_cast<const uint32_t*>(rel + 0x120u)) >> 14u) & 1u) != 0u;

    // 0x00AEAB6F..0x00AEAB87
    if (a_flag7 && !rel_flag14) return 0u;

    auto eval_diplo_base = [&]() noexcept -> uint8_t {
        return g_orig_diplo_action_possible
               ? DetourDiploActionPossible(action)
               : g_fn_diplo_action_entry(action);
    };

    // Check both early-return-1 conditions (0x00AEABBD..0x00AEAC96)
    const uint8_t* const ctype_a = *reinterpret_cast<const uint8_t* const*>(country_a + 0x2EE8u + g_country_hi_delta);
    const uint8_t* const ctype_b = *reinterpret_cast<const uint8_t* const*>(country_b + 0x2EE8u + g_country_hi_delta);
    if (ctype_a && (((*reinterpret_cast<const uint32_t*>(ctype_a + 0x80u)) >> 10u) & 1u) != 0u &&
        ctype_b && (((*reinterpret_cast<const uint32_t*>(ctype_b + 0x80u)) >> 10u) & 1u) != 0u) {
        return eval_diplo_base();
    }
    const uint8_t* const gs     = *reinterpret_cast<const uint8_t* const*>(g_gamestate_slot);
    const uint8_t* const gal    = gs ? *reinterpret_cast<const uint8_t* const*>(gs + 0x550u) : nullptr;
    const uint8_t* const a_3578 = *reinterpret_cast<const uint8_t* const*>(country_a + 0x3578u + g_country_hi_delta);
    if (a_3578 && *reinterpret_cast<const int32_t*>(a_3578 + 0x24u) > 1 && gal) {
        const uint32_t fed_id = ((gal[0x350u] & 4u) != 0u)
                                ? 0xFFFFFFFFu
                                : *reinterpret_cast<const uint32_t*>(gal + 0x178u);
        if (fed_id == recip_id) {
            return eval_diplo_base();
        }
    }

    // Cheapest unconditional rejections FIRST (before 0x007FD7E0 & 0x00A4D9E0!):
    // Roll & country-type bit 8 check when !rel_flag14 (0x00AEAE42..0x00AEAEB8) — rejects ~95% in 2 cycles!
    if (!rel_flag14) {
        if (ctype_a && (((*reinterpret_cast<const uint32_t*>(ctype_a + 0x80u)) >> 8u) & 1u) != 0u) {
            if (!ctype_b || (((*reinterpret_cast<const uint32_t*>(ctype_b + 0x80u)) >> 8u) & 1u) == 0u) {
                return 0u;
            }
        }
        if ((roll_arg % 1000) >= 50) return 0u;
    }

    // Valid overlord check on B+0x2AB0 (0x00AEADAD..0x00AEADEA)
    const uint32_t ov_id = *reinterpret_cast<const uint32_t*>(country_b + 0x2AB0u + g_country_hi_delta);
    const uint8_t* const ov = ResolvePool(g_country_pool_slot, ov_id, 0x20u, g_null_country_slot);
    if (CallVtableBool(ov + 0x18u, 0x08u)) return 0u;

    // AI diplomacy attitude & flags (0x00AEAD4B..0x00AEAE40)
    const uint8_t* const ai_diplo = *reinterpret_cast<const uint8_t* const*>(country_a + 0x1FA8u);
    const uint8_t* const ent = g_fn_ai_diplo_entry(ai_diplo, recip_id);
    if (ent[0x8Au] != 0u) return 0u;
    if (ent[0x8Du] != 0u && ent[0x88u] == 0u) return 0u;
    uint32_t rid_local = recip_id;
    if (g_fn_ai_diplo_att(ai_diplo, &rid_local) != 2) return 0u;

    // CanTargetRival (0x007FD7E0)
    if (g_fn_rival_can_target(country_a, country_b) == 0u) return 0u;

    // Base CDiplomaticAction::IsPossible (memoized!)
    return eval_diplo_base();
}

uint8_t __fastcall DetourOpModEvalTrig(const uint8_t* mod, void* scope) noexcept {
    if (IsScriptProfilerOffFast() && mod && scope) {
        void* trig = *reinterpret_cast<void* const*>(mod + 0xE0u);
        if (trig) return stellaris_sim::FastEvalChildDirect(trig, scope);
    }
    return g_orig_opmod_eval_trig(mod, scope);
}

bool GetOrComputeOpMaskA(const uint8_t* country_a,
                         const uint8_t* const* mods,
                         int32_t mod_cnt,
                         uint32_t ep,
                         uint64_t out_mask[kOpModBitWords]) noexcept {
    if (!g_op_mask_a) return false;
    const uint32_t cid  = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
    const uint32_t cidx = cid & 0xFFFFFFu;
    if (cidx >= kOpCountryCap) return false;
    OpUnaryMaskEntry& e = g_op_mask_a[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee = e.epoch;
        const uint32_t ec = e.country_id;
        uint64_t lm[kOpModBitWords];
        if (ee == ep && ec == cid) {
            std::memcpy(lm, e.mask, sizeof(lm));
        }
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) == s1 && ee == ep && ec == cid) {
            std::memcpy(out_mask, lm, sizeof(lm));
            return true;
        }
    }

    LightEventScope sc_a;
    InitCountryScopePod(sc_a, cid);
    uint64_t m[kOpModBitWords]{};
    const int32_t lim = (mod_cnt < kOpModBitCap) ? mod_cnt : kOpModBitCap;
    for (int32_t i = 0; i < lim; ++i) {
        const uint8_t* mod = mods[i];
        const uint8_t* trig = mod ? *reinterpret_cast<const uint8_t* const*>(mod + 0xE0u) : nullptr;
        const BilinearPlan* plan = trig ? GetOpModPlanFastInline(i, trig) : nullptr;
        bool pass = true;
        if (plan && plan->pure_a_cnt > 0u) {
            pass = EvalChildIndices(trig, plan->pure_a_idx, plan->pure_a_cnt, sc_a.bytes());
        }
        if (pass) m[i >> 6] |= (1ull << (i & 63));
    }
    TeardownLightScope(sc_a);

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch      = ep;
        e.country_id = cid;
        std::memcpy(e.mask, m, sizeof(m));
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }
    std::memcpy(out_mask, m, sizeof(m));
    return true;
}

bool GetOrComputeOpMaskB(const uint8_t* country_b,
                         const uint8_t* const* mods,
                         int32_t mod_cnt,
                         uint32_t ep,
                         uint64_t out_mask[kOpModBitWords]) noexcept {
    if (!g_op_mask_b) return false;
    const uint32_t cid  = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);
    const uint32_t cidx = cid & 0xFFFFFFu;
    if (cidx >= kOpCountryCap) return false;
    OpUnaryMaskEntry& e = g_op_mask_b[cidx];
    const uint32_t s1 = e.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t ee = e.epoch;
        const uint32_t ec = e.country_id;
        uint64_t lm[kOpModBitWords];
        if (ee == ep && ec == cid) {
            std::memcpy(lm, e.mask, sizeof(lm));
        }
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) == s1 && ee == ep && ec == cid) {
            std::memcpy(out_mask, lm, sizeof(lm));
            return true;
        }
    }

    LightEventScope sc_b;
    InitCountryScopePod(sc_b, cid);
    uint64_t m[kOpModBitWords]{};
    const int32_t lim = (mod_cnt < kOpModBitCap) ? mod_cnt : kOpModBitCap;
    for (int32_t i = 0; i < lim; ++i) {
        const uint8_t* mod = mods[i];
        const uint8_t* trig = mod ? *reinterpret_cast<const uint8_t* const*>(mod + 0xE0u) : nullptr;
        const BilinearPlan* plan = trig ? GetOpModPlanFastInline(i, trig) : nullptr;
        bool pass = true;
        if (plan && plan->pure_b_cnt > 0u) {
            pass = EvalPureBIndices(trig, plan, sc_b.bytes());
        }
        if (pass) m[i >> 6] |= (1ull << (i & 63));
    }
    TeardownLightScope(sc_b);

    uint32_t cur = e.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && e.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        e.epoch      = ep;
        e.country_id = cid;
        std::memcpy(e.mask, m, sizeof(m));
        std::atomic_thread_fence(std::memory_order_release);
        e.seq.store(cur + 2u, std::memory_order_release);
    }
    std::memcpy(out_mask, m, sizeof(m));
    return true;
}

// Returns packed uint64_t: (1ULL << 32) | uint32_t(delta) when handled, or 0 to fall back
uint64_t __fastcall HelperEvalOpinionModsFast(const uint8_t* country_a,
                                              const uint8_t* country_b,
                                              void* scope) noexcept {
    if (!country_a || !country_b || !scope || !g_opmod_db_slot || !g_fn_opmod_eval_val) return 0ull;
    if (!stellaris_deep::IsInOpinionReadOnlyContext() || !IsScriptProfilerOffFast()) return 0ull;

    const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_opmod_db_slot);
    if (!db) return 0ull;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(db + 0x2FCu);
    if (cnt <= 0) return (1ull << 32);
    const uint8_t* const* mods = *reinterpret_cast<const uint8_t* const* const*>(db + 0x2F0u);
    if (!mods) return 0ull;

    const uint32_t ep = stellaris_deep::GetOpinionEpoch();
    uint64_t ma[kOpModBitWords]{}, mb[kOpModBitWords]{};
    if (!GetOrComputeOpMaskA(country_a, mods, cnt, ep, ma) ||
        !GetOrComputeOpMaskB(country_b, mods, cnt, ep, mb)) {
        return 0ull;
    }

    const bool fold_zero_mtth = g_opmod_zero_mtth_fold;
    int32_t delta = 0;
    const int32_t bit_lim = (cnt < kOpModBitCap) ? cnt : kOpModBitCap;
    const int32_t words   = (bit_lim + 63) >> 6;
    for (int32_t w = 0; w < words; ++w) {
        uint64_t cand = ma[w] & mb[w];
        while (cand != 0ull) {
            unsigned long bit = 0;
            _BitScanForward64(&bit, cand);
            cand &= (cand - 1ull);
            const int32_t i = (w << 6) + static_cast<int32_t>(bit);
            if (i >= bit_lim) break;

            const uint8_t* mod = mods[i];
            const uint8_t* trig = *reinterpret_cast<const uint8_t* const*>(mod + 0xE0u);
            bool passed = false;
            const BilinearPlan* plan = trig ? GetOpModPlanFastInline(i, trig) : nullptr;
            if (plan) {
                // pure_A & pure_B already proven true by bitmask; check residual pure_owner + mixed!
                passed = true;
                if (plan->pure_owner_cnt > 0u) {
                    passed = EvalChildIndices(trig, plan->pure_owner_idx, plan->pure_owner_cnt, scope);
                }
                if (passed && plan->mixed_cnt > 0u) {
                    passed = EvalChildIndices(trig, plan->mixed_idx, plan->mixed_cnt, scope);
                }
            } else {
                passed = (DetourOpModEvalTrig(mod, scope) != 0u);
            }
            if (passed) {
                // Verified 0x0077AEBC + 0x003D7FC0: when mtth_cnt ([mod+0xAC]) == 0, returns [mod+0x90] directly!
                if (fold_zero_mtth && *reinterpret_cast<const int32_t*>(mod + 0xACu) == 0) {
                    delta += static_cast<int32_t>(*reinterpret_cast<const int64_t*>(mod + 0x90u) / 100000LL);
                } else {
                    int64_t tmp_v = 0;
                    const int64_t* vp = g_fn_opmod_eval_val(mod, &tmp_v, scope);
                    if (vp) delta += static_cast<int32_t>(*vp / 100000LL);
                }
            }
        }
    }

    // Mega-mod overflow (>1024 triggered opinion modifiers)
    for (int32_t i = bit_lim; i < cnt; ++i) {
        const uint8_t* mod = mods[i];
        if (DetourOpModEvalTrig(mod, scope) != 0u) {
            if (fold_zero_mtth && *reinterpret_cast<const int32_t*>(mod + 0xACu) == 0) {
                delta += static_cast<int32_t>(*reinterpret_cast<const int64_t*>(mod + 0x90u) / 100000LL);
            } else {
                int64_t tmp_v = 0;
                const int64_t* vp = g_fn_opmod_eval_val(mod, &tmp_v, scope);
                if (vp) delta += static_cast<int32_t>(*vp / 100000LL);
            }
        }
    }

    return (1ull << 32) | static_cast<uint64_t>(static_cast<uint32_t>(delta));
}

bool InstallOpinionLoopStub(uintptr_t site_addr, uintptr_t done_tgt) {
    uint8_t orig[12]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x8Bu || orig[2] != 0x0Du ||
        orig[7] != 0x48u || orig[8] != 0x89u || orig[9] != 0x4Cu || orig[10] != 0x24u || orig[11] != 0x68u) {
        return false;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 160u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Fast bypass when tooltip (rsi) != nullptr
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xF6u;
    uint8_t* jnz_fb1 = p;
    *p++ = 0x75u; *p++ = 0x00u; // jnz fallback

    // Save volatile regs (7 pushes = 56B) + sub rsp, 0x28 (40B) => 96B (16B aligned)
    *p++ = 0x50u;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x28u; // sub rsp, 0x28

    // HelperEvalOpinionModsFast(r14, rbx, r12)
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xF1u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDAu; // mov rdx, rbx
    *p++ = 0x4Du; *p++ = 0x89u; *p++ = 0xE0u; // mov r8, r12
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperEvalOpinionModsFast);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax

    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x28u; // add rsp, 0x28
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;

    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC2u;
    p -= 3;
    // Test handled flag in bit 32 via `bt rax, 32` without clobbering rax
    *p++ = 0x48u; *p++ = 0x0Fu; *p++ = 0xBAu; *p++ = 0xE0u; *p++ = 0x20u; // bt rax, 32
    uint8_t* jnc_fb2 = p;
    *p++ = 0x73u; *p++ = 0x00u; // jnc fallback_pop_rax

    *p++ = 0x01u; *p++ = 0xC7u; // add edi, eax
    *p++ = 0x58u;
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    jnc_fb2[1] = static_cast<uint8_t>(p - (jnc_fb2 + 2));
    *p++ = 0x58u;

    // fallback: replay `mov rcx, [g_opmod_db_slot]; mov [rsp+0x68], rcx; jmp site_addr + 12`
    jnz_fb1[1] = static_cast<uint8_t>(p - (jnz_fb1 + 2));
    *p++ = 0x48u; *p++ = 0xB9u;
    const uint64_t db_slot = static_cast<uint64_t>(g_opmod_db_slot);
    std::memcpy(p, &db_slot, 8u); p += 8u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x09u; // mov rcx, [rcx]
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0x4Cu; *p++ = 0x24u; *p++ = 0x68u; // mov [rsp+0x68], rcx
    if (!AppendRel32Jmp(p, site_addr + 12u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_W1b_OpinionLoop", site_addr, orig, 12u, stub);
}

// UpdateCasusBelli Pure-A Outer Filter (0x0076F45F) + Potential/IsValid
using FnCbPotOrVal = uint8_t(__fastcall*)(const uint8_t* cb, void* scope);
FnCbPotOrVal g_orig_cb_potential = nullptr;
FnCbPotOrVal g_orig_cb_isvalid   = nullptr;

struct CbOuterTls {
    const void* cb         = nullptr;
    uint32_t    country_id = 0xFFFFFFFFu;
    uint32_t    epoch      = 0u;
    uint8_t     pot_prefix = 0u; // leading contiguous pure_a children of potential already verified
    uint8_t     pot_all_a  = 0u;
    uint8_t     val_prefix = 0u; // leading contiguous pure_a children of is_valid (ONLY when pot_all_a == 1)
    uint8_t     val_all_a  = 0u;
    uint8_t     valid      = 0u;
};
thread_local CbOuterTls t_cb_outer{};

// Per-epoch TLS single-clause pure_B cache for Casus Belli (keyed by (cb, country_b_id, is_val, child_idx))
struct CbPureBSlot {
    const void* cb;
    uint32_t    country_b_id;
    uint32_t    epoch;
    uint8_t     is_val;
    uint8_t     child_idx;
    uint8_t     res;
};
thread_local CbPureBSlot t_cb_pure_b[1024u]{};

static inline bool EvalCbSinglePureBCached(const uint8_t* cb,
                                           uint8_t is_val,
                                           uint8_t child_idx,
                                           void* child_ptr,
                                           const BilinearPlan* plan,
                                           const uint8_t* scope) noexcept {
    const uint8_t* from_sc = *reinterpret_cast<const uint8_t* const*>(scope + 0x38u);
    if (!from_sc || from_sc == scope || *reinterpret_cast<const uint64_t*>(from_sc + 0x08u) != 4ull) {
        return stellaris_sim::FastEvalChildDirect(child_ptr, const_cast<uint8_t*>(scope)) != 0u;
    }
    const uint32_t bid = *reinterpret_cast<const uint32_t*>(from_sc + 0x10u);
    const uint32_t ep  = stellaris_deep::GetDeepEpoch();
    const uint32_t h   = (static_cast<uint32_t>(reinterpret_cast<uintptr_t>(cb) >> 5) ^
                          (bid * 2654435761u) ^
                          (static_cast<uint32_t>(is_val) << 9) ^
                          (static_cast<uint32_t>(child_idx) * 40503u)) & 1023u;
    CbPureBSlot& sl = t_cb_pure_b[h];
    if (sl.epoch == ep && sl.cb == cb && sl.country_b_id == bid &&
        sl.is_val == is_val && sl.child_idx == child_idx) {
        return sl.res != 0u;
    }
    LightEventScope sc_b;
    InitCountryScopePod(sc_b, bid);
    const uint8_t bpos = plan->pure_b_pos_of_child[child_idx];
    bool r = false;
    if ((plan->pure_b_wrap_mask & (1ULL << bpos)) == 0ULL) {
        r = (stellaris_sim::FastEvalAndDirect(child_ptr, sc_b.bytes()) != 0u);
    } else {
        LightEventScope sc_wrap;
        InitCountryScopePod(sc_wrap, bid);
        *reinterpret_cast<void**>(sc_wrap.bytes() + 0x38u) = sc_b.bytes();
        r = (stellaris_sim::FastEvalChildDirect(child_ptr, sc_wrap.bytes()) != 0u);
        TeardownLightScope(sc_wrap);
    }
    TeardownLightScope(sc_b);
    sl.cb           = cb;
    sl.country_b_id = bid;
    sl.epoch        = ep;
    sl.is_val       = is_val;
    sl.child_idx    = child_idx;
    sl.res          = r ? 1u : 0u;
    return r;
}

static inline bool EvalCbTriggerRemainingOrdered(const uint8_t* cb,
                                                 uint8_t is_val,
                                                 const uint8_t* trig,
                                                 const BilinearPlan* plan,
                                                 uint8_t start_prefix,
                                                 void* scope) noexcept {
    void* const* ch = *reinterpret_cast<void* const* const*>(trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
    if (!ch || cnt <= 0) return true;
    const uint8_t* sc = static_cast<const uint8_t*>(scope);
    const int32_t start_i = (static_cast<int32_t>(start_prefix) <= cnt) ? static_cast<int32_t>(start_prefix) : 0;
    for (int32_t ci = start_i; ci < cnt; ++ci) {
        void* child = ch[ci];
        if (ci < kMaxBilinearChildren && (plan->pure_b_child_mask & (1ULL << static_cast<uint32_t>(ci))) != 0ULL) {
            if (!EvalCbSinglePureBCached(cb, is_val, static_cast<uint8_t>(ci), child, plan, sc)) return false;
        } else {
            if (stellaris_sim::FastEvalChildDirect(child, scope) == 0u) return false;
        }
    }
    return true;
}

uint8_t __fastcall HelperCheckCbPureA(const uint8_t* cb, const uint8_t* country_a, void* scope) noexcept {
    t_cb_outer.valid = 0u;
    if (!cb || !country_a || !scope) return 1u;
    if (cb[0x71u] != 0u) return 0u; // disabled CB
    if (!stellaris_sim::IsScriptProfilerOffExport()) return 1u;

    const uint8_t* pot_trig = cb + 0x80u;
    const uint8_t* val_trig = cb + 0x158u;
    uint8_t pot_prefix = 0u;
    uint8_t pot_all_a  = 0u;
    uint8_t val_prefix = 0u;
    uint8_t val_all_a  = 0u;

    // Strictly evaluate only the leading contiguous pure_a prefix of `potential` in exact vanilla order.
    if (*reinterpret_cast<const int32_t*>(cb + 0x10Cu) == 0) {
        pot_all_a = 1u;
    } else if (const BilinearPlan* p_pot = GetOrBuildBilinearPlan(pot_trig)) {
        if (p_pot->pure_a_prefix_cnt > 0u) {
            if (!EvalChildIndices(pot_trig, p_pot->pure_a_idx, p_pot->pure_a_prefix_cnt, scope)) return 0u;
            pot_prefix = p_pot->pure_a_prefix_cnt;
        }
        if (static_cast<int32_t>(pot_prefix) == p_pot->child_count) {
            pot_all_a = 1u;
        }
    }

    // Only touch `is_valid` when `potential` is 100% satisfied for all targets (prevents premature script errors).
    if (pot_all_a != 0u) {
        if (*reinterpret_cast<const int32_t*>(cb + 0x1E4u) == 0) {
            val_all_a = 1u;
        } else if (const BilinearPlan* p_val = GetOrBuildBilinearPlan(val_trig)) {
            if (p_val->pure_a_prefix_cnt > 0u) {
                if (!EvalChildIndices(val_trig, p_val->pure_a_idx, p_val->pure_a_prefix_cnt, scope)) return 0u;
                val_prefix = p_val->pure_a_prefix_cnt;
            }
            if (static_cast<int32_t>(val_prefix) == p_val->child_count) {
                val_all_a = 1u;
            }
        }
    }

    t_cb_outer.cb         = cb;
    t_cb_outer.country_id = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
    t_cb_outer.epoch      = stellaris_deep::GetDeepEpoch();
    t_cb_outer.pot_prefix = pot_prefix;
    t_cb_outer.pot_all_a  = pot_all_a;
    t_cb_outer.val_prefix = val_prefix;
    t_cb_outer.val_all_a  = val_all_a;
    t_cb_outer.valid      = 1u;
    return 1u;
}

uint8_t __fastcall DetourCbPotential(const uint8_t* cb, void* scope) noexcept {
    if (!cb || !scope) return g_orig_cb_potential(cb, scope);
    if (cb[0x71u] != 0u) return 0u;
    if (*reinterpret_cast<const int32_t*>(cb + 0x10Cu) == 0) return 1u;
    if (!stellaris_sim::IsScriptProfilerOffExport()) return g_orig_cb_potential(cb, scope);

    const uint8_t* sc = static_cast<const uint8_t*>(scope);
    const uint32_t cid = (*reinterpret_cast<const uint64_t*>(sc + 0x08u) == 4ull)
                         ? *reinterpret_cast<const uint32_t*>(sc + 0x10u) : 0xFFFFFFFFu;
    const bool outer_hit = (t_cb_outer.valid != 0u && t_cb_outer.cb == cb &&
                            t_cb_outer.country_id == cid &&
                            t_cb_outer.epoch == stellaris_deep::GetDeepEpoch() &&
                            stellaris_deep::IsInReadOnlyParForContext());
    if (outer_hit && t_cb_outer.pot_all_a != 0u) return 1u;

    const uint8_t* trig = cb + 0x80u;
    if (outer_hit) {
        if (const BilinearPlan* plan = GetOrBuildBilinearPlan(trig)) {
            return EvalCbTriggerRemainingOrdered(cb, 0u, trig, plan, t_cb_outer.pot_prefix, scope) ? 1u : 0u;
        }
    }
    return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(trig), scope);
}

uint8_t __fastcall DetourCbIsValid(const uint8_t* cb, void* scope) noexcept {
    if (!cb || !scope) return g_orig_cb_isvalid(cb, scope);
    if (*reinterpret_cast<const int32_t*>(cb + 0x1E4u) == 0) return 1u;
    if (!stellaris_sim::IsScriptProfilerOffExport()) return g_orig_cb_isvalid(cb, scope);

    const uint8_t* sc = static_cast<const uint8_t*>(scope);
    const uint32_t cid = (*reinterpret_cast<const uint64_t*>(sc + 0x08u) == 4ull)
                         ? *reinterpret_cast<const uint32_t*>(sc + 0x10u) : 0xFFFFFFFFu;
    const bool outer_hit = (t_cb_outer.valid != 0u && t_cb_outer.cb == cb &&
                            t_cb_outer.country_id == cid &&
                            t_cb_outer.epoch == stellaris_deep::GetDeepEpoch() &&
                            stellaris_deep::IsInReadOnlyParForContext());
    if (outer_hit && t_cb_outer.val_all_a != 0u) return 1u;

    const uint8_t* trig = cb + 0x158u;
    if (outer_hit) {
        if (const BilinearPlan* plan = GetOrBuildBilinearPlan(trig)) {
            return EvalCbTriggerRemainingOrdered(cb, 1u, trig, plan, t_cb_outer.val_prefix, scope) ? 1u : 0u;
        }
    }
    return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(trig), scope);
}

bool InstallCbOuterFilterStub(uintptr_t site_addr, uintptr_t next_tgt) {
    uint8_t orig[12]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x4Cu || orig[1] != 0x8Bu || orig[2] != 0x3Du ||
        orig[7] != 0x33u || orig[8] != 0xF6u || orig[9] != 0x45u || orig[10] != 0x33u || orig[11] != 0xF6u) {
        return false;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 160u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Save volatile regs (rax, rcx, rdx, r8, r9, r10, r11); r15 is dead at 0x076F45F, use r15 to guarantee 16B stack align
    *p++ = 0x50u;
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xE7u; // mov r15, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20

    // HelperCheckCbPureA(rdi, r12, rbp + 0x70)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u;
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE2u; // mov rdx, r12
    *p++ = 0x4Cu; *p++ = 0x8Du; *p++ = 0x45u; *p++ = 0x70u; // lea r8, [rbp+0x70]
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperCheckCbPureA);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax

    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xFCu; // mov rsp, r15
    *p++ = 0x84u; *p++ = 0xC0u; // test al, al
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x58u;
    if (!AppendRel32Jcc(p, 0x84u, next_tgt)) return false; // jz next_tgt (skip entire inner country loop!)

    // Replay `mov r15, [g_gamestate_slot]; xor esi, esi; xor r14d, r14d; jmp site_addr + 12`
    *p++ = 0x49u; *p++ = 0xBFu;
    const uint64_t gs_slot = static_cast<uint64_t>(g_gamestate_slot);
    std::memcpy(p, &gs_slot, 8u); p += 8u;
    *p++ = 0x4Du; *p++ = 0x8Bu; *p++ = 0x3Fu; // mov r15, [r15]
    *p++ = 0x33u; *p++ = 0xF6u;             // xor esi, esi
    *p++ = 0x45u; *p++ = 0x33u; *p++ = 0xF6u; // xor r14d, r14d
    if (!AppendRel32Jmp(p, site_addr + 12u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_W2a_CbOuterFilter", site_addr, orig, 12u, stub);
}

// CPlanetDecision::Potential & IsAllowed Unified Country-Level Memo
using FnDecPotential    = uint8_t(__fastcall*)(const uint8_t* dec, void* scope, uint8_t check_flag);
using FnDecIsAllowed    = uint8_t(__fastcall*)(const uint8_t* dec, void* scope, uint8_t check_flag, void* tooltip);
using FnScopeGetPlanet  = uint8_t*(__fastcall*)(void* scope);
using FnPlanetIsOcc     = uint8_t(__fastcall*)(const uint8_t* psys);

FnDecPotential   g_orig_dec_potential   = nullptr;
FnDecIsAllowed   g_orig_dec_is_allowed  = nullptr;
FnScopeGetPlanet g_fn_scope_get_planet  = nullptr;
FnPlanetIsOcc    g_fn_planet_is_occ     = nullptr;
uintptr_t        g_buildq_pool_slot     = 0u;
uintptr_t        g_null_buildq_slot     = 0u;
uintptr_t        g_builditem_pool_slot  = 0u;
uintptr_t        g_null_builditem_slot  = 0u;
uintptr_t        g_dec_item_type_desc   = 0u;

struct DecOwnerMemoTls {
    const void* dec;
    const void* owner;
    uint32_t    epoch;
    uint8_t     mode; // 0 = Potential, 1 = IsAllowed
    uint8_t     res;
};
thread_local DecOwnerMemoTls t_dec_owner_memo[1024u]{};

struct alignas(32) DecOwnerMemoL2 {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    const void*           dec{nullptr};
    const void*           owner{nullptr};
    uint8_t               mode{0u};
    uint8_t               res{0u};
    uint8_t               pad[6]{};
};
alignas(64) DecOwnerMemoL2 g_dec_owner_l2[4096u]{};

static inline uint8_t LookupDecOwnerMemo(const uint8_t* dec,
                                         const uint8_t* owner,
                                         uint32_t ep,
                                         uint8_t mode,
                                         uintptr_t& out_h_raw) noexcept {
    out_h_raw = (reinterpret_cast<uintptr_t>(dec) >> 6) ^
                ((reinterpret_cast<uintptr_t>(owner) >> 6) * 2654435761ull) ^
                (static_cast<uintptr_t>(mode) * 0x9E3779B97F4A7C15ull);
    const DecOwnerMemoTls& tsl = t_dec_owner_memo[out_h_raw & 1023u];
    if (tsl.epoch == ep && tsl.dec == dec && tsl.owner == owner && tsl.mode == mode) {
        return tsl.res;
    }
    const DecOwnerMemoL2& l2 = g_dec_owner_l2[out_h_raw & 4095u];
    const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t l2_ep = l2.epoch;
        const void*    l2_d  = l2.dec;
        const void*    l2_o  = l2.owner;
        const uint8_t  l2_m  = l2.mode;
        const uint8_t  l2_r  = l2.res;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (l2.seq.load(std::memory_order_relaxed) == s1 &&
            l2_ep == ep && l2_d == dec && l2_o == owner && l2_m == mode) {
            DecOwnerMemoTls& dst = t_dec_owner_memo[out_h_raw & 1023u];
            dst.dec = dec; dst.owner = owner; dst.epoch = ep; dst.mode = mode; dst.res = l2_r;
            return l2_r;
        }
    }
    return 2u; // miss
}

static inline void StoreDecOwnerMemo(const uint8_t* dec,
                                     const uint8_t* owner,
                                     uint32_t ep,
                                     uint8_t mode,
                                     uint8_t res,
                                     uintptr_t h_raw) noexcept {
    DecOwnerMemoL2& l2 = g_dec_owner_l2[h_raw & 4095u];
    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.epoch = ep; l2.dec = dec; l2.owner = owner; l2.mode = mode; l2.res = res;
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    DecOwnerMemoTls& tsl = t_dec_owner_memo[h_raw & 1023u];
    tsl.dec = dec; tsl.owner = owner; tsl.epoch = ep; tsl.mode = mode; tsl.res = res;
}

static inline bool AllPureOwnerErrorSuppressed(const uint8_t* trig, const BilinearPlan* plan) noexcept {
    if (!trig || !plan || plan->pure_owner_cnt == 0u) return false;
    const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
    if (!ch || cnt <= 0) return false;
    for (uint8_t i = 0u; i < plan->pure_owner_cnt; ++i) {
        const int32_t ci = static_cast<int32_t>(plan->pure_owner_idx[i]);
        if (ci >= cnt || !ch[ci]) return false;
        const uint8_t* link = *reinterpret_cast<const uint8_t* const*>(ch[ci] + 0xC8u);
        if (!link || link[0x199u] == 0u) return false;
    }
    return true;
}

static inline bool HasTopLevelExistsOwnerTrigger(const uint8_t* trig) noexcept {
    if (!trig || g_addr_exists_trig_eval == 0u) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (kind != 1u || v2 != g_addr_trig_eval_profiled) return false;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0u) return false;
    const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
    if (!ch || cnt <= 0) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* c = ch[i];
        if (!c || c[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(c + 0x30u) != 0u) continue;
        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c);
        uintptr_t cv2 = 0u, cv3 = 0u;
        stellaris_sim::InspectTriggerVtable(cvt, cv2, cv3);
        if (cv3 == g_addr_exists_trig_eval) {
            const uint8_t* link = c + 0x78u;
            const uint32_t tok  = *reinterpret_cast<const uint32_t*>(link + 0x68u);
            const void*    nxt  = *reinterpret_cast<const void* const*>(link + 0x188u);
            if (g_rt_tok_owner != 0xFFFFFFFFu && tok == g_rt_tok_owner && nxt == nullptr) return true;
        }
    }
    return false;
}

uint8_t EvalDecPotentialInternal(const uint8_t* dec,
                                 void* scope,
                                 uint8_t check_flag,
                                 uint8_t** out_owner,
                                 bool* out_is_direct_owner = nullptr) noexcept {
    if (out_owner) *out_owner = nullptr;
    if (out_is_direct_owner) *out_is_direct_owner = false;
    if (!dec || !scope) return g_orig_dec_potential(dec, scope, check_flag);
    if (dec[0x71u] != 0u) return 0u;
    if (!stellaris_deep::IsInReadOnlyParForContext() || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_dec_potential(dec, scope, check_flag);
    }

    uint8_t* planet = g_fn_scope_get_planet(scope);
    if (!planet || !CallVtableBool(planet, 0x20u)) return 0u;

    // Single-pass owner resolution (inlines 0x04E84D0 + 0x04E8763; verified 0x04E8557!)
    const uintptr_t pvt = *reinterpret_cast<const uintptr_t*>(planet);
    using FnGetOwnerId = uint32_t*(__fastcall*)(uint8_t*, uint32_t*);
    uint32_t direct_oid = 0xFFFFFFFFu;
    const uint32_t* poid = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(pvt + 0x58u))(planet, &direct_oid);
    uint8_t* null_country = *reinterpret_cast<uint8_t* const*>(g_null_country_slot);
    uint8_t* owner = poid ? ResolvePool(g_country_pool_slot, *poid, 0x20u, g_null_country_slot) : null_country;
    const bool is_direct_owner = (owner != null_country && CallVtableBool(owner + 0x18u, 0x08u));

    if (!is_direct_owner) {
        using FnGetSysForOwner = const uint8_t*(__fastcall*)(uint8_t*);
        const uint8_t* sys_obj = reinterpret_cast<FnGetSysForOwner>(*reinterpret_cast<const uintptr_t*>(pvt + 0x80u))(planet);
        if (!sys_obj) return 0u;
        const uint32_t fb_oid = *reinterpret_cast<const uint32_t*>(sys_obj + 0x1598u);
        owner = ResolvePool(g_country_pool_slot, fb_oid, 0x20u, g_null_country_slot);
        if (owner == null_country || !CallVtableBool(owner + 0x18u, 0x08u)) return 0u;
    }

    // Lazy occupation check ONLY if dec[0xC90] != 0
    if (dec[0xC90u] != 0u) {
        if (!is_direct_owner) return 0u;
        const uint32_t psys_id = *reinterpret_cast<const uint32_t*>(planet + 0xC0u);
        const uint8_t* psys = ResolvePool(g_planet_sys_pool_slot, psys_id, 0x10u, g_null_planet_sys_slot);
        if (g_fn_planet_is_occ(psys) != 0u) return 0u;
    }

    // Planet `owner` link reads direct owner (vt[+0x58]), not sys_obj->owner;
    // gate pure_owner_idx memo strictly on is_direct_owner.
    const uint8_t* pot_trig = dec + 0x570u;
    const BilinearPlan* plan = (*reinterpret_cast<const int32_t*>(dec + 0x5FCu) != 0)
                               ? GetOrBuildBilinearPlan(pot_trig) : nullptr;
    const int32_t prereq_cnt = *reinterpret_cast<const int32_t*>(dec + 0xC1Cu);
    const bool eval_pure_owner = (is_direct_owner && plan && plan->pure_owner_cnt > 0u);

    if (!is_direct_owner && plan && plan->pure_owner_cnt > 0u && AllPureOwnerErrorSuppressed(pot_trig, plan)) {
        return 0u;
    }

    if (prereq_cnt > 0 || eval_pure_owner) {
        const uint32_t ep = stellaris_deep::GetDeepEpoch();
        const uint8_t memo_mode = eval_pure_owner ? 0u : 2u; // 0 = prereqs+pure_owner, 2 = prereqs-only
        uintptr_t h_raw = 0u;
        uint8_t owner_ok = LookupDecOwnerMemo(dec, owner, ep, memo_mode, h_raw);
        if (owner_ok == 2u) {
            bool ok = true;
            if (prereq_cnt > 0) {
                const uint8_t* const* prereqs = *reinterpret_cast<const uint8_t* const* const*>(dec + 0xC10u);
                using FnPrereqCheck = uint8_t(__fastcall*)(const void*, const void*, void*, uint8_t);
                for (int32_t i = 0; i < prereq_cnt; ++i) {
                    const void* pr = prereqs[i];
                    const uintptr_t pvt2 = *reinterpret_cast<const uintptr_t*>(pr);
                    if (reinterpret_cast<FnPrereqCheck>(*reinterpret_cast<const uintptr_t*>(pvt2 + 0x08u))(pr, owner, nullptr, 1u) == 0u) {
                        ok = false;
                        break;
                    }
                }
            }
            if (ok && eval_pure_owner) {
                LightEventScope sc_o;
                InitCountryScopePod(sc_o, *reinterpret_cast<const uint32_t*>(owner + 0x20u));
                ok = EvalScopedInnerIndices(pot_trig, plan->pure_owner_idx, plan->pure_owner_cnt, sc_o.bytes());
                TeardownLightScope(sc_o);
            }
            owner_ok = ok ? 1u : 0u;
            StoreDecOwnerMemo(dec, owner, ep, memo_mode, owner_ok, h_raw);
        }
        if (owner_ok == 0u) return 0u;
    }

    // Lazy build-queue check ONLY if dec+0xC68 > 0 || dec+0xC84 != 0
    if (*reinterpret_cast<const int64_t*>(dec + 0xC68u) > 0 || *reinterpret_cast<const int32_t*>(dec + 0xC84u) != 0) {
        const uint32_t bq_id = *reinterpret_cast<const uint32_t*>(planet + 0xC4u);
        const uint8_t* bq = ResolvePool(g_buildq_pool_slot, bq_id, 0x08u, g_null_buildq_slot);
        const int32_t qcnt = *reinterpret_cast<const int32_t*>(bq + 0x2Cu);
        if (qcnt > 0) {
            const uint32_t* qids = *reinterpret_cast<const uint32_t* const*>(bq + 0x20u);
            using FnItemGetDec = uint8_t(__fastcall*)(const void*, const void*, const void**);
            const void* type_desc = reinterpret_cast<const void*>(g_dec_item_type_desc);
            for (int32_t i = 0; i < qcnt; ++i) {
                const uint8_t* item = ResolvePool(g_builditem_pool_slot, qids[i], 0x08u, g_null_builditem_slot);
                const void* inner = *reinterpret_cast<const void* const*>(item + 0x18u);
                const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(inner);
                const void* out_dec = nullptr;
                if (reinterpret_cast<FnItemGetDec>(*reinterpret_cast<const uintptr_t*>(ivt + 0xA0u))(inner, type_desc, &out_dec) != 0u &&
                    out_dec == dec) {
                    return 0u;
                }
            }
        }
    }

    if (out_owner) *out_owner = owner;
    if (out_is_direct_owner) *out_is_direct_owner = is_direct_owner;

    if (*reinterpret_cast<const int32_t*>(dec + 0x5FCu) == 0) return 1u;
    if (plan) {
        if (!eval_pure_owner) {
            return stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(pot_trig), scope);
        }
        const auto* scb = static_cast<const uint8_t*>(scope);
        const uint64_t pl_bit = (*reinterpret_cast<const uint64_t*>(scb + 0x08u) == 2ull &&
                                 g_planet_pool_slot != 0u &&
                                 ResolvePoolHitOnly(g_planet_pool_slot, *reinterpret_cast<const uint32_t*>(scb + 0x10u), 0x18u) != nullptr)
                                ? 2ULL : 0ULL;
        return EvalBilinearResidual(pot_trig, plan, scope, pl_bit);
    }
    return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(pot_trig), scope);
}

uint8_t __fastcall DetourDecPotential(const uint8_t* dec, void* scope, uint8_t check_flag) noexcept {
    return EvalDecPotentialInternal(dec, scope, check_flag, nullptr, nullptr);
}

uint8_t __fastcall DetourDecIsAllowed(const uint8_t* dec, void* scope, uint8_t check_flag, void* tooltip) noexcept {
    if (!dec || !scope || tooltip != nullptr || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_dec_is_allowed(dec, scope, check_flag, tooltip);
    }

    uint8_t* owner = nullptr;
    bool is_direct_owner = false;
    if (EvalDecPotentialInternal(dec, scope, check_flag, &owner, &is_direct_owner) == 0u) return 0u;

    // Verified 0x004E8B36: empty allow trigger -> return 1
    if (*reinterpret_cast<const int32_t*>(dec + 0x6D4u) == 0) return 1u;

    const uint8_t* allow_trig = dec + 0x648u;
    if (owner && stellaris_deep::IsInReadOnlyParForContext()) {
        if (const BilinearPlan* plan = GetOrBuildBilinearPlan(allow_trig)) {
            if (plan->pure_owner_cnt == 0u) {
                return stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(allow_trig), scope);
            }
            if (!is_direct_owner) {
                if (AllPureOwnerErrorSuppressed(allow_trig, plan)) return 0u;
                return stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(allow_trig), scope);
            }
            const uint32_t ep = stellaris_deep::GetDeepEpoch();
            uintptr_t h_raw = 0u;
            uint8_t owner_ok = LookupDecOwnerMemo(dec, owner, ep, 1u, h_raw);
            if (owner_ok == 2u) {
                LightEventScope sc_o;
                InitCountryScopePod(sc_o, *reinterpret_cast<const uint32_t*>(owner + 0x20u));
                const bool ok = EvalScopedInnerIndices(allow_trig, plan->pure_owner_idx, plan->pure_owner_cnt, sc_o.bytes());
                TeardownLightScope(sc_o);
                owner_ok = ok ? 1u : 0u;
                StoreDecOwnerMemo(dec, owner, ep, 1u, owner_ok, h_raw);
            }
            if (owner_ok == 0u) return 0u;
            const auto* scb = static_cast<const uint8_t*>(scope);
            const uint64_t pl_bit = (*reinterpret_cast<const uint64_t*>(scb + 0x08u) == 2ull &&
                                     g_planet_pool_slot != 0u &&
                                     ResolvePoolHitOnly(g_planet_pool_slot, *reinterpret_cast<const uint32_t*>(scb + 0x10u), 0x18u) != nullptr)
                                    ? 2ULL : 0ULL;
            return EvalBilinearResidual(allow_trig, plan, scope, pl_bit);
        }
    }
    return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(allow_trig), scope);
}

// Forward declarations for CIsPlanetClassTrigger dynamic token check (defined below)
bool g_is_pclass_dyn_ready = false;
static inline bool IsPlanetClassDynamicToken(uint32_t tok) noexcept;

// CAIInteriorMinister::EnactDecisions (0x00CDD940) + PlanetLambda (0x00CDDDA0):
// country-first prefilter + planet-class bucketing (planet_obj+0x148) with exact RNG parity.
using FnEnactDecisions       = void(__fastcall*)(uint8_t* minister);
using FnEnactDecisionsLambda = void(__fastcall*)(uint8_t* ctx, uint64_t planet_target);
using FnEnactTieBreak        = int32_t(__fastcall*)(uint8_t* minister);

FnEnactDecisions       g_orig_enact_decs       = nullptr;
FnEnactDecisionsLambda g_orig_enact_dec_lambda = nullptr;
FnEnactTieBreak        g_fn_enact_tiebreak     = nullptr;

static inline uint64_t PlanetFlagBloomBit(uint16_t fid) noexcept {
    return 1ULL << ((static_cast<uint32_t>(fid) * 2654435761u) >> 26u);
}

static inline uint64_t PlanetModBloomBit(const void* mp) noexcept {
    return 1ULL << ((reinterpret_cast<uintptr_t>(mp) * 11400714819323198485ull) >> 58u);
}

struct DecPlanetFilter {
    static constexpr uint32_t kMaxOrClasses   = 16u;
    static constexpr uint32_t kMaxExclClasses = 8u;
    const void* pclasses[kMaxOrClasses]{};
    const void* excl_pclasses[kMaxExclClasses]{};
    uint8_t     pclass_cnt      = 0u; // 0 = unrestricted; 1..16 = must match one of pclasses[]
    uint8_t     excl_pclass_cnt = 0u; // 0..8 = must NOT match any of excl_pclasses[]
    uint8_t     contradiction   = 0u; // 1 = empty planet-class intersection (always false)
    uint8_t     pad[5]{};
    uint64_t    req_flag_bloom  = 0ULL;
    uint64_t    req_mod_bloom   = 0ULL;
};

static inline bool TryExtractStaticIsPlanetClass(const uint8_t* c, const void*& out_cls) noexcept {
    if (!c || !g_is_pclass_dyn_ready || g_addr_is_planet_class_trig == 0u) return false;
    if (c[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(c + 0x30u) != 0u) return false;
    const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c);
    uintptr_t cv2 = 0u, cv3 = 0u;
    stellaris_sim::InspectTriggerVtable(cvt, cv2, cv3);
    if (cv2 != g_addr_trig_eval_profiled || cv3 != g_addr_is_planet_class_trig) return false;
    if (c[0x218u] != 0u || *reinterpret_cast<const int32_t*>(c + 0x214u) != 0) return false;
    if (IsPlanetClassDynamicToken(*reinterpret_cast<const uint32_t*>(c + 0xE8u))) return false;
    out_cls = *reinterpret_cast<const void* const*>(c + 0x220u);
    return true;
}

static inline void AddExclPlanetClass(DecPlanetFilter& out, const void* cls) noexcept {
    if (out.contradiction != 0u) return;
    if (out.pclass_cnt > 0u) {
        uint8_t keep = 0u;
        for (uint8_t i = 0u; i < out.pclass_cnt; ++i) {
            if (out.pclasses[i] != cls) out.pclasses[keep++] = out.pclasses[i];
        }
        out.pclass_cnt = keep;
        if (keep == 0u) { out.contradiction = 1u; return; }
    }
    for (uint8_t i = 0u; i < out.excl_pclass_cnt; ++i) {
        if (out.excl_pclasses[i] == cls) return;
    }
    if (out.excl_pclass_cnt < DecPlanetFilter::kMaxExclClasses) {
        out.excl_pclasses[out.excl_pclass_cnt++] = cls;
    }
}

static inline void IntersectPlanetClassFilter(DecPlanetFilter& out,
                                              const void* const* set,
                                              uint8_t set_cnt) noexcept {
    if (out.contradiction != 0u || set_cnt == 0u) return;
    if (out.pclass_cnt == 0u) {
        uint8_t keep = 0u;
        for (uint8_t i = 0u; i < set_cnt && keep < DecPlanetFilter::kMaxOrClasses; ++i) {
            bool excl = false;
            for (uint8_t e = 0u; e < out.excl_pclass_cnt; ++e) {
                if (out.excl_pclasses[e] == set[i]) { excl = true; break; }
            }
            if (!excl) out.pclasses[keep++] = set[i];
        }
        out.pclass_cnt = keep;
        if (keep == 0u) out.contradiction = 1u;
        return;
    }
    uint8_t keep = 0u;
    for (uint8_t i = 0u; i < out.pclass_cnt; ++i) {
        bool found = false;
        for (uint8_t j = 0u; j < set_cnt; ++j) {
            if (out.pclasses[i] == set[j]) { found = true; break; }
        }
        if (found) out.pclasses[keep++] = out.pclasses[i];
    }
    out.pclass_cnt = keep;
    if (keep == 0u) out.contradiction = 1u;
}

// Extracts exact planet classes for a PURE `is_planet_class` / `OR(is_planet_class)` / `CScriptedTrigger`
// predicate whose falsification proves `planet_class` is NOT any of the extracted classes!
static bool TryExtractPurePlanetClassUnionForNeg(const uint8_t* trig,
                                                 int depth,
                                                 const void* out_set[DecPlanetFilter::kMaxExclClasses],
                                                 uint8_t& out_cnt) noexcept {
    if (!trig || depth > 5) return false;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0u) return false;
    const void* cls = nullptr;
    if (TryExtractStaticIsPlanetClass(trig, cls)) {
        for (uint8_t i = 0u; i < out_cnt; ++i) {
            if (out_set[i] == cls) return true;
        }
        if (out_cnt >= DecPlanetFilter::kMaxExclClasses) return false;
        out_set[out_cnt++] = cls;
        return true;
    }
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (v2 != g_addr_trig_eval_profiled) return false;

    if (kind == 4u) {
        if (trig[0xE8u] == 1u && trig[0xE0u] == 1u) {
            return TryExtractPurePlanetClassUnionForNeg(*reinterpret_cast<const uint8_t* const*>(trig + 0xD0u),
                                                        depth + 1, out_set, out_cnt);
        }
        return false;
    }
    if (kind == 1u) {
        // Single-child AND wrapper around is_planet_class / OR(...)
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (ch && cnt == 1) {
            return TryExtractPurePlanetClassUnionForNeg(ch[0], depth + 1, out_set, out_cnt);
        }
        return false;
    }
    if (kind == 2u) {
        // Pure OR of planet-class checks: NOT(A OR B) <=> (NOT A) AND (NOT B)
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (!ch || cnt <= 0 || cnt > static_cast<int32_t>(DecPlanetFilter::kMaxExclClasses)) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!TryExtractPurePlanetClassUnionForNeg(ch[i], depth + 1, out_set, out_cnt)) return false;
        }
        return out_cnt > 0u;
    }
    return false;
}

static void ExtractPlanetFilterRec(const uint8_t* trig, int depth, DecPlanetFilter& out) noexcept {
    if (!trig || depth > 6 || out.contradiction != 0u) return;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0u) return;

    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (v2 != g_addr_trig_eval_profiled) return;

    if (kind == 1u) {
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (!ch || cnt <= 0 || cnt > kMaxBilinearChildren) return;
        for (int32_t i = 0; i < cnt; ++i) {
            ExtractPlanetFilterRec(ch[i], depth + 1, out);
            if (out.contradiction != 0u) return;
        }
        return;
    }

    if (kind == 4u) {
        // Verified 0x01AF9C14..0x01AF9C31: mode == 1 evaluates inner trigger on same scope
        if (trig[0xE8u] == 1u) {
            const uint8_t* inner = *reinterpret_cast<const uint8_t* const*>(trig + 0xD0u);
            if (trig[0xE0u] == 1u) {
                ExtractPlanetFilterRec(inner, depth + 1, out);
            } else if (trig[0xE0u] == 0u) {
                // Negated scripted trigger (e.g. is_artificial = no): extract excluded planet classes!
                const void* neg_set[DecPlanetFilter::kMaxExclClasses]{};
                uint8_t neg_cnt = 0u;
                if (TryExtractPurePlanetClassUnionForNeg(inner, depth + 1, neg_set, neg_cnt)) {
                    for (uint8_t i = 0u; i < neg_cnt; ++i) AddExclPlanetClass(out, neg_set[i]);
                }
            }
        }
        return;
    }

    if (kind == 3u) {
        // CNorTrigger: NOR(c_0, c_1, ...) => NOT(c_i) for every child c_i!
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (!ch || cnt <= 0 || cnt > kMaxBilinearChildren) return;
        for (int32_t i = 0; i < cnt; ++i) {
            const void* neg_set[DecPlanetFilter::kMaxExclClasses]{};
            uint8_t neg_cnt = 0u;
            if (TryExtractPurePlanetClassUnionForNeg(ch[i], depth + 1, neg_set, neg_cnt)) {
                for (uint8_t j = 0u; j < neg_cnt; ++j) AddExclPlanetClass(out, neg_set[j]);
                if (out.contradiction != 0u) return;
            }
        }
        return;
    }

    if (kind == 2u) {
        // COrTrigger: union planet classes only if every live branch restricts class;
        // intersect required flag/mod blooms common to all live branches.
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (!ch || cnt <= 0 || cnt > static_cast<int32_t>(DecPlanetFilter::kMaxOrClasses)) return;

        const void* or_set[DecPlanetFilter::kMaxOrClasses]{};
        uint8_t  or_cnt       = 0u;
        bool     all_class_ok = true;
        bool     any_live     = false;
        uint64_t common_flags = ~0ULL;
        uint64_t common_mods  = ~0ULL;

        for (int32_t i = 0; i < cnt; ++i) {
            DecPlanetFilter sub{};
            ExtractPlanetFilterRec(ch[i], depth + 1, sub);
            if (sub.contradiction != 0u) continue;
            any_live = true;
            common_flags &= sub.req_flag_bloom;
            common_mods  &= sub.req_mod_bloom;
            if (sub.pclass_cnt == 0u) {
                all_class_ok = false;
            } else if (all_class_ok) {
                for (uint8_t s = 0u; s < sub.pclass_cnt; ++s) {
                    const void* cls = sub.pclasses[s];
                    bool dup = false;
                    for (uint8_t j = 0u; j < or_cnt; ++j) {
                        if (or_set[j] == cls) { dup = true; break; }
                    }
                    if (!dup) {
                        if (or_cnt >= DecPlanetFilter::kMaxOrClasses) {
                            all_class_ok = false;
                            break;
                        }
                        or_set[or_cnt++] = cls;
                    }
                }
            }
        }
        if (!any_live) {
            out.contradiction = 1u;
            return;
        }
        out.req_flag_bloom |= common_flags;
        out.req_mod_bloom  |= common_mods;
        if (all_class_ok && or_cnt > 0u) {
            IntersectPlanetClassFilter(out, or_set, or_cnt);
        }
        return;
    }

    if (kind != 0u) return;

    const void* cls = nullptr;
    if (TryExtractStaticIsPlanetClass(trig, cls)) {
        IntersectPlanetClassFilter(out, &cls, 1u);
        return;
    }

    if (g_addr_has_flag_base_eval != 0u && v3 == g_addr_has_flag_base_eval) {
        // Verified 0x01B08456: static flag ID when [trig+0x248] == 0; v[14] scope mask bit 1 (0x02) == Planet
        if (*reinterpret_cast<const uint64_t*>(trig + 0x248u) == 0u) {
            const auto* vslots = reinterpret_cast<const uintptr_t*>(vt);
            uint64_t smask = 0ULL;
            if (vslots[14] != 0u &&
                stellaris_sim::TryDecodeConstMaskLeaf(reinterpret_cast<const uint8_t*>(vslots[14]), 32u, smask) &&
                (smask & 2ULL) != 0ULL) {
                const uint16_t fid = *reinterpret_cast<const uint16_t*>(trig + 0x220u);
                out.req_flag_bloom |= PlanetFlagBloomBit(fid);
            }
        }
        return;
    }

    if (g_addr_has_modifier_trig != 0u && v3 == g_addr_has_modifier_trig) {
        // Verified 0x01B06BB7: required CStaticModifier* at [trig+0x78]
        const void* mp = *reinterpret_cast<const void* const*>(trig + 0x78u);
        out.req_mod_bloom |= PlanetModBloomBit(mp);
        return;
    }
}

struct DecFilterTlsSlot {
    const void*     dec       = nullptr;
    uint32_t        reset_gen = 0u;
    uint32_t        pad       = 0u;
    DecPlanetFilter filter{};
};
thread_local DecFilterTlsSlot t_dec_pfilter_tls[1024u]{};

static const DecPlanetFilter& GetOrBuildDecPlanetFilter(const uint8_t* dec,
                                                        uint8_t has_pot,
                                                        uint8_t has_allow) noexcept {
    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    const uint32_t slot = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(dec) >> 6u) * 2654435761u) & 1023u;
    DecFilterTlsSlot& sl = t_dec_pfilter_tls[slot];
    if (sl.dec == dec && sl.reset_gen == cur_gen) {
        return sl.filter;
    }
    DecPlanetFilter f{};
    if (has_pot != 0u)   ExtractPlanetFilterRec(dec + 0x570u, 0, f);
    if (has_allow != 0u && f.contradiction == 0u) ExtractPlanetFilterRec(dec + 0x648u, 0, f);
    sl.dec       = dec;
    sl.reset_gen = cur_gen;
    sl.filter    = f;
    return sl.filter;
}

struct EnactCandEntry {
    const uint8_t*      dec;
    const BilinearPlan* pot_plan;
    const BilinearPlan* allow_plan;
    uint64_t            req_flag_bloom;
    uint64_t            req_mod_bloom;
    const void*         excl_pclasses[DecPlanetFilter::kMaxExclClasses];
    uint16_t            orig_idx;
    uint8_t             check_occ;
    uint8_t             check_bq;
    uint8_t             has_pot;
    uint8_t             has_allow;
    uint8_t             excl_pclass_cnt;
    uint8_t             pad;
};

struct EnactClassBucket {
    const void*                 pclass = nullptr;
    std::vector<EnactCandEntry> cands;
};

struct EnactBucketSet {
    std::vector<EnactCandEntry>   any_cands;
    std::vector<EnactClassBucket> class_buckets;
    uint32_t                      active_buckets = 0u;
    bool                          any_check_occ  = false;
    bool                          any_check_bq   = false;
    bool                          any_flag_bloom = false;
    bool                          any_mod_bloom  = false;

    void Reset() noexcept {
        any_cands.clear();
        for (uint32_t i = 0u; i < active_buckets; ++i) {
            class_buckets[i].pclass = nullptr;
            class_buckets[i].cands.clear();
        }
        active_buckets = 0u;
        any_check_occ  = false;
        any_check_bq   = false;
        any_flag_bloom = false;
        any_mod_bloom  = false;
    }

    void Add(const EnactCandEntry& ce, const DecPlanetFilter& pf) noexcept {
        if (ce.check_occ != 0u) any_check_occ = true;
        if (ce.check_bq != 0u)  any_check_bq  = true;
        if (ce.req_flag_bloom != 0ULL) any_flag_bloom = true;
        if (ce.req_mod_bloom != 0ULL)  any_mod_bloom  = true;

        if (pf.pclass_cnt == 0u) {
            any_cands.push_back(ce);
            return;
        }
        for (uint8_t k = 0u; k < pf.pclass_cnt; ++k) {
            const void* cls = pf.pclasses[k];
            uint32_t bi = 0u;
            for (; bi < active_buckets; ++bi) {
                if (class_buckets[bi].pclass == cls) break;
            }
            if (bi == active_buckets) {
                if (active_buckets == class_buckets.size()) {
                    class_buckets.emplace_back();
                }
                class_buckets[bi].pclass = cls;
                class_buckets[bi].cands.clear();
                ++active_buckets;
            }
            class_buckets[bi].cands.push_back(ce);
        }
    }

    const std::vector<EnactCandEntry>* FindBucket(const void* pclass) const noexcept {
        for (uint32_t i = 0u; i < active_buckets; ++i) {
            if (class_buckets[i].pclass == pclass) return &class_buckets[i].cands;
        }
        return nullptr;
    }
};

struct EnactDecisionsTlsCtx {
    uint8_t*        minister      = nullptr;
    const uint8_t*  country       = nullptr;
    EnactBucketSet* col           = nullptr;
    EnactBucketSet* uncol         = nullptr;
    EnactBucketSet* foreign       = nullptr;
    bool            built         = false;
    bool            built_foreign = false;
};

thread_local EnactDecisionsTlsCtx* t_enact_ctx = nullptr;
thread_local EnactBucketSet        t_enact_col_buckets;
thread_local EnactBucketSet        t_enact_uncol_buckets;
thread_local EnactBucketSet        t_enact_foreign_buckets;

static inline uint32_t PdxEnactRngMix(uint32_t seed, uint32_t step) noexcept {
    uint32_t d = seed - step * 0x4AD685B3u;
    d ^= (d >> 8u);
    d += 0x68E31DA4u;
    d ^= (d << 8u);
    d *= 0x1B56C4E9u;
    d ^= (d >> 8u);
    d *= 0x92D68CA2u;
    d ^= (d >> 8u);
    return d;
}

static inline void InitEnactScopePod(LightEventScope& out,
                                     uint64_t scope_type,
                                     uint32_t obj_id,
                                     uint32_t rng_seed,
                                     void* from_ptr) noexcept {
    uint8_t* const b = out.bytes();
    std::memset(b, 0, 0x170u);
    *reinterpret_cast<uintptr_t*>(b + 0x00u) = g_addr_scope_vtbl_a;
    *reinterpret_cast<uint64_t*>(b + 0x08u)  = scope_type;
    *reinterpret_cast<uint32_t*>(b + 0x10u)  = obj_id;
    *reinterpret_cast<uint32_t*>(b + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(b + 0x30u)     = b;
    *reinterpret_cast<void**>(b + 0x38u)     = from_ptr;
    *reinterpret_cast<void**>(b + 0x40u)     = b;
    *reinterpret_cast<uint32_t*>(b + 0x68u)  = rng_seed;
    *reinterpret_cast<uintptr_t*>(b + 0x70u) = g_addr_scope_vtbl_b;
    *reinterpret_cast<void**>(b + 0x78u)     = b + 0x88u;
    *reinterpret_cast<int32_t*>(b + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(b + 0x84u)   = 0;
    *reinterpret_cast<uint16_t*>(b + 0x168u) = 0x0100u;
}

static inline uint8_t EvalEnactResidualCol(const uint8_t* trig,
                                           const BilinearPlan* plan,
                                           void* scope) noexcept {
    if (!plan) return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(trig), scope);
    if (plan->pure_b_cnt == 0u) {
        return (plan->pure_owner_cnt == 0u)
               ? stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(trig), scope)
               : EvalBilinearResidual(trig, plan, scope, 2ULL);
    }
    // Both pure_owner and pure_b already verified true in prefilter -> direct-v3 Planet residual JIT!
    return EvalBilinearResidualNoCountry(trig, plan, scope, 2ULL);
}

static inline uint8_t EvalEnactResidualUncol(const uint8_t* trig,
                                             const BilinearPlan* plan,
                                             void* scope) noexcept {
    if (!plan) return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(trig), scope);
    if (plan->pure_b_cnt == 0u) {
        return stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(trig), scope);
    }
    if (plan->pure_owner_cnt == 0u) {
        return EvalBilinearResidualNoCountry(trig, plan, scope, 2ULL);
    }
    // pure_b already verified true; pure_owner (unsuppressed) must still evaluate on planet scope
    if (plan->pure_a_cnt > 0u && !EvalChildIndices(trig, plan->pure_a_idx, plan->pure_a_cnt, scope)) return 0u;
    if (plan->pure_owner_cnt > 0u && !EvalChildIndices(trig, plan->pure_owner_idx, plan->pure_owner_cnt, scope)) return 0u;
    if (plan->mixed_cnt > 0u && !EvalChildIndices(trig, plan->mixed_idx, plan->mixed_cnt, scope)) return 0u;
    return 1u;
}

static void BuildEnactDecisionsPrefilter(EnactDecisionsTlsCtx& ectx,
                                         const uint8_t* country,
                                         const uint8_t* dec_arr) noexcept {
    ectx.country       = country;
    ectx.built         = true;
    ectx.built_foreign = false;
    ectx.col->Reset();
    ectx.uncol->Reset();

    if (!country || !dec_arr) return;
    const uint8_t* const* decs = *reinterpret_cast<const uint8_t* const* const*>(dec_arr + 0x08u);
    const int32_t         cnt  = *reinterpret_cast<const int32_t*>(dec_arr + 0x14u);
    if (!decs || cnt <= 0) return;
    if (ectx.col->any_cands.capacity() < 128u) ectx.col->any_cands.reserve(128u);
    if (ectx.uncol->any_cands.capacity() < 32u) ectx.uncol->any_cands.reserve(32u);

    const uint32_t country_id = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    LightEventScope sc_o;
    bool sc_o_init = false;
    auto ensure_country_scope = [&]() noexcept {
        if (!sc_o_init) {
            InitCountryScopePod(sc_o, country_id);
            sc_o_init = true;
        }
    };
    auto eval_on_country = [&](const uint8_t* trig, const uint8_t* idx_list, uint8_t idx_cnt) noexcept -> bool {
        ensure_country_scope();
        const bool ok = EvalScopedInnerIndices(trig, idx_list, idx_cnt, sc_o.bytes());
        if (!IsSimpleEventScope(sc_o.bytes())) {
            TeardownLightScope(sc_o);
            sc_o_init = false;
        }
        return ok;
    };
    auto eval_pure_b_on_country = [&](const uint8_t* trig, const BilinearPlan* plan) noexcept -> bool {
        ensure_country_scope();
        const bool ok = EvalPureBIndices(trig, plan, sc_o.bytes());
        if (!IsSimpleEventScope(sc_o.bytes())) {
            TeardownLightScope(sc_o);
            sc_o_init = false;
        }
        return ok;
    };

    using FnPrereqCheck = uint8_t(__fastcall*)(const void*, const void*, void*, uint8_t);

    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* d = decs[i];
        if (!d || d[0x71u] != 0u) continue;

        // Static zero-ai_weight elimination: 0x0CDE4A8 (`test rax, rax; jle`) skips BEFORE +100 and 0x1CBAC30
        if (*reinterpret_cast<const int64_t*>(d + 0xC30u) <= 0 &&
            *reinterpret_cast<const int32_t*>(d + 0xC4Cu) == 0) {
            continue;
        }

        // Country-level CPrerequisites check (exact mirror of 0x04E8865..0x04E88D4)
        const int32_t prereq_cnt = *reinterpret_cast<const int32_t*>(d + 0xC1Cu);
        if (prereq_cnt > 0) {
            const uint8_t* const* prereqs = *reinterpret_cast<const uint8_t* const* const*>(d + 0xC10u);
            bool ok = true;
            for (int32_t pi = 0; pi < prereq_cnt; ++pi) {
                const void* pr = prereqs[pi];
                const uintptr_t pvt = *reinterpret_cast<const uintptr_t*>(pr);
                if (reinterpret_cast<FnPrereqCheck>(*reinterpret_cast<const uintptr_t*>(pvt + 0x08u))(pr, country, nullptr, 1u) == 0u) {
                    ok = false;
                    break;
                }
            }
            if (!ok) continue;
        }

        const uint8_t has_pot = (*reinterpret_cast<const int32_t*>(d + 0x5FCu) != 0) ? 1u : 0u;
        const uint8_t* pot_trig = d + 0x570u;
        const BilinearPlan* pot_plan = has_pot ? GetOrBuildBilinearPlan(pot_trig) : nullptr;
        // Hoisted pure_b (`from = { ... }`): sc_from is ALWAYS `country` for BOTH col and uncol!
        if (pot_plan && pot_plan->pure_b_cnt > 0u) {
            if (!eval_pure_b_on_country(pot_trig, pot_plan)) continue;
        }

        const uint8_t has_allow = (*reinterpret_cast<const int32_t*>(d + 0x6D4u) != 0) ? 1u : 0u;
        const uint8_t* allow_trig = d + 0x648u;
        const BilinearPlan* allow_plan = has_allow ? GetOrBuildBilinearPlan(allow_trig) : nullptr;
        if (allow_plan && allow_plan->pure_b_cnt > 0u) {
            if (!eval_pure_b_on_country(allow_trig, allow_plan)) continue;
        }

        const DecPlanetFilter& pf = GetOrBuildDecPlanetFilter(d, has_pot, has_allow);
        if (pf.contradiction != 0u) continue;

        const uint8_t chk_occ = (d[0xC90u] != 0u) ? 1u : 0u;
        const uint8_t chk_bq  = (*reinterpret_cast<const int64_t*>(d + 0xC68u) > 0 ||
                                 *reinterpret_cast<const int32_t*>(d + 0xC84u) != 0) ? 1u : 0u;
        const uint16_t oidx   = static_cast<uint16_t>(i);

        auto make_cand = [&](uint8_t occ_flag) noexcept -> EnactCandEntry {
            EnactCandEntry ce{};
            ce.dec             = d;
            ce.pot_plan        = pot_plan;
            ce.allow_plan      = allow_plan;
            ce.req_flag_bloom  = pf.req_flag_bloom;
            ce.req_mod_bloom   = pf.req_mod_bloom;
            ce.orig_idx        = oidx;
            ce.check_occ       = occ_flag;
            ce.check_bq        = chk_bq;
            ce.has_pot         = has_pot;
            ce.has_allow       = has_allow;
            ce.excl_pclass_cnt = (pf.pclass_cnt == 0u) ? pf.excl_pclass_cnt : 0u;
            if (ce.excl_pclass_cnt > 0u) {
                std::memcpy(ce.excl_pclasses, pf.excl_pclasses,
                            static_cast<size_t>(ce.excl_pclass_cnt) * sizeof(const void*));
            }
            return ce;
        };

        // Uncolonized candidate eligibility: dec[0xC90]==0, no error-suppressed pure_owner, no top-level `exists = owner`
        if (chk_occ == 0u) {
            bool uncol_ok = true;
            if (pot_plan && pot_plan->pure_owner_cnt > 0u && AllPureOwnerErrorSuppressed(pot_trig, pot_plan)) {
                uncol_ok = false;
            }
            if (uncol_ok && allow_plan && allow_plan->pure_owner_cnt > 0u && AllPureOwnerErrorSuppressed(allow_trig, allow_plan)) {
                uncol_ok = false;
            }
            if (uncol_ok && has_pot && HasTopLevelExistsOwnerTrigger(pot_trig)) {
                uncol_ok = false;
            }
            if (uncol_ok && has_allow && HasTopLevelExistsOwnerTrigger(allow_trig)) {
                uncol_ok = false;
            }
            if (uncol_ok) {
                ectx.uncol->Add(make_cand(0u), pf);
            }
        }

        // Colonized candidate eligibility: hoist pure_owner on `country`
        bool col_ok = true;
        if (pot_plan && pot_plan->pure_owner_cnt > 0u) {
            col_ok = eval_on_country(pot_trig, pot_plan->pure_owner_idx, pot_plan->pure_owner_cnt);
        }
        if (col_ok && allow_plan && allow_plan->pure_owner_cnt > 0u) {
            col_ok = eval_on_country(allow_trig, allow_plan->pure_owner_idx, allow_plan->pure_owner_cnt);
        }
        if (col_ok) {
            ectx.col->Add(make_cand(chk_occ), pf);
        }
    }

    if (sc_o_init) TeardownLightScope(sc_o);
}

// Foreign-owned planets (direct_owner != country): hoist only country-independent filters;
// prereqs & pure_owner are memoized per (dec, eff_owner, epoch).
static void BuildEnactForeignPrefilter(EnactDecisionsTlsCtx& ectx,
                                       const uint8_t* country,
                                       const uint8_t* dec_arr) noexcept {
    ectx.built_foreign = true;
    ectx.foreign->Reset();
    if (!country || !dec_arr) return;

    const uint8_t* const* decs = *reinterpret_cast<const uint8_t* const* const*>(dec_arr + 0x08u);
    const int32_t         cnt  = *reinterpret_cast<const int32_t*>(dec_arr + 0x14u);
    if (!decs || cnt <= 0) return;

    const uint32_t country_id = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    LightEventScope sc_o;
    bool sc_o_init = false;
    auto eval_pure_b_on_country = [&](const uint8_t* trig, const BilinearPlan* plan) noexcept -> bool {
        if (!sc_o_init) {
            InitCountryScopePod(sc_o, country_id);
            sc_o_init = true;
        }
        const bool ok = EvalPureBIndices(trig, plan, sc_o.bytes());
        if (!IsSimpleEventScope(sc_o.bytes())) {
            TeardownLightScope(sc_o);
            sc_o_init = false;
        }
        return ok;
    };

    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* d = decs[i];
        if (!d || d[0x71u] != 0u) continue;
        if (*reinterpret_cast<const int64_t*>(d + 0xC30u) <= 0 &&
            *reinterpret_cast<const int32_t*>(d + 0xC4Cu) == 0) {
            continue;
        }
        const uint8_t has_pot = (*reinterpret_cast<const int32_t*>(d + 0x5FCu) != 0) ? 1u : 0u;
        const uint8_t* pot_trig = d + 0x570u;
        const BilinearPlan* pot_plan = has_pot ? GetOrBuildBilinearPlan(pot_trig) : nullptr;
        if (pot_plan && pot_plan->pure_b_cnt > 0u) {
            if (!eval_pure_b_on_country(pot_trig, pot_plan)) continue;
        }
        const uint8_t has_allow = (*reinterpret_cast<const int32_t*>(d + 0x6D4u) != 0) ? 1u : 0u;
        const uint8_t* allow_trig = d + 0x648u;
        const BilinearPlan* allow_plan = has_allow ? GetOrBuildBilinearPlan(allow_trig) : nullptr;
        if (allow_plan && allow_plan->pure_b_cnt > 0u) {
            if (!eval_pure_b_on_country(allow_trig, allow_plan)) continue;
        }
        const DecPlanetFilter& pf = GetOrBuildDecPlanetFilter(d, has_pot, has_allow);
        if (pf.contradiction != 0u) continue;

        const uint8_t chk_occ = (d[0xC90u] != 0u) ? 1u : 0u;
        const uint8_t chk_bq  = (*reinterpret_cast<const int64_t*>(d + 0xC68u) > 0 ||
                                 *reinterpret_cast<const int32_t*>(d + 0xC84u) != 0) ? 1u : 0u;
        EnactCandEntry ce{};
        ce.dec             = d;
        ce.pot_plan        = pot_plan;
        ce.allow_plan      = allow_plan;
        ce.req_flag_bloom  = pf.req_flag_bloom;
        ce.req_mod_bloom   = pf.req_mod_bloom;
        ce.orig_idx        = static_cast<uint16_t>(i);
        ce.check_occ       = chk_occ;
        ce.check_bq        = chk_bq;
        ce.has_pot         = has_pot;
        ce.has_allow       = has_allow;
        ce.excl_pclass_cnt = (pf.pclass_cnt == 0u) ? pf.excl_pclass_cnt : 0u;
        if (ce.excl_pclass_cnt > 0u) {
            std::memcpy(ce.excl_pclasses, pf.excl_pclasses,
                        static_cast<size_t>(ce.excl_pclass_cnt) * sizeof(const void*));
        }
        ectx.foreign->Add(ce, pf);
    }

    if (sc_o_init) TeardownLightScope(sc_o);
}

static inline bool CheckForeignOwnerPotMemo(const uint8_t* d,
                                            const BilinearPlan* pot_plan,
                                            const uint8_t* eff_owner,
                                            bool is_direct_owner,
                                            uint32_t ep,
                                            bool use_memo) noexcept {
    const uint8_t* pot_trig   = d + 0x570u;
    const int32_t  prereq_cnt = *reinterpret_cast<const int32_t*>(d + 0xC1Cu);
    const bool eval_pure_owner = (is_direct_owner && pot_plan && pot_plan->pure_owner_cnt > 0u);
    if (!is_direct_owner && pot_plan && pot_plan->pure_owner_cnt > 0u &&
        AllPureOwnerErrorSuppressed(pot_trig, pot_plan)) {
        return false;
    }
    if (prereq_cnt <= 0 && !eval_pure_owner) return true;

    const uint8_t memo_mode = eval_pure_owner ? 0u : 2u;
    uintptr_t h_raw = 0u;
    if (use_memo) {
        const uint8_t cached = LookupDecOwnerMemo(d, eff_owner, ep, memo_mode, h_raw);
        if (cached != 2u) return cached != 0u;
    }

    bool ok = true;
    if (prereq_cnt > 0) {
        const uint8_t* const* prereqs = *reinterpret_cast<const uint8_t* const* const*>(d + 0xC10u);
        using FnPrereqCheck = uint8_t(__fastcall*)(const void*, const void*, void*, uint8_t);
        for (int32_t pi = 0; pi < prereq_cnt; ++pi) {
            const void* pr = prereqs[pi];
            const uintptr_t pvt2 = *reinterpret_cast<const uintptr_t*>(pr);
            if (reinterpret_cast<FnPrereqCheck>(*reinterpret_cast<const uintptr_t*>(pvt2 + 0x08u))(pr, eff_owner, nullptr, 1u) == 0u) {
                ok = false;
                break;
            }
        }
    }
    if (ok && eval_pure_owner) {
        LightEventScope sc_o;
        InitCountryScopePod(sc_o, *reinterpret_cast<const uint32_t*>(eff_owner + 0x20u));
        ok = EvalScopedInnerIndices(pot_trig, pot_plan->pure_owner_idx, pot_plan->pure_owner_cnt, sc_o.bytes());
        TeardownLightScope(sc_o);
    }
    if (use_memo) {
        StoreDecOwnerMemo(d, eff_owner, ep, memo_mode, ok ? 1u : 0u, h_raw);
    }
    return ok;
}

static inline bool CheckForeignOwnerAllowMemo(const uint8_t* d,
                                              const BilinearPlan* allow_plan,
                                              const uint8_t* eff_owner,
                                              bool is_direct_owner,
                                              uint32_t ep,
                                              bool use_memo) noexcept {
    if (!allow_plan || allow_plan->pure_owner_cnt == 0u) return true;
    const uint8_t* allow_trig = d + 0x648u;
    if (!is_direct_owner) {
        return !AllPureOwnerErrorSuppressed(allow_trig, allow_plan);
    }
    uintptr_t h_raw = 0u;
    if (use_memo) {
        const uint8_t cached = LookupDecOwnerMemo(d, eff_owner, ep, 1u, h_raw);
        if (cached != 2u) return cached != 0u;
    }
    LightEventScope sc_o;
    InitCountryScopePod(sc_o, *reinterpret_cast<const uint32_t*>(eff_owner + 0x20u));
    const bool ok = EvalScopedInnerIndices(allow_trig, allow_plan->pure_owner_idx, allow_plan->pure_owner_cnt, sc_o.bytes());
    TeardownLightScope(sc_o);
    if (use_memo) {
        StoreDecOwnerMemo(d, eff_owner, ep, 1u, ok ? 1u : 0u, h_raw);
    }
    return ok;
}

void __fastcall DetourEnactDecisions(uint8_t* minister) noexcept {
    if (!minister || t_enact_ctx != nullptr) {
        g_orig_enact_decs(minister);
        return;
    }
    EnactDecisionsTlsCtx local_ctx{};
    local_ctx.minister = minister;
    local_ctx.col      = &t_enact_col_buckets;
    local_ctx.uncol    = &t_enact_uncol_buckets;
    local_ctx.foreign  = &t_enact_foreign_buckets;
    t_enact_ctx        = &local_ctx;
    g_orig_enact_decs(minister);
    t_enact_ctx        = nullptr;
}

void __fastcall DetourEnactDecisionsLambda(uint8_t* ctx, uint64_t planet_target) noexcept {
    EnactDecisionsTlsCtx* actx = t_enact_ctx;
    if (!ctx || !actx || !stellaris_sim::IsScriptProfilerOffExport()) {
        g_orig_enact_dec_lambda(ctx, planet_target);
        return;
    }
    uint8_t* const minister = *reinterpret_cast<uint8_t* const*>(ctx + 0x00u);
    uint8_t* const country  = *reinterpret_cast<uint8_t* const*>(ctx + 0x08u);
    const uint8_t* dec_arr  = *reinterpret_cast<const uint8_t* const*>(ctx + 0x10u);
    if (!minister || !country || !dec_arr || actx->minister != minister) {
        g_orig_enact_dec_lambda(ctx, planet_target);
        return;
    }

    // Fast-path standard planet targets (tag == 0)
    const int8_t   tag    = static_cast<int8_t>(planet_target >> 32u);
    const uint32_t obj_id = static_cast<uint32_t>(planet_target);
    if (tag != 0) {
        g_orig_enact_dec_lambda(ctx, planet_target);
        return;
    }
    uint8_t* const planet_obj = ResolvePool(g_planet_pool_slot, obj_id, 0x18u, g_null_planet_slot);
    if (!planet_obj || !CallVtableBool(planet_obj, 0x20u)) {
        g_orig_enact_dec_lambda(ctx, planet_target);
        return;
    }
    uint8_t* const planet_iface = planet_obj + 0x20u;
    if (!CallVtableBool(planet_iface, 0x20u)) {
        g_orig_enact_dec_lambda(ctx, planet_target);
        return;
    }

    // Resolve direct owner first; if uncolonized, resolve system owner via planet_iface->vt[+0x80]()
    const uintptr_t pvt = *reinterpret_cast<const uintptr_t*>(planet_iface);
    using FnGetOwnerId = uint32_t*(__fastcall*)(uint8_t*, uint32_t*);
    uint32_t direct_oid = 0xFFFFFFFFu;
    const uint32_t* poid = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(pvt + 0x58u))(planet_iface, &direct_oid);
    uint8_t* const null_country = *reinterpret_cast<uint8_t* const*>(g_null_country_slot);
    uint8_t* const direct_owner = poid ? ResolvePool(g_country_pool_slot, *poid, 0x20u, g_null_country_slot) : null_country;
    const bool is_direct_owner = (direct_owner != null_country && CallVtableBool(direct_owner + 0x18u, 0x08u));

    uint8_t* const ai_ctx  = *reinterpret_cast<uint8_t* const*>(minister + 0x08u);
    const uint32_t r9d     = *reinterpret_cast<const uint32_t*>(ai_ctx + 0x32Cu);
    const uint32_t r10_330 = *reinterpret_cast<const uint32_t*>(ai_ctx + 0x330u);

    uint8_t* eff_owner = direct_owner;
    if (!is_direct_owner) {
        using FnGetSysForOwner = const uint8_t*(__fastcall*)(uint8_t*);
        const uint8_t* sys_obj = reinterpret_cast<FnGetSysForOwner>(*reinterpret_cast<const uintptr_t*>(pvt + 0x80u))(planet_iface);
        eff_owner = sys_obj
                    ? ResolvePool(g_country_pool_slot, *reinterpret_cast<const uint32_t*>(sys_obj + 0x1598u), 0x20u, g_null_country_slot)
                    : null_country;
        if (!sys_obj || eff_owner == null_country || !CallVtableBool(eff_owner + 0x18u, 0x08u)) {
            // Every decision fails 0x04E87A9: advance RNG exactly per 0x00CDDE2A and return!
            *reinterpret_cast<uint32_t*>(ai_ctx + 0x32Cu) = r9d + 1u;
            return;
        }
    }

    const bool is_foreign_owner = (eff_owner != country);
    // Exact RNG step on *(minister + 8) + 0x32C (0x00CDDDD1..0x00CDDE2A)
    *reinterpret_cast<uint32_t*>(ai_ctx + 0x32Cu) = r9d + 1u;

    const EnactBucketSet* bset = nullptr;
    if (!is_foreign_owner) {
        if (!actx->built) {
            BuildEnactDecisionsPrefilter(*actx, country, dec_arr);
        }
        bset = is_direct_owner ? actx->col : actx->uncol;
    } else {
        if (!actx->built_foreign) {
            BuildEnactForeignPrefilter(*actx, country, dec_arr);
        }
        bset = actx->foreign;
    }

    // Planet-class bucketing lookup (verified CPlanet::m_pPlanetClass at planet_obj + 0x148)
    const void* const planet_class = *reinterpret_cast<const void* const*>(planet_obj + 0x148u);
    const auto& any_cands = bset->any_cands;
    const std::vector<EnactCandEntry>* const cls_cands = bset->FindBucket(planet_class);
    const size_t n_any = any_cands.size();
    const size_t n_cls = cls_cands ? cls_cands->size() : 0u;
    if (n_any == 0u && n_cls == 0u) return;

    // Planet flags at planet_obj+0x218/+0x224; timed modifiers at planet_iface+0x268/+0x274 (stride 0x28).
    uint64_t planet_flag_bloom = 0ULL;
    if (bset->any_flag_bloom) {
        const uint16_t* fl_arr = *reinterpret_cast<const uint16_t* const*>(planet_obj + 0x218u);
        const int32_t   fl_cnt = *reinterpret_cast<const int32_t*>(planet_obj + 0x224u);
        if (fl_arr && fl_cnt > 0) {
            for (int32_t fi = 0; fi < fl_cnt; ++fi) {
                planet_flag_bloom |= PlanetFlagBloomBit(fl_arr[fi]);
            }
        }
    }
    uint64_t planet_mod_bloom = 0ULL;
    if (bset->any_mod_bloom) {
        const uint8_t* md_arr = *reinterpret_cast<const uint8_t* const*>(planet_iface + 0x268u);
        const int32_t  md_cnt = *reinterpret_cast<const int32_t*>(planet_iface + 0x274u);
        if (md_arr && md_cnt > 0) {
            for (int32_t mi = 0; mi < md_cnt; ++mi) {
                const void* mp = *reinterpret_cast<const void* const*>(md_arr + static_cast<size_t>(mi) * 0x28u + 8u);
                planet_mod_bloom |= PlanetModBloomBit(mp);
            }
        }
    }

    // Exact scope RNG seed derivation (0x00CDDF7F..0x00CDE200)
    const uint32_t r15d      = PdxEnactRngMix(r10_330, r9d) & 0x7FFFFFFFu;
    const uint32_t r8d       = PdxEnactRngMix(0x5EA6BA9Fu, r15d);
    const uint32_t r12d      = PdxEnactRngMix(0u, r8d) & 0x7FFFFFFFu;
    const uint32_t from_seed = PdxEnactRngMix(0x5EA6BA9Fu, r12d);

    const uint32_t country_id = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    LightEventScope sc_from;
    LightEventScope sc_planet;
    InitEnactScopePod(sc_from, 4ull, country_id, from_seed, sc_from.bytes());
    InitEnactScopePod(sc_planet, 2ull, obj_id, r8d + 1u, sc_from.bytes());

    // Hoist occupation check 1x per colonized planet
    bool is_occ = false;
    if (is_direct_owner && bset->any_check_occ) {
        const uint32_t psys_id = *reinterpret_cast<const uint32_t*>(planet_iface + 0xC0u);
        const uint8_t* psys = ResolvePool(g_planet_sys_pool_slot, psys_id, 0x10u, g_null_planet_sys_slot);
        is_occ = (g_fn_planet_is_occ(psys) != 0u);
    }

    // Hoist queued decision list 1x per planet
    const void* queued_decs[32]{};
    int32_t queued_cnt = 0;
    bool bq_overflow = false;
    const uint8_t* bq_ptr = nullptr;
    if (bset->any_check_bq) {
        const uint32_t bq_id = *reinterpret_cast<const uint32_t*>(planet_iface + 0xC4u);
        bq_ptr = ResolvePool(g_buildq_pool_slot, bq_id, 0x08u, g_null_buildq_slot);
        const int32_t qcnt = *reinterpret_cast<const int32_t*>(bq_ptr + 0x2Cu);
        if (qcnt > 0) {
            const uint32_t* qids = *reinterpret_cast<const uint32_t* const*>(bq_ptr + 0x20u);
            using FnItemGetDec = uint8_t(__fastcall*)(const void*, const void*, const void**);
            const void* type_desc = reinterpret_cast<const void*>(g_dec_item_type_desc);
            for (int32_t qi = 0; qi < qcnt; ++qi) {
                const uint8_t* item = ResolvePool(g_builditem_pool_slot, qids[qi], 0x08u, g_null_builditem_slot);
                const void* inner = *reinterpret_cast<const void* const*>(item + 0x18u);
                const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(inner);
                const void* out_dec = nullptr;
                if (reinterpret_cast<FnItemGetDec>(*reinterpret_cast<const uintptr_t*>(ivt + 0xA0u))(inner, type_desc, &out_dec) != 0u &&
                    out_dec != nullptr) {
                    if (queued_cnt < 32) {
                        queued_decs[queued_cnt++] = out_dec;
                    } else {
                        bq_overflow = true;
                        break;
                    }
                }
            }
        }
    }

    int64_t* const        best_weight = *reinterpret_cast<int64_t* const*>(ctx + 0x18u);
    const uint8_t** const best_dec    = *reinterpret_cast<const uint8_t** const*>(ctx + 0x20u);
    uint64_t* const       best_target = *reinterpret_cast<uint64_t* const*>(ctx + 0x28u);
    const uint8_t* const  pref_dec    = *reinterpret_cast<const uint8_t* const*>(minister + 0x60u);
    const bool            ro_memo_ok  = is_foreign_owner && stellaris_deep::IsInReadOnlyParForContext();
    const uint32_t        ro_ep       = ro_memo_ok ? stellaris_deep::GetDeepEpoch() : 0u;

    using FnApplyWeightMod = void(__fastcall*)(void* mod, int64_t* io_weight, void* scope);
    using FnItemGetDec     = uint8_t(__fastcall*)(const void*, const void*, const void**);

    // 2-way merge walk over `any_cands` and `cls_cands` by `orig_idx` -> 100% exact decision order!
    size_t ia = 0u;
    size_t ib = 0u;
    while (ia < n_any || ib < n_cls) {
        const EnactCandEntry& ce = (ia < n_any && (ib >= n_cls || any_cands[ia].orig_idx < (*cls_cands)[ib].orig_idx))
                                   ? any_cands[ia++]
                                   : (*cls_cands)[ib++];

        if (ce.check_occ != 0u && (!is_direct_owner || is_occ)) continue;
        if (ce.excl_pclass_cnt != 0u) {
            bool excluded = false;
            for (uint8_t ek = 0u; ek < ce.excl_pclass_cnt; ++ek) {
                if (ce.excl_pclasses[ek] == planet_class) { excluded = true; break; }
            }
            if (excluded) continue;
        }
        if ((ce.req_flag_bloom & ~planet_flag_bloom) != 0ULL) continue;
        if ((ce.req_mod_bloom & ~planet_mod_bloom) != 0ULL) continue;

        const uint8_t* const d = ce.dec;
        if (is_foreign_owner) {
            if (!CheckForeignOwnerPotMemo(d, ce.pot_plan, eff_owner, is_direct_owner, ro_ep, ro_memo_ok)) {
                continue;
            }
        }

        if (ce.check_bq != 0u && (queued_cnt > 0 || bq_overflow)) {
            bool already_queued = false;
            if (!bq_overflow) {
                for (int32_t qi = 0; qi < queued_cnt; ++qi) {
                    if (queued_decs[qi] == d) { already_queued = true; break; }
                }
            } else if (bq_ptr) {
                const int32_t qcnt = *reinterpret_cast<const int32_t*>(bq_ptr + 0x2Cu);
                const uint32_t* qids = *reinterpret_cast<const uint32_t* const*>(bq_ptr + 0x20u);
                const void* type_desc = reinterpret_cast<const void*>(g_dec_item_type_desc);
                for (int32_t qi = 0; qi < qcnt; ++qi) {
                    const uint8_t* item = ResolvePool(g_builditem_pool_slot, qids[qi], 0x08u, g_null_builditem_slot);
                    const void* inner = *reinterpret_cast<const void* const*>(item + 0x18u);
                    const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(inner);
                    const void* out_dec = nullptr;
                    if (reinterpret_cast<FnItemGetDec>(*reinterpret_cast<const uintptr_t*>(ivt + 0xA0u))(inner, type_desc, &out_dec) != 0u &&
                        out_dec == d) {
                        already_queued = true;
                        break;
                    }
                }
            }
            if (already_queued) continue;
        }

        if (ce.has_pot != 0u) {
            const uint8_t* pot_trig = d + 0x570u;
            const uint8_t pot_ok = is_direct_owner
                                   ? EvalEnactResidualCol(pot_trig, ce.pot_plan, sc_planet.bytes())
                                   : EvalEnactResidualUncol(pot_trig, ce.pot_plan, sc_planet.bytes());
            if (pot_ok == 0u) continue;
        }

        if (ce.has_allow != 0u) {
            if (is_foreign_owner) {
                if (!CheckForeignOwnerAllowMemo(d, ce.allow_plan, eff_owner, is_direct_owner, ro_ep, ro_memo_ok)) {
                    continue;
                }
            }
            const uint8_t* allow_trig = d + 0x648u;
            const uint8_t allow_ok = is_direct_owner
                                     ? EvalEnactResidualCol(allow_trig, ce.allow_plan, sc_planet.bytes())
                                     : EvalEnactResidualUncol(allow_trig, ce.allow_plan, sc_planet.bytes());
            if (allow_ok == 0u) continue;
        }

        // Exact ai_weight evaluation (0x00CDE442..0x00CDE500)
        int64_t w = *reinterpret_cast<const int64_t*>(d + 0xC30u);
        const int32_t mod_cnt = *reinterpret_cast<const int32_t*>(d + 0xC4Cu);
        if (mod_cnt > 0) {
            void* const* mods = *reinterpret_cast<void* const* const*>(d + 0xC40u);
            for (int32_t mi = 0; mi < mod_cnt; ++mi) {
                void* m = mods[mi];
                const uintptr_t mvt = *reinterpret_cast<const uintptr_t*>(m);
                reinterpret_cast<FnApplyWeightMod>(*reinterpret_cast<const uintptr_t*>(mvt + 0x20u))(m, &w, sc_planet.bytes());
            }
        }
        if (w <= 0) continue;

        if (d == pref_dec) w += 100LL;
        const int64_t cur_best = *best_weight;
        bool take = (w > cur_best);
        if (!take && w == cur_best) {
            const int32_t rv = g_fn_enact_tiebreak(minister);
            take = ((rv % 2) == 1);
        }
        if (take) {
            *best_dec    = d;
            *best_weight = w;
            *best_target = planet_target;
        }
    }

    TeardownLightScope(sc_planet);
    TeardownLightScope(sc_from);
}

static uintptr_t DecodeEnactTieBreakFn(uintptr_t lambda_addr) noexcept {
    uint8_t buf[0x900u]{};
    if (!perf_hook::SafeReadBytes(lambda_addr, buf, sizeof(buf))) return 0u;
    for (size_t i = 0; i + 17u <= sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x3Bu && buf[i + 2u] == 0x02u &&
            buf[i + 3u] == 0x7Fu && buf[i + 5u] == 0x75u && buf[i + 7u] == 0xE8u &&
            buf[i + 12u] == 0x25u && buf[i + 13u] == 0x01u && buf[i + 14u] == 0x00u &&
            buf[i + 15u] == 0x00u && buf[i + 16u] == 0x80u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 8u, 4u);
            return lambda_addr + i + 12u + static_cast<intptr_t>(rel);
        }
    }
    return 0u;
}

// CStarbaseComponent::Potential (0x009BFD00) + Possible (0x009BFB00) +
// CMegastructureType::Potential (0x00E69D30) + CanBuildInSystem (0x00E65370)
using FnSbCompPotential  = uint8_t(__fastcall*)(const uint8_t* comp, const uint8_t* starbase);
using FnSbCompPossible   = uint8_t(__fastcall*)(const uint8_t* comp, void* scope, void* tooltip);
using FnSbGetOwner       = const uint8_t*(__fastcall*)(const uint8_t* starbase);
using FnMegaPotential    = uint8_t(__fastcall*)(const uint8_t* mega_type, const uint8_t* country, const void* from_scope);
using FnMegaCanBuildSys  = uint8_t(__fastcall*)(const uint8_t* mega_type, const uint8_t* country, const uint8_t* obj);

FnSbCompPotential g_orig_sb_comp_potential = nullptr;
FnSbCompPossible  g_orig_sb_comp_possible  = nullptr;
FnSbGetOwner      g_fn_sb_get_owner        = nullptr;
FnMegaPotential   g_orig_mega_potential    = nullptr;
FnMegaCanBuildSys g_orig_mega_can_build_sys = nullptr;
uintptr_t         g_null_tech_mgr_slot     = 0u;

struct SbOwnerMemoTls {
    const void* comp  = nullptr;
    const void* owner = nullptr;
    uint32_t    epoch = 0u;
    uint8_t     mode  = 0u; // 0 = Potential, 1 = Possible
    uint8_t     res   = 0u;
    uint8_t     pad[2]{};
};
thread_local SbOwnerMemoTls t_sb_owner_memo[512u]{};

struct alignas(32) SbOwnerMemoL2 {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    const void*           comp{nullptr};
    const void*           owner{nullptr};
    uint8_t               mode{0u};
    uint8_t               res{0u};
    uint8_t               pad[6]{};
};
alignas(64) SbOwnerMemoL2 g_sb_owner_l2[2048u]{};

static inline uint8_t LookupSbOwnerMemo(const uint8_t* comp,
                                        const uint8_t* owner,
                                        uint32_t ep,
                                        uint8_t mode,
                                        uintptr_t& out_h_raw) noexcept {
    out_h_raw = (reinterpret_cast<uintptr_t>(comp) >> 6u) ^
                ((reinterpret_cast<uintptr_t>(owner) >> 6u) * 2654435761ull) ^
                (static_cast<uintptr_t>(mode) * 0x9E3779B97F4A7C15ull);
    const SbOwnerMemoTls& tsl = t_sb_owner_memo[out_h_raw & 511u];
    if (tsl.epoch == ep && tsl.comp == comp && tsl.owner == owner && tsl.mode == mode) {
        return tsl.res;
    }
    const SbOwnerMemoL2& l2 = g_sb_owner_l2[out_h_raw & 2047u];
    const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t l2_ep = l2.epoch;
        const void*    l2_c  = l2.comp;
        const void*    l2_o  = l2.owner;
        const uint8_t  l2_m  = l2.mode;
        const uint8_t  l2_r  = l2.res;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (l2.seq.load(std::memory_order_relaxed) == s1 &&
            l2_ep == ep && l2_c == comp && l2_o == owner && l2_m == mode) {
            SbOwnerMemoTls& dst = t_sb_owner_memo[out_h_raw & 511u];
            dst.comp = comp; dst.owner = owner; dst.epoch = ep; dst.mode = mode; dst.res = l2_r;
            return l2_r;
        }
    }
    return 2u;
}

static inline void StoreSbOwnerMemo(const uint8_t* comp,
                                    const uint8_t* owner,
                                    uint32_t ep,
                                    uint8_t mode,
                                    uint8_t res,
                                    uintptr_t h_raw) noexcept {
    SbOwnerMemoL2& l2 = g_sb_owner_l2[h_raw & 2047u];
    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.epoch = ep; l2.comp = comp; l2.owner = owner; l2.mode = mode; l2.res = res;
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    SbOwnerMemoTls& tsl = t_sb_owner_memo[h_raw & 511u];
    tsl.comp = comp; tsl.owner = owner; tsl.epoch = ep; tsl.mode = mode; tsl.res = res;
}

static uintptr_t DecodeSbGetOwnerFn(uintptr_t sb_pot_addr) noexcept {
    uint8_t buf[0x260u]{};
    if (!perf_hook::SafeReadBytes(sb_pot_addr, buf, sizeof(buf))) return 0u;
    for (size_t i = 0; i + 11u <= sizeof(buf); ++i) {
        if (buf[i] == 0x49u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xCEu &&
            buf[i + 3u] == 0xE8u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0x48u &&
            buf[i + 10u] == 0x20u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 4u, 4u);
            return sb_pot_addr + i + 8u + static_cast<intptr_t>(rel);
        }
    }
    return 0u;
}

// 0-RVA decode of g_null_tech_mgr_slot from CMegastructureType::Potential (0x00E69D84)
static uintptr_t DecodeMegaNullTechMgrSlot(uintptr_t mega_pot_addr) noexcept {
    uint8_t buf[0xA0u]{};
    if (!perf_hook::SafeReadBytes(mega_pot_addr, buf, sizeof(buf))) return 0u;
    for (size_t i = 0; i + 17u <= sizeof(buf); ++i) {
        // 48 8B 0D <disp32> 48 8B 01 48 8D 97 10 05 00 00
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x0Du &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0x01u &&
            buf[i + 10u] == 0x48u && buf[i + 11u] == 0x8Du && buf[i + 12u] == 0x97u &&
            buf[i + 13u] == 0x10u && buf[i + 14u] == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 3u, 4u);
            return mega_pot_addr + i + 7u + static_cast<intptr_t>(disp);
        }
    }
    return 0u;
}

uint8_t __fastcall DetourSbCompPotential(const uint8_t* comp, const uint8_t* starbase) noexcept {
    if (!comp || !starbase) return g_orig_sb_comp_potential(comp, starbase);
    // Immediate fast-outs BEFORE any CEventScope construction or owner lookup (0x009C007B..0x009C008D)
    if (comp[0x71u] != 0u) return 0u;
    if (*reinterpret_cast<const int32_t*>(comp + 0x13E4u) == 0) return 1u;

    if (!g_fn_sb_get_owner || !stellaris_deep::IsInReadOnlyParForContext() || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_sb_comp_potential(comp, starbase);
    }

    const uint8_t* const pot_trig = comp + 0x1358u;
    const BilinearPlan* const plan = GetOrBuildBilinearPlan(pot_trig);
    if (!plan) return g_orig_sb_comp_potential(comp, starbase);

    const uint8_t* const owner = g_fn_sb_get_owner(starbase);
    const uint8_t* const null_country = *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);
    if (!owner || owner == null_country || !CallVtableBool(owner + 0x18u, 0x08u)) {
        return g_orig_sb_comp_potential(comp, starbase);
    }

    const uint32_t sb_id    = *reinterpret_cast<const uint32_t*>(starbase + 0x08u);
    const uint32_t owner_id = *reinterpret_cast<const uint32_t*>(owner + 0x20u);

    // If trigger has `owner = { ... }` clauses, verify starbase pool hit so `owner` resolves identically to `from`
    if (plan->pure_owner_cnt > 0u && g_sb_obj_pool_slot != 0u) {
        if (ResolvePoolHitOnly(g_sb_obj_pool_slot, sb_id, 0x08u) != starbase) {
            return g_orig_sb_comp_potential(comp, starbase);
        }
    }

    // Memoize pure_owner + pure_b (`from`) country-only clauses per (epoch, comp, owner)
    const bool has_country_clauses = (plan->pure_owner_cnt > 0u || plan->pure_b_cnt > 0u);
    if (has_country_clauses) {
        const uint32_t ep = stellaris_deep::GetDeepEpoch();
        uintptr_t h_raw = 0u;
        uint8_t c_ok = LookupSbOwnerMemo(comp, owner, ep, 0u, h_raw);
        if (c_ok == 2u) {
            LightEventScope sc_o;
            InitCountryScopePod(sc_o, owner_id);
            *reinterpret_cast<uint32_t*>(sc_o.bytes() + 0x24u) = 0xFFFFFFFFu;
            *reinterpret_cast<uint32_t*>(sc_o.bytes() + 0x68u) = 0xEDE419C6u;
            bool ok = true;
            if (plan->pure_owner_cnt > 0u) {
                ok = EvalScopedInnerIndices(pot_trig, plan->pure_owner_idx, plan->pure_owner_cnt, sc_o.bytes());
            }
            if (ok && plan->pure_b_cnt > 0u) {
                ok = EvalPureBIndices(pot_trig, plan, sc_o.bytes());
            }
            TeardownLightScope(sc_o);
            c_ok = ok ? 1u : 0u;
            StoreSbOwnerMemo(comp, owner, ep, 0u, c_ok, h_raw);
        }
        if (c_ok == 0u) return 0u;
        if (plan->pure_a_cnt == 0u && plan->mixed_cnt == 0u) return 1u;
    }

    // Evaluate remaining starbase-local/mixed clauses with lightweight POD scopes
    LightEventScope sc_from;
    InitCountryScopePod(sc_from, owner_id);
    *reinterpret_cast<uint32_t*>(sc_from.bytes() + 0x24u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(sc_from.bytes() + 0x68u) = 0xEDE419C6u;

    LightEventScope sc_sb;
    uint8_t* const sb_b = sc_sb.bytes();
    std::memset(sb_b, 0, 0x170u);
    *reinterpret_cast<uintptr_t*>(sb_b + 0x00u) = g_addr_scope_vtbl_a;
    *reinterpret_cast<uint64_t*>(sb_b + 0x08u)  = 0x20000ull; // Starbase
    *reinterpret_cast<uint32_t*>(sb_b + 0x10u)  = sb_id;
    *reinterpret_cast<uint32_t*>(sb_b + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(sb_b + 0x30u)     = sb_b;
    *reinterpret_cast<void**>(sb_b + 0x38u)     = sc_from.bytes();
    *reinterpret_cast<void**>(sb_b + 0x40u)     = sb_b;
    *reinterpret_cast<uint32_t*>(sb_b + 0x68u)  = 0xEDE419C6u;
    *reinterpret_cast<uintptr_t*>(sb_b + 0x70u) = g_addr_scope_vtbl_b;
    *reinterpret_cast<void**>(sb_b + 0x78u)     = sb_b + 0x88u;
    *reinterpret_cast<int32_t*>(sb_b + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(sb_b + 0x84u)   = 0;

    uint8_t res = 1u;
    if (!has_country_clauses) {
        res = stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(pot_trig), sb_b);
    } else {
        const uint64_t sb_bit = (g_sb_obj_pool_slot != 0u &&
                                 ResolvePoolHitOnly(g_sb_obj_pool_slot, sb_id, 0x08u) == starbase)
                                ? 0x20000ULL : 0ULL;
        res = EvalBilinearResidualNoCountry(pot_trig, plan, sb_b, sb_bit);
    }

    TeardownLightScope(sc_sb);
    TeardownLightScope(sc_from);
    return res;
}

// Verified 0x009BFB00: CStarbaseComponent::Possible(comp, scope, tooltip)
// Empty check at comp+0x130C, CAndTrigger at comp+0x1280.
uint8_t __fastcall DetourSbCompPossible(const uint8_t* comp, void* scope, void* tooltip) noexcept {
    if (!comp || !scope || tooltip != nullptr || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_sb_comp_possible(comp, scope, tooltip);
    }
    if (*reinterpret_cast<const int32_t*>(comp + 0x130Cu) == 0) return 1u;

    const uint8_t* const poss_trig = comp + 0x1280u;
    if (stellaris_deep::IsInReadOnlyParForContext() && g_country_pool_slot != 0u) {
        const BilinearPlan* const plan = GetOrBuildBilinearPlan(poss_trig);
        if (plan && (plan->pure_owner_cnt > 0u || plan->pure_b_cnt > 0u)) {
            const uint8_t* const sc = static_cast<const uint8_t*>(scope);
            const uint8_t* const from_sc = *reinterpret_cast<const uint8_t* const*>(sc + 0x38u);
            if (from_sc && from_sc != sc && *reinterpret_cast<const uint64_t*>(from_sc + 0x08u) == 4ull) {
                const uint32_t owner_id = *reinterpret_cast<const uint32_t*>(from_sc + 0x10u);
                const uint8_t* const owner = ResolvePoolHitOnly(g_country_pool_slot, owner_id, 0x20u);
                bool owner_matches = (owner != nullptr && CallVtableBool(owner + 0x18u, 0x08u));
                if (owner_matches && plan->pure_owner_cnt > 0u) {
                    owner_matches = false;
                    if (*reinterpret_cast<const uint64_t*>(sc + 0x08u) == 0x20000ull &&
                        g_sb_obj_pool_slot != 0u && g_fn_sb_get_owner != nullptr) {
                        const uint32_t sb_id = *reinterpret_cast<const uint32_t*>(sc + 0x10u);
                        const uint8_t* const sb = ResolvePoolHitOnly(g_sb_obj_pool_slot, sb_id, 0x08u);
                        if (sb && g_fn_sb_get_owner(sb) == owner) owner_matches = true;
                    }
                }
                if (owner_matches) {
                    const uint32_t ep = stellaris_deep::GetDeepEpoch();
                    uintptr_t h_raw = 0u;
                    uint8_t c_ok = LookupSbOwnerMemo(comp, owner, ep, 1u, h_raw);
                    if (c_ok == 2u) {
                        LightEventScope sc_o;
                        InitCountryScopePod(sc_o, owner_id);
                        *reinterpret_cast<uint32_t*>(sc_o.bytes() + 0x24u) = 0xFFFFFFFFu;
                        *reinterpret_cast<uint32_t*>(sc_o.bytes() + 0x68u) = 0xEDE419C6u;
                        bool ok = true;
                        if (plan->pure_owner_cnt > 0u) {
                            ok = EvalScopedInnerIndices(poss_trig, plan->pure_owner_idx, plan->pure_owner_cnt, sc_o.bytes());
                        }
                        if (ok && plan->pure_b_cnt > 0u) {
                            ok = EvalPureBIndices(poss_trig, plan, sc_o.bytes());
                        }
                        TeardownLightScope(sc_o);
                        c_ok = ok ? 1u : 0u;
                        StoreSbOwnerMemo(comp, owner, ep, 1u, c_ok, h_raw);
                    }
                    if (c_ok == 0u) return 0u;
                    const uint64_t sc_bit = (*reinterpret_cast<const uint64_t*>(sc + 0x08u) == 0x20000ull &&
                                             g_sb_obj_pool_slot != 0u &&
                                             ResolvePoolHitOnly(g_sb_obj_pool_slot, *reinterpret_cast<const uint32_t*>(sc + 0x10u), 0x08u) != nullptr)
                                            ? 0x20000ULL : 0ULL;
                    return EvalBilinearResidualNoCountry(poss_trig, plan, scope, sc_bit);
                }
            }
        }
    }
    return stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(poss_trig), scope);
}

// Starbase AI: SizeAllowBldg (0x008B9ED0) + SizeAllowMod (0x008B9F60)
// Session-Invariant DB Memo + CanBuildBuilding (0x008C3650) Pre-Scope Hoist
using FnSbSizeAllow      = uint8_t(__fastcall*)(const uint8_t* sb, const uint8_t* comp_type, int32_t slot_idx);
using FnSbCanBuildBldg   = uint8_t(__fastcall*)(const uint8_t* sb, const uint8_t* bldg_type, int32_t slot_idx, void* tooltip);
using FnSbCanBuildInner  = uint8_t(__fastcall*)(const uint8_t* sb, void* scope, const uint8_t* bldg_type, int32_t slot_idx, void* tooltip);

FnSbSizeAllow     g_orig_sb_size_allow_bldg     = nullptr;
FnSbSizeAllow     g_orig_sb_size_allow_mod      = nullptr;
FnSbCanBuildBldg  g_orig_sb_can_build_bldg      = nullptr;
FnSbCanBuildInner g_fn_sb_can_build_bldg_inner  = nullptr;
uint32_t          g_sb_size_slot_cnt_off[2]     = {0u, 0u}; // decoded 0-RVA from 0x05A90F0 / 0x05A9200
uint32_t          g_sb_can_build_max_slot_off   = 0u;       // decoded 0-RVA from 0x08C76B7 (0x14E8)
uint8_t           g_sb_can_build_size_kind      = 0xFFu;    // 0 = bldg, 1 = mod, 0xFF = unknown

struct SbSizeAllowTlsSlot {
    const void* sb_level  = nullptr;
    const void* comp_type = nullptr;
    int32_t     slot_idx  = -1;
    uint32_t    reset_gen = 0u;
    uint8_t     kind      = 0xFFu;
    uint8_t     res       = 0u;
    uint8_t     pad[2]{};
};
thread_local SbSizeAllowTlsSlot t_sb_size_allow_tls[256u]{};

struct alignas(32) SbSizeAllowL2Slot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              reset_gen{0u};
    const void*           sb_level{nullptr};
    const void*           comp_type{nullptr};
    int32_t               slot_idx{-1};
    uint8_t               kind{0xFFu};
    uint8_t               res{0u};
    uint8_t               pad[2]{};
};
alignas(64) SbSizeAllowL2Slot g_sb_size_allow_l2[4096u]{};

static uint32_t DecodeSbSizeSlotCntOff(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x40u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return 0u;
    uintptr_t callee = 0u;
    for (size_t i = 0u; i + 20u <= sizeof(buf); ++i) {
        // 48 8B 89 90 08 00 00 48 8B DA 48 8D 54 24 20 E8 <rel32>
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x89u &&
            buf[i + 3u] == 0x90u && buf[i + 4u] == 0x08u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 15u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 16u, 4u);
            callee = fn_addr + i + 20u + static_cast<intptr_t>(rel);
            break;
        }
    }
    if (!callee) return 0u;
    uint8_t cbuf[0x80u]{};
    if (!perf_hook::SafeReadBytes(callee, cbuf, sizeof(cbuf))) return 0u;
    for (size_t i = 0x20u; i + 7u <= sizeof(cbuf); ++i) {
        // 44 3B 81 <disp32> (cmp r8d, dword ptr [rcx + disp32])
        if (cbuf[i] == 0x44u && cbuf[i + 1u] == 0x3Bu && cbuf[i + 2u] == 0x81u) {
            uint32_t disp = 0u;
            std::memcpy(&disp, cbuf + i + 3u, 4u);
            if (disp >= 0x40u && disp <= 0x400u) return disp;
        }
    }
    return 0u;
}

static bool DecodeSbCanBuildBldgHelpers(uintptr_t can_build_addr,
                                        uintptr_t size_allow_bldg_va,
                                        uintptr_t size_allow_mod_va) noexcept {
    uint8_t buf[0x420u]{};
    if (!perf_hook::SafeReadBytes(can_build_addr, buf, sizeof(buf))) return false;
    uintptr_t inner_va = 0u;
    for (size_t i = 0x300u; i + 20u <= sizeof(buf); ++i) {
        // 45 8B CF 4D 8B C4 48 8D 54 24 30 48 8B CE E8 <rel32>
        if (buf[i] == 0x45u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xCFu &&
            buf[i + 3u] == 0x4Du && buf[i + 4u] == 0x8Bu && buf[i + 5u] == 0xC4u &&
            buf[i + 6u] == 0x48u && buf[i + 7u] == 0x8Du && buf[i + 8u] == 0x54u &&
            buf[i + 9u] == 0x24u && buf[i + 10u] == 0x30u &&
            buf[i + 11u] == 0x48u && buf[i + 12u] == 0x8Bu && buf[i + 13u] == 0xCEu &&
            buf[i + 14u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 15u, 4u);
            inner_va = can_build_addr + i + 19u + static_cast<intptr_t>(rel);
            break;
        }
    }
    if (!inner_va) return false;

    uint8_t ibuf[0x200u]{};
    if (!perf_hook::SafeReadBytes(inner_va, ibuf, sizeof(ibuf))) return false;
    uint32_t max_slot_off = 0u;
    uintptr_t size_call_va = 0u;
    for (size_t i = 0x60u; i + 14u <= sizeof(ibuf); ++i) {
        // 44 3B BB <disp32> (cmp r15d, dword ptr [rbx + 0x14E8])
        if (!max_slot_off && ibuf[i] == 0x44u && ibuf[i + 1u] == 0x3Bu && ibuf[i + 2u] == 0xBBu) {
            uint32_t disp = 0u;
            std::memcpy(&disp, ibuf + i + 3u, 4u);
            if (disp >= 0x400u && disp <= 0x4000u) max_slot_off = disp;
        }
        // 45 8B C7 48 8B D6 48 8B CB E8 <rel32>
        if (!size_call_va &&
            ibuf[i] == 0x45u && ibuf[i + 1u] == 0x8Bu && ibuf[i + 2u] == 0xC7u &&
            ibuf[i + 3u] == 0x48u && ibuf[i + 4u] == 0x8Bu && ibuf[i + 5u] == 0xD6u &&
            ibuf[i + 6u] == 0x48u && ibuf[i + 7u] == 0x8Bu && ibuf[i + 8u] == 0xCBu &&
            ibuf[i + 9u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, ibuf + i + 10u, 4u);
            size_call_va = inner_va + i + 14u + static_cast<intptr_t>(rel);
        }
    }
    if (!max_slot_off) return false;

    g_fn_sb_can_build_bldg_inner = reinterpret_cast<FnSbCanBuildInner>(inner_va);
    g_sb_can_build_max_slot_off  = max_slot_off;
    g_sb_can_build_size_kind     = (size_call_va != 0u && size_call_va == size_allow_bldg_va) ? 0u
                                 : (size_call_va != 0u && size_call_va == size_allow_mod_va)  ? 1u : 0xFFu;
    return true;
}

static inline uint8_t EvalSbSizeAllowMemo(uint8_t kind,
                                          FnSbSizeAllow orig_fn,
                                          const uint8_t* sb,
                                          const uint8_t* comp_type,
                                          int32_t slot_idx) noexcept {
    if (!sb || !comp_type || slot_idx < 0) return orig_fn(sb, comp_type, slot_idx);
    const uint8_t* const sb_level = *reinterpret_cast<const uint8_t* const*>(sb + 0x890u);
    const uint32_t cnt_off = g_sb_size_slot_cnt_off[kind];
    if (!sb_level || cnt_off == 0u) return orig_fn(sb, comp_type, slot_idx);
    // Out-of-bounds slot_idx triggers error logging in 0x05A90F0/0x05A9200 -> always forward to orig!
    if (slot_idx >= *reinterpret_cast<const int32_t*>(sb_level + cnt_off)) {
        return orig_fn(sb, comp_type, slot_idx);
    }

    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    const uintptr_t h_raw  = (reinterpret_cast<uintptr_t>(sb_level) >> 5u) ^
                             ((reinterpret_cast<uintptr_t>(comp_type) >> 6u) * 2654435761ull) ^
                             (static_cast<uintptr_t>(static_cast<uint32_t>(slot_idx)) * 0x9E3779B97F4A7C15ull) ^
                             (static_cast<uintptr_t>(kind) * 0xBF58476D1CE4E5B9ull);

    SbSizeAllowTlsSlot& tsl = t_sb_size_allow_tls[h_raw & 255u];
    if (tsl.reset_gen == cur_gen && tsl.kind == kind &&
        tsl.sb_level == sb_level && tsl.comp_type == comp_type && tsl.slot_idx == slot_idx) {
        return tsl.res;
    }

    SbSizeAllowL2Slot& l2 = g_sb_size_allow_l2[h_raw & 4095u];
    const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t l_gen = l2.reset_gen;
        const void*    l_lvl = l2.sb_level;
        const void*    l_cmp = l2.comp_type;
        const int32_t  l_idx = l2.slot_idx;
        const uint8_t  l_knd = l2.kind;
        const uint8_t  l_res = l2.res;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (l2.seq.load(std::memory_order_relaxed) == s1 &&
            l_gen == cur_gen && l_knd == kind &&
            l_lvl == sb_level && l_cmp == comp_type && l_idx == slot_idx) {
            tsl.sb_level = sb_level; tsl.comp_type = comp_type; tsl.slot_idx = slot_idx;
            tsl.reset_gen = cur_gen; tsl.kind = kind; tsl.res = l_res;
            return l_res;
        }
    }

    const uint8_t res = orig_fn(sb, comp_type, slot_idx);
    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.reset_gen = cur_gen; l2.sb_level = sb_level; l2.comp_type = comp_type;
        l2.slot_idx  = slot_idx; l2.kind = kind; l2.res = res;
        std::atomic_thread_fence(std::memory_order_release);
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    tsl.sb_level = sb_level; tsl.comp_type = comp_type; tsl.slot_idx = slot_idx;
    tsl.reset_gen = cur_gen; tsl.kind = kind; tsl.res = res;
    return res;
}

uint8_t __fastcall DetourSbSizeAllowBldg(const uint8_t* sb, const uint8_t* comp_type, int32_t slot_idx) noexcept {
    return EvalSbSizeAllowMemo(0u, g_orig_sb_size_allow_bldg, sb, comp_type, slot_idx);
}

uint8_t __fastcall DetourSbSizeAllowMod(const uint8_t* sb, const uint8_t* comp_type, int32_t slot_idx) noexcept {
    return EvalSbSizeAllowMemo(1u, g_orig_sb_size_allow_mod, sb, comp_type, slot_idx);
}

// 0x008C3650 + 0x008C7630: hoist O(1) rejections before CEventScope construction,
// then invoke inner 0x008C7630 with POD LightEventScopes.
uint8_t __fastcall DetourSbCanBuildBldg(const uint8_t* sb,
                                        const uint8_t* bldg_type,
                                        int32_t slot_idx,
                                        void* tooltip) noexcept {
    if (!sb || !bldg_type || tooltip != nullptr || !g_fn_sb_get_owner || !g_fn_sb_can_build_bldg_inner ||
        !g_addr_scope_vtbl_a || !g_addr_scope_vtbl_b) {
        return g_orig_sb_can_build_bldg(sb, bldg_type, slot_idx, tooltip);
    }

    // Valid building branch (0x008C7670 -> jne 0x008C76B7)
    if (CallVtableBool(bldg_type, 0x08u)) {
        if (g_sb_can_build_max_slot_off != 0u &&
            slot_idx >= *reinterpret_cast<const int32_t*>(sb + g_sb_can_build_max_slot_off)) {
            return 0u;
        }
        if (g_sb_can_build_size_kind == 0u && g_orig_sb_size_allow_bldg != nullptr) {
            if (DetourSbSizeAllowBldg(sb, bldg_type, slot_idx) == 0u) return 0u;
        } else if (g_sb_can_build_size_kind == 1u && g_orig_sb_size_allow_mod != nullptr) {
            if (DetourSbSizeAllowMod(sb, bldg_type, slot_idx) == 0u) return 0u;
        }
        if (bldg_type[0x71u] != 0u) return 0u;

        const uint8_t* const owner = g_fn_sb_get_owner(sb);
        if (!owner) return g_orig_sb_can_build_bldg(sb, bldg_type, slot_idx, tooltip);

        if (stellaris_deep::IsInReadOnlyParForContext() && stellaris_sim::IsScriptProfilerOffExport()) {
            const uint32_t ep = stellaris_deep::GetDeepEpoch();
            uintptr_t h_raw = 0u;
            if (LookupSbOwnerMemo(bldg_type, owner, ep, 0u, h_raw) == 0u) return 0u;
            if (LookupSbOwnerMemo(bldg_type, owner, ep, 1u, h_raw) == 0u) return 0u;
        }

        const uint32_t owner_id = *reinterpret_cast<const uint32_t*>(owner + 0x20u);
        const uint32_t sb_id    = *reinterpret_cast<const uint32_t*>(sb + 0x08u);

        LightEventScope sc_owner;
        InitCountryScopePod(sc_owner, owner_id);
        *reinterpret_cast<uint32_t*>(sc_owner.bytes() + 0x24u) = 0xFFFFFFFFu;
        *reinterpret_cast<uint32_t*>(sc_owner.bytes() + 0x68u) = 0xEDE419C6u;

        LightEventScope sc_sb;
        uint8_t* const sb_b = sc_sb.bytes();
        std::memset(sb_b, 0, 0x170u);
        *reinterpret_cast<uintptr_t*>(sb_b + 0x00u) = g_addr_scope_vtbl_a;
        *reinterpret_cast<uint64_t*>(sb_b + 0x08u)  = 0x20000ull; // Starbase
        *reinterpret_cast<uint32_t*>(sb_b + 0x10u)  = sb_id;
        *reinterpret_cast<uint32_t*>(sb_b + 0x24u)  = 0xFFFFFFFFu;
        *reinterpret_cast<void**>(sb_b + 0x30u)     = sb_b;
        *reinterpret_cast<void**>(sb_b + 0x38u)     = sc_owner.bytes();
        *reinterpret_cast<void**>(sb_b + 0x40u)     = sb_b;
        *reinterpret_cast<uint32_t*>(sb_b + 0x68u)  = 0xEDE419C6u;
        *reinterpret_cast<uintptr_t*>(sb_b + 0x70u) = g_addr_scope_vtbl_b;
        *reinterpret_cast<void**>(sb_b + 0x78u)     = sb_b + 0x88u;
        *reinterpret_cast<int32_t*>(sb_b + 0x80u)   = 4;
        *reinterpret_cast<int32_t*>(sb_b + 0x84u)   = 0;

        const uint8_t res = g_fn_sb_can_build_bldg_inner(sb, sb_b, bldg_type, slot_idx, nullptr);
        TeardownLightScope(sc_sb);
        TeardownLightScope(sc_owner);
        return res;
    }

    return g_orig_sb_can_build_bldg(sb, bldg_type, slot_idx, tooltip);
}

struct MegaPotTlsSlot {
    const void* mega_type = nullptr;
    const void* country   = nullptr;
    uint32_t    epoch     = 0u;
    uint8_t     mode      = 0u; // 0 = full (from==null), 1 = prereqs + pure_a
    uint8_t     res       = 0u;
    uint8_t     pad[2]{};
};
thread_local MegaPotTlsSlot t_mega_pot_tls[512u]{};

struct alignas(32) MegaPureAL2 {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    const void*           mega_type{nullptr};
    const void*           country{nullptr};
    uint8_t               res{0u};
    uint8_t               pad[7]{};
};
alignas(64) MegaPureAL2 g_mega_pure_a_l2[2048u]{};

static inline uint8_t EvalMegaPureAAndPrereqs(const uint8_t* mega_type,
                                              const uint8_t* country,
                                              const BilinearPlan* plan,
                                              uint32_t ep) noexcept {
    const uintptr_t h_raw = (reinterpret_cast<uintptr_t>(mega_type) >> 6u) ^
                            ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2654435761ull) ^
                            0x9E3779B97F4A7C15ull;
    MegaPotTlsSlot& tsl = t_mega_pot_tls[h_raw & 511u];
    if (tsl.epoch == ep && tsl.mega_type == mega_type && tsl.country == country && tsl.mode == 1u) {
        return tsl.res;
    }
    MegaPureAL2& l2 = g_mega_pure_a_l2[h_raw & 2047u];
    const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t l2_ep = l2.epoch;
        const void*    l2_m  = l2.mega_type;
        const void*    l2_c  = l2.country;
        const uint8_t  l2_r  = l2.res;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (l2.seq.load(std::memory_order_relaxed) == s1 &&
            l2_ep == ep && l2_m == mega_type && l2_c == country) {
            tsl.epoch = ep; tsl.mega_type = mega_type; tsl.country = country; tsl.mode = 1u; tsl.res = l2_r;
            return l2_r;
        }
    }

    // Verified 0x00E69D67..0x00E69DA0: tech/prereq check on country+0x2F18 -> v[+0x98](mega_type+0x510, 0)
    const uint8_t* tm = *reinterpret_cast<const uint8_t* const*>(country + 0x2F18u + g_country_hi_delta);
    if (!tm || !CallVtableBool(tm, 0x88u)) {
        tm = *reinterpret_cast<const uint8_t* const*>(g_null_tech_mgr_slot);
    }
    using FnTechHasPrereq = uint8_t(__fastcall*)(const void*, const void*, uint8_t);
    const uintptr_t tm_vt = *reinterpret_cast<const uintptr_t*>(tm);
    bool ok = (reinterpret_cast<FnTechHasPrereq>(*reinterpret_cast<const uintptr_t*>(tm_vt + 0x98u))(tm, mega_type + 0x510u, 0u) != 0u);

    if (ok && plan && plan->pure_a_cnt > 0u) {
        LightEventScope sc_c;
        InitCountryScopePod(sc_c, *reinterpret_cast<const uint32_t*>(country + 0x20u));
        *reinterpret_cast<uint32_t*>(sc_c.bytes() + 0x24u) = 0xFFFFFFFFu;
        *reinterpret_cast<uint32_t*>(sc_c.bytes() + 0x68u) = 0xEDE419C6u;
        ok = EvalChildIndices(mega_type + 0x21C0u, plan->pure_a_idx, plan->pure_a_cnt, sc_c.bytes());
        TeardownLightScope(sc_c);
    }

    const uint8_t res = ok ? 1u : 0u;
    uint32_t cur = l2.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
        l2.epoch = ep; l2.mega_type = mega_type; l2.country = country; l2.res = res;
        l2.seq.store(cur + 2u, std::memory_order_release);
    }
    tsl.epoch = ep; tsl.mega_type = mega_type; tsl.country = country; tsl.mode = 1u; tsl.res = res;
    return res;
}

uint8_t __fastcall DetourMegaPotential(const uint8_t* mega_type,
                                       const uint8_t* country,
                                       const void* from_scope) noexcept {
    if (!mega_type || mega_type[0x71u] != 0u) return 0u;
    if (country != nullptr &&
        stellaris_deep::IsInReadOnlyParForContext() &&
        stellaris_sim::IsScriptProfilerOffExport()) {
        const uint32_t ep = stellaris_deep::GetDeepEpoch();
        if (from_scope == nullptr) {
            const uintptr_t h = (reinterpret_cast<uintptr_t>(mega_type) >> 6u) ^
                                ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2654435761ull);
            MegaPotTlsSlot& sl = t_mega_pot_tls[h & 511u];
            if (sl.epoch == ep && sl.mega_type == mega_type && sl.country == country && sl.mode == 0u) {
                return sl.res;
            }
            const uint8_t res = g_orig_mega_potential(mega_type, country, from_scope);
            sl.epoch     = ep;
            sl.mega_type = mega_type;
            sl.country   = country;
            sl.mode      = 0u;
            sl.res       = res;
            return res;
        }
        if (g_null_tech_mgr_slot != 0u) {
            const uint8_t* const pot_trig = mega_type + 0x21C0u;
            const int32_t pot_cnt = *reinterpret_cast<const int32_t*>(mega_type + 0x224Cu);
            const BilinearPlan* const plan = (pot_cnt > 0) ? GetOrBuildBilinearPlan(pot_trig) : nullptr;
            if (pot_cnt == 0 || plan != nullptr) {
                const uint8_t pa_ok = EvalMegaPureAAndPrereqs(mega_type, country, plan, ep);
                if (pa_ok == 0u) return 0u;
                if (pot_cnt == 0 || (plan->pure_b_cnt == 0u && plan->pure_owner_cnt == 0u && plan->mixed_cnt == 0u)) {
                    return 1u;
                }
                LightEventScope sc_c;
                InitCountryScopePod(sc_c, *reinterpret_cast<const uint32_t*>(country + 0x20u));
                *reinterpret_cast<uint32_t*>(sc_c.bytes() + 0x24u) = 0xFFFFFFFFu;
                *reinterpret_cast<const void**>(sc_c.bytes() + 0x38u) = from_scope;
                *reinterpret_cast<uint32_t*>(sc_c.bytes() + 0x68u) = 0xEDE419C6u;
                uint8_t res = 1u;
                if (plan->pure_b_cnt > 0u && !EvalChildIndices(pot_trig, plan->pure_b_idx, plan->pure_b_cnt, sc_c.bytes())) {
                    res = 0u;
                } else if (plan->pure_owner_cnt > 0u && !EvalChildIndices(pot_trig, plan->pure_owner_idx, plan->pure_owner_cnt, sc_c.bytes())) {
                    res = 0u;
                } else if (plan->mixed_cnt > 0u && !EvalChildIndices(pot_trig, plan->mixed_idx, plan->mixed_cnt, sc_c.bytes())) {
                    res = 0u;
                }
                TeardownLightScope(sc_c);
                return res;
            }
        }
    }
    return g_orig_mega_potential(mega_type, country, from_scope);
}

// Verified 0x00E65370: CMegastructureType::CanBuildInSystem(mega_type, country, obj)
// Rejects on mega_type+0x544 != 0, mega_type+0x71 != 0, or cached pure_a/prereq == 0 BEFORE 368B CEventScope ctor!
uint8_t __fastcall DetourMegaCanBuildSys(const uint8_t* mega_type,
                                         const uint8_t* country,
                                         const uint8_t* obj) noexcept {
    if (!mega_type) return 0u;
    if (*reinterpret_cast<const int32_t*>(mega_type + 0x544u) != 0) return 0u;
    if (mega_type[0x71u] != 0u) return 0u;
    if (country != nullptr && g_null_tech_mgr_slot != 0u &&
        stellaris_deep::IsInReadOnlyParForContext() &&
        stellaris_sim::IsScriptProfilerOffExport()) {
        const uint8_t* const pot_trig = mega_type + 0x21C0u;
        const int32_t pot_cnt = *reinterpret_cast<const int32_t*>(mega_type + 0x224Cu);
        const BilinearPlan* const plan = (pot_cnt > 0) ? GetOrBuildBilinearPlan(pot_trig) : nullptr;
        if (pot_cnt == 0 || plan != nullptr) {
            const uint8_t pa_ok = EvalMegaPureAAndPrereqs(mega_type, country, plan, stellaris_deep::GetDeepEpoch());
            if (pa_ok == 0u) return 0u;
            if (pot_cnt == 0 || (plan->pure_b_cnt == 0u && plan->pure_owner_cnt == 0u && plan->mixed_cnt == 0u)) {
                return 1u;
            }
        }
    }
    return g_orig_mega_can_build_sys(mega_type, country, obj);
}

// Mega AI (0x00CE72A0): country-epoch scoped TLS memos (invalidated on queued orders).
using FnMegaAiPlan    = uint8_t(__fastcall*)(uint8_t* minister, uint8_t* fleet, void* a3);
using FnMegaShipCands = uint8_t*(__fastcall*)(uint8_t* out_arr, const uint8_t* fleet, int32_t unused_r8d);
using FnMegaCanAfford = uint8_t(__fastcall*)(const uint8_t* mega_type, const uint8_t* country, void* tooltip);
using FnMegaReplicate = uint8_t(__fastcall*)(const uint8_t* mega_type, const uint8_t* country, const uint8_t* sys, void* tooltip, uint8_t ignore_cost);
using FnMegaAiWeight  = int64_t*(__fastcall*)(const uint8_t* mega_type, int64_t* out_val, const uint8_t* country, const uint8_t* sys);
using FnMegaPossible  = uint8_t(__fastcall*)(const uint8_t* mega_type,
                                             const uint8_t* country,
                                             const uint8_t* sys,
                                             const void* from_scope,
                                             void* tooltip);
using FnMegaSysChk    = uint8_t(__fastcall*)(const uint8_t* sys, const uint8_t* mega_def, void* tooltip);

FnMegaAiPlan    g_orig_mega_ai_plan    = nullptr;
FnMegaShipCands g_orig_mega_ship_cands = nullptr;
FnMegaCanAfford g_orig_mega_can_afford = nullptr;
FnMegaReplicate g_orig_mega_replicate  = nullptr;
FnMegaAiWeight  g_orig_mega_ai_weight  = nullptr;
FnMegaPossible  g_orig_mega_possible   = nullptr;
FnMegaSysChk    g_fn_mega_sys_chk      = nullptr;
bool            g_mega_wt_zero_fold    = false;

struct MegaShipCandEntry16 {
    uint64_t sys_ptr;
    int32_t  dist;
    int32_t  pad;
};

struct MegaCanAffordTlsSlot {
    const void* mega_type = nullptr;
    const void* country   = nullptr;
    uint32_t    plan_gen  = 0u;
    uint8_t     res       = 0u;
    uint8_t     pad[3]{};
};

struct MegaReplicateTlsSlot {
    const void* mega_type   = nullptr;
    const void* country     = nullptr;
    const void* sys         = nullptr;
    uint32_t    plan_gen    = 0u;
    uint8_t     ignore_cost = 0u;
    uint8_t     res         = 0u;
    uint8_t     pad[2]{};
};

struct MegaAiWeightTlsSlot {
    const void* mega_type = nullptr;
    const void* country   = nullptr;
    const void* sys       = nullptr;
    uint32_t    plan_gen  = 0u;
    uint32_t    pad       = 0u;
    int64_t     val       = 0LL;
};

struct MegaPossSysTlsSlot {
    const void* mega_type = nullptr;
    const void* country   = nullptr;
    const void* sys       = nullptr;
    uint32_t    plan_gen  = 0u;
    uint8_t     res       = 0u;
    uint8_t     pad[3]{};
};

struct MegaPossPureBTlsSlot {
    const void* mega_type = nullptr;
    const void* country   = nullptr;
    uint32_t    epoch     = 0u;
    uint8_t     res       = 0u;
    uint8_t     pad[3]{};
};

struct alignas(32) MegaPossPureBL2Slot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch{0u};
    const void*           mega_type{nullptr};
    const void*           country{nullptr};
    uint8_t               res{0u};
    uint8_t               pad[7]{};
};
alignas(64) MegaPossPureBL2Slot g_mega_poss_pure_b_l2[2048u]{};

thread_local bool                             t_mega_plan_active      = false;
thread_local uint32_t                         t_mega_plan_gen         = 0u;
thread_local const uint8_t*                   t_mega_plan_minister    = nullptr;
thread_local uint32_t                         t_mega_plan_epoch       = 0u;
thread_local bool                             t_mega_ship_cands_valid = false;
thread_local const uint8_t*                   t_mega_ship_cands_fleet = nullptr;
thread_local uintptr_t                        t_mega_ship_cands_vtbl  = 0u;
thread_local std::vector<MegaShipCandEntry16> t_mega_ship_cands_buf;
thread_local MegaCanAffordTlsSlot             t_mega_afford_tls[256u]{};
thread_local MegaReplicateTlsSlot             t_mega_replicate_tls[1024u]{};
thread_local MegaAiWeightTlsSlot              t_mega_ai_weight_tls[512u]{};
thread_local MegaPossSysTlsSlot               t_mega_poss_sys_tls[1024u]{};
thread_local MegaPossPureBTlsSlot             t_mega_poss_pure_b_tls[256u]{};

static inline void BumpMegaPlanGenTls() noexcept {
    if (++t_mega_plan_gen == 0u) {
        t_mega_plan_gen = 1u;
        std::memset(t_mega_afford_tls, 0, sizeof(t_mega_afford_tls));
        std::memset(t_mega_replicate_tls, 0, sizeof(t_mega_replicate_tls));
        std::memset(t_mega_ai_weight_tls, 0, sizeof(t_mega_ai_weight_tls));
        std::memset(t_mega_poss_sys_tls, 0, sizeof(t_mega_poss_sys_tls));
    }
}

struct MegaAiPlanGuard {
    bool prev_active;

    explicit MegaAiPlanGuard(const uint8_t* minister) noexcept
        : prev_active(t_mega_plan_active) {
        const uint32_t cur_ep = stellaris_deep::GetDeepEpoch();
        // Reuse cache across multiple construction-ship fleets of the SAME empire within the same epoch!
        if (t_mega_plan_gen == 0u || t_mega_plan_minister != minister || t_mega_plan_epoch != cur_ep) {
            BumpMegaPlanGenTls();
            t_mega_plan_minister    = minister;
            t_mega_plan_epoch       = cur_ep;
            t_mega_ship_cands_valid = false;
            t_mega_ship_cands_fleet = nullptr;
        }
        t_mega_plan_active = true;
    }

    ~MegaAiPlanGuard() noexcept {
        t_mega_plan_active = prev_active;
    }
};

// Verified 0x00CE72A0..0x00CE794B: returns 1 when a megastructure build order is queued, 0 otherwise!
uint8_t __fastcall DetourMegaAiPlan(uint8_t* minister, uint8_t* fleet, void* a3) noexcept {
    MegaAiPlanGuard guard(minister);
    const uint8_t res = g_orig_mega_ai_plan(minister, fleet, a3);
    if (res != 0u) {
        // Order queued / resources or build-limit state may change -> immediately invalidate country cache!
        BumpMegaPlanGenTls();
        t_mega_ship_cands_valid = false;
        t_mega_ship_cands_fleet = nullptr;
    }
    return res;
}

// out_arr is 24B CPdxArray<Entry16> (+0x08 data via crt_new); valid only inside DetourMegaAiPlan.
uint8_t* __fastcall DetourMegaShipCands(uint8_t* out_arr,
                                        const uint8_t* fleet,
                                        int32_t unused_r8d) noexcept {
    if (!t_mega_plan_active || !out_arr || !fleet || !g_fn_crt_new) {
        return g_orig_mega_ship_cands(out_arr, fleet, unused_r8d);
    }

    if (t_mega_ship_cands_valid && t_mega_ship_cands_fleet == fleet && t_mega_ship_cands_vtbl != 0u) {
        const size_t n = t_mega_ship_cands_buf.size();
        *reinterpret_cast<uintptr_t*>(out_arr + 0x00u) = t_mega_ship_cands_vtbl;
        if (n == 0u) {
            *reinterpret_cast<void**>(out_arr + 0x08u)   = nullptr;
            *reinterpret_cast<int32_t*>(out_arr + 0x10u) = 0;
            *reinterpret_cast<int32_t*>(out_arr + 0x14u) = 0;
            return out_arr;
        }
        const size_t bytes = n * sizeof(MegaShipCandEntry16);
        void* const mem = g_fn_crt_new(bytes);
        if (mem) {
            std::memcpy(mem, t_mega_ship_cands_buf.data(), bytes);
            *reinterpret_cast<void**>(out_arr + 0x08u)   = mem;
            *reinterpret_cast<int32_t*>(out_arr + 0x10u) = static_cast<int32_t>(n);
            *reinterpret_cast<int32_t*>(out_arr + 0x14u) = static_cast<int32_t>(n);
            return out_arr;
        }
    }

    uint8_t* const ret = g_orig_mega_ship_cands(out_arr, fleet, unused_r8d);
    if (ret == out_arr) {
        const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(out_arr + 0x00u);
        const auto* data     = *reinterpret_cast<const MegaShipCandEntry16* const*>(out_arr + 0x08u);
        const int32_t sz     = *reinterpret_cast<const int32_t*>(out_arr + 0x14u);
        if (vtbl != 0u && sz >= 0 && (sz == 0 || data != nullptr)) {
            t_mega_ship_cands_vtbl  = vtbl;
            t_mega_ship_cands_fleet = fleet;
            t_mega_ship_cands_buf.resize(static_cast<size_t>(sz));
            if (sz > 0) {
                std::memcpy(t_mega_ship_cands_buf.data(), data, static_cast<size_t>(sz) * sizeof(MegaShipCandEntry16));
            }
            t_mega_ship_cands_valid = true;
        }
    }
    return ret;
}

// Verified 0x00E6AEB0: returns pure bool when tooltip == nullptr.
// Strictly scoped to t_mega_plan_active (invalidated whenever PlanMegastructure queues an order or switches country/epoch!)
uint8_t __fastcall DetourMegaCanAfford(const uint8_t* mega_type,
                                       const uint8_t* country,
                                       void* tooltip) noexcept {
    if (tooltip != nullptr || !t_mega_plan_active || !mega_type || !country) {
        return g_orig_mega_can_afford(mega_type, country, tooltip);
    }

    const uint32_t gen  = t_mega_plan_gen;
    const uintptr_t h   = (reinterpret_cast<uintptr_t>(mega_type) >> 6u) ^
                          ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2654435761ull);
    MegaCanAffordTlsSlot& sl = t_mega_afford_tls[h & 255u];
    if (sl.plan_gen == gen && sl.mega_type == mega_type && sl.country == country) {
        return sl.res;
    }

    const uint8_t res = g_orig_mega_can_afford(mega_type, country, nullptr);
    sl.mega_type = mega_type;
    sl.country   = country;
    sl.plan_gen  = gen;
    sl.res       = res;
    return res;
}

// Verified 0x00E66740: pure read-only check when tooltip == nullptr (scans country->fleets + build limit + CanAfford).
// Scoped to t_mega_plan_active (invalidated on order queue or country/epoch change).
uint8_t __fastcall DetourMegaReplicate(const uint8_t* mega_type,
                                       const uint8_t* country,
                                       const uint8_t* sys,
                                       void* tooltip,
                                       uint8_t ignore_cost) noexcept {
    if (tooltip != nullptr || !t_mega_plan_active || !mega_type || !country) {
        return g_orig_mega_replicate(mega_type, country, sys, tooltip, ignore_cost);
    }

    const uint32_t gen = t_mega_plan_gen;
    const uint64_t h   = ((reinterpret_cast<uintptr_t>(mega_type) >> 6u) * 2654435761ull) ^
                         ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2246822519ull) ^
                         ((reinterpret_cast<uintptr_t>(sys) >> 6u) * 3266489917ull) ^
                         static_cast<uint64_t>(ignore_cost);
    MegaReplicateTlsSlot& sl = t_mega_replicate_tls[static_cast<uint32_t>(h ^ (h >> 16u)) & 1023u];
    if (sl.plan_gen == gen && sl.mega_type == mega_type && sl.country == country &&
        sl.sys == sys && sl.ignore_cost == ignore_cost) {
        return sl.res;
    }

    const uint8_t res = g_orig_mega_replicate(mega_type, country, sys, nullptr, ignore_cost);
    sl.mega_type   = mega_type;
    sl.country     = country;
    sl.sys         = sys;
    sl.plan_gen    = gen;
    sl.ignore_cost = ignore_cost;
    sl.res         = res;
    return res;
}

// 0-RVA verify CMegastructureType::GetAiWeight (0x00E6AFE0) evaluates MTTH at [mega_type + 0x2520]
static bool VerifyMegaAiWeightZeroFold(uintptr_t mega_wt_va, uintptr_t mtth_eval_va) noexcept {
    if (!mega_wt_va || !mtth_eval_va) return false;
    uint8_t buf[0x500u]{};
    if (!perf_hook::SafeReadBytes(mega_wt_va, buf, sizeof(buf))) return false;
    for (size_t i = 0x450u; i + 20u <= sizeof(buf); ++i) {
        // 48 8D 8E 20 25 00 00 ... E8 <rel32>
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Eu &&
            buf[i + 3u] == 0x20u && buf[i + 4u] == 0x25u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
            for (size_t j = i + 7u; j + 5u <= sizeof(buf) && j < i + 20u; ++j) {
                if (buf[j] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + j + 1u, 4u);
                    if (mega_wt_va + j + 5u + static_cast<intptr_t>(rel) == mtth_eval_va) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

// Verified 0x00E6AFE0: pure read-only MTTH evaluation on deterministic scope (seed 0xEDE419C6).
int64_t* __fastcall DetourMegaAiWeight(const uint8_t* mega_type,
                                       int64_t* out_val,
                                       const uint8_t* country,
                                       const uint8_t* sys) noexcept {
    if (!mega_type || !out_val || !country || !sys || !IsScriptProfilerOffFast()) {
        return g_orig_mega_ai_weight(mega_type, out_val, country, sys);
    }

    // Zero-modifier constant fold (skips 2x 368B CEventScope ctor/dtor completely!)
    if (g_mega_wt_zero_fold && *reinterpret_cast<const int32_t*>(mega_type + 0x2520u + 0x2Cu) == 0) {
        *out_val = *reinterpret_cast<const int64_t*>(mega_type + 0x2520u + 0x10u);
        return out_val;
    }

    if (t_mega_plan_active) {
        const uint32_t gen = t_mega_plan_gen;
        const uint64_t h   = ((reinterpret_cast<uintptr_t>(mega_type) >> 6u) * 2654435761ull) ^
                             ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2246822519ull) ^
                             ((reinterpret_cast<uintptr_t>(sys) >> 6u) * 3266489917ull);
        MegaAiWeightTlsSlot& sl = t_mega_ai_weight_tls[static_cast<uint32_t>(h ^ (h >> 16u)) & 511u];
        if (sl.plan_gen == gen && sl.mega_type == mega_type && sl.country == country && sl.sys == sys) {
            *out_val = sl.val;
            return out_val;
        }
        int64_t* const ret = g_orig_mega_ai_weight(mega_type, out_val, country, sys);
        sl.mega_type = mega_type;
        sl.country   = country;
        sl.sys       = sys;
        sl.plan_gen  = gen;
        sl.val       = *out_val;
        return ret;
    }

    return g_orig_mega_ai_weight(mega_type, out_val, country, sys);
}

// 0-RVA decode of 0x00963EA0 from CMegastructureType::Possible (0x00E6A2D8)
static uintptr_t DecodeMegaPossibleSysChkFn(uintptr_t mega_poss_addr) noexcept {
    uint8_t buf[0x400u]{};
    if (!perf_hook::SafeReadBytes(mega_poss_addr, buf, sizeof(buf))) return 0u;
    for (size_t i = 0x300u; i + 16u <= sizeof(buf); ++i) {
        // 49 8B 96 D8 02 00 00 48 8B CE E8 <rel32>
        if (buf[i] == 0x49u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x96u &&
            buf[i + 3u] == 0xD8u && buf[i + 4u] == 0x02u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0xCEu &&
            buf[i + 10u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 11u, 4u);
            return mega_poss_addr + i + 15u + static_cast<intptr_t>(rel);
        }
    }
    return 0u;
}

static inline uint8_t EvalMegaPossPureBMemo(const uint8_t* mega_type,
                                            const uint8_t* country,
                                            const uint8_t* poss_trig,
                                            const BilinearPlan* plan,
                                            bool allow_l2,
                                            uint32_t ep) noexcept {
    const uintptr_t h_raw = (reinterpret_cast<uintptr_t>(mega_type) >> 6u) ^
                            ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2654435761ull);
    MegaPossPureBTlsSlot& tsl = t_mega_poss_pure_b_tls[h_raw & 255u];
    if (allow_l2 && tsl.epoch == ep && tsl.mega_type == mega_type && tsl.country == country) {
        return tsl.res;
    }

    if (allow_l2) {
        const MegaPossPureBL2Slot& l2 = g_mega_poss_pure_b_l2[h_raw & 2047u];
        const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) == 0u && s1 != 0u) {
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t lep = l2.epoch;
            const void*    lm  = l2.mega_type;
            const void*    lc  = l2.country;
            const uint8_t  lr  = l2.res;
            std::atomic_thread_fence(std::memory_order_acquire);
            if (l2.seq.load(std::memory_order_relaxed) == s1 &&
                lep == ep && lm == mega_type && lc == country) {
                tsl.mega_type = mega_type; tsl.country = country; tsl.epoch = ep; tsl.res = lr;
                return lr;
            }
        }
    }

    LightEventScope sc_c;
    InitCountryScopePod(sc_c, *reinterpret_cast<const uint32_t*>(country + 0x20u));
    *reinterpret_cast<uint32_t*>(sc_c.bytes() + 0x24u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(sc_c.bytes() + 0x68u) = 0xEDE419C6u;
    const bool ok = EvalPureBIndices(poss_trig, plan, sc_c.bytes());
    TeardownLightScope(sc_c);

    const uint8_t res = ok ? 1u : 0u;
    if (allow_l2) {
        MegaPossPureBL2Slot& l2 = g_mega_poss_pure_b_l2[h_raw & 2047u];
        uint32_t cur = l2.seq.load(std::memory_order_relaxed);
        if ((cur & 1u) == 0u && l2.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel)) {
            l2.epoch = ep; l2.mega_type = mega_type; l2.country = country; l2.res = res;
            std::atomic_thread_fence(std::memory_order_release);
            l2.seq.store(cur + 2u, std::memory_order_release);
        }
        tsl.mega_type = mega_type; tsl.country = country; tsl.epoch = ep; tsl.res = res;
    }
    return res;
}

// CMegastructureType::Possible (0x00E69F40): checks mega_type+0x2D8, then evaluates
// CAndTrigger at mega_type+0x2298 (+0x2324 count) on sc_sys (type=0x80, from=sc_country).
uint8_t __fastcall DetourMegaPossible(const uint8_t* mega_type,
                                      const uint8_t* country,
                                      const uint8_t* sys,
                                      const void* from_scope,
                                      void* tooltip) noexcept {
    if (!mega_type || !country || !sys || tooltip != nullptr ||
        !g_fn_mega_sys_chk || !g_addr_scope_vtbl_a || !g_addr_scope_vtbl_b ||
        !IsScriptProfilerOffFast()) {
        return g_orig_mega_possible(mega_type, country, sys, from_scope, tooltip);
    }

    const int32_t poss_cnt = *reinterpret_cast<const int32_t*>(mega_type + 0x2324u);
    const uint8_t* const poss_trig = mega_type + 0x2298u;
    const BilinearPlan* const plan = (poss_cnt > 0) ? GetOrBuildBilinearPlan(poss_trig) : nullptr;

    // Country-scoped TLS memo inside PlanMegastructure when result cannot depend on `from_scope` (fromfrom)
    const bool can_sys_memo = t_mega_plan_active &&
                              (from_scope == nullptr || poss_cnt == 0 || (plan != nullptr && plan->mixed_cnt == 0u));
    MegaPossSysTlsSlot* sys_sl = nullptr;
    uint32_t sys_gen = 0u;
    if (can_sys_memo) {
        sys_gen = t_mega_plan_gen;
        const uint64_t h = ((reinterpret_cast<uintptr_t>(mega_type) >> 6u) * 2654435761ull) ^
                           ((reinterpret_cast<uintptr_t>(country) >> 6u) * 2246822519ull) ^
                           ((reinterpret_cast<uintptr_t>(sys) >> 6u) * 3266489917ull);
        sys_sl = &t_mega_poss_sys_tls[static_cast<uint32_t>(h ^ (h >> 16u)) & 1023u];
        if (sys_sl->plan_gen == sys_gen && sys_sl->mega_type == mega_type &&
            sys_sl->country == country && sys_sl->sys == sys) {
            return sys_sl->res;
        }
    }

    auto store_sys_memo = [&](uint8_t r) noexcept -> uint8_t {
        if (sys_sl) {
            sys_sl->mega_type = mega_type;
            sys_sl->country   = country;
            sys_sl->sys       = sys;
            sys_sl->plan_gen  = sys_gen;
            sys_sl->res       = r;
        }
        return r;
    };

    const uint8_t* const mega_def = *reinterpret_cast<const uint8_t* const*>(mega_type + 0x2D8u);
    if (!mega_def || g_fn_mega_sys_chk(sys, mega_def, nullptr) == 0u) {
        return store_sys_memo(0u);
    }

    if (poss_cnt == 0) return store_sys_memo(1u);

    const bool ro_ctx = stellaris_deep::IsInReadOnlyParForContext();
    bool pure_b_hoisted = false;

    if (plan && plan->pure_b_cnt > 0u && ro_ctx) {
        const uint32_t ep = stellaris_deep::GetDeepEpoch();
        if (EvalMegaPossPureBMemo(mega_type, country, poss_trig, plan, true, ep) == 0u) {
            return store_sys_memo(0u);
        }
        pure_b_hoisted = true;
        if (plan->pure_a_cnt == 0u && plan->pure_owner_cnt == 0u && plan->mixed_cnt == 0u) {
            return store_sys_memo(1u);
        }
    }

    // Build exact lightweight POD scopes matching 0x00E6A26F..0x00E6A2C0
    LightEventScope sc_country;
    InitCountryScopePod(sc_country, *reinterpret_cast<const uint32_t*>(country + 0x20u));
    *reinterpret_cast<uint32_t*>(sc_country.bytes() + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<const void**>(sc_country.bytes() + 0x38u) = from_scope;
    *reinterpret_cast<uint32_t*>(sc_country.bytes() + 0x68u)  = 0xEDE419C6u;

    LightEventScope sc_sys;
    uint8_t* const sys_b = sc_sys.bytes();
    std::memset(sys_b, 0, 0x170u);
    *reinterpret_cast<uintptr_t*>(sys_b + 0x00u) = g_addr_scope_vtbl_a;
    *reinterpret_cast<uint64_t*>(sys_b + 0x08u)  = 0x80ull; // GalacticObject (System)
    *reinterpret_cast<uint32_t*>(sys_b + 0x10u)  = *reinterpret_cast<const uint32_t*>(sys + 0x08u);
    *reinterpret_cast<uint32_t*>(sys_b + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(sys_b + 0x30u)     = sys_b;
    *reinterpret_cast<void**>(sys_b + 0x38u)     = sc_country.bytes();
    *reinterpret_cast<void**>(sys_b + 0x40u)     = sys_b;
    *reinterpret_cast<uint32_t*>(sys_b + 0x68u)  = 0xE5F10AFAu;
    *reinterpret_cast<uintptr_t*>(sys_b + 0x70u) = g_addr_scope_vtbl_b;
    *reinterpret_cast<void**>(sys_b + 0x78u)     = sys_b + 0x88u;
    *reinterpret_cast<int32_t*>(sys_b + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(sys_b + 0x84u)   = 0;

    uint8_t res = 1u;
    if (!pure_b_hoisted) {
        res = stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(poss_trig), sys_b);
    } else if (plan->pure_owner_cnt == 0u) {
        const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(sys + 0x08u);
        const uint64_t sys_bit = (g_gal_pool_slot != 0u &&
                                  ResolvePoolHitOnly(g_gal_pool_slot, sys_id, 0x08u) == sys)
                                 ? 0x80ULL : 0ULL;
        res = EvalBilinearResidualNoCountry(poss_trig, plan, sys_b, sys_bit);
    } else {
        if (plan->pure_a_cnt > 0u && !EvalChildIndices(poss_trig, plan->pure_a_idx, plan->pure_a_cnt, sys_b)) {
            res = 0u;
        } else if (plan->pure_owner_cnt > 0u && !EvalChildIndices(poss_trig, plan->pure_owner_idx, plan->pure_owner_cnt, sys_b)) {
            res = 0u;
        } else if (plan->mixed_cnt > 0u && !EvalChildIndices(poss_trig, plan->mixed_idx, plan->mixed_cnt, sys_b)) {
            res = 0u;
        }
    }

    TeardownLightScope(sc_sys);
    TeardownLightScope(sc_country);
    return store_sys_memo(res);
}

// CAIInteriorMinister::BuildArmies (0x00CE5130): per-(country, epoch) TLS army-count cache
// gated strictly on IsInReadOnlyParForContext().
using FnArmyQueueCount = void(__fastcall*)(uint8_t* bq_mgr, uint32_t country_id, uint8_t unused_r8, void* closure_ptr);
FnArmyQueueCount g_fn_army_queue_count = nullptr;
uintptr_t        g_army_pool_slot      = 0u;
uintptr_t        g_null_army_slot      = 0u;

struct ArmyTypeCountTls {
    const uint8_t*       country = nullptr;
    uint32_t             epoch   = 0u;
    std::vector<int32_t> counts;
};
thread_local ArmyTypeCountTls t_army_cnt_tls;

uint32_t g_country_armies_data_off = 0u;
uint32_t g_country_armies_cnt_off  = 0u;

void __fastcall HelperPopulateArmyTypeCounts(const uint8_t* country, uint8_t* arr_struct) noexcept {
    if (!arr_struct || !g_fn_army_queue_count || !g_gamestate_slot || !g_army_pool_slot || !g_null_army_slot ||
        g_country_armies_data_off == 0u || g_country_armies_cnt_off == 0u) return;
    int32_t* const data = *reinterpret_cast<int32_t* const*>(arr_struct + 0x08u);
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(arr_struct + 0x14u);
    if (!data || cnt <= 0) return;

    const bool ro_ctx = (country != nullptr) && stellaris_deep::IsInReadOnlyParForContext();
    const uint32_t ep = ro_ctx ? stellaris_deep::GetDeepEpoch() : 0u;
    if (ro_ctx && t_army_cnt_tls.country == country && t_army_cnt_tls.epoch == ep &&
        t_army_cnt_tls.counts.size() == static_cast<size_t>(cnt)) {
        std::memcpy(data, t_army_cnt_tls.counts.data(), static_cast<size_t>(cnt) * sizeof(int32_t));
        return;
    }

    // 1. Exact build-queue scan via decoded queue-counter (triple-indirection closure: &p1 -> &p0 -> arr_struct)
    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(g_gamestate_slot);
    if (gs) {
        uint8_t* const sub750 = *reinterpret_cast<uint8_t* const*>(gs + 0x750u);
        if (sub750) {
            void*  p0 = arr_struct;
            void** p1 = &p0;
            const uint32_t cid = country ? *reinterpret_cast<const uint32_t*>(country + 0x20u) : 0xFFFFFFFFu;
            g_fn_army_queue_count(sub750 + 0xBA8u, cid, 0u, &p1);
        }
    }

    // 2. Exact owned-armies loop (dynamically decoded country->armies data/cnt offsets) with prefetch
    if (country) {
        const uint32_t* const army_ids = *reinterpret_cast<const uint32_t* const*>(country + g_country_armies_data_off);
        const int32_t         army_cnt = *reinterpret_cast<const int32_t*>(country + g_country_armies_cnt_off);
        if (army_ids && army_cnt > 0) {
            const uint8_t* const apool = *reinterpret_cast<const uint8_t* const*>(g_army_pool_slot);
            const uint8_t* const null_a = *reinterpret_cast<const uint8_t* const*>(g_null_army_slot);
            const uint32_t acap  = apool ? *reinterpret_cast<const uint32_t*>(apool + 0x20u) : 0u;
            const uint8_t* aents = apool ? *reinterpret_cast<const uint8_t* const*>(apool + 0x18u) : nullptr;
            for (int32_t i = 0; i < army_cnt; ++i) {
                if (i + 4 < army_cnt && aents) {
                    const uint32_t pf_idx = army_ids[i + 4] & 0xFFFFFFu;
                    if (pf_idx < acap) {
                        const uint8_t* pa = *reinterpret_cast<const uint8_t* const*>(aents + static_cast<size_t>(pf_idx) * 16u + 8u);
                        if (pa) _mm_prefetch(reinterpret_cast<const char*>(pa + 0x138u), _MM_HINT_T0);
                    }
                }
                const uint32_t aid  = army_ids[i];
                const uint32_t aidx = aid & 0xFFFFFFu;
                const uint8_t* army = null_a;
                if (aents && aidx < acap) {
                    const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(aents + static_cast<size_t>(aidx) * 16u + 8u);
                    if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x10u) == aid) army = cand;
                }
                if (army && CallVtableBool(army + 0x08u, 0x08u) &&
                    *reinterpret_cast<const int64_t*>(army + 0x140u) > 0 &&
                    army[0x2C1u] != 0u) {
                    const uint8_t* const atype = *reinterpret_cast<const uint8_t* const*>(army + 0x138u);
                    if (atype) {
                        const int32_t tid = *reinterpret_cast<const int32_t*>(atype + 0x08u);
                        if (tid >= 0 && tid < cnt) ++data[tid];
                    }
                }
            }
        }
    }

    if (ro_ctx) {
        t_army_cnt_tls.counts.assign(data, data + cnt);
        t_army_cnt_tls.country = country;
        t_army_cnt_tls.epoch   = ep;
    }
}

bool InstallArmyTypeCountCacheStub(uintptr_t fn_addr) noexcept {
    if (!fn_addr) return false;
    uint8_t buf[0x760u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    size_t site_off = 0u;
    size_t done_off = 0u;
    uintptr_t qfn_va   = 0u;
    uintptr_t apool_va = 0u;
    uintptr_t anull_va = 0u;
    uint32_t  armies_data_off = 0u;
    uint32_t  armies_cnt_off  = 0u;

    for (size_t i = 0x580u; i + 0x100u <= sizeof(buf); ++i) {
        // 48 8D 45 18 48 89 85 88 00 00 00 48 8D 85 88 00 00 00
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x45u && buf[i + 3u] == 0x18u &&
            buf[i + 4u] == 0x48u && buf[i + 5u] == 0x89u && buf[i + 6u] == 0x85u &&
            buf[i + 7u] == 0x88u && buf[i + 8u] == 0x00u && buf[i + 9u] == 0x00u && buf[i + 10u] == 0x00u &&
            buf[i + 11u] == 0x48u && buf[i + 12u] == 0x8Du && buf[i + 13u] == 0x85u &&
            buf[i + 14u] == 0x88u && buf[i + 15u] == 0x00u) {
            site_off = i;
            // Decode queue-count call (`4C 8D 8D 48 06 00 00 E8 <rel32>`) and country->armies offsets (`49 8B BE <off> 49 63 86 <off+0xC>`)
            for (size_t j = i + 0x30u; j + 26u <= sizeof(buf) && j < i + 0x58u; ++j) {
                if (buf[j] == 0x4Cu && buf[j + 1u] == 0x8Du && buf[j + 2u] == 0x8Du &&
                    buf[j + 3u] == 0x48u && buf[j + 4u] == 0x06u && buf[j + 7u] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + j + 8u, 4u);
                    qfn_va = fn_addr + j + 12u + static_cast<intptr_t>(rel);
                    const size_t k = j + 12u;
                    if (buf[k] == 0x49u && buf[k + 1u] == 0x8Bu && buf[k + 2u] == 0xBEu &&
                        buf[k + 7u] == 0x49u && buf[k + 8u] == 0x63u && buf[k + 9u] == 0x86u) {
                        uint32_t doff = 0u, coff = 0u;
                        std::memcpy(&doff, buf + k + 3u, 4u);
                        std::memcpy(&coff, buf + k + 10u, 4u);
                        if (coff == doff + 0x0Cu && doff >= 0x2000u && doff <= 0x5000u) {
                            armies_data_off = doff;
                            armies_cnt_off  = coff;
                        }
                    }
                    break;
                }
            }
            // Decode g_ArmyPool (`48 8B 15 disp32`), g_NullArmy (`48 8B 1D disp32`), and done (`49 8B FC 48 8B 35`)
            for (size_t j = i + 0x58u; j + 11u <= sizeof(buf) && j < i + 0xF0u; ++j) {
                if (!apool_va && buf[j] == 0x48u && buf[j + 1u] == 0x8Bu && buf[j + 2u] == 0x15u &&
                    buf[j + 7u] == 0x48u && buf[j + 8u] == 0x85u && buf[j + 9u] == 0xD2u) {
                    int32_t disp = 0;
                    std::memcpy(&disp, buf + j + 3u, 4u);
                    apool_va = fn_addr + j + 7u + static_cast<intptr_t>(disp);
                }
                if (!anull_va && buf[j] == 0x48u && buf[j + 1u] == 0x8Bu && buf[j + 2u] == 0x1Du &&
                    buf[j + 7u] == 0x48u && buf[j + 8u] == 0x8Du && buf[j + 9u] == 0x4Bu && buf[j + 10u] == 0x08u) {
                    int32_t disp = 0;
                    std::memcpy(&disp, buf + j + 3u, 4u);
                    anull_va = fn_addr + j + 7u + static_cast<intptr_t>(disp);
                }
                if (!done_off && j > i + 0xB0u &&
                    buf[j] == 0x49u && buf[j + 1u] == 0x8Bu && buf[j + 2u] == 0xFCu &&
                    buf[j + 3u] == 0x48u && buf[j + 4u] == 0x8Bu && buf[j + 5u] == 0x35u) {
                    done_off = j;
                    break;
                }
            }
            break;
        }
    }

    if (!site_off || !done_off || !qfn_va || !apool_va || !anull_va || !armies_data_off || !armies_cnt_off) return false;
    g_fn_army_queue_count     = reinterpret_cast<FnArmyQueueCount>(qfn_va);
    g_army_pool_slot          = apool_va;
    g_null_army_slot          = anull_va;
    g_country_armies_data_off = armies_data_off;
    g_country_armies_cnt_off  = armies_cnt_off;

    const uintptr_t site_va = fn_addr + site_off;
    const uintptr_t done_va = fn_addr + done_off;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_va, 64u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // rbx is dead across 0x00CE574B..0x00CE5828; save/restore rsp in rbx for guaranteed 16B alignment
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xF1u;                   // mov rcx, r14 (country)
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x55u; *p++ = 0x18u;     // lea rdx, [rbp + 0x18] (arr_struct)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;                   // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u;     // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u;     // sub rsp, 0x20
    const uintptr_t hfn = reinterpret_cast<uintptr_t>(&HelperPopulateArmyTypeCounts);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &hfn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                                 // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;                   // mov rsp, rbx
    if (!AppendRel32Jmp(p, done_va)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_C6d_ArmyTypeCountCache", site_va, buf + site_off, 11u, stub);
}

// Per-Tick CSR Fleet Visibility Index (0x00348DD0 + 0x007E3180)
using FnVisFleetsParFor = void(__fastcall*)(void* ctx, int32_t a2, int32_t count, uint8_t a4);
using FnVisFleets       = void(__fastcall*)(uint8_t* country);
using FnCanSeeFleet     = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* fleet, uint8_t unused);
using FnFleetGetEffSys  = uint32_t*(__fastcall*)(uint32_t* out_id, const uint8_t* fleet);
using FnGetRelFlags     = uint32_t*(__fastcall*)(const uint8_t* self, uint32_t* out_flags, const uint8_t* other);
using FnFleetIsUncloaked = uint8_t(__fastcall*)(const uint8_t* fleet, const uint8_t* country, uint32_t det_str);
using FnU32ArrInsert    = void(__fastcall*)(void* arr, int32_t idx, const uint32_t* val);
using FnCloakDetLookup  = uint32_t(__fastcall*)(const void* map_ptr, uint32_t sys_id);

FnVisFleetsParFor  g_orig_vis_parfor        = nullptr;
FnVisFleets        g_orig_vis_fleets        = nullptr;
FnCanSeeFleet      g_fn_can_see_fleet       = nullptr;
FnFleetGetEffSys   g_fn_fleet_get_eff_sys   = nullptr;
FnGetRelFlags      g_fn_country_get_rel_flags = nullptr;
FnFleetIsUncloaked g_fn_fleet_is_uncloaked  = nullptr;
FnU32ArrInsert     g_fn_u32_arr_insert      = nullptr;
FnCloakDetLookup   g_fn_cloak_det_call      = nullptr;

uintptr_t g_fleet_pool_slot  = 0u;
uintptr_t g_null_fleet_slot  = 0u;
uintptr_t g_observer_flag_va = 0u;

struct VisFleetRec {
    const uint8_t* fleet_ptr;
    uint32_t       fleet_id;
    uint32_t       owner_id;
    uint32_t       eff_sys_id;
    uint32_t       raw_sys_id;
    uint8_t        eff_sys_valid;
    uint8_t        is_cloaked;
    uint8_t        pad[2];
};

struct Bit9OwnerRec {
    const uint8_t* owner_ptr;
    uint32_t       owner_id;
    uint32_t       owner_idx;
};

struct VisCsrState {
    std::atomic<bool>         active{false};
    uint32_t                  tick_gen = 0u;
    uint32_t                  max_fleet_idx = 0u;
    uint32_t                  max_owner_idx = 0u;
    uint32_t                  max_sys_idx   = 0u;
    bool                      has_storms    = false;

    std::vector<VisFleetRec>  fleets;
    std::vector<uint32_t>     seen_gen;
    std::vector<uint32_t>     fleet_idx_to_k;

    std::vector<uint32_t>     owner_off;
    std::vector<uint32_t>     owner_data;
    std::vector<uint32_t>     owner_cur;

    std::vector<uint32_t>     eff_sys_off;
    std::vector<uint32_t>     eff_sys_data;
    std::vector<uint32_t>     eff_sys_cur;

    std::vector<uint32_t>     raw_sys_off;
    std::vector<uint32_t>     raw_sys_data;
    std::vector<uint32_t>     raw_sys_cur;

    std::vector<Bit9OwnerRec> bit9_owners;
    std::vector<uint32_t>     owner_seen_gen;
};
VisCsrState g_vis_csr;

struct VisWorkerTls {
    std::vector<uint64_t> old_bits;
    std::vector<uint64_t> vis_bits;
    std::vector<uint32_t> rare_vis;
    std::vector<uint32_t> new_vis;
    std::vector<uint32_t> newly_vis;
    std::vector<uint32_t> vis_sys_idx;
};
thread_local VisWorkerTls t_vis_tls;

// Baseline-SSE2 (100% unaligned _mm_loadu_si128) scan of uint8_t intel[] for bytes >= 3
static inline int32_t ScanIntelGe3Sse2(const uint8_t* intel, int32_t len, uint32_t* out_idx, int32_t out_cap) noexcept {
    int32_t out_n = 0;
    int32_t i = 0;
    const __m128i v3 = _mm_set1_epi8(3);
    for (; i + 16 <= len; i += 16) {
        const __m128i v   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(intel + i));
        const __m128i mx  = _mm_max_epu8(v, v3);
        const __m128i eq  = _mm_cmpeq_epi8(mx, v); // byte == max(byte, 3) <=> byte >= 3
        uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(eq));
        while (mask != 0u) {
            unsigned long b = 0;
            _BitScanForward(&b, mask);
            mask &= (mask - 1u);
            if (out_n < out_cap) out_idx[out_n] = static_cast<uint32_t>(i + static_cast<int32_t>(b));
            ++out_n;
        }
    }
    for (; i < len; ++i) {
        if (intel[i] >= 3u) {
            if (out_n < out_cap) out_idx[out_n] = static_cast<uint32_t>(i);
            ++out_n;
        }
    }
    return out_n;
}

static inline void ClearForceVisHashSet(uint8_t* country) noexcept {
    int32_t cnt = *reinterpret_cast<const int32_t*>(country + 0x1F60u);
    if (cnt <= 0) return;
    uint8_t* p = *reinterpret_cast<uint8_t* const*>(country + 0x1F58u);
    if (!p) return;
    while (cnt > 0) {
        if (*p != 0u) {
            *p = 0u;
            --cnt;
        }
        p += 8u;
    }
    *reinterpret_cast<int32_t*>(country + 0x1F60u) = 0;
}

static inline void WriteU32PdxArraySorted(uint8_t* arr_base, const std::vector<uint32_t>& src) noexcept {
    // CPdxArray<uint32_t>: +0x08 data, +0x10 cap, +0x14 size
    const int32_t need = static_cast<int32_t>(src.size());
    *reinterpret_cast<int32_t*>(arr_base + 0x14u) = 0;
    if (need <= 0) return;

    int32_t cap = *reinterpret_cast<const int32_t*>(arr_base + 0x10u);
    if (cap >= need) {
        uint32_t* dst = *reinterpret_cast<uint32_t* const*>(arr_base + 0x08u);
        std::memcpy(dst, src.data(), static_cast<size_t>(need) * sizeof(uint32_t));
        *reinterpret_cast<int32_t*>(arr_base + 0x14u) = need;
        return;
    }

    // Grow via game's exact CPdxArray::InsertAt (allocator-exact!) until cap >= need
    for (int32_t i = 0; i < need; ++i) {
        if (*reinterpret_cast<const int32_t*>(arr_base + 0x10u) >= need) {
            uint32_t* dst = *reinterpret_cast<uint32_t* const*>(arr_base + 0x08u);
            std::memcpy(dst + i, src.data() + i, static_cast<size_t>(need - i) * sizeof(uint32_t));
            *reinterpret_cast<int32_t*>(arr_base + 0x14u) = need;
            return;
        }
        g_fn_u32_arr_insert(arr_base, i, &src[static_cast<size_t>(i)]);
    }
}

void BuildVisCsrIndex() noexcept {
    const uint8_t* gs = g_gamestate_slot ? *reinterpret_cast<const uint8_t* const*>(g_gamestate_slot) : nullptr;
    if (!gs) return;

    const uint32_t* fids = *reinterpret_cast<const uint32_t* const*>(gs + 0x2F0u);
    const int32_t   fcnt = *reinterpret_cast<const int32_t*>(gs + 0x2FCu);

    const uint32_t* storm_ptr = nullptr;
    size_t          storm_cnt = 0u;
    stellaris_deep::GetStormForceVisIds(storm_ptr, storm_cnt);

    VisCsrState& st = g_vis_csr;
    ++st.tick_gen;
    if (st.tick_gen == 0u) {
        st.tick_gen = 1u;
        std::fill(st.seen_gen.begin(), st.seen_gen.end(), 0u);
        std::fill(st.owner_seen_gen.begin(), st.owner_seen_gen.end(), 0u);
    }

    st.fleets.clear();
    st.bit9_owners.clear();
    st.has_storms    = (storm_cnt > 0u);
    st.max_fleet_idx = 0u;
    st.max_owner_idx = 0u;
    st.max_sys_idx   = 0u;

    const uint8_t* null_country = *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);
    const uint8_t* null_gal     = *reinterpret_cast<const uint8_t* const*>(g_null_gal_slot);

    if (fids && fcnt > 0) {
        if (st.fleets.capacity() < static_cast<size_t>(fcnt)) st.fleets.reserve(static_cast<size_t>(fcnt));

        for (int32_t i = 0; i < fcnt; ++i) {
            const uint32_t fid  = fids[i];
            const uint32_t fidx = fid & 0xFFFFFFu;
            if (fidx >= 0x100000u) continue;
            if (fidx < st.seen_gen.size() && st.seen_gen[fidx] == st.tick_gen) continue;

            const uint8_t* f = ResolvePoolHitOnly(g_fleet_pool_slot, fid, 0x30u);
            if (!f) continue;

            if (fidx >= st.seen_gen.size()) {
                const size_t nsz = static_cast<size_t>(fidx) + 1024u;
                st.seen_gen.resize(nsz, 0u);
                st.fleet_idx_to_k.resize(nsz, 0u);
            }

            // Match Loop 2 visited[fidx]=1 after valid check
            st.seen_gen[fidx] = st.tick_gen;
            st.fleet_idx_to_k[fidx] = 0xFFFFFFFFu;
            if (fidx > st.max_fleet_idx) st.max_fleet_idx = fidx;

            // Exact CanSeeFleet eligibility checks (0x07E45DD..0x07E45FA)
            if (*reinterpret_cast<const int32_t*>(f + 0x1340u) >= *reinterpret_cast<const int32_t*>(f + 0x32Cu)) continue;
            const uint32_t flags = *reinterpret_cast<const uint32_t*>(f + 0x1268u);
            if ((flags & 0x20u) != 0u) continue;

            const uint32_t oid    = *reinterpret_cast<const uint32_t*>(f + 0x448u);
            const uint32_t oidx   = oid & 0xFFFFFFu;
            const uint32_t raw_id = *reinterpret_cast<const uint32_t*>(f + 0x5A8u);
            uint32_t eff_id = raw_id;
            if (*reinterpret_cast<const int32_t*>(f + 0x690u) == 4) {
                uint32_t tmp_id = 0xFFFFFFFFu;
                eff_id = *g_fn_fleet_get_eff_sys(&tmp_id, f);
            }
            const uint8_t* eff_sys = ResolvePool(g_gal_pool_slot, eff_id, 0x08u, g_null_gal_slot);
            const uint8_t  eff_ok  = (eff_sys != null_gal) ? 1u : 0u;
            const uint8_t  cloaked = ((flags & 0x2000u) != 0u) ? 1u : 0u;

            const uint32_t k = static_cast<uint32_t>(st.fleets.size());
            st.fleet_idx_to_k[fidx] = k;
            st.fleets.push_back({f, fid, oid, eff_id, raw_id, eff_ok, cloaked, {0, 0}});

            if (oidx < 0x100000u) {
                if (oidx > st.max_owner_idx) st.max_owner_idx = oidx;
                if (oidx >= st.owner_seen_gen.size()) st.owner_seen_gen.resize(static_cast<size_t>(oidx) + 64u, 0u);
                if (st.owner_seen_gen[oidx] != st.tick_gen) {
                    st.owner_seen_gen[oidx] = st.tick_gen;
                    const uint8_t* owner = ResolvePool(g_country_pool_slot, oid, 0x20u, g_null_country_slot);
                    if (owner != null_country) {
                        const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(owner + 0x2EE8u + g_country_hi_delta);
                        if (ctype && ((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) >> 9) & 1u) != 0u) {
                            st.bit9_owners.push_back({owner, oid, oidx});
                        }
                    }
                }
            }
            if (eff_ok != 0u) {
                const uint32_t sidx = eff_id & 0xFFFFFFu;
                if (sidx < 0x100000u && sidx > st.max_sys_idx) st.max_sys_idx = sidx;
            }
            if (st.has_storms) {
                const uint32_t ridx = raw_id & 0xFFFFFFu;
                if (ridx < 0x100000u && ridx > st.max_sys_idx) st.max_sys_idx = ridx;
            }
        }
    }

    // Sort st.fleets ONCE per day by fleet_id ascending so DetourVisFleets extracts strictly sorted
    // new_vis & newly_vis directly from L1-resident 1-bit-per-fleet bitsets with ZERO per-country std::sort!
    if (st.fleets.size() > 1u) {
        std::sort(st.fleets.begin(), st.fleets.end(),
                  [](const VisFleetRec& a, const VisFleetRec& b) noexcept {
                      return a.fleet_id < b.fleet_id;
                  });
        const uint32_t nf_sorted = static_cast<uint32_t>(st.fleets.size());
        for (uint32_t k = 0u; k < nf_sorted; ++k) {
            st.fleet_idx_to_k[st.fleets[k].fleet_id & 0xFFFFFFu] = k;
        }
    }

    const size_t o_buckets = static_cast<size_t>(st.max_owner_idx) + 2u;
    const size_t s_buckets = static_cast<size_t>(st.max_sys_idx) + 2u;

    st.owner_off.assign(o_buckets + 1u, 0u);
    st.eff_sys_off.assign(s_buckets + 1u, 0u);
    if (st.has_storms) st.raw_sys_off.assign(s_buckets + 1u, 0u);

    for (const VisFleetRec& r : st.fleets) {
        const uint32_t oidx = r.owner_id & 0xFFFFFFu;
        if (oidx < o_buckets) ++st.owner_off[oidx + 1u];
        if (r.eff_sys_valid != 0u) {
            const uint32_t sidx = r.eff_sys_id & 0xFFFFFFu;
            if (sidx < s_buckets) ++st.eff_sys_off[sidx + 1u];
        }
        if (st.has_storms) {
            const uint32_t ridx = r.raw_sys_id & 0xFFFFFFu;
            if (ridx < s_buckets) ++st.raw_sys_off[ridx + 1u];
        }
    }

    for (size_t i = 1; i <= o_buckets; ++i) st.owner_off[i] += st.owner_off[i - 1u];
    for (size_t i = 1; i <= s_buckets; ++i) st.eff_sys_off[i] += st.eff_sys_off[i - 1u];
    if (st.has_storms) {
        for (size_t i = 1; i <= s_buckets; ++i) st.raw_sys_off[i] += st.raw_sys_off[i - 1u];
    }

    st.owner_data.resize(st.owner_off[o_buckets]);
    st.owner_cur = st.owner_off;
    st.eff_sys_data.resize(st.eff_sys_off[s_buckets]);
    st.eff_sys_cur = st.eff_sys_off;
    if (st.has_storms) {
        st.raw_sys_data.resize(st.raw_sys_off[s_buckets]);
        st.raw_sys_cur = st.raw_sys_off;
    }

    const uint32_t nf = static_cast<uint32_t>(st.fleets.size());
    for (uint32_t k = 0; k < nf; ++k) {
        const VisFleetRec& r = st.fleets[k];
        const uint32_t oidx = r.owner_id & 0xFFFFFFu;
        if (oidx < o_buckets) st.owner_data[st.owner_cur[oidx]++] = k;
        if (r.eff_sys_valid != 0u) {
            const uint32_t sidx = r.eff_sys_id & 0xFFFFFFu;
            if (sidx < s_buckets) st.eff_sys_data[st.eff_sys_cur[sidx]++] = k;
        }
        if (st.has_storms) {
            const uint32_t ridx = r.raw_sys_id & 0xFFFFFFu;
            if (ridx < s_buckets) st.raw_sys_data[st.raw_sys_cur[ridx]++] = k;
        }
    }
}

void __fastcall DetourVisFleetsParFor(void* ctx, int32_t a2, int32_t count, uint8_t a4) noexcept {
    BuildVisCsrIndex();
    g_vis_csr.active.store(true, std::memory_order_release);
    g_orig_vis_parfor(ctx, a2, count, a4);
    g_vis_csr.active.store(false, std::memory_order_release);
}

void __fastcall DetourVisFleets(uint8_t* country) noexcept {
    if (!country || !g_vis_csr.active.load(std::memory_order_acquire)) {
        g_orig_vis_fleets(country);
        return;
    }

    // 1. Exact clear + storm force-vis population on country+0x1F50
    ClearForceVisHashSet(country);
    stellaris_deep::PopulateForceVisibleStorms(country);

    const VisCsrState& st = g_vis_csr;
    VisWorkerTls& tls = t_vis_tls;
    const uint32_t nf      = static_cast<uint32_t>(st.fleets.size());
    const uint32_t n_words = (nf + 63u) >> 6u;

    if (tls.old_bits.size() < n_words) {
        tls.old_bits.resize(static_cast<size_t>(n_words) + 16u, 0ULL);
        tls.vis_bits.resize(static_cast<size_t>(n_words) + 16u, 0ULL);
    }
    uint64_t* const old_bits = tls.old_bits.data();
    uint64_t* const vis_bits = tls.vis_bits.data();
    if (n_words > 0u) {
        std::memset(old_bits, 0, static_cast<size_t>(n_words) * sizeof(uint64_t));
        std::memset(vis_bits, 0, static_cast<size_t>(n_words) * sizeof(uint64_t));
    }
    tls.rare_vis.clear();

    // 2. Mark existing _VisibleFleets (country + 0x1F70) into L1-resident old_bits
    const uint32_t* old_arr = *reinterpret_cast<const uint32_t* const*>(country + 0x1F78u);
    const int32_t   old_cnt = *reinterpret_cast<const int32_t*>(country + 0x1F84u);
    uint32_t old_csr_matched = 0u;
    bool     old_had_extra   = false;
    if (old_arr && old_cnt > 0) {
        const size_t seen_sz = st.seen_gen.size();
        for (int32_t i = 0; i < old_cnt; ++i) {
            const uint32_t fid  = old_arr[i];
            const uint32_t fidx = fid & 0xFFFFFFu;
            if (fidx < seen_sz && st.seen_gen[fidx] == st.tick_gen) {
                // Only valid if fleet_id matches the current generation in CSR
                const uint32_t k = st.fleet_idx_to_k[fidx];
                if (k != 0xFFFFFFFFu && st.fleets[k].fleet_id == fid) {
                    const uint64_t bit = 1ULL << (k & 63u);
                    uint64_t& w = old_bits[k >> 6u];
                    if ((w & bit) == 0ULL) {
                        w |= bit;
                        ++old_csr_matched;
                    } else {
                        old_had_extra = true;
                    }
                } else {
                    old_had_extra = true;
                }
            } else {
                old_had_extra = true;
                // Rare edge case: fleet in old _VisibleFleets not listed in g_gamestate->fleets
                const uint8_t* f = ResolvePoolHitOnly(g_fleet_pool_slot, fid, 0x30u);
                if (f && g_fn_can_see_fleet(country, f, 0u) != 0u) {
                    bool dup = false;
                    for (uint32_t rv : tls.rare_vis) {
                        if (rv == fid) { dup = true; break; }
                    }
                    if (!dup) tls.rare_vis.push_back(fid);
                }
            }
        }
    }

    auto emit_k = [&](uint32_t k) noexcept {
        vis_bits[k >> 6u] |= (1ULL << (k & 63u));
    };

    const uint32_t my_id  = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    const uint32_t my_idx = my_id & 0xFFFFFFu;

    if (my_idx + 1u < st.owner_off.size()) {
        const uint32_t beg = st.owner_off[my_idx];
        const uint32_t end = st.owner_off[my_idx + 1u];
        for (uint32_t p = beg; p < end; ++p) {
            const uint32_t k = st.owner_data[p];
            if (st.fleets[k].owner_id == my_id) emit_k(k);
        }
    }

    // 3B. Ally-visible fleets (bit9 owners: 1x GetRelationFlags per empire instead of per fleet!)
    for (const Bit9OwnerRec& bo : st.bit9_owners) {
        if (bo.owner_ptr == country) continue;
        uint32_t rel_fl = 0u;
        const uint32_t fl = *g_fn_country_get_rel_flags(bo.owner_ptr, &rel_fl, country);
        if (((fl >> 3) & 1u) != 0u) {
            const uint32_t beg = st.owner_off[bo.owner_idx];
            const uint32_t end = st.owner_off[bo.owner_idx + 1u];
            for (uint32_t p = beg; p < end; ++p) {
                const uint32_t k = st.owner_data[p];
                if (st.fleets[k].owner_id == bo.owner_id) emit_k(k);
            }
        }
    }

    if (st.has_storms) {
        const uint32_t* storm_ptr = nullptr;
        size_t          storm_cnt = 0u;
        stellaris_deep::GetStormForceVisIds(storm_ptr, storm_cnt);
        for (size_t i = 0; i < storm_cnt; ++i) {
            const uint32_t sid  = storm_ptr[i];
            const uint32_t sidx = sid & 0xFFFFFFu;
            if (sidx + 1u < st.raw_sys_off.size()) {
                const uint32_t beg = st.raw_sys_off[sidx];
                const uint32_t end = st.raw_sys_off[sidx + 1u];
                for (uint32_t p = beg; p < end; ++p) {
                    const uint32_t k = st.raw_sys_data[p];
                    if (st.fleets[k].raw_sys_id == sid) emit_k(k);
                }
            }
        }
    }

    const uint8_t* null_country = *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);
    const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
    const bool see_all =
        (*reinterpret_cast<const uint8_t*>(g_observer_flag_va) != 0u) ||
        (country == null_country) ||
        (ctype && ((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) >> 22) & 1u) != 0u);

    auto emit_sys_k = [&](uint32_t k) noexcept {
        const uint64_t bit = 1ULL << (k & 63u);
        uint64_t& w = vis_bits[k >> 6u];
        if ((w & bit) != 0ULL) return;
        const VisFleetRec& r = st.fleets[k];
        if (r.is_cloaked != 0u) {
            const uint32_t det = g_fn_cloak_det_call(country + 0x1768u, r.eff_sys_id);
            if (g_fn_fleet_is_uncloaked(r.fleet_ptr, country, det) == 0u) return;
        }
        w |= bit;
    };

    if (see_all) {
        for (uint32_t k = 0; k < nf; ++k) {
            if (st.fleets[k].eff_sys_valid != 0u) emit_sys_k(k);
        }
    } else {
        const uint8_t* intel = *reinterpret_cast<const uint8_t* const*>(country + 0x60u);
        const int32_t  ilen  = *reinterpret_cast<const int32_t*>(country + 0x6Cu);
        if (intel && ilen > 0) {
            const int32_t scan_lim = (static_cast<size_t>(ilen) < st.eff_sys_off.size() - 1u)
                                     ? ilen : static_cast<int32_t>(st.eff_sys_off.size() - 1u);
            if (scan_lim > 0) {
                if (static_cast<int32_t>(tls.vis_sys_idx.size()) < scan_lim) {
                    tls.vis_sys_idx.resize(static_cast<size_t>(scan_lim));
                }
                const int32_t n_vis = ScanIntelGe3Sse2(intel, scan_lim, tls.vis_sys_idx.data(), scan_lim);
                for (int32_t si = 0; si < n_vis; ++si) {
                    const uint32_t sidx = tls.vis_sys_idx[static_cast<size_t>(si)];
                    const uint32_t beg  = st.eff_sys_off[sidx];
                    const uint32_t end  = st.eff_sys_off[sidx + 1u];
                    for (uint32_t p = beg; p < end; ++p) {
                        emit_sys_k(st.eff_sys_data[p]);
                    }
                }
            }
        }
    }

    // 4. Compare vis_bits vs old_bits in L1: if identical & 0 rare IDs, skip rewriting country+0x1F70 completely!
    bool bits_equal = true;
    bool any_newly  = false;
    for (uint32_t w = 0u; w < n_words; ++w) {
        const uint64_t v = vis_bits[w];
        const uint64_t o = old_bits[w];
        if (v != o) {
            bits_equal = false;
            if ((v & ~o) != 0ULL) any_newly = true;
        }
    }

    if (bits_equal && !old_had_extra && tls.rare_vis.empty() &&
        static_cast<int32_t>(old_csr_matched) == old_cnt) {
        *reinterpret_cast<int32_t*>(country + 0x3748u + g_country_hi_delta + 0x14u) = 0;
        return;
    }

    // 5. Extract already-sorted new_vis & newly_vis via _BitScanForward64 (ZERO std::sort on CSR fleets!)
    tls.new_vis.clear();
    if (tls.rare_vis.empty()) {
        for (uint32_t w = 0u; w < n_words; ++w) {
            uint64_t v = vis_bits[w];
            const uint32_t base_k = w << 6u;
            while (v != 0ULL) {
                unsigned long b = 0;
                _BitScanForward64(&b, v);
                v &= (v - 1ULL);
                tls.new_vis.push_back(st.fleets[base_k + static_cast<uint32_t>(b)].fleet_id);
            }
        }
    } else {
        if (tls.rare_vis.size() > 1u) std::sort(tls.rare_vis.begin(), tls.rare_vis.end());
        size_t ri = 0u;
        const size_t rn = tls.rare_vis.size();
        for (uint32_t w = 0u; w < n_words; ++w) {
            uint64_t v = vis_bits[w];
            const uint32_t base_k = w << 6u;
            while (v != 0ULL) {
                unsigned long b = 0;
                _BitScanForward64(&b, v);
                v &= (v - 1ULL);
                const uint32_t fid = st.fleets[base_k + static_cast<uint32_t>(b)].fleet_id;
                while (ri < rn && tls.rare_vis[ri] < fid) {
                    tls.new_vis.push_back(tls.rare_vis[ri++]);
                }
                if (ri < rn && tls.rare_vis[ri] == fid) ++ri;
                tls.new_vis.push_back(fid);
            }
        }
        while (ri < rn) {
            tls.new_vis.push_back(tls.rare_vis[ri++]);
        }
    }

    WriteU32PdxArraySorted(country + 0x1F70u, tls.new_vis);

    if (!any_newly) {
        *reinterpret_cast<int32_t*>(country + 0x3748u + g_country_hi_delta + 0x14u) = 0;
    } else {
        tls.newly_vis.clear();
        for (uint32_t w = 0u; w < n_words; ++w) {
            uint64_t diff = vis_bits[w] & ~old_bits[w];
            const uint32_t base_k = w << 6u;
            while (diff != 0ULL) {
                unsigned long b = 0;
                _BitScanForward64(&b, diff);
                diff &= (diff - 1ULL);
                tls.newly_vis.push_back(st.fleets[base_k + static_cast<uint32_t>(b)].fleet_id);
            }
        }
        WriteU32PdxArraySorted(country + 0x3748u + g_country_hi_delta, tls.newly_vis);
    }
}

// ResolveScopeLink (0x0066DB20) + CScopeChangeTrigger::EvaluateProfiled (0x01AF7430)
using FnResolveScopeLink = uint8_t*(__fastcall*)(const uint8_t* link, uint8_t* out, const uint8_t* parent, const char* key_str);
using FnScopeChangeEval  = uint8_t(__fastcall*)(uint8_t* self, const uint8_t* parent_scope);
using FnExistsTrigEval   = uint8_t(__fastcall*)(uint8_t* self, const uint8_t* parent_scope);
using FnScopeIsValid     = uint8_t(__fastcall*)(const void* scope);

FnResolveScopeLink g_orig_resolve_scope_link = nullptr;
FnScopeChangeEval  g_orig_scope_change_eval  = nullptr;
FnExistsTrigEval   g_orig_exists_trig_eval   = nullptr;
FnScopeIsValid     g_fn_scope_isvalid        = nullptr;

// Exact inline mirror of 0x0DE9930 + iface->v[+0x58] for CPopGroup / pop-container +0x10F8 location
static inline bool ResolvePopContainerOwnerId(const uint8_t* container, uint32_t& out_owner_id) noexcept {
    if (!container || !g_planet_pool_slot || !g_null_planet_slot || !g_ship_pool_slot || !g_null_ship_slot) {
        return false;
    }
    const uint64_t loc    = *reinterpret_cast<const uint64_t*>(container + 0x10F8u);
    const int8_t   tag    = static_cast<int8_t>(loc >> 32u);
    const uint32_t obj_id = static_cast<uint32_t>(loc);
    if (tag == -1) return false; // 0x0DE99F0 abort path -> fall back to vanilla

    const uint8_t* iface = nullptr;
    if (tag == 0) {
        const uint8_t* pl = ResolvePool(g_planet_pool_slot, obj_id, 0x18u, g_null_planet_slot);
        iface = pl ? (pl + 0x20u) : nullptr;
    } else {
        const uint8_t* sh = ResolvePool(g_ship_pool_slot, obj_id, 0x18u, g_null_ship_slot);
        iface = sh ? (sh + 0x40u) : nullptr;
    }
    if (!iface) return false;
    const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(iface);
    using FnGetOwnerId = uint32_t*(__fastcall*)(const void*, uint32_t*);
    uint32_t tmp_id = 0xFFFFFFFFu;
    const uint32_t* oidp = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(ivt + 0x58u))(iface, &tmp_id);
    out_owner_id = oidp ? *oidp : 0xFFFFFFFFu;
    return true;
}

static inline void CopySimpleScopePod(uint8_t* dst, const uint8_t* src) noexcept {
    // Exact POD mirror of CEventScope copy ctor when extra/subptrs/arr_cnt == 0
    *reinterpret_cast<uintptr_t*>(dst + 0x00u) = g_addr_scope_vtbl_a;
    std::memcpy(dst + 0x08u, src + 0x08u, 0x40u); // +0x08..+0x47 (type, id, direct_ptr, root, from, prev)
    *reinterpret_cast<uint64_t*>(dst + 0x48u)  = 0ull;
    *reinterpret_cast<uint64_t*>(dst + 0x50u)  = 0ull;
    *reinterpret_cast<uint64_t*>(dst + 0x58u)  = 0ull;
    *reinterpret_cast<uint64_t*>(dst + 0x60u)  = 0ull;
    *reinterpret_cast<uint64_t*>(dst + 0x68u)  = *reinterpret_cast<const uint64_t*>(src + 0x68u);
    *reinterpret_cast<uintptr_t*>(dst + 0x70u) = g_addr_scope_vtbl_b;
    *reinterpret_cast<void**>(dst + 0x78u)     = dst + 0x88u;
    *reinterpret_cast<int32_t*>(dst + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(dst + 0x84u)   = 0;
    *reinterpret_cast<uint16_t*>(dst + 0x168u) = *reinterpret_cast<const uint16_t*>(src + 0x168u);
}

static inline void ZeroScopeIdentity(uint8_t* dst) noexcept {
    std::memset(dst + 0x08u, 0, 0x20u);
}

// Try to resolve one step of a simple scope link into `out` from `cur`,
// assuming caller has ALREADY verified IsSimpleEventScope(cur)!
static inline bool TryResolveSingleTokenFastNoSimpleCheck(uint32_t tok, uint8_t* out, const uint8_t* cur) noexcept {
    if (tok == 0xFFFFFFFFu) return false;
    const uint8_t* root = *reinterpret_cast<const uint8_t* const*>(cur + 0x30u);

    if (tok == g_rt_tok_this) { // this
        CopySimpleScopePod(out, cur);
        *reinterpret_cast<const void**>(out + 0x30u) = root;
        *reinterpret_cast<const void**>(out + 0x40u) = cur;
        return true;
    }

    if (tok == g_rt_tok_root) {
        if (!IsSimpleEventScope(root)) return false;
        CopySimpleScopePod(out, root);
        *reinterpret_cast<const void**>(out + 0x30u) = root;
        *reinterpret_cast<const void**>(out + 0x40u) = cur;
        return true;
    }

    if (tok == g_rt_tok_from) {
        const uint8_t* frm = *reinterpret_cast<const uint8_t* const*>(cur + 0x38u);
        if (frm == cur) {
            CopySimpleScopePod(out, cur);
            ZeroScopeIdentity(out);
            *reinterpret_cast<const void**>(out + 0x30u) = root;
            *reinterpret_cast<const void**>(out + 0x40u) = cur;
            return true;
        }
        if (!IsSimpleEventScope(frm)) return false;
        CopySimpleScopePod(out, frm);
        *reinterpret_cast<const void**>(out + 0x30u) = root;
        *reinterpret_cast<const void**>(out + 0x40u) = cur;
        return true;
    }

    if (tok == g_rt_tok_prev ||
        (g_rt_tok_prev2 != 0xFFFFFFFFu && tok >= g_rt_tok_prev2 && tok <= g_rt_tok_prev4)) { // prev..prevprevprevprev
        const int hops = (tok == g_rt_tok_prev) ? 1 : static_cast<int>(tok - g_rt_tok_prev2) + 2;
        const uint8_t* tgt = cur;
        for (int h = 0; h < hops; ++h) {
            const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(tgt + 0x40u);
            if (!nxt || nxt == tgt) {
                CopySimpleScopePod(out, cur);
                ZeroScopeIdentity(out);
                *reinterpret_cast<const void**>(out + 0x30u) = root;
                *reinterpret_cast<const void**>(out + 0x40u) = cur;
                return true;
            }
            tgt = nxt;
        }
        if (!IsSimpleEventScope(tgt) || !root) return false;
        CopySimpleScopePod(out, tgt);
        *reinterpret_cast<const void**>(out + 0x38u) = *reinterpret_cast<const void* const*>(root + 0x38u);
        *reinterpret_cast<const void**>(out + 0x30u) = root;
        *reinterpret_cast<const void**>(out + 0x40u) = cur;
        return true;
    }

    if (tok == g_rt_tok_fromfrom) { // fromfrom
        const uint8_t* tgt = cur;
        for (int h = 0; h < 2; ++h) {
            const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(tgt + 0x38u);
            if (!nxt || nxt == tgt) {
                CopySimpleScopePod(out, cur);
                ZeroScopeIdentity(out);
                *reinterpret_cast<const void**>(out + 0x30u) = root;
                *reinterpret_cast<const void**>(out + 0x40u) = cur;
                return true;
            }
            tgt = nxt;
        }
        if (!IsSimpleEventScope(tgt)) return false;
        CopySimpleScopePod(out, tgt);
        *reinterpret_cast<const void**>(out + 0x30u) = root;
        *reinterpret_cast<const void**>(out + 0x40u) = cur;
        return true;
    }

    if (tok == g_rt_tok_owner) { // owner (verified Country/Planet/Ship/Fleet/System/Starbase)
        const uint64_t stype = *reinterpret_cast<const uint64_t*>(cur + 0x08u);
        const uint8_t* dptr  = *reinterpret_cast<const uint8_t* const*>(cur + 0x1Cu);
        const uint32_t sid   = *reinterpret_cast<const uint32_t*>(cur + 0x10u);
        uint32_t owner_id = 0xFFFFFFFFu;
        bool resolved = false;

        if (stype == 4ull) {
            const uint8_t* c = dptr ? dptr : ResolvePool(g_country_pool_slot, sid, 0x20u, g_null_country_slot);
            owner_id = *reinterpret_cast<const uint32_t*>(c + 0x20u);
            resolved = true;
        } else if (stype == 0x40ull && g_fleet_pool_slot && g_null_fleet_slot) {
            // Verified 0x0066ECCF..0x0066ECDD: CFleet owner_id at +0x44C
            const uint8_t* fl = dptr ? dptr : ResolvePool(g_fleet_pool_slot, sid, 0x30u, g_null_fleet_slot);
            owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
            resolved = true;
        } else if (stype == 0x08ull && g_ship_pool_slot && g_null_ship_slot && g_fleet_pool_slot && g_null_fleet_slot) {
            // Verified 0x0066EC34..0x0066EC4A: CShip -> fleet(+0xA58) -> owner_id(+0x44C)
            const uint8_t* sh = dptr ? dptr : ResolvePool(g_ship_pool_slot, sid, 0x18u, g_null_ship_slot);
            const uint8_t* fl = ResolvePool(g_fleet_pool_slot, *reinterpret_cast<const uint32_t*>(sh + 0xA58u), 0x30u, g_null_fleet_slot);
            owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
            resolved = true;
        } else if (stype == 0x80ull && g_gal_pool_slot && g_null_gal_slot) {
            // Verified 0x0066ED0A..0x0066ED18: CGalacticObject owner_id at +0x1598
            const uint8_t* sys = dptr ? dptr : ResolvePool(g_gal_pool_slot, sid, 0x08u, g_null_gal_slot);
            owner_id = *reinterpret_cast<const uint32_t*>(sys + 0x1598u);
            resolved = true;
        } else if (stype == 0x02ull && g_planet_pool_slot && g_null_planet_slot) {
            // Verified 0x0066EC14..0x0066EC2F: [planet+0x20]->vt[+0x58](&tmp) -> *ret
            const uint8_t* pl = dptr ? dptr : ResolvePool(g_planet_pool_slot, sid, 0x18u, g_null_planet_slot);
            const uint8_t* iface = pl + 0x20u;
            const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(iface);
            using FnGetOwnerId = uint32_t*(__fastcall*)(const void*, uint32_t*);
            uint32_t tmp_id = 0xFFFFFFFFu;
            const uint32_t* oidp = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(ivt + 0x58u))(iface, &tmp_id);
            owner_id = oidp ? *oidp : 0xFFFFFFFFu;
            resolved = true;
        } else if (stype == 0x4000ull && dptr != nullptr) {
            // Verified 0x0066EDBB..0x0066EDC6: CStarbase owner_id at +0x28
            owner_id = *reinterpret_cast<const uint32_t*>(dptr + 0x28u);
            resolved = true;
        } else if (stype == 0x20ull && g_popgroup_pool_slot && g_null_popgroup_slot &&
                   g_planet_sys_pool_slot && g_null_planet_sys_slot) {
            // Verified 0x0066EC4F..0x0066ECCA: CPopGroup -> +0x1A8 container -> +0x10F8 -> 0x0DE9930 -> v[+0x58]
            const uint8_t* pop = dptr ? dptr : ResolvePool(g_popgroup_pool_slot, sid, 0x10u, g_null_popgroup_slot);
            const uint32_t container_id = *reinterpret_cast<const uint32_t*>(pop + 0x1A8u);
            const uint8_t* container = ResolvePool(g_planet_sys_pool_slot, container_id, 0x10u, g_null_planet_sys_slot);
            resolved = ResolvePopContainerOwnerId(container, owner_id);
        } else if (stype == 0x10000000000ull && g_planet_sys_pool_slot && g_null_planet_sys_slot) {
            // Verified 0x0066F014..0x0066F04F: PopContainer -> +0x10F8 -> 0x0DE9930 -> v[+0x58]
            const uint8_t* container = dptr ? dptr : ResolvePool(g_planet_sys_pool_slot, sid, 0x10u, g_null_planet_sys_slot);
            resolved = ResolvePopContainerOwnerId(container, owner_id);
        }

        if (resolved) {
            CopySimpleScopePod(out, cur);
            ZeroScopeIdentity(out);
            *reinterpret_cast<uint64_t*>(out + 0x08u)    = 4ull;
            *reinterpret_cast<uint32_t*>(out + 0x10u)    = owner_id;
            *reinterpret_cast<const void**>(out + 0x30u) = root;
            *reinterpret_cast<const void**>(out + 0x40u) = cur;
            return true;
        }
        return false;
    }

    return false;
}

// Devirtualized inline CEventScope::IsValid fast-path for Country/Planet/Ship/Fleet/System
// Avoids g_fn_scope_isvalid + indirect virtual call when pool object is generation-valid!
alignas(64) std::atomic<uintptr_t> g_scope_vt_true[5]{};

static __forceinline uint8_t FastScopeIdentityIsValid(uint64_t stype,
                                                      uint32_t id,
                                                      const uint8_t* ptr,
                                                      bool& out_handled) noexcept {
    if (stype == 0ull) {
        out_handled = true;
        return 0u;
    }
    if (!ptr && id == 0xFFFFFFFFu && stype != 0x200000ull && stype != 0x100000000ull) {
        out_handled = true;
        return 0u;
    }

    uint32_t  slot      = 0xFFu;
    uintptr_t pool_slot = 0u;
    size_t    gen_off   = 0u;
    size_t    this_off  = 0u;
    size_t    vfn_off   = 0u;

    if (stype == 4ull) {
        slot = 0u; pool_slot = g_country_pool_slot; gen_off = 0x20u; this_off = 0x18u; vfn_off = 0x08u;
    } else if (stype == 2ull) {
        slot = 1u; pool_slot = g_planet_pool_slot;  gen_off = 0x18u; this_off = 0x00u; vfn_off = 0x20u;
    } else if (stype == 8ull) {
        slot = 2u; pool_slot = g_ship_pool_slot;    gen_off = 0x18u; this_off = 0x00u; vfn_off = 0x20u;
    } else if (stype == 0x40ull) {
        slot = 3u; pool_slot = g_fleet_pool_slot;   gen_off = 0x30u; this_off = 0x18u; vfn_off = 0x20u;
    } else if (stype == 0x80ull) {
        slot = 4u; pool_slot = g_gal_pool_slot;     gen_off = 0x08u; this_off = 0x00u; vfn_off = 0x08u;
    }

    if (slot < 5u && pool_slot != 0u) {
        out_handled = true;
        const uint8_t* obj = ptr ? ptr : ResolvePoolHitOnly(pool_slot, id, gen_off);
        if (!obj) return 0u; // Generation miss -> null singleton is always invalid!
        const uint8_t* iface = obj + this_off;
        const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(iface);
        if (vt == g_scope_vt_true[slot].load(std::memory_order_relaxed)) {
            return 1u;
        }
        const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + vfn_off);
        if (g_addr_icf_ret_true != 0u && vfn == g_addr_icf_ret_true) {
            g_scope_vt_true[slot].store(vt, std::memory_order_relaxed);
            return 1u;
        }
        using FnBoolV = uint8_t(__fastcall*)(const void*);
        return reinterpret_cast<FnBoolV>(vfn)(iface);
    }
    out_handled = false;
    return 0u;
}

static inline uint8_t FastScopeIsValidInline(const uint8_t* scope) noexcept {
    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    const uint8_t* ptr   = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const uint32_t id    = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
    bool handled = false;
    const uint8_t res = FastScopeIdentityIsValid(stype, id, ptr, handled);
    return handled ? res : g_fn_scope_isvalid(scope);
}

// Zero-copy scope identity walk for simple links without copying a 368B LightEventScope.
static inline bool TryExtractScopeIdentityFast(const uint8_t* link,
                                               const uint8_t* scope,
                                               uint64_t& out_type,
                                               uint32_t& out_id,
                                               const uint8_t*& out_dptr) noexcept {
    if (!link || !scope) return false;

    const uint8_t* const orig_root = *reinterpret_cast<const uint8_t* const*>(scope + 0x30u);
    const uint8_t* cur_scope = scope;
    uint64_t       cur_type  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    uint32_t       cur_id    = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
    const uint8_t* cur_dptr  = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);

    const uint8_t* cur_link = link;
    while (cur_link) {
        const uint32_t tok = *reinterpret_cast<const uint32_t*>(cur_link + 0x68u);
        if (tok == 0xFFFFFFFFu) return false;
        if (tok == g_rt_tok_this) { // this
        } else if (tok == g_rt_tok_root) {
            if (!orig_root) return false;
            cur_scope = orig_root;
            cur_type  = *reinterpret_cast<const uint64_t*>(orig_root + 0x08u);
            cur_id    = *reinterpret_cast<const uint32_t*>(orig_root + 0x10u);
            cur_dptr  = *reinterpret_cast<const uint8_t* const*>(orig_root + 0x1Cu);
        } else if (tok == g_rt_tok_from) {
            if (!cur_scope) return false;
            const uint8_t* frm = *reinterpret_cast<const uint8_t* const*>(cur_scope + 0x38u);
            if (!frm || frm == cur_scope) {
                cur_scope = nullptr;
                cur_type  = 0ull;
                cur_id    = 0u;
                cur_dptr  = nullptr;
            } else {
                cur_scope = frm;
                cur_type  = *reinterpret_cast<const uint64_t*>(frm + 0x08u);
                cur_id    = *reinterpret_cast<const uint32_t*>(frm + 0x10u);
                cur_dptr  = *reinterpret_cast<const uint8_t* const*>(frm + 0x1Cu);
            }
        } else if (tok == g_rt_tok_fromfrom) { // fromfrom
            if (!cur_scope) return false;
            const uint8_t* tgt = cur_scope;
            bool empty = false;
            for (int h = 0; h < 2; ++h) {
                const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(tgt + 0x38u);
                if (!nxt || nxt == tgt) { empty = true; break; }
                tgt = nxt;
            }
            if (empty) {
                cur_scope = nullptr;
                cur_type  = 0ull;
                cur_id    = 0u;
                cur_dptr  = nullptr;
            } else {
                cur_scope = tgt;
                cur_type  = *reinterpret_cast<const uint64_t*>(tgt + 0x08u);
                cur_id    = *reinterpret_cast<const uint32_t*>(tgt + 0x10u);
                cur_dptr  = *reinterpret_cast<const uint8_t* const*>(tgt + 0x1Cu);
            }
        } else if (tok == g_rt_tok_prev ||
                   (g_rt_tok_prev2 != 0xFFFFFFFFu && tok >= g_rt_tok_prev2 && tok <= g_rt_tok_prev4)) { // prev..prevprevprevprev
            if (cur_link != link || !cur_scope) return false;
            const int hops = (tok == g_rt_tok_prev) ? 1 : static_cast<int>(tok - g_rt_tok_prev2) + 2;
            const uint8_t* tgt = cur_scope;
            bool empty = false;
            for (int h = 0; h < hops; ++h) {
                const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(tgt + 0x40u);
                if (!nxt || nxt == tgt) { empty = true; break; }
                tgt = nxt;
            }
            cur_scope = nullptr; // prev rewrites `from = root->from`, so disallow subsequent `from` chasing
            if (empty) {
                cur_type = 0ull;
                cur_id   = 0u;
                cur_dptr = nullptr;
            } else {
                cur_type = *reinterpret_cast<const uint64_t*>(tgt + 0x08u);
                cur_id   = *reinterpret_cast<const uint32_t*>(tgt + 0x10u);
                cur_dptr = *reinterpret_cast<const uint8_t* const*>(tgt + 0x1Cu);
            }
        } else if (tok == g_rt_tok_owner) { // owner
            uint32_t owner_id = 0xFFFFFFFFu;
            bool resolved = false;
            if (cur_type == 4ull) {
                const uint8_t* c = cur_dptr ? cur_dptr : ResolvePool(g_country_pool_slot, cur_id, 0x20u, g_null_country_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(c + 0x20u);
                resolved = true;
            } else if (cur_type == 0x40ull && g_fleet_pool_slot && g_null_fleet_slot) {
                const uint8_t* fl = cur_dptr ? cur_dptr : ResolvePool(g_fleet_pool_slot, cur_id, 0x30u, g_null_fleet_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
                resolved = true;
            } else if (cur_type == 0x08ull && g_ship_pool_slot && g_null_ship_slot && g_fleet_pool_slot && g_null_fleet_slot) {
                const uint8_t* sh = cur_dptr ? cur_dptr : ResolvePool(g_ship_pool_slot, cur_id, 0x18u, g_null_ship_slot);
                const uint8_t* fl = ResolvePool(g_fleet_pool_slot, *reinterpret_cast<const uint32_t*>(sh + 0xA58u), 0x30u, g_null_fleet_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
                resolved = true;
            } else if (cur_type == 0x80ull && g_gal_pool_slot && g_null_gal_slot) {
                const uint8_t* sys = cur_dptr ? cur_dptr : ResolvePool(g_gal_pool_slot, cur_id, 0x08u, g_null_gal_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(sys + 0x1598u);
                resolved = true;
            } else if (cur_type == 0x02ull && g_planet_pool_slot && g_null_planet_slot) {
                const uint8_t* pl = cur_dptr ? cur_dptr : ResolvePool(g_planet_pool_slot, cur_id, 0x18u, g_null_planet_slot);
                const uint8_t* iface = pl + 0x20u;
                const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(iface);
                using FnGetOwnerId = uint32_t*(__fastcall*)(const void*, uint32_t*);
                uint32_t tmp_id = 0xFFFFFFFFu;
                const uint32_t* oidp = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(ivt + 0x58u))(iface, &tmp_id);
                owner_id = oidp ? *oidp : 0xFFFFFFFFu;
                resolved = true;
            } else if (cur_type == 0x4000ull && cur_dptr != nullptr) {
                owner_id = *reinterpret_cast<const uint32_t*>(cur_dptr + 0x28u);
                resolved = true;
            } else if (cur_type == 0x20ull && g_popgroup_pool_slot && g_null_popgroup_slot &&
                       g_planet_sys_pool_slot && g_null_planet_sys_slot) {
                const uint8_t* pop = cur_dptr ? cur_dptr : ResolvePool(g_popgroup_pool_slot, cur_id, 0x10u, g_null_popgroup_slot);
                const uint32_t container_id = *reinterpret_cast<const uint32_t*>(pop + 0x1A8u);
                const uint8_t* container = ResolvePool(g_planet_sys_pool_slot, container_id, 0x10u, g_null_planet_sys_slot);
                resolved = ResolvePopContainerOwnerId(container, owner_id);
            } else if (cur_type == 0x10000000000ull && g_planet_sys_pool_slot && g_null_planet_sys_slot) {
                const uint8_t* container = cur_dptr ? cur_dptr : ResolvePool(g_planet_sys_pool_slot, cur_id, 0x10u, g_null_planet_sys_slot);
                resolved = ResolvePopContainerOwnerId(container, owner_id);
            }
            if (!resolved) return false;
            cur_scope = nullptr;
            cur_type  = 4ull;
            cur_id    = owner_id;
            cur_dptr  = nullptr;
        } else {
            return false;
        }
        cur_link = *reinterpret_cast<const uint8_t* const*>(cur_link + 0x188u);
    }

    out_type = cur_type;
    out_id   = cur_id;
    out_dptr = cur_dptr;
    return true;
}

__declspec(noinline) static bool TryResolveScopeLinkChainedCold(uint32_t first_tok,
                                                                const uint8_t* nxt,
                                                                uint8_t* out,
                                                                const uint8_t* parent) noexcept {
    // Iterative chained-link fast path (cold out-of-line so hot single-token callers avoid 368B frame!)
    LightEventScope tmp;
    if (!TryResolveSingleTokenFastNoSimpleCheck(first_tok, out, parent)) return false;
    const uint8_t* cur_link = nxt;
    while (cur_link) {
        const uint32_t ctok = *reinterpret_cast<const uint32_t*>(cur_link + 0x68u);
        if (!TryResolveSingleTokenFastNoSimpleCheck(ctok, tmp.bytes(), out)) return false;
        CopySimpleScopePod(out, tmp.bytes());
        cur_link = *reinterpret_cast<const uint8_t* const*>(cur_link + 0x188u);
    }
    *reinterpret_cast<const void**>(out + 0x40u) = parent; // preserve original prev (0x06728F4)
    return true;
}

static inline bool TryResolveScopeLinkFast(const uint8_t* link,
                                           uint8_t* out,
                                           const uint8_t* parent) noexcept {
    if (!link || !out || !parent || !IsSimpleEventScope(parent)) return false;
    const uint32_t tok = *reinterpret_cast<const uint32_t*>(link + 0x68u);
    const uint8_t* nxt = *reinterpret_cast<const uint8_t* const*>(link + 0x188u);
    if (!nxt) {
        return TryResolveSingleTokenFastNoSimpleCheck(tok, out, parent);
    }
    return TryResolveScopeLinkChainedCold(tok, nxt, out, parent);
}

uint8_t* __fastcall DetourResolveScopeLink(const uint8_t* link,
                                           uint8_t* out,
                                           const uint8_t* parent,
                                           const char* key_str) noexcept {
    if (TryResolveScopeLinkFast(link, out, parent)) return out;
    return g_orig_resolve_scope_link(link, out, parent, key_str);
}

__declspec(noinline) static uint8_t TryExistsTrigScopeFallbackCold(const uint8_t* link,
                                                                   const uint8_t* parent_scope) noexcept {
    LightEventScope tmp;
    if (TryResolveScopeLinkFast(link, tmp.bytes(), parent_scope)) {
        const uint8_t valid = FastScopeIsValidInline(tmp.bytes());
        if (valid != 0u) return 1u;
    }
    return 0u;
}

uint8_t __fastcall DetourExistsTrigEval(uint8_t* self, const uint8_t* parent_scope) noexcept {
    if (self && parent_scope && g_fn_scope_isvalid) {
        const uint8_t* link = self + 0x78u; // inline CScopeLink member (verified 0x1B30878)
        uint64_t stype = 0ull;
        uint32_t sid   = 0u;
        const uint8_t* dptr = nullptr;
        if (TryExtractScopeIdentityFast(link, parent_scope, stype, sid, dptr)) {
            bool handled = false;
            const uint8_t valid = FastScopeIdentityIsValid(stype, sid, dptr, handled);
            if (handled) {
                if (valid != 0u) return 1u;
                // Invalid -> fall back to original so vanilla 0x0675580 error logging stays 100% identical
                return g_orig_exists_trig_eval(self, parent_scope);
            }
        }
        if (TryExistsTrigScopeFallbackCold(link, parent_scope) != 0u) return 1u;
    }
    return g_orig_exists_trig_eval(self, parent_scope);
}

// Per-thread nested scope-change pool (eliminates 368B stack frame + MSVC /GS security cookie in DetourScopeChangeEval!)
// Lazy-zero: clean_mask bit d == 1 iff slots[d] already has clean simple tail (+0x00, +0x48..+0x16F).
constexpr uint32_t kScopeChangePoolDepth = 16u;
struct ScopeChangePoolTls {
    LightEventScope slots[kScopeChangePoolDepth];
    uint32_t        depth      = 0u;
    uint16_t        clean_mask = 0u;
};
thread_local ScopeChangePoolTls t_sc_pool{};

__declspec(noinline) static void InitCleanScopeTailCold(uint8_t* cb) noexcept {
    *reinterpret_cast<uintptr_t*>(cb + 0x00u) = g_addr_scope_vtbl_a;
    std::memset(cb + 0x48u, 0, 0x128u);
    *reinterpret_cast<uintptr_t*>(cb + 0x70u) = g_addr_scope_vtbl_b;
    *reinterpret_cast<void**>(cb + 0x78u)     = cb + 0x88u;
    *reinterpret_cast<int32_t*>(cb + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(cb + 0x84u)   = 0;
}

__declspec(noinline) static bool TryResolveOwnerCold(uint64_t stype,
                                                     uint32_t sid,
                                                     const uint8_t* dptr,
                                                     uint32_t& out_owner_id) noexcept {
    if (stype == 0x02ull && g_planet_pool_slot && g_null_planet_slot) {
        const uint8_t* pl = dptr ? dptr : ResolvePool(g_planet_pool_slot, sid, 0x18u, g_null_planet_slot);
        const uint8_t* iface = pl + 0x20u;
        const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(iface);
        using FnGetOwnerId = uint32_t*(__fastcall*)(const void*, uint32_t*);
        uint32_t tmp_id = 0xFFFFFFFFu;
        const uint32_t* oidp = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(ivt + 0x58u))(iface, &tmp_id);
        out_owner_id = oidp ? *oidp : 0xFFFFFFFFu;
        return true;
    }
    if (stype == 0x20ull && g_popgroup_pool_slot && g_null_popgroup_slot &&
        g_planet_sys_pool_slot && g_null_planet_sys_slot) {
        const uint8_t* pop = dptr ? dptr : ResolvePool(g_popgroup_pool_slot, sid, 0x10u, g_null_popgroup_slot);
        const uint32_t container_id = *reinterpret_cast<const uint32_t*>(pop + 0x1A8u);
        const uint8_t* container = ResolvePool(g_planet_sys_pool_slot, container_id, 0x10u, g_null_planet_sys_slot);
        return ResolvePopContainerOwnerId(container, out_owner_id);
    }
    if (stype == 0x10000000000ull && g_planet_sys_pool_slot && g_null_planet_sys_slot) {
        const uint8_t* container = dptr ? dptr : ResolvePool(g_planet_sys_pool_slot, sid, 0x10u, g_null_planet_sys_slot);
        return ResolvePopContainerOwnerId(container, out_owner_id);
    }
    return false;
}

__declspec(noinline) static uint8_t DetourScopeChangeEvalSlow(uint8_t* self,
                                                              const uint8_t* parent_scope,
                                                              const uint8_t* link,
                                                              uint32_t depth) noexcept {
    t_sc_pool.depth = depth + 1u;
    uint8_t* const cb = t_sc_pool.slots[depth].bytes();
    const uint16_t mask_bit = static_cast<uint16_t>(1u << depth);

    const bool fast_pod = TryResolveScopeLinkFast(link, cb, parent_scope);
    if (!fast_pod) {
        t_sc_pool.clean_mask &= static_cast<uint16_t>(~mask_bit);
        const uint8_t* kobj = self + 0x50u;
        const char* key_str = (*reinterpret_cast<const uint64_t*>(kobj + 0x18u) >= 0x10u)
                              ? *reinterpret_cast<const char* const*>(kobj)
                              : reinterpret_cast<const char*>(kobj);
        g_orig_resolve_scope_link(link, cb, parent_scope, key_str);
    } else {
        t_sc_pool.clean_mask |= mask_bit;
    }

    if (FastScopeIsValidInline(cb) == 0u) {
        if (!fast_pod) TeardownLightScopeBytes(cb);
        t_sc_pool.depth = depth;
        if (link[0x199u] != 0u) return 0u;
        return g_orig_scope_change_eval(self, parent_scope);
    }

    const uint8_t res = (*reinterpret_cast<const int32_t*>(self + 0x8Cu) == 0)
                        ? 1u : stellaris_sim::FastEvalAndDirectKnownValid(self, cb);
    if (!fast_pod) {
        TeardownLightScopeBytes(cb);
    } else if (!CleanPoolScopeSlot(cb)) {
        t_sc_pool.clean_mask &= static_cast<uint16_t>(~mask_bit);
    }
    t_sc_pool.depth = depth;
    return res;
}

__declspec(noinline) static uint8_t DetourScopeChangeEvalDeepCold(uint8_t* self,
                                                                  const uint8_t* parent_scope,
                                                                  const uint8_t* link) noexcept {
    LightEventScope child;
    uint8_t* const cb = child.bytes();
    const bool fast_pod = TryResolveScopeLinkFast(link, cb, parent_scope);
    if (!fast_pod) {
        const uint8_t* kobj = self + 0x50u;
        const char* key_str = (*reinterpret_cast<const uint64_t*>(kobj + 0x18u) >= 0x10u)
                              ? *reinterpret_cast<const char* const*>(kobj)
                              : reinterpret_cast<const char*>(kobj);
        g_orig_resolve_scope_link(link, cb, parent_scope, key_str);
    }
    if (FastScopeIsValidInline(cb) == 0u) {
        TeardownLightScopeBytes(cb);
        if (link[0x199u] != 0u) return 0u;
        return g_orig_scope_change_eval(self, parent_scope);
    }
    const uint8_t res = (*reinterpret_cast<const int32_t*>(self + 0x8Cu) == 0)
                        ? 1u : stellaris_sim::FastEvalAndDirectKnownValid(self, cb);
    TeardownLightScopeBytes(cb);
    return res;
}

uint8_t __fastcall DetourScopeChangeEval(uint8_t* self, const uint8_t* parent_scope) noexcept {
    if (!self || !parent_scope || !IsScriptProfilerOffFast() ||
        self[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(self + 0x30u) != 0u) [[unlikely]] {
        return g_orig_scope_change_eval(self, parent_scope);
    }

    const uint8_t* const link = *reinterpret_cast<const uint8_t* const*>(self + 0xC8u);
    if (!link) [[unlikely]] return g_orig_scope_change_eval(self, parent_scope);

    const uint32_t depth = t_sc_pool.depth;
    if (depth >= kScopeChangePoolDepth) [[unlikely]] {
        return DetourScopeChangeEvalDeepCold(self, parent_scope, link);
    }

    // Force-inlined hot path for single-token {owner, root, from, prev} on simple scopes
    if (*reinterpret_cast<const uint8_t* const*>(link + 0x188u) == nullptr &&
        IsSimpleEventScopeFast(parent_scope)) [[likely]] {
        const uint32_t tok  = *reinterpret_cast<const uint32_t*>(link + 0x68u);
        const uint8_t* root = *reinterpret_cast<const uint8_t* const*>(parent_scope + 0x30u);

        if (tok != 0xFFFFFFFFu && tok == g_rt_tok_owner) { // owner
            const uint64_t stype = *reinterpret_cast<const uint64_t*>(parent_scope + 0x08u);
            const uint32_t sid   = *reinterpret_cast<const uint32_t*>(parent_scope + 0x10u);
            const uint8_t* dptr  = *reinterpret_cast<const uint8_t* const*>(parent_scope + 0x1Cu);
            uint32_t owner_id = 0xFFFFFFFFu;
            bool resolved = false;
            if (stype == 4ull) {
                const uint8_t* c = dptr ? dptr : ResolvePool(g_country_pool_slot, sid, 0x20u, g_null_country_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(c + 0x20u);
                resolved = true;
            } else if (stype == 0x40ull && g_fleet_pool_slot && g_null_fleet_slot) {
                const uint8_t* fl = dptr ? dptr : ResolvePool(g_fleet_pool_slot, sid, 0x30u, g_null_fleet_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
                resolved = true;
            } else if (stype == 0x08ull && g_ship_pool_slot && g_null_ship_slot && g_fleet_pool_slot && g_null_fleet_slot) {
                const uint8_t* sh = dptr ? dptr : ResolvePool(g_ship_pool_slot, sid, 0x18u, g_null_ship_slot);
                const uint8_t* fl = ResolvePool(g_fleet_pool_slot, *reinterpret_cast<const uint32_t*>(sh + 0xA58u), 0x30u, g_null_fleet_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
                resolved = true;
            } else if (stype == 0x80ull && g_gal_pool_slot && g_null_gal_slot) {
                const uint8_t* sys = dptr ? dptr : ResolvePool(g_gal_pool_slot, sid, 0x08u, g_null_gal_slot);
                owner_id = *reinterpret_cast<const uint32_t*>(sys + 0x1598u);
                resolved = true;
            } else if (stype == 0x4000ull && dptr != nullptr) {
                owner_id = *reinterpret_cast<const uint32_t*>(dptr + 0x28u);
                resolved = true;
            } else {
                resolved = TryResolveOwnerCold(stype, sid, dptr, owner_id);
            }

            if (resolved) {
                bool handled = false;
                const uint8_t valid = FastScopeIdentityIsValid(4ull, owner_id, nullptr, handled);
                if (handled) {
                    if (valid == 0u) {
                        if (link[0x199u] != 0u) return 0u;
                        return g_orig_scope_change_eval(self, parent_scope);
                    }
                    if (*reinterpret_cast<const int32_t*>(self + 0x8Cu) == 0) return 1u;
                    uint8_t* const cb = t_sc_pool.slots[depth].bytes();
                    const uint16_t mask_bit = static_cast<uint16_t>(1u << depth);
                    if ((t_sc_pool.clean_mask & mask_bit) == 0u) [[unlikely]] {
                        InitCleanScopeTailCold(cb);
                        t_sc_pool.clean_mask |= mask_bit;
                    }
                    // Write only hot 64B header (+0x08..+0x47) + metadata (+0x68, +0x168)
                    *reinterpret_cast<uint64_t*>(cb + 0x08u)    = 4ull;
                    *reinterpret_cast<uint32_t*>(cb + 0x10u)    = owner_id;
                    *reinterpret_cast<uint32_t*>(cb + 0x14u)    = 0u;
                    *reinterpret_cast<uint64_t*>(cb + 0x18u)    = 0ull;
                    *reinterpret_cast<uint64_t*>(cb + 0x20u)    = 0ull;
                    *reinterpret_cast<uint64_t*>(cb + 0x28u)    = *reinterpret_cast<const uint64_t*>(parent_scope + 0x28u);
                    *reinterpret_cast<const void**>(cb + 0x30u) = root;
                    *reinterpret_cast<const void**>(cb + 0x38u) = *reinterpret_cast<const void* const*>(parent_scope + 0x38u);
                    *reinterpret_cast<const void**>(cb + 0x40u) = parent_scope;
                    *reinterpret_cast<uint64_t*>(cb + 0x68u)    = *reinterpret_cast<const uint64_t*>(parent_scope + 0x68u);
                    *reinterpret_cast<uint16_t*>(cb + 0x168u)   = *reinterpret_cast<const uint16_t*>(parent_scope + 0x168u);
                    t_sc_pool.depth = depth + 1u;
                    const uint8_t res = stellaris_sim::FastEvalAndDirectKnownValid(self, cb);
                    if (!CleanPoolScopeSlot(cb)) {
                        t_sc_pool.clean_mask &= static_cast<uint16_t>(~mask_bit);
                    }
                    t_sc_pool.depth = depth;
                    return res;
                }
            }
        } else if (tok != 0xFFFFFFFFu && (tok == g_rt_tok_root || tok == g_rt_tok_from || tok == g_rt_tok_prev)) { // root, from, prev
            const uint8_t* src_scope = nullptr;
            const void*    out_from  = nullptr;
            bool           empty_id  = false;
            bool           ok_src    = false;

            if (tok == g_rt_tok_root) {
                if (root && IsSimpleEventScopeFast(root)) {
                    src_scope = root;
                    out_from  = *reinterpret_cast<const void* const*>(root + 0x38u);
                    ok_src    = true;
                }
            } else if (tok == g_rt_tok_from) {
                const uint8_t* frm = *reinterpret_cast<const uint8_t* const*>(parent_scope + 0x38u);
                if (frm == parent_scope) {
                    empty_id = true;
                } else if (frm && IsSimpleEventScopeFast(frm)) {
                    src_scope = frm;
                    out_from  = *reinterpret_cast<const void* const*>(frm + 0x38u);
                    ok_src    = true;
                }
            } else {
                const uint8_t* prv = *reinterpret_cast<const uint8_t* const*>(parent_scope + 0x40u);
                if (!prv || prv == parent_scope) {
                    empty_id = true;
                } else if (root && IsSimpleEventScopeFast(prv)) {
                    src_scope = prv;
                    out_from  = *reinterpret_cast<const void* const*>(root + 0x38u);
                    ok_src    = true;
                }
            }

            if (empty_id) {
                if (link[0x199u] != 0u) return 0u;
                return g_orig_scope_change_eval(self, parent_scope);
            }
            if (ok_src) {
                const uint64_t otype = *reinterpret_cast<const uint64_t*>(src_scope + 0x08u);
                const uint32_t oid   = *reinterpret_cast<const uint32_t*>(src_scope + 0x10u);
                const uint8_t* odptr = *reinterpret_cast<const uint8_t* const*>(src_scope + 0x1Cu);
                bool handled = false;
                const uint8_t valid = FastScopeIdentityIsValid(otype, oid, odptr, handled);
                if (handled) {
                    if (valid == 0u) {
                        if (link[0x199u] != 0u) return 0u;
                        return g_orig_scope_change_eval(self, parent_scope);
                    }
                    if (*reinterpret_cast<const int32_t*>(self + 0x8Cu) == 0) return 1u;
                    uint8_t* const cb = t_sc_pool.slots[depth].bytes();
                    const uint16_t mask_bit = static_cast<uint16_t>(1u << depth);
                    if ((t_sc_pool.clean_mask & mask_bit) == 0u) [[unlikely]] {
                        InitCleanScopeTailCold(cb);
                        t_sc_pool.clean_mask |= mask_bit;
                    }
                    std::memcpy(cb + 0x08u, src_scope + 0x08u, 0x28u);
                    *reinterpret_cast<const void**>(cb + 0x30u) = root;
                    *reinterpret_cast<const void**>(cb + 0x38u) = out_from;
                    *reinterpret_cast<const void**>(cb + 0x40u) = parent_scope;
                    *reinterpret_cast<uint64_t*>(cb + 0x68u)    = *reinterpret_cast<const uint64_t*>(src_scope + 0x68u);
                    *reinterpret_cast<uint16_t*>(cb + 0x168u)   = *reinterpret_cast<const uint16_t*>(src_scope + 0x168u);
                    t_sc_pool.depth = depth + 1u;
                    const uint8_t res = stellaris_sim::FastEvalAndDirectKnownValid(self, cb);
                    if (!CleanPoolScopeSlot(cb)) {
                        t_sc_pool.clean_mask &= static_cast<uint16_t>(~mask_bit);
                    }
                    t_sc_pool.depth = depth;
                    return res;
                }
            }
        }
    }

    return DetourScopeChangeEvalSlow(self, parent_scope, link, depth);
}

// ResolveDynamicFlagId (0x00B020C0): positive IDs (!= 0xFFFF) stay valid all session;
// negative IDs (== 0xFFFF) are valid while *g_flag_tbl_cnt_ptr is unchanged.
using FnResolveDynFlag = uint16_t*(__fastcall*)(uint16_t* out_id,
                                                const uint8_t* scope,
                                                const uint8_t* link,
                                                const uint8_t* prefix,
                                                const void* err_ctx,
                                                uint8_t log_err);
struct FlagStrView {
    const char* ptr;
    uint32_t    len;
    uint32_t    pad;
};
using FnFlagStrLookup = uint16_t*(__fastcall*)(uint16_t* out_id, const FlagStrView* view);

FnResolveDynFlag         g_orig_resolve_dyn_flag = nullptr;
FnFlagStrLookup          g_fn_flag_str_lookup    = nullptr;
const volatile uint32_t* g_flag_tbl_cnt_ptr      = nullptr;

static bool DecodeFlagLookupHelpers(uintptr_t resolve_dyn_flag_addr) noexcept {
    uint8_t buf[0x100u]{};
    if (!perf_hook::SafeReadBytes(resolve_dyn_flag_addr, buf, sizeof(buf))) return false;
    uintptr_t lookup_addr = 0u;
    for (size_t i = 0x40u; i + 11u <= sizeof(buf); ++i) {
        // 0x00B02141: E8 <rel32> 0F B7 08 66 89 0B
        if (buf[i] == 0xE8u &&
            buf[i + 5u] == 0x0Fu && buf[i + 6u] == 0xB7u && buf[i + 7u] == 0x08u &&
            buf[i + 8u] == 0x66u && buf[i + 9u] == 0x89u && buf[i + 10u] == 0x0Bu) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 1u, 4u);
            lookup_addr = resolve_dyn_flag_addr + i + 5u + static_cast<intptr_t>(rel);
            break;
        }
    }
    if (!lookup_addr) return false;
    g_fn_flag_str_lookup = reinterpret_cast<FnFlagStrLookup>(lookup_addr);

    // Decode Robin-Hood flag table m_Count (buckets_va + 8 == mask_va - 4) from 0x01C37E30
    uint8_t lbuf[0x90u]{};
    if (perf_hook::SafeReadBytes(lookup_addr, lbuf, sizeof(lbuf))) {
        uintptr_t mask_va    = 0u;
        uintptr_t buckets_va = 0u;
        for (size_t i = 0x20u; i + 7u <= sizeof(lbuf); ++i) {
            if (!mask_va && lbuf[i] == 0x4Cu && lbuf[i + 1u] == 0x8Bu && lbuf[i + 2u] == 0x3Du) {
                int32_t disp = 0;
                std::memcpy(&disp, lbuf + i + 3u, 4u);
                mask_va = lookup_addr + i + 7u + static_cast<intptr_t>(disp);
            } else if (!buckets_va && lbuf[i] == 0x48u && lbuf[i + 1u] == 0x03u && lbuf[i + 2u] == 0x1Du) {
                int32_t disp = 0;
                std::memcpy(&disp, lbuf + i + 3u, 4u);
                buckets_va = lookup_addr + i + 7u + static_cast<intptr_t>(disp);
            }
        }
        if (buckets_va != 0u && mask_va != 0u && (buckets_va + 12u) == mask_va) {
            g_flag_tbl_cnt_ptr = reinterpret_cast<const volatile uint32_t*>(buckets_va + 8u);
        }
    }
    return true;
}

constexpr uint32_t kDynFlagTlsSlots    = 4096u;
constexpr uint32_t kDynFlagTlsMask     = kDynFlagTlsSlots - 1u;
constexpr uint32_t kDynFlagMaxInline   = 48u;

struct DynFlagTlsSlot {
    uint32_t session_gen   = 0u;
    uint32_t target_obj_id = 0u;
    uint64_t target_type   = 0ull;
    uint64_t prefix_hash   = 0ull;
    uint32_t neg_tbl_cnt   = 0u;
    uint16_t flag_id       = 0xFFFFu;
    uint8_t  prefix_len    = 0u;
    uint8_t  valid         = 0u;
    char     prefix_bytes[kDynFlagMaxInline]{};
};

struct DynFlagTlsCache {
    DynFlagTlsSlot slots[kDynFlagTlsSlots]{};
};
thread_local DynFlagTlsCache t_dyn_flag_tls{};

__declspec(noinline) static bool TryResolveDynFlagScopeCold(const uint8_t* link,
                                                            const uint8_t* scope,
                                                            uint64_t& target_type,
                                                            uint32_t& target_obj_id) noexcept {
    LightEventScope tmp;
    uint8_t* const tb = tmp.bytes();
    if (!TryResolveScopeLinkFast(link, tb, scope)) return false;
    if (*reinterpret_cast<const uint64_t*>(tb + 0x1Cu) != 0ULL) return false;
    const uint8_t valid = FastScopeIsValidInline(tb);
    target_type   = *reinterpret_cast<const uint64_t*>(tb + 0x08u);
    target_obj_id = *reinterpret_cast<const uint32_t*>(tb + 0x10u);
    return valid != 0u;
}

uint16_t* __fastcall DetourResolveDynFlag(uint16_t* out_id,
                                          const uint8_t* scope,
                                          const uint8_t* link,
                                          const uint8_t* prefix,
                                          const void* err_ctx,
                                          uint8_t log_err) noexcept {
    if (!out_id || !scope || !link || !prefix || !g_fn_scope_isvalid) {
        return g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
    }

    // Exact Paradox CString layout (verified 0x00B01E80..0x00B01E95):
    // +0x10: SSO inline buf or char* heap ptr (when cap >= 0x10), +0x20: len, +0x28: cap
    const uint64_t plen64 = *reinterpret_cast<const uint64_t*>(prefix + 0x20u);
    if (plen64 == 0ull || plen64 > kDynFlagMaxInline) {
        return g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
    }
    const uint64_t pcap  = *reinterpret_cast<const uint64_t*>(prefix + 0x28u);
    const char*    pdata = (pcap >= 0x10ull)
                           ? *reinterpret_cast<const char* const*>(prefix + 0x10u)
                           : reinterpret_cast<const char*>(prefix + 0x10u);
    if (!pdata) {
        return g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
    }

    uint64_t target_type   = 0ull;
    uint32_t target_obj_id = 0u;
    const uint8_t* dptr    = nullptr;
    bool scope_valid       = false;
    if (TryExtractScopeIdentityFast(link, scope, target_type, target_obj_id, dptr)) {
        if (dptr != nullptr) {
            return g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
        }
        bool handled = false;
        const uint8_t v = FastScopeIdentityIsValid(target_type, target_obj_id, dptr, handled);
        if (handled) {
            if (v == 0u) {
                return g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
            }
            scope_valid = true;
        }
    }
    if (!scope_valid) {
        if (!TryResolveDynFlagScopeCold(link, scope, target_type, target_obj_id)) {
            return g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
        }
    }

    const uint32_t plen = static_cast<uint32_t>(plen64);
    uint64_t ph = 0xCBF29CE484222325ull;
    for (uint32_t i = 0u; i < plen; ++i) {
        ph ^= static_cast<uint8_t>(pdata[i]);
        ph *= 0x100000001B3ull;
    }
    const uint64_t kh = ph ^
                        (target_type * 0x9E3779B97F4A7C15ull) ^
                        (static_cast<uint64_t>(target_obj_id) * 0xBF58476D1CE4E5B9ull);
    const uint32_t sidx = static_cast<uint32_t>(kh ^ (kh >> 32u)) & kDynFlagTlsMask;

    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    DynFlagTlsSlot& sl = t_dyn_flag_tls.slots[sidx];
    if (sl.valid != 0u &&
        sl.session_gen == cur_gen &&
        sl.prefix_hash == ph &&
        sl.target_obj_id == target_obj_id &&
        sl.target_type == target_type &&
        sl.prefix_len == static_cast<uint8_t>(plen) &&
        std::memcmp(sl.prefix_bytes, pdata, plen) == 0) {
        if (sl.flag_id != 0xFFFFu) {
            *out_id = sl.flag_id;
            return out_id;
        }
        if (g_flag_tbl_cnt_ptr != nullptr && *g_flag_tbl_cnt_ptr == sl.neg_tbl_cnt) {
            *out_id = 0xFFFFu;
            return out_id;
        }
    }

    uint16_t res_id = 0xFFFFu;
    uint32_t cnt_before = g_flag_tbl_cnt_ptr ? *g_flag_tbl_cnt_ptr : 0u;
    if (g_fn_flag_str_lookup != nullptr) {
        // Zero-heap-alloc direct lookup skipping 0x00B01E00 completely!
        // Verified 0x00B01E7C..0x00B01EC0 + 0x002D9C20: prefix + unsigned decimal(target_obj_id)
        char buf[kDynFlagMaxInline + 16u];
        std::memcpy(buf, pdata, plen);
        char digits[12];
        uint32_t v = target_obj_id;
        uint32_t dlen = 0u;
        do {
            digits[dlen++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u);
        for (uint32_t di = 0u; di < dlen; ++di) {
            buf[plen + di] = digits[dlen - 1u - di];
        }
        buf[plen + dlen] = '\0';
        FlagStrView sv{ buf, plen + dlen, 0u };
        g_fn_flag_str_lookup(&res_id, &sv);
        *out_id = res_id;
    } else {
        uint16_t* const ret = g_orig_resolve_dyn_flag(out_id, scope, link, prefix, err_ctx, log_err);
        if (!ret) return nullptr;
        res_id = *ret;
    }

    const bool can_store_neg = (g_flag_tbl_cnt_ptr != nullptr && *g_flag_tbl_cnt_ptr == cnt_before);
    if (res_id != 0xFFFFu || can_store_neg) {
        sl.session_gen   = cur_gen;
        sl.target_obj_id = target_obj_id;
        sl.target_type   = target_type;
        sl.prefix_hash   = ph;
        sl.neg_tbl_cnt   = cnt_before;
        sl.flag_id       = res_id;
        sl.prefix_len    = static_cast<uint8_t>(plen);
        sl.valid         = 1u;
        std::memcpy(sl.prefix_bytes, pdata, plen);
    }
    return out_id;
}

// CIsPlanetClassTrigger::Evaluate (0x01B025F0): fast static Planet-scope path.
using FnIsPlanetClassTrig = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* scope);
FnIsPlanetClassTrig g_orig_is_planet_class_trig = nullptr;

constexpr uint32_t kIsPclassDynLimit = 0x8000u; // covers 0..0x7FFF (4 KB bitset)
constexpr uint32_t kIsPclassDynWords = kIsPclassDynLimit / 64u;
alignas(64) uint64_t g_is_pclass_dyn_bits[kIsPclassDynWords]{};

static bool InitIsPlanetClassDynamicBitset(uintptr_t fn_addr) noexcept {
    // Walks CIsPlanetClassTrigger::Evaluate's switch tree to extract the dynamic scope-token set.
    constexpr size_t kScanBytes = 0x600u;
    uint8_t buf[kScanBytes]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    auto find_pat = [&](const uint8_t* pat, size_t plen, size_t start, size_t end) noexcept -> int32_t {
        if (end > kScanBytes) end = kScanBytes;
        for (size_t i = start; i + plen <= end; ++i) {
            if (std::memcmp(buf + i, pat, plen) == 0) return static_cast<int32_t>(i);
        }
        return -1;
    };

    static constexpr uint8_t kSigType8M[]   = {0x48u, 0x81u, 0x7Au, 0x08u, 0x00u, 0x00u, 0x00u, 0x08u};
    static constexpr uint8_t kSig218[]      = {0x80u, 0xB9u, 0x18u, 0x02u, 0x00u, 0x00u, 0x00u};
    static constexpr uint8_t kSig214[]      = {0x83u, 0xB9u, 0x14u, 0x02u, 0x00u, 0x00u, 0x00u};
    static constexpr uint8_t kSigE8[]       = {0x8Bu, 0x89u, 0xE8u, 0x00u, 0x00u, 0x00u};
    static constexpr uint8_t kSigJne32[]    = {0x0Fu, 0x85u};
    static constexpr uint8_t kSigStatic[]   = {0x48u, 0x8Bu, 0xCFu, 0xE8u};
    static constexpr uint8_t kSigCmpClass[] = {0x48u, 0x3Bu, 0x98u, 0x28u, 0x01u, 0x00u, 0x00u};

    const int32_t p_8m  = find_pat(kSigType8M, sizeof(kSigType8M), 0x00u, 0x40u);
    const int32_t p_218 = find_pat(kSig218,    sizeof(kSig218),    0x20u, 0x80u);
    if (p_8m < 0 || p_218 < 0) return false;

    const int32_t p_214 = find_pat(kSig214, sizeof(kSig214), static_cast<size_t>(p_218 + 7), 0xA0u);
    if (p_214 < 0) return false;
    const int32_t p_e8  = find_pat(kSigE8,  sizeof(kSigE8),  static_cast<size_t>(p_214 + 7), 0xC0u);
    if (p_e8 < 0) return false;

    const int32_t j1 = find_pat(kSigJne32, sizeof(kSigJne32), static_cast<size_t>(p_218 + 7), static_cast<size_t>(p_214));
    const int32_t j2 = find_pat(kSigJne32, sizeof(kSigJne32), static_cast<size_t>(p_214 + 7), static_cast<size_t>(p_e8));
    if (j1 < 0 || j2 < 0) return false;

    int32_t rel1 = 0, rel2 = 0;
    std::memcpy(&rel1, buf + j1 + 2, 4u);
    std::memcpy(&rel2, buf + j2 + 2, 4u);
    const int32_t dyn_off  = j1 + 6 + rel1;
    const int32_t dyn_off2 = j2 + 6 + rel2;
    const int32_t sw_start = p_e8 + 6;
    if (dyn_off != dyn_off2 || dyn_off <= sw_start || dyn_off >= static_cast<int32_t>(kScanBytes - 0x40u)) {
        return false;
    }

    const int32_t p_cmp = find_pat(kSigCmpClass, sizeof(kSigCmpClass), static_cast<size_t>(dyn_off), kScanBytes);
    if (p_cmp < 0) return false;
    const int32_t static_off = find_pat(kSigStatic, sizeof(kSigStatic), static_cast<size_t>(dyn_off), static_cast<size_t>(p_cmp));
    if (static_off < 0) return false;

    uint64_t tmp_bits[kIsPclassDynWords]{};
    uint32_t tok_count = 0u;
    auto record_tok = [&](int64_t tok) noexcept -> bool {
        if (tok < 0 || tok >= static_cast<int64_t>(kIsPclassDynLimit)) return false;
        const uint32_t u = static_cast<uint32_t>(tok);
        const uint64_t bit = 1ULL << (u & 63u);
        if ((tmp_bits[u >> 6u] & bit) == 0ULL) {
            tmp_bits[u >> 6u] |= bit;
            ++tok_count;
        }
        return true;
    };

    struct SwitchWalkNode {
        int32_t pc;
        int64_t acc;
        int64_t cmp_imm;
        bool    has_cmp;
    };
    SwitchWalkNode stack[256]{};
    uint32_t sp = 0u;
    // Track visited PCs (in a valid switch tree each basic block has a unique incoming acc)
    uint8_t visited_pc[kScanBytes]{};
    int64_t visited_acc[kScanBytes]{};

    stack[sp++] = { sw_start, 0LL, 0LL, false };

    while (sp > 0u) {
        SwitchWalkNode st = stack[--sp];
        int32_t pc      = st.pc;
        int64_t acc     = st.acc;
        int64_t cmp_imm = st.cmp_imm;
        bool    has_cmp = st.has_cmp;

        while (pc >= sw_start && pc < dyn_off) {
            if (visited_pc[pc]) {
                if (visited_acc[pc] != acc) return false; // ambiguous merge -> fail closed
                break;
            }
            visited_pc[pc]  = 1u;
            visited_acc[pc] = acc;

            const uint8_t b0 = buf[pc];
            if (b0 == 0x81u && pc + 6 <= dyn_off && buf[pc + 1] == 0xF9u) { // cmp ecx, imm32
                int32_t imm = 0;
                std::memcpy(&imm, buf + pc + 2, 4u);
                cmp_imm = static_cast<int64_t>(imm);
                has_cmp = true;
                pc += 6;
            } else if (b0 == 0x83u && pc + 3 <= dyn_off && buf[pc + 1] == 0xF9u) { // cmp ecx, imm8
                cmp_imm = static_cast<int64_t>(static_cast<int8_t>(buf[pc + 2]));
                has_cmp = true;
                pc += 3;
            } else if (b0 == 0x81u && pc + 6 <= dyn_off && buf[pc + 1] == 0xE9u) { // sub ecx, imm32
                int32_t imm = 0;
                std::memcpy(&imm, buf + pc + 2, 4u);
                acc += static_cast<int64_t>(imm);
                has_cmp = false;
                pc += 6;
            } else if (b0 == 0x83u && pc + 3 <= dyn_off && buf[pc + 1] == 0xE9u) { // sub ecx, imm8
                acc += static_cast<int64_t>(static_cast<int8_t>(buf[pc + 2]));
                has_cmp = false;
                pc += 3;
            } else if (b0 == 0xFFu && pc + 2 <= dyn_off && buf[pc + 1] == 0xC9u) { // dec ecx
                acc += 1LL;
                has_cmp = false;
                pc += 2;
            } else if (b0 == 0x85u && pc + 2 <= dyn_off && buf[pc + 1] == 0xC9u) { // test ecx, ecx
                cmp_imm = 0LL;
                has_cmp = true;
                pc += 2;
            } else if (b0 == 0x74u || b0 == 0x75u || b0 == 0x7Fu || b0 == 0x7Cu ||
                       b0 == 0x7Du || b0 == 0x7Eu || b0 == 0x77u || b0 == 0xEBu ||
                       (b0 == 0x0Fu && pc + 6 <= dyn_off &&
                        (buf[pc + 1] == 0x84u || buf[pc + 1] == 0x85u || buf[pc + 1] == 0x8Fu ||
                         buf[pc + 1] == 0x8Cu || buf[pc + 1] == 0x8Du || buf[pc + 1] == 0x8Eu ||
                         buf[pc + 1] == 0x87u)) ||
                       (b0 == 0xE9u && pc + 5 <= dyn_off)) {
                uint8_t cc = 0u;
                int32_t tgt = 0;
                if (b0 == 0x0Fu) {
                    cc = buf[pc + 1];
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + pc + 2, 4u);
                    tgt = pc + 6 + rel;
                    pc += 6;
                } else if (b0 == 0xE9u) {
                    cc = 0xE9u;
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + pc + 1, 4u);
                    tgt = pc + 5 + rel;
                    pc += 5;
                } else {
                    if (pc + 2 > dyn_off) return false;
                    cc = (b0 == 0xEBu) ? 0xE9u : static_cast<uint8_t>(b0 + 0x10u); // 74->84, 75->85, 7F->8F, 77->87
                    tgt = pc + 2 + static_cast<int32_t>(static_cast<int8_t>(buf[pc + 1]));
                    pc += 2;
                }

                if (cc == 0x84u) { // je
                    if (tgt == dyn_off) {
                        if (!record_tok(has_cmp ? (acc + cmp_imm) : acc)) return false;
                    } else if (tgt >= sw_start && tgt < dyn_off) {
                        if (sp >= 256u) return false;
                        stack[sp++] = { tgt, acc, cmp_imm, has_cmp };
                    } else if (tgt != static_off) {
                        return false;
                    }
                } else if (cc == 0x85u) { // jne
                    if (tgt == static_off) {
                        if (pc == dyn_off) {
                            if (!record_tok(has_cmp ? (acc + cmp_imm) : acc)) return false;
                        }
                    } else {
                        return false;
                    }
                } else if (cc == 0x8Fu || cc == 0x8Cu || cc == 0x8Du || cc == 0x8Eu) { // jg/jl/jge/jle
                    if (tgt >= sw_start && tgt < dyn_off) {
                        if (sp >= 256u) return false;
                        stack[sp++] = { tgt, acc, cmp_imm, has_cmp };
                    } else if (tgt != static_off) {
                        return false;
                    }
                } else if (cc == 0xE9u) { // jmp
                    if (tgt == static_off) {
                        break;
                    } else if (tgt >= sw_start && tgt < dyn_off) {
                        pc = tgt;
                    } else {
                        return false;
                    }
                } else if (cc == 0x87u) { // ja -> MSVC indirect jump table
                    if (tgt != static_off || !has_cmp || cmp_imm < 0 || cmp_imm > 2048) return false;
                    if (pc + 10 > dyn_off ||
                        buf[pc] != 0x48u || buf[pc + 1] != 0x63u || buf[pc + 2] != 0xC1u ||
                        buf[pc + 3] != 0x48u || buf[pc + 4] != 0x8Du || buf[pc + 5] != 0x15u) {
                        return false;
                    }
                    int32_t lea_disp = 0;
                    std::memcpy(&lea_disp, buf + pc + 6, 4u);
                    const uintptr_t base_va = fn_addr + static_cast<size_t>(pc + 10) + static_cast<intptr_t>(lea_disp);
                    pc += 10;

                    bool has_byte_idx = false;
                    uint32_t idx_rva  = 0u;
                    if (pc + 8 <= dyn_off &&
                        buf[pc] == 0x0Fu && buf[pc + 1] == 0xB6u && buf[pc + 2] == 0x84u && buf[pc + 3] == 0x02u) {
                        std::memcpy(&idx_rva, buf + pc + 4, 4u);
                        has_byte_idx = true;
                        pc += 8;
                    }
                    if (pc + 12 > dyn_off ||
                        buf[pc] != 0x8Bu || buf[pc + 1] != 0x8Cu || buf[pc + 2] != 0x82u ||
                        buf[pc + 7] != 0x48u || buf[pc + 8] != 0x03u || buf[pc + 9] != 0xCAu ||
                        buf[pc + 10] != 0xFFu || buf[pc + 11] != 0xE1u) {
                        return false;
                    }
                    uint32_t tbl_rva = 0u;
                    std::memcpy(&tbl_rva, buf + pc + 3, 4u);

                    const uintptr_t dyn_va    = fn_addr + static_cast<size_t>(dyn_off);
                    const uintptr_t static_va = fn_addr + static_cast<size_t>(static_off);
                    for (int64_t k = 0; k <= cmp_imm; ++k) {
                        uint32_t slot_idx = static_cast<uint32_t>(k);
                        if (has_byte_idx) {
                            uint8_t bidx = 0u;
                            if (!perf_hook::SafeReadBytes(base_va + idx_rva + static_cast<size_t>(k), &bidx, 1u)) {
                                return false;
                            }
                            slot_idx = static_cast<uint32_t>(bidx);
                        }
                        uint32_t tgt_rva = 0u;
                        if (!perf_hook::SafeReadBytes(base_va + tbl_rva + static_cast<size_t>(slot_idx) * 4u, &tgt_rva, 4u)) {
                            return false;
                        }
                        const uintptr_t tgt_va = base_va + tgt_rva;
                        if (tgt_va == dyn_va) {
                            if (!record_tok(acc + k)) return false;
                        } else if (tgt_va != static_va) {
                            return false;
                        }
                    }
                    break;
                }
            } else {
                return false; // unknown opcode inside switch tree -> fail closed
            }
        }
    }

    if (tok_count < 16u) return false;
    std::memcpy(g_is_pclass_dyn_bits, tmp_bits, sizeof(g_is_pclass_dyn_bits));
    g_is_pclass_dyn_ready = true;
    return true;
}

static inline bool IsPlanetClassDynamicToken(uint32_t tok) noexcept {
    return (tok < kIsPclassDynLimit) &&
           ((g_is_pclass_dyn_bits[tok >> 6u] & (1ULL << (tok & 63u))) != 0ULL);
}

uint8_t __fastcall DetourIsPlanetClassTrig(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope) return g_orig_is_planet_class_trig(self, scope);

    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    if (stype == 0x8000000ull) {
        const uint8_t* p24 = *reinterpret_cast<const uint8_t* const*>(scope + 0x24u);
        const uint8_t* p18 = *reinterpret_cast<const uint8_t* const*>(p24 + 0x18u);
        if (!p18) return 0u;
        return (*reinterpret_cast<const void* const*>(self + 0x220u) ==
                *reinterpret_cast<const void* const*>(p18 + 0xCB0u)) ? 1u : 0u;
    }

    // 99.9% static planet-class check on Planet scope (stype == 2)
    if (stype == 2ull &&
        self[0x218u] == 0u &&
        *reinterpret_cast<const int32_t*>(self + 0x214u) == 0 &&
        !IsPlanetClassDynamicToken(*reinterpret_cast<const uint32_t*>(self + 0xE8u))) {
        const uint32_t pid = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
        const uint8_t* planet_obj = ResolvePool(g_planet_pool_slot, pid, 0x18u, g_null_planet_slot);
        if (!planet_obj) return 0u;
        // GetPlanet(0x0B00470) returns planet_obj + 0x20; 0x01B02A5B reads [iface + 0x128] == [planet_obj + 0x148]
        return (*reinterpret_cast<const void* const*>(planet_obj + 0x148u) ==
                *reinterpret_cast<const void* const*>(self + 0x220u)) ? 1u : 0u;
    }

    return g_orig_is_planet_class_trig(self, scope);
}

// CHasHyperlaneToTrigger::Evaluate: resolves self+0x220 once (avoiding vanilla's
// double 368B CEventScope build) and dispatches directly to GalacticObject or Country.
using FnHasHyperlaneToTrig = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* scope);
using FnHhtGetGalObj       = const uint8_t*(__fastcall*)(const uint8_t* scope);
using FnHhtCountryHasHl    = uint8_t(__fastcall*)(const uint8_t* country_hl_mgr,
                                                  const uint8_t* sys_src,
                                                  uint8_t mode,
                                                  uint8_t check_owner);
using FnHhtEventTargetFind = const uint8_t*(__fastcall*)(const uint8_t* obj, uint16_t et_id);

FnHasHyperlaneToTrig g_orig_has_hyperlane_to  = nullptr;
FnHhtGetGalObj       g_hht_get_gal_obj        = nullptr;
FnHhtCountryHasHl    g_hht_country_has_hl     = nullptr;
uintptr_t            g_hht_gal_pool_slot      = 0u;
uintptr_t            g_hht_null_gal_slot      = 0u;
uintptr_t            g_hht_country_pool_slot  = 0u;
uintptr_t            g_hht_null_country_slot  = 0u;
uint32_t             g_hht_link_off           = 0u;
uint32_t             g_hht_country_hl_off     = 0u;
uint32_t             g_hht_hl_cnt_off         = 0u;
uint32_t             g_hht_hl_ptr_off         = 0u;
uint32_t             g_hht_gal_owner_off      = 0u;

// Runtime scope-link token IDs auto-decoded from ResolveScopeLink (version-independent)
uint32_t g_hht_tok_this     = 0u;
uint32_t g_hht_tok_root     = 0u;
uint32_t g_hht_tok_prev     = 0u;
uint32_t g_hht_tok_from     = 0u;
uint32_t g_hht_tok_owner    = 0u;
uint32_t g_hht_tok_fromfrom = 0u;
uint32_t g_hht_tok_prev2    = 0u;
uint32_t g_hht_tok_prev3    = 0u;
uint32_t g_hht_tok_prev4    = 0u;

// Saved event_target lookup helpers auto-decoded from ResolveScopeLink
FnHhtEventTargetFind g_hht_fn_local_et_a  = nullptr;
FnHhtEventTargetFind g_hht_fn_local_et_b  = nullptr;
FnHhtEventTargetFind g_hht_fn_global_et_a = nullptr;
FnHhtEventTargetFind g_hht_fn_global_et_b = nullptr;
uintptr_t            g_hht_et_gs_slot     = 0u;
bool                 g_hht_et_ready       = false;

std::atomic<uintptr_t> g_hht_gal_vt_true{0u};
std::atomic<uintptr_t> g_hht_country_vt_true{0u};

static bool DecodeHasHyperlaneToHelpers(uintptr_t host_base, uintptr_t hht_fn_addr) noexcept {
    if (!host_base || !hht_fn_addr || hht_fn_addr <= host_base) return false;

    const uint32_t hht_rva = static_cast<uint32_t>(hht_fn_addr - host_base);
    uint32_t fn_b = 0u, fn_e = 0u;
    size_t read_sz = 0x260u;
    if (g_pdata_index.LookupRange(hht_rva, fn_b, fn_e) && fn_b == hht_rva && fn_e > fn_b) {
        const size_t exact_sz = static_cast<size_t>(fn_e - fn_b);
        if (exact_sz < 0x180u || exact_sz > 0x300u) return false;
        read_sz = exact_sz;
    }

    uint8_t buf[0x300]{};
    if (!perf_hook::SafeReadBytes(hht_fn_addr, buf, read_sz)) return false;

    auto read_u32 = [](const uint8_t* p) noexcept -> uint32_t {
        uint32_t v = 0u;
        std::memcpy(&v, p, 4u);
        return v;
    };
    auto read_i32 = [](const uint8_t* p) noexcept -> int32_t {
        int32_t v = 0;
        std::memcpy(&v, p, 4u);
        return v;
    };
    auto decode_rel32 = [&](uintptr_t instr_va, size_t disp_off, size_t instr_len, const uint8_t* p) noexcept -> uintptr_t {
        const int64_t tgt = static_cast<int64_t>(instr_va) + static_cast<int64_t>(instr_len) +
                            static_cast<int64_t>(read_i32(p + disp_off));
        return (tgt > static_cast<int64_t>(host_base)) ? static_cast<uintptr_t>(tgt) : 0u;
    };

    // 1. Decode self + link_off (add rcx, disp32), ResolveScopeLink call, and GetCountry call
    uint32_t  link_off       = 0u;
    uintptr_t resolve_fn_va  = 0u;
    uintptr_t get_country_va = 0u;
    for (size_t i = 0x10u; i + 0x20u <= read_sz && i < 0x60u; ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x81u && buf[i + 2u] == 0xC1u) {
            link_off = read_u32(buf + i + 3u);
            for (size_t j = i + 7u; j + 13u <= read_sz && j < i + 0x24u; ++j) {
                if (buf[j] == 0xE8u) {
                    resolve_fn_va = decode_rel32(hht_fn_addr + j, 1u, 5u, buf + j);
                    if (buf[j + 5u] == 0x48u && buf[j + 6u] == 0x8Bu &&
                        buf[j + 7u] == 0xC8u && buf[j + 8u] == 0xE8u) {
                        get_country_va = decode_rel32(hht_fn_addr + j + 8u, 1u, 5u, buf + j + 8u);
                    }
                    break;
                }
            }
            break;
        }
    }

    // 2. Decode gal_pool_slot, null_gal_slot, country_hl_off, and CountryHasHyperlaneFn
    uintptr_t gal_pool_slot     = 0u;
    uintptr_t null_gal_slot     = 0u;
    uint32_t  country_hl_off    = 0u;
    uintptr_t country_has_hl_va = 0u;
    for (size_t i = 0x80u; i + 18u <= read_sz && i < 0x180u; ++i) {
        if (!gal_pool_slot && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x15u) {
            const size_t lim = (i + 0x28u < read_sz) ? (i + 0x28u) : read_sz;
            for (size_t j = i + 7u; j + 5u <= lim; ++j) {
                if (buf[j] == 0x25u && buf[j + 1u] == 0xFFu && buf[j + 2u] == 0xFFu &&
                    buf[j + 3u] == 0xFFu && buf[j + 4u] == 0x00u) {
                    gal_pool_slot = decode_rel32(hht_fn_addr + i, 3u, 7u, buf + i);
                    break;
                }
            }
        }
        if (!null_gal_slot && i + 13u <= read_sz &&
            buf[i] == 0x44u && buf[i + 1u] == 0x39u && buf[i + 2u] == 0x42u && buf[i + 3u] == 0x08u &&
            buf[i + 4u] == 0x74u && buf[i + 5u] == 0x07u &&
            buf[i + 6u] == 0x48u && buf[i + 7u] == 0x8Bu && buf[i + 8u] == 0x15u) {
            null_gal_slot = decode_rel32(hht_fn_addr + i + 6u, 3u, 7u, buf + i + 6u);
        }
        if (!country_has_hl_va && i + 18u <= read_sz &&
            buf[i] == 0x41u && buf[i + 1u] == 0xB1u && buf[i + 2u] == 0x01u &&
            buf[i + 3u] == 0x48u && buf[i + 4u] == 0x8Du && buf[i + 5u] == 0x8Fu &&
            buf[i + 10u] == 0x41u && buf[i + 11u] == 0xB0u && buf[i + 12u] == 0x02u &&
            buf[i + 13u] == 0xE8u) {
            country_hl_off    = read_u32(buf + i + 6u);
            country_has_hl_va = decode_rel32(hht_fn_addr + i + 13u, 1u, 5u, buf + i + 13u);
        }
    }

    // 3. Decode GetGalacticObject, hyperlane count/ptr offsets, and verify 0x20 stride + +8 target id
    uintptr_t get_gal_obj_va = 0u;
    uint32_t  hl_cnt_off     = 0u;
    uint32_t  hl_ptr_off     = 0u;
    bool      hl_stride_ok   = false;
    for (size_t i = 0x180u; i + 40u <= read_sz; ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xCBu && buf[i + 3u] == 0xE8u &&
            buf[i + 8u] == 0x33u && buf[i + 9u] == 0xC9u &&
            buf[i + 10u] == 0x8Bu && buf[i + 11u] == 0x90u &&
            buf[i + 16u] == 0x85u && buf[i + 17u] == 0xD2u && buf[i + 18u] == 0x7Eu &&
            buf[i + 20u] == 0x4Cu && buf[i + 21u] == 0x8Bu && buf[i + 22u] == 0x80u &&
            buf[i + 27u] == 0x44u && buf[i + 28u] == 0x8Bu && buf[i + 29u] == 0x4Fu && buf[i + 30u] == 0x08u) {
            get_gal_obj_va = decode_rel32(hht_fn_addr + i + 3u, 1u, 5u, buf + i + 3u);
            hl_cnt_off     = read_u32(buf + i + 12u);
            hl_ptr_off     = read_u32(buf + i + 23u);
            const size_t lim = (i + 56u < read_sz) ? (i + 56u) : read_sz;
            for (size_t j = i + 31u; j + 9u <= lim; ++j) {
                if (buf[j] == 0x48u && buf[j + 1u] == 0xC1u && buf[j + 2u] == 0xE0u && buf[j + 3u] == 0x05u &&
                    buf[j + 4u] == 0x46u && buf[j + 5u] == 0x39u && buf[j + 6u] == 0x4Cu &&
                    buf[j + 7u] == 0x00u && buf[j + 8u] == 0x08u) {
                    hl_stride_ok = true;
                    break;
                }
            }
            break;
        }
    }

    if (!link_off || !resolve_fn_va || !gal_pool_slot || !null_gal_slot ||
        !country_hl_off || !country_has_hl_va || !get_gal_obj_va ||
        !hl_cnt_off || !hl_ptr_off || !hl_stride_ok) {
        return false;
    }

    // 4. Decode country pool + null sentinel directly from GetCountry (fallback to global resolved slots)
    uintptr_t country_pool_slot = 0u;
    uintptr_t null_country_slot = 0u;
    if (get_country_va > host_base) {
        uint8_t gcb[0x76]{};
        if (perf_hook::SafeReadBytes(get_country_va, gcb, sizeof(gcb))) {
            for (size_t i = 0u; i + 12u <= sizeof(gcb); ++i) {
                if (!country_pool_slot && gcb[i] == 0x48u && gcb[i + 1u] == 0x8Bu && gcb[i + 2u] == 0x05u) {
                    const size_t lim = (i + 0x24u < sizeof(gcb)) ? (i + 0x24u) : sizeof(gcb);
                    for (size_t j = i + 7u; j + 6u <= lim; ++j) {
                        if (gcb[j] == 0x81u && gcb[j + 1u] == 0xE1u && gcb[j + 2u] == 0xFFu &&
                            gcb[j + 3u] == 0xFFu && gcb[j + 4u] == 0xFFu && gcb[j + 5u] == 0x00u) {
                            country_pool_slot = decode_rel32(get_country_va + i, 3u, 7u, gcb + i);
                            break;
                        }
                    }
                }
                if (!null_country_slot &&
                    gcb[i] == 0x39u && gcb[i + 1u] == 0x50u && gcb[i + 2u] == 0x20u &&
                    gcb[i + 3u] == 0x74u && gcb[i + 4u] == 0x07u &&
                    gcb[i + 5u] == 0x48u && gcb[i + 6u] == 0x8Bu && gcb[i + 7u] == 0x05u) {
                    null_country_slot = decode_rel32(get_country_va + i + 5u, 3u, 7u, gcb + i + 5u);
                }
            }
        }
    }
    if (!country_pool_slot) country_pool_slot = g_country_pool_slot;
    if (!null_country_slot) null_country_slot = g_null_country_slot;

    // 5. Decode CGalacticObject owner_id offset (0x1598) from CountryHasHyperlane prologue
    uint32_t gal_owner_off = 0u;
    {
        uint8_t chb[0x40]{};
        if (perf_hook::SafeReadBytes(country_has_hl_va, chb, sizeof(chb))) {
            for (size_t i = 0u; i + 7u <= sizeof(chb); ++i) {
                if (chb[i] == 0x44u && chb[i + 1u] == 0x8Bu && chb[i + 2u] == 0x92u) {
                    gal_owner_off = read_u32(chb + i + 3u);
                    break;
                }
            }
        }
    }

    // 6. Auto-decode runtime scope-link tokens + event_target helpers from ResolveScopeLink
    const uint32_t res_rva = static_cast<uint32_t>(resolve_fn_va - host_base);
    uint32_t rb = 0u, re = 0u;
    size_t res_sz = 0x5600u;
    if (g_pdata_index.LookupRange(res_rva, rb, re) && rb == res_rva && re > rb) {
        const size_t exact_sz = static_cast<size_t>(re - rb);
        if (exact_sz >= 0x1000u && exact_sz <= 0xC000u) res_sz = exact_sz;
    }
    uint8_t* const rbuf = new (std::nothrow) uint8_t[res_sz];
    if (!rbuf) return false;
    if (!perf_hook::SafeReadBytes(resolve_fn_va, rbuf, res_sz)) {
        delete[] rbuf;
        return false;
    }

    uint32_t tok_this = 0u, tok_root = 0u, tok_prev = 0u, tok_from = 0u, tok_owner = 0u;
    uint32_t tok_fromfrom = 0u, tok_prev2 = 0u, tok_prev3 = 0u, tok_prev4 = 0u;

    for (size_t i = 0x20u; i + 45u <= res_sz; ++i) {
        // Jump table 1: this, root, prev, from, owner
        if (!tok_this &&
            rbuf[i] == 0x81u && rbuf[i + 1u] == 0xE9u &&
            rbuf[i + 6u] == 0x83u && rbuf[i + 7u] == 0xF9u &&
            rbuf[i + 9u] == 0x0Fu && rbuf[i + 10u] == 0x87u &&
            rbuf[i + 15u] == 0x48u && rbuf[i + 16u] == 0x63u && rbuf[i + 17u] == 0xC1u &&
            rbuf[i + 18u] == 0x48u && rbuf[i + 19u] == 0x8Du && rbuf[i + 20u] == 0x15u &&
            rbuf[i + 25u] == 0x0Fu && rbuf[i + 26u] == 0xB6u && rbuf[i + 27u] == 0x84u && rbuf[i + 28u] == 0x02u &&
            rbuf[i + 33u] == 0x8Bu && rbuf[i + 34u] == 0x8Cu && rbuf[i + 35u] == 0x82u &&
            rbuf[i + 40u] == 0x48u && rbuf[i + 41u] == 0x03u && rbuf[i + 42u] == 0xCAu &&
            rbuf[i + 43u] == 0xFFu && rbuf[i + 44u] == 0xE1u) {
            const uint32_t base_tok = read_u32(rbuf + i + 2u);
            const uint32_t max_off  = static_cast<uint32_t>(rbuf[i + 8u]);
            const int64_t  lea_rva  = static_cast<int64_t>(res_rva) + static_cast<int64_t>(i) + 25 +
                                      static_cast<int64_t>(read_i32(rbuf + i + 21u));
            const uint32_t idx_rva  = read_u32(rbuf + i + 29u);
            const uint32_t tbl_rva  = read_u32(rbuf + i + 36u);
            if (lea_rva == 0 && max_off <= 0xFFu) {
                uint8_t idx_bytes[256]{};
                if (perf_hook::SafeReadBytes(host_base + idx_rva, idx_bytes, static_cast<size_t>(max_off) + 1u)) {
                    for (uint32_t k = 0u; k <= max_off; ++k) {
                        uint32_t tgt_rva = 0u;
                        const uintptr_t entry_va = host_base + tbl_rva + static_cast<size_t>(idx_bytes[k]) * 4u;
                        if (!perf_hook::SafeReadBytes(entry_va, &tgt_rva, 4u)) continue;
                        if (tgt_rva < res_rva || tgt_rva + 12u > res_rva + static_cast<uint32_t>(res_sz)) continue;
                        const uint8_t* tb = rbuf + (tgt_rva - res_rva);
                        if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0xD6u &&
                            tb[3] == 0x48u && tb[4] == 0x8Bu && tb[5] == 0xCEu && tb[6] == 0xE8u) {
                            tok_this = base_tok + k;
                        } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x56u && tb[3] == 0x30u &&
                                   tb[4] == 0x48u && tb[5] == 0x8Bu && tb[6] == 0xCEu && tb[7] == 0xE8u) {
                            tok_root = base_tok + k;
                        } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x56u && tb[3] == 0x40u &&
                                   tb[4] == 0x4Cu && tb[5] == 0x3Bu && tb[6] == 0xF2u) {
                            tok_prev = base_tok + k;
                        } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x56u && tb[3] == 0x38u &&
                                   tb[4] == 0x4Cu && tb[5] == 0x3Bu && tb[6] == 0xF2u) {
                            tok_from = base_tok + k;
                        } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x46u && tb[3] == 0x08u &&
                                   tb[4] == 0x48u && tb[5] == 0x3Du && tb[6] == 0x00u && tb[7] == 0x00u &&
                                   tb[8] == 0x10u && tb[9] == 0x00u) {
                            tok_owner = base_tok + k;
                        }
                    }
                }
            }
        }
        // Chained sub-chain: fromfrom, prevprev, prevprevprev, prevprevprevprev
        if (!tok_fromfrom &&
            rbuf[i] == 0x81u && rbuf[i + 1u] == 0xE9u &&
            rbuf[i + 6u] == 0x74u &&
            rbuf[i + 8u] == 0x83u && rbuf[i + 9u] == 0xE9u && rbuf[i + 10u] == 0x01u && rbuf[i + 11u] == 0x74u &&
            rbuf[i + 13u] == 0x83u && rbuf[i + 14u] == 0xE9u && rbuf[i + 15u] == 0x01u && rbuf[i + 16u] == 0x74u &&
            rbuf[i + 18u] == 0x83u && rbuf[i + 19u] == 0xF9u && rbuf[i + 20u] == 0x01u &&
            rbuf[i + 21u] == 0x0Fu && rbuf[i + 22u] == 0x85u &&
            rbuf[i + 27u] == 0x49u && rbuf[i + 28u] == 0x8Bu && rbuf[i + 29u] == 0x46u && rbuf[i + 30u] == 0x40u &&
            rbuf[i + 31u] == 0x48u && rbuf[i + 32u] == 0x8Bu && rbuf[i + 33u] == 0x48u && rbuf[i + 34u] == 0x40u &&
            rbuf[i + 35u] == 0x48u && rbuf[i + 36u] == 0x8Bu && rbuf[i + 37u] == 0x41u && rbuf[i + 38u] == 0x40u &&
            rbuf[i + 39u] == 0x48u && rbuf[i + 40u] == 0x8Bu && rbuf[i + 41u] == 0x50u && rbuf[i + 42u] == 0x40u) {
            const uint32_t b2 = read_u32(rbuf + i + 2u);
            tok_fromfrom = b2;
            tok_prev2    = b2 + 1u;
            tok_prev3    = b2 + 2u;
            tok_prev4    = b2 + 3u;
        }
    }

    if (!tok_this || !tok_root || !tok_prev || !tok_from || !tok_owner) {
        delete[] rbuf;
        return false;
    }

    // 7. Optional: auto-decode static saved event_target lookup helpers from ResolveScopeLink
    uintptr_t et_loc_a = 0u, et_loc_b = 0u, et_glb_a = 0u, et_glb_b = 0u, et_gs_slot = 0u;
    for (size_t i = 0x20u; i + 0x90u <= res_sz; ++i) {
        if (rbuf[i] == 0x41u && rbuf[i + 1u] == 0x0Fu && rbuf[i + 2u] == 0xB7u && rbuf[i + 3u] == 0x95u &&
            rbuf[i + 4u] == 0x90u && rbuf[i + 5u] == 0x01u && rbuf[i + 6u] == 0x00u && rbuf[i + 7u] == 0x00u) {
            uintptr_t loc[2]{};
            uintptr_t glb_gs[2]{};
            uintptr_t glb_fn[2]{};
            size_t loc_n = 0u, glb_n = 0u;
            for (size_t j = 8u; j + 12u <= 0x90u; ++j) {
                const uint8_t* p = rbuf + i + j;
                if (loc_n < 2u && p[0] == 0x49u && p[1] == 0x8Bu && p[2] == 0xCEu && p[3] == 0xE8u) {
                    loc[loc_n++] = decode_rel32(resolve_fn_va + i + j + 3u, 1u, 5u, p + 3u);
                } else if (glb_n < 2u && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x0Du && p[7] == 0xE8u) {
                    glb_gs[glb_n] = decode_rel32(resolve_fn_va + i + j, 3u, 7u, p);
                    glb_fn[glb_n] = decode_rel32(resolve_fn_va + i + j + 7u, 1u, 5u, p + 7u);
                    ++glb_n;
                }
            }
            if (loc_n == 2u && glb_n == 2u && loc[0] && loc[1] &&
                glb_gs[0] && glb_gs[0] == glb_gs[1] && glb_fn[0] && glb_fn[1]) {
                et_loc_a   = loc[0];
                et_loc_b   = loc[1];
                et_gs_slot = glb_gs[0];
                et_glb_a   = glb_fn[0];
                et_glb_b   = glb_fn[1];
                break;
            }
        }
    }
    delete[] rbuf;

    g_hht_link_off          = link_off;
    g_hht_gal_pool_slot     = gal_pool_slot;
    g_hht_null_gal_slot     = null_gal_slot;
    g_hht_country_pool_slot = country_pool_slot;
    g_hht_null_country_slot = null_country_slot;
    g_hht_country_hl_off    = country_hl_off;
    g_hht_country_has_hl    = reinterpret_cast<FnHhtCountryHasHl>(country_has_hl_va);
    g_hht_get_gal_obj       = reinterpret_cast<FnHhtGetGalObj>(get_gal_obj_va);
    g_hht_hl_cnt_off        = hl_cnt_off;
    g_hht_hl_ptr_off        = hl_ptr_off;
    g_hht_gal_owner_off     = gal_owner_off;

    g_hht_tok_this     = tok_this;
    g_hht_tok_root     = tok_root;
    g_hht_tok_prev     = tok_prev;
    g_hht_tok_from     = tok_from;
    g_hht_tok_owner    = tok_owner;
    g_hht_tok_fromfrom = tok_fromfrom;
    g_hht_tok_prev2    = tok_prev2;
    g_hht_tok_prev3    = tok_prev3;
    g_hht_tok_prev4    = tok_prev4;

    if (et_loc_a && et_loc_b && et_gs_slot && et_glb_a && et_glb_b) {
        g_hht_fn_local_et_a  = reinterpret_cast<FnHhtEventTargetFind>(et_loc_a);
        g_hht_fn_local_et_b  = reinterpret_cast<FnHhtEventTargetFind>(et_loc_b);
        g_hht_fn_global_et_a = reinterpret_cast<FnHhtEventTargetFind>(et_glb_a);
        g_hht_fn_global_et_b = reinterpret_cast<FnHhtEventTargetFind>(et_glb_b);
        g_hht_et_gs_slot     = et_gs_slot;
        g_hht_et_ready       = true;
    }

    return true;
}

static inline bool TryResolveHhtScopeLink(const uint8_t* link,
                                          const uint8_t* scope,
                                          uint64_t& out_stype,
                                          uint32_t& out_id,
                                          const uint8_t*& out_dptr,
                                          const uint8_t* et_scope = nullptr) noexcept {
    if (!link || !scope) return false;

    const uint8_t* const orig_root = *reinterpret_cast<const uint8_t* const*>(scope + 0x30u);
    const uint8_t* cur_scope = scope;
    uint64_t       cur_type  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    uint32_t       cur_id    = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
    const uint8_t* cur_dptr  = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);

    const uint8_t* cur_link = link;
    while (cur_link) {
        const uint32_t tok = *reinterpret_cast<const uint32_t*>(cur_link + 0x68u);

        if (tok == g_hht_tok_this) {
        } else if (tok == g_hht_tok_root) {
            if (!orig_root) return false;
            cur_scope = orig_root;
            cur_type  = *reinterpret_cast<const uint64_t*>(orig_root + 0x08u);
            cur_id    = *reinterpret_cast<const uint32_t*>(orig_root + 0x10u);
            cur_dptr  = *reinterpret_cast<const uint8_t* const*>(orig_root + 0x1Cu);
        } else if (tok == g_hht_tok_from) {
            if (!cur_scope) return false;
            const uint8_t* frm = *reinterpret_cast<const uint8_t* const*>(cur_scope + 0x38u);
            if (!frm) return false;
            if (frm == cur_scope) {
                if (cur_link != link) return false;
                cur_scope = nullptr;
                cur_type  = 0ull;
                cur_id    = 0u;
                cur_dptr  = nullptr;
            } else {
                cur_scope = frm;
                cur_type  = *reinterpret_cast<const uint64_t*>(frm + 0x08u);
                cur_id    = *reinterpret_cast<const uint32_t*>(frm + 0x10u);
                cur_dptr  = *reinterpret_cast<const uint8_t* const*>(frm + 0x1Cu);
            }
        } else if (tok == g_hht_tok_prev ||
                   (g_hht_tok_prev2 != 0u &&
                    (tok == g_hht_tok_prev2 || tok == g_hht_tok_prev3 || tok == g_hht_tok_prev4))) {
            if (cur_link != link || !cur_scope) return false;
            const int hops = (tok == g_hht_tok_prev)
                             ? 1
                             : static_cast<int>(tok - g_hht_tok_prev2) + 2;
            const uint8_t* tgt = cur_scope;
            for (int h = 0; h < hops; ++h) {
                tgt = *reinterpret_cast<const uint8_t* const*>(tgt + 0x40u);
                if (!tgt) return false;
            }
            cur_scope = nullptr;
            if (tgt == scope) {
                cur_type = 0ull;
                cur_id   = 0u;
                cur_dptr = nullptr;
            } else {
                cur_type = *reinterpret_cast<const uint64_t*>(tgt + 0x08u);
                cur_id   = *reinterpret_cast<const uint32_t*>(tgt + 0x10u);
                cur_dptr = *reinterpret_cast<const uint8_t* const*>(tgt + 0x1Cu);
            }
        } else if (g_hht_tok_fromfrom != 0u && tok == g_hht_tok_fromfrom) {
            if (!cur_scope) return false;
            const uint8_t* f1 = *reinterpret_cast<const uint8_t* const*>(cur_scope + 0x38u);
            if (!f1) return false;
            if (*reinterpret_cast<const uint64_t*>(f1 + 0x08u) == 0ull) {
                cur_scope = nullptr;
                cur_type  = 0ull;
                cur_id    = 0u;
                cur_dptr  = nullptr;
            } else {
                const uint8_t* f2 = *reinterpret_cast<const uint8_t* const*>(f1 + 0x38u);
                if (!f2) return false;
                if (*reinterpret_cast<const uint64_t*>(f2 + 0x08u) == 0ull) {
                    cur_scope = nullptr;
                    cur_type  = 0ull;
                    cur_id    = 0u;
                    cur_dptr  = nullptr;
                } else {
                    cur_scope = f2;
                    cur_type  = *reinterpret_cast<const uint64_t*>(f2 + 0x08u);
                    cur_id    = *reinterpret_cast<const uint32_t*>(f2 + 0x10u);
                    cur_dptr  = *reinterpret_cast<const uint8_t* const*>(f2 + 0x1Cu);
                }
            }
        } else if (tok == g_hht_tok_owner) {
            uint32_t owner_id = 0xFFFFFFFFu;
            bool resolved = false;
            if (cur_type == 0x80ull && g_hht_gal_owner_off != 0u) {
                const uint8_t* sys = cur_dptr
                                     ? cur_dptr
                                     : ResolvePool(g_hht_gal_pool_slot, cur_id, 0x08u, g_hht_null_gal_slot);
                if (!sys) return false;
                owner_id = *reinterpret_cast<const uint32_t*>(sys + g_hht_gal_owner_off);
                resolved = true;
            } else if (cur_type == 0x04ull && g_hht_country_pool_slot && g_hht_null_country_slot) {
                const uint8_t* c = cur_dptr
                                   ? cur_dptr
                                   : ResolvePool(g_hht_country_pool_slot, cur_id, 0x20u, g_hht_null_country_slot);
                if (!c) return false;
                owner_id = *reinterpret_cast<const uint32_t*>(c + 0x20u);
                resolved = true;
            } else if (cur_type == 0x40ull && g_fleet_pool_slot && g_null_fleet_slot) {
                const uint8_t* fl = cur_dptr
                                    ? cur_dptr
                                    : ResolvePool(g_fleet_pool_slot, cur_id, 0x30u, g_null_fleet_slot);
                if (!fl) return false;
                owner_id = *reinterpret_cast<const uint32_t*>(fl + 0x44Cu);
                resolved = true;
            } else if (cur_type == 0x02ull && g_planet_pool_slot && g_null_planet_slot) {
                const uint8_t* pl = cur_dptr
                                    ? cur_dptr
                                    : ResolvePool(g_planet_pool_slot, cur_id, 0x18u, g_null_planet_slot);
                if (!pl) return false;
                const uint8_t* iface = pl + 0x20u;
                const uintptr_t ivt  = *reinterpret_cast<const uintptr_t*>(iface);
                using FnGetOwnerId   = uint32_t*(__fastcall*)(const void*, uint32_t*);
                uint32_t tmp_id      = 0xFFFFFFFFu;
                const uint32_t* oidp = reinterpret_cast<FnGetOwnerId>(*reinterpret_cast<const uintptr_t*>(ivt + 0x58u))(iface, &tmp_id);
                owner_id = oidp ? *oidp : 0xFFFFFFFFu;
                resolved = true;
            } else if (cur_type == 0x4000ull && cur_dptr != nullptr) {
                owner_id = *reinterpret_cast<const uint32_t*>(cur_dptr + 0x28u);
                resolved = true;
            }
            if (!resolved) return false;
            cur_scope = nullptr;
            cur_type  = 4ull;
            cur_id    = owner_id;
            cur_dptr  = nullptr;
        } else if (g_hht_et_ready && cur_link == link &&
                   (tok < 0x6Bu || tok == 0xFFFFFFFFu) &&
                   cur_link[0x198u] != 0u &&
                   *reinterpret_cast<const uint64_t*>(cur_link + 0x20u) == 0ull) {
            // Static saved event_target:<name> (exact mirror of ResolveScopeLink default branch)
            const uint8_t* const et_src = et_scope ? et_scope : scope;
            const uint16_t et_id = *reinterpret_cast<const uint16_t*>(cur_link + 0x190u);
            const uint8_t* et    = g_hht_fn_local_et_a(et_src, et_id);
            if (!et) return false;
            if (!CallVtableBool(et, 0x38u)) {
                et = g_hht_fn_local_et_b(et_src, et_id);
                if (!et) return false;
                if (!CallVtableBool(et, 0x38u)) {
                    const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(g_hht_et_gs_slot);
                    if (!gs) return false;
                    et = g_hht_fn_global_et_a(gs, et_id);
                    if (!et) return false;
                    if (!CallVtableBool(et, 0x38u)) {
                        et = g_hht_fn_global_et_b(gs, et_id);
                        if (!et || !CallVtableBool(et, 0x38u)) return false;
                    }
                }
            }
            cur_scope = nullptr;
            cur_type  = *reinterpret_cast<const uint64_t*>(et + 0x08u);
            cur_id    = *reinterpret_cast<const uint32_t*>(et + 0x10u);
            cur_dptr  = nullptr;
        } else {
            return false;
        }

        cur_link = *reinterpret_cast<const uint8_t* const*>(cur_link + 0x188u);
    }

    out_stype = cur_type;
    out_id    = cur_id;
    out_dptr  = cur_dptr;
    return true;
}

uint8_t __fastcall DetourHasHyperlaneToTrig(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope) return g_orig_has_hyperlane_to(self, scope);

    uint64_t       resolved_stype = 0ull;
    uint32_t       resolved_id    = 0u;
    const uint8_t* resolved_dptr  = nullptr;
    if (!TryResolveHhtScopeLink(self + g_hht_link_off, scope, resolved_stype, resolved_id, resolved_dptr)) {
        return g_orig_has_hyperlane_to(self, scope);
    }

    if (resolved_stype == 0x80ull) {
        const uint8_t* sys_tgt = resolved_dptr
                                 ? resolved_dptr
                                 : ResolvePoolHitOnly(g_hht_gal_pool_slot, resolved_id, 0x08u);
        if (!sys_tgt) {
            return g_orig_has_hyperlane_to(self, scope);
        }

        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(sys_tgt);
        if (vt != g_hht_gal_vt_true.load(std::memory_order_relaxed)) {
            const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + 0x08u);
            if (g_addr_icf_ret_true != 0u && vfn == g_addr_icf_ret_true) {
                g_hht_gal_vt_true.store(vt, std::memory_order_relaxed);
            } else {
                using FnBoolV = uint8_t(__fastcall*)(const void*);
                if (reinterpret_cast<FnBoolV>(vfn)(sys_tgt) == 0u) {
                    return g_orig_has_hyperlane_to(self, scope);
                }
            }
        }

        const uint8_t* sys_src = nullptr;
        const uint64_t src_stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
        const uint8_t* src_dptr  = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
        if (src_stype == 0x80ull) {
            sys_src = src_dptr
                      ? src_dptr
                      : ResolvePool(g_hht_gal_pool_slot,
                                    *reinterpret_cast<const uint32_t*>(scope + 0x10u),
                                    0x08u,
                                    g_hht_null_gal_slot);
        } else {
            sys_src = g_hht_get_gal_obj(scope);
        }
        if (!sys_src) return 0u;

        const int32_t cnt = *reinterpret_cast<const int32_t*>(sys_src + g_hht_hl_cnt_off);
        if (cnt <= 0) return 0u;
        const uint8_t* const ptr = *reinterpret_cast<const uint8_t* const*>(sys_src + g_hht_hl_ptr_off);
        if (!ptr) return 0u;
        const uint32_t target_id = *reinterpret_cast<const uint32_t*>(sys_tgt + 0x08u);
        for (int32_t i = 0; i < cnt; ++i) {
            if (*reinterpret_cast<const uint32_t*>(ptr + static_cast<size_t>(i) * 0x20u + 0x08u) == target_id) {
                return 1u;
            }
        }
        return 0u;
    }

    if (resolved_stype == 0x04ull && g_hht_country_pool_slot != 0u) {
        const uint8_t* country = resolved_dptr
                                 ? resolved_dptr
                                 : ResolvePoolHitOnly(g_hht_country_pool_slot, resolved_id, 0x20u);
        if (!country) {
            return g_orig_has_hyperlane_to(self, scope);
        }

        const uint8_t* ciface = country + 0x18u;
        const uintptr_t cvt   = *reinterpret_cast<const uintptr_t*>(ciface);
        if (cvt != g_hht_country_vt_true.load(std::memory_order_relaxed)) {
            const uintptr_t cvfn = *reinterpret_cast<const uintptr_t*>(cvt + 0x08u);
            if (g_addr_icf_ret_true != 0u && cvfn == g_addr_icf_ret_true) {
                g_hht_country_vt_true.store(cvt, std::memory_order_relaxed);
            } else {
                using FnBoolV = uint8_t(__fastcall*)(const void*);
                if (reinterpret_cast<FnBoolV>(cvfn)(ciface) == 0u) {
                    return g_orig_has_hyperlane_to(self, scope);
                }
            }
        }

        const uint64_t src_stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
        const uint8_t* sys_src   = nullptr;
        if (src_stype == 0x80ull) {
            const uint8_t* src_dptr = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
            sys_src = src_dptr
                      ? src_dptr
                      : ResolvePool(g_hht_gal_pool_slot,
                                    *reinterpret_cast<const uint32_t*>(scope + 0x10u),
                                    0x08u,
                                    g_hht_null_gal_slot);
        } else {
            sys_src = g_hht_null_gal_slot
                      ? *reinterpret_cast<const uint8_t* const*>(g_hht_null_gal_slot)
                      : nullptr;
        }
        if (!sys_src) return g_orig_has_hyperlane_to(self, scope);
        return (g_hht_country_has_hl(country + g_hht_country_hl_off, sys_src, 2u, 1u) != 0u) ? 1u : 0u;
    }

    return g_orig_has_hyperlane_to(self, scope);
}

// CAnySystemTrigger::Evaluate & FilterSystemCandidates: O(deg) hyperlane pruning.
using FnCollectValidSys   = int32_t(__fastcall*)(uint32_t* out_buf);
using FnAnySystemTrig     = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* parent_scope);
using FnFilterSystemCands = void(__fastcall*)(const uint8_t* effect_obj,
                                              uint8_t* scope,
                                              int32_t* out_count,
                                              uint32_t* out_buf);
using FnEventScopeAssign  = void(__fastcall*)(void* dst, const void* src);

uintptr_t           g_addr_has_hyperlane_to_trig = 0u;
FnCollectValidSys   g_fn_collect_valid_sys       = nullptr;
FnAnySystemTrig     g_orig_any_system_trig       = nullptr;
FnFilterSystemCands g_orig_filter_sys_cands      = nullptr;
FnEventScopeAssign  g_fn_scope_assign            = nullptr;

uint32_t  g_sys_valid_flag_off = 0u; // CGalacticObject active-in-galaxy byte (+0x15A4)
uint32_t  g_sys_gs_cnt_off     = 0u; // CGameState galactic-object array count (+0x38C)
uintptr_t g_sys_gs_slot        = 0u; // g_pGameState pointer slot
uint32_t  g_filter_limit_off   = 0u; // Embedded limit CAndTrigger offset (+0xC0)

std::atomic<uintptr_t> g_any_sys_and_vt{0u};
std::atomic<uintptr_t> g_filter_limit_and_vt{0u};

static bool DecodeSystemLoopHelpers(uintptr_t host_base,
                                    uintptr_t collect_fn_va,
                                    uintptr_t any_sys_fn_va,
                                    uintptr_t filter_fn_va,
                                    uintptr_t scope_assign_fallback_va) noexcept {
    if (!host_base || !collect_fn_va || collect_fn_va <= host_base) return false;

    auto read_u32 = [](const uint8_t* p) noexcept -> uint32_t {
        uint32_t v = 0u;
        std::memcpy(&v, p, 4u);
        return v;
    };
    auto read_i32 = [](const uint8_t* p) noexcept -> int32_t {
        int32_t v = 0;
        std::memcpy(&v, p, 4u);
        return v;
    };
    auto decode_rel32 = [&](uintptr_t instr_va, size_t disp_off, size_t instr_len, const uint8_t* p) noexcept -> uintptr_t {
        const int64_t tgt = static_cast<int64_t>(instr_va) + static_cast<int64_t>(instr_len) +
                            static_cast<int64_t>(read_i32(p + disp_off));
        return (tgt > static_cast<int64_t>(host_base)) ? static_cast<uintptr_t>(tgt) : 0u;
    };

    // 1. Decode g_sys_gs_slot, g_sys_gs_cnt_off (+0x38C), g_sys_valid_flag_off (+0x15A4)
    // directly from CollectAllValidGalacticObjectIds.
    uint8_t cbuf[0xC0]{};
    if (!perf_hook::SafeReadBytes(collect_fn_va, cbuf, sizeof(cbuf))) return false;

    uintptr_t gs_slot        = 0u;
    uint32_t  gs_cnt_off     = 0u;
    uint32_t  valid_flag_off = 0u;
    for (size_t i = 0u; i + 8u <= sizeof(cbuf); ++i) {
        if (!gs_slot && cbuf[i] == 0x48u && cbuf[i + 1u] == 0x8Bu && cbuf[i + 2u] == 0x05u) {
            gs_slot = decode_rel32(collect_fn_va + i, 3u, 7u, cbuf + i);
        }
        if (!gs_cnt_off && cbuf[i] == 0x48u && cbuf[i + 1u] == 0x63u && cbuf[i + 2u] == 0x80u) {
            gs_cnt_off = read_u32(cbuf + i + 3u);
        }
        if (!valid_flag_off && cbuf[i] == 0x80u && cbuf[i + 1u] == 0xB8u && cbuf[i + 6u] == 0x00u) {
            valid_flag_off = read_u32(cbuf + i + 2u);
        }
    }
    if (!gs_slot) gs_slot = g_gamestate_slot;
    if (!gs_slot || !gs_cnt_off || !valid_flag_off) return false;

    // 2. Decode CEventScope::operator= (inherit-saved-targets/vars helper) from CAnySystemTrigger::Evaluate
    uintptr_t assign_va = 0u;
    if (any_sys_fn_va > host_base) {
        uint8_t abuf[0x180]{};
        if (perf_hook::SafeReadBytes(any_sys_fn_va, abuf, sizeof(abuf))) {
            for (size_t i = 0x80u; i + 13u <= sizeof(abuf); ++i) {
                if (abuf[i] == 0x49u && abuf[i + 1u] == 0x8Bu && abuf[i + 2u] == 0xD7u &&
                    abuf[i + 3u] == 0x48u && abuf[i + 4u] == 0x8Du && abuf[i + 5u] == 0x4Cu &&
                    abuf[i + 6u] == 0x24u && abuf[i + 7u] == 0x20u && abuf[i + 8u] == 0xE8u) {
                    assign_va = decode_rel32(any_sys_fn_va + i + 8u, 1u, 5u, abuf + i + 8u);
                    break;
                }
            }
        }
    }
    if (!assign_va) assign_va = scope_assign_fallback_va;

    // 3. Decode embedded limit trigger offset (+0xC0) from FilterSystemCandidates
    // (Note: MSVC shrink-wrapped PDATA splits the function; read fixed 0xF0 bytes directly.)
    uint32_t limit_off = 0u;
    if (filter_fn_va > host_base) {
        uint8_t fbuf[0xF0]{};
        if (perf_hook::SafeReadBytes(filter_fn_va, fbuf, sizeof(fbuf))) {
            for (size_t i = 0x40u; i + 16u <= sizeof(fbuf); ++i) {
                if (fbuf[i] == 0x49u && fbuf[i + 1u] == 0x8Du && fbuf[i + 2u] == 0x8Fu &&
                    fbuf[i + 7u] == 0x48u && fbuf[i + 8u] == 0x8Bu && fbuf[i + 9u] == 0xD7u &&
                    fbuf[i + 10u] == 0x48u && fbuf[i + 11u] == 0x8Bu && fbuf[i + 12u] == 0x01u &&
                    fbuf[i + 13u] == 0xFFu && fbuf[i + 14u] == 0x50u && fbuf[i + 15u] == 0x10u) {
                    limit_off = read_u32(fbuf + i + 3u);
                    break;
                }
            }
        }
    }

    g_sys_gs_slot        = gs_slot;
    g_sys_gs_cnt_off     = gs_cnt_off;
    g_sys_valid_flag_off = valid_flag_off;
    g_fn_scope_assign    = assign_va ? reinterpret_cast<FnEventScopeAssign>(assign_va) : nullptr;
    g_filter_limit_off   = limit_off;
    return true;
}

static __forceinline bool IsGalacticObjValidFast(const uint8_t* gal) noexcept {
    if (!gal) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(gal);
    if (vt == g_hht_gal_vt_true.load(std::memory_order_relaxed)) [[likely]] {
        return true;
    }
    const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + 0x08u);
    if (g_addr_icf_ret_true != 0u && vfn == g_addr_icf_ret_true) {
        g_hht_gal_vt_true.store(vt, std::memory_order_relaxed);
        return true;
    }
    using FnBoolV = uint8_t(__fastcall*)(const void*);
    return reinterpret_cast<FnBoolV>(vfn)(gal) != 0u;
}

static inline bool IsAnySysVtableCAnd(const uint8_t* self, uintptr_t& out_vtf8) noexcept {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(self);
    out_vtf8 = *reinterpret_cast<const uintptr_t*>(vt + 0xF8u);
    if (vt == g_any_sys_and_vt.load(std::memory_order_relaxed)) [[likely]] {
        return true;
    }
    if (!g_addr_and_trig_eval || !out_vtf8) return false;
    if (out_vtf8 == g_addr_and_trig_eval) {
        g_any_sys_and_vt.store(vt, std::memory_order_relaxed);
        return true;
    }
    uint8_t jb[5]{};
    if (perf_hook::SafeReadBytes(out_vtf8, jb, 5u) && jb[0] == 0xE9u) {
        int32_t disp = 0;
        std::memcpy(&disp, jb + 1u, 4u);
        const uintptr_t tgt = static_cast<uintptr_t>(static_cast<int64_t>(out_vtf8) + 5 + disp);
        if (tgt == g_addr_and_trig_eval) {
            g_any_sys_and_vt.store(vt, std::memory_order_relaxed);
            return true;
        }
    }
    return false;
}

static inline bool IsFilterLimitCAnd(const uint8_t* limit) noexcept {
    const uintptr_t lvt = *reinterpret_cast<const uintptr_t*>(limit);
    if (lvt == g_filter_limit_and_vt.load(std::memory_order_relaxed)) [[likely]] {
        return true;
    }
    if (!lvt || !g_addr_trig_eval_profiled || !g_addr_and_trig_eval) return false;
    if (*reinterpret_cast<const uintptr_t*>(lvt + 0x10u) == g_addr_trig_eval_profiled &&
        *reinterpret_cast<const uintptr_t*>(lvt + 0x18u) == g_addr_and_trig_eval) {
        g_filter_limit_and_vt.store(lvt, std::memory_order_relaxed);
        return true;
    }
    return false;
}

// Extracts loop-invariant `has_hyperlane_to = T` from a CAndTrigger; hyperlanes are
// bidirectional, and each neighbor is verified active (+0x15A4), IsValid, and symmetric.
static bool TryFindHyperlaneNeighborFilter(const uint8_t* and_trig,
                                           const uint8_t* inner_scope_template,
                                           const uint8_t* et_scope,
                                           uint32_t* out_cands,
                                           int32_t max_cands,
                                           int32_t& out_cand_cnt) noexcept {
    if (!and_trig || !inner_scope_template || !out_cands || max_cands <= 0 ||
        !g_addr_has_hyperlane_to_trig || !g_sys_valid_flag_off) {
        return false;
    }
    if (and_trig[0x08u] != 0u) return false;

    const int32_t cnt = *reinterpret_cast<const int32_t*>(and_trig + 0x8Cu);
    if (cnt <= 0 || cnt > 64) return false;
    const uint8_t* const* const ch = *reinterpret_cast<const uint8_t* const* const*>(and_trig + 0x80u);
    if (!ch) return false;

    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* const c = ch[i];
        if (!c || c[0x08u] != 0u) continue;

        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c);
        if (!cvt || *reinterpret_cast<const uintptr_t*>(cvt + 0x18u) != g_addr_has_hyperlane_to_trig) {
            continue;
        }

        const uint8_t* const link = c + g_hht_link_off;
        const uint32_t tok = *reinterpret_cast<const uint32_t*>(link + 0x68u);

        // First token must be strictly loop-invariant (never `this` or `owner` of the candidate system).
        if (tok == g_hht_tok_this || tok == g_hht_tok_owner) continue;
        const bool is_static_et = g_hht_et_ready &&
                                  (tok < 0x6Bu || tok == 0xFFFFFFFFu) &&
                                  link[0x198u] != 0u &&
                                  *reinterpret_cast<const uint64_t*>(link + 0x20u) == 0ull;
        const bool is_invariant = (tok == g_hht_tok_root) ||
                                  (tok == g_hht_tok_from) ||
                                  (g_hht_tok_fromfrom != 0u && tok == g_hht_tok_fromfrom) ||
                                  (tok == g_hht_tok_prev) ||
                                  (g_hht_tok_prev2 != 0u &&
                                   (tok == g_hht_tok_prev2 || tok == g_hht_tok_prev3 || tok == g_hht_tok_prev4)) ||
                                  is_static_et;
        if (!is_invariant) continue;

        uint64_t       tgt_stype = 0ull;
        uint32_t       tgt_id    = 0u;
        const uint8_t* tgt_dptr  = nullptr;
        if (!TryResolveHhtScopeLink(link, inner_scope_template, tgt_stype, tgt_id, tgt_dptr, et_scope)) {
            continue;
        }
        if (tgt_stype != 0x80ull) continue;

        const uint8_t* const sys_tgt = tgt_dptr
                                       ? tgt_dptr
                                       : ResolvePoolHitOnly(g_hht_gal_pool_slot, tgt_id, 0x08u);
        if (!sys_tgt || !IsGalacticObjValidFast(sys_tgt)) continue;

        const int32_t hl_cnt = *reinterpret_cast<const int32_t*>(sys_tgt + g_hht_hl_cnt_off);
        if (hl_cnt < 0 || hl_cnt > max_cands) continue;
        const uint8_t* const hl_ptr = (hl_cnt > 0)
                                      ? *reinterpret_cast<const uint8_t* const*>(sys_tgt + g_hht_hl_ptr_off)
                                      : nullptr;
        if (hl_cnt > 0 && !hl_ptr) continue;

        const uint32_t target_sys_id = *reinterpret_cast<const uint32_t*>(sys_tgt + 0x08u);
        int32_t out_n = 0;
        for (int32_t k = 0; k < hl_cnt; ++k) {
            const uint32_t nbr_id = *reinterpret_cast<const uint32_t*>(
                hl_ptr + static_cast<size_t>(k) * 0x20u + 0x08u);
            const uint8_t* const nbr = ResolvePoolHitOnly(g_hht_gal_pool_slot, nbr_id, 0x08u);
            if (!nbr || nbr[g_sys_valid_flag_off] == 0u || !IsGalacticObjValidFast(nbr)) continue;

            // Belt-and-suspenders reverse hyperlane check (nbr -> target_sys_id)
            const int32_t rev_cnt = *reinterpret_cast<const int32_t*>(nbr + g_hht_hl_cnt_off);
            if (rev_cnt <= 0) continue;
            const uint8_t* const rev_ptr = *reinterpret_cast<const uint8_t* const*>(nbr + g_hht_hl_ptr_off);
            if (!rev_ptr) continue;
            bool has_back = false;
            for (int32_t r = 0; r < rev_cnt; ++r) {
                if (*reinterpret_cast<const uint32_t*>(
                        rev_ptr + static_cast<size_t>(r) * 0x20u + 0x08u) == target_sys_id) {
                    has_back = true;
                    break;
                }
            }
            if (!has_back) continue;

            const uint32_t real_id = *reinterpret_cast<const uint32_t*>(nbr + 0x08u);
            bool dup = false;
            for (int32_t d = 0; d < out_n; ++d) {
                if (out_cands[d] == real_id) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                out_cands[out_n++] = real_id;
            }
        }

        out_cand_cnt = out_n;
        return true;
    }

    return false;
}

constexpr uint32_t kAnySysPoolDepth = 8u;
struct AnySysPoolTls {
    LightEventScope slots[kAnySysPoolDepth];
    uint32_t*       id_bufs[kAnySysPoolDepth]{};
    int32_t         id_caps[kAnySysPoolDepth]{};
    uint32_t        depth      = 0u;
    uint16_t        clean_mask = 0u;

    ~AnySysPoolTls() noexcept {
        for (uint32_t i = 0u; i < kAnySysPoolDepth; ++i) {
            delete[] id_bufs[i];
            id_bufs[i] = nullptr;
            id_caps[i] = 0;
        }
    }
};
thread_local AnySysPoolTls t_any_sys_pool{};

static inline void InitAnySysSimpleScopeHeader(uint8_t* cb, const uint8_t* parent_scope) noexcept {
    if (*reinterpret_cast<const uint64_t*>(parent_scope + 0x08u) == 0x8000000ull) {
        *reinterpret_cast<uint64_t*>(cb + 0x24u) = *reinterpret_cast<const uint64_t*>(parent_scope + 0x24u);
    } else {
        *reinterpret_cast<uint32_t*>(cb + 0x24u) = *reinterpret_cast<const uint32_t*>(parent_scope + 0x24u);
        *reinterpret_cast<uint32_t*>(cb + 0x28u) = 0u;
    }
    *reinterpret_cast<uint32_t*>(cb + 0x2Cu)    = 0u;
    *reinterpret_cast<const void**>(cb + 0x30u) = *reinterpret_cast<const void* const*>(parent_scope + 0x30u);
    *reinterpret_cast<const void**>(cb + 0x38u) = *reinterpret_cast<const void* const*>(parent_scope + 0x38u);
    *reinterpret_cast<const void**>(cb + 0x40u) = parent_scope;
    *reinterpret_cast<uint64_t*>(cb + 0x68u)    = *reinterpret_cast<const uint64_t*>(parent_scope + 0x68u);
    *reinterpret_cast<uint16_t*>(cb + 0x168u)   = *reinterpret_cast<const uint16_t*>(parent_scope + 0x168u);
}

static inline bool CleanAnySysScopeSlot(uint8_t* cb) noexcept {
    return CleanPoolScopeSlot(cb);
}

uint8_t __fastcall DetourAnySystemTrig(const uint8_t* self, const uint8_t* parent_scope) noexcept {
    if (!self || !parent_scope || !IsScriptProfilerOffFast()) [[unlikely]] {
        return g_orig_any_system_trig(self, parent_scope);
    }

    uintptr_t vtf8 = 0u;
    const bool is_cand = IsAnySysVtableCAnd(self, vtf8);
    if (!vtf8) [[unlikely]] {
        return g_orig_any_system_trig(self, parent_scope);
    }

    const bool use_fast_and = is_cand &&
                              self[0x08u] == 0u &&
                              *reinterpret_cast<const uint64_t*>(self + 0x30u) == 0ull;

    // Fast path 1: O(deg(T)) hyperlane neighbor pruning when self is a CAndTrigger containing
    // a loop-invariant `has_hyperlane_to = <system>`. Works for BOTH simple and event-target-bearing scopes!
    if (is_cand) {
        uint64_t proxy_q[9]{};
        uint8_t* const proxy_scope = reinterpret_cast<uint8_t*>(proxy_q);
        *reinterpret_cast<uint64_t*>(proxy_scope + 0x08u)    = 0x80ull;
        *reinterpret_cast<const void**>(proxy_scope + 0x30u) = *reinterpret_cast<const void* const*>(parent_scope + 0x30u);
        *reinterpret_cast<const void**>(proxy_scope + 0x38u) = *reinterpret_cast<const void* const*>(parent_scope + 0x38u);
        *reinterpret_cast<const void**>(proxy_scope + 0x40u) = parent_scope;

        uint32_t cands[64];
        int32_t  cand_cnt = 0;
        if (TryFindHyperlaneNeighborFilter(self, proxy_scope, parent_scope, cands, 64, cand_cnt)) {
            if (cand_cnt <= 0) return 0u;

            if (IsSimpleEventScopeFast(parent_scope)) {
                const uint32_t depth = t_any_sys_pool.depth;
                LightEventScope stack_sc;
                const bool use_tls = (depth < kAnySysPoolDepth);
                uint8_t* const cb = use_tls ? t_any_sys_pool.slots[depth].bytes() : stack_sc.bytes();
                const uint16_t mask_bit = use_tls ? static_cast<uint16_t>(1u << depth) : 0u;
                if (use_tls) {
                    if ((t_any_sys_pool.clean_mask & mask_bit) == 0u) [[unlikely]] {
                        InitCleanScopeTailCold(cb);
                        t_any_sys_pool.clean_mask |= mask_bit;
                    }
                    t_any_sys_pool.depth = depth + 1u;
                } else {
                    InitCleanScopeTailCold(cb);
                }

                InitAnySysSimpleScopeHeader(cb, parent_scope);

                uint8_t found = 0u;
                for (int32_t i = 0; i < cand_cnt; ++i) {
                    *reinterpret_cast<uint64_t*>(cb + 0x08u) = 0x80ull;
                    *reinterpret_cast<uint32_t*>(cb + 0x10u) = cands[i];
                    *reinterpret_cast<uint64_t*>(cb + 0x14u) = 0ull;
                    *reinterpret_cast<uint64_t*>(cb + 0x1Cu) = 0ull;
                    const uint8_t ok = use_fast_and
                                       ? stellaris_sim::FastEvalAndDirectKnownValid(self, cb)
                                       : reinterpret_cast<FnAnySystemTrig>(vtf8)(self, cb);
                    if (ok != 0u) {
                        found = 1u;
                        break;
                    }
                }

                if (!CleanAnySysScopeSlot(cb) && use_tls) {
                    t_any_sys_pool.clean_mask &= static_cast<uint16_t>(~mask_bit);
                }
                if (use_tls) t_any_sys_pool.depth = depth;
                return found;
            }

            // Non-simple parent (e.g. saved event_targets or local vars): construct ONE real CEventScope
            // via CEventScope::operator= and evaluate only the O(deg) hyperlane neighbors!
            if (g_fn_scope_assign && g_fn_event_scope_dtor) {
                LightEventScope full_sc;
                uint8_t* const cb = full_sc.bytes();
                std::memset(cb, 0, sizeof(LightEventScope));
                *reinterpret_cast<uintptr_t*>(cb + 0x00u) = g_addr_scope_vtbl_a;
                *reinterpret_cast<uint32_t*>(cb + 0x24u)  = 0xFFFFFFFFu;
                *reinterpret_cast<void**>(cb + 0x30u)     = cb;
                *reinterpret_cast<void**>(cb + 0x38u)     = cb;
                *reinterpret_cast<void**>(cb + 0x40u)     = cb;
                *reinterpret_cast<uint32_t*>(cb + 0x68u)  = 0xE5F10AFAu;
                *reinterpret_cast<uintptr_t*>(cb + 0x70u) = g_addr_scope_vtbl_b;
                *reinterpret_cast<void**>(cb + 0x78u)     = cb + 0x88u;
                *reinterpret_cast<int32_t*>(cb + 0x80u)   = 4;
                *reinterpret_cast<int32_t*>(cb + 0x84u)   = 0;

                g_fn_scope_assign(cb, parent_scope);
                *reinterpret_cast<const void**>(cb + 0x30u) = *reinterpret_cast<const void* const*>(parent_scope + 0x30u);
                *reinterpret_cast<const void**>(cb + 0x38u) = *reinterpret_cast<const void* const*>(parent_scope + 0x38u);
                *reinterpret_cast<const void**>(cb + 0x40u) = parent_scope;

                uint8_t found = 0u;
                for (int32_t i = 0; i < cand_cnt; ++i) {
                    *reinterpret_cast<uint64_t*>(cb + 0x08u) = 0x80ull;
                    *reinterpret_cast<uint32_t*>(cb + 0x10u) = cands[i];
                    *reinterpret_cast<uint64_t*>(cb + 0x14u) = 0ull;
                    *reinterpret_cast<uint64_t*>(cb + 0x1Cu) = 0ull;
                    const uint8_t ok = use_fast_and
                                       ? stellaris_sim::FastEvalAndDirectKnownValid(self, cb)
                                       : reinterpret_cast<FnAnySystemTrig>(vtf8)(self, cb);
                    if (ok != 0u) {
                        found = 1u;
                        break;
                    }
                }

                g_fn_event_scope_dtor(cb);
                return found;
            }
        }
    }

    // Simple parent scope: CollectAllValidGalacticObjectIds yields only IsValid systems.
    if (IsSimpleEventScopeFast(parent_scope) && g_fn_collect_valid_sys &&
        g_sys_gs_slot != 0u && g_sys_gs_cnt_off != 0u) {
        const uint32_t depth = t_any_sys_pool.depth;
        if (depth < kAnySysPoolDepth) {
            const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(g_sys_gs_slot);
            if (gs) {
                const int32_t max_sys = *reinterpret_cast<const int32_t*>(gs + g_sys_gs_cnt_off);
                if (max_sys <= 0) return 0u;

                uint32_t* id_buf = t_any_sys_pool.id_bufs[depth];
                if (t_any_sys_pool.id_caps[depth] < max_sys || !id_buf) {
                    const int32_t new_cap = (max_sys < 1024) ? 1024 : max_sys;
                    uint32_t* const fresh = new (std::nothrow) uint32_t[static_cast<size_t>(new_cap)];
                    if (!fresh) {
                        return g_orig_any_system_trig(self, parent_scope);
                    }
                    delete[] id_buf;
                    t_any_sys_pool.id_bufs[depth] = fresh;
                    t_any_sys_pool.id_caps[depth] = new_cap;
                    id_buf = fresh;
                }

                t_any_sys_pool.depth = depth + 1u;
                const int32_t n = g_fn_collect_valid_sys(id_buf);
                if (n <= 0) {
                    t_any_sys_pool.depth = depth;
                    return 0u;
                }

                uint8_t* const cb = t_any_sys_pool.slots[depth].bytes();
                const uint16_t mask_bit = static_cast<uint16_t>(1u << depth);
                if ((t_any_sys_pool.clean_mask & mask_bit) == 0u) [[unlikely]] {
                    InitCleanScopeTailCold(cb);
                    t_any_sys_pool.clean_mask |= mask_bit;
                }
                InitAnySysSimpleScopeHeader(cb, parent_scope);

                uint8_t found = 0u;
                for (int32_t i = 0; i < n; ++i) {
                    *reinterpret_cast<uint64_t*>(cb + 0x08u) = 0x80ull;
                    *reinterpret_cast<uint32_t*>(cb + 0x10u) = id_buf[i];
                    *reinterpret_cast<uint64_t*>(cb + 0x14u) = 0ull;
                    *reinterpret_cast<uint64_t*>(cb + 0x1Cu) = 0ull;
                    const uint8_t ok = use_fast_and
                                       ? stellaris_sim::FastEvalAndDirectKnownValid(self, cb)
                                       : reinterpret_cast<FnAnySystemTrig>(vtf8)(self, cb);
                    if (ok != 0u) {
                        found = 1u;
                        break;
                    }
                }

                if (!CleanAnySysScopeSlot(cb)) {
                    t_any_sys_pool.clean_mask &= static_cast<uint16_t>(~mask_bit);
                }
                t_any_sys_pool.depth = depth;
                return found;
            }
        }
    }

    return g_orig_any_system_trig(self, parent_scope);
}

void __fastcall DetourFilterSystemCandidates(const uint8_t* effect_obj,
                                             uint8_t* scope,
                                             int32_t* out_count,
                                             uint32_t* out_buf) noexcept {
    if (!effect_obj || !scope || !out_count || !out_buf || !IsScriptProfilerOffFast() ||
        !g_fn_collect_valid_sys || !g_filter_limit_off) [[unlikely]] {
        g_orig_filter_sys_cands(effect_obj, scope, out_count, out_buf);
        return;
    }

    const uint8_t* const limit = effect_obj + g_filter_limit_off;
    if (!IsFilterLimitCAnd(limit)) {
        g_orig_filter_sys_cands(effect_obj, scope, out_count, out_buf);
        return;
    }

    const bool scope_is_base = (*reinterpret_cast<const uintptr_t*>(scope) == g_addr_scope_vtbl_a);
    const bool use_fast_and  = (limit[0x08u] == 0u &&
                                *reinterpret_cast<const uint64_t*>(limit + 0x30u) == 0ull);

    // Fast path 1: O(deg(T)) hyperlane candidate pruning for every_system / random_system / ordered_system
    uint32_t cands[64];
    int32_t  cand_cnt = 0;
    if (TryFindHyperlaneNeighborFilter(limit, scope, scope, cands, 64, cand_cnt)) {
        const int32_t n = g_fn_collect_valid_sys(out_buf);
        if (n <= 0) {
            *out_count = n;
            return;
        }

        uint32_t pass_ids[64];
        int32_t  pass_cnt = 0;
        using FnTrigEvalProf = uint8_t(__fastcall*)(const uint8_t*, uint8_t*);
        const uintptr_t lvt = *reinterpret_cast<const uintptr_t*>(limit);
        const auto fn_eval_prof = reinterpret_cast<FnTrigEvalProf>(
            *reinterpret_cast<const uintptr_t*>(lvt + 0x10u));

        for (int32_t k = 0; k < cand_cnt; ++k) {
            const uint32_t cid = cands[k];
            *reinterpret_cast<uint64_t*>(scope + 0x08u) = 0x80ull;
            *reinterpret_cast<uint32_t*>(scope + 0x10u) = cid;
            *reinterpret_cast<uint64_t*>(scope + 0x14u) = 0ull;
            *reinterpret_cast<uint64_t*>(scope + 0x1Cu) = 0ull;

            if (!scope_is_base && !CallVtableBool(scope, 0x38u)) {
                continue;
            }
            const uint8_t ok = use_fast_and
                               ? stellaris_sim::FastEvalAndDirectKnownValid(limit, scope)
                               : fn_eval_prof(limit, scope);
            if (ok != 0u) {
                pass_ids[pass_cnt++] = cid;
            }
        }

        // Exact vanilla swap-and-pop compaction preserving bit-identical kept AND discarded order
        int32_t cnt = n;
        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t id = out_buf[i];
            bool keep = false;
            for (int32_t p = 0; p < pass_cnt; ++p) {
                if (pass_ids[p] == id) {
                    keep = true;
                    break;
                }
            }
            if (!keep) {
                out_buf[i] = out_buf[cnt - 1];
                out_buf[cnt - 1] = id;
                --cnt;
                --i;
            }
        }
        *out_count = cnt;
        return;
    }

    // Fast path 2: General FilterSystemCandidates on base CEventScope with simple CAndTrigger limit —
    // skip redundant CEventScope::IsValid (all collected system IDs are proven valid) + EvaluateProfiled.
    if (scope_is_base && use_fast_and) {
        const int32_t n = g_fn_collect_valid_sys(out_buf);
        if (n <= 0) {
            *out_count = n;
            return;
        }
        const int32_t limit_cnt = *reinterpret_cast<const int32_t*>(limit + 0x8Cu);
        if (limit_cnt <= 0) {
            *reinterpret_cast<uint64_t*>(scope + 0x08u) = 0x80ull;
            *reinterpret_cast<uint32_t*>(scope + 0x10u) = out_buf[n - 1];
            *reinterpret_cast<uint64_t*>(scope + 0x14u) = 0ull;
            *reinterpret_cast<uint64_t*>(scope + 0x1Cu) = 0ull;
            *out_count = n;
            return;
        }
        int32_t cnt = n;
        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t id = out_buf[i];
            *reinterpret_cast<uint64_t*>(scope + 0x08u) = 0x80ull;
            *reinterpret_cast<uint32_t*>(scope + 0x10u) = id;
            *reinterpret_cast<uint64_t*>(scope + 0x14u) = 0ull;
            *reinterpret_cast<uint64_t*>(scope + 0x1Cu) = 0ull;
            if (stellaris_sim::FastEvalAndDirectKnownValid(limit, scope) == 0u) {
                out_buf[i] = out_buf[cnt - 1];
                out_buf[cnt - 1] = id;
                --cnt;
                --i;
            }
        }
        *out_count = cnt;
        return;
    }

    g_orig_filter_sys_cands(effect_obj, scope, out_count, out_buf);
}

// 0x00F5D860 Ship Movement Worker + 0x00DB9930 CShip::UpdateMovementParallel
using FnShipMovWorker   = void(__fastcall*)(uint8_t* ctx);
using FnShipMovPar      = void(__fastcall*)(uint8_t* ship);
using FnTlsCtxGet       = uint8_t*(__fastcall*)(void* reg);
using FnFleetHandleRes  = uint8_t*(__fastcall*)(void* handle_ptr);
using FnFleetChkA       = uint8_t(__fastcall*)(uint8_t* fleet);
using FnFleetChkB       = uint8_t(__fastcall*)(uint8_t* fleet, uint32_t code, void* str_ptr);
using FnShipCombatMov   = void(__fastcall*)(uint8_t* ship, void* coord, void* angle, void* heading, void* speed, void* rot);
using FnShipNonCbtMov   = void(__fastcall*)(uint8_t* ship, void* coord, void* angle, void* heading, void* speed);
using FnFixedTrig       = int64_t*(__fastcall*)(const int64_t* angle, int64_t* out_val);
using FnVec2DivAssign   = void(__fastcall*)(int64_t* vec2, const int64_t* denom);

FnShipMovWorker  g_orig_ship_mov_worker  = nullptr;
FnShipMovPar     g_orig_ship_mov_par     = nullptr;
FnTlsCtxGet      g_fn_tls_ctx_get        = nullptr;
FnFleetHandleRes g_fn_fleet_handle_res   = nullptr;
FnFleetChkA      g_fn_fleet_chk_a        = nullptr;
FnFleetChkB      g_fn_fleet_chk_b        = nullptr;
FnShipCombatMov  g_fn_ship_combat_mov    = nullptr;
FnShipNonCbtMov  g_fn_ship_noncbt_mov    = nullptr;
FnFixedTrig      g_fn_fixed_cos          = nullptr;
FnFixedTrig      g_fn_fixed_sin          = nullptr;
FnVec2DivAssign  g_fn_vec2_div_assign    = nullptr;

uintptr_t g_tls_ctx_reg_va       = 0u;
uintptr_t g_ship_mov_delta_va    = 0u;
uintptr_t g_fleet_chk_b_str_va   = 0u;
uintptr_t g_instant_move_flag_va = 0u;

struct HeadingCacheSlot {
    int64_t angle;
    int64_t hx;
    int64_t hy;
    uint8_t valid;
};
thread_local HeadingCacheSlot t_heading_cache[4096u]{};

static inline void LookupExactHeading(int64_t angle, int64_t& out_hx, int64_t& out_hy) noexcept {
    const uint32_t h = static_cast<uint32_t>((static_cast<uint64_t>(angle) * 11400714819323198485ull) >> 52) & 4095u;
    HeadingCacheSlot& sl = t_heading_cache[h];
    if (sl.valid != 0u && sl.angle == angle) {
        out_hx = sl.hx;
        out_hy = sl.hy;
        return;
    }
    int64_t cy = 0, sx = 0;
    const int64_t cos_v = *g_fn_fixed_cos(&angle, &cy);
    const int64_t sin_v = *g_fn_fixed_sin(&angle, &sx);
    int64_t v[2] = { -sin_v, cos_v };
    if (v[0] != 0 || v[1] != 0) {
        const int64_t sq  = v[0] * v[0] + v[1] * v[1];
        const int64_t len = (sq > 1) ? stellaris_sim::FastIsqrt64Exact(sq) : sq;
        g_fn_vec2_div_assign(v, &len);
    }
    sl.angle = angle;
    sl.hx    = v[0];
    sl.hy    = v[1];
    sl.valid = 1u;
    out_hx   = v[0];
    out_hy   = v[1];
}

uint32_t g_ship_mov_order_tok = 0u;

static bool DecodeShipMovOrderToken(uintptr_t mov_par_fn_va,
                                    uintptr_t fleet_chk_b_va,
                                    uintptr_t fleet_chk_b_str_va,
                                    uint32_t& out_tok) noexcept {
    out_tok = 0u;
    if (!mov_par_fn_va || !fleet_chk_b_va) return false;
    uint8_t buf[0x240u]{};
    if (!perf_hook::SafeReadBytes(mov_par_fn_va, buf, sizeof(buf))) return false;

    for (size_t i = 0u; i + 5u <= sizeof(buf); ++i) {
        if (buf[i] != 0xE8u) continue;
        int32_t disp = 0;
        std::memcpy(&disp, buf + i + 1u, 4u);
        const uintptr_t tgt = mov_par_fn_va + i + 5u + static_cast<intptr_t>(disp);
        if (tgt != fleet_chk_b_va) continue;

        const size_t win_start = (i >= 48u) ? (i - 48u) : 0u;
        // Primary strict match: `48 8D 0D <rel32>` (lea rcx, [rip + fleet_chk_b_str]) followed by `BA <imm32>` (mov edx, imm32)
        if (fleet_chk_b_str_va != 0u) {
            for (size_t j = win_start; j + 12u <= i; ++j) {
                if (buf[j] == 0x48u && buf[j + 1u] == 0x8Du && buf[j + 2u] == 0x0Du && buf[j + 7u] == 0xBAu) {
                    int32_t sdisp = 0;
                    std::memcpy(&sdisp, buf + j + 3u, 4u);
                    if (mov_par_fn_va + j + 7u + static_cast<intptr_t>(sdisp) == fleet_chk_b_str_va) {
                        uint32_t imm = 0u;
                        std::memcpy(&imm, buf + j + 8u, 4u);
                        if (imm != 0u && imm < 0x100000u) {
                            out_tok = imm;
                            return true;
                        }
                    }
                }
            }
        }
        // Secondary fallback within the 48B pre-call window: `BA <imm32>` followed by valid instruction prefix
        for (size_t j = i; j >= win_start + 5u; --j) {
            const size_t pos = j - 5u;
            if (buf[pos] != 0xBAu) continue;
            const uint8_t nxt = buf[pos + 5u];
            if (nxt != 0x48u && nxt != 0x4Cu && nxt != 0xE8u && nxt != 0x89u) continue;
            uint32_t imm = 0u;
            std::memcpy(&imm, buf + pos + 1u, 4u);
            if (imm != 0u && imm < 0x100000u) {
                out_tok = imm;
                return true;
            }
        }
    }
    return false;
}

void __fastcall DetourShipMovPar(uint8_t* ship) noexcept {
    if (!ship) return;
    // 1. CShip::IsAlive via [ship+0x20]->vtable[+0x70]
    if (!CallVtableBool(ship + 0x20u, 0x70u)) return;

    // 2. Early-out on bits 5/8 of [ship+0x510]
    const uint32_t fl510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
    if ((fl510 & 0x120u) != 0u) return;

    // 3. Single CFleetHandle::Resolve instead of 3x (exact 0x0DB9A4D..0x0DB9B00 semantics!)
    const uint8_t* a28 = *reinterpret_cast<const uint8_t* const*>(ship + 0xA28u);
    const uint8_t  r14b = a28[0x100u];
    uint8_t* fleet = nullptr;
    auto get_fleet = [&]() noexcept -> uint8_t* {
        if (!fleet) fleet = g_fn_fleet_handle_res(ship + 0xA58u);
        return fleet;
    };

    bool bpl = false;
    if (r14b <= 1u) {
        bpl = (g_fn_fleet_chk_a(get_fleet()) != 0u);
    }
    bool chk_b = false;
    if (a28[0x101u] != 0u) {
        // Exact 64-byte MSVC std::function<bool(const COrder*)> SBO layout (0x00DB9A90..0x00DB9AB3):
        // fn_buf[0] = stateless lambda vtable (g_fleet_chk_b_str_va), fn_buf[7] (+0x38) = &fn_buf[0].
        uint64_t fn_buf[8]{};
        fn_buf[0] = g_fleet_chk_b_str_va;
        fn_buf[7] = reinterpret_cast<uint64_t>(fn_buf);
        chk_b = (g_fn_fleet_chk_b(get_fleet(), g_ship_mov_order_tok, fn_buf) != 0u);
    }

    bool is_combat = false;
    if (r14b != 0u && !bpl && !chk_b) {
        uint8_t* f = get_fleet();
        const uint8_t* f810 = f ? *reinterpret_cast<const uint8_t* const*>(f + 0x810u) : nullptr;
        if (f810 != nullptr &&
            *reinterpret_cast<const int32_t*>(f810 + 0x32Cu) != 0 &&
            *reinterpret_cast<const int32_t*>(f + 0x7B4u) != 0 &&
            ((*reinterpret_cast<const uint32_t*>(f + 0x1268u) & 2u) == 0u)) {
            is_combat = true;
        }
    }

    // 4. Stationary Fixed-Point Invariant Skip on non-combat path (when instant_move == 0 & staging clean)
    if (!is_combat && *reinterpret_cast<const uint8_t*>(g_instant_move_flag_va) == 0u && ship[0x1320u] == 0u) {
        if (*reinterpret_cast<const int64_t*>(ship + 0xAD0u) == 0) {
            const int64_t cur_angle = *reinterpret_cast<const int64_t*>(ship + 0xAE8u);
            if (*reinterpret_cast<const int64_t*>(ship + 0xAF8u) == cur_angle &&
                cur_angle >= -0x4CB58LL && cur_angle <= 0x4CB58LL &&
                std::memcmp(ship + 0xA88u, ship + 0xAB0u, 0x1Eu) == 0) {
                int64_t hx = 0, hy = 0;
                LookupExactHeading(cur_angle, hx, hy);
                if (*reinterpret_cast<const int64_t*>(ship + 0xAD8u) == hx &&
                    *reinterpret_cast<const int64_t*>(ship + 0xAE0u) == hy) {
                    return; // Mathematical identity transform: skip 78B staging + dirty flag + Commit copy-back!
                }
            }
        }
    }

    // 5. Exact 78B staging copy [ship+0xAB0..0xAF4] -> [ship+0x12D0..0x1314] + dirty=1
    *reinterpret_cast<uint64_t*>(ship + 0x12D0u) = *reinterpret_cast<const uint64_t*>(ship + 0xAB0u);
    *reinterpret_cast<uint64_t*>(ship + 0x12D8u) = *reinterpret_cast<const uint64_t*>(ship + 0xAB8u);
    *reinterpret_cast<uint64_t*>(ship + 0x12E0u) = *reinterpret_cast<const uint64_t*>(ship + 0xAC0u);
    *reinterpret_cast<uint32_t*>(ship + 0x12E8u) = *reinterpret_cast<const uint32_t*>(ship + 0xAC8u);
    ship[0x12ECu]                                = ship[0xACCu];
    ship[0x12EDu]                                = ship[0xACDu];
    *reinterpret_cast<uint64_t*>(ship + 0x12F0u) = *reinterpret_cast<const uint64_t*>(ship + 0xAD0u);
    *reinterpret_cast<uint64_t*>(ship + 0x12F8u) = *reinterpret_cast<const uint64_t*>(ship + 0xAE8u);
    *reinterpret_cast<uint64_t*>(ship + 0x1300u) = *reinterpret_cast<const uint64_t*>(ship + 0xAD8u);
    *reinterpret_cast<uint64_t*>(ship + 0x1308u) = *reinterpret_cast<const uint64_t*>(ship + 0xAE0u);
    *reinterpret_cast<uint32_t*>(ship + 0x1310u) = *reinterpret_cast<const uint32_t*>(ship + 0xAF0u);
    ship[0x1320u]                                = 1u;

    if (is_combat) {
        g_fn_ship_combat_mov(ship, ship + 0x12C8u, ship + 0x12F8u, ship + 0x1300u, ship + 0x12F0u, ship + 0x1310u);
    } else {
        g_fn_ship_noncbt_mov(ship, ship + 0x12C8u, ship + 0x12F8u, ship + 0x1300u, ship + 0x12F0u);
    }
}

void __fastcall DetourShipMovWorker(uint8_t* ctx) noexcept {
    if (!ctx) return;
    const int32_t step  = *reinterpret_cast<const int32_t*>(ctx + 0x20u);
    const int32_t total = *reinterpret_cast<const int32_t*>(ctx + 0x18u);
    auto* atomic_idx    = reinterpret_cast<std::atomic<int32_t>*>(ctx);

    int32_t idx = atomic_idx->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    // Hoist TLS crash-context pointer & movement delta ONCE per worker call!
    uint8_t* tls_ctx = g_fn_tls_ctx_get(reinterpret_cast<void*>(g_tls_ctx_reg_va));
    const int64_t delta = *reinterpret_cast<const int64_t*>(g_ship_mov_delta_va);

    do {
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        const uint8_t* const* holder = *reinterpret_cast<const uint8_t* const* const*>(ctx + 0x28u);
        uint8_t* const* ships = *reinterpret_cast<uint8_t* const* const*>(*holder + 0x08u);

        for (int32_t i = idx; i < end; ++i) {
            if (i + 4 < end) {
                _mm_prefetch(reinterpret_cast<const char*>(ships[i + 4]), _MM_HINT_T0);
            }
            if (tls_ctx) *reinterpret_cast<int32_t*>(tls_ctx + 0x10u) = i;

            uint8_t* ship = ships[i];
            if (!CallVtableBool(ship, 0x20u)) continue;

            DetourShipMovPar(ship);

            // Write-eliding [ship+0x1318] clamp (eliminates dirtying CL for saturated ships!)
            const int32_t st  = *reinterpret_cast<const int32_t*>(ship + 0xEB0u);
            const int64_t cur = *reinterpret_cast<const int64_t*>(ship + 0x1318u);
            int64_t nxt = (st == 1) ? (cur + delta) : (cur - delta);
            if (nxt < 0) nxt = 0;
            else if (nxt > 100000LL) nxt = 100000LL;
            if (nxt != cur) {
                *reinterpret_cast<int64_t*>(ship + 0x1318u) = nxt;
            }
        }

        if (end >= total) break;
        idx = atomic_idx->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);
}

// CCountry::UpdateSystemIntel RAII TLS Bitset + HasKnownObject (0x007EB260)
using FnUpdSysIntel = void(__fastcall*)(uint8_t* country);
using FnHasKnownObj = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* obj);

FnUpdSysIntel g_orig_upd_sys_intel = nullptr;
FnHasKnownObj g_orig_has_known_obj = nullptr;
uintptr_t     g_addr_owner_a_fn    = 0u;
uintptr_t     g_addr_owner_b_fn    = 0u;

struct KnownObjTlsTable {
    const uint8_t*       country   = nullptr;
    const uint8_t*       snap_data = nullptr;
    int32_t              snap_cnt  = 0;
    uint32_t             depth     = 0u;
    uint32_t             cap[3]{0u, 0u, 0u};
    std::vector<uint64_t> present[3];
    std::vector<uint64_t> collide[3];
    std::vector<uint8_t>  top_gen[3];
};
thread_local KnownObjTlsTable t_known_obj;

static inline uint64_t PackKnownObjKey(int32_t type, uint32_t id) noexcept {
    return (static_cast<uint64_t>(static_cast<uint32_t>(type) ^ 0x80000000u) << 32) | static_cast<uint64_t>(id);
}

static inline uint8_t BinarySearchKnownObjBranchless(const uint8_t* data, int32_t cnt, int32_t qtype, uint32_t qid) noexcept {
    if (!data || cnt <= 0) return 0u;
    const uint64_t target = PackKnownObjKey(qtype, qid);
    int32_t lo = 0;
    int32_t rem = cnt;
    while (rem > 1) {
        const int32_t half = rem >> 1;
        const int32_t mid  = lo + half;
        const int32_t  mt  = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(mid) * 16u + 8u);
        const uint32_t mi  = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(mid) * 16u + 12u);
        const uint64_t mk  = PackKnownObjKey(mt, mi);
        lo  = (mk <= target) ? mid : lo;
        rem -= half;
    }
    const int32_t  ft = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(lo) * 16u + 8u);
    const uint32_t fi = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(lo) * 16u + 12u);
    return (ft == qtype && fi == qid) ? 1u : 0u;
}

void BuildKnownObjTls(const uint8_t* country) noexcept {
    KnownObjTlsTable& t = t_known_obj;
    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(country + 0x1E18u);
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(country + 0x1E24u);

    uint32_t max_i[3] = {0u, 0u, 0u};
    bool has_any[3]   = {false, false, false};

    if (data && cnt > 0) {
        for (int32_t i = 0; i < cnt; ++i) {
            const int32_t ty = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * 16u + 8u);
            if (static_cast<uint32_t>(ty) < 3u) {
                const uint32_t idx = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(i) * 16u + 12u) & 0xFFFFFFu;
                if (idx < 0x100000u) {
                    has_any[ty] = true;
                    if (idx > max_i[ty]) max_i[ty] = idx;
                }
            }
        }
    }

    for (int ty = 0; ty < 3; ++ty) {
        if (!has_any[ty]) {
            t.cap[ty] = 0u;
            continue;
        }
        const uint32_t n = max_i[ty] + 1u;
        const size_t words = (static_cast<size_t>(n) + 63u) >> 6;
        t.cap[ty] = n;
        t.present[ty].assign(words, 0ull);
        t.collide[ty].assign(words, 0ull);
        if (t.top_gen[ty].size() < n) t.top_gen[ty].resize(n, 0u);
    }

    if (data && cnt > 0) {
        for (int32_t i = 0; i < cnt; ++i) {
            const int32_t ty = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * 16u + 8u);
            if (static_cast<uint32_t>(ty) >= 3u) continue;
            const uint32_t id  = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(i) * 16u + 12u);
            const uint32_t idx = id & 0xFFFFFFu;
            if (idx >= t.cap[ty]) continue;
            const uint8_t  gen = static_cast<uint8_t>(id >> 24);
            const size_t   w   = idx >> 6;
            const uint64_t bit = 1ull << (idx & 63u);
            if ((t.present[ty][w] & bit) == 0ull) {
                t.present[ty][w] |= bit;
                t.top_gen[ty][idx] = gen;
            } else if (t.top_gen[ty][idx] != gen) {
                t.collide[ty][w] |= bit;
            }
        }
    }
    t.country   = country;
    t.snap_data = data;
    t.snap_cnt  = cnt;
}

void __fastcall DetourUpdSysIntel(uint8_t* country) noexcept {
    if (!country) {
        g_orig_upd_sys_intel(country);
        return;
    }
    KnownObjTlsTable& t = t_known_obj;
    const bool outer = (t.depth == 0u);
    if (outer) BuildKnownObjTls(country);
    ++t.depth;
    g_orig_upd_sys_intel(country);
    --t.depth;
    if (outer) t.country = nullptr;
}

uint8_t __fastcall DetourHasKnownObj(const uint8_t* country, const uint8_t* obj) noexcept {
    if (!country || !obj) return g_orig_has_known_obj(country, obj);
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + 0x20u);

    // 1. Safe devirtualization of vfn_58 and vfn_60
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(obj);
    const uintptr_t fn58 = *reinterpret_cast<const uintptr_t*>(vt + 0x58u);
    const uintptr_t fn60 = *reinterpret_cast<const uintptr_t*>(vt + 0x60u);

    uint32_t o1 = 0u;
    if (fn58 == g_addr_owner_a_fn) {
        o1 = *reinterpret_cast<const uint32_t*>(obj + 0xB0u);
    } else if (fn58 == g_addr_owner_b_fn) {
        o1 = *reinterpret_cast<const uint32_t*>(obj + 0x520u);
    } else {
        using FnOwner = uint32_t*(__fastcall*)(const uint8_t*, uint32_t*);
        uint32_t tmp = 0u;
        o1 = *reinterpret_cast<FnOwner>(fn58)(obj, &tmp);
    }
    if (o1 == cid) return 1u;

    uint32_t o2 = 0u;
    if (fn60 == g_addr_owner_b_fn) {
        o2 = *reinterpret_cast<const uint32_t*>(obj + 0x520u);
    } else if (fn60 == g_addr_owner_a_fn) {
        o2 = *reinterpret_cast<const uint32_t*>(obj + 0xB0u);
    } else {
        using FnOwner = uint32_t*(__fastcall*)(const uint8_t*, uint32_t*);
        uint32_t tmp = 0u;
        o2 = *reinterpret_cast<FnOwner>(fn60)(obj, &tmp);
    }
    if (o2 == cid) return 1u;

    // 2. Extract (type, id) identically to 0x07EB2A9..0x07EB2D7
    const int32_t ty = *reinterpret_cast<const int32_t*>(obj + 0xB4u);
    uint32_t id = 0xFFFFFFFFu;
    if (ty == 0)      id = *reinterpret_cast<const uint32_t*>(obj - 0x08u);
    else if (ty == 1) id = *reinterpret_cast<const uint32_t*>(obj - 0x68u);
    else if (ty == 2) id = *reinterpret_cast<const uint32_t*>(obj - 0x28u);

    // 3. O(1) L1 bitset + top_gen lookup when active inside UpdateSystemIntel
    // Verify backing array (data, cnt) has not grown/reallocated mid-call before trusting snapshot!
    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(country + 0x1E18u);
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(country + 0x1E24u);
    const KnownObjTlsTable& t = t_known_obj;
    if (t.depth > 0u && t.country == country &&
        cnt == t.snap_cnt && data == t.snap_data &&
        static_cast<uint32_t>(ty) < 3u) {
        const uint32_t idx = id & 0xFFFFFFu;
        if (idx >= t.cap[ty]) return 0u;
        const size_t   w   = idx >> 6;
        const uint64_t bit = 1ull << (idx & 63u);
        if ((t.present[ty][w] & bit) == 0ull) return 0u;
        if ((t.collide[ty][w] & bit) == 0ull) {
            return (t.top_gen[ty][idx] == static_cast<uint8_t>(id >> 24)) ? 1u : 0u;
        }
    }

    // 4. Branchless 64-bit key lower_bound fallback
    return BinarySearchKnownObjBranchless(data, cnt, ty, id);
}

using FnCollectKnownRelIds = int32_t(__fastcall*)(uint32_t* out_ids, void* scope);
using FnScopeGetCountry    = const uint8_t*(__fastcall*)(void* scope);

FnCollectKnownRelIds g_orig_collect_known_rel = nullptr;
FnScopeGetCountry    g_fn_scope_get_country   = nullptr;

int32_t __fastcall DetourCollectKnownRelIds(uint32_t* out_ids, void* scope) noexcept {
    if (!out_ids || !scope) return g_orig_collect_known_rel(out_ids, scope);

    const uint8_t* self = g_fn_scope_get_country(scope);
    const uint8_t* gs   = *reinterpret_cast<const uint8_t* const*>(g_gamestate_slot);
    if (!self || !gs) return g_orig_collect_known_rel(out_ids, scope);

    const uint32_t* cids = *reinterpret_cast<const uint32_t* const*>(gs + 0x350u);
    const int32_t   ccnt = *reinterpret_cast<const int32_t*>(gs + 0x35Cu);
    if (!cids || ccnt <= 0) return 0;

    // Fallback if null relation ever has bit 4 set (never true in vanilla)
    const uint8_t* null_rel = *reinterpret_cast<const uint8_t* const*>(g_null_country_rel_slot);
    if (null_rel && ((*reinterpret_cast<const uint32_t*>(null_rel + 0x120u) & 0x10u) != 0u)) {
        return g_orig_collect_known_rel(out_ids, scope);
    }

    // Hoist rel_mgr ONCE outside the loop! (0x1997D04..0x1997D36)
    const uint8_t* rsi = *reinterpret_cast<const uint8_t* const*>(self + 0x3320u + g_country_hi_delta);
    if (!rsi) return g_orig_collect_known_rel(out_ids, scope);
    const uint8_t* h   = *reinterpret_cast<const uint8_t* const*>(rsi + 0x2F10u + g_country_hi_delta);
    if (!h || !CallVtableBool(h, 0x88u)) {
        h = *reinterpret_cast<const uint8_t* const*>(g_null_rel_holder_slot);
    }
    if (!h) return g_orig_collect_known_rel(out_ids, scope);
    const uint8_t* rel_mgr = *reinterpret_cast<const uint8_t* const*>(h + 0x10u) + 0x3000u + g_country_hi_delta;

    const uint32_t* rkeys = *reinterpret_cast<const uint32_t* const*>(rel_mgr + 0x60u);
    const int32_t   rlen  = *reinterpret_cast<const int32_t*>(rel_mgr + 0x6Cu);
    const uint8_t* const* rvals = *reinterpret_cast<const uint8_t* const* const*>(rel_mgr + 0x18u);
    if (!rkeys || !rvals || rlen <= 0) return 0;

    // Build stack bitset of known country indices (up to 4096 indices = 512B stack!) + verify exact id via open hash
    constexpr uint32_t kStackMaxIdx = 4096u;
    uint64_t known_bits[kStackMaxIdx / 64u]{};
    uint32_t known_id_tab[kStackMaxIdx]; // only read when bit is set; if collision, fallback
    bool     has_overflow = false;

    for (int32_t k = 0; k < rlen; ++k) {
        const uint8_t* rel = rvals[k];
        if (!rel || ((*reinterpret_cast<const uint32_t*>(rel + 0x120u) & 0x10u) == 0u)) continue;
        const uint32_t kid  = rkeys[k];
        const uint32_t kidx = kid & 0xFFFFFFu;
        if (kidx >= kStackMaxIdx) {
            has_overflow = true;
            break;
        }
        const uint64_t bit = 1ull << (kidx & 63u);
        if ((known_bits[kidx >> 6] & bit) != 0ull && known_id_tab[kidx] != kid) {
            has_overflow = true;
            break;
        }
        known_bits[kidx >> 6] |= bit;
        known_id_tab[kidx]     = kid;
    }

    if (has_overflow) return g_orig_collect_known_rel(out_ids, scope);

    // Filter g_pGameState->countries in EXACT original order
    const uint8_t* null_country = *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);
    const uint32_t null_cid     = *reinterpret_cast<const uint32_t*>(null_country + 0x20u);
    const bool     null_in_bits = ((null_cid & 0xFFFFFFu) < kStackMaxIdx &&
                                   ((known_bits[(null_cid & 0xFFFFFFu) >> 6] >> (null_cid & 63u)) & 1ull) != 0ull &&
                                   known_id_tab[null_cid & 0xFFFFFFu] == null_cid);

    int32_t out_n = 0;
    for (int32_t i = 0; i < ccnt; ++i) {
        const uint32_t raw_id = cids[i];
        const uint32_t ridx   = raw_id & 0xFFFFFFu;
        if (ridx < kStackMaxIdx && ((known_bits[ridx >> 6] >> (ridx & 63u)) & 1ull) != 0ull &&
            known_id_tab[ridx] == raw_id) {
            const uint8_t* other = ResolvePoolHitOnly(g_country_pool_slot, raw_id, 0x20u);
            if (other && other != self) {
                out_ids[out_n++] = raw_id;
            } else if (!other && null_in_bits && null_country != self) {
                out_ids[out_n++] = null_cid;
            }
        } else if (null_in_bits) {
            const uint8_t* other = ResolvePoolHitOnly(g_country_pool_slot, raw_id, 0x20u);
            if (!other && null_country != self) {
                out_ids[out_n++] = null_cid;
            }
        }
    }
    return out_n;
}

// CShip::UpdateRegenRates (0x00DD1A70) Fused Single-Pass 13-Key SSE2
using FnShipUpdRegen = void(__fastcall*)(uint8_t* ship);
FnShipUpdRegen g_orig_ship_upd_regen = nullptr;

uintptr_t g_regen_hull_def_slot   = 0u;
uintptr_t g_regen_armor_def_slot  = 0u;
uintptr_t g_regen_shield_def_slot = 0u;
uintptr_t g_regen_combat_min_slot = 0u;
uintptr_t g_starbase_pool_slot    = 0u;
uintptr_t g_null_starbase_slot    = 0u;
uintptr_t g_mod_def_db_slot       = 0u;

// Dynamically extracted from 0x00DD1A70 movdqa operands at init (defaults verified: {34,36,443,35}, {41,43,444,42}, {51,53,445,52})
int32_t g_regen_ids[3][4] = {
    {34, 36, 443, 35}, // Hull
    {41, 43, 444, 42}, // Armor
    {51, 53, 445, 52}  // Shield
};
int32_t g_regen_extra_ids[3] = { 0x211, 0x212, 0x210 };
int32_t g_regen_sb_penalty_id = 0x1F7;

// Bit-exact inline implementation of 0x00DCCE10: (Mul1e5(max_val, pct_mult) / 100) + flat_val
static inline int64_t CalcRegenMathExact(int64_t max_val, int64_t pct_mult, int64_t flat_val) noexcept {
    const int64_t r10 = stellaris_sim::Mul1e5Exact(max_val, pct_mult);
    int64_t div100 = 0;
    if (static_cast<uint64_t>(r10 + 0x53E2D6238DA3LL) <= 0xA7C5AC471B46ULL) {
        div100 = (r10 * 100000LL) / 10000000LL;
    } else {
        const int64_t q = r10 / 100000LL;
        const int64_t r = r10 - q * 100000LL;
        div100 = (q * 100000LL) / 100LL + (r * 100000LL) / 10000000LL;
    }
    return div100 + flat_val;
}

// Per-ship_size TLS alias/key-range + 4096-bit direct regen-ID bitset cache for DetourShipUpdRegen
constexpr uint32_t kRegenBitWords = 64u;
constexpr uint32_t kRegenBitLimit = kRegenBitWords * 64u; // 4096

struct ShipSizeRegenSlot {
    const uint8_t* ship_size = nullptr;
    uint32_t       gen       = 0u;
    int32_t        min_k     = 0;
    int32_t        max_k     = 0;
    int32_t        aliases[3][4]{};
    int64_t        size_6a8  = 0LL;
    uint64_t       regen_bits[kRegenBitWords]{};
    uint8_t        has_extra   = 0u;
    uint8_t        has_alias   = 0u;
    uint8_t        has_high_id = 0u;
    uint8_t        pad[5]{};
};

struct RegenWorkerTls {
    static constexpr uint32_t kSizeSlots = 64u;
    static constexpr uint32_t kSizeMask  = kSizeSlots - 1u;
    ShipSizeRegenSlot sizes[kSizeSlots]{};
    uint32_t          last_ep     = 0u;
    uint32_t          last_fid    = 0xFFFFFFFFu;
    const uint8_t*    last_fleet  = nullptr;
    uint32_t          last_sys_id = 0xFFFFFFFFu;
    uint8_t           last_sb_bits = 0u;
};
thread_local RegenWorkerTls t_regen_tls;

// Devirtualization cache for [ship+0x40]->v[0x90] (CShip::GetModifier -> lea rax, [rcx+0xB48]; ret => ship+0xB88)
alignas(64) std::atomic<uintptr_t> g_cship_vt40_cached{0u};
alignas(64) std::atomic<uint32_t>  g_cship_vt40_mod_off{0u};

// Per-ship direct-mapped exact input-fingerprint memo (65536 slots, VirtualAlloc-backed -> zero BSS bloat)
constexpr uint32_t kShipRegenMemoCap     = 65536u;
constexpr uint32_t kShipRegenMemoMask    = kShipRegenMemoCap - 1u;
constexpr uint8_t  kShipRegenMaxMemoHits = 6u;

struct ShipRegenMemoSlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t  reset_gen;
    uint32_t  ship_id;
    uint32_t  cmod_mut_gen;
    uintptr_t mod_keys_ptr;
    uintptr_t mod_vals_ptr;
    int32_t   mod_cnt;
    uint32_t  flags_and_sb_bits;
    uintptr_t ship_size_ptr;
    uintptr_t ship_design_ptr;
    uint64_t  inputs_hash;
    int64_t   out0;
    int64_t   out1;
    int64_t   out2;
    uint8_t   hit_cnt;
    uint8_t   pad[7];
    int32_t   hit_idx[kShipRegenMaxMemoHits];
    int32_t   hit_key[kShipRegenMaxMemoHits];
    int64_t   hit_val[kShipRegenMaxMemoHits];
};
static_assert(sizeof(ShipRegenMemoSlot) == 192u, "ShipRegenMemoSlot should be 3 cache lines");

ShipRegenMemoSlot* g_ship_regen_memo = nullptr;

static inline uint64_t MixRegenU64(uint64_t h, uint64_t v) noexcept {
    h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6u) + (h >> 2u);
    return h;
}

static inline const uint8_t* ResolveShipModifierFast(uint8_t* ship) noexcept {
    const uintptr_t vt40 = *reinterpret_cast<const uintptr_t*>(ship + 0x40u);
    const uintptr_t cached_vt = g_cship_vt40_cached.load(std::memory_order_acquire);
    if (cached_vt != 0u && vt40 == cached_vt) {
        return ship + g_cship_vt40_mod_off.load(std::memory_order_relaxed);
    }
    const uintptr_t fn_addr = *reinterpret_cast<const uintptr_t*>(vt40 + 0x90u);
    if (cached_vt == 0u && fn_addr != 0u) {
        uint8_t ins[8]{};
        if (perf_hook::SafeReadBytes(fn_addr, ins, sizeof(ins)) &&
            ins[0] == 0x48u && ins[1] == 0x8Du && ins[2] == 0x81u && ins[7] == 0xC3u) {
            uint32_t disp = 0u;
            std::memcpy(&disp, ins + 3u, 4u);
            if (disp >= 0x100u && disp <= 0x4000u) {
                g_cship_vt40_mod_off.store(0x40u + disp, std::memory_order_relaxed);
                g_cship_vt40_cached.store(vt40, std::memory_order_release);
                return ship + (0x40u + disp);
            }
        }
    }
    using FnGetMod = const uint8_t*(__fastcall*)(void*);
    return reinterpret_cast<FnGetMod>(fn_addr)(ship + 0x40u);
}

void __fastcall DetourShipUpdRegen(uint8_t* ship) noexcept {
    if (!ship) return;

    // 1. Resolve mod (devirtualized [ship+0x40]->v[0x90] => ship+0xB88), ship_size, fleet, in_combat, sb_bits
    const uint8_t* mod = ResolveShipModifierFast(ship);

    const uintptr_t vt518 = *reinterpret_cast<const uintptr_t*>(ship + 0x518u);
    using FnGetSizeHolder = const uint8_t*(__fastcall*)(void*);
    const uint8_t* sz_holder = reinterpret_cast<FnGetSizeHolder>(*reinterpret_cast<const uintptr_t*>(vt518 + 0x10u))(ship + 0x518u);
    const int32_t sz_idx = *reinterpret_cast<const int32_t*>(ship + 0xA44u);
    const uint8_t* sz_base = *reinterpret_cast<const uint8_t* const*>(sz_holder + 0x20u);
    const uint8_t* sz_entry = (sz_idx >= 0 && sz_idx < *reinterpret_cast<const int32_t*>(sz_holder + 0x2Cu))
                              ? (sz_base + static_cast<size_t>(sz_idx) * 0x110u) : sz_base;
    const uint8_t* ship_size = *reinterpret_cast<const uint8_t* const*>(sz_entry + 0x08u);

    const uint8_t* mdb = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot);
    if (!mod || !mdb || !ship_size) {
        g_orig_ship_upd_regen(ship);
        return;
    }

    auto& rtls = t_regen_tls;
    const uint32_t fid        = *reinterpret_cast<const uint32_t*>(ship + 0xA58u);
    const uint32_t dep_ep     = stellaris_deep::GetDeepEpoch();
    const uint8_t* null_fleet = *reinterpret_cast<const uint8_t* const*>(g_null_fleet_slot);
    const uint8_t* cand       = ResolvePoolHitOnly(g_fleet_pool_slot, fid, 0x30u);
    const uint8_t* fleet      = (cand && cand != null_fleet) ? cand : null_fleet;
    if (!fleet) {
        g_orig_ship_upd_regen(ship);
        return;
    }

    uint8_t sb_bits = 0u;
    const uint32_t cur_sys_id = *reinterpret_cast<const uint32_t*>(fleet + 0x5A8u);
    if (rtls.last_ep == dep_ep && rtls.last_fid == fid &&
        rtls.last_fleet == fleet && cur_sys_id == rtls.last_sys_id) {
        sb_bits = rtls.last_sb_bits;
    } else {
        const uint8_t* sys      = ResolvePool(g_gal_pool_slot, cur_sys_id, 0x08u, g_null_gal_slot);
        const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_null_gal_slot);
        if (sys && sys != null_gal && CallVtableBool(sys, 0x08u)) {
            const uint32_t sb_id = *reinterpret_cast<const uint32_t*>(sys + 0x12F8u);
            const uint8_t* sb    = ResolvePool(g_starbase_pool_slot, sb_id, 0x20u, g_null_starbase_slot);
            const uint8_t* sb338 = sb ? *reinterpret_cast<const uint8_t* const*>(sb + 0x338u) : nullptr;
            if (sb338) {
                sb_bits = static_cast<uint8_t>(*reinterpret_cast<const uint32_t*>(sb338 + 0x80u) & 0x7u);
            }
        }
        rtls.last_ep      = dep_ep;
        rtls.last_fid     = fid;
        rtls.last_fleet   = fleet;
        rtls.last_sys_id  = cur_sys_id;
        rtls.last_sb_bits = sb_bits;
    }

    const uint8_t* f810  = *reinterpret_cast<const uint8_t* const*>(fleet + 0x810u);
    const bool in_combat = (f810 != nullptr &&
                            *reinterpret_cast<const int32_t*>(f810 + 0x32Cu) != 0 &&
                            *reinterpret_cast<const int32_t*>(fleet + 0x7B4u) != 0);

    // Exact per-ship input-fingerprint memo check (zero mod->keys scan & zero math on hit!)
    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    const int32_t* keys    = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
    const int32_t  cnt     = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    const int64_t* vals    = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);

    const int64_t max_vals[3] = {
        *reinterpret_cast<const int64_t*>(ship + 0xFB8u), // Hull
        *reinterpret_cast<const int64_t*>(ship + 0xFC8u), // Armor
        *reinterpret_cast<const int64_t*>(ship + 0xFC0u)  // Shield
    };
    const int64_t base_pct[3] = {
        *reinterpret_cast<const int64_t*>(ship + 0x548u),
        *reinterpret_cast<const int64_t*>(ship + 0x5A8u),
        *reinterpret_cast<const int64_t*>(ship + 0x668u)
    };
    const int64_t base_flat[3] = {
        *reinterpret_cast<const int64_t*>(ship + 0x568u),
        *reinterpret_cast<const int64_t*>(ship + 0x5C8u),
        *reinterpret_cast<const int64_t*>(ship + 0x688u)
    };
    const uint32_t  ship_id       = *reinterpret_cast<const uint32_t*>(ship + 0x18u);
    const uintptr_t ship_design   = *reinterpret_cast<const uintptr_t*>(ship + 0xA50u);
    const uint32_t  cmod_mut_gen  = stellaris_lategame::GetCModMutGen(mod);
    const uint32_t  flags_and_sb  = (in_combat ? 0x10u : 0u) | static_cast<uint32_t>(sb_bits & 0x7u);
    const int64_t   cur_out0      = *reinterpret_cast<const int64_t*>(ship + 0x1028u);
    const int64_t   cur_out1      = *reinterpret_cast<const int64_t*>(ship + 0x1030u);
    const int64_t   cur_out2      = *reinterpret_cast<const int64_t*>(ship + 0x1038u);

    uint64_t inputs_hash = MixRegenU64(0x243F6A8885A308D3ULL, static_cast<uint64_t>(flags_and_sb));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(max_vals[0]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(max_vals[1]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(max_vals[2]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(base_pct[0]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(base_pct[1]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(base_pct[2]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(base_flat[0]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(base_flat[1]));
    inputs_hash = MixRegenU64(inputs_hash, static_cast<uint64_t>(base_flat[2]));
    if (keys && cnt > 0) {
        const uint64_t k_ends = (static_cast<uint64_t>(static_cast<uint32_t>(keys[0])) << 32u) |
                                static_cast<uint64_t>(static_cast<uint32_t>(keys[cnt - 1]));
        inputs_hash = MixRegenU64(inputs_hash, k_ends);
    }

    ShipRegenMemoSlot* const memo_slot = g_ship_regen_memo ? &g_ship_regen_memo[ship_id & kShipRegenMemoMask] : nullptr;
    if (memo_slot != nullptr) {
        const uint32_t s0 = memo_slot->seq.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        if (s0 != 0u && (s0 & 1u) == 0u) {
            const uint32_t  r_reset = memo_slot->reset_gen;
            const uint32_t  r_sid   = memo_slot->ship_id;
            const uint32_t  r_mut   = memo_slot->cmod_mut_gen;
            const uintptr_t r_kptr  = memo_slot->mod_keys_ptr;
            const uintptr_t r_vptr  = memo_slot->mod_vals_ptr;
            const int32_t   r_cnt   = memo_slot->mod_cnt;
            const uint32_t  r_fl    = memo_slot->flags_and_sb_bits;
            const uintptr_t r_sz    = memo_slot->ship_size_ptr;
            const uintptr_t r_des   = memo_slot->ship_design_ptr;
            const uint64_t  r_hash  = memo_slot->inputs_hash;
            const int64_t   r_o0    = memo_slot->out0;
            const int64_t   r_o1    = memo_slot->out1;
            const int64_t   r_o2    = memo_slot->out2;
            const uint8_t   r_hcnt  = memo_slot->hit_cnt;
            const bool hdr_ok = (r_reset == cur_gen &&
                                 r_sid   == ship_id &&
                                 r_mut   == cmod_mut_gen &&
                                 r_kptr  == reinterpret_cast<uintptr_t>(keys) &&
                                 r_vptr  == reinterpret_cast<uintptr_t>(vals) &&
                                 r_cnt   == cnt &&
                                 r_fl    == flags_and_sb &&
                                 r_sz    == reinterpret_cast<uintptr_t>(ship_size) &&
                                 r_des   == ship_design &&
                                 r_hash  == inputs_hash &&
                                 r_o0    == cur_out0 &&
                                 r_o1    == cur_out1 &&
                                 r_o2    == cur_out2 &&
                                 r_hcnt  <= kShipRegenMaxMemoHits);
            int32_t l_idx[kShipRegenMaxMemoHits];
            int32_t l_key[kShipRegenMaxMemoHits];
            int64_t l_val[kShipRegenMaxMemoHits];
            if (hdr_ok) {
                for (uint8_t h = 0u; h < r_hcnt; ++h) {
                    l_idx[h] = memo_slot->hit_idx[h];
                    l_key[h] = memo_slot->hit_key[h];
                    l_val[h] = memo_slot->hit_val[h];
                }
            }
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t s1 = memo_slot->seq.load(std::memory_order_relaxed);
            if (hdr_ok && s0 == s1) {
                bool hits_ok = true;
                if (r_hcnt > 0u) {
                    if (!keys || !vals) {
                        hits_ok = false;
                    } else {
                        for (uint8_t h = 0u; h < r_hcnt; ++h) {
                            const int32_t idx = l_idx[h];
                            if (idx < 0 || idx >= cnt ||
                                keys[idx] != l_key[h] ||
                                vals[static_cast<size_t>(idx) * 2u] != l_val[h]) {
                                hits_ok = false;
                                break;
                            }
                        }
                    }
                }
                if (hits_ok) return;
            }
        }
    }

    // 2. Per-ship_size TLS cache of all 12 aliases + min/max range + size flags!
    const uint32_t sslot   = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(ship_size) >> 5u) * 2654435761u) & RegenWorkerTls::kSizeMask;
    ShipSizeRegenSlot& szc = rtls.sizes[sslot];
    if (szc.ship_size != ship_size || szc.gen != cur_gen) {
        szc.ship_size = ship_size;
        szc.gen       = cur_gen;
        szc.has_extra = ((*reinterpret_cast<const uint32_t*>(ship_size + 0x100u) & 0x4000u) != 0u) ? 1u : 0u;
        szc.size_6a8  = *reinterpret_cast<const int64_t*>(ship_size + 0x6A8u);
        std::memset(szc.regen_bits, 0, sizeof(szc.regen_bits));
        int32_t mn      = g_regen_sb_penalty_id;
        int32_t mx      = g_regen_sb_penalty_id;
        uint8_t any_a   = 0u;
        uint8_t high_id = 0u;
        auto add_regen_id = [&](int32_t id) noexcept {
            if (id < mn) mn = id;
            if (id > mx) mx = id;
            const uint32_t uid = static_cast<uint32_t>(id);
            if (uid < kRegenBitLimit) {
                szc.regen_bits[uid >> 6u] |= (1ULL << (uid & 63u));
            } else {
                high_id = 1u;
            }
        };
        add_regen_id(g_regen_sb_penalty_id);
        for (int s = 0; s < 3; ++s) {
            if (szc.has_extra != 0u) add_regen_id(g_regen_extra_ids[s]);
            for (int q = 0; q < 4; ++q) {
                const int32_t b = g_regen_ids[s][q];
                add_regen_id(b);
                const int32_t a = stellaris_lategame::LookupShipSizeModAliasFast(ship_size, b);
                szc.aliases[s][q] = a;
                if (a >= 0) {
                    any_a = 1u;
                    add_regen_id(a);
                }
            }
        }
        szc.min_k       = mn;
        szc.max_k       = mx;
        szc.has_alias   = any_a;
        szc.has_high_id = high_id;
    }

    const bool    has_extra_size_flag = (szc.has_extra != 0u);
    const bool    has_any_alias       = (szc.has_alias != 0u);
    const int32_t (&aliases)[3][4]    = szc.aliases;

    // 3. SINGLE-PASS scan over mod->keys[0..cnt-1] collecting all needed modifier sums!
    int64_t base_v[3][4]{};
    int64_t alias_v[3][4]{};
    int64_t extra_v[3]{};
    int64_t sb_pen_v = 0;
    uint8_t base_hit[3][4]{};
    uint8_t alias_hit[3][4]{};
    uint8_t extra_hit[3]{};
    uint8_t sb_pen_hit = 0u;
    int32_t rec_idx[kShipRegenMaxMemoHits]{};
    int32_t rec_key[kShipRegenMaxMemoHits]{};
    int64_t rec_val[kShipRegenMaxMemoHits]{};
    uint8_t rec_cnt = 0u;

    if (keys && vals && cnt > 0) {
        const int32_t min_k = szc.min_k;
        const int32_t max_k = szc.max_k;
        const uint64_t* const rbits = szc.regen_bits;
        const bool no_high_ids = (szc.has_high_id == 0u);
        // Baseline-SSE2 4-wide range filter + 1-cycle direct 4096-bit regen-ID bitset reject
        const __m128i vmin = _mm_set1_epi32(min_k - 1);
        const __m128i vmax = _mm_set1_epi32(max_k + 1);
        int32_t i = 0;
        auto process_key = [&](int32_t k, int32_t idx) noexcept {
            const int64_t v = vals[static_cast<size_t>(idx) * 2u];
            bool matched = false;
            if (k == g_regen_sb_penalty_id) { sb_pen_v = v; sb_pen_hit = 1u; matched = true; }
            for (int s = 0; s < 3; ++s) {
                if (has_extra_size_flag && k == g_regen_extra_ids[s]) { extra_v[s] = v; extra_hit[s] = 1u; matched = true; }
                for (int q = 0; q < 4; ++q) {
                    if (k == g_regen_ids[s][q]) { base_v[s][q] = v; base_hit[s][q] = 1u; matched = true; }
                    if (has_any_alias && aliases[s][q] >= 0 && k == aliases[s][q]) { alias_v[s][q] = v; alias_hit[s][q] = 1u; matched = true; }
                }
            }
            if (matched) {
                if (rec_cnt < kShipRegenMaxMemoHits) {
                    rec_idx[rec_cnt] = idx;
                    rec_key[rec_cnt] = k;
                    rec_val[rec_cnt] = v;
                    ++rec_cnt;
                } else {
                    rec_cnt = 0xFFu;
                }
            }
        };
        for (; i + 4 <= cnt; i += 4) {
            const __m128i kv = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
            const __m128i in_rng = _mm_and_si128(_mm_cmpgt_epi32(kv, vmin), _mm_cmpgt_epi32(vmax, kv));
            uint32_t m = static_cast<uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(in_rng)));
            while (m != 0u) {
                unsigned long b = 0;
                _BitScanForward(&b, m);
                m &= (m - 1u);
                const int32_t  j  = i + static_cast<int32_t>(b);
                const int32_t  k  = keys[j];
                const uint32_t ku = static_cast<uint32_t>(k);
                if (ku < kRegenBitLimit) {
                    if ((rbits[ku >> 6u] & (1ULL << (ku & 63u))) == 0ULL) continue;
                } else if (no_high_ids) {
                    continue;
                }
                process_key(k, j);
            }
        }
        for (; i < cnt; ++i) {
            const int32_t k = keys[i];
            if (k >= min_k && k <= max_k) {
                const uint32_t ku = static_cast<uint32_t>(k);
                if (ku < kRegenBitLimit) {
                    if ((rbits[ku >> 6u] & (1ULL << (ku & 63u))) == 0ULL) continue;
                } else if (no_high_ids) {
                    continue;
                }
                process_key(k, i);
            }
        }
    }

    // Clamp only present keys via exact CModifier::GetValue rules (absent keys -> 0LL without clamping!)
    auto get_shipsize_mod = [&](int s, int q) noexcept -> int64_t {
        int64_t sum = base_hit[s][q] ? stellaris_lategame::ClampMod1e5Fast(base_v[s][q], mdb, g_regen_ids[s][q]) : 0LL;
        if (has_any_alias && aliases[s][q] >= 0 && alias_hit[s][q]) {
            sum += stellaris_lategame::ClampMod1e5Fast(alias_v[s][q], mdb, aliases[s][q]);
        }
        return sum;
    };

    const int64_t combat_min = *reinterpret_cast<const int64_t*>(g_regen_combat_min_slot);
    const int64_t sb_pen_clamped = (sb_bits != 0u && sb_pen_hit != 0u)
                                   ? stellaris_lategame::ClampMod1e5Fast(sb_pen_v, mdb, g_regen_sb_penalty_id) : 0LL;

    const int64_t noncbt_def[3] = {
        *reinterpret_cast<const int64_t*>(g_regen_hull_def_slot),
        *reinterpret_cast<const int64_t*>(g_regen_armor_def_slot),
        *reinterpret_cast<const int64_t*>(g_regen_shield_def_slot)
    };
    const size_t out_offs[3] = { 0x1028u, 0x1030u, 0x1038u };
    const int64_t size_6a8 = szc.size_6a8;
    int64_t out_res[3]{};

    for (int s = 0; s < 3; ++s) {
        int64_t pct  = base_pct[s]  + get_shipsize_mod(s, 0);
        int64_t flat = base_flat[s] + get_shipsize_mod(s, 1);
        if (has_extra_size_flag && extra_hit[s] != 0u) {
            const int64_t ev = stellaris_lategame::ClampMod1e5Fast(extra_v[s], mdb, g_regen_extra_ids[s]);
            flat += stellaris_sim::Mul1e5Exact(size_6a8, ev);
        }

        int64_t cmult = get_shipsize_mod(s, 2);
        if (cmult < combat_min) cmult = combat_min;
        cmult += (in_combat ? 100000LL : noncbt_def[s]);

        const int64_t scaled_pct  = stellaris_sim::Mul1e5Exact(pct, cmult);
        const int64_t scaled_flat = stellaris_sim::Mul1e5Exact(flat, cmult);

        int64_t res = CalcRegenMathExact(max_vals[s], scaled_pct, scaled_flat);

        const int64_t fmult = get_shipsize_mod(s, 3);
        if (fmult != 0 && res > 0) {
            res = stellaris_sim::Mul1e5Exact(res, fmult + 100000LL);
            if (res < 0) res = 0;
        }

        if (((sb_bits >> s) & 1u) != 0u) {
            res = stellaris_sim::Mul1e5Exact(res, 100000LL - sb_pen_clamped);
        }

        out_res[s] = res;
        // Write-eliding store to [ship + 0x1028/30/38]
        int64_t* dst = reinterpret_cast<int64_t*>(ship + out_offs[s]);
        if (*dst != res) *dst = res;
    }

    if (memo_slot != nullptr && rec_cnt <= kShipRegenMaxMemoHits) {
        uint32_t s = memo_slot->seq.load(std::memory_order_relaxed);
        if ((s & 1u) == 0u &&
            memo_slot->seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
            memo_slot->reset_gen         = cur_gen;
            memo_slot->ship_id           = ship_id;
            memo_slot->cmod_mut_gen      = cmod_mut_gen;
            memo_slot->mod_keys_ptr      = reinterpret_cast<uintptr_t>(keys);
            memo_slot->mod_vals_ptr      = reinterpret_cast<uintptr_t>(vals);
            memo_slot->mod_cnt           = cnt;
            memo_slot->flags_and_sb_bits = flags_and_sb;
            memo_slot->ship_size_ptr     = reinterpret_cast<uintptr_t>(ship_size);
            memo_slot->ship_design_ptr   = ship_design;
            memo_slot->inputs_hash       = inputs_hash;
            memo_slot->out0              = out_res[0];
            memo_slot->out1              = out_res[1];
            memo_slot->out2              = out_res[2];
            memo_slot->hit_cnt           = rec_cnt;
            for (uint8_t h = 0u; h < rec_cnt; ++h) {
                memo_slot->hit_idx[h] = rec_idx[h];
                memo_slot->hit_key[h] = rec_key[h];
                memo_slot->hit_val[h] = rec_val[h];
            }
            std::atomic_thread_fence(std::memory_order_release);
            memo_slot->seq.store(s + 2u, std::memory_order_release);
        }
    }
}

// GetSpyNetwork (0x00BA4C80) + CIntelEntry::Update (0x00890EF0) TLS caches.
using FnGetSpyNetwork    = uint8_t*(__fastcall*)(const uint8_t* mgr, const uint8_t* target_country);
using FnIntelEntryUpdate = void(__fastcall*)(void* self, const void* owner_country, const void* target_country);

FnGetSpyNetwork    g_orig_get_spy_network    = nullptr;
FnIntelEntryUpdate g_orig_intel_entry_update = nullptr;
uintptr_t          g_spynet_pool_slot        = 0u;
uintptr_t          g_null_spynet_slot        = 0u;

constexpr uint32_t kSpyNetTlsSlots = 512u;

struct SpyNetTlsSlot {
    uint32_t       epoch  = 0u;
    uint32_t       pad    = 0u;
    const uint8_t* mgr    = nullptr;
    const uint8_t* target = nullptr;
    uint8_t*       result = nullptr;
};

struct SpyNetTlsCache {
    SpyNetTlsSlot slots[kSpyNetTlsSlots]{};
};
thread_local SpyNetTlsCache t_spynet_tls{};

// 2-slot TLS scope cache for CIntelEntry::Update (forward + reverse pairs) + FirstContactLookup slot.
struct IntelSpyNetSlot {
    const uint8_t* mgr    = nullptr;
    const uint8_t* target = nullptr;
    uint8_t*       result = nullptr;
};
thread_local bool            t_intel_entry_spynet_active = false;
thread_local IntelSpyNetSlot t_intel_entry_slots[2]{};
thread_local uint8_t         t_intel_entry_next          = 0u;

thread_local bool            t_fc_lookup_valid           = false;
thread_local const uint8_t*  t_fc_lookup_map             = nullptr;
thread_local uint32_t        t_fc_lookup_target_id       = 0u;
thread_local uint32_t        t_fc_lookup_result_id       = 0xFFFFFFFFu;

struct IntelEntrySpyNetGuard {
    bool            prev_active;
    IntelSpyNetSlot prev_slots[2];
    uint8_t         prev_next;
    bool            prev_fc_valid;
    const uint8_t*  prev_fc_map;
    uint32_t        prev_fc_target_id;
    uint32_t        prev_fc_result_id;

    IntelEntrySpyNetGuard() noexcept
        : prev_active(t_intel_entry_spynet_active),
          prev_slots{t_intel_entry_slots[0], t_intel_entry_slots[1]},
          prev_next(t_intel_entry_next),
          prev_fc_valid(t_fc_lookup_valid),
          prev_fc_map(t_fc_lookup_map),
          prev_fc_target_id(t_fc_lookup_target_id),
          prev_fc_result_id(t_fc_lookup_result_id) {
        t_intel_entry_spynet_active = true;
        t_intel_entry_slots[0]      = {};
        t_intel_entry_slots[1]      = {};
        t_intel_entry_next          = 0u;
        t_fc_lookup_valid           = false;
        t_fc_lookup_map             = nullptr;
        t_fc_lookup_target_id       = 0u;
        t_fc_lookup_result_id       = 0xFFFFFFFFu;
    }

    ~IntelEntrySpyNetGuard() noexcept {
        t_intel_entry_spynet_active = prev_active;
        t_intel_entry_slots[0]      = prev_slots[0];
        t_intel_entry_slots[1]      = prev_slots[1];
        t_intel_entry_next          = prev_next;
        t_fc_lookup_valid           = prev_fc_valid;
        t_fc_lookup_map             = prev_fc_map;
        t_fc_lookup_target_id       = prev_fc_target_id;
        t_fc_lookup_result_id       = prev_fc_result_id;
    }
};

void __fastcall DetourIntelEntryUpdate(void* self, const void* owner_country, const void* target_country) noexcept {
    IntelEntrySpyNetGuard guard;
    g_orig_intel_entry_update(self, owner_country, target_country);
}

// FirstContactLookup (0x009EC990) 1-entry TLS dedup inside CIntelEntry::Update
using FnFirstContactLookup = uint32_t*(__fastcall*)(const uint8_t* fc_map, uint32_t* out_id, uint32_t target_id);
FnFirstContactLookup g_orig_first_contact_lookup = nullptr;

uint32_t* __fastcall DetourFirstContactLookup(const uint8_t* fc_map, uint32_t* out_id, uint32_t target_id) noexcept {
    if (t_intel_entry_spynet_active && out_id != nullptr &&
        t_fc_lookup_valid && t_fc_lookup_map == fc_map && t_fc_lookup_target_id == target_id) {
        *out_id = t_fc_lookup_result_id;
        return out_id;
    }
    uint32_t* const ret = g_orig_first_contact_lookup(fc_map, out_id, target_id);
    if (t_intel_entry_spynet_active && ret != nullptr) {
        t_fc_lookup_map       = fc_map;
        t_fc_lookup_target_id = target_id;
        t_fc_lookup_result_id = *ret;
        t_fc_lookup_valid     = true;
    }
    return ret;
}

// CSpyNetwork::ApplyMod (0x006E78D0), GetInfiltrationLevel (0x006E9C20), and CalcMaxIntel/Change caches.
using FnSpyGetInfilLevel = int32_t(__fastcall*)(const uint8_t* spynet, void* tooltip);
using FnSpyGetMaxInfil   = int32_t(__fastcall*)(const uint8_t* spynet, const uint8_t* cmod, void* tooltip);
using FnApplySpynetMod   = void(__fastcall*)(int64_t* io_val, const uint8_t* cmod, int32_t add_id, int32_t mult_id, void* tooltip);

FnSpyGetInfilLevel g_orig_spy_get_infil_level = nullptr;
FnApplySpynetMod   g_orig_apply_spynet_mod    = nullptr;
FnApplySpynetMod   g_fn_apply_spynet_mod      = nullptr;
FnSpyGetMaxInfil   g_fn_spy_get_max_infil     = nullptr;
const int64_t*     g_base_infil_cost_ptr      = nullptr;
const int64_t*     g_infil_step_cost_ptr      = nullptr;
int32_t            g_infil_add_mod_id         = 0x18B;
int32_t            g_infil_mult_mod_id        = 0x18C;

static inline void ApplySpynetModFastInline(int64_t* io_val,
                                            const uint8_t* cmod,
                                            int32_t add_id,
                                            int32_t mult_id,
                                            const uint8_t* mdb) noexcept {
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(cmod + 0x1Cu);
    const int32_t* keys = *reinterpret_cast<const int32_t* const*>(cmod + 0x10u);
    const int64_t* vals = *reinterpret_cast<const int64_t* const*>(cmod + 0x38u);
    const bool has_mult = (mult_id < 0x7FFFFFFF);
    int32_t idx_add = -1, idx_mult = -1;
    if (keys && vals && cnt > 0) {
        if (has_mult) {
            stellaris_sim::FindDualInt32KeySimd(keys, cnt, add_id, mult_id, idx_add, idx_mult);
        } else {
            idx_add = stellaris_sim::FindInt32KeySimd(keys, cnt, add_id);
        }
    }
    if (idx_add >= 0) {
        *io_val += stellaris_lategame::ClampMod1e5Fast(vals[static_cast<size_t>(idx_add) * 2u], mdb, add_id);
    }
    if (has_mult) {
        const int64_t min_val = *reinterpret_cast<const int64_t*>(mdb + static_cast<size_t>(mult_id) * 0xB0u + 0xA0u);
        int64_t m = 100000LL;
        if (idx_mult >= 0) {
            m += stellaris_lategame::ClampMod1e5Fast(vals[static_cast<size_t>(idx_mult) * 2u], mdb, mult_id);
        }
        if (m < min_val) m = min_val;
        *io_val = stellaris_sim::Mul1e5Exact(*io_val, m);
    }
}

void __fastcall DetourApplySpynetMod(int64_t* io_val,
                                     const uint8_t* cmod,
                                     int32_t add_id,
                                     int32_t mult_id,
                                     void* tooltip) noexcept {
    if (tooltip == nullptr && io_val != nullptr && cmod != nullptr && mult_id >= 0 && g_mod_def_db_slot != 0u) {
        const uint8_t* const mdb = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot);
        if (mdb != nullptr) {
            ApplySpynetModFastInline(io_val, cmod, add_id, mult_id, mdb);
            return;
        }
    }
    g_orig_apply_spynet_mod(io_val, cmod, add_id, mult_id, tooltip);
}

static bool DecodeSpyInfilHelpers(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x760u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    // Decode GetMaxInfil call in prologue: 48 8D 91 E8 00 00 00 E8 <rel32>
    g_fn_spy_get_max_infil = nullptr;
    for (size_t p = 0x10u; p + 12u <= 0x60u; ++p) {
        if (buf[p] == 0x48u && buf[p + 1u] == 0x8Du && buf[p + 2u] == 0x91u &&
            buf[p + 3u] == 0xE8u && buf[p + 4u] == 0x00u && buf[p + 5u] == 0x00u && buf[p + 6u] == 0x00u &&
            buf[p + 7u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + p + 8u, 4u);
            g_fn_spy_get_max_infil = reinterpret_cast<FnSpyGetMaxInfil>(fn_addr + p + 12u + static_cast<intptr_t>(rel));
            break;
        }
    }

    for (size_t i = 0x480u; i + 40u <= sizeof(buf); ++i) {
        // 41 B9 <imm32> 45 8D 41 FF 49 8D 96 E8 00 00 00 ... E8 <rel32>
        if (buf[i] == 0x41u && buf[i + 1u] == 0xB9u &&
            buf[i + 6u] == 0x45u && buf[i + 7u] == 0x8Du && buf[i + 8u] == 0x41u && buf[i + 9u] == 0xFFu &&
            buf[i + 10u] == 0x49u && buf[i + 11u] == 0x8Du && buf[i + 12u] == 0x96u &&
            buf[i + 13u] == 0xE8u && buf[i + 14u] == 0x00u) {
            int32_t mult_id = 0;
            std::memcpy(&mult_id, buf + i + 2u, 4u);
            if (mult_id <= 0 || mult_id > 0x10000) continue;
            uintptr_t call_tgt = 0u;
            uintptr_t cost_va  = 0u;
            uintptr_t step_va  = 0u;
            for (size_t j = i + 17u; j + 5u <= sizeof(buf) && j < i + 36u; ++j) {
                if (buf[j] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + j + 1u, 4u);
                    call_tgt = fn_addr + j + 5u + static_cast<intptr_t>(rel);
                    for (size_t k = j + 5u; k + 7u <= sizeof(buf) && k < j + 24u; ++k) {
                        if (buf[k] == 0x48u && buf[k + 1u] == 0x8Bu && buf[k + 2u] == 0x15u) {
                            int32_t disp = 0;
                            std::memcpy(&disp, buf + k + 3u, 4u);
                            cost_va = fn_addr + k + 7u + static_cast<intptr_t>(disp);
                            for (size_t m = k + 7u; m + 7u <= sizeof(buf) && m < k + 36u; ++m) {
                                if (buf[m] == 0x4Cu && buf[m + 1u] == 0x8Bu && buf[m + 2u] == 0x0Du) {
                                    int32_t sdisp = 0;
                                    std::memcpy(&sdisp, buf + m + 3u, 4u);
                                    step_va = fn_addr + m + 7u + static_cast<intptr_t>(sdisp);
                                    break;
                                }
                            }
                            break;
                        }
                    }
                    break;
                }
            }
            if (call_tgt != 0u && cost_va != 0u) {
                g_fn_apply_spynet_mod = reinterpret_cast<FnApplySpynetMod>(call_tgt);
                g_base_infil_cost_ptr = reinterpret_cast<const int64_t*>(cost_va);
                g_infil_step_cost_ptr = step_va ? reinterpret_cast<const int64_t*>(step_va) : nullptr;
                g_infil_mult_mod_id   = mult_id;
                g_infil_add_mod_id    = mult_id - 1;
                return true;
            }
        }
    }
    return false;
}

int32_t __fastcall DetourSpyGetInfilLevel(const uint8_t* spynet, void* tooltip) noexcept {
    if (tooltip == nullptr && spynet != nullptr && g_base_infil_cost_ptr != nullptr) {
        int64_t val = *reinterpret_cast<const int64_t*>(spynet + 0x28u);
        const uint8_t* const mdb = g_mod_def_db_slot ? *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot) : nullptr;
        bool need_apply = true;
        if (*reinterpret_cast<const int32_t*>(spynet + 0x104u) <= 0 && mdb != nullptr) {
            if (*reinterpret_cast<const int64_t*>(mdb + static_cast<size_t>(g_infil_mult_mod_id) * 0xB0u + 0xA0u) <= 100000LL) {
                need_apply = false;
            }
        }
        if (need_apply) {
            if (mdb != nullptr) {
                ApplySpynetModFastInline(&val, spynet + 0xE8u, g_infil_add_mod_id, g_infil_mult_mod_id, mdb);
            } else if (g_fn_apply_spynet_mod != nullptr) {
                g_fn_apply_spynet_mod(&val, spynet + 0xE8u, g_infil_add_mod_id, g_infil_mult_mod_id, nullptr);
            } else {
                return g_orig_spy_get_infil_level(spynet, tooltip);
            }
        }
        int64_t cost = *g_base_infil_cost_ptr;
        if (val - cost <= 0) return 0;

        // Complete exact level calculation + GetMaxInfil clamp (ZERO duplicate ApplySpynetMod call!)
        if (g_infil_step_cost_ptr != nullptr && g_fn_spy_get_max_infil != nullptr) {
            const int64_t step = *g_infil_step_cost_ptr;
            if (step > 0) {
                int32_t lvl = 0;
                do {
                    val  -= cost;
                    cost += step;
                    ++lvl;
                } while (val - cost > 0);
                const int32_t max_infil = g_fn_spy_get_max_infil(spynet, spynet + 0xE8u, nullptr);
                return (max_infil < lvl) ? max_infil : lvl;
            }
        }
    }
    return g_orig_spy_get_infil_level(spynet, tooltip);
}

// CIntelEntry::CalcMaxIntel (0x1B1) + CalcIntelChange (0x1AF) per-epoch dense country caches
struct CountryIntelModSlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t epoch;
    uint32_t reset_gen;
    uint32_t country_id;
    int64_t  val;
};

CountryIntelModSlot* g_intel_mod1b1_cache = nullptr;
CountryIntelModSlot* g_intel_mod1af_cache = nullptr;
uint32_t g_country_intel_mod_off_1b1      = 0u;
uint32_t g_country_intel_mod_off_1af      = 0u;
int32_t  g_intel_mod_id_1b1               = 0x1B1;
int32_t  g_intel_mod_id_1af               = 0x1AF;

static inline int64_t EvalCountryIntelModFast(const uint8_t* country,
                                              uint32_t mod_off,
                                              int32_t mod_id,
                                              CountryIntelModSlot* cache_table) noexcept {
    if (!country || mod_off == 0u || g_mod_def_db_slot == 0u) return 0LL;
    const bool parfor_on = stellaris_engine::IsParForMtActive();
    uint32_t parfor_ep   = 0u;
    uint32_t cur_gen     = 0u;
    uint32_t cid         = 0u;
    uint32_t cidx        = kOpCountryCap;

    if (parfor_on && cache_table != nullptr) {
        parfor_ep = stellaris_engine::GetParForMtEpoch();
        if (parfor_ep != 0u) {
            cid  = *reinterpret_cast<const uint32_t*>(country + 0x20u);
            cidx = cid & 0xFFFFFFu;
            if (cidx < kOpCountryCap) {
                cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
                const CountryIntelModSlot& sl = cache_table[cidx];
                const uint32_t s0 = sl.seq.load(std::memory_order_relaxed);
                std::atomic_thread_fence(std::memory_order_acquire);
                if (s0 != 0u && (s0 & 1u) == 0u) {
                    const uint32_t r_ep  = sl.epoch;
                    const uint32_t r_gen = sl.reset_gen;
                    const uint32_t r_cid = sl.country_id;
                    const int64_t  r_val = sl.val;
                    std::atomic_thread_fence(std::memory_order_acquire);
                    const uint32_t s1 = sl.seq.load(std::memory_order_relaxed);
                    if (s0 == s1 && r_ep == parfor_ep && r_gen == cur_gen && r_cid == cid) {
                        return r_val;
                    }
                }
            }
        }
    }

    const uint8_t* const cmod = country + mod_off;
    const int32_t  cnt        = *reinterpret_cast<const int32_t*>(cmod + 0x1Cu);
    const int32_t* keys       = *reinterpret_cast<const int32_t* const*>(cmod + 0x10u);
    const int64_t* vals       = *reinterpret_cast<const int64_t* const*>(cmod + 0x38u);
    const uint8_t* mdb        = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot);
    int64_t res = 0LL;
    if (keys && vals && mdb && cnt > 0 &&
        stellaris_sim::JzmcMayContainKey(cmod, keys, cnt, mod_id)) {
        res = stellaris_sim::ModifierGetValueSimd(keys, cnt, vals, mdb, mod_id);
    }

    if (parfor_on && parfor_ep != 0u && cache_table != nullptr && cidx < kOpCountryCap) {
        CountryIntelModSlot& sl = cache_table[cidx];
        uint32_t s = sl.seq.load(std::memory_order_relaxed);
        if ((s & 1u) == 0u &&
            sl.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
            sl.epoch      = parfor_ep;
            sl.reset_gen  = cur_gen;
            sl.country_id = cid;
            sl.val        = res;
            std::atomic_thread_fence(std::memory_order_release);
            sl.seq.store(s + 2u, std::memory_order_release);
        }
    }
    return res;
}

static int64_t __fastcall HelperGetCountryIntelMod1B1(const uint8_t* owner_country) noexcept {
    return EvalCountryIntelModFast(owner_country, g_country_intel_mod_off_1b1, g_intel_mod_id_1b1, g_intel_mod1b1_cache);
}

static int64_t __fastcall HelperGetCountryIntelMod1AF(const uint8_t* target_country) noexcept {
    return EvalCountryIntelModFast(target_country, g_country_intel_mod_off_1af, g_intel_mod_id_1af, g_intel_mod1af_cache);
}

static bool InstallIntelCalcMax1B1Stub(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x460u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;
    size_t   site_off = 0u;
    uint32_t mod_off  = 0u;
    int32_t  mod_id   = 0;
    for (size_t i = 0x100u; i + 28u <= sizeof(buf); ++i) {
        // 49 8D 8E <mod_off:u32> 41 B8 <mod_id:u32> 48 8D 95 <disp:u32> E8 <rel32> 48 8B 30
        if (buf[i] == 0x49u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Eu &&
            buf[i + 7u] == 0x41u && buf[i + 8u] == 0xB8u &&
            buf[i + 13u] == 0x48u && buf[i + 14u] == 0x8Du && buf[i + 15u] == 0x95u &&
            buf[i + 20u] == 0xE8u &&
            buf[i + 25u] == 0x48u && buf[i + 26u] == 0x8Bu && buf[i + 27u] == 0x30u) {
            std::memcpy(&mod_off, buf + i + 3u, 4u);
            std::memcpy(&mod_id,  buf + i + 9u, 4u);
            if (mod_off >= 0x2000u && mod_off <= 0x6000u && mod_id > 0 && mod_id < 0x10000) {
                site_off = i;
                break;
            }
        }
    }
    if (site_off == 0u) return false;
    g_country_intel_mod_off_1b1 = mod_off;
    g_intel_mod_id_1b1          = mod_id;

    const uintptr_t site_va   = fn_addr + site_off;
    const uintptr_t resume_va = site_va + 28u;
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_va, 64u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t* p = stub;
    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&HelperGetCountryIntelMod1B1);
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xF1u;
    *p++ = 0x48u; *p++ = 0xB8u; std::memcpy(p, &helper_va, 8u); p += 8u;          // mov rax, helper
    *p++ = 0xFFu; *p++ = 0xD0u;                                                   // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC6u;                                     // mov rsi, rax
    if (!AppendRel32Jmp(p, resume_va)) return false;
    FlushInstructionCache(GetCurrentProcess(), stub, static_cast<SIZE_T>(p - stub));
    return perf_hook::InstallRawNear5Jump("STELLARIS_W9_IntelCalcMax1B1", site_va, buf + site_off, 7u, stub);
}

static bool InstallIntelCalcChg1AFStub(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x2C0u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;
    size_t    site_off = 0u;
    uint32_t  mod_off  = 0u;
    int32_t   mod_id   = 0;
    uintptr_t done_va  = 0u;
    for (size_t i = 0x100u; i + 48u <= sizeof(buf); ++i) {
        // 8B C3 8B 95 <cnt_off:u32> 85 D2 7E <rel8> 4C 8B 85 <keys_off:u32>
        if (buf[i] == 0x8Bu && buf[i + 1u] == 0xC3u &&
            buf[i + 2u] == 0x8Bu && buf[i + 3u] == 0x95u &&
            buf[i + 8u] == 0x85u && buf[i + 9u] == 0xD2u &&
            buf[i + 10u] == 0x7Eu &&
            buf[i + 12u] == 0x4Cu && buf[i + 13u] == 0x8Bu && buf[i + 14u] == 0x85u) {
            uint32_t cnt_off = 0u, keys_off = 0u;
            std::memcpy(&cnt_off,  buf + i + 4u, 4u);
            std::memcpy(&keys_off, buf + i + 15u, 4u);
            if (cnt_off != keys_off + 0x0Cu || keys_off < 0x2000u || keys_off > 0x6000u) continue;
            const int8_t jle_rel = static_cast<int8_t>(buf[i + 11u]);
            if (jle_rel <= 0x20) continue;
            // Find 41 81 3C 88 <mod_id:i32> (cmp dword ptr [r8 + rcx*4], mod_id)
            for (size_t k = i + 19u; k + 8u <= sizeof(buf) && k < i + 48u; ++k) {
                if (buf[k] == 0x41u && buf[k + 1u] == 0x81u && buf[k + 2u] == 0x3Cu && buf[k + 3u] == 0x88u) {
                    int32_t cand_id = 0;
                    std::memcpy(&cand_id, buf + k + 4u, 4u);
                    if (cand_id > 0 && cand_id < 0x10000) {
                        site_off = i;
                        mod_off  = keys_off - 0x10u;
                        mod_id   = cand_id;
                        done_va  = fn_addr + (i + 12u) + static_cast<intptr_t>(jle_rel);
                        break;
                    }
                }
            }
            if (site_off != 0u) break;
        }
    }
    if (site_off == 0u || done_va == 0u) return false;
    g_country_intel_mod_off_1af = mod_off;
    g_intel_mod_id_1af          = mod_id;

    const uintptr_t site_va = fn_addr + site_off;
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_va, 64u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t* p = stub;
    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&HelperGetCountryIntelMod1AF);
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE9u;                                     // mov rcx, rbp
    *p++ = 0x48u; *p++ = 0xB8u; std::memcpy(p, &helper_va, 8u); p += 8u;          // mov rax, helper
    *p++ = 0xFFu; *p++ = 0xD0u;                                                   // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC3u;                                     // mov rbx, rax
    if (!AppendRel32Jmp(p, done_va)) return false;
    FlushInstructionCache(GetCurrentProcess(), stub, static_cast<SIZE_T>(p - stub));
    return perf_hook::InstallRawNear5Jump("STELLARIS_W9_IntelCalcChg1AF", site_va, buf + site_off, 8u, stub);
}

// Per-(mgr, epoch) TLS open-addressing hash map target_id -> spynet* (eliminates O(C^2 * S) linear scans!)
struct SpyMgrMapEntry {
    uint32_t target_id;
    uint8_t* spynet;
};

struct SpyMgrTlsMap {
    uint32_t        epoch     = 0u;
    uint32_t        reset_gen = 0u;
    const uint8_t*  mgr       = nullptr;
    const uint32_t* ids_ptr   = nullptr;
    int32_t         cnt       = 0;
    uint32_t        mask      = 0u;
    std::vector<SpyMgrMapEntry> table;
};

constexpr uint32_t kSpyMgrMapSlots = 16u;
thread_local SpyMgrTlsMap t_spymgr_maps[kSpyMgrMapSlots]{};

static inline uint8_t* LookupSpyMgrTlsMap(const uint8_t* mgr,
                                          const uint8_t* target_country,
                                          uint8_t* null_spynet,
                                          uint32_t parfor_ep) noexcept {
    const uint8_t* null_country = *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);
    if (!target_country || target_country == null_country) return nullptr;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(mgr + 0x24u);
    if (cnt <= 0) return null_spynet;
    const uint32_t target_id = *reinterpret_cast<const uint32_t*>(target_country + 0x20u);
    if (target_id == 0xFFFFFFFFu || ResolvePoolHitOnly(g_country_pool_slot, target_id, 0x20u) != target_country) {
        return null_spynet;
    }
    const uint32_t* ids = *reinterpret_cast<const uint32_t* const*>(mgr + 0x18u);
    const uint8_t* sp_pool = *reinterpret_cast<const uint8_t* const*>(g_spynet_pool_slot);
    if (!ids || !sp_pool) return null_spynet;

    const uint32_t cur_gen = g_worker2322_reset_gen.load(std::memory_order_acquire);
    const uint32_t mslot   = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(mgr) >> 5u) * 2654435761u) & (kSpyMgrMapSlots - 1u);
    SpyMgrTlsMap& mp       = t_spymgr_maps[mslot];
    if (mp.epoch != parfor_ep || mp.reset_gen != cur_gen || mp.mgr != mgr || mp.ids_ptr != ids || mp.cnt != cnt) {
        uint32_t cap = 16u;
        const uint32_t need = static_cast<uint32_t>(cnt) * 2u;
        while (cap < need && cap < 65536u) cap <<= 1u;
        if (cap < need) return nullptr;
        mp.table.assign(cap, SpyMgrMapEntry{0xFFFFFFFFu, nullptr});
        mp.mask      = cap - 1u;
        mp.epoch     = parfor_ep;
        mp.reset_gen = cur_gen;
        mp.mgr       = mgr;
        mp.ids_ptr   = ids;
        mp.cnt       = cnt;

        const uint32_t sp_cap  = *reinterpret_cast<const uint32_t*>(sp_pool + 0x20u);
        const uint8_t* sp_ents = *reinterpret_cast<const uint8_t* const*>(sp_pool + 0x18u);
        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t sid  = ids[i];
            const uint32_t sidx = sid & 0xFFFFFFu;
            uint8_t* net = null_spynet;
            if (sidx < sp_cap) {
                uint8_t* cand = *reinterpret_cast<uint8_t* const*>(sp_ents + static_cast<size_t>(sidx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == sid) net = cand;
            }
            const uint32_t tid = *reinterpret_cast<const uint32_t*>(net + 0x1Cu);
            if (tid == 0xFFFFFFFFu) continue;
            uint32_t slot = (tid * 2654435761u) & mp.mask;
            while (mp.table[slot].target_id != 0xFFFFFFFFu) {
                if (mp.table[slot].target_id == tid) break; // preserve exact first-match order!
                slot = (slot + 1u) & mp.mask;
            }
            if (mp.table[slot].target_id == 0xFFFFFFFFu) {
                mp.table[slot].target_id = tid;
                mp.table[slot].spynet    = net;
            }
        }
    }

    uint32_t slot = (target_id * 2654435761u) & mp.mask;
    while (mp.table[slot].target_id != 0xFFFFFFFFu) {
        if (mp.table[slot].target_id == target_id) return mp.table[slot].spynet;
        slot = (slot + 1u) & mp.mask;
    }
    return null_spynet;
}

static inline uint8_t* ComputeSpyNetworkInline(const uint8_t* mgr,
                                               const uint8_t* target_country,
                                               uint8_t* null_spynet) noexcept {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(mgr + 0x24u);
    if (cnt <= 0) return null_spynet;

    const uint8_t* sp_pool      = *reinterpret_cast<const uint8_t* const*>(g_spynet_pool_slot);
    const uint8_t* null_country = *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);

    // For non-null target_country: Resolve(CountryPool, net+0x1C) == target_country iff
    // target_country is live in CountryPool at its own id and net+0x1C == target_country+0x20.
    if (target_country != null_country) {
        if (!target_country) return null_spynet;
        const uint32_t target_id = *reinterpret_cast<const uint32_t*>(target_country + 0x20u);
        if (ResolvePoolHitOnly(g_country_pool_slot, target_id, 0x20u) != target_country) {
            return null_spynet;
        }
        if (!sp_pool) return null_spynet;

        const uint32_t* ids     = *reinterpret_cast<const uint32_t* const*>(mgr + 0x18u);
        const uint32_t  sp_cap  = *reinterpret_cast<const uint32_t*>(sp_pool + 0x20u);
        const uint8_t*  sp_ents = *reinterpret_cast<const uint8_t* const*>(sp_pool + 0x18u);

        for (int32_t i = 0; i < cnt; ++i) {
            if (i + 2 < cnt) {
                const uint32_t pf_idx = ids[i + 2] & 0xFFFFFFu;
                if (pf_idx < sp_cap) {
                    _mm_prefetch(reinterpret_cast<const char*>(sp_ents + static_cast<size_t>(pf_idx) * 16u + 8u), _MM_HINT_T0);
                }
            }
            const uint32_t sid  = ids[i];
            const uint32_t sidx = sid & 0xFFFFFFu;
            uint8_t* net = null_spynet;
            if (sidx < sp_cap) {
                uint8_t* cand = *reinterpret_cast<uint8_t* const*>(sp_ents + static_cast<size_t>(sidx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == sid) net = cand;
            }
            if (*reinterpret_cast<const uint32_t*>(net + 0x1Cu) == target_id) {
                return net;
            }
        }
        return null_spynet;
    }

    // Inline target_country == null_country scan (100% bit-exact to 0x0BA4CD0..0x0BA4D86)
    if (!sp_pool) return null_spynet;
    const uint32_t* ids     = *reinterpret_cast<const uint32_t* const*>(mgr + 0x18u);
    const uint32_t  sp_cap  = *reinterpret_cast<const uint32_t*>(sp_pool + 0x20u);
    const uint8_t*  sp_ents = *reinterpret_cast<const uint8_t* const*>(sp_pool + 0x18u);
    const uint8_t*  c_pool  = *reinterpret_cast<const uint8_t* const*>(g_country_pool_slot);

    if (!c_pool) {
        const uint32_t sid  = ids[0];
        const uint32_t sidx = sid & 0xFFFFFFu;
        if (sidx < sp_cap) {
            uint8_t* cand = *reinterpret_cast<uint8_t* const*>(sp_ents + static_cast<size_t>(sidx) * 16u + 8u);
            if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == sid) return cand;
        }
        return null_spynet;
    }

    const uint32_t c_cap  = *reinterpret_cast<const uint32_t*>(c_pool + 0x20u);
    const uint8_t* c_ents = *reinterpret_cast<const uint8_t* const*>(c_pool + 0x18u);

    // Pre-check whether null_spynet->0x1C resolves to null_country (always true in vanilla: 0xFFFFFFFF misses c_pool)
    bool null_spynet_is_null_c = true;
    {
        const uint32_t ncid  = *reinterpret_cast<const uint32_t*>(null_spynet + 0x1Cu);
        const uint32_t ncidx = ncid & 0xFFFFFFu;
        if (ncidx < c_cap) {
            const uint8_t* nc = *reinterpret_cast<const uint8_t* const*>(c_ents + static_cast<size_t>(ncidx) * 16u + 8u);
            if (nc && *reinterpret_cast<const uint32_t*>(nc + 0x20u) == ncid && nc != null_country) {
                null_spynet_is_null_c = false;
            }
        }
    }

    for (int32_t i = 0; i < cnt; ++i) {
        if (i + 2 < cnt) {
            const uint32_t pf_idx = ids[i + 2] & 0xFFFFFFu;
            if (pf_idx < sp_cap) {
                _mm_prefetch(reinterpret_cast<const char*>(sp_ents + static_cast<size_t>(pf_idx) * 16u + 8u), _MM_HINT_T0);
            }
        }
        const uint32_t sid  = ids[i];
        const uint32_t sidx = sid & 0xFFFFFFu;
        uint8_t* net = nullptr;
        if (sidx < sp_cap) {
            uint8_t* cand = *reinterpret_cast<uint8_t* const*>(sp_ents + static_cast<size_t>(sidx) * 16u + 8u);
            if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == sid) net = cand;
        }
        if (!net) {
            if (null_spynet_is_null_c) return null_spynet;
            continue;
        }
        const uint32_t cid  = *reinterpret_cast<const uint32_t*>(net + 0x1Cu);
        const uint32_t cidx = cid & 0xFFFFFFu;
        const uint8_t* cobj = nullptr;
        if (cidx < c_cap) {
            const uint8_t* cc = *reinterpret_cast<const uint8_t* const*>(c_ents + static_cast<size_t>(cidx) * 16u + 8u);
            if (cc && *reinterpret_cast<const uint32_t*>(cc + 0x20u) == cid) cobj = cc;
        }
        if (!cobj || cobj == null_country) return net;
    }
    return null_spynet;
}

uint8_t* __fastcall DetourGetSpyNetwork(const uint8_t* mgr, const uint8_t* target_country) noexcept {
    uint8_t* null_spynet = *reinterpret_cast<uint8_t* const*>(g_null_spynet_slot);
    if (!mgr) return null_spynet;

    // 2-slot TLS scope cache inside CIntelEntry::Update (keeps forward + reverse pairs without thrashing)
    if (t_intel_entry_spynet_active) {
        if (t_intel_entry_slots[0].mgr == mgr && t_intel_entry_slots[0].target == target_country) {
            return t_intel_entry_slots[0].result;
        }
        if (t_intel_entry_slots[1].mgr == mgr && t_intel_entry_slots[1].target == target_country) {
            return t_intel_entry_slots[1].result;
        }
    }

    auto store_intel_slot = [&](uint8_t* r) noexcept {
        if (t_intel_entry_spynet_active) {
            const uint8_t idx = t_intel_entry_next & 1u;
            t_intel_entry_slots[idx].mgr    = mgr;
            t_intel_entry_slots[idx].target = target_country;
            t_intel_entry_slots[idx].result = r;
            t_intel_entry_next = idx ^ 1u;
        }
    };

    // 512-slot direct-mapped TLS cache during read-only ParallelFor MT workers
    const bool parfor_on = stellaris_engine::IsParForMtActive();
    uint32_t parfor_ep   = 0u;
    uint32_t cache_slot  = 0u;
    if (parfor_on) {
        parfor_ep = stellaris_engine::GetParForMtEpoch();
        if (parfor_ep != 0u) {
            const uint64_t k1 = reinterpret_cast<uintptr_t>(mgr);
            const uint64_t k2 = reinterpret_cast<uintptr_t>(target_country);
            uint64_t h = (k1 * 0x9E3779B97F4A7C15ull) ^ ((k2 >> 4u) * 0xBF58476D1CE4E5B9ull);
            h ^= (h >> 30u);
            cache_slot = static_cast<uint32_t>(h) & (kSpyNetTlsSlots - 1u);
            const SpyNetTlsSlot& ce = t_spynet_tls.slots[cache_slot];
            if (ce.epoch == parfor_ep && ce.mgr == mgr && ce.target == target_country) {
                store_intel_slot(ce.result);
                return ce.result;
            }
        }
    }

    uint8_t* res = nullptr;
    if (parfor_on && parfor_ep != 0u) {
        res = LookupSpyMgrTlsMap(mgr, target_country, null_spynet, parfor_ep);
    }
    if (!res) {
        res = ComputeSpyNetworkInline(mgr, target_country, null_spynet);
    }

    if (parfor_on && parfor_ep != 0u) {
        SpyNetTlsSlot& ce = t_spynet_tls.slots[cache_slot];
        ce.epoch  = parfor_ep;
        ce.mgr    = mgr;
        ce.target = target_country;
        ce.result = res;
    }
    store_intel_slot(res);
    return res;
}

// CGalacticObject::HasValidStarbase (0x009635A0) Pool Dedup + ParFor Epoch Cache
using FnHasValidStarbase = uint8_t(__fastcall*)(const uint8_t* sys);
FnHasValidStarbase g_orig_has_valid_starbase = nullptr;

constexpr uint32_t kStarbaseCacheCap = 8192u;
alignas(64) std::atomic<uint32_t> g_has_starbase_cache[kStarbaseCacheCap]{};

uint8_t __fastcall DetourHasValidStarbase(const uint8_t* sys) noexcept {
    if (!sys) return 0u;
    const bool parfor_on = stellaris_engine::IsParForMtActive();
    uint32_t sidx = 0xFFFFFFFFu;
    uint32_t ep   = 0u;
    if (parfor_on) {
        sidx = *reinterpret_cast<const uint32_t*>(sys + 0x08u) & 0xFFFFFFu;
        ep   = stellaris_engine::GetParForMtEpoch();
        if (sidx < kStarbaseCacheCap && ep != 0u) {
            const uint32_t v = g_has_starbase_cache[sidx].load(std::memory_order_relaxed);
            if ((v >> 1) == ep) return static_cast<uint8_t>(v & 1u);
        }
    }

    // Single [g_sb_obj_pool_slot] lookup (eliminates 2x duplicate pool lookup in 0x09635A0!)
    const uint32_t* sbid_ptr = *reinterpret_cast<const uint32_t* const*>(sys + 0x630u);
    const uint8_t* sb = sbid_ptr
                        ? ResolvePool(g_sb_obj_pool_slot, *sbid_ptr, 0x08u, g_null_sb_obj_slot)
                        : *reinterpret_cast<const uint8_t* const*>(g_null_sb_obj_slot);
    uint8_t res = 0u;
    if (sb && CallVtableBool(sb, 0x08u)) {
        const uint8_t* sub = *reinterpret_cast<const uint8_t* const*>(sb + 0x890u);
        if (sub && CallVtableBool(sub, 0x08u)) {
            const uint8_t* sub2 = *reinterpret_cast<const uint8_t* const*>(sub + 0x140u);
            if (sub2 && CallVtableBool(sub2, 0x08u)) res = 1u;
        }
    }

    if (parfor_on && sidx < kStarbaseCacheCap && ep != 0u) {
        g_has_starbase_cache[sidx].store((ep << 1) | static_cast<uint32_t>(res), std::memory_order_relaxed);
    }
    return res;
}

// CModifierNode::AddDependent (0x002C95B0): RW lock at [parent+0x124] uses bit 0 = writer,
// bits 1..31 = reader count (+2/-2); probe [parent+0x128] under shared read lock first.
using FnModNodeAddDep = void(__fastcall*)(uint8_t* child, uint8_t* parent);
FnModNodeAddDep g_orig_modnode_add_dep = nullptr;

static inline void AcquireModNodeReadLock(volatile long* rw) noexcept {
    for (;;) {
        while ((*rw & 1L) != 0L) _mm_pause();
        if ((_InterlockedExchangeAdd(rw, 2L) & 1L) == 0L) return;
        _InterlockedExchangeAdd(rw, -2L);
        _mm_pause();
    }
}

static inline void ReleaseModNodeReadLock(volatile long* rw) noexcept {
    _InterlockedExchangeAdd(rw, -2L);
}

void __fastcall DetourModNodeAddDep(uint8_t* child, uint8_t* parent) noexcept {
    if (!child || !parent) return;
    if (*reinterpret_cast<const uint32_t*>(parent + 0x08u) == 0xFFFFFFFFu) return;

    const uint32_t child_id = *reinterpret_cast<const uint32_t*>(child + 0x08u);
    const uint32_t h        = Fnv1a32U32(child_id);
    volatile long* rwlock   = reinterpret_cast<volatile long*>(parent + 0x124u);

    AcquireModNodeReadLock(rwlock);
    const uint8_t* const tbl  = parent + 0x128u;
    const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(tbl + 0x08u);
    const uint32_t       mask = *reinterpret_cast<const uint32_t*>(tbl + 0x14u);
    bool found = false;
    if (data && mask > 0u) {
        const uint8_t* slot = data + (static_cast<size_t>(h & mask) << 3);
        uint8_t psl = 1u;
        while (slot[0] != 0xFFu && static_cast<int8_t>(slot[0]) >= static_cast<int8_t>(psl)) {
            if (*reinterpret_cast<const uint32_t*>(slot + 4u) == child_id) {
                found = true;
                break;
            }
            slot += 8u;
            ++psl;
        }
    }
    ReleaseModNodeReadLock(rwlock);

    if (found) return;
    g_orig_modnode_add_dep(child, parent);
}

FnCloakDetLookup g_orig_cloak_det_lookup = nullptr;

uint32_t __fastcall DetourCloakDetLookup(const void* map_ptr, uint32_t sys_id) noexcept {
    if (sys_id == 0xFFFFFFFFu || !map_ptr) return 0u;
    const auto* m = static_cast<const uint8_t*>(map_ptr);
    if (*reinterpret_cast<const int32_t*>(m + 0x38u) <= 0) return 0u;

    // L1 dense array hit during 0x00820130 UpdateSystemAccessAndStatusCache)!
    uint32_t tls_val = 0u;
    if (stellaris_lategame::LookupCloakDetTls(map_ptr, sys_id, tls_val)) {
        return tls_val;
    }

    // In-register 4-byte FNV-1a + Robin-Hood probe (ZERO cold end() sentinel deref on miss!)
    const uint32_t h       = Fnv1a32U32(sys_id);
    const uint32_t mask    = *reinterpret_cast<const uint32_t*>(m + 0x3Cu);
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(m + 0x30u);
    if (!buckets || mask == 0u) return 0u;
    const size_t   idx     = static_cast<size_t>(h & mask);
    const uint8_t* p       = buckets + idx * 12u;

    uint8_t dist = 1u;
    while (*p != 0xFFu && static_cast<int8_t>(*p) >= static_cast<int8_t>(dist)) {
        if (*reinterpret_cast<const uint32_t*>(p + 4u) == sys_id) {
            return *reinterpret_cast<const uint32_t*>(p + 8u);
        }
        p += 12u;
        ++dist;
    }
    return 0u;
}

// Dynamically extract & verify all 3x4 movdqa IDs, 3 extra IDs ([rbp-0x10]), and starbase penalty ID (helper callee).
// Fail-closed: returns false if any ID or callee pattern cannot be decoded cleanly.
bool ExtractW8RegenModIds(uintptr_t fn_addr) noexcept {
    if (!fn_addr || fn_addr <= g_host_base) return false;
    uint8_t buf[0x190u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    int32_t decoded_ids[3][4]{};
    int32_t decoded_extra[3]{};
    int found_xmm   = 0;
    int found_extra = 0;
    uintptr_t helper_va = 0u;

    for (size_t i = 0u; i + 8u <= sizeof(buf); ++i) {
        if (found_xmm < 3 &&
            buf[i] == 0x66u && buf[i + 1u] == 0x0Fu && buf[i + 2u] == 0x6Fu && buf[i + 3u] == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 4u, 4u);
            const uintptr_t data_va = fn_addr + i + 8u + static_cast<intptr_t>(disp);
            int32_t ids[4]{};
            if (perf_hook::SafeReadBytes(data_va, ids, sizeof(ids))) {
                bool ok_ids = true;
                for (int q = 0; q < 4; ++q) {
                    if (ids[q] <= 0 || ids[q] >= 0x10000) ok_ids = false;
                    decoded_ids[found_xmm][q] = ids[q];
                }
                if (ok_ids) ++found_xmm;
            }
        }
        // C7 45 F0 <imm32> (mov dword ptr [rbp-0x10], imm32) + E8 <rel32> (call helper_va)
        if (found_extra < 3 && i + 12u <= sizeof(buf) &&
            buf[i] == 0xC7u && buf[i + 1u] == 0x45u && buf[i + 2u] == 0xF0u && buf[i + 7u] == 0xE8u) {
            int32_t eid   = 0;
            int32_t cdisp = 0;
            std::memcpy(&eid, buf + i + 3u, 4u);
            std::memcpy(&cdisp, buf + i + 8u, 4u);
            const uintptr_t cal = fn_addr + i + 12u + static_cast<intptr_t>(cdisp);
            if (eid > 0 && eid < 0x10000 && cal > g_host_base) {
                if (helper_va == 0u) {
                    helper_va = cal;
                } else if (helper_va != cal) {
                    return false;
                }
                decoded_extra[found_extra++] = eid;
            }
        }
    }
    if (found_xmm != 3 || found_extra != 3 || helper_va == 0u) return false;

    // Decode CModifier::GetValue VA (`44 8B 45 40` -> E8) then unique `41 B8 <id>` calling it.
    const uint32_t helper_rva = static_cast<uint32_t>(helper_va - g_host_base);
    uint32_t hb = 0u, he = 0u;
    size_t hread = 0x600u;
    if (g_pdata_index.LookupRange(helper_rva, hb, he) && hb == helper_rva && he > hb) {
        const size_t exact_sz = static_cast<size_t>(he - hb);
        if (exact_sz < 0x100u || exact_sz > 0x1000u) return false;
        hread = exact_sz;
    }
    std::vector<uint8_t> hbuf(hread, 0u);
    if (!perf_hook::SafeReadBytes(helper_va, hbuf.data(), hread)) return false;

    uintptr_t get_mod_va = 0u;
    for (size_t i = 0u; i + 20u <= hread; ++i) {
        if (hbuf[i] == 0x44u && hbuf[i + 1u] == 0x8Bu && hbuf[i + 2u] == 0x45u && hbuf[i + 3u] == 0x40u) {
            for (size_t k = i + 4u; k + 5u <= hread && k <= i + 24u; ++k) {
                if (hbuf[k] == 0xE8u) {
                    int32_t disp = 0;
                    std::memcpy(&disp, hbuf.data() + k + 1u, 4u);
                    const uintptr_t tgt = helper_va + k + 5u + static_cast<intptr_t>(disp);
                    if (tgt > g_host_base) {
                        get_mod_va = tgt;
                        break;
                    }
                }
            }
            if (get_mod_va != 0u) break;
        }
    }
    if (get_mod_va == 0u) return false;

    int32_t sb_pen_id = 0;
    int     sb_hits   = 0;
    for (size_t i = 0u; i + 12u <= hread; ++i) {
        if (hbuf[i] == 0x41u && hbuf[i + 1u] == 0xB8u) {
            int32_t cand = 0;
            std::memcpy(&cand, hbuf.data() + i + 2u, 4u);
            if (cand <= 0 || cand >= 0x10000) continue;
            for (size_t k = i + 6u; k + 5u <= hread && k <= i + 28u; ++k) {
                if (hbuf[k] == 0xE8u) {
                    int32_t disp = 0;
                    std::memcpy(&disp, hbuf.data() + k + 1u, 4u);
                    if (helper_va + k + 5u + static_cast<intptr_t>(disp) == get_mod_va) {
                        sb_pen_id = cand;
                        ++sb_hits;
                        break;
                    }
                }
            }
        }
    }
    if (sb_hits != 1 || sb_pen_id <= 0 || sb_pen_id >= 0x10000) return false;

    for (int s = 0; s < 3; ++s) {
        for (int q = 0; q < 4; ++q) {
            g_regen_ids[s][q] = decoded_ids[s][q];
        }
        g_regen_extra_ids[s] = decoded_extra[s];
    }
    g_regen_sb_penalty_id = sb_pen_id;
    return true;
}

} // namespace

bool InitWorker2322Accel(uintptr_t host_base, const Worker2322Config& cfg) {
    g_host_base = host_base;
    g_stats = Worker2322Stats{};
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;
    if (!host_base) return false;

    g_pdata_index.Init(host_base);

    g_addr_scope_change_eval  = s.rva_scope_change_eval_fn  ? (host_base + s.rva_scope_change_eval_fn)  : 0u;
    g_addr_exists_trig_eval   = s.rva_exists_trig_eval_fn   ? (host_base + s.rva_exists_trig_eval_fn)   : 0u;
    g_addr_trig_eval_profiled = s.rva_trigger_eval_profiled ? (host_base + s.rva_trigger_eval_profiled) : 0u;
    g_addr_trig_check_scope   = s.rva_trigger_check_scope   ? (host_base + s.rva_trigger_check_scope)   : 0u;
    g_addr_and_trig_eval      = s.rva_and_trigger_eval      ? (host_base + s.rva_and_trigger_eval)      : 0u;
    g_addr_or_trig_eval       = s.rva_or_trigger_eval       ? (host_base + s.rva_or_trigger_eval)       : 0u;
    g_addr_nor_trig_eval      = s.rva_nor_trigger_eval      ? (host_base + s.rva_nor_trigger_eval)      : 0u;
    g_addr_scripted_trig_eval = s.rva_scripted_trigger_eval ? (host_base + s.rva_scripted_trigger_eval) : 0u;
    g_addr_scope_vtbl_a       = s.rva_event_scope_vtbl_a    ? (host_base + s.rva_event_scope_vtbl_a)    : 0u;
    g_addr_scope_vtbl_b       = s.rva_event_scope_vtbl_b    ? (host_base + s.rva_event_scope_vtbl_b)    : 0u;
    g_addr_icf_ret_true       = s.rva_icf_ret_true_fn       ? (host_base + s.rva_icf_ret_true_fn)       : 0u;
    g_addr_is_planet_class_trig = s.rva_is_planet_class_trig_fn ? (host_base + s.rva_is_planet_class_trig_fn) : 0u;
    g_addr_has_flag_base_eval   = s.rva_has_flag_base_eval      ? (host_base + s.rva_has_flag_base_eval)      : 0u;
    g_addr_has_modifier_trig    = s.rva_has_modifier_trig_fn    ? (host_base + s.rva_has_modifier_trig_fn)    : 0u;
    g_rva_scope_get_country_fn  = s.rva_scope_get_country_fn;
    g_rva_gamerules_ptr         = s.rva_gamerules_ptr;
    g_fn_crt_new                = s.rva_crt_new_fn ? reinterpret_cast<FnCrtNew>(host_base + s.rva_crt_new_fn) : nullptr;
    g_fn_event_scope_dtor     = s.rva_event_scope_dtor_fn   ? reinterpret_cast<FnEventScopeDtor>(host_base + s.rva_event_scope_dtor_fn) : nullptr;
    g_gamestate_slot          = s.rva_gamestate_ptr         ? (host_base + s.rva_gamestate_ptr)         : 0u;
    g_country_pool_slot       = s.rva_country_pool_ptr      ? (host_base + s.rva_country_pool_ptr)      : 0u;
    g_null_country_slot       = s.rva_null_country_ptr      ? (host_base + s.rva_null_country_ptr)      : 0u;
    g_fleet_pool_slot         = s.rva_fleet_pool_ptr        ? (host_base + s.rva_fleet_pool_ptr)        : 0u;
    g_null_fleet_slot         = s.rva_null_fleet_ptr        ? (host_base + s.rva_null_fleet_ptr)        : 0u;
    g_ship_pool_slot          = s.rva_ship_pool_ptr         ? (host_base + s.rva_ship_pool_ptr)         : 0u;
    g_null_ship_slot          = s.rva_null_ship_ptr         ? (host_base + s.rva_null_ship_ptr)         : 0u;
    g_planet_pool_slot        = s.rva_resolve_scobj_pool0_ptr ? (host_base + s.rva_resolve_scobj_pool0_ptr) : 0u;
    g_null_planet_slot        = s.rva_resolve_scobj_null0_ptr ? (host_base + s.rva_resolve_scobj_null0_ptr)
                              : (s.rva_null_planet_obj_ptr    ? (host_base + s.rva_null_planet_obj_ptr)     : 0u);
    g_planet_sys_pool_slot    = s.rva_planet_sys_pool_ptr   ? (host_base + s.rva_planet_sys_pool_ptr)   : 0u;
    g_null_planet_sys_slot    = s.rva_null_planet_sys_ptr   ? (host_base + s.rva_null_planet_sys_ptr)   : 0u;
    g_popgroup_pool_slot      = s.rva_popgroup_pool_ptr     ? (host_base + s.rva_popgroup_pool_ptr)     : 0u;
    g_null_popgroup_slot      = s.rva_null_popgroup_ptr     ? (host_base + s.rva_null_popgroup_ptr)     : 0u;
    g_null_rel_holder_slot    = s.rva_null_rel_holder_ptr   ? (host_base + s.rva_null_rel_holder_ptr)   : 0u;
    g_null_country_rel_slot   = s.rva_country_rel_null      ? (host_base + s.rva_country_rel_null)      : 0u;
    g_gal_pool_slot           = s.rva_galactic_obj_db       ? (host_base + s.rva_galactic_obj_db)       : 0u;
    g_null_gal_slot           = s.rva_invalid_galactic_obj  ? (host_base + s.rva_invalid_galactic_obj)  : 0u;
    g_sb_obj_pool_slot        = s.rva_sb_obj_pool_ptr       ? (host_base + s.rva_sb_obj_pool_ptr)       : 0u;
    g_null_sb_obj_slot        = s.rva_null_sb_obj_ptr       ? (host_base + s.rva_null_sb_obj_ptr)       : 0u;
    g_observer_flag_va        = s.rva_observer_flag         ? (host_base + s.rva_observer_flag)         : 0u;
    g_mod_def_db_slot         = s.rva_mod_def_db_ptr        ? (host_base + s.rva_mod_def_db_ptr)        : 0u;
    g_script_prof_flag_ptr    = s.rva_script_profiler_flag
                                ? reinterpret_cast<const uint8_t*>(host_base + s.rva_script_profiler_flag)
                                : nullptr;

    // Auto-decode runtime scope-link token IDs from ResolveScopeLink BEFORE installing any hooks
    if (s.rva_resolve_scope_link_fn) {
        const uintptr_t res_va = host_base + s.rva_resolve_scope_link_fn;
        const uint32_t res_rva = s.rva_resolve_scope_link_fn;
        uint32_t rb = 0u, re = 0u;
        size_t res_sz = 0x5600u;
        if (g_pdata_index.LookupRange(res_rva, rb, re) && rb == res_rva && re > rb) {
            const size_t exact_sz = static_cast<size_t>(re - rb);
            if (exact_sz >= 0x1000u && exact_sz <= 0xC000u) res_sz = exact_sz;
        }
        uint8_t* const rbuf = new (std::nothrow) uint8_t[res_sz];
        if (rbuf) {
            if (perf_hook::SafeReadBytes(res_va, rbuf, res_sz)) {
                auto rd_u32 = [](const uint8_t* p) noexcept -> uint32_t {
                    uint32_t v = 0u; std::memcpy(&v, p, 4u); return v;
                };
                auto rd_i32 = [](const uint8_t* p) noexcept -> int32_t {
                    int32_t v = 0; std::memcpy(&v, p, 4u); return v;
                };
                uint32_t t_this = 0xFFFFFFFFu, t_root = 0xFFFFFFFFu, t_prev = 0xFFFFFFFFu;
                uint32_t t_from = 0xFFFFFFFFu, t_owner = 0xFFFFFFFFu;
                uint32_t t_fromfrom = 0xFFFFFFFFu, t_prev2 = 0xFFFFFFFFu, t_prev3 = 0xFFFFFFFFu, t_prev4 = 0xFFFFFFFFu;
                for (size_t i = 0x20u; i + 45u <= res_sz; ++i) {
                    if (t_this == 0xFFFFFFFFu &&
                        rbuf[i] == 0x81u && rbuf[i + 1u] == 0xE9u &&
                        rbuf[i + 6u] == 0x83u && rbuf[i + 7u] == 0xF9u &&
                        rbuf[i + 9u] == 0x0Fu && rbuf[i + 10u] == 0x87u &&
                        rbuf[i + 15u] == 0x48u && rbuf[i + 16u] == 0x63u && rbuf[i + 17u] == 0xC1u &&
                        rbuf[i + 18u] == 0x48u && rbuf[i + 19u] == 0x8Du && rbuf[i + 20u] == 0x15u &&
                        rbuf[i + 25u] == 0x0Fu && rbuf[i + 26u] == 0xB6u && rbuf[i + 27u] == 0x84u && rbuf[i + 28u] == 0x02u &&
                        rbuf[i + 33u] == 0x8Bu && rbuf[i + 34u] == 0x8Cu && rbuf[i + 35u] == 0x82u &&
                        rbuf[i + 40u] == 0x48u && rbuf[i + 41u] == 0x03u && rbuf[i + 42u] == 0xCAu &&
                        rbuf[i + 43u] == 0xFFu && rbuf[i + 44u] == 0xE1u) {
                        const uint32_t base_tok = rd_u32(rbuf + i + 2u);
                        const uint32_t max_off  = static_cast<uint32_t>(rbuf[i + 8u]);
                        const int64_t  lea_rva  = static_cast<int64_t>(res_rva) + static_cast<int64_t>(i) + 25 +
                                                  static_cast<int64_t>(rd_i32(rbuf + i + 21u));
                        const uint32_t idx_rva  = rd_u32(rbuf + i + 29u);
                        const uint32_t tbl_rva  = rd_u32(rbuf + i + 36u);
                        if (lea_rva == 0 && max_off <= 0xFFu) {
                            uint8_t idx_bytes[256]{};
                            if (perf_hook::SafeReadBytes(host_base + idx_rva, idx_bytes, static_cast<size_t>(max_off) + 1u)) {
                                for (uint32_t k = 0u; k <= max_off; ++k) {
                                    uint32_t tgt_rva = 0u;
                                    const uintptr_t entry_va = host_base + tbl_rva + static_cast<size_t>(idx_bytes[k]) * 4u;
                                    if (!perf_hook::SafeReadBytes(entry_va, &tgt_rva, 4u)) continue;
                                    if (tgt_rva < res_rva || tgt_rva + 12u > res_rva + static_cast<uint32_t>(res_sz)) continue;
                                    const uint8_t* tb = rbuf + (tgt_rva - res_rva);
                                    if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0xD6u &&
                                        tb[3] == 0x48u && tb[4] == 0x8Bu && tb[5] == 0xCEu && tb[6] == 0xE8u) {
                                        t_this = base_tok + k;
                                    } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x56u && tb[3] == 0x30u &&
                                               tb[4] == 0x48u && tb[5] == 0x8Bu && tb[6] == 0xCEu && tb[7] == 0xE8u) {
                                        t_root = base_tok + k;
                                    } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x56u && tb[3] == 0x40u &&
                                               tb[4] == 0x4Cu && tb[5] == 0x3Bu && tb[6] == 0xF2u) {
                                        t_prev = base_tok + k;
                                    } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x56u && tb[3] == 0x38u &&
                                               tb[4] == 0x4Cu && tb[5] == 0x3Bu && tb[6] == 0xF2u) {
                                        t_from = base_tok + k;
                                    } else if (tb[0] == 0x49u && tb[1] == 0x8Bu && tb[2] == 0x46u && tb[3] == 0x08u &&
                                               tb[4] == 0x48u && tb[5] == 0x3Du && tb[6] == 0x00u && tb[7] == 0x00u &&
                                               tb[8] == 0x10u && tb[9] == 0x00u) {
                                        t_owner = base_tok + k;
                                    }
                                }
                            }
                        }
                    }
                    if (t_fromfrom == 0xFFFFFFFFu &&
                        rbuf[i] == 0x81u && rbuf[i + 1u] == 0xE9u &&
                        rbuf[i + 6u] == 0x74u &&
                        rbuf[i + 8u] == 0x83u && rbuf[i + 9u] == 0xE9u && rbuf[i + 10u] == 0x01u && rbuf[i + 11u] == 0x74u &&
                        rbuf[i + 13u] == 0x83u && rbuf[i + 14u] == 0xE9u && rbuf[i + 15u] == 0x01u && rbuf[i + 16u] == 0x74u &&
                        rbuf[i + 18u] == 0x83u && rbuf[i + 19u] == 0xF9u && rbuf[i + 20u] == 0x01u &&
                        rbuf[i + 21u] == 0x0Fu && rbuf[i + 22u] == 0x85u &&
                        rbuf[i + 27u] == 0x49u && rbuf[i + 28u] == 0x8Bu && rbuf[i + 29u] == 0x46u && rbuf[i + 30u] == 0x40u &&
                        rbuf[i + 31u] == 0x48u && rbuf[i + 32u] == 0x8Bu && rbuf[i + 33u] == 0x48u && rbuf[i + 34u] == 0x40u &&
                        rbuf[i + 35u] == 0x48u && rbuf[i + 36u] == 0x8Bu && rbuf[i + 37u] == 0x41u && rbuf[i + 38u] == 0x40u &&
                        rbuf[i + 39u] == 0x48u && rbuf[i + 40u] == 0x8Bu && rbuf[i + 41u] == 0x50u && rbuf[i + 42u] == 0x40u) {
                        const uint32_t b2 = rd_u32(rbuf + i + 2u);
                        t_fromfrom = b2;
                        t_prev2    = b2 + 1u;
                        t_prev3    = b2 + 2u;
                        t_prev4    = b2 + 3u;
                    }
                }
                if (t_this != 0xFFFFFFFFu && t_root != 0xFFFFFFFFu &&
                    t_prev != 0xFFFFFFFFu && t_from != 0xFFFFFFFFu && t_owner != 0xFFFFFFFFu) {
                    g_rt_tok_this     = t_this;
                    g_rt_tok_root     = t_root;
                    g_rt_tok_prev     = t_prev;
                    g_rt_tok_from     = t_from;
                    g_rt_tok_owner    = t_owner;
                    g_rt_tok_fromfrom = t_fromfrom;
                    g_rt_tok_prev2    = t_prev2;
                    g_rt_tok_prev3    = t_prev3;
                    g_rt_tok_prev4    = t_prev4;
                }
            }
            delete[] rbuf;
        }
    }

    g_bad_callee_cnt = 0u;
    auto add_bad = [](uint32_t rva) noexcept {
        if (rva != 0u && g_bad_callee_cnt < kBadCalleeMax) g_bad_callee_rvas[g_bad_callee_cnt++] = rva;
    };
    add_bad(s.rva_resolve_scope_link_fn);
    add_bad(s.rva_trigger_eval_profiled);
    add_bad(s.rva_scope_change_eval_fn);
    add_bad(s.rva_event_scope_copyctor_fn);
    add_bad(s.rva_event_scope_assign_fn);
    add_bad(s.rva_event_scope_dtor_fn);
    add_bad(s.rva_event_scope_free_ext_fn);
    add_bad(s.rva_smallarr_saved_dtor_fn);
    add_bad(s.rva_mtth_eval_list);
    add_bad(s.rva_varval_get_int_fn);
    add_bad(s.rva_varval_get_fixed_fn);
    add_bad(s.rva_varval_check_3b40_fn);
    add_bad(s.rva_varval_get_fixed2_fn);
    add_bad(s.rva_collect_known_rel_ids_fn);

    // Opinion Trigger fast path + Bilinear Loop + CountMutualRivals bitset
    if (cfg.opinion_bilinear_opt && s.rva_opmod_eval_trig_fn && s.near_opmod_eval_trig_fn >= 5u &&
        s.rva_opmod_eval_val_fn && s.rva_opmod_db_ptr) {
        if (!g_op_mask_a) g_op_mask_a = new (std::nothrow) OpUnaryMaskEntry[kOpCountryCap]();
        if (!g_op_mask_b) g_op_mask_b = new (std::nothrow) OpUnaryMaskEntry[kOpCountryCap]();
        g_fn_opmod_eval_val    = reinterpret_cast<FnOpModEvalVal>(host_base + s.rva_opmod_eval_val_fn);
        g_opmod_db_slot        = host_base + s.rva_opmod_db_ptr;
        g_opmod_zero_mtth_fold = (s.rva_mtth_eval_list != 0u) &&
                                 VerifyOpModZeroMtthFold(host_base + s.rva_opmod_eval_val_fn,
                                                         host_base + s.rva_mtth_eval_list);
        if (InstallNear5Detour("STELLARIS_W1b_OpModEvalTrig",
                                          host_base + s.rva_opmod_eval_trig_fn,
                                          s.near_opmod_eval_trig_fn,
                                          &DetourOpModEvalTrig,
                                          &g_orig_opmod_eval_trig)) {
            ++g_stats.w1b_opinion_hooks;
        }
        if (s.rva_calc_opinion_loop_site && s.rva_calc_opinion_loop_done && g_addr_scope_vtbl_a && g_addr_scope_vtbl_b) {
            if (InstallOpinionLoopStub(host_base + s.rva_calc_opinion_loop_site,
                                       host_base + s.rva_calc_opinion_loop_done)) {
                ++g_stats.w1b_opinion_hooks;
            }
        }
        if (s.rva_count_mutual_rivals_fn && s.near_count_mutual_rivals_fn >= 5u &&
            g_country_pool_slot && g_null_rel_holder_slot && g_null_country_rel_slot) {
            if (!g_rival_bitset_table) {
                g_rival_bitset_table = new (std::nothrow) RivalBitsetEntry[kOpCountryCap]();
            }
            if (g_rival_bitset_table &&
                InstallNear5Detour("STELLARIS_W1b_CountMutualRivals",
                                   host_base + s.rva_count_mutual_rivals_fn,
                                   s.near_count_mutual_rivals_fn,
                                   &DetourCountMutualRivals,
                                   &g_orig_count_mutual_rivals)) {
                ++g_stats.w1b_opinion_hooks;
            }
        }
        if (s.rva_count_ally_rivals_fn && s.near_count_ally_rivals_fn >= 5u &&
            g_country_pool_slot && g_null_rel_holder_slot && g_null_country_rel_slot) {
            if (!g_rival60_out_table) {
                g_rival60_out_table = new (std::nothrow) Rival60OutBitsetEntry[kOpCountryCap]();
            }
            if (!g_ally_list_table) {
                g_ally_list_table = new (std::nothrow) AllyListEntry[kOpCountryCap]();
            }
            if (g_rival60_out_table && g_ally_list_table &&
                InstallNear5Detour("STELLARIS_W1b_CountAllyRivals",
                                   host_base + s.rva_count_ally_rivals_fn,
                                   s.near_count_ally_rivals_fn,
                                   &DetourCountAllyRivals,
                                   &g_orig_count_ally_rivals)) {
                ++g_stats.w1b_opinion_hooks;
            }
        }
        if (s.rva_count_mutual_pacts_fn && s.near_count_mutual_pacts_fn >= 5u &&
            g_country_pool_slot && g_null_rel_holder_slot) {
            if (!g_pact_out_table) g_pact_out_table = new (std::nothrow) PactOutBitsetEntry[kOpCountryCap]();
            if (!g_pact_rel_table) g_pact_rel_table = new (std::nothrow) PactRelBitsetEntry[kOpCountryCap]();
            if (g_pact_out_table && g_pact_rel_table &&
                InstallNear5Detour("STELLARIS_W1c_CountMutualPacts",
                                   host_base + s.rva_count_mutual_pacts_fn,
                                   s.near_count_mutual_pacts_fn,
                                   &DetourCountMutualPacts,
                                   &g_orig_count_mutual_pacts)) {
                ++g_stats.w1b_opinion_hooks;
            }
        }
        if (s.rva_diplo_action_possible_fn && s.near_diplo_action_possible_fn >= 5u) {
            g_fn_diplo_action_entry = reinterpret_cast<FnDiploActionPossible>(host_base + s.rva_diplo_action_possible_fn);
            if (InstallNear5Detour("STELLARIS_W1d_DiploActionPossible",
                                   host_base + s.rva_diplo_action_possible_fn,
                                   s.near_diplo_action_possible_fn,
                                   &DetourDiploActionPossible,
                                   &g_orig_diplo_action_possible)) {
                ++g_stats.w1b_opinion_hooks;
            }
        }
        if (s.rva_make_rival_possible_fn && s.near_make_rival_possible_fn >= 5u &&
            s.rva_country_rel_lookup && s.rva_diplo_action_possible_fn &&
            g_country_pool_slot && g_null_country_slot && g_null_rel_holder_slot && g_gamestate_slot) {
            g_fn_make_rival_rel_lookup = reinterpret_cast<FnRelLookup>(host_base + s.rva_country_rel_lookup);
            if (!g_fn_diplo_action_entry) {
                g_fn_diplo_action_entry = reinterpret_cast<FnDiploActionPossible>(host_base + s.rva_diplo_action_possible_fn);
            }
            if (DecodeMakeRivalHelpers(host_base + s.rva_make_rival_possible_fn) &&
                InstallNear5Detour("STELLARIS_W1d_MakeRivalPossible",
                                   host_base + s.rva_make_rival_possible_fn,
                                   s.near_make_rival_possible_fn,
                                   &DetourMakeRivalPossible,
                                   &g_orig_make_rival_possible)) {
                ++g_stats.w1b_opinion_hooks;
            }
        }
    }

    if (cfg.casus_belli_outer_opt && s.rva_cb_potential_fn && s.near_cb_potential_fn >= 5u &&
        s.rva_cb_isvalid_fn && s.near_cb_isvalid_fn >= 5u && g_gamestate_slot) {
        if (InstallNear5Detour("STELLARIS_W2a_CbPotential",
                                          host_base + s.rva_cb_potential_fn,
                                          s.near_cb_potential_fn,
                                          &DetourCbPotential,
                                          &g_orig_cb_potential)) {
            ++g_stats.w2a_cb_hooks;
        }
        if (InstallNear5Detour("STELLARIS_W2a_CbIsValid",
                                          host_base + s.rva_cb_isvalid_fn,
                                          s.near_cb_isvalid_fn,
                                          &DetourCbIsValid,
                                          &g_orig_cb_isvalid)) {
            ++g_stats.w2a_cb_hooks;
        }
        if (s.rva_cb_outer_filter_site && s.rva_cb_outer_next_tgt) {
            if (InstallCbOuterFilterStub(host_base + s.rva_cb_outer_filter_site,
                                         host_base + s.rva_cb_outer_next_tgt)) {
                ++g_stats.w2a_cb_hooks;
            }
        }
    }

    if (cfg.decision_owner_memo && s.rva_dec_potential_fn && s.near_dec_potential_fn >= 5u &&
        s.rva_scope_get_planet_fn && s.rva_planet_sys_pool_ptr && s.rva_null_planet_sys_ptr &&
        s.rva_planet_is_occupied_fn && s.rva_buildq_pool_ptr && s.rva_null_buildq_ptr &&
        s.rva_builditem_pool_ptr && s.rva_null_builditem_ptr && s.rva_dec_item_type_desc_ptr &&
        g_country_pool_slot && g_null_country_slot && g_addr_scope_vtbl_a && g_addr_scope_vtbl_b) {
        g_fn_scope_get_planet  = reinterpret_cast<FnScopeGetPlanet>(host_base + s.rva_scope_get_planet_fn);
        g_fn_planet_is_occ     = reinterpret_cast<FnPlanetIsOcc>(host_base + s.rva_planet_is_occupied_fn);
        g_planet_sys_pool_slot = host_base + s.rva_planet_sys_pool_ptr;
        g_null_planet_sys_slot = host_base + s.rva_null_planet_sys_ptr;
        g_buildq_pool_slot     = host_base + s.rva_buildq_pool_ptr;
        g_null_buildq_slot     = host_base + s.rva_null_buildq_ptr;
        g_builditem_pool_slot  = host_base + s.rva_builditem_pool_ptr;
        g_null_builditem_slot  = host_base + s.rva_null_builditem_ptr;
        g_dec_item_type_desc   = host_base + s.rva_dec_item_type_desc_ptr;
        if (InstallNear5Detour("STELLARIS_W2b_DecPotential",
                                          host_base + s.rva_dec_potential_fn,
                                          s.near_dec_potential_fn,
                                          &DetourDecPotential,
                                          &g_orig_dec_potential)) {
            g_stats.w2b_dec_hooked = true;
            if (cfg.decision_is_allowed_opt && s.rva_dec_is_allowed_fn && s.near_dec_is_allowed_fn >= 5u) {
                if (InstallNear5Detour("STELLARIS_W2b_DecIsAllowed",
                                       host_base + s.rva_dec_is_allowed_fn,
                                       s.near_dec_is_allowed_fn,
                                       &DetourDecIsAllowed,
                                       &g_orig_dec_is_allowed)) {
                    g_stats.w2b_dec_allowed_hooked = true;
                }
            }
        }

        // CAIInteriorMinister::EnactDecisions + PlanetLambda country-first prefilter + planet-class bucketing
        if (!g_is_pclass_dyn_ready && s.rva_is_planet_class_trig_fn) {
            InitIsPlanetClassDynamicBitset(host_base + s.rva_is_planet_class_trig_fn);
        }
        if (s.rva_ai_enact_decs_fn && s.near_ai_enact_decs_fn >= 5u &&
            s.rva_ai_enact_dec_lambda_fn && s.near_ai_enact_dec_lambda_fn >= 5u &&
            g_planet_pool_slot && g_null_planet_slot) {
            const uintptr_t tb_addr = DecodeEnactTieBreakFn(host_base + s.rva_ai_enact_dec_lambda_fn);
            if (tb_addr != 0u) {
                g_fn_enact_tiebreak = reinterpret_cast<FnEnactTieBreak>(tb_addr);
                if (InstallNear5Detour("STELLARIS_C1_EnactDecisions",
                                       host_base + s.rva_ai_enact_decs_fn,
                                       s.near_ai_enact_decs_fn,
                                       &DetourEnactDecisions,
                                       &g_orig_enact_decs)) {
                    ++g_stats.w2a_cb_hooks;
                    if (InstallNear5Detour("STELLARIS_C1_EnactDecisionsLambda",
                                           host_base + s.rva_ai_enact_dec_lambda_fn,
                                           s.near_ai_enact_dec_lambda_fn,
                                           &DetourEnactDecisionsLambda,
                                           &g_orig_enact_dec_lambda)) {
                        ++g_stats.w2a_cb_hooks;
                    }
                }
            }
        }

        // CStarbaseComponent::Potential + Possible + CMegastructureType::Potential + CanBuildInSystem
        if (s.rva_sb_comp_potential_fn && s.near_sb_comp_potential_fn >= 5u) {
            const uintptr_t sb_owner_addr = DecodeSbGetOwnerFn(host_base + s.rva_sb_comp_potential_fn);
            if (sb_owner_addr != 0u) {
                g_fn_sb_get_owner = reinterpret_cast<FnSbGetOwner>(sb_owner_addr);
                if (InstallNear5Detour("STELLARIS_C6_SbCompPotential",
                                       host_base + s.rva_sb_comp_potential_fn,
                                       s.near_sb_comp_potential_fn,
                                       &DetourSbCompPotential,
                                       &g_orig_sb_comp_potential)) {
                    ++g_stats.w2a_cb_hooks;
                }
            }
        }
        if (s.rva_sb_comp_possible_fn && s.near_sb_comp_possible_fn >= 5u) {
            if (InstallNear5Detour("STELLARIS_C6_SbCompPossible",
                                   host_base + s.rva_sb_comp_possible_fn,
                                   s.near_sb_comp_possible_fn,
                                   &DetourSbCompPossible,
                                   &g_orig_sb_comp_possible)) {
                ++g_stats.w2a_cb_hooks;
            }
        }
        if (s.rva_sb_size_allow_bldg_fn && s.near_sb_size_allow_bldg_fn >= 5u) {
            const uint32_t off0 = DecodeSbSizeSlotCntOff(host_base + s.rva_sb_size_allow_bldg_fn);
            if (off0 != 0u) {
                g_sb_size_slot_cnt_off[0] = off0;
                if (InstallNear5Detour("STELLARIS_C6b_SbSizeAllowBldg",
                                       host_base + s.rva_sb_size_allow_bldg_fn,
                                       s.near_sb_size_allow_bldg_fn,
                                       &DetourSbSizeAllowBldg,
                                       &g_orig_sb_size_allow_bldg)) {
                    ++g_stats.w2a_cb_hooks;
                }
            }
        }
        if (s.rva_sb_size_allow_mod_fn && s.near_sb_size_allow_mod_fn >= 5u) {
            const uint32_t off1 = DecodeSbSizeSlotCntOff(host_base + s.rva_sb_size_allow_mod_fn);
            if (off1 != 0u) {
                g_sb_size_slot_cnt_off[1] = off1;
                if (InstallNear5Detour("STELLARIS_C6b_SbSizeAllowMod",
                                       host_base + s.rva_sb_size_allow_mod_fn,
                                       s.near_sb_size_allow_mod_fn,
                                       &DetourSbSizeAllowMod,
                                       &g_orig_sb_size_allow_mod)) {
                    ++g_stats.w2a_cb_hooks;
                }
            }
        }
        if (s.rva_sb_can_build_bldg_fn && s.near_sb_can_build_bldg_fn >= 5u && g_fn_sb_get_owner != nullptr) {
            const uintptr_t bldg_sz_va = s.rva_sb_size_allow_bldg_fn ? (host_base + s.rva_sb_size_allow_bldg_fn) : 0u;
            const uintptr_t mod_sz_va  = s.rva_sb_size_allow_mod_fn  ? (host_base + s.rva_sb_size_allow_mod_fn)  : 0u;
            if (DecodeSbCanBuildBldgHelpers(host_base + s.rva_sb_can_build_bldg_fn, bldg_sz_va, mod_sz_va) &&
                InstallNear5Detour("STELLARIS_C6b_SbCanBuildBldg",
                                   host_base + s.rva_sb_can_build_bldg_fn,
                                   s.near_sb_can_build_bldg_fn,
                                   &DetourSbCanBuildBldg,
                                   &g_orig_sb_can_build_bldg)) {
                ++g_stats.w2a_cb_hooks;
            }
        }
        if (s.rva_mega_potential_fn && s.near_mega_potential_fn >= 5u) {
            g_null_tech_mgr_slot = DecodeMegaNullTechMgrSlot(host_base + s.rva_mega_potential_fn);
            if (InstallNear5Detour("STELLARIS_C6_MegaPotential",
                                   host_base + s.rva_mega_potential_fn,
                                   s.near_mega_potential_fn,
                                   &DetourMegaPotential,
                                   &g_orig_mega_potential)) {
                ++g_stats.w2a_cb_hooks;
            }
        }
        if (s.rva_mega_can_build_sys_fn && s.near_mega_can_build_sys_fn >= 5u) {
            if (InstallNear5Detour("STELLARIS_C6_MegaCanBuildSys",
                                   host_base + s.rva_mega_can_build_sys_fn,
                                   s.near_mega_can_build_sys_fn,
                                   &DetourMegaCanBuildSys,
                                   &g_orig_mega_can_build_sys)) {
                ++g_stats.w2a_cb_hooks;
            }
        }
        if (s.rva_mega_ai_plan_fn && s.near_mega_ai_plan_fn >= 5u) {
            if (InstallNear5Detour("STELLARIS_C6c_MegaAiPlan",
                                   host_base + s.rva_mega_ai_plan_fn,
                                   s.near_mega_ai_plan_fn,
                                   &DetourMegaAiPlan,
                                   &g_orig_mega_ai_plan)) {
                ++g_stats.w2a_cb_hooks;
                if (s.rva_mega_ship_cands_fn && s.near_mega_ship_cands_fn >= 5u && g_fn_crt_new != nullptr) {
                    if (InstallNear5Detour("STELLARIS_C6c_MegaShipCands",
                                           host_base + s.rva_mega_ship_cands_fn,
                                           s.near_mega_ship_cands_fn,
                                           &DetourMegaShipCands,
                                           &g_orig_mega_ship_cands)) {
                        ++g_stats.w2a_cb_hooks;
                    }
                }
                if (s.rva_mega_can_afford_fn && s.near_mega_can_afford_fn >= 5u) {
                    if (InstallNear5Detour("STELLARIS_C6c_MegaCanAfford",
                                           host_base + s.rva_mega_can_afford_fn,
                                           s.near_mega_can_afford_fn,
                                           &DetourMegaCanAfford,
                                           &g_orig_mega_can_afford)) {
                        ++g_stats.w2a_cb_hooks;
                    }
                }
                if (s.rva_mega_replicate_fn && s.near_mega_replicate_fn >= 5u) {
                    if (InstallNear5Detour("STELLARIS_C6c_MegaReplicate",
                                           host_base + s.rva_mega_replicate_fn,
                                           s.near_mega_replicate_fn,
                                           &DetourMegaReplicate,
                                           &g_orig_mega_replicate)) {
                        ++g_stats.w2a_cb_hooks;
                    }
                }
                if (s.rva_mega_ai_weight_fn && s.near_mega_ai_weight_fn >= 5u) {
                    g_mega_wt_zero_fold = (s.rva_mtth_eval_list != 0u) &&
                                          VerifyMegaAiWeightZeroFold(host_base + s.rva_mega_ai_weight_fn,
                                                                     host_base + s.rva_mtth_eval_list);
                    if (InstallNear5Detour("STELLARIS_C6c_MegaAiWeight",
                                           host_base + s.rva_mega_ai_weight_fn,
                                           s.near_mega_ai_weight_fn,
                                           &DetourMegaAiWeight,
                                           &g_orig_mega_ai_weight)) {
                        ++g_stats.w2a_cb_hooks;
                    }
                }
            }
        }
        if (s.rva_mega_possible_fn && s.near_mega_possible_fn >= 5u) {
            const uintptr_t sys_chk_va = DecodeMegaPossibleSysChkFn(host_base + s.rva_mega_possible_fn);
            if (sys_chk_va != 0u) {
                g_fn_mega_sys_chk = reinterpret_cast<FnMegaSysChk>(sys_chk_va);
                if (InstallNear5Detour("STELLARIS_C6c_MegaPossible",
                                       host_base + s.rva_mega_possible_fn,
                                       s.near_mega_possible_fn,
                                       &DetourMegaPossible,
                                       &g_orig_mega_possible)) {
                    ++g_stats.w2a_cb_hooks;
                }
            }
        }
        if (s.rva_army_type_allow_fn && g_gamestate_slot) {
            if (InstallArmyTypeCountCacheStub(host_base + s.rva_army_type_allow_fn)) {
                ++g_stats.w2a_cb_hooks;
            }
        }
    }

    // CCloakingDetectionMap::Lookup (true LTCG leaf -> MUST use register-preserving wrapper!)
    // Install before fleet visibility index so it calls DetourCloakDetLookup directly without wrapper overhead.
    g_fn_cloak_det_call = s.rva_cloak_det_lookup_fn
                          ? reinterpret_cast<FnCloakDetLookup>(host_base + s.rva_cloak_det_lookup_fn) : nullptr;
    if (cfg.cloak_det_lookup_fast && s.rva_cloak_det_lookup_fn && s.near_cloak_det_lookup_fn >= 5u) {
        if (InstallNear5LeafDetour("STELLARIS_W13_CloakDetLookup",
                                              host_base + s.rva_cloak_det_lookup_fn,
                                              s.near_cloak_det_lookup_fn,
                                              &DetourCloakDetLookup,
                                              &g_orig_cloak_det_lookup)) {
            g_stats.w13_cloak_det_hooked = true;
            g_fn_cloak_det_call = &DetourCloakDetLookup;
        }
    }

    if (cfg.vis_fleets_csr_index && s.rva_vis_fleets_fn && s.near_vis_fleets_fn >= 5u &&
        s.rva_vis_fleets_parfor_fn && s.near_vis_fleets_parfor_fn >= 5u &&
        s.rva_can_see_fleet_fn && s.rva_fleet_get_eff_sys_fn && s.rva_country_get_rel_flags_fn &&
        s.rva_fleet_is_uncloaked_fn && s.rva_u32_arr_insert_fn && g_fn_cloak_det_call &&
        g_gamestate_slot && g_fleet_pool_slot && g_gal_pool_slot && g_null_gal_slot &&
        g_country_pool_slot && g_null_country_slot && g_observer_flag_va) {
        g_fn_can_see_fleet         = reinterpret_cast<FnCanSeeFleet>(host_base + s.rva_can_see_fleet_fn);
        g_fn_fleet_get_eff_sys     = reinterpret_cast<FnFleetGetEffSys>(host_base + s.rva_fleet_get_eff_sys_fn);
        g_fn_country_get_rel_flags = reinterpret_cast<FnGetRelFlags>(host_base + s.rva_country_get_rel_flags_fn);
        g_fn_fleet_is_uncloaked    = reinterpret_cast<FnFleetIsUncloaked>(host_base + s.rva_fleet_is_uncloaked_fn);
        g_fn_u32_arr_insert        = reinterpret_cast<FnU32ArrInsert>(host_base + s.rva_u32_arr_insert_fn);
        if (InstallNear5Detour("STELLARIS_W3_VisFleetsParFor",
                                          host_base + s.rva_vis_fleets_parfor_fn,
                                          s.near_vis_fleets_parfor_fn,
                                          &DetourVisFleetsParFor,
                                          &g_orig_vis_parfor)) {
            ++g_stats.w3_vis_csr_hooks;
            if (InstallNear5Detour("STELLARIS_W3_VisFleets",
                                              host_base + s.rva_vis_fleets_fn,
                                              s.near_vis_fleets_fn,
                                              &DetourVisFleets,
                                              &g_orig_vis_fleets)) {
                ++g_stats.w3_vis_csr_hooks;
            }
        }
    }

    // ResolveScopeLink + CScopeChangeTrigger + CExistsTrigger
    if (cfg.scope_link_fast_path && s.rva_resolve_scope_link_fn && s.near_resolve_scope_link_fn >= 5u &&
        g_addr_scope_vtbl_a && g_addr_scope_vtbl_b && g_country_pool_slot && g_null_country_slot) {
        if (s.rva_event_scope_isvalid_fn) {
            g_fn_scope_isvalid = reinterpret_cast<FnScopeIsValid>(host_base + s.rva_event_scope_isvalid_fn);
        }
        if (InstallNear5Detour("STELLARIS_W4_ResolveScopeLink",
                                          host_base + s.rva_resolve_scope_link_fn,
                                          s.near_resolve_scope_link_fn,
                                          &DetourResolveScopeLink,
                                          &g_orig_resolve_scope_link)) {
            ++g_stats.w4_scope_hooks;
            if (s.rva_scope_change_eval_fn && s.near_scope_change_eval_fn >= 5u && g_fn_scope_isvalid) {
                if (InstallNear5Detour("STELLARIS_W4_ScopeChangeEval",
                                                  host_base + s.rva_scope_change_eval_fn,
                                                  s.near_scope_change_eval_fn,
                                                  &DetourScopeChangeEval,
                                                  &g_orig_scope_change_eval)) {
                    ++g_stats.w4_scope_hooks;
                }
            }
            if (s.rva_exists_trig_eval_fn && s.near_exists_trig_eval_fn >= 5u && g_fn_scope_isvalid) {
                if (InstallNear5Detour("STELLARIS_W4_ExistsTrigEval",
                                                  host_base + s.rva_exists_trig_eval_fn,
                                                  s.near_exists_trig_eval_fn,
                                                  &DetourExistsTrigEval,
                                                  &g_orig_exists_trig_eval)) {
                    ++g_stats.w4_scope_hooks;
                }
            }
            // ResolveDynamicFlagId TLS positive + negative cache + direct 0x01C37E30 lookup
            if (s.rva_resolve_dyn_flag_fn && s.near_resolve_dyn_flag_fn >= 5u && g_fn_scope_isvalid) {
                DecodeFlagLookupHelpers(host_base + s.rva_resolve_dyn_flag_fn);
                if (InstallNear5Detour("STELLARIS_C4_ResolveDynFlag",
                                       host_base + s.rva_resolve_dyn_flag_fn,
                                       s.near_resolve_dyn_flag_fn,
                                       &DetourResolveDynFlag,
                                       &g_orig_resolve_dyn_flag)) {
                    ++g_stats.w4_scope_hooks;
                }
            }
        }
        // CIsPlanetClassTrigger::Evaluate static planet-scope fast-path
        if (s.rva_is_planet_class_trig_fn && s.near_is_planet_class_trig_fn >= 5u &&
            g_planet_pool_slot && g_null_planet_slot &&
            (g_is_pclass_dyn_ready || InitIsPlanetClassDynamicBitset(host_base + s.rva_is_planet_class_trig_fn))) {
            if (InstallNear5Detour("STELLARIS_C9d_IsPlanetClassTrig",
                                   host_base + s.rva_is_planet_class_trig_fn,
                                   s.near_is_planet_class_trig_fn,
                                   &DetourIsPlanetClassTrig,
                                   &g_orig_is_planet_class_trig)) {
                ++g_stats.w4_scope_hooks;
            }
        }
    }

    // CHasHyperlaneToTrigger::Evaluate single-pass scope resolve + direct hyperlane scan,
    // plus O(deg) hyperlane pruning for CAnySystemTrigger::Evaluate & FilterSystemCandidates.
    if (cfg.scope_link_fast_path && s.rva_has_hyperlane_to_trig_fn && s.near_has_hyperlane_to_trig_fn >= 5u) {
        g_addr_has_hyperlane_to_trig = host_base + s.rva_has_hyperlane_to_trig_fn;
        if (DecodeHasHyperlaneToHelpers(host_base, host_base + s.rva_has_hyperlane_to_trig_fn)) {
            if (InstallNear5Detour("STELLARIS_W4_HasHyperlaneToTrig",
                                   host_base + s.rva_has_hyperlane_to_trig_fn,
                                   s.near_has_hyperlane_to_trig_fn,
                                   &DetourHasHyperlaneToTrig,
                                   &g_orig_has_hyperlane_to)) {
                ++g_stats.w4_scope_hooks;
            }
            if (s.rva_collect_valid_sys_fn &&
                DecodeSystemLoopHelpers(host_base,
                                        host_base + s.rva_collect_valid_sys_fn,
                                        s.rva_any_system_trig_fn ? (host_base + s.rva_any_system_trig_fn) : 0u,
                                        s.rva_filter_sys_cands_fn ? (host_base + s.rva_filter_sys_cands_fn) : 0u,
                                        s.rva_event_scope_assign_fn ? (host_base + s.rva_event_scope_assign_fn) : 0u)) {
                g_fn_collect_valid_sys = reinterpret_cast<FnCollectValidSys>(host_base + s.rva_collect_valid_sys_fn);
                if (s.rva_any_system_trig_fn && s.near_any_system_trig_fn >= 5u &&
                    g_addr_scope_vtbl_a && g_addr_scope_vtbl_b) {
                    if (InstallNear5Detour("STELLARIS_W4_AnySystemTrig",
                                           host_base + s.rva_any_system_trig_fn,
                                           s.near_any_system_trig_fn,
                                           &DetourAnySystemTrig,
                                           &g_orig_any_system_trig)) {
                        ++g_stats.w4_scope_hooks;
                    }
                }
                if (s.rva_filter_sys_cands_fn && s.near_filter_sys_cands_fn >= 5u &&
                    g_filter_limit_off != 0u && g_addr_scope_vtbl_a) {
                    if (InstallNear5Detour("STELLARIS_W4_FilterSystemCands",
                                           host_base + s.rva_filter_sys_cands_fn,
                                           s.near_filter_sys_cands_fn,
                                           &DetourFilterSystemCandidates,
                                           &g_orig_filter_sys_cands)) {
                        ++g_stats.w4_scope_hooks;
                    }
                }
            }
        } else {
            OutputDebugStringA("[StellarisPerfAccel] HasHyperlaneToTrig 0-RVA decode failed; hook skipped.\n");
        }
    }

    // Ship Movement Worker + UpdateMovementParallel
    if (cfg.ship_movement_fast && s.rva_ship_mov_par_fn && s.near_ship_mov_par_fn >= 5u &&
        s.rva_fleet_handle_resolve_fn && s.rva_fleet_chk_a_fn && s.rva_fleet_chk_b_fn &&
        s.rva_fleet_chk_b_str_ptr && s.rva_ship_combat_mov_fn && s.rva_ship_noncbt_mov_fn &&
        s.rva_instant_move_flag && s.rva_fixed_cos_fn && s.rva_fixed_sin_fn && s.rva_vec2_div_assign_fn) {
        g_fn_fleet_handle_res  = reinterpret_cast<FnFleetHandleRes>(host_base + s.rva_fleet_handle_resolve_fn);
        g_fn_fleet_chk_a       = reinterpret_cast<FnFleetChkA>(host_base + s.rva_fleet_chk_a_fn);
        g_fn_fleet_chk_b       = reinterpret_cast<FnFleetChkB>(host_base + s.rva_fleet_chk_b_fn);
        g_fleet_chk_b_str_va   = host_base + s.rva_fleet_chk_b_str_ptr;
        g_fn_ship_combat_mov   = reinterpret_cast<FnShipCombatMov>(host_base + s.rva_ship_combat_mov_fn);
        g_fn_ship_noncbt_mov   = reinterpret_cast<FnShipNonCbtMov>(host_base + s.rva_ship_noncbt_mov_fn);
        g_instant_move_flag_va = host_base + s.rva_instant_move_flag;
        g_fn_fixed_cos         = reinterpret_cast<FnFixedTrig>(host_base + s.rva_fixed_cos_fn);
        g_fn_fixed_sin         = reinterpret_cast<FnFixedTrig>(host_base + s.rva_fixed_sin_fn);
        g_fn_vec2_div_assign   = reinterpret_cast<FnVec2DivAssign>(host_base + s.rva_vec2_div_assign_fn);

        if (DecodeShipMovOrderToken(host_base + s.rva_ship_mov_par_fn,
                                    host_base + s.rva_fleet_chk_b_fn,
                                    host_base + s.rva_fleet_chk_b_str_ptr,
                                    g_ship_mov_order_tok)) {
            if (InstallNear5Detour("STELLARIS_W5_ShipMovPar",
                                   host_base + s.rva_ship_mov_par_fn,
                                   s.near_ship_mov_par_fn,
                                   &DetourShipMovPar,
                                   &g_orig_ship_mov_par)) {
                ++g_stats.w5_ship_mov_hooks;
            }
            if (s.rva_ship_mov_worker_fn && s.near_ship_mov_worker_fn >= 5u &&
                s.rva_ship_mov_delta_ptr && s.rva_tls_ctx_get_fn && s.rva_tls_ctx_reg_ptr) {
                g_fn_tls_ctx_get    = reinterpret_cast<FnTlsCtxGet>(host_base + s.rva_tls_ctx_get_fn);
                g_tls_ctx_reg_va    = host_base + s.rva_tls_ctx_reg_ptr;
                g_ship_mov_delta_va = host_base + s.rva_ship_mov_delta_ptr;
                if (InstallNear5Detour("STELLARIS_W5_ShipMovWorker",
                                       host_base + s.rva_ship_mov_worker_fn,
                                       s.near_ship_mov_worker_fn,
                                       &DetourShipMovWorker,
                                       &g_orig_ship_mov_worker)) {
                    ++g_stats.w5_ship_mov_hooks;
                }
            }
        } else {
            OutputDebugStringA("[StellarisPerfAccel] W5 ShipMovPar fleet-order token decode failed; hook skipped.\n");
        }
    }

    if (cfg.known_obj_bitset && s.rva_upd_sys_intel_fn && s.near_upd_sys_intel_fn >= 5u &&
        s.rva_has_known_obj_fn && s.near_has_known_obj_fn >= 5u) {
        g_addr_owner_a_fn = s.rva_obj_get_owner_a_fn ? (host_base + s.rva_obj_get_owner_a_fn) : 0u;
        g_addr_owner_b_fn = s.rva_obj_get_owner_b_fn ? (host_base + s.rva_obj_get_owner_b_fn) : 0u;
        if (InstallNear5Detour("STELLARIS_W6_UpdSysIntel",
                                          host_base + s.rva_upd_sys_intel_fn,
                                          s.near_upd_sys_intel_fn,
                                          &DetourUpdSysIntel,
                                          &g_orig_upd_sys_intel)) {
            ++g_stats.w6_known_obj_hooks;
        }
        if (InstallNear5Detour("STELLARIS_W6_HasKnownObj",
                                          host_base + s.rva_has_known_obj_fn,
                                          s.near_has_known_obj_fn,
                                          &DetourHasKnownObj,
                                          &g_orig_has_known_obj)) {
            ++g_stats.w6_known_obj_hooks;
        }
    }

    if (cfg.collect_known_rel_fast && s.rva_collect_known_rel_ids_fn && s.near_collect_known_rel_ids_fn >= 5u &&
        s.rva_scope_get_country_fn && s.rva_null_rel_holder_ptr && s.rva_country_rel_null &&
        g_gamestate_slot && g_country_pool_slot && g_null_country_slot) {
        g_fn_scope_get_country  = reinterpret_cast<FnScopeGetCountry>(host_base + s.rva_scope_get_country_fn);
        g_null_rel_holder_slot  = host_base + s.rva_null_rel_holder_ptr;
        g_null_country_rel_slot = host_base + s.rva_country_rel_null;
        if (InstallNear5Detour("STELLARIS_W7_CollectKnownRelIds",
                                          host_base + s.rva_collect_known_rel_ids_fn,
                                          s.near_collect_known_rel_ids_fn,
                                          &DetourCollectKnownRelIds,
                                          &g_orig_collect_known_rel)) {
            g_stats.w7_known_rel_hooked = true;
        }
    }

    if (cfg.ship_regen_fused_simd && s.rva_ship_upd_regen_fn && s.near_ship_upd_regen_fn >= 5u &&
        s.rva_regen_hull_def_ptr && s.rva_regen_armor_def_ptr && s.rva_regen_shield_def_ptr &&
        s.rva_regen_combat_min_ptr && s.rva_starbase_pool_ptr && s.rva_null_starbase_ptr &&
        g_fleet_pool_slot && g_null_fleet_slot && g_gal_pool_slot && g_null_gal_slot && g_mod_def_db_slot) {
        if (!g_ship_regen_memo) {
            g_ship_regen_memo = static_cast<ShipRegenMemoSlot*>(
                VirtualAlloc(nullptr, sizeof(ShipRegenMemoSlot) * kShipRegenMemoCap,
                             MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        }
        g_regen_hull_def_slot   = host_base + s.rva_regen_hull_def_ptr;
        g_regen_armor_def_slot  = host_base + s.rva_regen_armor_def_ptr;
        g_regen_shield_def_slot = host_base + s.rva_regen_shield_def_ptr;
        g_regen_combat_min_slot = host_base + s.rva_regen_combat_min_ptr;
        g_starbase_pool_slot    = host_base + s.rva_starbase_pool_ptr;
        g_null_starbase_slot    = host_base + s.rva_null_starbase_ptr;
        if (ExtractW8RegenModIds(host_base + s.rva_ship_upd_regen_fn)) {
            if (InstallNear5Detour("STELLARIS_W8_ShipUpdRegen",
                                   host_base + s.rva_ship_upd_regen_fn,
                                   s.near_ship_upd_regen_fn,
                                   &DetourShipUpdRegen,
                                   &g_orig_ship_upd_regen)) {
                g_stats.w8_ship_regen_hooked = true;
            }
        } else {
            OutputDebugStringA("[StellarisPerfAccel] W8 ShipUpdRegen modifier IDs decode failed; hook skipped.\n");
        }
    }

    // GetSpyNetwork (true LTCG leaf preserving xmm0..xmm5 -> wrap for LTCG safety) + CIntelEntry::Update guard
    if (cfg.spy_network_fast && s.rva_get_spy_network_fn && s.near_get_spy_network_fn >= 5u &&
        s.rva_spynet_pool_ptr && s.rva_null_spynet_ptr && g_country_pool_slot && g_null_country_slot) {
        g_spynet_pool_slot = host_base + s.rva_spynet_pool_ptr;
        g_null_spynet_slot = host_base + s.rva_null_spynet_ptr;
        if (InstallNear5LeafDetour("STELLARIS_W9_GetSpyNetwork",
                                              host_base + s.rva_get_spy_network_fn,
                                              s.near_get_spy_network_fn,
                                              &DetourGetSpyNetwork,
                                              &g_orig_get_spy_network)) {
            g_stats.w9_spy_net_hooked = true;
            if (s.rva_intel_entry_update_fn && s.near_intel_entry_update_fn >= 5u) {
                if (InstallNear5Detour("STELLARIS_W9_IntelEntryUpdate",
                                       host_base + s.rva_intel_entry_update_fn,
                                       s.near_intel_entry_update_fn,
                                       &DetourIntelEntryUpdate,
                                       &g_orig_intel_entry_update)) {
                    g_stats.w9_intel_entry_hooked = true;
                    if (s.rva_first_contact_lookup_fn && s.near_first_contact_lookup_fn >= 5u) {
                        InstallNear5LeafDetour("STELLARIS_W9_FirstContactLookup",
                                               host_base + s.rva_first_contact_lookup_fn,
                                               s.near_first_contact_lookup_fn,
                                               &DetourFirstContactLookup,
                                               &g_orig_first_contact_lookup);
                    }
                }
            }
            if (s.rva_apply_spynet_mod_fn && s.near_apply_spynet_mod_fn >= 5u && g_mod_def_db_slot) {
                InstallNear5Detour("STELLARIS_W9_ApplySpynetMod",
                                   host_base + s.rva_apply_spynet_mod_fn,
                                   s.near_apply_spynet_mod_fn,
                                   &DetourApplySpynetMod,
                                   &g_orig_apply_spynet_mod);
            }
            if (s.rva_spy_get_infil_level_fn && s.near_spy_get_infil_level_fn >= 5u &&
                DecodeSpyInfilHelpers(host_base + s.rva_spy_get_infil_level_fn)) {
                InstallNear5Detour("STELLARIS_W9_SpyGetInfilLevel",
                                   host_base + s.rva_spy_get_infil_level_fn,
                                   s.near_spy_get_infil_level_fn,
                                   &DetourSpyGetInfilLevel,
                                   &g_orig_spy_get_infil_level);
            }
            if (g_mod_def_db_slot) {
                if (s.rva_intel_calc_max_fn) {
                    if (!g_intel_mod1b1_cache) g_intel_mod1b1_cache = new (std::nothrow) CountryIntelModSlot[kOpCountryCap]();
                    if (g_intel_mod1b1_cache) InstallIntelCalcMax1B1Stub(host_base + s.rva_intel_calc_max_fn);
                }
                if (s.rva_intel_calc_chg_fn) {
                    if (!g_intel_mod1af_cache) g_intel_mod1af_cache = new (std::nothrow) CountryIntelModSlot[kOpCountryCap]();
                    if (g_intel_mod1af_cache) InstallIntelCalcChg1AFStub(host_base + s.rva_intel_calc_chg_fn);
                }
            }
        }
    }

    if (cfg.has_starbase_epoch && s.rva_has_valid_starbase_fn && s.near_has_valid_starbase_fn >= 5u &&
        s.rva_sb_obj_pool_ptr && s.rva_null_sb_obj_ptr) {
        g_sb_obj_pool_slot = host_base + s.rva_sb_obj_pool_ptr;
        g_null_sb_obj_slot = host_base + s.rva_null_sb_obj_ptr;
        if (InstallNear5Detour("STELLARIS_W10_HasValidStarbase",
                                          host_base + s.rva_has_valid_starbase_fn,
                                          s.near_has_valid_starbase_fn,
                                          &DetourHasValidStarbase,
                                          &g_orig_has_valid_starbase)) {
            g_stats.w10_starbase_hooked = true;
        }
    }

    // CModifierNode::AddDependent read-first shared RW spinlock fast path
    if (cfg.modnode_read_first_lock && s.rva_modnode_add_dep_fn && s.near_modnode_add_dep_fn >= 5u) {
        if (InstallNear5Detour("STELLARIS_W11_ModNodeAddDepReadFirst",
                               host_base + s.rva_modnode_add_dep_fn,
                               s.near_modnode_add_dep_fn,
                               &DetourModNodeAddDep,
                               &g_orig_modnode_add_dep)) {
            g_stats.w11_modnode_rw_hooked = true;
        }
    }

    return true;
}

void NotifyDailyTick() noexcept {
    // All per-epoch caches use stellaris_deep::GetDeepEpoch() / stellaris_engine::GetParForMtEpoch()
}

void NotifySessionReset() noexcept {
    g_vis_csr.active.store(false, std::memory_order_release);
    for (uint32_t i = 0; i < kStarbaseCacheCap; ++i) {
        g_has_starbase_cache[i].store(0u, std::memory_order_relaxed);
    }
    for (uint32_t i = 0; i < 2048u; ++i) {
        g_sb_owner_l2[i].seq.store(0u, std::memory_order_relaxed);
        g_mega_pure_a_l2[i].seq.store(0u, std::memory_order_relaxed);
        g_mega_poss_pure_b_l2[i].seq.store(0u, std::memory_order_relaxed);
    }
    for (uint32_t i = 0; i < 4096u; ++i) {
        g_diplo_poss_l2[i].seq.store(0u, std::memory_order_relaxed);
        g_mutual_pact_l2[i].seq.store(0u, std::memory_order_relaxed);
        g_ally_rivals_l2[i].seq.store(0u, std::memory_order_relaxed);
        g_sb_size_allow_l2[i].seq.store(0u, std::memory_order_relaxed);
        g_dec_owner_l2[i].seq.store(0u, std::memory_order_relaxed);
    }
    g_worker2322_reset_gen.fetch_add(1u, std::memory_order_release);
    for (uint32_t i = 0; i < kPlanL2Cap; ++i) {
        g_plan_l2[i].store(nullptr, std::memory_order_relaxed);
    }
    g_plan_arena_next.store(0u, std::memory_order_release);
    for (int32_t i = 0; i < kOpModFlatCap; ++i) {
        g_opmod_plan_state[i].store(0u, std::memory_order_relaxed);
        g_opmod_plan_fast[i].store(nullptr, std::memory_order_relaxed);
    }
    for (uint32_t i = 0; i < kScriptedPureSlots; ++i) {
        g_scripted_pure_memo[i].res.store(0u, std::memory_order_relaxed);
        g_scripted_pure_memo[i].trig.store(nullptr, std::memory_order_release);
    }
    if (g_op_mask_a) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_op_mask_a[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_op_mask_b) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_op_mask_b[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_rival_bitset_table) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_rival_bitset_table[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_rival60_out_table) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_rival60_out_table[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_ally_list_table) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_ally_list_table[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_pact_out_table) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_pact_out_table[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_pact_rel_table) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_pact_rel_table[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_intel_mod1b1_cache) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_intel_mod1b1_cache[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
    if (g_intel_mod1af_cache) {
        for (uint32_t i = 0; i < kOpCountryCap; ++i) {
            g_intel_mod1af_cache[i].seq.store(0u, std::memory_order_relaxed);
        }
    }
}

Worker2322Stats GetWorker2322Stats() noexcept {
    return g_stats;
}

int32_t ScanIntelGe3Sse2ForTest(const uint8_t* intel, int32_t len, uint32_t* out_idx, int32_t out_cap) noexcept {
    return ScanIntelGe3Sse2(intel, len, out_idx, out_cap);
}

uint8_t HasKnownObjBitsetForTest(const int32_t* types, const uint32_t* ids, int32_t count,
                                 int32_t query_type, uint32_t query_id) noexcept {
    // Build synthetic country struct with sorted 16B entries at +0x1E18/+0x1E24
    struct Entry16 { uint64_t vptr; int32_t type; uint32_t id; };
    std::vector<Entry16> arr(static_cast<size_t>(count));
    for (int32_t i = 0; i < count; ++i) {
        arr[static_cast<size_t>(i)] = { 0ull, types[i], ids[i] };
    }
    std::sort(arr.begin(), arr.end(), [](const Entry16& a, const Entry16& b) {
        return PackKnownObjKey(a.type, a.id) < PackKnownObjKey(b.type, b.id);
    });

    std::vector<uint8_t> fake_country(0x1E40u, 0u);
    *reinterpret_cast<const void**>(fake_country.data() + 0x1E18u) = arr.empty() ? nullptr : arr.data();
    *reinterpret_cast<int32_t*>(fake_country.data() + 0x1E24u)     = count;

    BuildKnownObjTls(fake_country.data());
    const KnownObjTlsTable& t = t_known_obj;
    uint8_t bit_res = 2u;
    if (static_cast<uint32_t>(query_type) < 3u) {
        const uint32_t idx = query_id & 0xFFFFFFu;
        if (idx >= t.cap[query_type]) {
            bit_res = 0u;
        } else {
            const size_t   w   = idx >> 6;
            const uint64_t bit = 1ull << (idx & 63u);
            if ((t.present[query_type][w] & bit) == 0ull) {
                bit_res = 0u;
            } else if ((t.collide[query_type][w] & bit) == 0ull) {
                bit_res = (t.top_gen[query_type][idx] == static_cast<uint8_t>(query_id >> 24)) ? 1u : 0u;
            }
        }
    }
    if (bit_res == 2u) {
        bit_res = BinarySearchKnownObjBranchless(reinterpret_cast<const uint8_t*>(arr.data()), count, query_type, query_id);
    }
    t_known_obj.country = nullptr;
    return bit_res;
}

int64_t UpdateRegenMathExactForTest(int64_t max_val, int64_t pct_mult, int64_t flat_val) noexcept {
    return CalcRegenMathExact(max_val, pct_mult, flat_val);
}

int32_t CountMutualRivalsBitsetForTest(const uint64_t* a_words, const uint64_t* b_words, size_t n_words) noexcept {
    if (!a_words || !b_words || n_words == 0u) return 0;
    uint32_t total = 0u;
    for (size_t i = 0u; i < n_words; ++i) {
        const uint64_t both = a_words[i] & b_words[i];
        if (both != 0ull) total += PopCount64Swar(both);
    }
    return static_cast<int32_t>(total);
}

uint32_t GetScopeTokenThis()  noexcept { return g_rt_tok_this;  }
uint32_t GetScopeTokenRoot()  noexcept { return g_rt_tok_root;  }
uint32_t GetScopeTokenFrom()  noexcept { return g_rt_tok_from;  }
uint32_t GetScopeTokenOwner() noexcept { return g_rt_tok_owner; }

} // namespace stellaris_worker2322

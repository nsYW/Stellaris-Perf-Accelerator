#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>
#include "stellaris_sim_deep_accel.h"
#include "stellaris_common.h"
#include "stellaris_sigs.h"
#include "dbsp_zero_alloc.h"
#include "fixed_point.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <atomic>
#include <cstdint>
#include <cstring>
#include <vector>

namespace stellaris_sim_deep {

// Pure Bit-Exact 64-bit Signed Magic Divider (Warren / Hacker's Delight Ch.10)
void BuildMagicDivS64(int64_t d, MagicDivS64& out) noexcept {
    out = MagicDivS64{};
    out.divisor = d;
    if (d == 0) return;

    const uint64_t ad = (d < 0) ? (0ULL - static_cast<uint64_t>(d)) : static_cast<uint64_t>(d);
    out.abs_d = ad;
    if (ad == 1ULL) {
        out.magic   = 0ULL;
        out.shift   = 0u;
        out.add_ind = 0u;
        return;
    }
    if ((ad & (ad - 1ULL)) == 0ULL) {
        unsigned long tz = 0;
        _BitScanForward64(&tz, ad);
        out.magic   = 0ULL;
        out.shift   = static_cast<uint8_t>(tz);
        out.add_ind = 0u;
        return;
    }

    const eng::fixed::SignedDivMagic sm = eng::fixed::ComputeSignedDivMagic64(ad);
    out.magic   = sm.magic;
    out.shift   = sm.shift;
    out.add_ind = sm.add_num ? 1u : 0u;
}

int64_t ApplyMagicDivS64(int64_t n, const MagicDivS64& m) noexcept {
    if (m.magic == 0ULL) {
        const uint64_t un = (n < 0) ? (0ULL - static_cast<uint64_t>(n)) : static_cast<uint64_t>(n);
        const uint64_t q  = un >> m.shift;
        const bool neg    = ((n ^ m.divisor) < 0);
        return neg ? static_cast<int64_t>(0ULL - q) : static_cast<int64_t>(q);
    }
    int64_t q = __mulh(n, static_cast<int64_t>(m.magic));
    if (m.add_ind) {
        q = static_cast<int64_t>(static_cast<uint64_t>(q) + static_cast<uint64_t>(n));
    }
    q >>= m.shift;
    q += static_cast<int64_t>(static_cast<uint64_t>(q) >> 63u);
    return (m.divisor < 0) ? static_cast<int64_t>(0ULL - static_cast<uint64_t>(q)) : q;
}

uint32_t ComputeEventScopeSeedHash(uint32_t seed) noexcept {
    uint32_t c = 0x5EA6BA9Fu - seed * 0x4AD685B3u;
    uint32_t d = (c ^ (c >> 8)) + 0x68E31DA4u;
    uint32_t a = d ^ (d << 8);
    c = a * 0x1B56C4E9u;
    a = c ^ (c >> 8);
    c = a * 0x92D68CA2u;
    return c ^ (c >> 8);
}

namespace {

SimDeepAccelStats g_stats{};
uint32_t          g_country_hi_delta = 0u;

bool HookFn(const char* name, uintptr_t host_base, uint32_t rva, uint8_t near_len,
            void* detour, void** out_orig) {
    if (!rva || near_len < 5u) return false;
    const uintptr_t addr = host_base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
    return eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, out_orig);
}

bool EmitRel32Jmp(uint8_t*& p, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, target)) return false;
    p += 5u;
    return true;
}

bool EmitRel32Jcc(uint8_t*& p, uint8_t cc2, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jcc(p, cc2, target)) return false;
    p += 6u;
    return true;
}

// CModifierNode::InvalidateDependents (0x002D2070) + MarkNodeDirty (0x002D3300)
using FnModNodeInvalDep = void(__fastcall*)(uint8_t* node, uint32_t mask);
using FnModNodeMarkRec  = uint8_t(__fastcall*)(void* dep_node, uint32_t mask);
using FnModSysMarkDirty = void(__fastcall*)(uint8_t* sys, uint32_t handle, uint32_t bucket);
using FnModSysGetTls    = uint8_t*(__fastcall*)(uint8_t* tls_ctx);
using FnModSysDirtyIns  = void*(__fastcall*)(uint8_t* tbl, void* out_pair, uint32_t hash, const uint32_t* key_ptr);

FnModNodeInvalDep g_orig_modnode_inval_dep = nullptr;
FnModNodeMarkRec  g_fn_modnode_mark_rec    = nullptr;
uintptr_t         g_modmgr_ptr_va          = 0u;
FnModSysMarkDirty g_orig_modsys_mark_dirty = nullptr;
FnModSysGetTls    g_fn_modsys_get_tls      = nullptr;
FnModSysDirtyIns  g_fn_modsys_dirty_ins    = nullptr;

__forceinline void AcquireWriteSpinTTAS(volatile long* lock) noexcept {
    if (_interlockedbittestandset(lock, 0) != 0) {
        uint32_t spins = 0u;
        for (;;) {
            while ((*lock) & 1L) {
                _mm_pause();
                if (++spins >= 1024u) {
                    spins = 0u;
                    SwitchToThread();
                }
            }
            if (_interlockedbittestandset(lock, 0) == 0) break;
        }
    }
    // Wait for all active readers (bits 1..31) to drain
    uint32_t rspins = 0u;
    while (static_cast<uint32_t>(*lock) > 1u) {
        _mm_pause();
        if (++rspins >= 1024u) {
            rspins = 0u;
            SwitchToThread();
        }
    }
}

alignas(64) std::atomic<uint32_t> g_parent_inval_gen[65536]{};
alignas(64) std::atomic<uint32_t> g_mod_edge_session_gen{1u};

// Per-parent Scope-Mask Early Cutoff cache guarded by ClosedSourceIvmGuard (zero extra locks:
// all reads/writes execute strictly under the parent node's existing exclusive rwlock at +0x124).
struct ParentDepMaskSlot {
    uint32_t                       parent_id  = 0xFFFFFFFFu;
    uint32_t                       union_mask = 0xFFFFFFFFu;
    uint32_t                       sess_gen   = 0u;
    uint32_t                       pad        = 0u;
    ckit::dbsp::ClosedSourceIvmGuard guard{};
};
ParentDepMaskSlot g_parent_dep_masks[65536]{};
alignas(64) std::atomic<uint64_t> g_modnode_scope_early_cutoffs{0ULL};

struct ModEdgeCacheSlot {
    uint32_t parent_id   = 0xFFFFFFFFu;
    uint32_t child_id    = 0xFFFFFFFFu;
    uint32_t gen         = 0xFFFFFFFFu;
    uint32_t session_gen = 0u;
};
struct ModEdgeCacheTls {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    ModEdgeCacheSlot slots[kSlots]{};
};
thread_local ModEdgeCacheTls t_mod_edge_tls;

using FnModNodeAddDep = void(__fastcall*)(uint8_t* child, uint8_t* parent);
FnModNodeAddDep g_orig_modnode_add_dep = nullptr;

void __fastcall DetourModNodeInvalidateDependents(uint8_t* node, uint32_t mask) {
    if (mask == 0u) return;

    volatile long* rwlock = reinterpret_cast<volatile long*>(node + 0x124u);
    AcquireWriteSpinTTAS(rwlock);

    const uint32_t parent_id   = *reinterpret_cast<const uint32_t*>(node + 0x08u);
    const uint32_t gen_slot    = parent_id & 0xFFFFu;
    const uint32_t cur_sess    = g_mod_edge_session_gen.load(std::memory_order_acquire);

    int32_t* count_ptr = reinterpret_cast<int32_t*>(node + 0x138u);
    const int32_t init_cnt = *count_ptr;
    if (init_cnt <= 0) {
        auto& pms = g_parent_dep_masks[gen_slot];
        pms.parent_id  = parent_id;
        pms.union_mask = 0u;
        pms.sess_gen   = cur_sess;
        pms.guard.Capture(nullptr, 0u, 8u, cur_sess);
        _InterlockedAnd(rwlock, ~1L);
        return;
    }

    uint8_t* const entries = *reinterpret_cast<uint8_t* const*>(node + 0x130u);
    const uint32_t mask_sz = *reinterpret_cast<const uint32_t*>(node + 0x13Cu);
    const uint8_t  max_psl = *(node + 0x140u);
    const int64_t  end_idx = static_cast<int64_t>(mask_sz) + 1LL + static_cast<int64_t>(max_psl);

    // Whole-node O(1) Scope-Mask Early Cutoff (Book 23 Sec 2.3):
    // When mask != 0xFFFFFFFF (non-wildcard) and NO dependent's allow_mask overlaps `mask`,
    // verified fail-closed by ClosedSourceIvmGuard over the live dependent Robin Hood table!
    auto& pms = g_parent_dep_masks[gen_slot];
    if (mask != 0xFFFFFFFFu &&
        pms.parent_id == parent_id &&
        pms.sess_gen == cur_sess &&
        (pms.union_mask & mask) == 0u &&
        pms.guard.Matches(entries, static_cast<uint32_t>(end_idx), 8u, static_cast<uint32_t>(init_cnt))) {
        g_modnode_scope_early_cutoffs.fetch_add(1u, std::memory_order_relaxed);
        _InterlockedAnd(rwlock, ~1L);
        return;
    }

    g_parent_inval_gen[gen_slot].fetch_add(1u, std::memory_order_acq_rel); // ODD while erasing

    uint8_t* const end_ptr = entries + (end_idx << 3);
    const uint8_t* const mgr = *reinterpret_cast<const uint8_t* const*>(g_modmgr_ptr_va);
    const uint32_t mgr_cap   = mgr ? *reinterpret_cast<const uint32_t*>(mgr + 0x14u) : 0u;
    const uint8_t* const mgr_arr = mgr ? *reinterpret_cast<const uint8_t* const*>(mgr + 0x08u) : nullptr;

    uint32_t surviving_union = 0u;
    uint32_t local_cutoffs   = 0u;
    uint8_t* cur = entries;
    while (cur < end_ptr) {
        if (cur[0] == 0u) {
            cur += 8;
            continue;
        }
        if (cur + 32 < end_ptr) {
            _mm_prefetch(reinterpret_cast<const char*>(cur + 32), _MM_HINT_T0);
        }
        const uint32_t handle = *reinterpret_cast<const uint32_t*>(cur + 4u);
        const uint32_t idx    = handle & 0xFFFFFu;

        bool should_remove = true;
        uint32_t dep_eff_mask = 0xFFFFFFFFu;
        if (mgr_arr && idx < mgr_cap) {
            const uint8_t* slot = mgr_arr + static_cast<size_t>(idx) * 24u;
            if (*reinterpret_cast<const uint32_t*>(slot) == handle) {
                uint8_t* dep = *reinterpret_cast<uint8_t* const*>(slot + 8u);
                if (dep) {
                    // Exact binary-verified Scope-Mask Early Cutoff (matches stellaris.exe 0x2D404F..0x2D406B):
                    // allow_mask==0 or mask==0xFFFFFFFF are wildcards; otherwise (allow_mask & mask)==0 skips call!
                    const uint32_t dep_allow = *reinterpret_cast<const uint32_t*>(dep + 0xFCu);
                    dep_eff_mask = (dep_allow == 0u) ? 0xFFFFFFFFu : dep_allow;
                    if (dep_allow != 0u && mask != 0xFFFFFFFFu && (dep_allow & mask) == 0u) {
                        should_remove = false;
                        ++local_cutoffs;
                    } else {
                        should_remove = (g_fn_modnode_mark_rec(dep, mask) != 0u);
                    }
                }
            }
        }

        if (should_remove) {
            // Single-pass in-place Robin Hood backward-shift erasure
            uint8_t* dst = cur;
            uint8_t* nxt = cur + 8;
            while (nxt[0] > 1u && nxt[0] != 0xFFu) {
                dst[0] = static_cast<uint8_t>(nxt[0] - 1u);
                *reinterpret_cast<uint32_t*>(dst + 4u) = *reinterpret_cast<const uint32_t*>(nxt + 4u);
                dst = nxt;
                nxt += 8;
            }
            dst[0] = 0u;
            --(*count_ptr);
            // Do NOT advance `cur` because backward-shift pulled `cur + 8` into `cur`!
            continue;
        }
        surviving_union |= dep_eff_mask;
        cur += 8;
    }

    if (local_cutoffs != 0u) {
        g_modnode_scope_early_cutoffs.fetch_add(local_cutoffs, std::memory_order_relaxed);
    }

    pms.parent_id  = parent_id;
    pms.union_mask = surviving_union;
    pms.sess_gen   = cur_sess;
    pms.guard.Capture(entries, static_cast<uint32_t>(end_idx), 8u, static_cast<uint32_t>(*count_ptr));

    g_parent_inval_gen[gen_slot].fetch_add(1u, std::memory_order_release); // EVEN
    _InterlockedAnd(rwlock, ~1L);
}

// CModifierNode::AddDependent (0x002C95B0) — invalidation-coordinated TLS edge cache + TTAS + inline Robin-Hood insert
void __fastcall DetourModNodeAddDependent(uint8_t* child, uint8_t* parent) {
    const uint32_t parent_id = *reinterpret_cast<const uint32_t*>(parent + 0x08u);
    if (parent_id == 0xFFFFFFFFu) return;
    const uint32_t child_id = *reinterpret_cast<const uint32_t*>(child + 0x08u);
    const uint32_t gen_slot = parent_id & 0xFFFFu;
    const uint32_t edge_idx = ((parent_id * 2654435761u) ^ (child_id * 2246822519u)) & ModEdgeCacheTls::kMask;

    const uint32_t sess0 = g_mod_edge_session_gen.load(std::memory_order_acquire);
    const uint32_t gen0  = g_parent_inval_gen[gen_slot].load(std::memory_order_acquire);
    if ((gen0 & 1u) == 0u) {
        const auto& sl = t_mod_edge_tls.slots[edge_idx];
        if (sl.session_gen == sess0 && sl.gen == gen0 && sl.parent_id == parent_id && sl.child_id == child_id) {
            return;
        }
    }

    volatile long* rwlock = reinterpret_cast<volatile long*>(parent + 0x124u);
    AcquireWriteSpinTTAS(rwlock);

    // In-register FNV-1a of child_id (matches 0x02C95B0 exactly)
    const uint32_t h = stellaris_common::Fnv1a32U32(child_id);

    uint8_t* const tbl  = parent + 0x128u;
    uint8_t* const data = *reinterpret_cast<uint8_t* const*>(tbl + 0x08u);
    const uint32_t mask = *reinterpret_cast<const uint32_t*>(tbl + 0x14u);
    bool handled = false;
    if (data && mask > 0u) {
        uint8_t* slot = data + (static_cast<size_t>(h & mask) << 3);
        uint8_t psl = 1u;
        while (slot[0] != 0xFFu && static_cast<int8_t>(slot[0]) >= static_cast<int8_t>(psl)) {
            if (*reinterpret_cast<const uint32_t*>(slot + 4u) == child_id) {
                handled = true;
                break;
            }
            slot += 8;
            ++psl;
            if (psl >= 0x7Fu) break;
        }
        if (!handled && psl < 0x7Fu) {
            const uint32_t cur_cnt = *reinterpret_cast<const uint32_t*>(tbl + 0x10u);
            if (slot[0] == 0u && psl <= *(tbl + 0x18u) &&
                static_cast<uint64_t>(cur_cnt + 1u) * 10ULL < static_cast<uint64_t>(mask) * 9ULL) {
                slot[0] = psl;
                *reinterpret_cast<uint32_t*>(slot + 4u) = child_id;
                *reinterpret_cast<uint32_t*>(tbl + 0x10u) = cur_cnt + 1u;
                handled = true;
            }
        }
    }
    if (!handled) {
        uint8_t out_pair[16];
        g_fn_modsys_dirty_ins(tbl, out_pair, h, &child_id);
    }

    // Update parent's Scope-Mask Early Cutoff union mask under parent's exclusive rwlock
    {
        auto& pms = g_parent_dep_masks[gen_slot];
        if (pms.parent_id == parent_id) {
            const uint32_t child_allow = *reinterpret_cast<const uint32_t*>(child + 0xFCu);
            pms.union_mask |= (child_allow == 0u) ? 0xFFFFFFFFu : child_allow;
            uint8_t* const new_entries = *reinterpret_cast<uint8_t* const*>(tbl + 0x08u);
            const uint32_t new_cnt     = *reinterpret_cast<const uint32_t*>(tbl + 0x10u);
            const uint32_t new_mask_sz = *reinterpret_cast<const uint32_t*>(tbl + 0x14u);
            const uint8_t  new_max_psl = *(tbl + 0x18u);
            const uint32_t new_end_idx = new_mask_sz + 1u + static_cast<uint32_t>(new_max_psl);
            pms.guard.Capture(new_entries, new_end_idx, 8u, new_cnt);
        }
    }

    const uint32_t sess2 = g_mod_edge_session_gen.load(std::memory_order_acquire);
    const uint32_t gen2  = g_parent_inval_gen[gen_slot].load(std::memory_order_relaxed);
    if ((gen2 & 1u) == 0u && sess2 == sess0) {
        auto& sl = t_mod_edge_tls.slots[edge_idx];
        sl.parent_id   = parent_id;
        sl.child_id    = child_id;
        sl.gen         = gen2;
        sl.session_gen = sess2;
    }
    _InterlockedAnd(rwlock, ~1L);
}

void __fastcall DetourModSysMarkDirty(uint8_t* sys, uint32_t handle, uint32_t bucket) {
    uint8_t* tls_ctx = sys + 0x30u;
    uint8_t* arr = nullptr;

    // Fast inline TLS hit (mirrors 0x02D30B0 without 6 NV register spills)
    const uint64_t tls_dir = __readgsqword(0x58u);
    if (tls_dir) {
        uint8_t* const teb_tls = *reinterpret_cast<uint8_t* const*>(static_cast<uintptr_t>(tls_dir));
        if (teb_tls && ((*reinterpret_cast<const uint32_t*>(teb_tls + 0x130u)) & 1u) != 0u) {
            const uint32_t slot_idx = *reinterpret_cast<const uint32_t*>(tls_ctx + 0x10u);
            if (slot_idx < 0x1Eu) {
                uint8_t* const slot = teb_tls + 0x140u + (static_cast<size_t>(slot_idx) << 4);
                if (*reinterpret_cast<const uint64_t*>(slot) == *reinterpret_cast<const uint64_t*>(tls_ctx + 0x08u)) {
                    arr = *reinterpret_cast<uint8_t* const*>(slot + 8u);
                }
            }
        }
    }
    if (!arr) {
        arr = g_fn_modsys_get_tls(tls_ctx);
    }
    if (!arr) {
        g_orig_modsys_mark_dirty(sys, handle, bucket);
        return;
    }

    // In-register FNV-1a 32-bit hash (eliminates stack STLF stall)
    const uint32_t h = stellaris_common::Fnv1a32U32(handle);

    uint8_t* const tbl  = arr + static_cast<size_t>(bucket) * 40u;
    const uint32_t mask = *reinterpret_cast<const uint32_t*>(tbl + 0x14u);
    uint8_t* const data = *reinterpret_cast<uint8_t* const*>(tbl + 0x08u);
    if (!data || mask == 0u) {
        g_orig_modsys_mark_dirty(sys, handle, bucket);
        return;
    }
    uint8_t* slot = data + (static_cast<size_t>(h & mask) << 3);

    uint8_t psl = 1u;
    while (slot[0] != 0xFFu && static_cast<int8_t>(slot[0]) >= static_cast<int8_t>(psl)) {
        if (*reinterpret_cast<const uint32_t*>(slot + 4u) == handle) {
            *(sys + 0x941u) = 1u;
            return;
        }
        slot += 8;
        ++psl;
        if (psl >= 0x7Fu) break;
    }

    // Direct empty-slot insert when safely below load factor 0.9 and max_psl (no shift/rehash needed)
    const uint32_t cur_cnt = *reinterpret_cast<const uint32_t*>(tbl + 0x10u);
    if (psl < 0x7Fu && slot[0] == 0u && psl <= *(tbl + 0x18u) && mask > 0u &&
        static_cast<uint64_t>(cur_cnt + 1u) * 10ULL < static_cast<uint64_t>(mask) * 9ULL) {
        slot[0] = psl;
        *reinterpret_cast<uint32_t*>(slot + 4u) = handle;
        *reinterpret_cast<uint32_t*>(tbl + 0x10u) = cur_cnt + 1u;
        *(sys + 0x941u) = 1u;
        return;
    }

    uint8_t out_pair[16];
    g_fn_modsys_dirty_ins(tbl, out_pair, h, &handle);
    *(sys + 0x941u) = 1u;
}

// CVariableValue 5-Function Family — Dynamic 4 KB Scope-Change Bitset
constexpr uint32_t kScopeTokLimit = 32768u;
alignas(64) uint64_t g_scope_tok_bits[kScopeTokLimit / 64u]{};
bool g_scope_bits_ready = false;

using FnVarValHasScope  = uint8_t(__fastcall*)(const uint8_t* link);
using FnVarValGetInt    = int32_t(__fastcall*)(uint8_t* self, void* scope);
using FnVarValGetFixed  = int64_t*(__fastcall*)(uint8_t* self, int64_t* out, void* scope);
using FnVarValCheck3B40 = uint8_t(__fastcall*)(uint8_t* self, void* scope);
using FnVarValCheckV    = uint8_t(__fastcall*)(void* obj, void* scope);

FnVarValHasScope  g_orig_varval_has_scope  = nullptr;
FnVarValGetInt    g_orig_varval_get_int    = nullptr;
FnVarValGetInt    g_fn_varval_get_int_eval = nullptr;
FnVarValGetFixed  g_orig_varval_get_fixed  = nullptr;
FnVarValCheck3B40 g_orig_varval_check_3b40 = nullptr;
FnVarValCheckV    g_fn_varval_3b40_eval    = nullptr;
FnVarValGetFixed  g_orig_varval_get_fixed2 = nullptr;

__forceinline uint8_t FastHasScopeChange(const uint8_t* link) noexcept {
    const uint8_t* cur = link;
    while (cur) {
        if (*(cur + 0x198u) == 0u && *reinterpret_cast<const uint32_t*>(cur + 0x194u) == 0u) {
            const uint32_t tok = *reinterpret_cast<const uint32_t*>(cur + 0x68u);
            if (tok < kScopeTokLimit) {
                if (((g_scope_tok_bits[tok >> 6] >> (tok & 63u)) & 1ULL) == 0ULL) {
                    return 0u;
                }
            } else {
                return g_orig_varval_has_scope(cur);
            }
        }
        cur = *reinterpret_cast<const uint8_t* const*>(cur + 0x188u);
    }
    return 1u;
}

uint8_t __fastcall DetourVarValHasScope(const uint8_t* link) {
    return FastHasScopeChange(link);
}

int32_t __fastcall DetourVarValGetInt(uint8_t* self, void* scope) {
    if (*reinterpret_cast<const uint64_t*>(self + 0x3B8u) == 0ULL) {
        return *reinterpret_cast<const int32_t*>(self + 0x3C8u);
    }
    if (!FastHasScopeChange(self + 0x08u)) {
        return g_fn_varval_get_int_eval(self, scope);
    }
    return g_orig_varval_get_int(self, scope);
}

int64_t* __fastcall DetourVarValGetFixed(uint8_t* self, int64_t* out, void* scope) {
    if (*reinterpret_cast<const uint64_t*>(self + 0x3B8u) == 0ULL) {
        *out = *reinterpret_cast<const int64_t*>(self + 0x3C8u);
        return out;
    }
    if (!FastHasScopeChange(self + 0x08u)) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(self);
        (*reinterpret_cast<const FnVarValGetFixed*>(vt + 0x18u))(self, out, scope);
        return out;
    }
    return g_orig_varval_get_fixed(self, out, scope);
}

uint8_t __fastcall DetourVarValCheck3B40(uint8_t* self, void* scope) {
    if (*reinterpret_cast<const uint64_t*>(self + 0x3B8u) == 0ULL) {
        return 1u;
    }
    if (!FastHasScopeChange(self + 0x08u)) {
        void* p1 = *reinterpret_cast<void* const*>(self + 0x1B0u);
        if (p1) {
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(p1);
            return (*reinterpret_cast<const FnVarValCheckV*>(vt + 0x88u))(p1, scope);
        }
        void* p2 = *reinterpret_cast<void* const*>(self + 0x1B8u);
        if (p2) {
            return g_fn_varval_3b40_eval(p2, scope);
        }
        return 1u;
    }
    return g_orig_varval_check_3b40(self, scope);
}

int64_t* __fastcall DetourVarValGetFixed2(uint8_t* self, int64_t* out, void* scope) {
    if (*reinterpret_cast<const uint64_t*>(self + 0x3B8u) == 0ULL) {
        *out = *reinterpret_cast<const int64_t*>(self + 0x3C8u);
        return out;
    }
    return g_orig_varval_get_fixed2(self, out, scope);
}

// CEventScope Remaining Lifecycle (~CSmallArray, ~CEventScope, op=, ctors)
using FnSmallArrDtor  = void(__fastcall*)(uint8_t* arr);
using FnSmallArrClear = void(__fastcall*)(uint8_t* arr);
using FnCrtFree       = void(__fastcall*)(void* ptr);
using FnScopeDtor     = void(__fastcall*)(uint8_t* sc);
using FnScopeAssign   = void(__fastcall*)(uint8_t* dst, const uint8_t* src);
using FnScopeDefCtor  = uint8_t*(__fastcall*)(uint8_t* sc);
using FnScopeSeedCtor = uint8_t*(__fastcall*)(uint8_t* sc, uint32_t seed);

FnSmallArrDtor  g_orig_smallarr_dtor  = nullptr;
FnSmallArrClear g_fn_smallarr_clear   = nullptr;
FnCrtFree       g_fn_crt_free         = nullptr;
uintptr_t       g_smallarr_vtbl2_va   = 0u;
uintptr_t       g_scope_vtbl_a_va     = 0u;
uintptr_t       g_scope_vtbl_b_va     = 0u;
FnScopeDtor     g_orig_scope_dtor     = nullptr;
FnScopeAssign   g_orig_scope_assign   = nullptr;
FnScopeDefCtor  g_orig_scope_defctor  = nullptr;
FnScopeSeedCtor g_orig_scope_seedctor = nullptr;

uint32_t g_zero_seed_hash = 0u;

void __fastcall DetourSmallArrSavedDtor(uint8_t* arr) {
    if (*reinterpret_cast<const int32_t*>(arr + 0x14u) > 0) {
        *reinterpret_cast<uintptr_t*>(arr) = g_scope_vtbl_b_va;
        g_fn_smallarr_clear(arr);
    } else {
        *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
    }
    uint8_t* const data = *reinterpret_cast<uint8_t* const*>(arr + 0x08u);
    *reinterpret_cast<uintptr_t*>(arr)       = g_smallarr_vtbl2_va;
    *reinterpret_cast<uint64_t*>(arr + 0x08u) = 0ULL;
    if (data && data != arr + 0x18u) {
        g_fn_crt_free(data);
    }
}

void __fastcall DetourEventScopeDtor(uint8_t* sc) {
    const uint64_t ptr_or = *reinterpret_cast<const uint64_t*>(sc + 0x48u) |
                            *reinterpret_cast<const uint64_t*>(sc + 0x50u) |
                            *reinterpret_cast<const uint64_t*>(sc + 0x58u) |
                            *reinterpret_cast<const uint64_t*>(sc + 0x60u);
    if (ptr_or == 0ULL &&
        *reinterpret_cast<const int32_t*>(sc + 0x84u) <= 0 &&
        *reinterpret_cast<const uint8_t* const*>(sc + 0x78u) == sc + 0x88u) {
        *reinterpret_cast<uintptr_t*>(sc + 0x70u) = g_smallarr_vtbl2_va;
        *reinterpret_cast<uint64_t*>(sc + 0x78u)  = 0ULL;
        *reinterpret_cast<int32_t*>(sc + 0x84u)   = 0;
        return;
    }
    g_orig_scope_dtor(sc);
}

void __fastcall DetourEventScopeAssign(uint8_t* dst, const uint8_t* src) {
    const uint64_t extra_or = *reinterpret_cast<const uint64_t*>(src + 0x48u) |
                              *reinterpret_cast<const uint64_t*>(dst + 0x48u) |
                              *reinterpret_cast<const uint64_t*>(dst + 0x50u) |
                              *reinterpret_cast<const uint64_t*>(dst + 0x58u) |
                              *reinterpret_cast<const uint64_t*>(dst + 0x60u);
    if (extra_or == 0ULL &&
        *reinterpret_cast<const int32_t*>(src + 0x84u) == 0 &&
        *reinterpret_cast<const int32_t*>(dst + 0x84u) == 0) {
        *reinterpret_cast<uint64_t*>(dst + 0x30u) = *reinterpret_cast<const uint64_t*>(src + 0x30u);
        *reinterpret_cast<uint64_t*>(dst + 0x38u) = *reinterpret_cast<const uint64_t*>(src + 0x38u);
        *reinterpret_cast<uint64_t*>(dst + 0x40u) = *reinterpret_cast<const uint64_t*>(src + 0x40u);

        const uint64_t stype = *reinterpret_cast<const uint64_t*>(src + 0x08u);
        *reinterpret_cast<uint64_t*>(dst + 0x08u) = stype;
        if (stype == 0x8000000ULL) {
            *reinterpret_cast<uint32_t*>(dst + 0x10u) = 0u;
            *reinterpret_cast<uint64_t*>(dst + 0x14u) = 0ULL;
            *reinterpret_cast<uint64_t*>(dst + 0x1Cu) = 0ULL;
            *reinterpret_cast<uint64_t*>(dst + 0x24u) = *reinterpret_cast<const uint64_t*>(src + 0x24u);
        } else {
            const uint64_t sptr = *reinterpret_cast<const uint64_t*>(src + 0x1Cu);
            *reinterpret_cast<uint32_t*>(dst + 0x10u) = sptr ? 0u : *reinterpret_cast<const uint32_t*>(src + 0x10u);
            *reinterpret_cast<uint64_t*>(dst + 0x14u) = 0ULL;
            *reinterpret_cast<uint64_t*>(dst + 0x1Cu) = sptr;
            *reinterpret_cast<uint32_t*>(dst + 0x24u) = *reinterpret_cast<const uint32_t*>(src + 0x24u);
        }
        *reinterpret_cast<uint32_t*>(dst + 0x68u) = *reinterpret_cast<const uint32_t*>(src + 0x68u);
        *reinterpret_cast<uint32_t*>(dst + 0x6Cu) = *reinterpret_cast<const uint32_t*>(src + 0x6Cu);
        *(dst + 0x168u) = *(src + 0x168u);
        *(dst + 0x169u) = *(src + 0x169u);
        return;
    }
    g_orig_scope_assign(dst, src);
}

__forceinline uint8_t* InitEventScopeLeaf(uint8_t* sc, uint32_t seed_hash, uint8_t flag_169) noexcept {
    *reinterpret_cast<uintptr_t*>(sc + 0x00u) = g_scope_vtbl_a_va;
    *reinterpret_cast<uint64_t*>(sc + 0x08u)  = 0ULL;
    *reinterpret_cast<uint32_t*>(sc + 0x10u)  = 0u;
    *reinterpret_cast<uint64_t*>(sc + 0x14u)  = 0ULL;
    *reinterpret_cast<uint64_t*>(sc + 0x1Cu)  = 0ULL;
    *reinterpret_cast<uint32_t*>(sc + 0x24u)  = 0xFFFFFFFFu;
    const uintptr_t self_va = reinterpret_cast<uintptr_t>(sc);
    *reinterpret_cast<uintptr_t*>(sc + 0x30u) = self_va;
    *reinterpret_cast<uintptr_t*>(sc + 0x38u) = self_va;
    *reinterpret_cast<uintptr_t*>(sc + 0x40u) = self_va;
    *reinterpret_cast<uint64_t*>(sc + 0x48u)  = 0ULL;
    *reinterpret_cast<uint64_t*>(sc + 0x50u)  = 0ULL;
    *reinterpret_cast<uint64_t*>(sc + 0x58u)  = 0ULL;
    *reinterpret_cast<uint64_t*>(sc + 0x60u)  = 0ULL;
    *reinterpret_cast<uint32_t*>(sc + 0x68u)  = seed_hash;
    *reinterpret_cast<uint32_t*>(sc + 0x6Cu)  = 0u;
    *reinterpret_cast<uintptr_t*>(sc + 0x70u) = g_scope_vtbl_b_va;
    *reinterpret_cast<uintptr_t*>(sc + 0x78u) = self_va + 0x88u;
    *reinterpret_cast<uint64_t*>(sc + 0x80u)  = 4ULL;
    *(sc + 0x168u) = 0u;
    *(sc + 0x169u) = flag_169;
    return sc;
}

uint8_t* __fastcall DetourEventScopeDefCtor(uint8_t* sc) {
    return InitEventScopeLeaf(sc, g_zero_seed_hash, 0u);
}

uint8_t* __fastcall DetourEventScopeSeedCtor(uint8_t* sc, uint32_t seed) {
    return InitEventScopeLeaf(sc, ComputeEventScopeSeedHash(seed), 1u);
}

// CGalaxy Hyperlane Distance Cache — Zero-Lock L1 + 64-Shard Seqlock L2
struct GalaxyDistVal {
    int64_t  dist;
    uint16_t hops;
    uint16_t pad0;
    uint32_t pad1;
};
static_assert(sizeof(GalaxyDistVal) == 16u, "GalaxyDistVal must be 16 bytes");

using FnGalaxyClearDist = void(__fastcall*)(uint8_t* galaxy);
using FnGalaxyGetDist   = GalaxyDistVal*(__fastcall*)(uint8_t* galaxy, GalaxyDistVal* out,
                                                      const uint8_t* sys_a, const uint8_t* sys_b);

FnGalaxyClearDist g_orig_galaxy_clear_dist = nullptr;
FnGalaxyGetDist   g_orig_galaxy_get_dist[4]{};

alignas(64) std::atomic<uint64_t> g_galaxy_dist_epoch{2ULL}; // even = stable, odd = clearing

constexpr size_t kDistL1Size = 1024u;
struct DistL1Slot {
    uintptr_t     galaxy;
    uint64_t      epoch;
    uint64_t      key;
    GalaxyDistVal val;
    uint8_t       cid;
    uint8_t       pad[7];
};

thread_local DistL1Slot t_dist_l1[kDistL1Size]{};

constexpr size_t kDistL2Shards    = 256u;
constexpr size_t kDistL2SlotsPer  = 128u;
struct DistL2Slot {
    uintptr_t     galaxy;
    uint64_t      epoch;
    uint64_t      key;
    GalaxyDistVal val;
    uint8_t       cid;
    uint8_t       pad[7];
};
struct alignas(64) DistL2Shard {
    std::atomic<uint32_t> seq{0u};
    std::atomic<uint32_t> wr_lock{0u};
    uint8_t               pad[56];
    DistL2Slot            slots[kDistL2SlotsPer]{};
};

DistL2Shard g_dist_l2[kDistL2Shards]{};

__forceinline uint64_t MixDistHash(uint64_t key, uint8_t cid) noexcept {
    return stellaris_common::MixHash64(key ^ (static_cast<uint64_t>(cid) * 0x9E3779B97F4A7C15ULL));
}

void __fastcall DetourGalaxyClearDist(uint8_t* galaxy) {
    g_galaxy_dist_epoch.fetch_add(1ULL, std::memory_order_acq_rel);
    g_orig_galaxy_clear_dist(galaxy);
    g_galaxy_dist_epoch.fetch_add(1ULL, std::memory_order_release);
}

template <int FnIdx, uint8_t CacheId, uint32_t TableOff>
GalaxyDistVal* __fastcall DetourGalaxyGetDist(uint8_t* galaxy, GalaxyDistVal* out,
                                              const uint8_t* sys_a, const uint8_t* sys_b) {
    if (*reinterpret_cast<const int32_t*>(galaxy + 0x3944u + g_country_hi_delta) == 0) {
        out->dist = -100000LL;
        out->hops = 0xFFFFu;
        return out;
    }

    const uint32_t id_a = *reinterpret_cast<const uint32_t*>(sys_a + 8u);
    const uint32_t id_b = *reinterpret_cast<const uint32_t*>(sys_b + 8u);
    const uint32_t lo   = (id_a < id_b) ? id_a : id_b;
    const uint32_t hi   = (id_a < id_b) ? id_b : id_a;
    const uint64_t key  = (static_cast<uint64_t>(lo) << 32) | static_cast<uint64_t>(hi);
    const uintptr_t gva = reinterpret_cast<uintptr_t>(galaxy);

    const uint64_t ep = g_galaxy_dist_epoch.load(std::memory_order_acquire);
    const int32_t game_cnt = *reinterpret_cast<const volatile int32_t*>(galaxy + TableOff + g_country_hi_delta + 0x10u);

    const uint64_t h = MixDistHash(key, CacheId);
    DistL1Slot& l1 = t_dist_l1[h & (kDistL1Size - 1u)];

    if ((ep & 1ULL) == 0ULL && game_cnt > 0) {
        // L1 thread-local hit: 0 lock instructions, 0 cross-core traffic
        if (l1.key == key && l1.epoch == ep && l1.galaxy == gva && l1.cid == CacheId) {
            *out = l1.val;
            return out;
        }

        // L2 64-shard cache-line-aligned seqlock hit: 0 lock instructions!
        DistL2Shard& sh = g_dist_l2[(h >> 10) & (kDistL2Shards - 1u)];
        const uint32_t s1 = sh.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) == 0u) {
            std::atomic_thread_fence(std::memory_order_acquire);
            const DistL2Slot& e = sh.slots[(h >> 18) & (kDistL2SlotsPer - 1u)];
            const uintptr_t eg = e.galaxy;
            const uint64_t  ee = e.epoch;
            const uint64_t  ek = e.key;
            const uint8_t   ec = e.cid;
            const GalaxyDistVal ev = e.val;
            std::atomic_thread_fence(std::memory_order_acquire);
            if (sh.seq.load(std::memory_order_relaxed) == s1 &&
                ek == key && ee == ep && eg == gva && ec == CacheId) {
                l1.galaxy = gva;
                l1.epoch  = ep;
                l1.key    = key;
                l1.cid    = CacheId;
                l1.val    = ev;
                *out = ev;
                return out;
            }
        }
    }

    GalaxyDistVal* res = g_orig_galaxy_get_dist[FnIdx](galaxy, out, sys_a, sys_b);

    const uint64_t ep2 = g_galaxy_dist_epoch.load(std::memory_order_acquire);
    if ((ep2 & 1ULL) == 0ULL && ep2 == ep &&
        *reinterpret_cast<const volatile int32_t*>(galaxy + TableOff + g_country_hi_delta + 0x10u) > 0) {
        const GalaxyDistVal v = *out;
        l1.galaxy = gva;
        l1.epoch  = ep2;
        l1.key    = key;
        l1.cid    = CacheId;
        l1.val    = v;

        DistL2Shard& sh = g_dist_l2[(h >> 10) & (kDistL2Shards - 1u)];
        uint32_t expected = 0u;
        if (sh.wr_lock.compare_exchange_strong(expected, 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
            const uint32_t s = sh.seq.load(std::memory_order_relaxed);
            sh.seq.store(s + 1u, std::memory_order_release);
            std::atomic_thread_fence(std::memory_order_acq_rel);
            DistL2Slot& e = sh.slots[(h >> 18) & (kDistL2SlotsPer - 1u)];
            e.galaxy = gva;
            e.epoch  = ep2;
            e.key    = key;
            e.cid    = CacheId;
            e.val    = v;
            sh.seq.store(s + 2u, std::memory_order_release);
            sh.wr_lock.store(0u, std::memory_order_release);
        }
    }
    return res;
}

// CStarGraph::GetHyperlaneEdgeCost (0x00850490) — Cached Magic Division
using FnHyperlaneEdgeCost = int64_t*(__fastcall*)(int64_t* out, const uint8_t* node, void* a3, int32_t edge_idx);
FnHyperlaneEdgeCost g_orig_hl_edge_cost = nullptr;
uintptr_t g_hl_cost_add_va = 0u;
uintptr_t g_hl_cost_div_va = 0u;

thread_local MagicDivS64 t_hl_magic{};

int64_t* __fastcall DetourHyperlaneEdgeCost(int64_t* out, const uint8_t* node, void* a3, int32_t edge_idx) {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(node + 0x65Cu);
    if (edge_idx >= 0 && edge_idx < cnt) {
        const uint8_t* const edges = *reinterpret_cast<const uint8_t* const*>(node + 0x650u);
        const int64_t dist = *reinterpret_cast<const int64_t*>(edges + (static_cast<int64_t>(edge_idx) << 5) + 0x10u);
        const int64_t add_val = *reinterpret_cast<const int64_t*>(g_hl_cost_add_va) + 100000LL;
        const int64_t div_val = *reinterpret_cast<const int64_t*>(g_hl_cost_div_va);
        if (div_val == 0LL) {
            *out = add_val + 0xFFFFFFFFLL;
            return out;
        }
        if (static_cast<uint64_t>(dist + 0x53E2D6238DA3LL) <= 0xA7C5AC471B46ULL) {
            if (t_hl_magic.divisor != div_val) {
                BuildMagicDivS64(div_val, t_hl_magic);
            }
            *out = add_val + ApplyMagicDivS64(dist * 100000LL, t_hl_magic);
            return out;
        }
    }
    return g_orig_hl_edge_cost(out, node, a3, edge_idx);
}

// PopCountToScale (0x007408E0) & WorkforceToScale (0x00916B00)
using FnPopCountToScale  = int64_t*(__fastcall*)(int64_t* out, int32_t count);
using FnWorkforceToScale = int64_t*(__fastcall*)(int64_t* out, int64_t fp);

FnPopCountToScale  g_orig_pop_count_to_scale = nullptr;
FnWorkforceToScale g_orig_workforce_to_scale = nullptr;
uintptr_t          g_pop_scale_va            = 0u;

thread_local MagicDivS64 t_pop_magic{};

int64_t* __fastcall DetourPopCountToScale(int64_t* out, int32_t count) {
    const int64_t g = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(g_pop_scale_va));
    if (g != 0LL && count >= -922337203 && count <= 922337203) {
        if (g == 100LL) {
            *out = static_cast<int64_t>(count) * 1000LL;
            return out;
        }
        if (t_pop_magic.divisor != g) {
            BuildMagicDivS64(g, t_pop_magic);
        }
        *out = ApplyMagicDivS64(static_cast<int64_t>(count) * 100000LL, t_pop_magic);
        return out;
    }
    return g_orig_pop_count_to_scale(out, count);
}

int64_t* __fastcall DetourWorkforceToScale(int64_t* out, int64_t fp) {
    const int64_t g = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(g_pop_scale_va));
    if (g != 0LL && static_cast<uint64_t>(fp + 0x53E2D6238DA3LL) <= 0xA7C5AC471B46ULL) {
        if (t_pop_magic.divisor != g) {
            BuildMagicDivS64(g, t_pop_magic);
        }
        *out = ApplyMagicDivS64(fp, t_pop_magic);
        return out;
    }
    return g_orig_workforce_to_scale(out, fp);
}

// Combat Weapon / Damage-Reduction & Habitability SSE2 CModifier Scans
using FnShipSizeGetModVal   = int64_t*(__fastcall*)(const uint8_t* ship_size, int64_t* out, const uint8_t* mod, int32_t mod_id);
using FnCalcCombatWepMods   = int64_t*(__fastcall*)(int64_t* out, const uint8_t* ship_size, const uint8_t* mod);
using FnGetDmgRedMods       = int64_t*(__fastcall*)(const uint8_t* ship, int64_t* out);

FnShipSizeGetModVal g_fn_shipsize_get_mod  = nullptr;
FnCalcCombatWepMods g_orig_calc_wep_mods   = nullptr;
FnGetDmgRedMods     g_orig_get_dmg_red     = nullptr;
uintptr_t           g_mod_def_db_ptr_va    = 0u;
uintptr_t           g_wep_type_mod_tbl_va  = 0u;
uintptr_t           g_dmg_red_mod_tbl_va   = 0u;
uintptr_t           g_hab_base_ptr_va      = 0u;
int32_t             g_hab_mod_id           = 0x1E2;

__forceinline int64_t LookupModClampedSSE2(const uint8_t* mod, int32_t key, const uint8_t* mod_defs) noexcept {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    if (cnt <= 0) return 0LL;
    const int32_t* const keys = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);

    int32_t idx = -1;
    int32_t i = 0;
    const __m128i vk = _mm_set1_epi32(key);
    for (; i + 4 <= cnt; i += 4) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
        const int mask = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, vk)));
        if (mask != 0) {
            unsigned long lane = 0;
            _BitScanForward(&lane, static_cast<unsigned long>(mask));
            idx = i + static_cast<int32_t>(lane);
            break;
        }
    }
    if (idx < 0) {
        for (; i < cnt; ++i) {
            if (keys[i] == key) { idx = i; break; }
        }
        if (idx < 0) return 0LL;
    }

    const uint8_t* const vals = *reinterpret_cast<const uint8_t* const*>(mod + 0x38u);
    const int64_t val = *reinterpret_cast<const int64_t*>(vals + (static_cast<int64_t>(idx) << 4));
    return stellaris_common::ClampMod1e5(val, mod_defs, key);
}

int64_t* __fastcall DetourCalcCombatWepMods(int64_t* out, const uint8_t* ship_size, const uint8_t* mod) {
    out[0]  = 100000LL;
    out[1]  = 100000LL;
    out[2]  = 100000LL;
    out[3]  = 100000LL;
    out[4]  = 0LL;
    out[5]  = 100000LL;
    out[6]  = 0LL;
    out[7]  = 100000LL;
    out[8]  = 0LL;
    out[9]  = 0LL;
    out[10] = 0LL;

    int64_t tmp = 0LL;
    out[1] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x25);
    out[2] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x2C);
    out[3] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x36);
    out[4] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x2E);
    out[5] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x2D);
    out[6] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x38);
    out[7] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x37);
    out[0] += *g_fn_shipsize_get_mod(ship_size, &tmp, mod, 0x3C);

    if (*reinterpret_cast<const int32_t*>(mod + 0x1Cu) > 0) {
        const uint8_t* const mod_defs = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_ptr_va);
        const uint8_t wep_type = *(ship_size + 0x9F8u);
        const int32_t type_id  = reinterpret_cast<const int32_t*>(g_wep_type_mod_tbl_va)[wep_type];
        out[0] += LookupModClampedSSE2(mod, type_id, mod_defs);

        const uint64_t flags = *reinterpret_cast<const uint64_t*>(ship_size + 0x100u);
        if ((flags >> 14) & 1ULL) {
            out[0] += LookupModClampedSSE2(mod, 0x214, mod_defs);
        }
        if ((flags >> 16) & 1ULL) {
            out[0] += LookupModClampedSSE2(mod, 0x218, mod_defs);
        }
        out[8] += LookupModClampedSSE2(mod, 0x21B, mod_defs);
    }
    return out;
}

int64_t* __fastcall DetourGetDmgRedMods(const uint8_t* ship, int64_t* out) {
    using FnGetShipDesign = const uint8_t*(__fastcall*)(const uint8_t* comp);
    using FnGetMod        = const uint8_t*(__fastcall*)(const uint8_t* obj);

    const uint8_t* const comp_iface = ship + 0x518u;
    const uintptr_t comp_vt = *reinterpret_cast<const uintptr_t*>(comp_iface);
    const uint8_t* const design = (*reinterpret_cast<const FnGetShipDesign*>(comp_vt + 0x10u))(comp_iface);

    const int32_t sec_idx = *reinterpret_cast<const int32_t*>(ship + 0xA44u);
    const uint8_t* const arr_base = *reinterpret_cast<const uint8_t* const*>(design + 0x20u);
    const uint8_t* sec_entry = arr_base;
    if (sec_idx >= 0 && sec_idx < *reinterpret_cast<const int32_t*>(design + 0x2Cu)) {
        sec_entry = arr_base + static_cast<int64_t>(sec_idx) * 0x110LL;
    }
    const uint8_t* const ship_size = *reinterpret_cast<const uint8_t* const*>(sec_entry + 8u);

    out[0] = *reinterpret_cast<const int64_t*>(ship + 0xB08u);
    out[1] = *reinterpret_cast<const int64_t*>(ship + 0xB10u);
    out[2] = *reinterpret_cast<const int64_t*>(ship_size + 0x6A8u);
    out[3] = 0LL;
    out[4] = 0LL;

    const uint8_t* const mod_iface = ship + 0x40u;
    const uintptr_t mod_vt = *reinterpret_cast<const uintptr_t*>(mod_iface);
    const uint8_t* const mod = (*reinterpret_cast<const FnGetMod*>(mod_vt + 0x90u))(mod_iface);

    const uint8_t stype = *(ship + 0x980u);
    const uint8_t* const mod_defs = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_ptr_va);

    int64_t tmp1 = 0LL;
    int64_t v1 = *g_fn_shipsize_get_mod(ship_size, &tmp1, mod, 0x2F);
    const int32_t id1 = *reinterpret_cast<const int32_t*>(g_dmg_red_mod_tbl_va + static_cast<size_t>(stype) * 4u + 0x29Cu);
    v1 += LookupModClampedSSE2(mod, id1, mod_defs);
    out[4] = v1;

    int64_t tmp2 = 0LL;
    int64_t v2 = *g_fn_shipsize_get_mod(ship_size, &tmp2, mod, 0x39);
    const int32_t id2 = *reinterpret_cast<const int32_t*>(g_dmg_red_mod_tbl_va + static_cast<size_t>(stype) * 4u + 0x2D8u);
    v2 += LookupModClampedSSE2(mod, id2, mod_defs);
    out[3] = v2;
    return out;
}

int64_t __fastcall CalcHabitabilityAdaptedFast(const uint8_t* rsi_planet,
                                               const uint8_t* r13_pop_mod,
                                               const uint8_t* rdi_country) noexcept {
    const uint8_t* const mod_defs = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_ptr_va);
    const int32_t id = g_hab_mod_id;
    int64_t acc = *reinterpret_cast<const int64_t*>(g_hab_base_ptr_va);
    acc += LookupModClampedSSE2(rsi_planet + 0x1D8u, id, mod_defs);
    acc += LookupModClampedSSE2(r13_pop_mod, id, mod_defs);
    acc += LookupModClampedSSE2(rdi_country + 0x3630u + g_country_hi_delta, id, mod_defs);
    return acc;
}

bool InstallCalcHabitabilityStub(uintptr_t site_addr, uintptr_t done_tgt) {
    // 0x00B226DF: 48 8B 0D rel32 (7B) + 48 89 4C 24 70 (5B) = 12 bytes
    uint8_t orig[12]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x8Bu || orig[2] != 0x0Du ||
        orig[7] != 0x48u || orig[8] != 0x89u || orig[9] != 0x4Cu ||
        orig[10] != 0x24u || orig[11] != 0x70u) {
        return false;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    // Live across jump to done_tgt (0x00B2283C): rcx = acc, [rsp+0x70] = acc, r11 = 0x186A0 (preserved if saved)
    // Preserve r11 across call (callee-saved rsi, r13, rdi are already preserved by x64 ABI).
    uint8_t* p = stub;
    *p++ = 0x41u; *p++ = 0x53u;                         // push r11 (maintains 16B stack align after sub rsp,0x28!)
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20 (push r11 = -8; function rsp was 16B-aligned -> -8-0x20 = -0x28? Wait: check!)
    // Inside 0x00B225A0: 8 pushes (64B) + call retaddr (8B) + sub rsp,0x2D8 -> rsp is 16B aligned!
    // Pushing 1 qword (r11) misaligns by 8; sub rsp, 0x28 restores 16B alignment before call!
    p[-1] = 0x28u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF1u;           // mov rcx, rsi
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xEAu;           // mov rdx, r13
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xF8u;
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&CalcHabitabilityAdaptedFast);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                         // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x28u; // add rsp, 0x28
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC1u;           // mov rcx, rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x70u; // mov [rsp+0x70], rax
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CalcHab_SSE2", site_addr, orig, 7u, stub);
}

// CEventScope::GetOwner (0x0042A160) — Auto-Decoded O(1) BSF Jump Table
alignas(64) uintptr_t g_getowner_lut[64]{};

// Symbolically traces the x64 BST starting at bst_start_va for a single-bit rax = (1ULL << bit).
// Stops immediately when it reaches any non-BST instruction (the actual case basic block).
uintptr_t TraceScopeBstCase(uintptr_t fn_base, size_t fn_size, uintptr_t bst_start_va, uint64_t init_rax) noexcept {
    const uint8_t* const code = reinterpret_cast<const uint8_t*>(fn_base);
    uintptr_t ip = bst_start_va;
    uint64_t rax = init_rax;
    uint64_t rdx_imm = 0ULL;
    bool cf = false;
    bool zf = false;

    for (int step = 0; step < 64; ++step) {
        if (ip < fn_base || ip + 12u > fn_base + fn_size) return 0u;
        const size_t off = static_cast<size_t>(ip - fn_base);
        const uint8_t* p = code + off;

        if (p[0] == 0x48u && p[1] == 0xBAu) {
            std::memcpy(&rdx_imm, p + 2u, 8u);
            ip += 10u;
            continue;
        }
        if (p[0] == 0xBAu) {
            uint32_t imm32 = 0u;
            std::memcpy(&imm32, p + 1u, 4u);
            rdx_imm = static_cast<uint64_t>(imm32);
            ip += 5u;
            continue;
        }
        if (p[0] == 0x48u && ((p[1] == 0x3Bu && p[2] == 0xC2u) || (p[1] == 0x39u && p[2] == 0xD0u))) {
            cf = (rax < rdx_imm);
            zf = (rax == rdx_imm);
            ip += 3u;
            continue;
        }
        if (p[0] == 0x48u && p[1] == 0x3Du) {
            int32_t imm = 0; std::memcpy(&imm, p + 2u, 4u);
            const uint64_t rhs = static_cast<uint64_t>(static_cast<int64_t>(imm));
            cf = (rax < rhs);
            zf = (rax == rhs);
            ip += 6u;
            continue;
        }
        if (p[0] == 0x48u && p[1] == 0x83u && p[2] == 0xF8u) {
            const uint64_t rhs = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(p[3])));
            cf = (rax < rhs);
            zf = (rax == rhs);
            ip += 4u;
            continue;
        }
        if (p[0] == 0x48u && p[1] == 0x83u && p[2] == 0xE8u) {
            const uint64_t rhs = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(p[3])));
            cf = (rax < rhs);
            rax -= rhs;
            zf = (rax == 0ULL);
            ip += 4u;
            continue;
        }
        if (p[0] == 0x48u && p[1] == 0x2Du) {
            int32_t imm = 0; std::memcpy(&imm, p + 2u, 4u);
            const uint64_t rhs = static_cast<uint64_t>(static_cast<int64_t>(imm));
            cf = (rax < rhs);
            rax -= rhs;
            zf = (rax == 0ULL);
            ip += 6u;
            continue;
        }
        if (p[0] == 0x48u && ((p[1] == 0x2Bu && p[2] == 0xC2u) || (p[1] == 0x29u && p[2] == 0xD0u))) {
            cf = (rax < rdx_imm);
            rax -= rdx_imm;
            zf = (rax == 0ULL);
            ip += 3u;
            continue;
        }
        if (p[0] == 0x48u && p[1] == 0x85u && p[2] == 0xC0u) {
            cf = false;
            zf = (rax == 0ULL);
            ip += 3u;
            continue;
        }
        if (p[0] == 0x74u || p[0] == 0x75u || p[0] == 0x76u || p[0] == 0x77u || p[0] == 0xEBu) {
            bool take = false;
            if (p[0] == 0xEBu) take = true;
            else if (p[0] == 0x74u) take = zf;
            else if (p[0] == 0x75u) take = !zf;
            else if (p[0] == 0x77u) take = (!cf && !zf);
            else if (p[0] == 0x76u) take = (cf || zf);
            ip = take ? static_cast<uintptr_t>(static_cast<int64_t>(ip + 2u) + static_cast<int8_t>(p[1])) : (ip + 2u);
            continue;
        }
        if (p[0] == 0x0Fu && (p[1] >= 0x84u && p[1] <= 0x87u)) {
            int32_t d = 0; std::memcpy(&d, p + 2u, 4u);
            bool take = false;
            if (p[1] == 0x84u) take = zf;
            else if (p[1] == 0x85u) take = !zf;
            else if (p[1] == 0x87u) take = (!cf && !zf);
            else if (p[1] == 0x86u) take = (cf || zf);
            ip = take ? static_cast<uintptr_t>(static_cast<int64_t>(ip + 6u) + d) : (ip + 6u);
            continue;
        }
        if (p[0] == 0xE9u) {
            int32_t d = 0; std::memcpy(&d, p + 1u, 4u);
            ip = static_cast<uintptr_t>(static_cast<int64_t>(ip + 5u) + d);
            continue;
        }
        return ip;
    }
    return 0u;
}

bool IsBstDispatchHead(const uint8_t* p) noexcept {
    if (!p) return true;
    if (p[0] == 0xBAu) return true;
    if (p[0] == 0x48u && (p[1] == 0xBAu || p[1] == 0x3Du || p[1] == 0x2Du)) return true;
    if (p[0] == 0x48u && p[1] == 0x83u && (p[2] == 0xF8u || p[2] == 0xE8u)) return true;
    if (p[0] == 0x48u && ((p[1] == 0x3Bu && p[2] == 0xC2u) ||
                          (p[1] == 0x39u && p[2] == 0xD0u) ||
                          (p[1] == 0x85u && p[2] == 0xC0u))) {
        return true;
    }
    if ((p[0] == 0x41u || p[0] == 0x49u) && p[1] >= 0xB8u && p[1] <= 0xBFu) return true;
    if (p[0] == 0x49u && p[1] == 0x3Bu && p[2] >= 0xC0u && p[2] <= 0xC7u) return true;
    return false;
}

uint32_t InstallGetOwnerJumpTable(uintptr_t fn_va) {
    uint8_t orig[16]{};
    if (!perf_hook::SafeReadBytes(fn_va, orig, sizeof(orig))) return 0u;
    if (orig[0] != 0x48u || orig[1] != 0x83u || orig[2] != 0xECu || orig[3] != 0x28u ||
        orig[4] != 0x48u || orig[5] != 0x8Bu || orig[6] != 0x41u || orig[7] != 0x08u ||
        orig[8] != 0xA8u || orig[9] != 0x0Au || orig[10] != 0x0Fu || orig[11] != 0x84u) {
        return 0u;
    }
    int32_t bst_rel = 0;
    std::memcpy(&bst_rel, orig + 12u, 4u);
    const uintptr_t bst_va     = static_cast<uintptr_t>(static_cast<int64_t>(fn_va + 16u) + bst_rel);
    const uintptr_t bit13_va   = fn_va + 16u;
    constexpr size_t kFnScanSz = 0x800u;

    uint32_t valid_cases = 0u;
    uintptr_t default_va = TraceScopeBstCase(fn_va, kFnScanSz, bst_va, 0ULL);
    if (!default_va) return 0u;
    uint8_t head[4]{};
    if (!perf_hook::SafeReadBytes(default_va, head, sizeof(head)) || IsBstDispatchHead(head)) {
        return 0u;
    }

    for (uint32_t bit = 0u; bit < 64u; ++bit) {
        if (bit == 1u || bit == 3u) {
            g_getowner_lut[bit] = bit13_va;
            ++valid_cases;
            continue;
        }
        const uintptr_t tgt = TraceScopeBstCase(fn_va, kFnScanSz, bst_va, 1ULL << bit);
        if (!tgt) return 0u;
        if (!perf_hook::SafeReadBytes(tgt, head, sizeof(head)) || IsBstDispatchHead(head)) {
            return 0u;
        }
        g_getowner_lut[bit] = tgt;
        if (tgt != default_va) ++valid_cases;
    }
    if (valid_cases < 10u) return 0u;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(fn_va, 96u, &is_near));
    if (!stub || !is_near) return 0u;

    uint8_t* p = stub;
    std::memcpy(p, orig, 8u); p += 8u;
    *p++ = 0xA8u; *p++ = 0x0Au;
    if (!EmitRel32Jcc(p, 0x85u, bit13_va)) return 0u;
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x84u, default_va)) return 0u;
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x50u; *p++ = 0xFFu;
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC2u;
    if (!EmitRel32Jcc(p, 0x85u, bst_va)) return 0u;
    *p++ = 0x48u; *p++ = 0x0Fu; *p++ = 0xBCu; *p++ = 0xD0u;
    const uintptr_t lut_va = reinterpret_cast<uintptr_t>(&g_getowner_lut[0]);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &lut_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0x24u; *p++ = 0xD0u;

    if (!perf_hook::InstallRawNear5Jump("STELLARIS_GetOwner_LUT", fn_va, orig, 8u, stub)) {
        return 0u;
    }
    return valid_cases;
}

// CArray<T_0x2E>::Clear (0x002CEBF0) — Empty Leaf + Stride Add
using FnArr2EClear = void(__fastcall*)(uint8_t* arr);
using FnElemDtor   = void(__fastcall*)(void* elem, int32_t flags);
FnArr2EClear g_orig_arr2e_clear = nullptr;

void __fastcall DetourArr2EClear(uint8_t* arr) {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (cnt <= 0) {
        *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
        return;
    }
    uint8_t* elem = *reinterpret_cast<uint8_t* const*>(arr + 0x08u);
    for (int32_t i = 0; i < cnt; ++i) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(elem);
        (*reinterpret_cast<const FnElemDtor*>(vt))(elem, 0);
        elem += 0x2Eu;
    }
    *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
}

// CLocalisationDatabase::Find (0x01D55E20) — O(1) Flat Open-Addressed Hash
struct LocResult {
    const char* str;
    uint32_t    len;
    uint8_t     not_found;
    uint8_t     pad[3];
};
struct LocEntry {
    uint64_t hash;
    int32_t  offset;
    int32_t  pad;
};
struct LocHashSlot {
    uint64_t key;
    int32_t  offset;
    uint32_t pad;
};
struct LocHashTable {
    const LocEntry*          src_entries    = nullptr;
    int32_t                  src_count      = 0;
    uint32_t                 src_arena_used = 0u;
    uint32_t                 mask           = 0u;
    bool                     has_zero       = false;
    int32_t                  zero_offset    = 0;
    std::vector<LocHashSlot> slots;
};

struct alignas(64) LocDbCacheSlot {
    std::atomic<const uint8_t*> db_ptr{nullptr};
    SRWLOCK                     rw_lock         = SRWLOCK_INIT;
    const LocEntry*             last_entries    = nullptr;
    int32_t                     last_count      = 0;
    uint32_t                    last_arena_used = 0u;
    uint32_t                    stable_reads    = 0u;
    bool                        valid           = false;
    LocHashTable                tbl{};
};

static constexpr uint32_t kMaxLocDbSlots        = 4u;
static constexpr uint32_t kLocStableReadThresh  = 512u;

using FnLocDbFind = LocResult*(__fastcall*)(const uint8_t* db, LocResult* out, uint64_t key_hash);
FnLocDbFind    g_orig_loc_db_find = nullptr;
uintptr_t      g_loc_str_arena_va = 0u;
LocDbCacheSlot g_loc_db_slots[kMaxLocDbSlots]{};

LocDbCacheSlot* AcquireLocDbSlot(const uint8_t* db) noexcept {
    for (uint32_t i = 0u; i < kMaxLocDbSlots; ++i) {
        const uint8_t* cur = g_loc_db_slots[i].db_ptr.load(std::memory_order_acquire);
        if (cur == db) return &g_loc_db_slots[i];
        if (cur == nullptr) {
            const uint8_t* expected = nullptr;
            if (g_loc_db_slots[i].db_ptr.compare_exchange_strong(
                    expected, db, std::memory_order_acq_rel, std::memory_order_acquire)) {
                return &g_loc_db_slots[i];
            }
            if (expected == db) return &g_loc_db_slots[i];
        }
    }
    return nullptr;
}

__forceinline bool ProbeLocHashTable(const LocHashTable& tbl,
                                     uint64_t key_hash,
                                     int32_t& out_off) noexcept {
    if (key_hash == 0ULL) {
        out_off = tbl.zero_offset;
        return tbl.has_zero;
    }
    uint32_t idx = static_cast<uint32_t>(key_hash ^ (key_hash >> 32)) & tbl.mask;
    for (;;) {
        const uint64_t sk = tbl.slots[idx].key;
        if (sk == key_hash) {
            out_off = tbl.slots[idx].offset;
            return true;
        }
        if (sk == 0ULL) return false;
        idx = (idx + 1u) & tbl.mask;
    }
}

bool TryAdvanceAndBuildLocTableLocked(
    LocDbCacheSlot* slot,
    const uint8_t* db,
    const LocEntry* entries,
    int32_t count,
    const uint8_t* arena,
    uint32_t arena_used) {
    if (slot->valid && slot->tbl.src_entries == entries && slot->tbl.src_count == count &&
        slot->tbl.src_arena_used == arena_used) {
        return true;
    }

    // Defer hash rebuild during startup loc loading until kLocStableReadThresh consecutive
    // reads observe identical (entries, count, arena_used).
    if (slot->last_entries != entries || slot->last_count != count ||
        slot->last_arena_used != arena_used) {
        slot->last_entries    = entries;
        slot->last_count      = count;
        slot->last_arena_used = arena_used;
        slot->stable_reads    = 1u;
        return false;
    }
    if (slot->stable_reads < kLocStableReadThresh) {
        ++slot->stable_reads;
        return false;
    }

    uint32_t cap = 256u;
    const uint32_t want = static_cast<uint32_t>(count) * 2u;
    while (cap < want && cap < (1u << 24)) cap <<= 1;
    if (cap < want) {
        return false;
    }

    LocHashTable& dst = slot->tbl;
    dst.slots.assign(cap, LocHashSlot{0ULL, 0, 0u});
    dst.mask           = cap - 1u;
    dst.has_zero       = false;
    dst.zero_offset    = 0;
    dst.src_entries    = entries;
    dst.src_count      = count;
    dst.src_arena_used = arena_used;

    for (int32_t i = 0; i < count; ++i) {
        const uint64_t k = entries[i].hash;
        const int32_t  o = entries[i].offset;
        if (k == 0ULL) {
            if (!dst.has_zero) {
                dst.has_zero    = true;
                dst.zero_offset = o;
            }
            continue;
        }
        uint32_t idx = static_cast<uint32_t>(k ^ (k >> 32)) & dst.mask;
        for (;;) {
            if (dst.slots[idx].key == 0ULL) {
                dst.slots[idx].key    = k;
                dst.slots[idx].offset = o;
                break;
            }
            if (dst.slots[idx].key == k) {
                // Keep FIRST occurrence to match std::lower_bound exactly!
                break;
            }
            idx = (idx + 1u) & dst.mask;
        }
    }

    // Re-verify the DB did not mutate mid-build before publishing.
    if (*reinterpret_cast<const LocEntry* const*>(db + 0x38u) != entries ||
        *reinterpret_cast<const int32_t*>(db + 0x44u) != count ||
        *reinterpret_cast<const uint32_t*>(arena + 0x34u) != arena_used) {
        slot->valid        = false;
        slot->stable_reads = 0u;
        return false;
    }

    slot->valid = true;
    return true;
}

LocResult* __fastcall DetourLocDbFind(const uint8_t* db, LocResult* out, uint64_t key_hash) {
    const int32_t count = *reinterpret_cast<const int32_t*>(db + 0x44u);
    if (count <= 0) {
        out->str       = nullptr;
        out->len       = 0u;
        out->not_found = 1u;
        return out;
    }
    if (count < 64 || count > (1 << 23)) {
        return g_orig_loc_db_find(db, out, key_hash);
    }

    const uint8_t* const arena = *reinterpret_cast<const uint8_t* const*>(g_loc_str_arena_va);
    if (!arena) {
        return g_orig_loc_db_find(db, out, key_hash);
    }
    const LocEntry* const entries    = *reinterpret_cast<const LocEntry* const*>(db + 0x38u);
    const uint32_t        arena_used = *reinterpret_cast<const uint32_t*>(arena + 0x34u);
    if (!entries) {
        return g_orig_loc_db_find(db, out, key_hash);
    }

    LocDbCacheSlot* const slot = AcquireLocDbSlot(db);
    if (!slot) {
        return g_orig_loc_db_find(db, out, key_hash);
    }

    int32_t found_off = 0;
    bool    found     = false;
    bool    probed    = false;

    AcquireSRWLockShared(&slot->rw_lock);
    if (slot->valid && slot->tbl.src_entries == entries && slot->tbl.src_count == count &&
        slot->tbl.src_arena_used == arena_used) {
        found  = ProbeLocHashTable(slot->tbl, key_hash, found_off);
        probed = true;
    }
    ReleaseSRWLockShared(&slot->rw_lock);

    if (!probed) {
        if (!TryAcquireSRWLockExclusive(&slot->rw_lock)) {
            return g_orig_loc_db_find(db, out, key_hash);
        }
        if (TryAdvanceAndBuildLocTableLocked(slot, db, entries, count, arena, arena_used)) {
            found  = ProbeLocHashTable(slot->tbl, key_hash, found_off);
            probed = true;
        }
        ReleaseSRWLockExclusive(&slot->rw_lock);
        if (!probed) {
            return g_orig_loc_db_find(db, out, key_hash);
        }
    }

    if (found) {
        const char* const s = *reinterpret_cast<const char* const*>(arena + 0x28u) + found_off;
        out->str       = s;
        out->len       = *reinterpret_cast<const uint32_t*>(s - 4);
        out->not_found = 0u;
        return out;
    }
    out->str       = nullptr;
    out->len       = 0u;
    out->not_found = 1u;
    return out;
}

// CContainerWindow::FindChildByName (0x01DDA1A0) — Zero-Alloca ASCII Scan
using FnGuiFindChild = void*(__fastcall*)(const uint8_t* name_cstr, const uint8_t* names_arr, const uint8_t* ptrs_arr);
FnGuiFindChild g_orig_gui_find_child = nullptr;

void* __fastcall DetourGuiFindChild(const uint8_t* name_cstr, const uint8_t* names_arr, const uint8_t* ptrs_arr) {
    const int32_t count = *reinterpret_cast<const int32_t*>(names_arr + 0x14u);
    if (count <= 0) return nullptr;

    const int64_t len = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(name_cstr + 0x20u));
    if (len < 0 || len > 255) {
        return g_orig_gui_find_child(name_cstr, names_arr, ptrs_arr);
    }

    const uint64_t cap = *reinterpret_cast<const uint64_t*>(name_cstr + 0x28u);
    const char* const src = (cap >= 16ULL)
        ? *reinterpret_cast<const char* const*>(name_cstr + 0x10u)
        : reinterpret_cast<const char*>(name_cstr + 0x10u);

    char lower_buf[256];
    int64_t eff_len = len;
    for (int64_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(src[i]);
        if (c == 0u) {
            lower_buf[i] = '\0';
            eff_len = i + 1; // strncmp compares up to and including NUL!
            break;
        }
        if (c >= 0x80u) {
            return g_orig_gui_find_child(name_cstr, names_arr, ptrs_arr);
        }
        lower_buf[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c | 0x20u) : c);
    }

    const uint8_t* const arr_base = *reinterpret_cast<const uint8_t* const*>(names_arr + 0x08u);
    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* const entry = arr_base + static_cast<size_t>(i) * 0x30u;
        if (*reinterpret_cast<const int32_t*>(entry + 0x20u) != static_cast<int32_t>(len)) {
            continue;
        }
        const uint64_t ecap = *reinterpret_cast<const uint64_t*>(entry + 0x28u);
        const char* const ep = (ecap >= 16ULL)
            ? *reinterpret_cast<const char* const*>(entry + 0x10u)
            : reinterpret_cast<const char*>(entry + 0x10u);
        if (eff_len == 0 || std::memcmp(lower_buf, ep, static_cast<size_t>(eff_len)) == 0) {
            void* const* ptrs = *reinterpret_cast<void* const* const*>(ptrs_arr + 0x08u);
            return ptrs[i];
        }
    }
    return nullptr;
}

// CGui::Update (0x01DC6BC0..0x01DC6CD1) — O(K*N) -> O(N+K) Batch Window Delete
using FnGuiObjDtor = void(__fastcall*)(void* obj, int32_t flags);

void***  g_gui_def_arr_ptr = nullptr;
int32_t* g_gui_def_cnt_ptr = nullptr;
std::vector<uintptr_t> g_gui_del_hashset;
std::atomic<uint64_t>  g_gui_batch_del_hits{0u};

void __fastcall FastFlushDeferredGuiDeletes(uint8_t* gui) {
    if (!g_gui_def_cnt_ptr || !g_gui_def_arr_ptr) return;
    const int32_t snap_cnt = *g_gui_def_cnt_ptr;
    if (snap_cnt <= 0) return;

    void** const win_arr = *reinterpret_cast<void***>(gui + 0x168u);
    const int32_t win_cnt = *reinterpret_cast<const int32_t*>(gui + 0x174u);

    if (snap_cnt >= 8 && win_cnt >= 32 && win_arr != nullptr) {
        // Build open-addressed pointer set for snap_cnt deferred deletions (O(K))
        size_t cap = 32u;
        const size_t want = static_cast<size_t>(snap_cnt) * 2u;
        while (cap < want) cap <<= 1;
        g_gui_del_hashset.assign(cap, 0u);
        const size_t mask = cap - 1u;

        void** const def_arr = *g_gui_def_arr_ptr;
        for (int32_t i = 0; i < snap_cnt; ++i) {
            const uintptr_t p = reinterpret_cast<uintptr_t>(def_arr[i]);
            if (!p) continue;
            size_t idx = ((p >> 4) ^ (p >> 16)) & mask;
            while (g_gui_del_hashset[idx] != 0u && g_gui_del_hashset[idx] != p) {
                idx = (idx + 1u) & mask;
            }
            g_gui_del_hashset[idx] = p;
        }

        // Single-pass O(N) compaction of CGui::m_AllWindows
        int32_t out_n = 0;
        for (int32_t i = 0; i < win_cnt; ++i) {
            void* const w = win_arr[i];
            const uintptr_t wp = reinterpret_cast<uintptr_t>(w);
            bool hit = false;
            if (wp != 0u) {
                size_t idx = ((wp >> 4) ^ (wp >> 16)) & mask;
                for (;;) {
                    const uintptr_t slot = g_gui_del_hashset[idx];
                    if (slot == wp) { hit = true; break; }
                    if (slot == 0u) break;
                    idx = (idx + 1u) & mask;
                }
            }
            if (!hit) {
                win_arr[out_n++] = w;
            }
        }
        *reinterpret_cast<int32_t*>(gui + 0x174u) = out_n;
        g_gui_batch_del_hits.fetch_add(static_cast<uint64_t>(snap_cnt), std::memory_order_relaxed);

        // Invoke virtual destructors in exact reverse order (re-reading *g_gui_def_arr_ptr in case of growth)
        for (int32_t i = snap_cnt - 1; i >= 0; --i) {
            void* const obj = (*g_gui_def_arr_ptr)[i];
            if (obj) {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(obj);
                (*reinterpret_cast<const FnGuiObjDtor*>(vt + 0x28u))(obj, 1);
            }
        }
    } else {
        // Small-batch exact vanilla order
        for (int32_t i = snap_cnt - 1; i >= 0; --i) {
            void* const obj = (*g_gui_def_arr_ptr)[i];
            void** const wa = *reinterpret_cast<void***>(gui + 0x168u);
            const int32_t wc = *reinterpret_cast<const int32_t*>(gui + 0x174u);
            if (wa && wc > 0) {
                int32_t out_n = 0;
                for (int32_t j = 0; j < wc; ++j) {
                    if (wa[j] != obj) wa[out_n++] = wa[j];
                }
                *reinterpret_cast<int32_t*>(gui + 0x174u) = out_n;
            }
            if (obj) {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(obj);
                (*reinterpret_cast<const FnGuiObjDtor*>(vt + 0x28u))(obj, 1);
            }
        }
    }

    // Shift any newly queued deletions (appended during destructors) down to index 0
    const int32_t new_cnt = *g_gui_def_cnt_ptr;
    const int32_t rem     = new_cnt - snap_cnt;
    if (rem > 0) {
        void** const arr = *g_gui_def_arr_ptr;
        std::memmove(arr, arr + snap_cnt, static_cast<size_t>(rem) * sizeof(void*));
        *g_gui_def_cnt_ptr = rem;
    } else {
        *g_gui_def_cnt_ptr = 0;
    }
}

bool InstallGuiBatchDeleteStub(uintptr_t loop_site, uintptr_t loop_done) {
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(loop_site, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x63u || orig[2] != 0x2Du) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(loop_site, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xCBu;
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&FastFlushDeferredGuiDeletes);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u;
    if (!EmitRel32Jmp(p, loop_done)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_G5_GuiBatchDel", loop_site, orig, 7u, stub);
}

// CTimer::CTimer (0x01D605E0) & CTimer::~CTimer (0x01D60760) — O(1) Unlink
struct TimerListNode {
    void*          obj;
    TimerListNode* prev;
    TimerListNode* next;
    uint8_t        deleted;
    uint8_t        pad[7];
};

using FnTimerCtor      = void*(__fastcall*)(void* self);
using FnTimerDtor      = void*(__fastcall*)(void* self, int32_t flags);
using FnCrtDeleteSized = void(__fastcall*)(void* ptr, size_t sz);

FnTimerCtor      g_orig_timer_ctor      = nullptr;
FnTimerDtor      g_orig_timer_dtor      = nullptr;
FnCrtDeleteSized g_fn_crt_delete_sized  = nullptr;
TimerListNode**  g_timer_head_ptr       = nullptr;
TimerListNode**  g_timer_tail_ptr       = nullptr;
int32_t*         g_timer_cnt_ptr        = nullptr;
uint8_t*         g_timer_iter_ptr       = nullptr;
uintptr_t        g_timer_vtbl_a_va      = 0u;
uintptr_t        g_timer_vtbl_b_va      = 0u;

struct TimerMapEntry {
    uintptr_t      key;  // 0 = empty, 1 = tombstone
    TimerListNode* node;
};

std::atomic<uint32_t>      g_timer_map_lock{0u};
std::vector<TimerMapEntry> g_timer_map;
size_t                     g_timer_map_used = 0u;
size_t                     g_timer_map_tomb = 0u;
std::atomic<uint64_t>      g_timer_o1_unlinks{0u};

__forceinline void LockTimerMap() noexcept {
    while (g_timer_map_lock.exchange(1u, std::memory_order_acquire) != 0u) {
        _mm_pause();
    }
}
__forceinline void UnlockTimerMap() noexcept {
    g_timer_map_lock.store(0u, std::memory_order_release);
}

void RehashTimerMap(size_t new_cap) {
    std::vector<TimerMapEntry> next(new_cap, TimerMapEntry{0u, nullptr});
    const size_t mask = new_cap - 1u;
    size_t used = 0u;
    for (const auto& e : g_timer_map) {
        if (e.key > 1u) {
            size_t idx = ((e.key >> 4) ^ (e.key >> 16)) & mask;
            while (next[idx].key != 0u) idx = (idx + 1u) & mask;
            next[idx] = e;
            ++used;
        }
    }
    g_timer_map.swap(next);
    g_timer_map_used = used;
    g_timer_map_tomb = 0u;
}

void TimerMapInsert(void* obj, TimerListNode* node) {
    const uintptr_t k = reinterpret_cast<uintptr_t>(obj);
    if (k <= 1u || !node) return;
    LockTimerMap();
    if (g_timer_map.empty()) {
        RehashTimerMap(1024u);
    } else if ((g_timer_map_used + g_timer_map_tomb + 1u) * 2u >= g_timer_map.size()) {
        const size_t next_cap = (g_timer_map_used * 4u >= g_timer_map.size())
            ? (g_timer_map.size() * 2u) : g_timer_map.size();
        RehashTimerMap(next_cap);
    }
    const size_t mask = g_timer_map.size() - 1u;
    size_t idx = ((k >> 4) ^ (k >> 16)) & mask;
    size_t first_tomb = SIZE_MAX;
    for (;;) {
        const uintptr_t ek = g_timer_map[idx].key;
        if (ek == k) {
            g_timer_map[idx].node = node;
            UnlockTimerMap();
            return;
        }
        if (ek == 0u) {
            if (first_tomb != SIZE_MAX) {
                idx = first_tomb;
                --g_timer_map_tomb;
            }
            g_timer_map[idx].key  = k;
            g_timer_map[idx].node = node;
            ++g_timer_map_used;
            UnlockTimerMap();
            return;
        }
        if (ek == 1u && first_tomb == SIZE_MAX) {
            first_tomb = idx;
        }
        idx = (idx + 1u) & mask;
    }
}

TimerListNode* TimerMapTake(void* obj) noexcept {
    const uintptr_t k = reinterpret_cast<uintptr_t>(obj);
    if (k <= 1u) return nullptr;
    LockTimerMap();
    if (g_timer_map.empty()) {
        UnlockTimerMap();
        return nullptr;
    }
    const size_t mask = g_timer_map.size() - 1u;
    size_t idx = ((k >> 4) ^ (k >> 16)) & mask;
    for (;;) {
        const uintptr_t ek = g_timer_map[idx].key;
        if (ek == k) {
            TimerListNode* const node = g_timer_map[idx].node;
            g_timer_map[idx].key  = 1u;
            g_timer_map[idx].node = nullptr;
            --g_timer_map_used;
            ++g_timer_map_tomb;
            UnlockTimerMap();
            return node;
        }
        if (ek == 0u) {
            UnlockTimerMap();
            return nullptr;
        }
        idx = (idx + 1u) & mask;
    }
}

void* __fastcall DetourTimerCtor(void* self) {
    void* ret = g_orig_timer_ctor(self);
    if (g_timer_tail_ptr) {
        TimerListNode* const tail = *g_timer_tail_ptr;
        if (tail && tail->obj == self && tail->deleted == 0u) {
            TimerMapInsert(self, tail);
        }
    }
    return ret;
}

void* __fastcall DetourTimerDtor(void* self, int32_t flags) {
    if (!self || !g_timer_head_ptr || !g_timer_tail_ptr || !g_timer_cnt_ptr ||
        !g_timer_iter_ptr || !g_fn_crt_delete_sized) {
        return g_orig_timer_dtor(self, flags);
    }
    TimerListNode* const node = TimerMapTake(self);
    if (node && *g_timer_head_ptr != nullptr && *g_timer_cnt_ptr > 0 &&
        node->obj == self && node->deleted == 0u) {
        TimerListNode* const prev = node->prev;
        TimerListNode* const next = node->next;
        const bool linked_ok =
            (prev ? (prev->next == node) : (*g_timer_head_ptr == node)) &&
            (next ? (next->prev == node) : (*g_timer_tail_ptr == node));
        if (linked_ok) {
            *reinterpret_cast<uintptr_t*>(self) = g_timer_vtbl_a_va;
            if (*g_timer_iter_ptr != 0u) {
                node->deleted = 1u;
            } else {
                if (prev) prev->next = next;
                if (next) next->prev = prev;
                if (*g_timer_head_ptr == node) *g_timer_head_ptr = next;
                if (*g_timer_tail_ptr == node) *g_timer_tail_ptr = prev;
                g_fn_crt_delete_sized(node, 0x20u);
                --(*g_timer_cnt_ptr);
            }
            *reinterpret_cast<uintptr_t*>(self) = g_timer_vtbl_b_va;
            if ((flags & 1) != 0) {
                g_fn_crt_delete_sized(self, 0x30u);
            }
            g_timer_o1_unlinks.fetch_add(1u, std::memory_order_relaxed);
            return self;
        }
    }
    return g_orig_timer_dtor(self, flags);
}

} // namespace

bool InitSimDeepAccel(uintptr_t host_base, const SimDeepAccelConfig& cfg) {
    g_stats = SimDeepAccelStats{};
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;
    g_zero_seed_hash = ComputeEventScopeSeedHash(0u);

    // CModifierNode::InvalidateDependents + MarkNodeDirty
    if (cfg.modnode_inval_opt) {
        if (s.rva_modnode_inval_dep_fn && s.rva_modmgr_ptr && s.rva_modnode_mark_rec_fn) {
            g_modmgr_ptr_va        = host_base + s.rva_modmgr_ptr;
            g_fn_modnode_mark_rec  = reinterpret_cast<FnModNodeMarkRec>(host_base + s.rva_modnode_mark_rec_fn);
            if (HookFn("STELLARIS_D1_ModNodeInval", host_base, s.rva_modnode_inval_dep_fn,
                       s.near_modnode_inval_dep_fn,
                       reinterpret_cast<void*>(&DetourModNodeInvalidateDependents),
                       reinterpret_cast<void**>(&g_orig_modnode_inval_dep))) {
                ++g_stats.d1_modnode_hooks;
            }
        }
        if (s.rva_modsys_mark_dirty_fn && s.rva_modsys_get_tls_fn && s.rva_modsys_dirty_ins_fn) {
            g_fn_modsys_get_tls   = reinterpret_cast<FnModSysGetTls>(host_base + s.rva_modsys_get_tls_fn);
            g_fn_modsys_dirty_ins = reinterpret_cast<FnModSysDirtyIns>(host_base + s.rva_modsys_dirty_ins_fn);
            if (HookFn("STELLARIS_D1_ModSysDirty", host_base, s.rva_modsys_mark_dirty_fn,
                       s.near_modsys_mark_dirty_fn,
                       reinterpret_cast<void*>(&DetourModSysMarkDirty),
                       reinterpret_cast<void**>(&g_orig_modsys_mark_dirty))) {
                ++g_stats.d1_modnode_hooks;
            }
        }
        if (s.rva_modnode_add_dep_fn && s.rva_modsys_dirty_ins_fn && g_orig_modnode_inval_dep != nullptr) {
            if (HookFn("STELLARIS_W11_ModNodeAddDep", host_base, s.rva_modnode_add_dep_fn,
                       s.near_modnode_add_dep_fn,
                       reinterpret_cast<void*>(&DetourModNodeAddDependent),
                       reinterpret_cast<void**>(&g_orig_modnode_add_dep))) {
                ++g_stats.d1_modnode_hooks;
            }
        }
    }

    // CVariableValue 5-function dynamic 4 KB scope-change bitset
    if (cfg.varval_bitset_fast && s.rva_varval_has_scope_fn) {
        const uintptr_t hs_va = host_base + s.rva_varval_has_scope_fn;
        auto orig_probe = reinterpret_cast<FnVarValHasScope>(hs_va);
        std::memset(g_scope_tok_bits, 0, sizeof(g_scope_tok_bits));
        alignas(8) uint8_t dummy[0x1B0]{};
        for (uint32_t t = 0u; t < kScopeTokLimit; ++t) {
            *reinterpret_cast<uint32_t*>(dummy + 0x68u) = t;
            if (orig_probe(dummy) != 0u) {
                g_scope_tok_bits[t >> 6] |= (1ULL << (t & 63u));
            }
        }
        g_scope_bits_ready = true;

        // 0x003E6CF0 starts with `48 8B D1 (mov rdx, rcx)` + `4C 8D 05 rel32 (lea r8, [rip - rva] = host_base)` (10B).
        // Build relocated original trampoline (`mov rdx, rcx; movabs r8, host_base; jmp hs_va+10`) + raw near-5 jump!
        uint8_t hs_orig[10]{};
        if (perf_hook::SafeReadBytes(hs_va, hs_orig, sizeof(hs_orig)) &&
            hs_orig[0] == 0x48u && hs_orig[1] == 0x8Bu && hs_orig[2] == 0xD1u &&
            hs_orig[3] == 0x4Cu && hs_orig[4] == 0x8Du && hs_orig[5] == 0x05u) {
            bool is_near = false;
            uint8_t* pool = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(hs_va, 64u, &is_near));
            if (pool && is_near) {
                uint8_t* tp = pool;
                // Relocated original fallback: mov rdx, rcx; movabs r8, host_base; jmp hs_va + 10
                *tp++ = 0x48u; *tp++ = 0x8Bu; *tp++ = 0xD1u;
                *tp++ = 0x49u; *tp++ = 0xB8u;
                std::memcpy(tp, &host_base, 8u); tp += 8u;
                if (EmitRel32Jmp(tp, hs_va + 10u)) {
                    uint8_t* entry_stub = tp;
                    const uintptr_t det_va = reinterpret_cast<uintptr_t>(&DetourVarValHasScope);
                    *tp++ = 0x48u; *tp++ = 0xB8u;
                    std::memcpy(tp, &det_va, 8u); tp += 8u;
                    *tp++ = 0xFFu; *tp++ = 0xE0u; // jmp rax
                    g_orig_varval_has_scope = reinterpret_cast<FnVarValHasScope>(pool);
                    if (perf_hook::InstallRawNear5Jump("STELLARIS_D2_HasScope", hs_va, hs_orig, 10u, entry_stub)) {
                        ++g_stats.d2_varval_hooks;
                    }
                }
            }
        }
        if (s.rva_varval_get_int_fn && s.rva_varval_get_int_eval_fn) {
            g_fn_varval_get_int_eval = reinterpret_cast<FnVarValGetInt>(host_base + s.rva_varval_get_int_eval_fn);
            if (HookFn("STELLARIS_D2_GetInt", host_base, s.rva_varval_get_int_fn,
                       s.near_varval_get_int_fn,
                       reinterpret_cast<void*>(&DetourVarValGetInt),
                       reinterpret_cast<void**>(&g_orig_varval_get_int))) {
                ++g_stats.d2_varval_hooks;
            }
        }
        if (s.rva_varval_get_fixed_fn) {
            if (HookFn("STELLARIS_D2_GetFixed", host_base, s.rva_varval_get_fixed_fn,
                       s.near_varval_get_fixed_fn,
                       reinterpret_cast<void*>(&DetourVarValGetFixed),
                       reinterpret_cast<void**>(&g_orig_varval_get_fixed))) {
                ++g_stats.d2_varval_hooks;
            }
        }
        if (s.rva_varval_check_3b40_fn && s.rva_varval_3b40_eval_fn) {
            g_fn_varval_3b40_eval = reinterpret_cast<FnVarValCheckV>(host_base + s.rva_varval_3b40_eval_fn);
            if (HookFn("STELLARIS_D2_Check3B40", host_base, s.rva_varval_check_3b40_fn,
                       s.near_varval_check_3b40_fn,
                       reinterpret_cast<void*>(&DetourVarValCheck3B40),
                       reinterpret_cast<void**>(&g_orig_varval_check_3b40))) {
                ++g_stats.d2_varval_hooks;
            }
        }
        if (s.rva_varval_get_fixed2_fn) {
            if (HookFn("STELLARIS_D2_GetFixed2", host_base, s.rva_varval_get_fixed2_fn,
                       s.near_varval_get_fixed2_fn,
                       reinterpret_cast<void*>(&DetourVarValGetFixed2),
                       reinterpret_cast<void**>(&g_orig_varval_get_fixed2))) {
                ++g_stats.d2_varval_hooks;
            }
        }
    }

    // CEventScope remaining lifecycle
    if (cfg.event_scope_lifecycle && s.rva_event_scope_vtbl_a && s.rva_event_scope_vtbl_b) {
        g_scope_vtbl_a_va = host_base + s.rva_event_scope_vtbl_a;
        g_scope_vtbl_b_va = host_base + s.rva_event_scope_vtbl_b;

        if (s.rva_smallarr_saved_dtor_fn && s.rva_smallarr_saved_clear_fn &&
            s.rva_smallarr_saved_vtbl2 && s.rva_crt_free_fn) {
            g_fn_smallarr_clear = reinterpret_cast<FnSmallArrClear>(host_base + s.rva_smallarr_saved_clear_fn);
            g_fn_crt_free       = reinterpret_cast<FnCrtFree>(host_base + s.rva_crt_free_fn);
            g_smallarr_vtbl2_va = host_base + s.rva_smallarr_saved_vtbl2;
            if (HookFn("STELLARIS_D3_SmallArrDtor", host_base, s.rva_smallarr_saved_dtor_fn,
                       s.near_smallarr_saved_dtor_fn,
                       reinterpret_cast<void*>(&DetourSmallArrSavedDtor),
                       reinterpret_cast<void**>(&g_orig_smallarr_dtor))) {
                ++g_stats.d3_scope_life_hooks;
            }
            if (s.rva_event_scope_dtor_fn &&
                HookFn("STELLARIS_D3_ScopeDtor", host_base, s.rva_event_scope_dtor_fn,
                       s.near_event_scope_dtor_fn,
                       reinterpret_cast<void*>(&DetourEventScopeDtor),
                       reinterpret_cast<void**>(&g_orig_scope_dtor))) {
                ++g_stats.d3_scope_life_hooks;
            }
        }
        if (s.rva_event_scope_assign_fn &&
            HookFn("STELLARIS_D3_ScopeAssign", host_base, s.rva_event_scope_assign_fn,
                   s.near_event_scope_assign_fn,
                   reinterpret_cast<void*>(&DetourEventScopeAssign),
                   reinterpret_cast<void**>(&g_orig_scope_assign))) {
            ++g_stats.d3_scope_life_hooks;
        }
        if (s.rva_event_scope_defctor_fn &&
            HookFn("STELLARIS_D3_ScopeDefCtor", host_base, s.rva_event_scope_defctor_fn,
                   s.near_event_scope_defctor_fn,
                   reinterpret_cast<void*>(&DetourEventScopeDefCtor),
                   reinterpret_cast<void**>(&g_orig_scope_defctor))) {
            ++g_stats.d3_scope_life_hooks;
        }
        if (s.rva_event_scope_seedctor_fn &&
            HookFn("STELLARIS_D3_ScopeSeedCtor", host_base, s.rva_event_scope_seedctor_fn,
                   s.near_event_scope_seedctor_fn,
                   reinterpret_cast<void*>(&DetourEventScopeSeedCtor),
                   reinterpret_cast<void**>(&g_orig_scope_seedctor))) {
            ++g_stats.d3_scope_life_hooks;
        }
    }

    // CGalaxy Hyperlane Distance Cache (Clear + 4 GetDist siblings)
    if (cfg.galaxy_dist_cache && s.rva_galaxy_clear_dist_fn) {
        if (HookFn("STELLARIS_D4_GalClearDist", host_base, s.rva_galaxy_clear_dist_fn,
                   s.near_galaxy_clear_dist_fn,
                   reinterpret_cast<void*>(&DetourGalaxyClearDist),
                   reinterpret_cast<void**>(&g_orig_galaxy_clear_dist))) {
            ++g_stats.d4_galaxy_dist_hooks;
            if (HookFn("STELLARIS_D4_GalDist1", host_base, s.rva_galaxy_get_dist1_fn,
                       s.near_galaxy_get_dist1_fn,
                       reinterpret_cast<void*>(&DetourGalaxyGetDist<0, 0, 0x39C0u>),
                       reinterpret_cast<void**>(&g_orig_galaxy_get_dist[0]))) {
                ++g_stats.d4_galaxy_dist_hooks;
            }
            if (HookFn("STELLARIS_D4_GalDist2", host_base, s.rva_galaxy_get_dist2_fn,
                       s.near_galaxy_get_dist2_fn,
                       reinterpret_cast<void*>(&DetourGalaxyGetDist<1, 1, 0x39E0u>),
                       reinterpret_cast<void**>(&g_orig_galaxy_get_dist[1]))) {
                ++g_stats.d4_galaxy_dist_hooks;
            }
            if (HookFn("STELLARIS_D4_GalDist3", host_base, s.rva_galaxy_get_dist3_fn,
                       s.near_galaxy_get_dist3_fn,
                       reinterpret_cast<void*>(&DetourGalaxyGetDist<2, 1, 0x39E0u>),
                       reinterpret_cast<void**>(&g_orig_galaxy_get_dist[2]))) {
                ++g_stats.d4_galaxy_dist_hooks;
            }
            if (HookFn("STELLARIS_D4_GalDist4", host_base, s.rva_galaxy_get_dist4_fn,
                       s.near_galaxy_get_dist4_fn,
                       reinterpret_cast<void*>(&DetourGalaxyGetDist<3, 2, 0x3A00u>),
                       reinterpret_cast<void**>(&g_orig_galaxy_get_dist[3]))) {
                ++g_stats.d4_galaxy_dist_hooks;
            }
        }
    }

    if (cfg.hyperlane_cost_div && s.rva_hyperlane_edge_cost_fn && s.rva_hl_cost_add_ptr && s.rva_hl_cost_div_ptr) {
        g_hl_cost_add_va = host_base + s.rva_hl_cost_add_ptr;
        g_hl_cost_div_va = host_base + s.rva_hl_cost_div_ptr;
        g_stats.d5_hl_cost_hooked = HookFn("STELLARIS_D5_HlEdgeCost", host_base,
                                           s.rva_hyperlane_edge_cost_fn, s.near_hyperlane_edge_cost_fn,
                                           reinterpret_cast<void*>(&DetourHyperlaneEdgeCost),
                                           reinterpret_cast<void**>(&g_orig_hl_edge_cost));
    }

    if (cfg.pop_scale_div && s.rva_pop_amount_scale_ptr) {
        g_pop_scale_va = host_base + s.rva_pop_amount_scale_ptr;
        if (HookFn("STELLARIS_D6_PopScale", host_base, s.rva_pop_count_to_scale_fn,
                   s.near_pop_count_to_scale_fn,
                   reinterpret_cast<void*>(&DetourPopCountToScale),
                   reinterpret_cast<void**>(&g_orig_pop_count_to_scale))) {
            ++g_stats.d6_pop_scale_hooks;
        }
        if (HookFn("STELLARIS_D6_WorkScale", host_base, s.rva_workforce_to_scale_fn,
                   s.near_workforce_to_scale_fn,
                   reinterpret_cast<void*>(&DetourWorkforceToScale),
                   reinterpret_cast<void**>(&g_orig_workforce_to_scale))) {
            ++g_stats.d6_pop_scale_hooks;
        }
    }

    // Remaining 3 hot inlined CModifier scans
    if (cfg.combat_hab_mod_simd && s.rva_mod_def_db_ptr) {
        g_mod_def_db_ptr_va = host_base + s.rva_mod_def_db_ptr;
        if (s.rva_shipsize_get_mod_val) {
            g_fn_shipsize_get_mod = reinterpret_cast<FnShipSizeGetModVal>(host_base + s.rva_shipsize_get_mod_val);
            if (s.rva_calc_combat_wep_mods_fn && s.rva_wep_type_mod_tbl) {
                g_wep_type_mod_tbl_va = host_base + s.rva_wep_type_mod_tbl;
                if (HookFn("STELLARIS_D7_CombatWepMods", host_base, s.rva_calc_combat_wep_mods_fn,
                           s.near_calc_combat_wep_mods_fn,
                           reinterpret_cast<void*>(&DetourCalcCombatWepMods),
                           reinterpret_cast<void**>(&g_orig_calc_wep_mods))) {
                    ++g_stats.d7_combat_hab_hooks;
                }
            }
            if (s.rva_get_dmg_red_mods_fn && s.rva_dmg_red_mod_tbl) {
                g_dmg_red_mod_tbl_va = host_base + s.rva_dmg_red_mod_tbl;
                if (HookFn("STELLARIS_D7_DmgRedMods", host_base, s.rva_get_dmg_red_mods_fn,
                           s.near_get_dmg_red_mods_fn,
                           reinterpret_cast<void*>(&DetourGetDmgRedMods),
                           reinterpret_cast<void**>(&g_orig_get_dmg_red))) {
                    ++g_stats.d7_combat_hab_hooks;
                }
            }
        }
        if (s.rva_calc_hab_scan_site && s.rva_calc_hab_scan_done && s.rva_hab_base_ptr && s.hab_mod_id) {
            g_hab_base_ptr_va = host_base + s.rva_hab_base_ptr;
            g_hab_mod_id      = static_cast<int32_t>(s.hab_mod_id);
            if (InstallCalcHabitabilityStub(host_base + s.rva_calc_hab_scan_site,
                                            host_base + s.rva_calc_hab_scan_done)) {
                ++g_stats.d7_combat_hab_hooks;
            }
        }
    }

    // CEventScope::GetOwner O(1) BSF jump table
    if (cfg.event_scope_getowner && s.rva_event_scope_getowner_fn) {
        g_stats.d8_getowner_cases = InstallGetOwnerJumpTable(host_base + s.rva_event_scope_getowner_fn);
    }

    if (cfg.arr2e_clear_fast && s.rva_arr2e_clear_fn) {
        g_stats.d9_arr2e_hooked = HookFn("STELLARIS_D9_Arr2EClear", host_base,
                                         s.rva_arr2e_clear_fn, s.near_arr2e_clear_fn,
                                         reinterpret_cast<void*>(&DetourArr2EClear),
                                         reinterpret_cast<void**>(&g_orig_arr2e_clear));
    }

    // CLocalisationDatabase::Find O(1) flat hash sidecar
    if (cfg.loc_db_hash_sidecar && s.rva_loc_db_find_fn && s.rva_loc_str_arena_ptr) {
        g_loc_str_arena_va = host_base + s.rva_loc_str_arena_ptr;
        g_stats.u1_loc_db_hooked = HookFn("STELLARIS_U1_LocDbFind", host_base,
                                          s.rva_loc_db_find_fn, s.near_loc_db_find_fn,
                                          reinterpret_cast<void*>(&DetourLocDbFind),
                                          reinterpret_cast<void**>(&g_orig_loc_db_find));
    }

    // CContainerWindow::FindChildByName zero-alloca ASCII fast scan
    if (cfg.gui_find_child_fast && s.rva_gui_find_child_fn) {
        g_stats.u2_gui_find_hooked = HookFn("STELLARIS_U2_GuiFindChild", host_base,
                                            s.rva_gui_find_child_fn, s.near_gui_find_child_fn,
                                            reinterpret_cast<void*>(&DetourGuiFindChild),
                                            reinterpret_cast<void**>(&g_orig_gui_find_child));
    }

    // CGui::Update deferred-delete O(K*N) -> O(N+K) batch removal
    if (cfg.gui_batch_delete_opt && s.rva_gui_update_loop_site && s.rva_gui_update_loop_done &&
        s.rva_gui_deferred_del_arr && s.rva_gui_deferred_del_cnt) {
        g_gui_def_arr_ptr = reinterpret_cast<void***>(host_base + s.rva_gui_deferred_del_arr);
        g_gui_def_cnt_ptr = reinterpret_cast<int32_t*>(host_base + s.rva_gui_deferred_del_cnt);
        g_stats.g5_gui_del_hooked = InstallGuiBatchDeleteStub(
            host_base + s.rva_gui_update_loop_site,
            host_base + s.rva_gui_update_loop_done);
    }

    // CTimer::~CTimer O(N) -> O(1) linked-list node hash index
    if (cfg.timer_dtor_o1_index && s.rva_timer_ctor_fn && s.rva_timer_dtor_fn &&
        s.rva_timer_list_head && s.rva_timer_list_tail && s.rva_timer_list_cnt &&
        s.rva_timer_list_iter && s.rva_timer_vtbl_a && s.rva_timer_vtbl_b &&
        s.rva_crt_delete_sized_fn) {
        g_timer_head_ptr      = reinterpret_cast<TimerListNode**>(host_base + s.rva_timer_list_head);
        g_timer_tail_ptr      = reinterpret_cast<TimerListNode**>(host_base + s.rva_timer_list_tail);
        g_timer_cnt_ptr       = reinterpret_cast<int32_t*>(host_base + s.rva_timer_list_cnt);
        g_timer_iter_ptr      = reinterpret_cast<uint8_t*>(host_base + s.rva_timer_list_iter);
        g_timer_vtbl_a_va     = host_base + s.rva_timer_vtbl_a;
        g_timer_vtbl_b_va     = host_base + s.rva_timer_vtbl_b;
        g_fn_crt_delete_sized = reinterpret_cast<FnCrtDeleteSized>(host_base + s.rva_crt_delete_sized_fn);
        const bool ok_ctor = HookFn("STELLARIS_G6_TimerCtor", host_base,
                                    s.rva_timer_ctor_fn, s.near_timer_ctor_fn,
                                    reinterpret_cast<void*>(&DetourTimerCtor),
                                    reinterpret_cast<void**>(&g_orig_timer_ctor));
        const bool ok_dtor = ok_ctor && HookFn("STELLARIS_G6_TimerDtor", host_base,
                                    s.rva_timer_dtor_fn, s.near_timer_dtor_fn,
                                    reinterpret_cast<void*>(&DetourTimerDtor),
                                    reinterpret_cast<void**>(&g_orig_timer_dtor));
        g_stats.g6_timer_o1_hooked = ok_dtor;
    }

    return true;
}

void NotifySessionReset() noexcept {
    // Invalidate CModifierNode edge TLS caches across Save-Reload / New Game
    g_mod_edge_session_gen.fetch_add(1u, std::memory_order_acq_rel);
    for (uint32_t i = 0u; i < 4096u; ++i) {
        g_parent_inval_gen[i].fetch_add(2u, std::memory_order_acq_rel);
    }

    // Invalidate CGalaxy hyperlane distance L1+L2 caches (preserve even/odd parity)
    g_galaxy_dist_epoch.fetch_add(2ULL, std::memory_order_acq_rel);

    // Clear CTimer linked-list index under lock so stale TimerListNode* can never dangle
    LockTimerMap();
    g_timer_map.clear();
    g_timer_map_used = 0u;
    g_timer_map_tomb = 0u;
    UnlockTimerMap();

    // Reset CLocalisationDatabase sidecar tables safely under exclusive SRWLOCK
    for (uint32_t i = 0u; i < kMaxLocDbSlots; ++i) {
        AcquireSRWLockExclusive(&g_loc_db_slots[i].rw_lock);
        g_loc_db_slots[i].valid           = false;
        g_loc_db_slots[i].stable_reads    = 0u;
        g_loc_db_slots[i].last_entries    = nullptr;
        g_loc_db_slots[i].last_count      = 0;
        g_loc_db_slots[i].last_arena_used = 0u;
        g_loc_db_slots[i].tbl.slots.clear();
        ReleaseSRWLockExclusive(&g_loc_db_slots[i].rw_lock);
    }
}

SimDeepAccelStats GetSimDeepAccelStats() noexcept {
    SimDeepAccelStats out = g_stats;
    out.g5_gui_batch_dels   = g_gui_batch_del_hits.load(std::memory_order_relaxed);
    out.g6_timer_o1_unlinks = g_timer_o1_unlinks.load(std::memory_order_relaxed);
    return out;
}

uintptr_t TraceScopeBstCaseForTest(uintptr_t fn_base, size_t fn_size, uintptr_t bst_start_va, uint64_t init_rax) noexcept {
    return TraceScopeBstCase(fn_base, fn_size, bst_start_va, init_rax);
}

bool IsScopeBstDispatchOpcode(const uint8_t* bytes4) noexcept {
    return IsBstDispatchHead(bytes4);
}

} // namespace stellaris_sim_deep

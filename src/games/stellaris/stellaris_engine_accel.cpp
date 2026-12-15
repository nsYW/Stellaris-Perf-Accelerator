#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <emmintrin.h>
#include "stellaris_engine_accel.h"
#include "stellaris_common.h"
#include "stellaris_deep_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_sim_accel.h"
#include "stellaris_sigs.h"
#include "dial_bfs.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstring>
#include <malloc.h>
#include <memory>

namespace stellaris_engine {

namespace {

EngineAccelStats g_stats{};

const uint8_t* const* g_mod_def_db_slot    = nullptr;
const int32_t*        g_mod_def_cnt_slot   = nullptr;
const uint8_t* const* g_galactic_db_slot   = nullptr;
const uint8_t* const* g_invalid_gal_slot   = nullptr;
const uint8_t* const* g_bypass_pool_slot   = nullptr;
const uint8_t* const* g_null_bypass_slot   = nullptr;
const uint8_t*        g_script_prof_ptr    = nullptr;
const int64_t*        g_quad_min_ptr       = nullptr;
const int64_t*        g_quad_max_ptr       = nullptr;
uint32_t              g_quad_id0           = 0x187u;
uint32_t              g_quad_id1           = 0x188u;
uint32_t              g_quad_id2           = 0x189u;
uint32_t              g_quad_id3           = 0x18Au;
uint32_t              g_add_econ_inv_id    = 0x25Fu;
uint32_t              g_country_hi_delta   = 0u;
uintptr_t             g_cmod_null_source   = 0u;
uintptr_t             g_pooled_mod_vtable  = 0u;
uintptr_t             g_memfile_getsize_va = 0u;
uintptr_t             g_scope_vtbl_a       = 0u;
uintptr_t             g_scope_vtbl_b       = 0u;
uintptr_t             g_addr_icf_ret_true  = 0u;

bool EmitRel32Jmp(uint8_t*& p, uintptr_t dst) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, dst)) return false;
    p += 5u;
    return true;
}

bool EmitRel32Jcc(uint8_t*& p, uint8_t op2, uintptr_t dst) noexcept {
    if (!perf_hook::EmitRel32Jcc(p, op2, dst)) return false;
    p += 6u;
    return true;
}

bool HookFn(const char* name, uintptr_t host_base, uint32_t rva, uint8_t near_len,
            void* detour, void** out_orig) {
    if (!rva || near_len < 5u) return false;
    const uintptr_t addr = host_base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
    return eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, out_orig);
}

// Bit-exact (a * b) / 100000 truncating toward zero (identical to Stellaris CFixedPoint::operator*)
__forceinline int64_t MulDiv1e5Exact(int64_t a, int64_t b) noexcept {
    if (a == 0 || b == 0) return 0;
    const uint64_t ua = static_cast<uint64_t>(a + 0xB504F333LL);
    const uint64_t ub = static_cast<uint64_t>(b + 0xB504F333LL);
    if (ua <= 0x16A09E666ULL && ub <= 0x16A09E666ULL) {
        return (a * b) / 100000LL;
    }
    int64_t big = a, small = b;
    if (big < small) { big = b; small = a; }
    const int64_t q = big / 100000LL;
    const int64_t r = big - q * 100000LL;
    return q * small + (r * small) / 100000LL;
}

// Fast SIMD + J-ZMC CModifier lookup + bit-5 clamp (bit-exact with 0x002D3F00)
__forceinline int64_t GetModValClampedFast(const uint8_t* mod, int32_t id) noexcept {
    if (!mod) return 0;
    const int32_t idx = stellaris_deep::FindEconModKeyFast(mod, id);
    if (idx < 0) return 0;
    const uint8_t* vals = *reinterpret_cast<const uint8_t* const*>(mod + 0x38u);
    if (!vals) return 0;
    const int64_t v = *reinterpret_cast<const int64_t*>(vals + static_cast<size_t>(idx) * 16u);
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    return stellaris_common::ClampMod1e5(v, db, id);
}

__forceinline const uint8_t* ResolvePoolObj(const uint8_t* const* pool_slot,
                                            const uint8_t* const* null_slot,
                                            uint32_t handle_id,
                                            uint32_t id_off) noexcept {
    return stellaris_common::ResolvePoolObj(
        reinterpret_cast<uintptr_t>(pool_slot),
        handle_id,
        id_off,
        reinterpret_cast<uintptr_t>(null_slot));
}

// FleetCombatCache (0x02EEA90) + ShipUpdate Miss (0x02EE3BF) + SObj0xAA POD MoveCtor
uintptr_t g_sobj_vt0 = 0u;
uintptr_t g_sobj_vt1 = 0u;
uintptr_t g_sobj_vt2 = 0u;
alignas(64) uint8_t g_static_empty_sobj[0xB0]{};

using FnSObjMoveCtor = uint8_t*(__fastcall*)(uint8_t* dst, uint8_t* src);
FnSObjMoveCtor g_orig_sobj_movector = nullptr;

uint8_t* __fastcall DetourSObjAaMoveCtor(uint8_t* dst, uint8_t* src) noexcept {
    const __m128i z = _mm_setzero_si128();
    for (size_t off = 0u; off <= 0x60u; off += 0x18u) {
        *reinterpret_cast<uintptr_t*>(dst + off) = g_sobj_vt0;
        const __m128i payload = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off + 8u));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + off + 8u), payload);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(src + off + 8u), z);
    }
    *reinterpret_cast<uintptr_t*>(dst + 0x78u) = g_sobj_vt1;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x80u),
                     _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 0x80u)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(src + 0x80u), z);

    *reinterpret_cast<uintptr_t*>(dst + 0x90u) = g_sobj_vt2;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x98u),
                     _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + 0x98u)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(src + 0x98u), z);

    *reinterpret_cast<uint16_t*>(dst + 0xA8u) = *reinterpret_cast<const uint16_t*>(src + 0xA8u);
    return dst;
}

bool ExtractSObjAaVtables(uintptr_t movector_addr) noexcept {
    uint8_t buf[0x1C0]{};
    if (!perf_hook::SafeReadBytes(movector_addr, buf, sizeof(buf))) return false;
    uintptr_t found[3]{};
    uint32_t cnt = 0u;
    for (size_t i = 0u; i + 7u <= sizeof(buf) && cnt < 3u; ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du &&
            (buf[i + 2u] == 0x35u || buf[i + 2u] == 0x05u)) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 3u, 4u);
            const uintptr_t va = static_cast<uintptr_t>(
                static_cast<int64_t>(movector_addr + i + 7u) + disp);
            bool dup = false;
            for (uint32_t k = 0u; k < cnt; ++k) if (found[k] == va) dup = true;
            if (!dup) found[cnt++] = va;
            i += 6u;
        }
    }
    if (cnt != 3u) return false;
    g_sobj_vt0 = found[0];
    g_sobj_vt1 = found[1];
    g_sobj_vt2 = found[2];

    std::memset(g_static_empty_sobj, 0, sizeof(g_static_empty_sobj));
    for (size_t off = 0u; off <= 0x60u; off += 0x18u) {
        *reinterpret_cast<uintptr_t*>(g_static_empty_sobj + off) = g_sobj_vt0;
    }
    *reinterpret_cast<uintptr_t*>(g_static_empty_sobj + 0x78u) = g_sobj_vt1;
    *reinterpret_cast<uintptr_t*>(g_static_empty_sobj + 0x90u) = g_sobj_vt2;
    return true;
}

bool InstallFcCacheEmptySkipStub(uintptr_t site_addr, uintptr_t dtor_tgt, uintptr_t next_tgt) {
    // 0x02EF07D: 44 8B 43 30 44 89 85 C0 02 00 00 (11 bytes)
    static constexpr uint8_t kExp[11] = {
        0x44u, 0x8Bu, 0x43u, 0x30u, 0x44u, 0x89u, 0x85u, 0xC0u, 0x02u, 0x00u, 0x00u
    };
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 160u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Check if all 7 array sizes at [rsp+0x64/7C/94/AC/C4/DC/F4] and word [rsp+0xF8] are 0
    *p++ = 0x0Fu; *p++ = 0xB7u; *p++ = 0x84u; *p++ = 0x24u;
    uint32_t d = 0xF8u; std::memcpy(p, &d, 4u); p += 4u;
    static constexpr uint32_t kSizeOffs[7] = {0x64u, 0x7Cu, 0x94u, 0xACu, 0xC4u, 0xDCu, 0xF4u};
    for (uint32_t off : kSizeOffs) {
        if (off < 0x80u) {
            *p++ = 0x0Bu; *p++ = 0x44u; *p++ = 0x24u; *p++ = static_cast<uint8_t>(off);
        } else {
            *p++ = 0x0Bu; *p++ = 0x84u; *p++ = 0x24u;
            std::memcpy(p, &off, 4u); p += 4u;
        }
    }
    *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* jnz_patch = p;
    *p++ = 0x75u; *p++ = 0x00u; // rel8 patched below

    // All 7 sizes & word are 0! Check if all 7 data ptrs [rsp+0x58/70/88/A0/B8/D0/E8] are NULL
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x58u;
    static constexpr uint32_t kPtrOffs[6] = {0x70u, 0x88u, 0xA0u, 0xB8u, 0xD0u, 0xE8u};
    for (uint32_t off : kPtrOffs) {
        if (off < 0x80u) {
            *p++ = 0x48u; *p++ = 0x0Bu; *p++ = 0x44u; *p++ = 0x24u; *p++ = static_cast<uint8_t>(off);
        } else {
            *p++ = 0x48u; *p++ = 0x0Bu; *p++ = 0x84u; *p++ = 0x24u;
            std::memcpy(p, &off, 4u); p += 4u;
        }
    }
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x84u, next_tgt)) return false;
    if (!EmitRel32Jmp(p, dtor_tgt)) return false;

    // non_empty:
    const ptrdiff_t rel8 = p - (jnz_patch + 2);
    if (rel8 < -128 || rel8 > 127) return false;
    jnz_patch[1] = static_cast<uint8_t>(rel8);

    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_FcCache_EmptySkip", site_addr, orig, sizeof(orig), stub);
}

bool InstallShipUpdMissStaticEmptyStub(uintptr_t site_addr) {
    // 0x02EE3BF: 0F 57 C0 33 C0 0F 11 44 24 20 (10 bytes), +0xD1 has 41 0F BA EE 08 (bts r14d, 8), +0xD6 = join target
    static constexpr uint8_t kExpHead[10] = {0x0Fu, 0x57u, 0xC0u, 0x33u, 0xC0u, 0x0Fu, 0x11u, 0x44u, 0x24u, 0x20u};
    static constexpr uint8_t kExpBts[5]   = {0x41u, 0x0Fu, 0xBAu, 0xEEu, 0x08u};
    uint8_t orig[10]{};
    uint8_t bts_chk[5]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (!perf_hook::SafeReadBytes(site_addr + 0xD1u, bts_chk, sizeof(bts_chk))) return false;
    if (std::memcmp(orig, kExpHead, sizeof(kExpHead)) != 0 ||
        std::memcmp(bts_chk, kExpBts, sizeof(kExpBts)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 32u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    const uintptr_t empty_ptr = reinterpret_cast<uintptr_t>(g_static_empty_sobj);
    *p++ = 0x49u; *p++ = 0xB8u;
    std::memcpy(p, &empty_ptr, 8u); p += 8u;
    *p++ = 0x33u; *p++ = 0xDBu;
    if (!EmitRel32Jmp(p, site_addr + 0xD6u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ShipUpd_StaticEmpty", site_addr, orig, sizeof(orig), stub);
}

// CCheckModifierValueTrigger::GetValue (0x01B1C2B0) Fast Fuse
using FnGetModHolder    = const uint8_t*(__fastcall*)(const void* scope);
using FnCheckModValTrig = uint8_t(__fastcall*)(const uint8_t* trig, const void* scope, int64_t* out_val);
using FnHolderIsValid   = uint8_t(__fastcall*)(const uint8_t* holder);

FnGetModHolder    g_fn_get_mod_holder    = nullptr;
FnCheckModValTrig g_orig_check_mod_val   = nullptr;

uint8_t __fastcall DetourCheckModValTrigger(const uint8_t* trig, const void* scope, int64_t* out_val) {
    const uint8_t* holder = g_fn_get_mod_holder(scope);
    if (!holder) return 0u;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(holder);
    const uint8_t* v78 = *reinterpret_cast<const uint8_t* const*>(vt + 0x78u);
    // Fast skip virtual call when v[0x78] is trivial `mov al, 1; ret` (B0 01 C3)
    bool valid = false;
    if (v78[0] == 0xB0u && v78[1] == 0x01u && v78[2] == 0xC3u) {
        valid = true;
    } else if (v78[0] == 0x32u && v78[1] == 0xC0u && v78[2] == 0xC3u) {
        valid = false;
    } else {
        valid = (reinterpret_cast<FnHolderIsValid>(v78)(holder) != 0u);
    }
    if (!valid) return 0u;
    const int32_t mod_id = *reinterpret_cast<const int32_t*>(trig + 0x450u);
    *out_val = GetModValClampedFast(holder, mod_id);
    return 1u;
}

// CScopeSwitchTrigger ErrorLog Once-Dedup (0x01AF74AC -> 0x01AF768D)
constexpr uint32_t kErrDedupSlots = 4096u;
constexpr uint32_t kErrDedupMask  = kErrDedupSlots - 1u;
alignas(64) std::atomic<uint64_t> g_scope_err_keys[kErrDedupSlots]{};

uint8_t __fastcall HelperShouldSuppressScopeErr(const void* trig_ptr, const void* scope_ptr) noexcept {
    const uint64_t a = reinterpret_cast<uintptr_t>(trig_ptr);
    uint64_t b = 0ULL;
    const uintptr_t sp = reinterpret_cast<uintptr_t>(scope_ptr);
    if (sp >= 0x10000ULL) {
        b = *reinterpret_cast<const uint64_t*>(sp + 8u);
    }
    uint64_t h = (a ^ (b * 0x9E3779B97F4A7C15ULL)) * 0xBF58476D1CE4E5B9ULL;
    h ^= (h >> 27u);
    h *= 0x94D049BB133111EBULL;
    h ^= (h >> 31u);
    const uint64_t key = h | 1ULL; // never 0

    uint32_t sl = static_cast<uint32_t>(key) & kErrDedupMask;
    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        uint64_t cur = g_scope_err_keys[sl].load(std::memory_order_relaxed);
        if (cur == key) return 1u; // already logged once -> suppress duplicate!
        if (cur == 0ULL) {
            if (g_scope_err_keys[sl].compare_exchange_strong(cur, key, std::memory_order_relaxed)) {
                return 0u; // first occurrence -> allow engine to log verbatim!
            }
            if (cur == key) return 1u;
        }
        sl = (sl + 1u) & kErrDedupMask;
    }
    // Table probe saturated -> overwrite primary slot and allow log
    g_scope_err_keys[static_cast<uint32_t>(key) & kErrDedupMask].store(key, std::memory_order_relaxed);
    return 0u;
}

bool InstallScopeSwitchErrDedupStub(uintptr_t site_addr, uintptr_t skip_tgt) {
    // 0x01AF74AC (20B): mov rax, [rdi+0xC8]; cmp byte [rax+0x199], 0; jne skip_tgt
    static constexpr uint8_t kExp[16] = {
        0x48u, 0x8Bu, 0x87u, 0xC8u, 0x00u, 0x00u, 0x00u,
        0x80u, 0xB8u, 0x99u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x85u
    };
    uint8_t orig[20]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    // Detect scope_ptr reg at site-0x3E: 4D 8B C6 (r14) vs 4C 8B C6 (rsi).
    uint8_t mov_r8[3]{};
    if (!perf_hook::SafeReadBytes(site_addr - 0x3Eu, mov_r8, sizeof(mov_r8)) ||
        (mov_r8[0] != 0x4Cu && mov_r8[0] != 0x4Du) || mov_r8[1] != 0x8Bu || mov_r8[2] != 0xC6u) {
        return false;
    }
    const uint8_t scope_reg_rex = (mov_r8[0] == 0x4Cu) ? 0x48u : 0x49u;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 112u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Original fast check: mov rax, [rdi+0xC8]; cmp byte ptr [rax+0x199], 0; jne skip_tgt
    std::memcpy(p, orig, 14u); p += 14u;
    if (!EmitRel32Jcc(p, 0x85u, skip_tgt)) return false;

    // Save volatile regs (6 pushes = 48B + sub rsp 0x20 = 80B; verify alignment:
    // host function stack is 16B aligned -> 6 pushes (48B, 0 mod 16) + sub rsp, 0x20 -> 16B aligned!)
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xCFu;
    *p++ = scope_reg_rex; *p++ = 0x8Bu; *p++ = 0xD6u; // mov rdx, rsi (v4.6.2) / r14 (v4.6.1)
    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&HelperShouldSuppressScopeErr);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &helper_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u; // add rsp, 0x20
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x84u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x85u, skip_tgt)) return false;
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ScopeSwitch_ErrDedup", site_addr, orig, sizeof(orig), stub);
}

// CModifierChildren::Clear (0x002D8330) + CopyChildren (0x002D7A10) Devirt
// + ModClearParFor (0x0039D0E0) 256-Slot TLS Deferred Refcount Batching
struct alignas(8) SChildEntry {
    uint8_t* child;    // +0x00
    uint64_t weight;   // +0x08
    uint8_t* source;   // +0x10
    uint32_t flags32;  // +0x18
    uint8_t  flag8;    // +0x1C
    uint8_t  pad[3];
};
static_assert(sizeof(SChildEntry) == 0x20u);

using FnModChildrenClear   = void(__fastcall*)(uint8_t* arr, uint8_t* pool);
using FnModChildrenCopy    = void(__fastcall*)(uint8_t* dst, const uint8_t* src, uint8_t* pool);
using FnModChildrenReserve = void(__fastcall*)(uint8_t* arr, int32_t cap);
using FnModClearParFor     = void(__fastcall*)(void* task_ctx);
using FnChildReleaseVfn    = void(__fastcall*)(uint8_t* child, uint8_t* pool);
using FnChildAcquireVfn    = uint8_t*(__fastcall*)(uint8_t* child, uint8_t* pool);
using FnSourceReleaseVfn   = void(__fastcall*)(uint8_t* source);
using FnSourceCloneVfn     = uint8_t*(__fastcall*)(uint8_t* source);

FnModChildrenClear   g_orig_children_clear   = nullptr;
FnModChildrenCopy    g_orig_children_copy    = nullptr;
FnModChildrenReserve g_fn_children_reserve   = nullptr;
FnModClearParFor     g_orig_mod_clear_parfor = nullptr;

struct ModClearBatchSlot {
    uint8_t* ch          = nullptr;
    uint8_t* pool        = nullptr;
    int32_t  pending_dec = 0;
    uint32_t dirty_pos   = 0u; // index inside ModClearBatchTable::dirty[]
};
static_assert(sizeof(ModClearBatchSlot) == 24u, "ModClearBatchSlot must be 24 bytes");

struct ModClearBatchTable {
    static constexpr uint32_t kSlots  = 1024u; // 1024 x 24B + 2KB dirty list = 26 KB heap-allocated per thread
    static constexpr uint32_t kMask   = kSlots - 1u;
    static constexpr uint32_t kProbes = 8u;
    ModClearBatchSlot slots[kSlots]{};
    uint16_t          dirty[kSlots]{};
    uint32_t          dirty_cnt = 0u;
};

struct ModClearBatchTlsHolder {
    ModClearBatchTable* tbl   = nullptr;
    uint32_t            depth = 0u;

    ModClearBatchTlsHolder() noexcept = default;
    ~ModClearBatchTlsHolder() noexcept {
        if (tbl) {
            _aligned_free(tbl);
            tbl = nullptr;
        }
    }
    ModClearBatchTlsHolder(const ModClearBatchTlsHolder&) = delete;
    ModClearBatchTlsHolder& operator=(const ModClearBatchTlsHolder&) = delete;

    __declspec(noinline) ModClearBatchTable* EnsureTable() noexcept {
        if (!tbl) {
            void* p = _aligned_malloc(sizeof(ModClearBatchTable), 64u);
            if (!p) return nullptr;
            std::memset(p, 0, sizeof(ModClearBatchTable));
            tbl = static_cast<ModClearBatchTable*>(p);
        }
        return tbl;
    }
};

thread_local ModClearBatchTlsHolder t_mod_clear_batch;

void __fastcall DetourModChildrenClear(uint8_t* arr, uint8_t* pool);

__forceinline void ReleasePooledChildWithDec(uint8_t* ch, uint8_t* pool, LONG dec) noexcept {
    const LONG prev = _InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(ch + 0xB8u), -dec);
    if (prev == dec) {
        *reinterpret_cast<uint64_t*>(ch + 0xC0u) = 0ULL;
        auto** head = reinterpret_cast<uint8_t**>(pool);
        auto** tail = reinterpret_cast<uint8_t**>(pool + 8u);
        if (*head != nullptr) {
            *reinterpret_cast<uint8_t**>(*tail + 0xC0u) = ch;
        } else {
            *head = ch;
        }
        *tail = ch;
        if (*reinterpret_cast<const int32_t*>(ch + 0x88u + 0x14u) > 0) {
            DetourModChildrenClear(ch + 0x88u, pool);
        }
        *reinterpret_cast<uint32_t*>(ch + 0x1Cu) = 0u;
        *reinterpret_cast<uint32_t*>(ch + 0x44u) = 0u;
    }
}

__declspec(noinline) void FlushModClearSlot(ModClearBatchTable& tbl, uint32_t idx) noexcept {
    auto& sl = tbl.slots[idx];
    uint8_t* const ch   = sl.ch;
    uint8_t* const pool = sl.pool;
    const LONG     dec  = static_cast<LONG>(sl.pending_dec);
    if (!ch || dec <= 0) return;
    sl.ch          = nullptr;
    sl.pool        = nullptr;
    sl.pending_dec = 0;
    // O(1) swap-remove from dirty[] BEFORE recursive ReleasePooledChildWithDec!
    const uint32_t dpos = sl.dirty_pos;
    const uint32_t last = --tbl.dirty_cnt;
    if (dpos != last) {
        const uint16_t moved_idx = tbl.dirty[last];
        tbl.dirty[dpos] = moved_idx;
        tbl.slots[moved_idx].dirty_pos = dpos;
    }
    ReleasePooledChildWithDec(ch, pool, dec);
}

__declspec(noinline) void FlushAllModClearSlots(ModClearBatchTable& tbl) noexcept {
    while (tbl.dirty_cnt > 0u) {
        const uint32_t idx = tbl.dirty[tbl.dirty_cnt - 1u];
        FlushModClearSlot(tbl, idx);
    }
}

// Probe batch_tbl BEFORE touching *ch! Because batch_tbl only ever stores verified pooled_vt pointers,
// a hit increments pending_dec immediately with ZERO dereference of *ch.
__forceinline bool ProbeModClearBatchHit(ModClearBatchTable& tbl,
                                         uint8_t* ch,
                                         uint8_t* pool,
                                         uint32_t& out_primary,
                                         int32_t& out_empty_idx) noexcept {
    const uint32_t h = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(ch) >> 6u) * 2654435761u);
    const uint32_t primary = h & ModClearBatchTable::kMask;
    out_primary = primary;
    int32_t empty_idx = -1;
    for (uint32_t p = 0u; p < ModClearBatchTable::kProbes; ++p) {
        const uint32_t idx = (primary + p) & ModClearBatchTable::kMask;
        auto& sl = tbl.slots[idx];
        if (sl.ch == ch && sl.pool == pool) {
            ++sl.pending_dec;
            return true;
        }
        if (sl.ch == nullptr && empty_idx < 0) {
            empty_idx = static_cast<int32_t>(idx);
        }
    }
    out_empty_idx = empty_idx;
    return false;
}

__forceinline void InsertModClearBatchMiss(ModClearBatchTable& tbl,
                                           uint8_t* ch,
                                           uint8_t* pool,
                                           uint32_t primary,
                                           int32_t empty_idx) noexcept {
    if (empty_idx >= 0) {
        auto& sl = tbl.slots[empty_idx];
        sl.ch          = ch;
        sl.pool        = pool;
        sl.pending_dec = 1;
        sl.dirty_pos   = tbl.dirty_cnt;
        tbl.dirty[tbl.dirty_cnt++] = static_cast<uint16_t>(empty_idx);
        return;
    }
    // Evict primary slot (safe even if recursive teardown re-inserts into primary!)
    FlushModClearSlot(tbl, primary);
    auto& sl = tbl.slots[primary];
    if (sl.ch == nullptr) {
        sl.ch          = ch;
        sl.pool        = pool;
        sl.pending_dec = 1;
        sl.dirty_pos   = tbl.dirty_cnt;
        tbl.dirty[tbl.dirty_cnt++] = static_cast<uint16_t>(primary);
    } else if (sl.ch == ch && sl.pool == pool) {
        ++sl.pending_dec;
    } else {
        ReleasePooledChildWithDec(ch, pool, 1);
    }
}

struct ModClearBatchGuard {
    bool active = false;
    ModClearBatchGuard() noexcept {
        if (t_mod_clear_batch.depth == 0u) {
            if (t_mod_clear_batch.EnsureTable() != nullptr) {
                t_mod_clear_batch.depth = 1u;
                active = true;
            }
        } else {
            ++t_mod_clear_batch.depth;
            active = true;
        }
    }
    ~ModClearBatchGuard() noexcept {
        if (!active) return;
        if (t_mod_clear_batch.depth == 1u) {
            if (t_mod_clear_batch.tbl && t_mod_clear_batch.tbl->dirty_cnt > 0u) {
                FlushAllModClearSlots(*t_mod_clear_batch.tbl);
            }
            t_mod_clear_batch.depth = 0u;
            stellaris_sim::NotifyModifierBarrier();
        } else {
            --t_mod_clear_batch.depth;
        }
    }
    ModClearBatchGuard(const ModClearBatchGuard&) = delete;
    ModClearBatchGuard& operator=(const ModClearBatchGuard&) = delete;
};

void __fastcall DetourModClearParFor(void* task_ctx) {
    ModClearBatchGuard guard;
    g_orig_mod_clear_parfor(task_ctx);
}

void __fastcall DetourModChildrenClear(uint8_t* arr, uint8_t* pool) {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (cnt <= 0) return;
    auto* data = *reinterpret_cast<SChildEntry**>(arr + 0x08u);
    const uintptr_t pooled_vt = g_pooled_mod_vtable;
    const uintptr_t null_src  = g_cmod_null_source;
    ModClearBatchTable* const batch_tbl =
        (t_mod_clear_batch.depth > 0u && pool != nullptr) ? t_mod_clear_batch.tbl : nullptr;

    if (batch_tbl) {
        for (int32_t i = 0; i < cnt; ++i) {
            uint8_t* ch = data[i].child;
            uint32_t primary   = 0u;
            int32_t  empty_idx = -1;
            if (!ProbeModClearBatchHit(*batch_tbl, ch, pool, primary, empty_idx)) {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
                if (vt == pooled_vt) {
                    InsertModClearBatchMiss(*batch_tbl, ch, pool, primary, empty_idx);
                } else {
                    (*reinterpret_cast<const FnChildReleaseVfn*>(vt + 0x58u))(ch, pool);
                }
            }

            uint8_t* src = data[i].source;
            if (reinterpret_cast<uintptr_t>(src) != null_src) {
                const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(src);
                (*reinterpret_cast<const FnSourceReleaseVfn*>(svt))(src);
            }
        }
        *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
        return;
    }

    if (cnt >= 4 && pool != nullptr) {
        // 16-slot direct-mapped stack coalescer for unbatched clears (e.g. 0x04039D0)
        uint8_t* c_keys[16]{};
        LONG     c_cnts[16]{};
        for (int32_t i = 0; i < cnt; ++i) {
            if (i + 4 < cnt) {
                auto* pf_ch = reinterpret_cast<char*>(data[i + 4].child);
                _mm_prefetch(pf_ch, _MM_HINT_T0);
            }
            uint8_t* ch = data[i].child;
            const uint32_t sl = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(ch) >> 6u) * 2654435761u) & 15u;
            if (c_keys[sl] == ch) {
                ++c_cnts[sl];
            } else {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
                if (pool != nullptr && vt == pooled_vt) {
                    uint8_t* const ev_ch  = c_keys[sl];
                    const LONG     ev_dec = c_cnts[sl];
                    c_keys[sl] = ch;
                    c_cnts[sl] = 1;
                    if (ev_ch != nullptr) {
                        ReleasePooledChildWithDec(ev_ch, pool, ev_dec);
                    }
                } else {
                    (*reinterpret_cast<const FnChildReleaseVfn*>(vt + 0x58u))(ch, pool);
                }
            }

            uint8_t* src = data[i].source;
            if (reinterpret_cast<uintptr_t>(src) != null_src) {
                const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(src);
                (*reinterpret_cast<const FnSourceReleaseVfn*>(svt))(src);
            }
        }
        *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
        for (uint32_t k = 0u; k < 16u; ++k) {
            if (c_keys[k] != nullptr) {
                ReleasePooledChildWithDec(c_keys[k], pool, c_cnts[k]);
            }
        }
        return;
    }

    for (int32_t i = 0; i < cnt; ++i) {
        uint8_t* ch = data[i].child;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
        if (pool != nullptr && vt == pooled_vt) {
            ReleasePooledChildWithDec(ch, pool, 1);
        } else {
            (*reinterpret_cast<const FnChildReleaseVfn*>(vt + 0x58u))(ch, pool);
        }

        uint8_t* src = data[i].source;
        if (reinterpret_cast<uintptr_t>(src) != null_src) {
            const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(src);
            (*reinterpret_cast<const FnSourceReleaseVfn*>(svt))(src);
        }
    }
    *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
}

void __fastcall DetourModChildrenCopy(uint8_t* dst, const uint8_t* src, uint8_t* pool) {
    const int32_t src_cnt = *reinterpret_cast<const int32_t*>(src + 0x14u);
    if (src_cnt <= 0) return;

    const int32_t dst_cur = *reinterpret_cast<const int32_t*>(dst + 0x14u);
    const int32_t needed  = dst_cur + src_cnt;
    if (needed > *reinterpret_cast<const int32_t*>(dst + 0x10u)) {
        g_fn_children_reserve(dst, needed);
    }

    const auto* sdata = *reinterpret_cast<const SChildEntry* const*>(src + 0x08u);
    auto*       ddata = *reinterpret_cast<SChildEntry**>(dst + 0x08u) + dst_cur;
    const uintptr_t pooled_vt = g_pooled_mod_vtable;
    const uintptr_t null_src  = g_cmod_null_source;

    // Bulk copy SChildEntry payload once; only patch non-pooled children or non-null sources below.
    std::memcpy(ddata, sdata, static_cast<size_t>(src_cnt) * sizeof(SChildEntry));

    if (src_cnt < 16) {
        // Fast consecutive duplicate coalescing (zero stack setup for small copies)
        uint8_t* prev_ch  = nullptr;
        LONG     prev_inc = 0;
        for (int32_t i = 0; i < src_cnt; ++i) {
            if (i + 4 < src_cnt) {
                auto* pf_ch = reinterpret_cast<char*>(sdata[i + 4].child);
                _mm_prefetch(pf_ch, _MM_HINT_T0);
                _m_prefetchw(pf_ch + 0xB8u);
            }
            uint8_t* ch = sdata[i].child;
            if (ch == prev_ch) {
                ++prev_inc;
            } else {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
                if (vt == pooled_vt) {
                    if (prev_ch) {
                        _InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(prev_ch + 0xB8u), prev_inc);
                    }
                    prev_ch  = ch;
                    prev_inc = 1;
                } else {
                    ddata[i].child = (*reinterpret_cast<const FnChildAcquireVfn*>(vt + 0x50u))(ch, pool);
                }
            }

            uint8_t* s = sdata[i].source;
            if (reinterpret_cast<uintptr_t>(s) != null_src) {
                const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(s);
                ddata[i].source = (*reinterpret_cast<const FnSourceCloneVfn*>(svt + 8u))(s);
            }
        }
        if (prev_ch) {
            _InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(prev_ch + 0xB8u), prev_inc);
        }
    } else {
        // 32-slot direct-mapped stack coalescer for larger copies (coalesces both consecutive & non-consecutive duplicates)
        uint8_t* c_keys[32]{};
        LONG     c_cnts[32]{};
        for (int32_t i = 0; i < src_cnt; ++i) {
            if (i + 4 < src_cnt) {
                auto* pf_ch = reinterpret_cast<char*>(sdata[i + 4].child);
                _mm_prefetch(pf_ch, _MM_HINT_T0);
            }
            uint8_t* ch = sdata[i].child;
            const uint32_t sl = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(ch) >> 6u) * 2654435761u) & 31u;
            if (c_keys[sl] == ch) {
                ++c_cnts[sl];
            } else {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
                if (vt == pooled_vt) {
                    if (c_keys[sl] != nullptr) {
                        _InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(c_keys[sl] + 0xB8u), c_cnts[sl]);
                    }
                    c_keys[sl] = ch;
                    c_cnts[sl] = 1;
                } else {
                    ddata[i].child = (*reinterpret_cast<const FnChildAcquireVfn*>(vt + 0x50u))(ch, pool);
                }
            }

            uint8_t* s = sdata[i].source;
            if (reinterpret_cast<uintptr_t>(s) != null_src) {
                const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(s);
                ddata[i].source = (*reinterpret_cast<const FnSourceCloneVfn*>(svt + 8u))(s);
            }
        }
        for (uint32_t k = 0u; k < 32u; ++k) {
            if (c_keys[k] != nullptr) {
                _InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(c_keys[k] + 0xB8u), c_cnts[k]);
            }
        }
    }
    *reinterpret_cast<int32_t*>(dst + 0x14u) = needed;
}

// CCountry::ExpandSensorBFS (0x00834BA0) — Dial's Algorithm O(V + E)
using FnExpandSensorBfs = void(__fastcall*)(const uint8_t* country, uint8_t* state, uint8_t* out_arr, uint8_t flag);
using FnSensorOutInsert = void(__fastcall*)(uint8_t* out_arr, int32_t idx, const uint32_t* val);
using FnBfsBypass1      = uint8_t(__fastcall*)(const uint8_t* btype, const uint8_t* country, uint32_t z);
using FnBfsBypass2      = uint8_t(__fastcall*)(const uint8_t* bypass, const uint8_t* country, uint32_t z1, uint32_t z2);
using FnBfsBypass3      = void*(__fastcall*)(const uint8_t* sys);
using FnBfsBypass4      = uint8_t*(__fastcall*)(uint32_t a, uint32_t b);
using FnBfsBypass5      = void*(__fastcall*)(uint8_t* obj);
using FnBfsBypass6      = uint8_t(__fastcall*)(const uint8_t* btype, const uint8_t* country, void* owner, uint32_t z);
using FnBfsBypass7      = uint8_t(__fastcall*)(const uint8_t* btype, const uint8_t* country, void* owner, const uint8_t* sys, uint64_t z);
using FnBfsBypass8      = uint8_t(__fastcall*)(const uint8_t* bypass, const uint8_t* country);
using FnBypassV28       = int32_t(__fastcall*)(uint8_t* obj);

FnExpandSensorBfs g_orig_expand_sensor_bfs = nullptr;
FnSensorOutInsert g_fn_sensor_out_insert   = nullptr;
FnBfsBypass1      g_fn_bfs_b1 = nullptr;
FnBfsBypass2      g_fn_bfs_b2 = nullptr;
FnBfsBypass3      g_fn_bfs_b3 = nullptr;
FnBfsBypass4      g_fn_bfs_b4 = nullptr;
FnBfsBypass5      g_fn_bfs_b5 = nullptr;
FnBfsBypass6      g_fn_bfs_b6 = nullptr;
FnBfsBypass7      g_fn_bfs_b7 = nullptr;
FnBfsBypass8      g_fn_bfs_b8 = nullptr;

struct SensorDialTls {
    static constexpr uint32_t kMaxRange  = 256u;
    static constexpr uint32_t kMaxSys    = 65536u;
    static constexpr uint32_t kBuckets   = 512u; // power-of-2 > kMaxRange + 1
    uint32_t                                             gen    = 1u;
    bool                                                 in_use = false;
    algo_core::DialBucketQueue<const uint8_t*, kBuckets> dial{};
    uint32_t                                             best_gen[kMaxSys]{};
    uint32_t                                             best_r[kMaxSys]{};
};
struct DialUseGuard {
    bool& flag;
    explicit DialUseGuard(bool& f) noexcept : flag(f) { flag = true; }
    ~DialUseGuard() noexcept { flag = false; }
    DialUseGuard(const DialUseGuard&) = delete;
    DialUseGuard& operator=(const DialUseGuard&) = delete;
};
thread_local std::unique_ptr<SensorDialTls> t_sensor_dial;

void __fastcall DetourExpandSensorBFS(const uint8_t* country, uint8_t* state, uint8_t* out_arr, uint8_t flag) {
    uint8_t* queue = *reinterpret_cast<uint8_t**>(state);
    const int32_t init_cnt = *reinterpret_cast<const int32_t*>(queue + 0x14u);
    if (init_cnt <= 0) return;

    const uint8_t* gal_pool = g_galactic_db_slot ? *g_galactic_db_slot : nullptr;
    const uint32_t gal_cap  = gal_pool ? *reinterpret_cast<const uint32_t*>(gal_pool + 0x20u) : 0u;
    if (!gal_pool || gal_cap == 0u || gal_cap >= SensorDialTls::kMaxSys || !g_bypass_pool_slot || !g_fn_bfs_b8) {
        g_orig_expand_sensor_bfs(country, state, out_arr, flag);
        return;
    }

    // Check max initial range fits in Dial's buckets
    const uint8_t* q_entries = *reinterpret_cast<const uint8_t* const*>(queue + 0x08u);
    uint32_t max_r = 0u;
    for (int32_t i = 0; i < init_cnt; ++i) {
        const uint32_t r = *reinterpret_cast<const uint32_t*>(q_entries + static_cast<size_t>(i) * 16u + 8u);
        if (r > SensorDialTls::kMaxRange) {
            g_orig_expand_sensor_bfs(country, state, out_arr, flag);
            return;
        }
        if (r > max_r) max_r = r;
    }

    if (!t_sensor_dial) {
        t_sensor_dial = std::make_unique<SensorDialTls>();
    }
    auto& d = *t_sensor_dial;
    if (d.in_use) {
        g_orig_expand_sensor_bfs(country, state, out_arr, flag);
        return;
    }
    DialUseGuard use_guard(d.in_use);

    if (++d.gen == 0u) {
        std::memset(d.best_gen, 0, sizeof(d.best_gen));
        d.gen = 1u;
    }
    const uint32_t cur_gen = d.gen;
    d.dial.Reset(0u);
    d.dial.Push(0u, nullptr); // Pin cur_cost = 0 so initial frontier entries in arbitrary r order all fit

    int32_t* pos_arr = **reinterpret_cast<int32_t***>(state + 8u);

    auto push_bucket = [&](const uint8_t* sys, uint32_t r) {
        const uint32_t sidx = *reinterpret_cast<const uint32_t*>(sys + 8u) & 0x00FFFFFFu;
        if (sidx >= SensorDialTls::kMaxSys) return;
        if (pos_arr[sidx] == -2) return;
        if (d.best_gen[sidx] == cur_gen && d.best_r[sidx] >= r) return;
        d.best_gen[sidx] = cur_gen;
        d.best_r[sidx]   = r;
        (void)d.dial.Push(max_r - r, sys);
    };

    // Move initial frontier into Dial buckets (preserve LIFO order by iterating 0..init_cnt-1)
    for (int32_t i = 0; i < init_cnt; ++i) {
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(q_entries + static_cast<size_t>(i) * 16u);
        const uint32_t r   = *reinterpret_cast<const uint32_t*>(q_entries + static_cast<size_t>(i) * 16u + 8u);
        push_bucket(sys, r);
    }
    *reinterpret_cast<int32_t*>(queue + 0x14u) = 0;

    uint32_t       cost = 0u;
    const uint8_t* sys  = nullptr;
    while (d.dial.PopMin(cost, sys)) {
        if (!sys) continue;
        const uint32_t r      = max_r - cost;
        const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(sys + 8u);
        const uint32_t sidx   = sys_id & 0x00FFFFFFu;
        if (pos_arr[sidx] == -2) continue;
        if (d.best_gen[sidx] == cur_gen && d.best_r[sidx] != r) continue;

        pos_arr[sidx] = -2;

        // Append sys_id to out_arr (inline when capacity permits)
        const int32_t o_sz  = *reinterpret_cast<const int32_t*>(out_arr + 0x14u);
        const int32_t o_cap = *reinterpret_cast<const int32_t*>(out_arr + 0x10u);
        if (o_sz < o_cap) {
            (*reinterpret_cast<uint32_t**>(out_arr + 8u))[o_sz] = sys_id;
            *reinterpret_cast<int32_t*>(out_arr + 0x14u) = o_sz + 1;
        } else {
            g_fn_sensor_out_insert(out_arr, o_sz, &sys_id);
        }

        if (r <= 1u) continue;
        const uint32_t next_r = r - 1u;

        // 1. Hyperlane neighbors (sys + 0x650, count +0x65C, stride 0x20, target id at +0x08)
        const int32_t hl_cnt = *reinterpret_cast<const int32_t*>(sys + 0x65Cu);
        if (hl_cnt > 0) {
            const uint8_t* hl_arr = *reinterpret_cast<const uint8_t* const*>(sys + 0x650u);
            for (int32_t h = 0; h < hl_cnt; ++h) {
                const uint32_t nb_id = *reinterpret_cast<const uint32_t*>(
                    hl_arr + static_cast<size_t>(h) * 0x20u + 8u);
                const uint8_t* nb = ResolvePoolObj(g_galactic_db_slot, g_invalid_gal_slot, nb_id, 8u);
                if (nb) push_bucket(nb, next_r);
            }
        }

        // 2. Bypasses (sys + 0x670, count +0x67C, uint32_t bypass handles)
        const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(sys + 0x67Cu);
        if (bp_cnt > 0) {
            const uint32_t* bp_ids = *reinterpret_cast<const uint32_t* const*>(sys + 0x670u);
            for (int32_t bi = 0; bi < bp_cnt; ++bi) {
                const uint8_t* bp = ResolvePoolObj(g_bypass_pool_slot, g_null_bypass_slot, bp_ids[bi], 8u);
                if (!bp) continue;
                const uint8_t* btype = *reinterpret_cast<const uint8_t* const*>(bp + 0x50u);
                if (!btype || *reinterpret_cast<const uint8_t*>(btype + 0x668u) == 0u) continue;

                if (*reinterpret_cast<const uint8_t*>(btype + 0x669u) != 0u) {
                    const uint8_t* c2ee8 = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
                    if (c2ee8 && ((*reinterpret_cast<const uint32_t*>(c2ee8 + 0x80u) >> 21u) & 1u)) {
                        const int32_t seen_cnt = *reinterpret_cast<const int32_t*>(country + 0x38BCu + g_country_hi_delta);
                        if (seen_cnt <= 0) continue;
                        const uint8_t* const* seen_arr = *reinterpret_cast<const uint8_t* const* const*>(
                            country + 0x38B0u + g_country_hi_delta);
                        bool found_bt = false;
                        for (int32_t k = 0; k < seen_cnt; ++k) {
                            if (seen_arr[k] == btype) { found_bt = true; break; }
                        }
                        if (!found_bt) continue;
                    }
                }

                if (*reinterpret_cast<const uint8_t*>(bp + 0x68u) == 0u) continue;
                if (!g_fn_bfs_b1(btype, country, 0u)) continue;
                if (g_fn_bfs_b2(bp, country, 0u, 0u)) continue;

                const uint32_t bp_sys_id = *reinterpret_cast<const uint32_t*>(bp + 0x78u);
                const uint8_t* bp_sys = ResolvePoolObj(g_galactic_db_slot, g_invalid_gal_slot, bp_sys_id, 8u);
                if (!bp_sys) continue;
                void* owner = g_fn_bfs_b3(bp_sys);

                const uint32_t b60 = *reinterpret_cast<const uint32_t*>(bp + 0x60u);
                const uint32_t b64 = *reinterpret_cast<const uint32_t*>(bp + 0x64u);
                uint8_t* owner_obj = g_fn_bfs_b4(b60, b64);
                if (owner_obj) {
                    const uintptr_t ovt = *reinterpret_cast<const uintptr_t*>(owner_obj);
                    if (ovt && (*reinterpret_cast<const FnBypassV28*>(ovt + 0x28u))(owner_obj) == 6) {
                        uint8_t* owner_obj2 = g_fn_bfs_b4(b60, b64);
                        owner = g_fn_bfs_b5(owner_obj2 ? (owner_obj2 - 0x38u) : nullptr);
                    }
                }

                const uint8_t* bt_cur = *reinterpret_cast<const uint8_t* const*>(bp + 0x50u);
                if (!g_fn_bfs_b6(bt_cur, country, owner, 0u)) continue;
                if (!g_fn_bfs_b7(bt_cur, country, owner, bp_sys, 0ULL)) continue;
                if (!g_fn_bfs_b8(bp, country)) continue;

                const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(bp + 0x4Cu);
                if (conn_cnt > 0) {
                    const uint32_t* conn_ids = *reinterpret_cast<const uint32_t* const*>(bp + 0x40u);
                    for (int32_t ci = 0; ci < conn_cnt; ++ci) {
                        const uint8_t* dst_bp = ResolvePoolObj(
                            g_bypass_pool_slot, g_null_bypass_slot, conn_ids[ci], 8u);
                        if (!dst_bp) continue;
                        const uint32_t dst_sys_id = *reinterpret_cast<const uint32_t*>(dst_bp + 0x78u);
                        const uint8_t* dst_sys = ResolvePoolObj(
                            g_galactic_db_slot, g_invalid_gal_slot, dst_sys_id, 8u);
                        if (dst_sys) push_bucket(dst_sys, next_r);
                    }
                }
            }
        }
    }
}

// CTechnology::CanResearch (0x0085B090) Cheap-Checks-First Reorder
using FnTechCanRes      = uint8_t(__fastcall*)(const uint8_t* tech, const uint8_t* country, void* tooltip);
using FnTechCheckPot    = uint8_t(__fastcall*)(const uint8_t* tech, const uint8_t* country);
using FnTechInQueue     = uint8_t(__fastcall*)(const uint8_t* tech_mgr, const uint8_t* tech);
using FnTechAlreadyRes  = uint8_t(__fastcall*)(const uint8_t* tech_mgr, const uint8_t* tech, uint8_t flag);
using FnTechHasPrereqs  = uint8_t(__fastcall*)(const uint8_t* prereqs, const uint8_t* country, void* tooltip, uint32_t z);
using FnTechHasTier     = uint8_t(__fastcall*)(const uint8_t* tech_mgr, const void* area, uint8_t tier);
using FnObjValidV1      = uint8_t(__fastcall*)(const uint8_t* obj);

FnTechCanRes     g_orig_tech_can_res   = nullptr;
FnTechCheckPot   g_fn_tech_check_pot   = nullptr;
FnTechInQueue    g_fn_tech_in_queue    = nullptr;
FnTechAlreadyRes g_fn_tech_already_res = nullptr;
FnTechHasPrereqs g_fn_tech_has_prereqs = nullptr;
FnTechHasTier    g_fn_tech_has_tier    = nullptr;

uint8_t __fastcall DetourTechCanResearch(const uint8_t* tech, const uint8_t* country, void* tooltip) {
    if (tooltip != nullptr || (g_script_prof_ptr && *g_script_prof_ptr != 0u)) {
        return g_orig_tech_can_res(tech, country, tooltip);
    }
    const uintptr_t tvt = *reinterpret_cast<const uintptr_t*>(tech);
    if (!(*reinterpret_cast<const FnObjValidV1*>(tvt + 8u))(tech)) return 0u;
    const uint8_t* c18 = country + 0x18u;
    const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c18);
    if (!(*reinterpret_cast<const FnObjValidV1*>(cvt + 8u))(c18)) return 0u;

    const uint8_t* tmgr = country + 0x1AA0u;
    // O(1) checks BEFORE expensive CheckPotential script trigger!
    if (g_fn_tech_already_res(tmgr, tech, 0u)) return 0u;
    if (g_fn_tech_in_queue(tmgr, tech)) return 0u;

    // Guaranteed research options bypass prereqs & tier check (still require CheckPotential)
    const int32_t guar_cnt = *reinterpret_cast<const int32_t*>(country + 0x1B74u);
    if (guar_cnt > 0) {
        const uint8_t* const* guar_arr = *reinterpret_cast<const uint8_t* const* const*>(country + 0x1B68u);
        for (int32_t i = 0; i < guar_cnt; ++i) {
            if (guar_arr[i] == tech) {
                return g_fn_tech_check_pot(tech, country);
            }
        }
    }

    if (!g_fn_tech_has_prereqs(tech + 0xE8u, country, nullptr, 0u)) return 0u;
    if (!g_fn_tech_has_tier(tmgr, *reinterpret_cast<const void* const*>(tech + 0x6E0u),
                            *reinterpret_cast<const uint8_t*>(tech + 0x88u))) {
        return 0u;
    }
    return g_fn_tech_check_pot(tech, country);
}

// 8 EconCategory Twins (16 Site A/B + 8 Site C) + Sibling 0x04641CE
bool InstallEconTwinAbStub(uintptr_t site_addr) {
    // 33 DB 49 63 46 1C 48 85 C0 7E rel8 49 8B 4E 10 [90] 39 34 99 0F 84 rel32
    uint8_t orig[28]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x33u || orig[1] != 0xDBu || orig[9] != 0x7Eu) return false;
    const uint32_t cmp_off = (orig[15] == 0x90u) ? 16u : 15u;
    if (orig[cmp_off] != 0x39u || orig[cmp_off + 1u] != 0x34u ||
        orig[cmp_off + 2u] != 0x99u || orig[cmp_off + 3u] != 0x0Fu || orig[cmp_off + 4u] != 0x84u) {
        return false;
    }
    const uintptr_t miss_tgt = static_cast<uintptr_t>(
        static_cast<int64_t>(site_addr + 11u) + static_cast<int8_t>(orig[10]));
    int32_t hit_rel = 0;
    std::memcpy(&hit_rel, orig + cmp_off + 5u, 4u);
    const uintptr_t hit_tgt = static_cast<uintptr_t>(
        static_cast<int64_t>(site_addr + cmp_off + 9u) + hit_rel);

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Fast empty check: mov eax, [r14+0x1C]; test eax, eax; jle miss_tgt
    *p++ = 0x41u; *p++ = 0x8Bu; *p++ = 0x46u; *p++ = 0x1Cu;
    *p++ = 0x85u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x8Eu, miss_tgt)) return false;

    // Save rcx, rdx, r8, r9, r10, r11 (6 pushes = 48B + sub rsp 0x20 -> 16B aligned!)
    *p++ = 0x51u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u; *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u; *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u;
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0xCEu;
    *p++ = 0x8Bu; *p++ = 0xD6u;               // mov edx, esi
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&stellaris_deep::FindEconModKeyFast);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u;
    *p++ = 0x41u; *p++ = 0x5Bu; *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u; *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au; *p++ = 0x59u;
    *p++ = 0x85u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x88u, miss_tgt)) return false;
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0xD8u; // movsxd rbx, eax
    if (!EmitRel32Jmp(p, hit_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconTwin_AB", site_addr, orig, 9u, stub);
}

bool InstallEconTwinCStub(uintptr_t site_addr) {
    // 33 C0 49 63 4E 1C 48 85 C9 0F 8E rel32 49 8B 56 10 [pad] 39 34 82 0F 84 rel32
    uint8_t orig[40]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x33u || orig[1] != 0xC0u || orig[9] != 0x0Fu || orig[10] != 0x8Eu) return false;
    int32_t miss_rel = 0;
    std::memcpy(&miss_rel, orig + 11u, 4u);
    const uintptr_t miss_tgt = static_cast<uintptr_t>(static_cast<int64_t>(site_addr + 15u) + miss_rel);

    uintptr_t hit_tgt = 0u;
    for (uint32_t pad = 0u; pad <= 8u; ++pad) {
        const uint32_t co = 19u + pad;
        if (orig[co] == 0x39u && orig[co + 1u] == 0x34u && orig[co + 2u] == 0x82u &&
            orig[co + 3u] == 0x0Fu && orig[co + 4u] == 0x84u) {
            int32_t hit_rel = 0;
            std::memcpy(&hit_rel, orig + co + 5u, 4u);
            hit_tgt = static_cast<uintptr_t>(static_cast<int64_t>(site_addr + co + 9u) + hit_rel);
            break;
        }
    }
    if (!hit_tgt) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Fast empty check: mov ecx, [r14+0x1C]; test ecx, ecx; jle miss_tgt
    *p++ = 0x41u; *p++ = 0x8Bu; *p++ = 0x4Eu; *p++ = 0x1Cu;
    *p++ = 0x85u; *p++ = 0xC9u;
    if (!EmitRel32Jcc(p, 0x8Eu, miss_tgt)) return false;

    *p++ = 0x51u; *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u; *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u; *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u;
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0xCEu;
    *p++ = 0x8Bu; *p++ = 0xD6u;               // mov edx, esi
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&stellaris_deep::FindEconModKeyFast);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u;
    *p++ = 0x41u; *p++ = 0x5Bu; *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u; *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au; *p++ = 0x59u;
    *p++ = 0x85u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x88u, miss_tgt)) return false;
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0xC0u; // movsxd rax, eax
    if (!EmitRel32Jmp(p, hit_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconTwin_C", site_addr, orig, 9u, stub);
}

bool InstallEconTrigSiblingStub(uintptr_t site_addr, uintptr_t hit_tgt, uintptr_t miss_tgt) {
    // 0x04641CE: 8B C3 41 8B 48 1C 85 C9 0F 8E rel32 (14 bytes), r8=mod, edi=id, hit expects rdx=idx
    static constexpr uint8_t kExp[8] = {0x8Bu, 0xC3u, 0x41u, 0x8Bu, 0x48u, 0x1Cu, 0x85u, 0xC9u};
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Fast empty check: mov ecx, [r8+0x1C]; test ecx, ecx; jle miss_tgt
    *p++ = 0x41u; *p++ = 0x8Bu; *p++ = 0x48u; *p++ = 0x1Cu;
    *p++ = 0x85u; *p++ = 0xC9u;
    if (!EmitRel32Jcc(p, 0x8Eu, miss_tgt)) return false;

    *p++ = 0x41u; *p++ = 0x50u; *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x41u; *p++ = 0x52u; *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u;
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0xC8u; // mov rcx, r8
    *p++ = 0x8Bu; *p++ = 0xD7u;               // mov edx, edi
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&stellaris_deep::FindEconModKeyFast);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u;
    *p++ = 0x41u; *p++ = 0x5Bu; *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u; *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x85u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x88u, miss_tgt)) return false;
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0xD0u; // movsxd rdx, eax
    if (!EmitRel32Jmp(p, hit_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconTrig_Sib", site_addr, orig, sizeof(orig), stub);
}

// ParallelEconResourceReduce (0x17CA630) — 6 Zero-Skip Atomic Stubs
bool InstallEconRedCmpxchgZeroSkip(uintptr_t site_addr) {
    // 0x17CAE12: 4F 8B 04 D0 (mov r8, [r8+r10*8]); 49 8B 01 (mov rax, [r9]) (7 bytes)
    // Skip target when r8 == 0: site_addr + 0x2A (0x17CAE3C: inc r10)
    static constexpr uint8_t kExp[7] = {0x4Fu, 0x8Bu, 0x04u, 0xD0u, 0x49u, 0x8Bu, 0x01u};
    uint8_t orig[7]{};
    uint8_t next_chk[3]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (!perf_hook::SafeReadBytes(site_addr + 0x2Au, next_chk, sizeof(next_chk))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0 ||
        next_chk[0] != 0x49u || next_chk[1] != 0xFFu || next_chk[2] != 0xC2u) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    std::memcpy(p, orig, 4u); p += 4u;
    *p++ = 0x4Du; *p++ = 0x85u; *p++ = 0xC0u; // test r8, r8 (strictly == 0, NOT <= 0!)
    if (!EmitRel32Jcc(p, 0x84u, site_addr + 0x2Au)) return false;
    std::memcpy(p, orig + 4u, 3u); p += 3u;
    if (!EmitRel32Jmp(p, site_addr + 7u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconRed_CasSkip", site_addr, orig, sizeof(orig), stub);
}

bool InstallEconRedXaddZeroSkip(const char* name, uintptr_t site_addr,
                                const uint8_t* exp_bytes, size_t load_len, size_t total_len,
                                uint8_t test_rex, uint8_t test_modrm) {
    uint8_t orig[12]{};
    if (total_len > sizeof(orig)) return false;
    if (!perf_hook::SafeReadBytes(site_addr, orig, total_len)) return false;
    if (std::memcmp(orig, exp_bytes, total_len) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    if (load_len > 0u) {
        std::memcpy(p, orig, load_len); p += load_len;
    }
    *p++ = test_rex; *p++ = 0x85u; *p++ = test_modrm;
    if (!EmitRel32Jcc(p, 0x84u, site_addr + total_len)) return false;
    std::memcpy(p, orig + load_len, total_len - load_len); p += (total_len - load_len);
    if (!EmitRel32Jmp(p, site_addr + total_len)) return false;

    return perf_hook::InstallRawNear5Jump(name, site_addr, orig, total_len, stub);
}

// CMemoryFile::Write (0x01D04900) Fast Sequential-EOF Append
using FnMemFileWrite   = void(__fastcall*)(uint8_t* file, const void* data, int32_t len);
using FnByteArrReserve = void(__fastcall*)(uint8_t* arr, int32_t cap);

FnMemFileWrite   g_orig_memfile_write = nullptr;
FnByteArrReserve g_fn_bytearr_reserve = nullptr;

void __fastcall DetourMemFileWrite(uint8_t* file, const void* data, int32_t len) {
    if (file && data && len > 0) {
        uint8_t* buf = *reinterpret_cast<uint8_t**>(file + 0x80u);
        if (buf) {
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(file);
            if (*reinterpret_cast<const uintptr_t*>(vt + 0x80u) == g_memfile_getsize_va) {
                const int32_t pos  = *reinterpret_cast<const int32_t*>(file + 0x94u);
                const int32_t size = *reinterpret_cast<const int32_t*>(buf + 0x14u);
                if (pos == size && pos >= 0) {
                    const int64_t new_sz64 = static_cast<int64_t>(pos) + static_cast<int64_t>(len);
                    if (new_sz64 <= INT32_MAX) {
                        const int32_t new_sz = static_cast<int32_t>(new_sz64);
                        const int32_t cap    = *reinterpret_cast<const int32_t*>(buf + 0x10u);
                        if (new_sz > cap) {
                            int32_t grown = (cap <= (INT32_MAX / 2)) ? (cap * 2) : INT32_MAX;
                            if (grown < 256) grown = 256;
                            if (grown < new_sz) grown = new_sz;
                            g_fn_bytearr_reserve(buf, grown);
                        }
                        uint8_t* dst = *reinterpret_cast<uint8_t**>(buf + 0x08u);
                        std::memcpy(dst + pos, data, static_cast<size_t>(len));
                        *reinterpret_cast<int32_t*>(buf + 0x14u)  = new_sz;
                        *reinterpret_cast<int32_t*>(file + 0x94u) = new_sz;
                        return;
                    }
                }
            }
        }
    }
    g_orig_memfile_write(file, data, len);
}

// FixedVec2::operator/= (0x003E16B0) + CalcQuadModDiff1e5 (0x006E758E)
using FnVec2DivAssign = int64_t*(__fastcall*)(int64_t* vec, const int64_t* denom);
FnVec2DivAssign g_orig_vec2_div_assign = nullptr;

__forceinline int64_t ExactDiv1e5ViaRecip(int64_t v, int64_t d, double inv_d, int64_t abs_d) noexcept {
    const int64_t n = v * 100000LL;
    int64_t q = static_cast<int64_t>(static_cast<double>(n) * inv_d);
    const int64_t r = n - q * d;
    const int64_t step = (d > 0) ? 1LL : -1LL;
    if (n >= 0) {
        if (r < 0) q -= step;
        else if (r >= abs_d) q += step;
    } else {
        if (r > 0) q += step;
        else if (r <= -abs_d) q -= step;
    }
    return q;
}

int64_t* __fastcall DetourVec2DivAssign(int64_t* vec, const int64_t* denom) {
    const int64_t d = *denom;
    int64_t ox = 0, oy = 0;
    if (FixedVec2DivExactFast(vec[0], vec[1], d, &ox, &oy)) {
        vec[0] = ox;
        vec[1] = oy;
        return vec;
    }
    return g_orig_vec2_div_assign(vec, denom);
}

void __fastcall HelperCalcQuadModDiff(const uint32_t* const* keys_a_slot,
                                      const int32_t* cnt_a_ptr,
                                      const uint8_t* const* /*vals_a_slot*/,
                                      const uint8_t* mod_b,
                                      int64_t* out_res) noexcept {
    // mod_a is aligned so keys_a_slot == &mod_a+0x10, cnt_a_ptr == &mod_a+0x1C, vals_a_slot == &mod_a+0x38
    const uint8_t* mod_a = reinterpret_cast<const uint8_t*>(keys_a_slot) - 0x10u;
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;

    int64_t term_a = 0;
    if (*cnt_a_ptr > 0) {
        const int64_t v0 = GetModValClampedFast(mod_a, static_cast<int32_t>(g_quad_id0));
        if (v0 != 0) {
            const int64_t v1   = GetModValClampedFast(mod_a, static_cast<int32_t>(g_quad_id1));
            const int64_t min1 = db ? *reinterpret_cast<const int64_t*>(
                db + static_cast<size_t>(g_quad_id1) * 0xB0u + 0xA0u) : 0LL;
            int64_t mult_a = v1 + 100000LL;
            if (min1 > mult_a) mult_a = min1;
            term_a = MulDiv1e5Exact(v0, mult_a);
        }
    }

    int64_t term_b = 0;
    if (mod_b && *reinterpret_cast<const int32_t*>(mod_b + 0x1Cu) > 0) {
        const int64_t v2 = GetModValClampedFast(mod_b, static_cast<int32_t>(g_quad_id2));
        if (v2 != 0) {
            const int64_t v3   = GetModValClampedFast(mod_b, static_cast<int32_t>(g_quad_id3));
            const int64_t min3 = db ? *reinterpret_cast<const int64_t*>(
                db + static_cast<size_t>(g_quad_id3) * 0xB0u + 0xA0u) : 0LL;
            int64_t mult_b = v3 + 100000LL;
            if (min3 > mult_b) mult_b = min3;
            term_b = MulDiv1e5Exact(v2, mult_b);
        }
    }

    int64_t res = term_a - term_b;
    const int64_t lo = *g_quad_min_ptr;
    const int64_t hi = *g_quad_max_ptr;
    if (res < lo) res = lo;
    else if (res > hi) res = hi;
    *out_res = res;
}

bool InstallCalcQuadModDiffStub(uintptr_t site_addr, uintptr_t done_tgt) {
    // 0x006E758E: 33 C9 8B C1 44 8B 02 41 BF A0 86 01 00 (13 bytes)
    // Live inputs: r10 = &modA->keys, rdx = &modA->cnt, rdi = &modA->vals, rbp = modB, r14 = out_res
    static constexpr uint8_t kExp[13] = {
        0x33u, 0xC9u, 0x8Bu, 0xC1u, 0x44u, 0x8Bu, 0x02u, 0x41u, 0xBFu, 0xA0u, 0x86u, 0x01u, 0x00u
    };
    uint8_t orig[13]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 64u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Host rsp is 16B-aligned; sub rsp, 0x30 reserves shadow + 5th arg while keeping 16B alignment.
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x30u;
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0x74u; *p++ = 0x24u; *p++ = 0x20u; // mov [rsp+0x20], r14
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0xCAu; // mov rcx, r10
    // rdx already holds cnt_a_ptr!
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0xC7u;
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0xCDu; // mov r9, rbp
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&HelperCalcQuadModDiff);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x30u; // add rsp, 0x30
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CalcQuadModDiff", site_addr, orig, sizeof(orig), stub);
}

// CEventScope::IsValid (0x004280F0) — Complete Auto-Decoded O(1) LUT + Zero-RFO Cache
using FnEventScopeIsValid = uint8_t(__fastcall*)(const uint8_t* scope);
using FnScopeGetter       = const uint8_t*(__fastcall*)(const uint8_t* scope);

FnEventScopeIsValid                g_orig_event_scope_isvalid = nullptr;
alignas(64) std::atomic<uintptr_t> g_event_scope_isvalid_detour_va{0u};
alignas(64) std::atomic<uint32_t>  g_parfor_mt_epoch{1u};
alignas(64) std::atomic<int32_t>   g_parfor_mt_active{0};

enum class IsValidCaseKind : uint8_t {
    None            = 0, // Fallback to original CEventScope::IsValid
    PoolOrGetter    = 1, // Pool lookup (when pool_slot != nullptr) or getter(scope) + iface->vt[vfn_off]
    InlinePtrAt24   = 2, // Inline pointer at [scope + 0x24] + obj->vt[vfn_off] (e.g. PopGroup 0x8000000)
    PtrOrNullGlobal = 3, // ptr ? ptr : *null_slot + obj->vt[vfn_off] (0x4000000000)
    RetPtrNonNull   = 4, // return (ptr != nullptr) (0x8000000000)
    RetIdEqNeg1     = 5, // return (id == -1) (0x200000)
    RetAlwaysFalse  = 6, // return 0 (0x1000000000)
    GlobalCmpNe     = 7  // return *(*(pool_slot) + 0x550)->+8 != *(uint32_t*)(null_slot) (0x100000000)
};

struct alignas(64) IsValidLutEntry {
    FnScopeGetter          getter    = nullptr;
    const uint8_t* const*  pool_slot = nullptr;
    const uint8_t* const*  null_slot = nullptr;
    uint16_t               id_off    = 0u;
    uint16_t               this_off  = 0u;
    uint16_t               vfn_off   = 0u;
    IsValidCaseKind        kind      = IsValidCaseKind::None;
    std::atomic<uint8_t>   null_icf_state{0u}; // 0=unchecked, 1=icf_false, 2=non_icf
    // Write-once 2-slot vtable caches packed into the SAME 64B cache line!
    std::atomic<uintptr_t> icf_true_vt[2]{};
    std::atomic<uintptr_t> non_icf_vt[2]{};
};
static_assert(sizeof(IsValidLutEntry) == 64u, "IsValidLutEntry must fit in 1 cache line");
alignas(64) IsValidLutEntry g_isvalid_lut[64]{};

// 16-slot direct-mapped RO-ParFor TLS memo (512B, NO alignas(64) on TLS struct!)
struct IsValidRoMemoSlot {
    uint64_t       stype    = 0ULL;
    const uint8_t* ptr      = nullptr;
    int32_t        id       = 0;
    uint32_t       deep_ep  = 0u;
    uint32_t       mt_ep    = 0u;
    uint8_t        res      = 0u;
    uint8_t        pad[3]{};
};
static_assert(sizeof(IsValidRoMemoSlot) == 32u, "IsValidRoMemoSlot must be 32 bytes");

struct IsValidRoMemoTls {
    static constexpr uint32_t kSlots = 16u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    IsValidRoMemoSlot slots[kSlots]{};
};
thread_local IsValidRoMemoTls t_isvalid_ro_memo;

__forceinline bool IsIcfRetTrueVfn(uintptr_t vfn) noexcept {
    if (vfn < 0x10000ULL) return false;
    if (g_addr_icf_ret_true != 0u && vfn == g_addr_icf_ret_true) return true;
    const auto* b = reinterpret_cast<const uint8_t*>(vfn);
    return (b[0] == 0xB0u && b[1] == 0x01u && b[2] == 0xC3u); // mov al, 1; ret
}

__forceinline bool IsIcfRetFalseVfn(uintptr_t vfn) noexcept {
    if (vfn < 0x10000ULL) return false;
    const auto* b = reinterpret_cast<const uint8_t*>(vfn);
    return ((b[0] == 0x32u || b[0] == 0x33u || b[0] == 0x31u) && b[1] == 0xC0u && b[2] == 0xC3u); // xor al/eax, al/eax; ret
}

__forceinline uint8_t EvalIfaceIsValidCached(IsValidLutEntry& e, const uint8_t* obj) noexcept {
    const uint8_t* iface = obj + e.this_off;
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(iface);
    if (vt == 0u) return 0u;

    const uintptr_t t0 = e.icf_true_vt[0].load(std::memory_order_acquire);
    if (vt == t0) return 1u;
    const uintptr_t t1 = e.icf_true_vt[1].load(std::memory_order_acquire);
    if (vt == t1) return 1u;

    const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + e.vfn_off);
    const uintptr_t n0  = e.non_icf_vt[0].load(std::memory_order_acquire);
    if (vt == n0) {
        return reinterpret_cast<FnObjValidV1>(vfn)(iface);
    }
    const uintptr_t n1 = e.non_icf_vt[1].load(std::memory_order_acquire);
    if (vt == n1) {
        return reinterpret_cast<FnObjValidV1>(vfn)(iface);
    }

    if (IsIcfRetTrueVfn(vfn)) {
        // Write-once publish: only claim empty slot (0), never overwrite a populated slot!
        if (t0 == 0u) {
            uintptr_t exp = 0u;
            e.icf_true_vt[0].compare_exchange_strong(exp, vt, std::memory_order_release, std::memory_order_relaxed);
        } else if (t1 == 0u) {
            uintptr_t exp = 0u;
            e.icf_true_vt[1].compare_exchange_strong(exp, vt, std::memory_order_release, std::memory_order_relaxed);
        }
        return 1u;
    }

    if (n0 == 0u) {
        uintptr_t exp = 0u;
        e.non_icf_vt[0].compare_exchange_strong(exp, vt, std::memory_order_release, std::memory_order_relaxed);
    } else if (n1 == 0u) {
        uintptr_t exp = 0u;
        e.non_icf_vt[1].compare_exchange_strong(exp, vt, std::memory_order_release, std::memory_order_relaxed);
    }
    return reinterpret_cast<FnObjValidV1>(vfn)(iface);
}

bool TryDecodeLeafGetter(uintptr_t getter_va, uint64_t expected_type, IsValidLutEntry& e) noexcept {
    uint8_t b[0x90]{};
    if (!perf_hook::SafeReadBytes(getter_va, b, sizeof(b))) return false;

    size_t lookup = 0u;
    uint64_t checked_type = 0ULL;

    // Entry Form 1 (low-bit getters): mov rdx, [rcx+0x1C]; test rdx, rdx; je pool_lookup
    if (b[0] == 0x48u && b[1] == 0x8Bu && b[2] == 0x51u && b[3] == 0x1Cu &&
        b[4] == 0x48u && b[5] == 0x85u && b[6] == 0xD2u && b[7] == 0x74u) {
        lookup = 9u + b[8];
        // Verify getter checks `cmp qword ptr [rcx+8], expected_type` on the fast path
        if (b[9] == 0x48u && b[10] == 0x83u && b[11] == 0x79u && b[12] == 0x08u) {
            checked_type = static_cast<uint64_t>(b[13]);
        } else if (b[9] == 0x48u && b[10] == 0x81u && b[11] == 0x79u && b[12] == 0x08u) {
            uint32_t imm32 = 0u;
            std::memcpy(&imm32, b + 13u, 4u);
            checked_type = static_cast<uint64_t>(imm32);
        } else {
            return false;
        }
    } else if (b[0] == 0x4Cu && b[1] == 0x8Bu && b[2] == 0x41u && b[3] == 0x1Cu) {
        // Entry Form 2 (high-bit getters): mov r8, [rcx+0x1C]; mov/movabs rdx, type; test r8, r8; je pool_lookup
        size_t test_pos = 0u;
        if (b[4] == 0xBAu) {
            uint32_t imm32 = 0u;
            std::memcpy(&imm32, b + 5u, 4u);
            checked_type = static_cast<uint64_t>(imm32);
            test_pos = 9u;
        } else if (b[4] == 0x48u && b[5] == 0xBAu) {
            std::memcpy(&checked_type, b + 6u, 8u);
            test_pos = 14u;
        } else {
            return false;
        }
        if (test_pos + 9u >= sizeof(b) ||
            b[test_pos] != 0x4Du || b[test_pos + 1u] != 0x85u || b[test_pos + 2u] != 0xC0u ||
            b[test_pos + 3u] != 0x74u) {
            return false;
        }
        // Verify `cmp qword ptr [rcx+8], rdx` right after `je`
        const size_t cmp_pos = test_pos + 5u;
        if (b[cmp_pos] != 0x48u || b[cmp_pos + 1u] != 0x39u ||
            b[cmp_pos + 2u] != 0x51u || b[cmp_pos + 3u] != 0x08u) {
            return false;
        }
        lookup = cmp_pos + b[test_pos + 4u];
    } else {
        return false;
    }

    // Must check the exact same scope type as the caller (e.g. rejects bit 4 sharing bit 5's getter)
    if (checked_type != expected_type) return false;
    if (lookup + 0x44u > sizeof(b)) return false;

    const uint8_t* const* pool_slot = nullptr;
    const uint8_t* const* null_slot = nullptr;
    uint32_t id_off = 0u;
    bool saw_mask = false;
    for (size_t i = lookup; i + 7u <= sizeof(b); ++i) {
        if (!pool_slot && b[i] == 0x48u && b[i + 1u] == 0x8Bu &&
            (b[i + 2u] == 0x05u || b[i + 2u] == 0x15u)) {
            int32_t d = 0; std::memcpy(&d, b + i + 3u, 4u);
            pool_slot = reinterpret_cast<const uint8_t* const*>(
                static_cast<uintptr_t>(static_cast<int64_t>(getter_va + i + 7u) + d));
            i += 6u;
            continue;
        }
        if (b[i] == 0x81u && b[i + 1u] == 0xE1u && b[i + 2u] == 0xFFu &&
            b[i + 3u] == 0xFFu && b[i + 4u] == 0xFFu && b[i + 5u] == 0x00u) {
            saw_mask = true;
            i += 5u;
            continue;
        }
        if (b[i] == 0x25u && b[i + 1u] == 0xFFu && b[i + 2u] == 0xFFu &&
            b[i + 3u] == 0xFFu && b[i + 4u] == 0x00u) {
            saw_mask = true;
            i += 4u;
            continue;
        }
        if (saw_mask && !id_off && b[i] == 0x39u && b[i + 1u] == 0x50u) {
            id_off = b[i + 2u];
            i += 2u;
            continue;
        }
        if (saw_mask && !id_off && b[i] == 0x44u && b[i + 1u] == 0x39u && b[i + 2u] == 0x40u) {
            id_off = b[i + 3u];
            i += 3u;
            continue;
        }
        if (saw_mask && id_off && b[i] == 0x48u && b[i + 1u] == 0x8Bu && b[i + 2u] == 0x05u) {
            int32_t d = 0; std::memcpy(&d, b + i + 3u, 4u);
            null_slot = reinterpret_cast<const uint8_t* const*>(
                static_cast<uintptr_t>(static_cast<int64_t>(getter_va + i + 7u) + d));
            break;
        }
        if (b[i] == 0xC3u) break;
    }
    if (!pool_slot || !null_slot || !id_off || id_off > 0xFFFFu) return false;
    e.pool_slot = pool_slot;
    e.null_slot = null_slot;
    e.id_off    = static_cast<uint16_t>(id_off);
    return true;
}

bool TryDecodeIsValidCase(uintptr_t case_va, uint64_t scope_type, IsValidLutEntry& out_e) noexcept {
    uint8_t b[32]{};
    if (!perf_hook::SafeReadBytes(case_va, b, sizeof(b))) return false;

    // Pattern A & B: call rel32 getter; [lea rcx, [rax+off8]]; mov vt; add rsp, 0x28; jmp [vt+vfn8]
    if (b[0] == 0xE8u) {
        int32_t rel = 0;
        std::memcpy(&rel, b + 1u, 4u);
        const uintptr_t getter_va = static_cast<uintptr_t>(static_cast<int64_t>(case_va + 5u) + rel);

        if (b[5] == 0x48u && b[6] == 0x8Bu && b[7] == 0xC8u &&
            b[8] == 0x48u && b[9] == 0x8Bu && b[10] == 0x10u &&
            b[11] == 0x48u && b[12] == 0x83u && b[13] == 0xC4u && b[14] == 0x28u &&
            b[15] == 0x48u && b[16] == 0xFFu && b[17] == 0x62u) {
            out_e.kind     = IsValidCaseKind::PoolOrGetter;
            out_e.getter   = reinterpret_cast<FnScopeGetter>(getter_va);
            out_e.this_off = 0u;
            out_e.vfn_off  = b[18];
            TryDecodeLeafGetter(getter_va, scope_type, out_e);
            return true;
        }
        if (b[5] == 0x48u && b[6] == 0x8Du && b[7] == 0x48u &&
            b[9] == 0x48u && b[10] == 0x8Bu && b[11] == 0x40u && b[8] == b[12] &&
            b[13] == 0x48u && b[14] == 0x83u && b[15] == 0xC4u && b[16] == 0x28u &&
            b[17] == 0x48u && b[18] == 0xFFu && b[19] == 0x60u) {
            out_e.kind     = IsValidCaseKind::PoolOrGetter;
            out_e.getter   = reinterpret_cast<FnScopeGetter>(getter_va);
            out_e.this_off = b[8];
            out_e.vfn_off  = b[20];
            TryDecodeLeafGetter(getter_va, scope_type, out_e);
            return true;
        }
        return false;
    }

    // Pattern C (PopGroup 0x8000000): mov rcx, [rcx+0x24]; mov rax, [rcx]; add rsp, 0x28; jmp [rax+vfn8]
    if (b[0] == 0x48u && b[1] == 0x8Bu && b[2] == 0x49u && b[3] == 0x24u &&
        b[4] == 0x48u && b[5] == 0x8Bu && b[6] == 0x01u &&
        b[7] == 0x48u && b[8] == 0x83u && b[9] == 0xC4u && b[10] == 0x28u &&
        b[11] == 0x48u && b[12] == 0xFFu && b[13] == 0x60u) {
        out_e.kind     = IsValidCaseKind::InlinePtrAt24;
        out_e.this_off = 0u;
        out_e.vfn_off  = b[14];
        return true;
    }

    // Pattern D (0x4000000000): mov rcx, [rip+disp32]; test rdx, rdx; cmovne rcx, rdx; mov rax, [rcx]; add rsp, 0x28; jmp [rax+vfn8]
    if (b[0] == 0x48u && b[1] == 0x8Bu && b[2] == 0x0Du &&
        b[7] == 0x48u && b[8] == 0x85u && b[9] == 0xD2u &&
        b[10] == 0x48u && b[11] == 0x0Fu && b[12] == 0x45u && b[13] == 0xCAu &&
        b[14] == 0x48u && b[15] == 0x8Bu && b[16] == 0x01u &&
        b[17] == 0x48u && b[18] == 0x83u && b[19] == 0xC4u && b[20] == 0x28u &&
        b[21] == 0x48u && b[22] == 0xFFu && b[23] == 0x60u) {
        int32_t d = 0;
        std::memcpy(&d, b + 3u, 4u);
        out_e.kind      = IsValidCaseKind::PtrOrNullGlobal;
        out_e.null_slot = reinterpret_cast<const uint8_t* const*>(
            static_cast<uintptr_t>(static_cast<int64_t>(case_va + 7u) + d));
        out_e.this_off  = 0u;
        out_e.vfn_off   = b[24];
        return true;
    }

    // Pattern E (0x8000000000): test rdx, rdx; setne al; add rsp, 0x28; ret
    if (b[0] == 0x48u && b[1] == 0x85u && b[2] == 0xD2u &&
        b[3] == 0x0Fu && b[4] == 0x95u && b[5] == 0xC0u &&
        b[6] == 0x48u && b[7] == 0x83u && b[8] == 0xC4u && b[9] == 0x28u &&
        b[10] == 0xC3u) {
        out_e.kind = IsValidCaseKind::RetPtrNonNull;
        return true;
    }

    // Pattern F (0x200000): cmp dword ptr [rcx+0x10], -1; sete al; add rsp, 0x28; ret
    if (b[0] == 0x83u && b[1] == 0x79u && b[2] == 0x10u && b[3] == 0xFFu &&
        b[4] == 0x0Fu && b[5] == 0x94u && b[6] == 0xC0u &&
        b[7] == 0x48u && b[8] == 0x83u && b[9] == 0xC4u && b[10] == 0x28u &&
        b[11] == 0xC3u) {
        out_e.kind = IsValidCaseKind::RetIdEqNeg1;
        return true;
    }

    // Pattern G (0x1000000000): xor al, al; add rsp, 0x28; ret
    if (b[0] == 0x32u && b[1] == 0xC0u &&
        b[2] == 0x48u && b[3] == 0x83u && b[4] == 0xC4u && b[5] == 0x28u &&
        b[6] == 0xC3u) {
        out_e.kind = IsValidCaseKind::RetAlwaysFalse;
        return true;
    }

    // Pattern H (0x100000000): mov rax, [rip+d1]; mov rcx, [rax+0x550]; mov eax, [rip+d2]; cmp [rcx+8], eax; setne al
    if (b[0] == 0x48u && b[1] == 0x8Bu && b[2] == 0x05u &&
        b[7] == 0x48u && b[8] == 0x8Bu && b[9] == 0x88u &&
        b[10] == 0x50u && b[11] == 0x05u && b[12] == 0x00u && b[13] == 0x00u &&
        b[14] == 0x8Bu && b[15] == 0x05u &&
        b[20] == 0x39u && b[21] == 0x41u && b[22] == 0x08u &&
        b[23] == 0x0Fu && b[24] == 0x95u && b[25] == 0xC0u) {
        int32_t d1 = 0, d2 = 0;
        std::memcpy(&d1, b + 3u, 4u);
        std::memcpy(&d2, b + 16u, 4u);
        out_e.kind      = IsValidCaseKind::GlobalCmpNe;
        out_e.pool_slot = reinterpret_cast<const uint8_t* const*>(
            static_cast<uintptr_t>(static_cast<int64_t>(case_va + 7u) + d1));
        out_e.null_slot = reinterpret_cast<const uint8_t* const*>(
            static_cast<uintptr_t>(static_cast<int64_t>(case_va + 20u) + d2));
        return true;
    }

    return false;
}

uint32_t AutoBuildEventScopeIsValidLut(uintptr_t fn_addr) noexcept {
    // Walk ALL power-of-2 cmp/movabs/sub chains inside CEventScope::IsValid (0x004280F0, 0x56C bytes)
    uint8_t code[0x600]{};
    size_t read_len = sizeof(code);
    if (!perf_hook::SafeReadBytes(fn_addr, code, read_len)) {
        read_len = 0x580u;
        if (!perf_hook::SafeReadBytes(fn_addr, code, read_len)) {
            read_len = 0x4C0u;
            if (!perf_hook::SafeReadBytes(fn_addr, code, read_len)) return 0u;
        }
    }

    // Find exact function end by decoding instructions until `int3` (0xCC)
    size_t fn_len = 0u;
    while (fn_len < read_len) {
        if (code[fn_len] == 0xCCu) break;
        const auto info = sig_x64::DecodeInsn(code + fn_len, read_len - fn_len);
        if (info.len == 0u) break;
        fn_len += info.len;
    }
    if (fn_len < 0x100u) return 0u;

    uint32_t built = 0u;
    auto record = [&](uint64_t val, uintptr_t case_va) {
        if (val == 0ULL || (val & (val - 1ULL)) != 0ULL) return;
        unsigned long bit = 0;
        _BitScanForward64(&bit, val);
        if (bit < 64u && g_isvalid_lut[bit].kind == IsValidCaseKind::None) {
            IsValidLutEntry tmp{};
            if (TryDecodeIsValidCase(case_va, val, tmp)) {
                auto& dst = g_isvalid_lut[bit];
                dst.kind      = tmp.kind;
                dst.getter    = tmp.getter;
                dst.pool_slot = tmp.pool_slot;
                dst.null_slot = tmp.null_slot;
                dst.id_off    = tmp.id_off;
                dst.this_off  = tmp.this_off;
                dst.vfn_off   = tmp.vfn_off;
                dst.icf_true_vt[0].store(0u, std::memory_order_relaxed);
                dst.icf_true_vt[1].store(0u, std::memory_order_relaxed);
                dst.non_icf_vt[0].store(0u, std::memory_order_relaxed);
                dst.non_icf_vt[1].store(0u, std::memory_order_relaxed);
                uint8_t init_null_icf = 0u;
                if (tmp.kind == IsValidCaseKind::PoolOrGetter && tmp.null_slot) {
                    const uint8_t* null_obj = nullptr;
                    uintptr_t nvt = 0u;
                    uintptr_t nvfn = 0u;
                    uint8_t nb[3]{};
                    if (perf_hook::SafeReadBytes(reinterpret_cast<uintptr_t>(tmp.null_slot), &null_obj, sizeof(null_obj)) &&
                        null_obj != nullptr &&
                        perf_hook::SafeReadBytes(reinterpret_cast<uintptr_t>(null_obj + tmp.this_off), &nvt, sizeof(nvt)) &&
                        nvt >= 0x10000ULL &&
                        perf_hook::SafeReadBytes(nvt + tmp.vfn_off, &nvfn, sizeof(nvfn)) &&
                        nvfn >= 0x10000ULL &&
                        perf_hook::SafeReadBytes(nvfn, nb, sizeof(nb))) {
                        init_null_icf = ((nb[0] == 0x32u || nb[0] == 0x33u || nb[0] == 0x31u) &&
                                         nb[1] == 0xC0u && nb[2] == 0xC3u) ? 1u : 2u;
                    }
                }
                dst.null_icf_state.store(init_null_icf, std::memory_order_relaxed);
                ++built;
            }
        }
    };

    // Pass 1 (run first!): linear `sub rax, delta; je case` chains (e.g. 1,2,4,8 and 0x20,0x40,0x80,0x100,0x200).
    // Track consumed byte ranges so Pass 2 never misinterprets chain-final `cmp rax, delta` as absolute values!
    struct ByteRange { size_t lo; size_t hi; };
    ByteRange sub_chains[8]{};
    uint32_t  sub_chain_cnt = 0u;

    for (size_t start = 0x50u; start + 16u < fn_len; ++start) {
        uint64_t acc = 0ULL;
        size_t pos = start;
        bool is_chain_start = false;
        if (code[pos] == 0x48u && code[pos + 1u] == 0x83u && code[pos + 2u] == 0xE8u && code[pos + 3u] == 1u) {
            is_chain_start = true;
        } else if (code[pos] == 0x48u && code[pos + 1u] == 0x83u && code[pos + 2u] == 0xE8u &&
                   code[pos + 3u] == 0x20u && (code[pos - 1u] != 0x74u)) {
            is_chain_start = true;
        } else if (code[pos] == 0x48u && code[pos + 1u] == 0x2Du) {
            uint32_t imm = 0u; std::memcpy(&imm, code + pos + 2u, 4u);
            if (imm >= 0x800u && (imm & (imm - 1u)) == 0u && code[pos - 2u] != 0x74u) {
                is_chain_start = true;
            }
        }
        if (!is_chain_start) continue;

        for (int step = 0; step < 8 && pos + 10u < fn_len; ++step) {
            uint64_t delta = 0ULL;
            size_t next = pos;
            bool is_final_cmp = false;
            if (code[pos] == 0x48u && code[pos + 1u] == 0x83u && code[pos + 2u] == 0xE8u) {
                delta = code[pos + 3u]; next = pos + 4u;
            } else if (code[pos] == 0x48u && code[pos + 1u] == 0x2Du) {
                uint32_t imm = 0u; std::memcpy(&imm, code + pos + 2u, 4u);
                delta = imm; next = pos + 6u;
            } else if (code[pos] == 0x48u && code[pos + 1u] == 0x83u && code[pos + 2u] == 0xF8u) {
                delta = code[pos + 3u]; next = pos + 4u; is_final_cmp = true;
            } else if (code[pos] == 0x48u && code[pos + 1u] == 0x3Du) {
                uint32_t imm = 0u; std::memcpy(&imm, code + pos + 2u, 4u);
                delta = imm; next = pos + 6u; is_final_cmp = true;
            } else {
                break;
            }
            acc += delta;
            if (is_final_cmp) {
                if (code[next] == 0x0Fu && code[next + 1u] == 0x85u) {
                    record(acc, fn_addr + next + 6u);
                    pos = next + 6u;
                } else if (code[next] == 0x75u) {
                    record(acc, fn_addr + next + 2u);
                    pos = next + 2u;
                }
                break;
            }
            if (code[next] == 0x74u) {
                record(acc, static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + next + 2u) + static_cast<int8_t>(code[next + 1u])));
                pos = next + 2u;
            } else if (code[next] == 0x0Fu && code[next + 1u] == 0x84u) {
                int32_t d = 0; std::memcpy(&d, code + next + 2u, 4u);
                record(acc, static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + next + 6u) + d));
                pos = next + 6u;
            } else {
                break;
            }
        }
        if (pos > start && sub_chain_cnt < 8u) {
            sub_chains[sub_chain_cnt++] = {start, pos};
        }
    }

    auto in_sub_chain = [&](size_t off) noexcept {
        for (uint32_t c = 0u; c < sub_chain_cnt; ++c) {
            if (off >= sub_chains[c].lo && off < sub_chains[c].hi) return true;
        }
        return false;
    };

    // Pass 2: instruction-decoded walk handling cmp imm8/imm32, mov edx imm32, and movabs rdx/r8/r9 imm64!
    uint64_t reg_rdx = 0ULL;
    uint64_t reg_r8  = 0ULL;
    uint64_t reg_r9  = 0ULL;
    size_t pos = 0u;
    while (pos < fn_len) {
        const auto info = sig_x64::DecodeInsn(code + pos, fn_len - pos);
        if (info.len == 0u) break;

        if (info.len == 5u && code[pos] == 0xBAu) {
            uint32_t imm = 0u; std::memcpy(&imm, code + pos + 1u, 4u);
            reg_rdx = static_cast<uint64_t>(imm);
        } else if (info.len == 10u && code[pos] == 0x48u && code[pos + 1u] == 0xBAu) {
            std::memcpy(&reg_rdx, code + pos + 2u, 8u);
        } else if (info.len == 10u && code[pos] == 0x49u && code[pos + 1u] == 0xB8u) {
            std::memcpy(&reg_r8, code + pos + 2u, 8u);
        } else if (info.len == 10u && code[pos] == 0x49u && code[pos + 1u] == 0xB9u) {
            std::memcpy(&reg_r9, code + pos + 2u, 8u);
        }

        if (pos >= 0x3Eu && !in_sub_chain(pos)) {
            uint64_t cmp_val = 0ULL;
            if (info.len == 4u && code[pos] == 0x48u && code[pos + 1u] == 0x83u && code[pos + 2u] == 0xF8u) {
                cmp_val = static_cast<uint64_t>(code[pos + 3u]);
            } else if (info.len == 6u && code[pos] == 0x48u && code[pos + 1u] == 0x3Du) {
                uint32_t imm = 0u; std::memcpy(&imm, code + pos + 2u, 4u);
                cmp_val = static_cast<uint64_t>(imm);
            } else if (info.len == 3u && code[pos] == 0x48u && code[pos + 1u] == 0x3Bu && code[pos + 2u] == 0xC2u) {
                cmp_val = reg_rdx;
            } else if (info.len == 3u && code[pos] == 0x49u && code[pos + 1u] == 0x3Bu && code[pos + 2u] == 0xC0u) {
                cmp_val = reg_r8;
            } else if (info.len == 3u && code[pos] == 0x49u && code[pos + 1u] == 0x3Bu && code[pos + 2u] == 0xC1u) {
                cmp_val = reg_r9;
            }

            if (cmp_val != 0ULL && (cmp_val & (cmp_val - 1ULL)) == 0ULL) {
                size_t jpos = pos + info.len;
                for (int k = 0; k < 2 && jpos + 2u <= fn_len; ++k) {
                    if (code[jpos] == 0x74u) {
                        record(cmp_val, static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + jpos + 2u) + static_cast<int8_t>(code[jpos + 1u])));
                        break;
                    } else if (jpos + 6u <= fn_len && code[jpos] == 0x0Fu && code[jpos + 1u] == 0x84u) {
                        int32_t d = 0; std::memcpy(&d, code + jpos + 2u, 4u);
                        record(cmp_val, static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + jpos + 6u) + d));
                        break;
                    } else if (code[jpos] == 0x75u) {
                        record(cmp_val, fn_addr + jpos + 2u);
                        break;
                    } else if (jpos + 6u <= fn_len && code[jpos] == 0x0Fu && code[jpos + 1u] == 0x85u) {
                        record(cmp_val, fn_addr + jpos + 6u);
                        break;
                    } else if (code[jpos] == 0x77u) {
                        jpos += 2u;
                    } else if (jpos + 6u <= fn_len && code[jpos] == 0x0Fu && code[jpos + 1u] == 0x87u) {
                        jpos += 6u;
                    } else {
                        break;
                    }
                }
            }
        }
        pos += info.len;
    }
    return built;
}

uint8_t __fastcall DetourEventScopeIsValid(const uint8_t* scope) {
    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 8u);
    if (stype == 0ULL) return 0u;

    const uint8_t* ptr = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const int32_t  id  = *reinterpret_cast<const int32_t*>(scope + 0x10u);
    if (!ptr && id == -1 && stype != 0x200000ULL && stype != 0x100000000ULL) {
        return 0u;
    }

    if ((stype & (stype - 1ULL)) == 0ULL) {
        // 16-slot direct-mapped TLS memo active ONLY inside read-only ParallelFor contexts!
        IsValidRoMemoSlot* memo_slot = nullptr;
        const uint8_t*     memo_ptr  = ptr;
        uint32_t           deep_ep   = 0u;
        uint32_t           mt_ep     = 0u;
        if (stellaris_deep::IsInReadOnlyParForContext() &&
            g_parfor_mt_epoch.load(std::memory_order_relaxed) != 0u) {
            if (stype == 0x8000000ULL) {
                memo_ptr = *reinterpret_cast<const uint8_t* const*>(scope + 0x24u);
            }
            deep_ep = stellaris_deep::GetDeepEpoch();
            mt_ep   = g_parfor_mt_epoch.load(std::memory_order_relaxed);
            const uint64_t mh =
                (static_cast<uint64_t>(static_cast<uint32_t>(id)) * 2654435761ULL) ^
                ((reinterpret_cast<uintptr_t>(memo_ptr) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
                (stype * 0xBF58476D1CE4E5B9ULL);
            memo_slot = &t_isvalid_ro_memo.slots[static_cast<uint32_t>(mh >> 28u) & IsValidRoMemoTls::kMask];
            if (memo_slot->deep_ep == deep_ep && memo_slot->mt_ep == mt_ep &&
                memo_slot->stype == stype && memo_slot->id == id && memo_slot->ptr == memo_ptr) {
                return memo_slot->res;
            }
        }

        unsigned long bit = 0;
        _BitScanForward64(&bit, stype);
        auto& e = g_isvalid_lut[bit];
        switch (e.kind) {
            case IsValidCaseKind::PoolOrGetter: {
                const uint8_t* obj = nullptr;
                if (e.pool_slot) {
                    obj = ptr;
                    if (!obj) {
                        const uint8_t* pool = *e.pool_slot;
                        if (pool) {
                            const uint32_t hid = static_cast<uint32_t>(id);
                            const uint32_t idx = hid & 0x00FFFFFFu;
                            const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + 0x20u);
                            if (idx < cap) {
                                const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(pool + 0x18u);
                                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                                    entries + static_cast<size_t>(idx) * 16u + 8u);
                                if (cand && *reinterpret_cast<const uint32_t*>(cand + e.id_off) == hid) {
                                    obj = cand;
                                }
                            }
                        }
                        if (!obj) {
                            const uint8_t nst = e.null_icf_state.load(std::memory_order_relaxed);
                            if (nst == 1u) {
                                if (memo_slot) {
                                    memo_slot->stype = stype; memo_slot->ptr = memo_ptr; memo_slot->id = id;
                                    memo_slot->deep_ep = deep_ep; memo_slot->mt_ep = mt_ep; memo_slot->res = 0u;
                                }
                                return 0u;
                            }
                            obj = e.null_slot ? *e.null_slot : nullptr;
                            if (!obj) {
                                if (memo_slot) {
                                    memo_slot->stype = stype; memo_slot->ptr = memo_ptr; memo_slot->id = id;
                                    memo_slot->deep_ep = deep_ep; memo_slot->mt_ep = mt_ep; memo_slot->res = 0u;
                                }
                                return 0u;
                            }
                            if (nst == 0u) {
                                const uintptr_t nvt  = *reinterpret_cast<const uintptr_t*>(obj + e.this_off);
                                const uintptr_t nvfn = *reinterpret_cast<const uintptr_t*>(nvt + e.vfn_off);
                                const bool is_false  = IsIcfRetFalseVfn(nvfn);
                                e.null_icf_state.store(is_false ? 1u : 2u, std::memory_order_relaxed);
                                if (is_false) {
                                    if (memo_slot) {
                                        memo_slot->stype = stype; memo_slot->ptr = memo_ptr; memo_slot->id = id;
                                        memo_slot->deep_ep = deep_ep; memo_slot->mt_ep = mt_ep; memo_slot->res = 0u;
                                    }
                                    return 0u;
                                }
                            }
                        }
                    }
                    const uint8_t res = EvalIfaceIsValidCached(e, obj);
                    if (memo_slot) {
                        memo_slot->stype = stype; memo_slot->ptr = memo_ptr; memo_slot->id = id;
                        memo_slot->deep_ep = deep_ep; memo_slot->mt_ep = mt_ep; memo_slot->res = res;
                    }
                    return res;
                } else {
                    obj = e.getter(scope);
                    if (!obj) return 0u;
                    return EvalIfaceIsValidCached(e, obj);
                }
            }
            case IsValidCaseKind::InlinePtrAt24: {
                const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(scope + 0x24u);
                const uint8_t  res = obj ? EvalIfaceIsValidCached(e, obj) : 0u;
                if (memo_slot && stype == 0x8000000ULL) {
                    memo_slot->stype = stype; memo_slot->ptr = memo_ptr; memo_slot->id = id;
                    memo_slot->deep_ep = deep_ep; memo_slot->mt_ep = mt_ep; memo_slot->res = res;
                }
                return res;
            }
            case IsValidCaseKind::PtrOrNullGlobal: {
                const uint8_t* obj = ptr ? ptr : (e.null_slot ? *e.null_slot : nullptr);
                const uint8_t  res = obj ? EvalIfaceIsValidCached(e, obj) : 0u;
                if (memo_slot) {
                    memo_slot->stype = stype; memo_slot->ptr = memo_ptr; memo_slot->id = id;
                    memo_slot->deep_ep = deep_ep; memo_slot->mt_ep = mt_ep; memo_slot->res = res;
                }
                return res;
            }
            case IsValidCaseKind::RetPtrNonNull:
                return (ptr != nullptr) ? 1u : 0u;
            case IsValidCaseKind::RetIdEqNeg1:
                return (id == -1) ? 1u : 0u;
            case IsValidCaseKind::RetAlwaysFalse:
                return 0u;
            case IsValidCaseKind::GlobalCmpNe: {
                const uint8_t* g = e.pool_slot ? *e.pool_slot : nullptr;
                if (g && e.null_slot) {
                    const uint8_t* p = *reinterpret_cast<const uint8_t* const*>(g + 0x550u);
                    if (p) {
                        const uint32_t cur = *reinterpret_cast<const uint32_t*>(p + 8u);
                        const uint32_t inv = *reinterpret_cast<const uint32_t*>(e.null_slot);
                        return (cur != inv) ? 1u : 0u;
                    }
                }
                break;
            }
            case IsValidCaseKind::None:
            default:
                break;
        }
    }
    return g_orig_event_scope_isvalid(scope);
}

// CEventScope::CopyCtor (0x00428B00) Shallow POD Fast Path
using FnEventScopeCopyCtor = uint8_t*(__fastcall*)(uint8_t* dst, const uint8_t* src);
FnEventScopeCopyCtor g_orig_event_scope_copyctor = nullptr;

uint8_t* __fastcall DetourEventScopeCopyCtor(uint8_t* dst, const uint8_t* src) {
    // Fast path when extra-targets ptr (+0x48) == 0 AND inline array count (+0x84) == 0 (~96% of calls!)
    if (*reinterpret_cast<const uint64_t*>(src + 0x48u) == 0ULL &&
        *reinterpret_cast<const int32_t*>(src + 0x84u) == 0) {
        *reinterpret_cast<uintptr_t*>(dst + 0x00u) = g_scope_vtbl_a;
        const uint64_t stype = *reinterpret_cast<const uint64_t*>(src + 0x08u);
        *reinterpret_cast<uint64_t*>(dst + 0x08u)  = stype;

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

        *reinterpret_cast<uint64_t*>(dst + 0x30u) = *reinterpret_cast<const uint64_t*>(src + 0x30u);
        *reinterpret_cast<uint64_t*>(dst + 0x38u) = *reinterpret_cast<const uint64_t*>(src + 0x38u);
        *reinterpret_cast<uint64_t*>(dst + 0x40u) = *reinterpret_cast<const uint64_t*>(src + 0x40u);

        const __m128i z = _mm_setzero_si128();
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x48u), z);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x58u), z);

        *reinterpret_cast<uint64_t*>(dst + 0x68u) = *reinterpret_cast<const uint64_t*>(src + 0x68u);

        *reinterpret_cast<uintptr_t*>(dst + 0x70u) = g_scope_vtbl_b;
        *reinterpret_cast<uint8_t**>(dst + 0x78u)  = dst + 0x88u;
        *reinterpret_cast<uint64_t*>(dst + 0x80u)  = 4ULL; // cap = 4, size = 0

        *reinterpret_cast<uint16_t*>(dst + 0x168u) = *reinterpret_cast<const uint16_t*>(src + 0x168u);
        return dst;
    }
    return g_orig_event_scope_copyctor(dst, src);
}

// SStagingMovement In-Place Reset (0x00F511B1 & 0x00F513A7)
void __fastcall ResetStagingMovementInPlace(uint8_t* dst) noexcept {
    // Fast dirty-check: test +0xF0 sentinel FIRST, then branchless sentinel OR + SSE2 zero-block OR
    // so already-reset idle ships return in read-only MESI-Shared state with minimal branch pressure!
    const __m128i z = _mm_setzero_si128();
    if (*reinterpret_cast<const int32_t*>(dst + 0xF0u) == -1) {
        const uint64_t s_diff =
            static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(dst + 0x00u) + 1) |
            static_cast<uint32_t>(*reinterpret_cast<const uint8_t*>(dst + 0x04u)) |
            static_cast<uint32_t>(*reinterpret_cast<const uint8_t*>(dst + 0x08u)) |
            static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(dst + 0x38u) + 1) |
            static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(dst + 0x68u) + 1) |
            (*reinterpret_cast<const uint64_t*>(dst + 0x78u) ^ 0xFFFFFFFF0000000AULL) |
            static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(dst + 0xA0u) + 1) |
            static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(dst + 0xC8u) + 1) |
            static_cast<uint32_t>(*reinterpret_cast<const uint8_t*>(dst + 0xF8u));
        if (s_diff == 0ULL) {
            __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 0x20u));
            v = _mm_or_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 0x50u)));
            v = _mm_or_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 0x88u)));
            v = _mm_or_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 0xB0u)));
            v = _mm_or_si128(v, _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + 0xD8u)));
            const uint64_t tail_z =
                *reinterpret_cast<const uint64_t*>(dst + 0x30u) |
                *reinterpret_cast<const uint16_t*>(dst + 0x3Cu) |
                *reinterpret_cast<const uint64_t*>(dst + 0x60u) |
                *reinterpret_cast<const uint16_t*>(dst + 0x6Cu) |
                *reinterpret_cast<const uint64_t*>(dst + 0x98u) |
                *reinterpret_cast<const uint16_t*>(dst + 0xA4u) |
                *reinterpret_cast<const uint64_t*>(dst + 0xC0u) |
                *reinterpret_cast<const uint16_t*>(dst + 0xCCu) |
                *reinterpret_cast<const uint64_t*>(dst + 0xE8u) |
                *reinterpret_cast<const uint16_t*>(dst + 0xF4u);
            if (tail_z == 0ULL && _mm_movemask_epi8(_mm_cmpeq_epi8(v, z)) == 0xFFFF) {
                return;
            }
        }
    }

    // Exact bit-for-bit match of SStagingMovement::Ctor(tmp) + Assign(dst, tmp), preserving all vtables!
    *reinterpret_cast<int32_t*>(dst + 0x00u)  = -1;
    *reinterpret_cast<uint8_t*>(dst + 0x04u)  = 0u;
    *reinterpret_cast<uint8_t*>(dst + 0x08u)  = 0u;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x20u), z);
    *reinterpret_cast<uint64_t*>(dst + 0x30u) = 0ULL;
    *reinterpret_cast<int32_t*>(dst + 0x38u)  = -1;
    *reinterpret_cast<uint16_t*>(dst + 0x3Cu) = 0u;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x50u), z);
    *reinterpret_cast<uint64_t*>(dst + 0x60u) = 0ULL;
    *reinterpret_cast<int32_t*>(dst + 0x68u)  = -1;
    *reinterpret_cast<uint16_t*>(dst + 0x6Cu) = 0u;
    *reinterpret_cast<uint64_t*>(dst + 0x78u) = 0xFFFFFFFF0000000AULL;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0x88u), z);
    *reinterpret_cast<uint64_t*>(dst + 0x98u) = 0ULL;
    *reinterpret_cast<int32_t*>(dst + 0xA0u)  = -1;
    *reinterpret_cast<uint16_t*>(dst + 0xA4u) = 0u;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0xB0u), z);
    *reinterpret_cast<uint64_t*>(dst + 0xC0u) = 0ULL;
    *reinterpret_cast<int32_t*>(dst + 0xC8u)  = -1;
    *reinterpret_cast<uint16_t*>(dst + 0xCCu) = 0u;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + 0xD8u), z);
    *reinterpret_cast<uint64_t*>(dst + 0xE8u) = 0ULL;
    *reinterpret_cast<int32_t*>(dst + 0xF0u)  = -1;
    *reinterpret_cast<uint16_t*>(dst + 0xF4u) = 0u;
    *reinterpret_cast<uint8_t*>(dst + 0xF8u)  = 0u;
}

bool InstallApplyMovResetStub(uintptr_t site_addr) {
    // 0x00F511B1..0x00F511DC (43 bytes): dst = rbx + 0x188
    static constexpr uint8_t kExp[13] = {
        0x33u, 0xD2u, 0x41u, 0xB8u, 0x00u, 0x01u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x4Cu, 0x24u, 0x68u
    };
    uint8_t orig[43]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0 || orig[38] != 0xE8u) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x8Bu; *p++ = 0x88u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u;
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&ResetStagingMovementInPlace);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    // Note: pass len=8 (33 D2 + 41 B8 00 01 00 00, <= 24B limit of InstallRawNear5Jump) while jumping to site+43!
    return perf_hook::InstallRawNear5Jump("STELLARIS_ApplyMov_InPlaceReset", site_addr, orig, 8u, stub);
}

bool InstallUpdMovResetStub(uintptr_t site_addr) {
    // 0x00F513A7..0x00F513D3 (44 bytes): rbx = rsi + 0x188; dst = rbx
    static constexpr uint8_t kExp[12] = {
        0x33u, 0xD2u, 0x48u, 0x8Du, 0x4Du, 0x30u, 0x41u, 0xB8u, 0x00u, 0x01u, 0x00u, 0x00u
    };
    uint8_t orig[44]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0 || orig[39] != 0xE8u) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x9Eu; *p++ = 0x88u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xCBu;
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&ResetStagingMovementInPlace);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    // Note: pass len=12 (33 D2 + 48 8D 4D 30 + 41 B8 00 01 00 00, <= 24B limit) while jumping to site+44!
    return perf_hook::InstallRawNear5Jump("STELLARIS_UpdMov_InPlaceReset", site_addr, orig, 12u, stub);
}

alignas(64) std::atomic<uint64_t> g_error_log_dedup_skips{0};
alignas(64) std::atomic<uint32_t> g_err_explicit_reset_gen{1u};

__forceinline uint64_t ErrMix64(uint64_t x) noexcept {
    return stellaris_common::MixHash64(x);
}

__forceinline void BatchIncEngine64(std::atomic<uint64_t>& dst, uint32_t& local) noexcept {
    const uint32_t n = ++local;
    if (n == 1u) {
        dst.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        dst.fetch_add(64u, std::memory_order_relaxed);
        local = 1u;
    }
}

__forceinline uint32_t GetErrorDedupSessionGen() noexcept {
    return g_err_explicit_reset_gen.load(std::memory_order_relaxed) +
           stellaris_sim::GetSessionResetEpoch();
}

// 2-layer ErrorLog dedup: 4 pre-format skip sites (first 4) + variadic LogError (first 8).
constexpr uint32_t kErrL1TlsSlots   = 2048u;
constexpr uint32_t kErrL1TlsMask    = kErrL1TlsSlots - 1u;
constexpr uint32_t kErrL1GlobalSlots = 16384u;
constexpr uint32_t kErrL1GlobalMask  = kErrL1GlobalSlots - 1u;
constexpr uint32_t kErrL2Slots      = 4096u;
constexpr uint32_t kErrL2Mask       = kErrL2Slots - 1u;

alignas(64) std::atomic<uint64_t> g_err_l1_slots[kErrL1GlobalSlots]{};

struct ErrL1Tls {
    uint64_t slots[kErrL1TlsSlots]{};
    uint32_t skip_batch = 0u;
};
thread_local ErrL1Tls t_err_l1_tls;

uint8_t __fastcall ErrorSpamCheckSite(uint64_t site_id, uint64_t k1, uint64_t k2) noexcept {
    if (site_id == 2ULL && k2 >= 0x10000ULL) {
        // Site 2 passes CEventScope* in rsi; extract stable scope-type mask at [rsi + 8].
        uint64_t smask = 0ULL;
        if (perf_hook::SafeReadBytes(static_cast<uintptr_t>(k2) + 8u, &smask, sizeof(smask))) {
            k2 = smask;
        }
    }
    const uint32_t gen = GetErrorDedupSessionGen();
    uint64_t h = (site_id * 0x9E3779B97F4A7C15ULL) ^
                 (k1 * 0xBF58476D1CE4E5B9ULL) ^
                 (k2 * 0x94D049BB133111EBULL) ^
                 (static_cast<uint64_t>(gen) << 40u);
    h = ErrMix64(h);
    uint64_t tag = h & ~0xFULL;
    if (tag == 0ULL) tag = 0x10ULL;

    const uint32_t l1_idx = static_cast<uint32_t>(h >> 16u) & kErrL1TlsMask;
    if (t_err_l1_tls.slots[l1_idx] == tag) {
        BatchIncEngine64(g_error_log_dedup_skips, t_err_l1_tls.skip_batch);
        return 1u;
    }

    const uint32_t l2_idx = static_cast<uint32_t>(h >> 4u) & kErrL1GlobalMask;
    auto& slot = g_err_l1_slots[l2_idx];
    for (uint32_t attempt = 0u; attempt < 4u; ++attempt) {
        uint64_t cur = slot.load(std::memory_order_relaxed);
        if ((cur & ~0xFULL) == tag) {
            const uint32_t cnt = static_cast<uint32_t>(cur & 0xFULL);
            if (cnt >= 4u) {
                t_err_l1_tls.slots[l1_idx] = tag;
                BatchIncEngine64(g_error_log_dedup_skips, t_err_l1_tls.skip_batch);
                return 1u;
            }
            if (slot.compare_exchange_weak(cur, tag | static_cast<uint64_t>(cnt + 1u),
                                           std::memory_order_relaxed, std::memory_order_relaxed)) {
                return 0u;
            }
        } else {
            if (slot.compare_exchange_weak(cur, tag | 1ULL,
                                           std::memory_order_relaxed, std::memory_order_relaxed)) {
                return 0u;
            }
        }
    }
    return 0u;
}

bool InstallErrorLayer1SiteStub(const char* name, uintptr_t site_addr, uintptr_t skip_tgt, uint32_t site_id) {
    // Expected 12B: 48 8D 05 <disp32> 48 89 44 24 30 (lea rax, [rip+disp32]; mov [rsp+0x30], rax)
    uint8_t orig[12]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x8Du || orig[2] != 0x05u ||
        orig[7] != 0x48u || orig[8] != 0x89u || orig[9] != 0x44u ||
        orig[10] != 0x24u || orig[11] != 0x30u) {
        return false;
    }
    int32_t disp32 = 0;
    std::memcpy(&disp32, orig + 3u, 4u);
    const uintptr_t file_str_va = static_cast<uintptr_t>(
        static_cast<int64_t>(site_addr + 7u) + disp32);

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Preserve all volatile GPRs + rbx (used as frame anchor for 16B stack alignment)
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

    // Load (rcx = site_id, rdx = k1, r8 = k2) from non-volatile live regs
    if (site_id == 0u) {
        *p++ = 0x31u; *p++ = 0xC9u;             // xor ecx, ecx
        *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xFAu; // mov rdx, rdi
        *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xF0u; // mov r8d, esi
    } else if (site_id == 1u) {
        *p++ = 0xB9u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; // mov ecx, 1
        *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xFAu; // mov rdx, rdi
        *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xF0u; // mov r8d, esi
    } else if (site_id == 2u) {
        *p++ = 0xB9u; *p++ = 0x02u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; // mov ecx, 2
        *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xFAu; // mov rdx, rdi
        *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xF0u; // mov r8, rsi
    } else {
        *p++ = 0xB9u; *p++ = 0x03u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; // mov ecx, 3
        *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xFAu; // mov rdx, r15
        *p++ = 0x4Du; *p++ = 0x89u; *p++ = 0xF0u; // mov r8, r14
    }

    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&ErrorSpamCheckSite);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax

    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;

    *p++ = 0x84u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x85u, skip_tgt)) return false;

    // Emit error: replay `mov rax, file_str_va; mov [rsp+0x30], rax; jmp site_addr + 12`
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &file_str_va, 8u); p += 8u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x30u;
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump(name, site_addr, orig, sizeof(orig), stub);
}

struct ErrL2Slot {
    std::atomic<uint64_t> key{0ULL};
    std::atomic<uint32_t> count{0u};
    std::atomic<uint32_t> gen{0u};
};
alignas(64) ErrL2Slot g_log_err_slots[kErrL2Slots]{};
void*                 g_orig_log_error = nullptr;

uint8_t __fastcall HelperShouldSkipLogError(const void* loc, const char* fmt) noexcept {
    if (!loc || !fmt) return 0u;
    const auto* file = *reinterpret_cast<const char* const*>(loc);
    const int32_t line = *reinterpret_cast<const int32_t*>(
        reinterpret_cast<const uint8_t*>(loc) + 8u);
    const uint32_t cur_gen = GetErrorDedupSessionGen();

    uint64_t h = (reinterpret_cast<uintptr_t>(file) * 0x9E3779B97F4A7C15ULL) ^
                 (reinterpret_cast<uintptr_t>(fmt)  * 0xBF58476D1CE4E5B9ULL) ^
                 (static_cast<uint64_t>(static_cast<uint32_t>(line)) << 32u) ^
                 static_cast<uint64_t>(cur_gen);
    h = ErrMix64(h);
    // Valid keys are always >= 2 (0 = empty, 1 = claiming sentinel)
    const uint64_t key = (h & ~1ULL) | 2ULL;

    uint32_t idx = static_cast<uint32_t>(h) & kErrL2Mask;
    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        auto& sl = g_log_err_slots[idx];
        uint64_t cur = sl.key.load(std::memory_order_acquire);
        if (cur == key) {
            if (sl.count.fetch_add(1u, std::memory_order_relaxed) >= 8u) {
                BatchIncEngine64(g_error_log_dedup_skips, t_err_l1_tls.skip_batch);
                return 1u;
            }
            return 0u;
        }
        if (cur == 0ULL || (cur != 1ULL && sl.gen.load(std::memory_order_relaxed) != cur_gen)) {
            if (sl.key.compare_exchange_strong(cur, 1ULL,
                                               std::memory_order_acq_rel, std::memory_order_relaxed)) {
                sl.gen.store(cur_gen, std::memory_order_relaxed);
                sl.count.store(1u, std::memory_order_relaxed);
                sl.key.store(key, std::memory_order_release);
                return 0u;
            }
            if (cur == key) {
                if (sl.count.fetch_add(1u, std::memory_order_relaxed) >= 8u) {
                    BatchIncEngine64(g_error_log_dedup_skips, t_err_l1_tls.skip_batch);
                    return 1u;
                }
                return 0u;
            }
        }
        idx = (idx + 1u) & kErrL2Mask;
    }
    return 0u;
}

bool InstallLogErrorVariadicStub(uintptr_t host_base, uint32_t rva, uint8_t near_len) {
    if (!rva || near_len < 5u) return false;
    const uintptr_t target_va = host_base + rva;
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(target_va, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Entry: rsp % 16 == 8. Save 4 register args + align stack for call to HelperShouldSkipLogError(rcx, rdx).
    *p++ = 0x51u;
    *p++ = 0x52u;
    *p++ = 0x41u; *p++ = 0x50u;
    *p++ = 0x41u; *p++ = 0x51u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x28u; // sub rsp, 0x28 (32B shadow + 8B align -> rsp % 16 == 0)
    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&HelperShouldSkipLogError);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &helper_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x28u; // add rsp, 0x28
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    *p++ = 0x84u; *p++ = 0xC0u;
    *p++ = 0x74u; *p++ = 0x01u;
    *p++ = 0xC3u;
    // forward_orig: jmp qword ptr [g_orig_log_error] preserving all reg args & stack varargs untouched!
    const uintptr_t orig_slot_va = reinterpret_cast<uintptr_t>(&g_orig_log_error);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &orig_slot_va, 8u); p += 8u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x00u; // mov rax, qword ptr [rax]
    *p++ = 0xFFu; *p++ = 0xE0u;               // jmp rax

    return HookFn("STELLARIS_LogError_Dedup", host_base, rva, near_len, stub, &g_orig_log_error);
}

// HasFullSensorRange (0x00630590), SystemBlocksSensors (0x00635090), ExpandSensorBFS2 (0x00BE2F00).
using FnHasFullSensor    = uint8_t(__fastcall*)(const void* rules, const void* country);
using FnParForMtPump     = uint64_t(__fastcall*)(void* a1, void* a2, void* a3, void* a4);
using FnAsyncAiDispatch  = uint64_t(__fastcall*)(void* a1, void* a2);
using FnSysBlocksSensors = uint8_t(__fastcall*)(const void* rules, const uint8_t* scope);
using FnGetRuleTrigger   = const uint8_t*(__fastcall*)(const uint8_t* rules_map, uint32_t rule_id);
using FnExpandSensorBfs2 = void(__fastcall*)(const uint8_t* country, uint8_t* state,
                                             const uint8_t* mark_ctx, const uint8_t* block_ctx);

FnHasFullSensor    g_orig_has_full_sensor    = nullptr;
FnParForMtPump     g_orig_parfor_mt_pump     = nullptr;
FnAsyncAiDispatch  g_orig_async_ai_dispatch  = nullptr;
FnSysBlocksSensors g_orig_sys_blocks_sensors = nullptr;
FnGetRuleTrigger   g_fn_sbs_get_rule         = nullptr;
uint32_t           g_sbs_rule_id             = 0u;

uintptr_t g_addr_sbs_resolve_link = 0u;
uintptr_t g_addr_sbs_get_country  = 0u;
uintptr_t g_addr_sbs_scope_copy   = 0u;
uintptr_t g_addr_sbs_scope_change = 0u;
uintptr_t g_addr_sbs_has_flag     = 0u;
uintptr_t g_addr_sbs_has_mod      = 0u;
uintptr_t g_addr_sbs_dyn_flag     = 0u;

struct SensorRuleCacheSlot {
    const void* rules   = nullptr;
    const void* country = nullptr;
    uint32_t    epoch   = 0u;
    uint8_t     val     = 0u;
    uint8_t     pad[3]{};
};
struct SensorRuleTls {
    static constexpr uint32_t kSets = 1024u; // 1024 sets x 2 ways = 2048 TLS slots
    static constexpr uint32_t kMask = kSets - 1u;
    SensorRuleCacheSlot ways[kSets][2]{};
    uint8_t             lru[kSets]{};
};
struct SensorRuleL2Slot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch   = 0u;
    const void*           rules   = nullptr;
    const void*           country = nullptr;
    uint8_t               val     = 0u;
    uint8_t               pad[7]{};
};
struct alignas(64) SensorRuleL2Shard {
    static constexpr uint32_t kSlots = 64u; // 64 shards x 64 slots = 4096 L2 slots
    static constexpr uint32_t kMask  = kSlots - 1u;
    SensorRuleL2Slot slots[kSlots]{};
};
constexpr uint32_t kSensorL2Shards    = 64u;
constexpr uint32_t kSensorL2ShardMask = kSensorL2Shards - 1u;
alignas(64) SensorRuleL2Shard g_sensor_rule_l2[kSensorL2Shards]{};

thread_local SensorRuleTls t_sensor_rule_tls;
thread_local uint32_t      t_parfor_local_depth = 0u;

uint64_t __fastcall DetourParForMtPump(void* a1, void* a2, void* a3, void* a4) {
    const uint32_t main_tid = stellaris_deep::GetMainThreadId();
    const bool is_main = (main_tid == 0u) || (GetCurrentThreadId() == main_tid);
    if (!is_main) {
        return g_orig_parfor_mt_pump(a1, a2, a3, a4);
    }
    if (t_parfor_local_depth == 0u) {
        g_parfor_mt_epoch.fetch_add(1u, std::memory_order_acq_rel);
    }
    ++t_parfor_local_depth;
    g_parfor_mt_active.fetch_add(1, std::memory_order_acq_rel);
    stellaris_deep::EnterMainParForScope();
    const uint64_t r = g_orig_parfor_mt_pump(a1, a2, a3, a4);
    stellaris_deep::LeaveMainParForScope();
    g_parfor_mt_active.fetch_sub(1, std::memory_order_acq_rel);
    if (--t_parfor_local_depth == 0u) {
        stellaris_lategame::NotifyParForBarrierDone();
        stellaris_deep::NotifyParForBarrierDone();
    }
    return r;
}

uint64_t __fastcall DetourAsyncAiDispatch(void* a1, void* a2) {
    const uint32_t main_tid = stellaris_deep::GetMainThreadId();
    const bool is_main = (main_tid != 0u) && (GetCurrentThreadId() == main_tid);
    if (!is_main) {
        return g_orig_async_ai_dispatch(a1, a2);
    }
    if (t_parfor_local_depth == 0u) {
        g_parfor_mt_epoch.fetch_add(1u, std::memory_order_acq_rel);
    }
    ++t_parfor_local_depth;
    g_parfor_mt_active.fetch_add(1, std::memory_order_acq_rel);
    stellaris_deep::EnterMainParForScope();
    const uint64_t r = g_orig_async_ai_dispatch(a1, a2);
    stellaris_deep::LeaveMainParForScope();
    g_parfor_mt_active.fetch_sub(1, std::memory_order_acq_rel);
    if (--t_parfor_local_depth == 0u) {
        stellaris_lategame::NotifyParForBarrierDone();
        stellaris_deep::NotifyParForBarrierDone();
    }
    return r;
}

uint8_t __fastcall DetourHasFullSensorRange(const void* rules, const void* country) {
    if ((g_script_prof_ptr && *g_script_prof_ptr != 0u) ||
        !stellaris_deep::IsInReadOnlyParForContext()) {
        return g_orig_has_full_sensor(rules, country);
    }
    const uint32_t  ep = stellaris_deep::GetDeepEpoch();
    const uintptr_t a  = reinterpret_cast<uintptr_t>(rules);
    const uintptr_t b  = reinterpret_cast<uintptr_t>(country);
    const uint64_t  h  = ErrMix64(((a >> 4u) * 0x9E3779B97F4A7C15ULL) ^
                                  ((b >> 4u) * 0xBF58476D1CE4E5B9ULL));

    // L1: 2048-slot 2-way set-associative TLS cache keyed strictly on (rules, country)
    const uint32_t l1_set = static_cast<uint32_t>(h) & SensorRuleTls::kMask;
    auto* set_ways = t_sensor_rule_tls.ways[l1_set];
    if (set_ways[0].epoch == ep && set_ways[0].rules == rules && set_ways[0].country == country) {
        t_sensor_rule_tls.lru[l1_set] = 1u;
        return set_ways[0].val;
    }
    if (set_ways[1].epoch == ep && set_ways[1].rules == rules && set_ways[1].country == country) {
        t_sensor_rule_tls.lru[l1_set] = 0u;
        return set_ways[1].val;
    }

    // L2: 64-shard global seqlock cache (4096 total slots)
    const uint32_t shard_i = static_cast<uint32_t>(h >> 10u) & kSensorL2ShardMask;
    const uint32_t slot_i  = static_cast<uint32_t>(h >> 16u) & SensorRuleL2Shard::kMask;
    auto& l2 = g_sensor_rule_l2[shard_i].slots[slot_i];
    const uint32_t s1 = l2.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t le = l2.epoch;
        const void*    lr = l2.rules;
        const void*    lc = l2.country;
        const uint8_t  lv = l2.val;
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t s2 = l2.seq.load(std::memory_order_relaxed);
        if (s1 == s2 && le == ep && lr == rules && lc == country) {
            const uint8_t vw = t_sensor_rule_tls.lru[l1_set] & 1u;
            set_ways[vw].rules   = rules;
            set_ways[vw].country = country;
            set_ways[vw].epoch   = ep;
            set_ways[vw].val     = lv;
            t_sensor_rule_tls.lru[l1_set] = vw ^ 1u;
            return lv;
        }
    }

    const uint8_t res = g_orig_has_full_sensor(rules, country);

    const uint8_t vw = t_sensor_rule_tls.lru[l1_set] & 1u;
    set_ways[vw].rules   = rules;
    set_ways[vw].country = country;
    set_ways[vw].epoch   = ep;
    set_ways[vw].val     = res;
    t_sensor_rule_tls.lru[l1_set] = vw ^ 1u;

    uint32_t s = l2.seq.load(std::memory_order_relaxed);
    if ((s & 1u) == 0u &&
        l2.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
        std::atomic_thread_fence(std::memory_order_acq_rel);
        l2.rules   = rules;
        l2.country = country;
        l2.epoch   = ep;
        l2.val     = res;
        l2.seq.store(s + 2u, std::memory_order_release);
    }
    return res;
}

// CGameRules::SystemBlocksSensors (0x00635090)
// 4-Bank SRWLOCK-Protected Atomic 2-Bit Table (16384 systems x 4 banks, ABA-free)
constexpr uint32_t kSbsBanks  = 4u;
constexpr uint32_t kSbsMaxSys = 16384u;
constexpr uint32_t kSbsWords  = kSbsMaxSys / 32u; // 512 uint64_t words per bank
alignas(64) SRWLOCK                g_sbs_bank_lock[kSbsBanks] = {
    SRWLOCK_INIT, SRWLOCK_INIT, SRWLOCK_INIT, SRWLOCK_INIT
};
alignas(64) std::atomic<uint64_t>  g_sbs_bank_state[kSbsBanks]{};
alignas(64) std::atomic<uint64_t>  g_sbs_words[kSbsBanks][kSbsWords]{};
alignas(64) std::atomic<uintptr_t> g_sbs_checked_rules{0u};
alignas(64) std::atomic<uint32_t>  g_sbs_pure_this_state{0u}; // 0=unchecked, 1=pure_this, 2=uses_root

bool DecodeSbsRuleLookup(uintptr_t sbs_va) noexcept {
    uint8_t code[0x140]{};
    if (!perf_hook::SafeReadBytes(sbs_va, code, sizeof(code))) return false;
    size_t pos = 0u;
    while (pos + 14u <= sizeof(code)) {
        auto info = sig_x64::DecodeInsn(code + pos, sizeof(code) - pos);
        if (info.len == 0u) break;
        if (info.len == 4u &&
            code[pos] == 0x49u && code[pos + 1u] == 0x8Du &&
            code[pos + 2u] == 0x4Eu && code[pos + 3u] == 0x30u &&
            code[pos + 4u] == 0xBAu && code[pos + 9u] == 0xE8u) {
            uint32_t rid = 0u;
            int32_t rel = 0;
            std::memcpy(&rid, code + pos + 5u, 4u);
            std::memcpy(&rel, code + pos + 10u, 4u);
            g_sbs_rule_id = rid;
            g_fn_sbs_get_rule = reinterpret_cast<FnGetRuleTrigger>(
                static_cast<uintptr_t>(static_cast<int64_t>(sbs_va + pos + 14u) + rel));
            return true;
        }
        pos += info.len;
    }
    return false;
}

bool CheckSbsLeafCodePureThis(uintptr_t eval_va) noexcept {
    uint8_t code[0x180]{};
    if (!perf_hook::SafeReadBytes(eval_va, code, sizeof(code))) return false;
    size_t pos = 0u;
    while (pos < sizeof(code)) {
        if (code[pos] == 0xCCu) break;
        auto info = sig_x64::DecodeInsn(code + pos, sizeof(code) - pos);
        if (info.len == 0u) return false;
        if (code[pos] == 0xE8u && info.len == 5u) {
            int32_t rel = 0;
            std::memcpy(&rel, code + pos + 1u, 4u);
            const uintptr_t tgt = static_cast<uintptr_t>(
                static_cast<int64_t>(eval_va + pos + 5u) + rel);
            if ((g_addr_sbs_resolve_link && tgt == g_addr_sbs_resolve_link) ||
                (g_addr_sbs_get_country  && tgt == g_addr_sbs_get_country)  ||
                (g_addr_sbs_scope_copy   && tgt == g_addr_sbs_scope_copy)   ||
                (g_addr_sbs_dyn_flag     && tgt == g_addr_sbs_dyn_flag)) {
                return false;
            }
        }
        pos += info.len;
    }
    return true;
}

bool CheckSbsTriggerPureThis(const uint8_t* trig, uint32_t depth, uint32_t& visited) noexcept {
    if (!trig || depth > 5u || ++visited > 64u) return false;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vtbl, v2, v3);
    if (kind == 1u || kind == 2u || kind == 3u) {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > 64) return false;
        if (cnt == 0) return true;
        const auto* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        if (!ch) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!CheckSbsTriggerPureThis(ch[i], depth + 1u, visited)) return false;
        }
        return true;
    }
    if (kind != 0u) return false; // reject CScriptedTrigger or unknown composites
    if (g_addr_sbs_scope_change && v3 == g_addr_sbs_scope_change) return false;
    if (g_addr_sbs_has_mod && v3 == g_addr_sbs_has_mod) return true;
    if (g_addr_sbs_has_flag && v3 == g_addr_sbs_has_flag) {
        // Static flag has *(uint64_t*)(trig + 0x248) == 0 (no dynamic @root interpolation)
        return (*reinterpret_cast<const uint64_t*>(trig + 0x248u) == 0ULL);
    }
    uintptr_t ev = 0u, opt = 0u;
    uint64_t mask = 0ULL;
    if (!stellaris_sim::TryGetLeafTriggerJitInfo(const_cast<uint8_t*>(trig), ev, mask, opt)) {
        return false;
    }
    if ((mask & 0x80ULL) == 0ULL || !ev) return false;
    return CheckSbsLeafCodePureThis(ev);
}

bool IsSbsRulePureThis(const void* rules) noexcept {
    if (!rules || !g_fn_sbs_get_rule) return false;
    const uintptr_t rp = reinterpret_cast<uintptr_t>(rules);
    if (g_sbs_checked_rules.load(std::memory_order_acquire) == rp) {
        const uint32_t st = g_sbs_pure_this_state.load(std::memory_order_relaxed);
        if (st != 0u) return st == 1u;
    }
    const uint8_t* entry = g_fn_sbs_get_rule(static_cast<const uint8_t*>(rules) + 0x30u, g_sbs_rule_id);
    uint32_t visited = 0u;
    const bool pure = entry && CheckSbsTriggerPureThis(entry + 8u, 0u, visited);
    g_sbs_pure_this_state.store(pure ? 1u : 2u, std::memory_order_relaxed);
    g_sbs_checked_rules.store(rp, std::memory_order_release);
    return pure;
}

uint8_t __fastcall DetourSystemBlocksSensors(const void* rules, const uint8_t* scope) {
    if (!rules || !scope ||
        !stellaris_deep::IsInReadOnlyParForContext() ||
        !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_sys_blocks_sensors(rules, scope);
    }
    if (*reinterpret_cast<const uint64_t*>(scope + 0x08u) != 0x80ULL ||
        *reinterpret_cast<const uint64_t*>(scope + 0x14u) != 0ULL ||
        *reinterpret_cast<const uint64_t*>(scope + 0x1Cu) != 0ULL ||
        *reinterpret_cast<const void* const*>(scope + 0x38u) != scope ||
        *reinterpret_cast<const void* const*>(scope + 0x40u) != scope ||
        *reinterpret_cast<const void* const*>(scope + 0x48u) != nullptr) {
        return g_orig_sys_blocks_sensors(rules, scope);
    }
    const bool root_self = (*reinterpret_cast<const void* const*>(scope + 0x30u) == scope);
    if (!root_self && !IsSbsRulePureThis(rules)) {
        return g_orig_sys_blocks_sensors(rules, scope);
    }

    const uint32_t sys_idx = *reinterpret_cast<const uint32_t*>(scope + 0x10u) & 0x00FFFFFFu;
    if (sys_idx >= kSbsMaxSys) {
        return g_orig_sys_blocks_sensors(rules, scope);
    }

    const uint64_t ep       = static_cast<uint64_t>(stellaris_deep::GetDeepEpoch());
    const uint32_t bank     = static_cast<uint32_t>(ep & (kSbsBanks - 1u));
    const uint64_t st_ready = (ep << 1u) | 1ULL;
    const uint32_t wi       = sys_idx >> 5u;
    const uint32_t sh       = (sys_idx & 31u) << 1u;

    bool bank_ready = false;
    AcquireSRWLockShared(&g_sbs_bank_lock[bank]);
    if (g_sbs_bank_state[bank].load(std::memory_order_acquire) == st_ready) {
        const uint64_t bits = (g_sbs_words[bank][wi].load(std::memory_order_relaxed) >> sh) & 3ULL;
        if (bits != 0ULL) {
            ReleaseSRWLockShared(&g_sbs_bank_lock[bank]);
            return (bits == 2ULL) ? 1u : 0u;
        }
        bank_ready = true;
    }
    ReleaseSRWLockShared(&g_sbs_bank_lock[bank]);

    if (!bank_ready) {
        if (TryAcquireSRWLockExclusive(&g_sbs_bank_lock[bank])) {
            if (g_sbs_bank_state[bank].load(std::memory_order_acquire) != st_ready) {
                for (uint32_t w = 0u; w < kSbsWords; ++w) {
                    g_sbs_words[bank][w].store(0ULL, std::memory_order_relaxed);
                }
                g_sbs_bank_state[bank].store(st_ready, std::memory_order_release);
            }
            ReleaseSRWLockExclusive(&g_sbs_bank_lock[bank]);
            bank_ready = true;
        }
    }

    const uint8_t res = g_orig_sys_blocks_sensors(rules, scope);
    if (bank_ready) {
        const uint64_t enc = (res != 0u) ? 2ULL : 1ULL;
        AcquireSRWLockShared(&g_sbs_bank_lock[bank]);
        if (g_sbs_bank_state[bank].load(std::memory_order_acquire) == st_ready) {
            g_sbs_words[bank][wi].fetch_or(enc << sh, std::memory_order_relaxed);
        }
        ReleaseSRWLockShared(&g_sbs_bank_lock[bank]);
    }
    return res;
}

// CSensorData::ExpandSensorBFS2 (0x00BE2F00) — Dial's Bucket Queue O(V + E)
// 100% 0-RVA decoded from 0x0BE2F00's bytes, exact dirty-bit & bypass parity!
FnExpandSensorBfs2    g_orig_sensor_bfs2    = nullptr;
const void* const*    g_bfs2_gamerules_slot = nullptr;
FnSysBlocksSensors    g_fn_bfs2_sbs         = nullptr;
FnBfsBypass1          g_fn_bfs2_b1          = nullptr;
FnBfsBypass2          g_fn_bfs2_b2          = nullptr;
FnBfsBypass3          g_fn_bfs2_b3          = nullptr;
FnBfsBypass4          g_fn_bfs2_b4          = nullptr;
FnBfsBypass5          g_fn_bfs2_b5          = nullptr;
FnBfsBypass6          g_fn_bfs2_b6          = nullptr;
FnBfsBypass7          g_fn_bfs2_b7          = nullptr;
FnBfsBypass8          g_fn_bfs2_b8          = nullptr;

bool DecodeExpandSensorBfs2Targets(uintptr_t fn_addr) noexcept {
    uint8_t code[0x900]{};
    if (!perf_hook::SafeReadBytes(fn_addr, code, sizeof(code))) return false;

    const void* const* rules_slot = nullptr;
    uintptr_t sbs_va = 0u;
    uintptr_t bp_fns[8]{};
    uint32_t  bp_cnt = 0u;
    bool      in_bypass_section = false;

    size_t pos = 0u;
    while (pos < sizeof(code)) {
        if (code[pos] == 0xCCu) break;
        auto info = sig_x64::DecodeInsn(code + pos, sizeof(code) - pos);
        if (info.len == 0u) break;

        // Decode `mov rcx, [rip + disp32]` (48 8B 0D) followed by `call rel32` (E8) -> g_pGameRules + SystemBlocksSensors
        if (!rules_slot && info.len == 7u && pos + 12u <= sizeof(code) &&
            code[pos] == 0x48u && code[pos + 1u] == 0x8Bu && code[pos + 2u] == 0x0Du &&
            code[pos + 7u] == 0xE8u) {
            int32_t disp = 0;
            int32_t rel  = 0;
            std::memcpy(&disp, code + pos + 3u, 4u);
            std::memcpy(&rel,  code + pos + 8u, 4u);
            rules_slot = reinterpret_cast<const void* const*>(
                static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + pos + 7u) + disp));
            sbs_va = static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + pos + 12u) + rel);
        }

        // Bypass predicate chain begins immediately after `cmp byte ptr [rbp + 0x68], 0` (80 7D 68 00)
        if (!in_bypass_section && info.len == 4u &&
            code[pos] == 0x80u && code[pos + 1u] == 0x7Du &&
            code[pos + 2u] == 0x68u && code[pos + 3u] == 0x00u) {
            in_bypass_section = true;
        } else if (in_bypass_section && bp_cnt < 8u && info.len == 5u && code[pos] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, code + pos + 1u, 4u);
            const uintptr_t tgt = static_cast<uintptr_t>(
                static_cast<int64_t>(fn_addr + pos + 5u) + rel);
            // Skip duplicate call to b4 (called twice in the vtable==6 branch)
            if (bp_cnt == 4u && tgt == bp_fns[3]) {
                pos += info.len;
                continue;
            }
            bp_fns[bp_cnt++] = tgt;
        }

        pos += info.len;
    }

    if (!rules_slot || !sbs_va || bp_cnt != 8u) return false;
    g_bfs2_gamerules_slot = rules_slot;
    g_fn_bfs2_sbs = reinterpret_cast<FnSysBlocksSensors>(sbs_va);
    g_fn_bfs2_b1  = reinterpret_cast<FnBfsBypass1>(bp_fns[0]);
    g_fn_bfs2_b2  = reinterpret_cast<FnBfsBypass2>(bp_fns[1]);
    g_fn_bfs2_b3  = reinterpret_cast<FnBfsBypass3>(bp_fns[2]);
    g_fn_bfs2_b4  = reinterpret_cast<FnBfsBypass4>(bp_fns[3]);
    g_fn_bfs2_b5  = reinterpret_cast<FnBfsBypass5>(bp_fns[4]);
    g_fn_bfs2_b6  = reinterpret_cast<FnBfsBypass6>(bp_fns[5]);
    g_fn_bfs2_b7  = reinterpret_cast<FnBfsBypass7>(bp_fns[6]);
    g_fn_bfs2_b8  = reinterpret_cast<FnBfsBypass8>(bp_fns[7]);
    return true;
}

__forceinline bool CheckSystemBlocksAndUpdateDirty(uint8_t* scope,
                                                   uint8_t* sensor_data,
                                                   const uint8_t* sys) noexcept {
    const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(sys + 8u);
    const uint32_t sidx   = sys_id & 0x00FFFFFFu;
    uint8_t* cur_flags    = *reinterpret_cast<uint8_t**>(sensor_data + 0x18u);
    const uint8_t cur_b   = cur_flags[sidx];
    uint8_t dl = 0u;
    if (cur_b & 0x20u) {
        dl = 0x20u;
    } else if (cur_b & 0x10u) {
        dl = 0x10u;
    } else {
        *reinterpret_cast<uint64_t*>(scope + 0x08u) = 0x80ULL;
        *reinterpret_cast<uint32_t*>(scope + 0x10u) = sys_id;
        *reinterpret_cast<uint64_t*>(scope + 0x14u) = 0ULL;
        *reinterpret_cast<uint64_t*>(scope + 0x1Cu) = 0ULL;
        const void* rules = *g_bfs2_gamerules_slot;
        const uint8_t blocked = g_orig_sys_blocks_sensors
                                    ? DetourSystemBlocksSensors(rules, scope)
                                    : g_fn_bfs2_sbs(rules, scope);
        cur_flags = *reinterpret_cast<uint8_t**>(sensor_data + 0x18u);
        if (blocked != 0u) {
            cur_flags[sidx] |= 0x10u;
            dl = 0x10u;
        } else {
            cur_flags[sidx] |= 0x20u;
            dl = 0x20u;
        }
    }
    const uint8_t* prev_flags = *reinterpret_cast<const uint8_t* const*>(sensor_data + 0x30u);
    if ((prev_flags[sidx] & dl) == 0u) {
        *reinterpret_cast<uint8_t*>(sensor_data + 0x40u) |= 2u;
    }
    return (dl & 0x10u) != 0u;
}

void __fastcall DetourExpandSensorBFS2(const uint8_t* country,
                                       uint8_t* state,
                                       const uint8_t* mark_ctx,
                                       const uint8_t* block_ctx) {
    if (!country || !state || !mark_ctx || !block_ctx) {
        g_orig_sensor_bfs2(country, state, mark_ctx, block_ctx);
        return;
    }
    uint8_t* queue = *reinterpret_cast<uint8_t**>(state);
    if (!queue) return;
    const int32_t init_cnt = *reinterpret_cast<const int32_t*>(queue + 0x14u);
    if (init_cnt <= 0) return;

    const uint8_t* gal_pool = g_galactic_db_slot ? *g_galactic_db_slot : nullptr;
    const uint32_t gal_cap  = gal_pool ? *reinterpret_cast<const uint32_t*>(gal_pool + 0x20u) : 0u;
    if (!gal_pool || gal_cap == 0u || gal_cap >= SensorDialTls::kMaxSys ||
        !g_bypass_pool_slot || !g_bfs2_gamerules_slot || !g_fn_bfs2_b8 || !g_fn_bfs2_sbs) {
        g_orig_sensor_bfs2(country, state, mark_ctx, block_ctx);
        return;
    }

    // Check max initial range fits strictly in [0, 63]
    constexpr uint32_t kBfs2MaxRange = 63u;
    const uint8_t* q_entries = *reinterpret_cast<const uint8_t* const*>(queue + 0x08u);
    if (!q_entries) {
        g_orig_sensor_bfs2(country, state, mark_ctx, block_ctx);
        return;
    }
    uint32_t max_r = 0u;
    for (int32_t i = 0; i < init_cnt; ++i) {
        const uint32_t r = *reinterpret_cast<const uint32_t*>(q_entries + static_cast<size_t>(i) * 16u + 8u);
        if (r > kBfs2MaxRange) {
            g_orig_sensor_bfs2(country, state, mark_ctx, block_ctx);
            return;
        }
        if (r > max_r) max_r = r;
    }

    if (!t_sensor_dial) {
        t_sensor_dial = std::make_unique<SensorDialTls>();
    }
    auto& d = *t_sensor_dial;
    if (d.in_use) {
        g_orig_sensor_bfs2(country, state, mark_ctx, block_ctx);
        return;
    }
    DialUseGuard use_guard(d.in_use);

    if (++d.gen == 0u) {
        std::memset(d.best_gen, 0, sizeof(d.best_gen));
        d.gen = 1u;
    }
    const uint32_t cur_gen = d.gen;
    d.dial.Reset(0u);
    d.dial.Push(0u, nullptr); // Pin cur_cost = 0 so initial frontier entries in arbitrary r order all fit

    int32_t* pos_arr = **reinterpret_cast<int32_t***>(state + 8u);

    const uint8_t mark_bit = *reinterpret_cast<const uint8_t*>(mark_ctx + 8u);
    uint8_t** vis_flags_slot = reinterpret_cast<uint8_t**>(
        *reinterpret_cast<uint8_t* const*>(mark_ctx) + 0x18u);
    uint8_t* scope       = *reinterpret_cast<uint8_t* const*>(block_ctx);
    uint8_t* sensor_data = *reinterpret_cast<uint8_t* const*>(block_ctx + 8u);

    auto push_bucket = [&](const uint8_t* sys, uint32_t r) {
        const uint32_t sidx = *reinterpret_cast<const uint32_t*>(sys + 8u) & 0x00FFFFFFu;
        if (sidx >= SensorDialTls::kMaxSys) return;
        if (pos_arr[sidx] == -2) return;
        if (d.best_gen[sidx] == cur_gen && d.best_r[sidx] >= r) return;
        d.best_gen[sidx] = cur_gen;
        d.best_r[sidx]   = r;
        (void)d.dial.Push(max_r - r, sys);
    };

    for (int32_t i = 0; i < init_cnt; ++i) {
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(q_entries + static_cast<size_t>(i) * 16u);
        const uint32_t r   = *reinterpret_cast<const uint32_t*>(q_entries + static_cast<size_t>(i) * 16u + 8u);
        if (sys) push_bucket(sys, r);
    }
    *reinterpret_cast<int32_t*>(queue + 0x14u) = 0;

    uint32_t       cost = 0u;
    const uint8_t* sys  = nullptr;
    while (d.dial.PopMin(cost, sys)) {
        if (!sys) continue;
        const uint32_t r      = max_r - cost;
        const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(sys + 8u);
        const uint32_t sidx   = sys_id & 0x00FFFFFFu;
        if (pos_arr[sidx] == -2) continue;
        if (d.best_gen[sidx] == cur_gen && d.best_r[sidx] != r) continue;

        pos_arr[sidx] = -2;
        (*vis_flags_slot)[sidx] |= mark_bit;

        if (r <= 1u) continue;
        if (CheckSystemBlocksAndUpdateDirty(scope, sensor_data, sys)) continue;

        const uint32_t next_r = r - 1u;

        // 1. Hyperlane neighbors (sys + 0x650, count +0x65C, stride 0x20, target id at +0x08)
        const int32_t hl_cnt = *reinterpret_cast<const int32_t*>(sys + 0x65Cu);
        if (hl_cnt > 0) {
            const uint8_t* hl_arr = *reinterpret_cast<const uint8_t* const*>(sys + 0x650u);
            for (int32_t h = 0; h < hl_cnt; ++h) {
                const uint32_t nb_id = *reinterpret_cast<const uint32_t*>(
                    hl_arr + static_cast<size_t>(h) * 0x20u + 8u);
                const uint8_t* nb = ResolvePoolObj(g_galactic_db_slot, g_invalid_gal_slot, nb_id, 8u);
                if (!nb) continue;
                if (CheckSystemBlocksAndUpdateDirty(scope, sensor_data, nb)) continue;
                push_bucket(nb, next_r);
            }
        }

        // 2. Bypasses (sys + 0x670, count +0x67C, uint32_t bypass handles)
        const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(sys + 0x67Cu);
        if (bp_cnt > 0) {
            const uint32_t* bp_ids = *reinterpret_cast<const uint32_t* const*>(sys + 0x670u);
            for (int32_t bi = 0; bi < bp_cnt; ++bi) {
                const uint8_t* bp = ResolvePoolObj(g_bypass_pool_slot, g_null_bypass_slot, bp_ids[bi], 8u);
                if (!bp) continue;
                const uint8_t* btype = *reinterpret_cast<const uint8_t* const*>(bp + 0x50u);
                if (!btype || *reinterpret_cast<const uint8_t*>(btype + 0x668u) == 0u) continue;

                if (*reinterpret_cast<const uint8_t*>(btype + 0x669u) != 0u) {
                    const uint8_t* c2ee8 = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
                    if (c2ee8 && ((*reinterpret_cast<const uint32_t*>(c2ee8 + 0x80u) >> 21u) & 1u)) {
                        const int32_t seen_cnt = *reinterpret_cast<const int32_t*>(country + 0x38BCu + g_country_hi_delta);
                        if (seen_cnt <= 0) continue;
                        const uint8_t* const* seen_arr = *reinterpret_cast<const uint8_t* const* const*>(
                            country + 0x38B0u + g_country_hi_delta);
                        bool found_bt = false;
                        for (int32_t k = 0; k < seen_cnt; ++k) {
                            if (seen_arr[k] == btype) { found_bt = true; break; }
                        }
                        if (!found_bt) continue;
                    }
                }

                if (*reinterpret_cast<const uint8_t*>(bp + 0x68u) == 0u) continue;
                if (!g_fn_bfs2_b1(btype, country, 0u)) continue;
                if (g_fn_bfs2_b2(bp, country, 0u, 0u)) continue;

                const uint32_t bp_sys_id = *reinterpret_cast<const uint32_t*>(bp + 0x78u);
                const uint8_t* bp_sys = ResolvePoolObj(g_galactic_db_slot, g_invalid_gal_slot, bp_sys_id, 8u);
                if (!bp_sys) continue;
                void* owner = g_fn_bfs2_b3(bp_sys);

                const uint32_t b60 = *reinterpret_cast<const uint32_t*>(bp + 0x60u);
                const uint32_t b64 = *reinterpret_cast<const uint32_t*>(bp + 0x64u);
                uint8_t* owner_obj = g_fn_bfs2_b4(b60, b64);
                if (owner_obj) {
                    const uintptr_t ovt = *reinterpret_cast<const uintptr_t*>(owner_obj);
                    if (ovt && (*reinterpret_cast<const FnBypassV28*>(ovt + 0x28u))(owner_obj) == 6) {
                        uint8_t* owner_obj2 = g_fn_bfs2_b4(b60, b64);
                        owner = g_fn_bfs2_b5(owner_obj2 ? (owner_obj2 - 0x38u) : nullptr);
                    }
                }

                const uint8_t* bt_cur = *reinterpret_cast<const uint8_t* const*>(bp + 0x50u);
                if (!g_fn_bfs2_b6(bt_cur, country, owner, 0u)) continue;
                if (!g_fn_bfs2_b7(bt_cur, country, owner, bp_sys, 0ULL)) continue;
                if (!g_fn_bfs2_b8(bp, country)) continue;

                const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(bp + 0x4Cu);
                if (conn_cnt > 0) {
                    const uint32_t* conn_ids = *reinterpret_cast<const uint32_t* const*>(bp + 0x40u);
                    for (int32_t ci = 0; ci < conn_cnt; ++ci) {
                        const uint8_t* dst_bp = ResolvePoolObj(
                            g_bypass_pool_slot, g_null_bypass_slot, conn_ids[ci], 8u);
                        if (!dst_bp) continue;
                        const uint32_t dst_sys_id = *reinterpret_cast<const uint32_t*>(dst_bp + 0x78u);
                        const uint8_t* dst_sys = ResolvePoolObj(
                            g_galactic_db_slot, g_invalid_gal_slot, dst_sys_id, 8u);
                        if (!dst_sys) continue;
                        if (CheckSystemBlocksAndUpdateDirty(scope, sensor_data, dst_sys)) continue;
                        push_bucket(dst_sys, next_r);
                    }
                }
            }
        }
    }
}

// AddEconScaledMod (0x00463AF0) + SumPlanetPopModifiers (0x00B2477A)
using FnAddEconScaled    = void(__fastcall*)(void* a1, void* a2, uint32_t mod_id, const uint8_t* mod_obj,
                                             int64_t scale, int64_t* out_accum, const uint8_t* tooltip);
using FnRecordEconTip    = void(__fastcall*)(void* a1, void* a2, uint32_t mod_id, const uint8_t* mod_obj,
                                             int64_t scale, int64_t val, const uint8_t* tooltip);

FnAddEconScaled g_orig_add_econ_scaled = nullptr;
FnRecordEconTip g_fn_record_econ_tip   = nullptr;

void __fastcall DetourAddEconScaledMod(void* a1, void* a2, uint32_t mod_id, const uint8_t* mod_obj,
                                       int64_t scale, int64_t* out_accum, const uint8_t* tooltip) {
    if (mod_id == g_add_econ_inv_id) return;
    const int64_t val = GetModValClampedFast(mod_obj, static_cast<int32_t>(mod_id));
    if (val != 0 && scale != 0) {
        *out_accum += stellaris_sim::Mul1e5Exact(val, scale);
    }
    if (tooltip != nullptr && *reinterpret_cast<const uint8_t*>(tooltip + 0x23u) != 0u) {
        g_fn_record_econ_tip(a1, a2, mod_id, mod_obj, scale, val, tooltip);
    }
}

int64_t __fastcall HelperSumPlanetPopMods(const uint8_t* m0, const uint8_t* m1,
                                          const uint8_t* m2, int32_t mod_id) noexcept {
    int64_t sum = 0;
    if (m0) sum += GetModValClampedFast(m0, mod_id);
    if (m1) sum += GetModValClampedFast(m1, mod_id);
    if (m2) sum += GetModValClampedFast(m2, mod_id);
    return sum;
}

bool InstallSumPlanetPopModsStub(uintptr_t site_addr, uintptr_t done_tgt) {
    // 0x00B2477A: 33 C0 8B 4B 1C 4C 8B 1D xx xx xx xx (12 bytes)
    // Live inputs: rbx=m0, [rbp+0x2F0]=m1, r10=m2, r14d=mod_id, r15=out_sum*
    static constexpr uint8_t kExp[8] = {0x33u, 0xC0u, 0x8Bu, 0x4Bu, 0x1Cu, 0x4Cu, 0x8Bu, 0x1Du};
    uint8_t orig[12]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 64u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Note: rsi, r14, r15, rbx, rbp are callee-saved; volatile regs rax/rcx/rdx/r8/r9/r10/r11 are dead at 0xB24810!
    // Check 0xB24810: `test rsi, rsi; je ...; mov r9d, 0x186a0` — ALL volatile regs dead!
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20 (keep 16B align!)
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xCBu; // mov rcx, rbx
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x95u; *p++ = 0xF0u; *p++ = 0x02u; *p++ = 0x00u; *p++ = 0x00u; // mov rdx, [rbp+0x2F0]
    *p++ = 0x4Du; *p++ = 0x8Bu; *p++ = 0xC2u; // mov r8, r10
    *p++ = 0x45u; *p++ = 0x8Bu; *p++ = 0xCEu; // mov r9d, r14d
    const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&HelperSumPlanetPopMods);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u; // add rsp, 0x20
    *p++ = 0x49u; *p++ = 0x01u; *p++ = 0x07u; // add qword ptr [r15], rax
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_SumPlanetPopMods", site_addr, orig, sizeof(orig), stub);
}

// StripCRToCString (0x01D061C0) Zero-Temp-Malloc Fast Path
using FnStripCrToCString = uint8_t*(__fastcall*)(const uint8_t* arr, uint8_t* out_cstr);
using FnCStringAssign    = void(__fastcall*)(uint8_t* cstr, const char* data, size_t len);

FnStripCrToCString g_orig_strip_cr    = nullptr;
FnCStringAssign    g_fn_cstring_assign = nullptr;

__forceinline void ZeroInitCString(uint8_t* out_cstr) noexcept {
    const __m128i z = _mm_setzero_si128();
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_cstr + 0x00u), z);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_cstr + 0x10u), z);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_cstr + 0x20u), z);
    *reinterpret_cast<uint64_t*>(out_cstr + 0x28u) = 0x0FULL;
}

uint8_t* __fastcall DetourStripCrToCString(const uint8_t* arr, uint8_t* out_cstr) {
    const int32_t len = arr ? *reinterpret_cast<const int32_t*>(arr + 0x14u) : 0;
    if (len <= 0) {
        ZeroInitCString(out_cstr);
        return out_cstr;
    }
    const char* data = *reinterpret_cast<const char* const*>(arr + 0x08u);
    if (!data) {
        ZeroInitCString(out_cstr);
        return out_cstr;
    }
    const auto* cr = static_cast<const char*>(std::memchr(data, '\r', static_cast<size_t>(len)));
    if (!cr) {
        // Common case: zero '\r' bytes -> assign directly, zero temporary heap allocation!
        ZeroInitCString(out_cstr);
        g_fn_cstring_assign(out_cstr, data, static_cast<size_t>(len));
        return out_cstr;
    }
    if (len <= 4096) {
        char stack_buf[4096];
        size_t out_len = 0u;
        const char* cur = data;
        const char* end = data + len;
        while (cur < end) {
            const auto* next = static_cast<const char*>(std::memchr(cur, '\r', static_cast<size_t>(end - cur)));
            const char* stop = next ? next : end;
            const size_t chunk = static_cast<size_t>(stop - cur);
            if (chunk > 0u) {
                std::memcpy(stack_buf + out_len, cur, chunk);
                out_len += chunk;
            }
            cur = next ? (next + 1) : end;
        }
        ZeroInitCString(out_cstr);
        if (out_len > 0u) {
            g_fn_cstring_assign(out_cstr, stack_buf, out_len);
        }
        return out_cstr;
    }
    return g_orig_strip_cr(arr, out_cstr);
}

} // namespace

bool FixedVec2DivExactFast(int64_t x, int64_t y, int64_t d, int64_t* out_x, int64_t* out_y) noexcept {
    if (d == 0) return false;
    // Fast range: |x|, |y| <= 45,000,000,000 (so |v * 100000| < 2^52) and |d| < 2^52
    static constexpr int64_t kMaxCoord = 45000000000LL;
    static constexpr int64_t kMaxDenom = (1LL << 52) - 1LL;
    const int64_t abs_d = (d < 0) ? -d : d;
    if (x < -kMaxCoord || x > kMaxCoord || y < -kMaxCoord || y > kMaxCoord ||
        d == INT64_MIN || abs_d > kMaxDenom) {
        return false;
    }
    const double inv_d = 1.0 / static_cast<double>(d);
    *out_x = ExactDiv1e5ViaRecip(x, d, inv_d, abs_d);
    *out_y = ExactDiv1e5ViaRecip(y, d, inv_d, abs_d);
    return true;
}

bool InitEngineAccel(uintptr_t host_base, const EngineAccelConfig& cfg) {
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;
    if (s.rva_mod_def_db_ptr)      g_mod_def_db_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_mod_def_db_ptr);
    if (s.rva_mod_def_db_cnt)      g_mod_def_cnt_slot  = reinterpret_cast<const int32_t*>(host_base + s.rva_mod_def_db_cnt);
    if (s.rva_galactic_obj_db)     g_galactic_db_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_galactic_obj_db);
    if (s.rva_invalid_galactic_obj) g_invalid_gal_slot = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_invalid_galactic_obj);
    if (s.rva_bypass_pool_ptr)     g_bypass_pool_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_bypass_pool_ptr);
    if (s.rva_null_bypass_ptr)     g_null_bypass_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_bypass_ptr);
    if (s.rva_script_profiler_flag) g_script_prof_ptr  = reinterpret_cast<const uint8_t*>(host_base + s.rva_script_profiler_flag);
    if (s.rva_quad_mod_min_ptr)    g_quad_min_ptr      = reinterpret_cast<const int64_t*>(host_base + s.rva_quad_mod_min_ptr);
    if (s.rva_quad_mod_max_ptr)    g_quad_max_ptr      = reinterpret_cast<const int64_t*>(host_base + s.rva_quad_mod_max_ptr);
    if (s.quad_mod_id0)            g_quad_id0          = s.quad_mod_id0;
    if (s.quad_mod_id1)            g_quad_id1          = s.quad_mod_id1;
    if (s.quad_mod_id2)            g_quad_id2          = s.quad_mod_id2;
    if (s.quad_mod_id3)            g_quad_id3          = s.quad_mod_id3;
    if (s.add_econ_invalid_id)     g_add_econ_inv_id   = s.add_econ_invalid_id;
    if (s.rva_cmod_null_source_ptr) g_cmod_null_source = host_base + s.rva_cmod_null_source_ptr;
    if (s.rva_pooled_mod_vtable)   g_pooled_mod_vtable = host_base + s.rva_pooled_mod_vtable;
    if (s.rva_memfile_getsize_fn)  g_memfile_getsize_va = host_base + s.rva_memfile_getsize_fn;
    if (s.rva_event_scope_vtbl_a)  g_scope_vtbl_a      = host_base + s.rva_event_scope_vtbl_a;
    if (s.rva_event_scope_vtbl_b)  g_scope_vtbl_b      = host_base + s.rva_event_scope_vtbl_b;
    if (s.rva_icf_ret_true_fn)     g_addr_icf_ret_true = host_base + s.rva_icf_ret_true_fn;

    bool any_ok = false;

    // FleetCombatCache + ShipUpdate static empty + SObj0xAA POD move-ctor
    if (cfg.fleet_combat_cache_opt && s.rva_sobj_aa_movector) {
        uint32_t cnt = 0u;
        const bool vt_ok = ExtractSObjAaVtables(host_base + s.rva_sobj_aa_movector);
        if (vt_ok) {
            const uint8_t near_mc = static_cast<uint8_t>(sig_x64::AutoComputeNearLen(
                reinterpret_cast<const uint8_t*>(host_base + s.rva_sobj_aa_movector), 24u, 5u));
            void* orig = nullptr;
            if (HookFn("STELLARIS_SObj0xAA_MoveCtor", host_base, s.rva_sobj_aa_movector,
                       near_mc, reinterpret_cast<void*>(&DetourSObjAaMoveCtor), &orig)) {
                g_orig_sobj_movector = reinterpret_cast<FnSObjMoveCtor>(orig);
                ++cnt;
            }
            if (s.rva_ship_upd_miss_site &&
                InstallShipUpdMissStaticEmptyStub(host_base + s.rva_ship_upd_miss_site)) {
                ++cnt;
            }
        }
        if (s.rva_fc_cache_skip_site && s.rva_fc_cache_dtor_tgt && s.rva_fc_cache_next_tgt &&
            InstallFcCacheEmptySkipStub(host_base + s.rva_fc_cache_skip_site,
                                        host_base + s.rva_fc_cache_dtor_tgt,
                                        host_base + s.rva_fc_cache_next_tgt)) {
            ++cnt;
        }
        if (s.rva_fc_cache_preres_site) {
            const uintptr_t pr_addr = host_base + s.rva_fc_cache_preres_site;
            uint8_t cur[2]{};
            if (perf_hook::SafeReadBytes(pr_addr, cur, 2u) && cur[0] == 0x7Eu && cur[1] == 0x0Eu) {
                const uint8_t patch[2] = {0xEBu, 0x0Eu};
                if (eng::patch::InstallCodeBytesPatch("STELLARIS_FcCache_SkipPreRes", pr_addr, cur, patch, 2u)) {
                    ++cnt;
                }
            }
        }
        g_stats.g1_fc_cache_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    if (cfg.check_mod_val_fuse && s.rva_check_mod_val_trig_fn && s.rva_get_mod_holder_fn &&
        g_mod_def_db_slot) {
        g_fn_get_mod_holder = reinterpret_cast<FnGetModHolder>(host_base + s.rva_get_mod_holder_fn);
        void* orig = nullptr;
        if (HookFn("STELLARIS_CheckModValTrigger", host_base, s.rva_check_mod_val_trig_fn,
                   s.near_check_mod_val_trig_fn, reinterpret_cast<void*>(&DetourCheckModValTrigger), &orig)) {
            g_orig_check_mod_val = reinterpret_cast<FnCheckModValTrig>(orig);
            g_stats.g3b_check_mod_val = true;
            any_ok = true;
        }
    }

    if (cfg.scope_switch_err_dedup && s.rva_scope_switch_err_site && s.rva_scope_switch_err_skip) {
        if (InstallScopeSwitchErrDedupStub(host_base + s.rva_scope_switch_err_site,
                                           host_base + s.rva_scope_switch_err_skip)) {
            g_stats.g4_scope_err_dedup = true;
            any_ok = true;
        }
    }

    if (cfg.mod_children_devirt && g_cmod_null_source && g_pooled_mod_vtable) {
        uint32_t cnt = 0u;
        if (s.rva_cmod_children_clear_fn) {
            void* orig = nullptr;
            if (HookFn("STELLARIS_ModChildren_Clear", host_base, s.rva_cmod_children_clear_fn,
                       s.near_cmod_children_clear_fn, reinterpret_cast<void*>(&DetourModChildrenClear), &orig)) {
                g_orig_children_clear = reinterpret_cast<FnModChildrenClear>(orig);
                ++cnt;
                if (s.rva_mod_clear_parfor_fn && s.near_mod_clear_parfor_fn >= 5u) {
                    void* pf_orig = nullptr;
                    if (HookFn("STELLARIS_ModClear_ParForBatch", host_base, s.rva_mod_clear_parfor_fn,
                               s.near_mod_clear_parfor_fn, reinterpret_cast<void*>(&DetourModClearParFor), &pf_orig)) {
                        g_orig_mod_clear_parfor = reinterpret_cast<FnModClearParFor>(pf_orig);
                        ++cnt;
                    }
                }
            }
        }
        if (s.rva_cmod_children_copy_fn && s.rva_cmod_children_reserve_fn) {
            g_fn_children_reserve = reinterpret_cast<FnModChildrenReserve>(host_base + s.rva_cmod_children_reserve_fn);
            void* orig = nullptr;
            if (HookFn("STELLARIS_ModChildren_Copy", host_base, s.rva_cmod_children_copy_fn,
                       s.near_cmod_children_copy_fn, reinterpret_cast<void*>(&DetourModChildrenCopy), &orig)) {
                g_orig_children_copy = reinterpret_cast<FnModChildrenCopy>(orig);
                ++cnt;
            }
        }
        g_stats.g5_mod_children_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // ExpandSensorBFS & ExpandSensorBFS2 Dial's Algorithm
    if (cfg.sensor_bfs_dials) {
        if (s.rva_expand_sensor_bfs_fn && s.rva_sensor_out_insert_fn &&
            s.rva_bfs_bypass_fn1 && s.rva_bfs_bypass_fn2 && s.rva_bfs_bypass_fn3 && s.rva_bfs_bypass_fn4 &&
            s.rva_bfs_bypass_fn5 && s.rva_bfs_bypass_fn6 && s.rva_bfs_bypass_fn7 && s.rva_bfs_bypass_fn8) {
            g_fn_sensor_out_insert = reinterpret_cast<FnSensorOutInsert>(host_base + s.rva_sensor_out_insert_fn);
            g_fn_bfs_b1 = reinterpret_cast<FnBfsBypass1>(host_base + s.rva_bfs_bypass_fn1);
            g_fn_bfs_b2 = reinterpret_cast<FnBfsBypass2>(host_base + s.rva_bfs_bypass_fn2);
            g_fn_bfs_b3 = reinterpret_cast<FnBfsBypass3>(host_base + s.rva_bfs_bypass_fn3);
            g_fn_bfs_b4 = reinterpret_cast<FnBfsBypass4>(host_base + s.rva_bfs_bypass_fn4);
            g_fn_bfs_b5 = reinterpret_cast<FnBfsBypass5>(host_base + s.rva_bfs_bypass_fn5);
            g_fn_bfs_b6 = reinterpret_cast<FnBfsBypass6>(host_base + s.rva_bfs_bypass_fn6);
            g_fn_bfs_b7 = reinterpret_cast<FnBfsBypass7>(host_base + s.rva_bfs_bypass_fn7);
            g_fn_bfs_b8 = reinterpret_cast<FnBfsBypass8>(host_base + s.rva_bfs_bypass_fn8);
            void* orig = nullptr;
            if (HookFn("STELLARIS_ExpandSensorBFS", host_base, s.rva_expand_sensor_bfs_fn,
                       s.near_expand_sensor_bfs_fn, reinterpret_cast<void*>(&DetourExpandSensorBFS), &orig)) {
                g_orig_expand_sensor_bfs = reinterpret_cast<FnExpandSensorBfs>(orig);
                g_stats.g6_sensor_bfs_dials = true;
                any_ok = true;
            }
        }
        if (s.rva_sensor_bfs2_fn && s.near_sensor_bfs2_fn >= 5u &&
            DecodeExpandSensorBfs2Targets(host_base + s.rva_sensor_bfs2_fn)) {
            void* orig = nullptr;
            if (HookFn("STELLARIS_ExpandSensorBFS2", host_base, s.rva_sensor_bfs2_fn,
                       s.near_sensor_bfs2_fn, reinterpret_cast<void*>(&DetourExpandSensorBFS2), &orig)) {
                g_orig_sensor_bfs2 = reinterpret_cast<FnExpandSensorBfs2>(orig);
                g_stats.g6_sensor_bfs_dials = true;
                any_ok = true;
            }
        }
    }

    if (cfg.tech_can_research_opt && s.rva_tech_can_res_full_fn && s.rva_tech_check_pot_fn &&
        s.rva_tech_in_queue_fn && s.rva_tech_already_res_fn && s.rva_tech_has_prereqs_fn &&
        s.rva_tech_has_tier_fn) {
        g_fn_tech_check_pot   = reinterpret_cast<FnTechCheckPot>(host_base + s.rva_tech_check_pot_fn);
        g_fn_tech_in_queue    = reinterpret_cast<FnTechInQueue>(host_base + s.rva_tech_in_queue_fn);
        g_fn_tech_already_res = reinterpret_cast<FnTechAlreadyRes>(host_base + s.rva_tech_already_res_fn);
        g_fn_tech_has_prereqs = reinterpret_cast<FnTechHasPrereqs>(host_base + s.rva_tech_has_prereqs_fn);
        g_fn_tech_has_tier    = reinterpret_cast<FnTechHasTier>(host_base + s.rva_tech_has_tier_fn);
        void* orig = nullptr;
        if (HookFn("STELLARIS_Tech_CanResearch", host_base, s.rva_tech_can_res_full_fn,
                   s.near_tech_can_res_full_fn, reinterpret_cast<void*>(&DetourTechCanResearch), &orig)) {
            g_orig_tech_can_res = reinterpret_cast<FnTechCanRes>(orig);
            g_stats.g7_tech_can_research = true;
            any_ok = true;
        }
    }

    // 8 EconCategory twins (16 AB + 8 C) + sibling 0x04641CE
    if (cfg.econ_twin_simd_patch) {
        uint32_t cnt = 0u;
        for (uint32_t i = 0u; i < s.econ_twin_ab_count; ++i) {
            if (InstallEconTwinAbStub(host_base + s.econ_twin_ab_sites[i])) ++cnt;
        }
        for (uint32_t i = 0u; i < s.econ_twin_c_count; ++i) {
            if (InstallEconTwinCStub(host_base + s.econ_twin_c_sites[i])) ++cnt;
        }
        if (s.rva_econ_trig_sib_site && s.rva_econ_trig_sib_hit && s.rva_econ_trig_sib_miss &&
            InstallEconTrigSiblingStub(host_base + s.rva_econ_trig_sib_site,
                                       host_base + s.rva_econ_trig_sib_hit,
                                       host_base + s.rva_econ_trig_sib_miss)) {
            ++cnt;
        }
        g_stats.g8_econ_twin_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // 6 Zero-Skip Atomic Stubs in ParallelEconResourceReduce
    if (cfg.econ_red_zero_skip) {
        uint32_t cnt = 0u;
        if (s.rva_econ_red_cmpxchg_site &&
            InstallEconRedCmpxchgZeroSkip(host_base + s.rva_econ_red_cmpxchg_site)) {
            ++cnt;
        }
        static constexpr uint8_t kX0[9] = {0x48u, 0x8Bu, 0x0Cu, 0xC2u, 0xF0u, 0x49u, 0x0Fu, 0xC1u, 0x08u};
        static constexpr uint8_t kX1[9] = {0x4Au, 0x8Bu, 0x04u, 0xC1u, 0xF0u, 0x48u, 0x0Fu, 0xC1u, 0x02u};
        static constexpr uint8_t kX2[6] = {0xF0u, 0x4Cu, 0x0Fu, 0xC1u, 0x04u, 0xC8u};
        static constexpr uint8_t kX3[6]     = {0xF0u, 0x48u, 0x0Fu, 0xC1u, 0x1Cu, 0xC8u};
        static constexpr uint8_t kX4_rdi[6] = {0xF0u, 0x48u, 0x0Fu, 0xC1u, 0x3Cu, 0xC8u};
        if (s.rva_econ_red_xadd_0 &&
            InstallEconRedXaddZeroSkip("STELLARIS_EconRed_Xadd0", host_base + s.rva_econ_red_xadd_0,
                                       kX0, 4u, 9u, 0x48u, 0xC9u)) ++cnt; // test rcx, rcx
        if (s.rva_econ_red_xadd_1 &&
            InstallEconRedXaddZeroSkip("STELLARIS_EconRed_Xadd1", host_base + s.rva_econ_red_xadd_1,
                                       kX1, 4u, 9u, 0x48u, 0xC0u)) ++cnt;
        if (s.rva_econ_red_xadd_2 &&
            InstallEconRedXaddZeroSkip("STELLARIS_EconRed_Xadd2", host_base + s.rva_econ_red_xadd_2,
                                       kX2, 0u, 6u, 0x4Du, 0xC0u)) ++cnt; // test r8, r8
        if (s.rva_econ_red_xadd_3 &&
            InstallEconRedXaddZeroSkip("STELLARIS_EconRed_Xadd3", host_base + s.rva_econ_red_xadd_3,
                                       kX3, 0u, 6u, 0x48u, 0xDBu)) ++cnt; // test rbx, rbx
        if (s.rva_econ_red_xadd_4 &&
            (InstallEconRedXaddZeroSkip("STELLARIS_EconRed_Xadd4", host_base + s.rva_econ_red_xadd_4,
                                        kX3, 0u, 6u, 0x48u, 0xDBu) || // test rbx, rbx
             InstallEconRedXaddZeroSkip("STELLARIS_EconRed_Xadd4", host_base + s.rva_econ_red_xadd_4,
                                        kX4_rdi, 0u, 6u, 0x48u, 0xFFu))) ++cnt; // test rdi, rdi
        g_stats.g9_econ_red_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    if (cfg.memfile_write_fast && s.rva_memfile_write_fn && s.rva_bytearr_reserve_fn && g_memfile_getsize_va) {
        g_fn_bytearr_reserve = reinterpret_cast<FnByteArrReserve>(host_base + s.rva_bytearr_reserve_fn);
        void* orig = nullptr;
        if (HookFn("STELLARIS_MemFile_Write", host_base, s.rva_memfile_write_fn,
                   s.near_memfile_write_fn, reinterpret_cast<void*>(&DetourMemFileWrite), &orig)) {
            g_orig_memfile_write = reinterpret_cast<FnMemFileWrite>(orig);
            g_stats.g10_memfile_write = true;
            any_ok = true;
        }
    }

    // FixedVec2::operator/= + CalcQuadModDiff1e5
    if (cfg.fixed_math_fast) {
        uint32_t cnt = 0u;
        if (s.rva_vec2_div_assign_fn) {
            void* orig = nullptr;
            if (HookFn("STELLARIS_Vec2_DivAssign", host_base, s.rva_vec2_div_assign_fn,
                       s.near_vec2_div_assign_fn, reinterpret_cast<void*>(&DetourVec2DivAssign), &orig)) {
                g_orig_vec2_div_assign = reinterpret_cast<FnVec2DivAssign>(orig);
                ++cnt;
            }
        }
        if (s.rva_quad_mod_diff_site && s.rva_quad_mod_diff_done && g_quad_min_ptr && g_quad_max_ptr &&
            InstallCalcQuadModDiffStub(host_base + s.rva_quad_mod_diff_site,
                                       host_base + s.rva_quad_mod_diff_done)) {
            ++cnt;
        }
        g_stats.g11_fixed_math_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    if (cfg.event_scope_isvalid_lut && s.rva_event_scope_isvalid_fn) {
        const uint32_t lut_n = AutoBuildEventScopeIsValidLut(host_base + s.rva_event_scope_isvalid_fn);
        if (lut_n >= 4u) {
            void* orig = nullptr;
            if (HookFn("STELLARIS_EventScope_IsValid", host_base, s.rva_event_scope_isvalid_fn,
                       s.near_event_scope_isvalid_fn, reinterpret_cast<void*>(&DetourEventScopeIsValid), &orig)) {
                g_orig_event_scope_isvalid = reinterpret_cast<FnEventScopeIsValid>(orig);
                g_event_scope_isvalid_detour_va.store(
                    reinterpret_cast<uintptr_t>(&DetourEventScopeIsValid), std::memory_order_release);
                g_stats.a1_isvalid_lut_count = lut_n;
                any_ok = true;
            }
        }
    }

    if (cfg.event_scope_copy_fast && s.rva_event_scope_copyctor_fn && g_scope_vtbl_a && g_scope_vtbl_b) {
        void* orig = nullptr;
        if (HookFn("STELLARIS_EventScope_CopyCtor", host_base, s.rva_event_scope_copyctor_fn,
                   s.near_event_scope_copyctor_fn, reinterpret_cast<void*>(&DetourEventScopeCopyCtor), &orig)) {
            g_orig_event_scope_copyctor = reinterpret_cast<FnEventScopeCopyCtor>(orig);
            g_stats.a2_event_scope_copy = true;
            any_ok = true;
        }
    }

    if (cfg.staging_mov_reset_opt) {
        uint32_t cnt = 0u;
        if (s.rva_apply_mov_reset_site && InstallApplyMovResetStub(host_base + s.rva_apply_mov_reset_site)) ++cnt;
        if (s.rva_upd_mov_reset_site && InstallUpdMovResetStub(host_base + s.rva_upd_mov_reset_site)) ++cnt;
        g_stats.a3_staging_resets = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // HasFullSensorRange + SystemBlocksSensors + ParFor MT Pump
    if (cfg.sensor_rules_tls_cache) {
        if (s.rva_resolve_scope_link_fn)  g_addr_sbs_resolve_link = host_base + s.rva_resolve_scope_link_fn;
        if (s.rva_scope_get_country_fn)   g_addr_sbs_get_country  = host_base + s.rva_scope_get_country_fn;
        if (s.rva_event_scope_copyctor_fn) g_addr_sbs_scope_copy  = host_base + s.rva_event_scope_copyctor_fn;
        if (s.rva_scope_change_eval_fn)   g_addr_sbs_scope_change = host_base + s.rva_scope_change_eval_fn;
        if (s.rva_has_flag_base_eval)     g_addr_sbs_has_flag     = host_base + s.rva_has_flag_base_eval;
        if (s.rva_has_modifier_trig_fn)   g_addr_sbs_has_mod      = host_base + s.rva_has_modifier_trig_fn;
        if (s.rva_resolve_dyn_flag_fn)    g_addr_sbs_dyn_flag     = host_base + s.rva_resolve_dyn_flag_fn;

        uint32_t cnt = 0u;
        if (s.rva_parfor_mt_pump_fn) {
            void* orig = nullptr;
            if (HookFn("STELLARIS_ParFor_MtPump", host_base, s.rva_parfor_mt_pump_fn,
                       s.near_parfor_mt_pump_fn, reinterpret_cast<void*>(&DetourParForMtPump), &orig)) {
                g_orig_parfor_mt_pump = reinterpret_cast<FnParForMtPump>(orig);
                ++cnt;
            }
        }
        if (s.rva_async_ai_dispatch_fn && s.near_async_ai_dispatch_fn >= 5u) {
            if (stellaris_sim::IsParForLauncherHooked(s.rva_async_ai_dispatch_fn)) {
                // Already wrapped by STELLARIS_ParForLauncher, which delegates Enter/LeaveParForMtScope()
                ++cnt;
            } else {
                void* orig = nullptr;
                if (HookFn("STELLARIS_AsyncAiDispatch", host_base, s.rva_async_ai_dispatch_fn,
                           s.near_async_ai_dispatch_fn, reinterpret_cast<void*>(&DetourAsyncAiDispatch), &orig)) {
                    g_orig_async_ai_dispatch = reinterpret_cast<FnAsyncAiDispatch>(orig);
                    ++cnt;
                }
            }
        }
        if (s.rva_has_full_sensor_fn) {
            void* orig = nullptr;
            if (HookFn("STELLARIS_HasFullSensorRange", host_base, s.rva_has_full_sensor_fn,
                       s.near_has_full_sensor_fn, reinterpret_cast<void*>(&DetourHasFullSensorRange), &orig)) {
                g_orig_has_full_sensor = reinterpret_cast<FnHasFullSensor>(orig);
                ++cnt;
            }
        }
        if (s.rva_sys_blocks_sensors_fn && s.near_sys_blocks_sensors_fn >= 5u) {
            DecodeSbsRuleLookup(host_base + s.rva_sys_blocks_sensors_fn);
            void* orig = nullptr;
            if (HookFn("STELLARIS_SystemBlocksSensors", host_base, s.rva_sys_blocks_sensors_fn,
                       s.near_sys_blocks_sensors_fn, reinterpret_cast<void*>(&DetourSystemBlocksSensors), &orig)) {
                g_orig_sys_blocks_sensors = reinterpret_cast<FnSysBlocksSensors>(orig);
                ++cnt;
            }
        }
        g_stats.a4_sensor_parfor_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // AddEconScaledMod + SumPlanetPopModifiers
    if (cfg.econ_scaled_pop_sum) {
        uint32_t cnt = 0u;
        if (s.rva_add_econ_scaled_fn && s.rva_add_econ_tooltip_fn) {
            g_fn_record_econ_tip = reinterpret_cast<FnRecordEconTip>(host_base + s.rva_add_econ_tooltip_fn);
            void* orig = nullptr;
            if (HookFn("STELLARIS_AddEconScaledMod", host_base, s.rva_add_econ_scaled_fn,
                       s.near_add_econ_scaled_fn, reinterpret_cast<void*>(&DetourAddEconScaledMod), &orig)) {
                g_orig_add_econ_scaled = reinterpret_cast<FnAddEconScaled>(orig);
                ++cnt;
            }
        }
        if (s.rva_sum_planet_pop_site && s.rva_sum_planet_pop_done &&
            InstallSumPlanetPopModsStub(host_base + s.rva_sum_planet_pop_site,
                                        host_base + s.rva_sum_planet_pop_done)) {
            ++cnt;
        }
        g_stats.a5_econ_pop_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    if (cfg.strip_cr_fast && s.rva_strip_cr_fn && s.rva_cstring_assign_fn) {
        g_fn_cstring_assign = reinterpret_cast<FnCStringAssign>(host_base + s.rva_cstring_assign_fn);
        void* orig = nullptr;
        if (HookFn("STELLARIS_StripCRToCString", host_base, s.rva_strip_cr_fn,
                   s.near_strip_cr_fn, reinterpret_cast<void*>(&DetourStripCrToCString), &orig)) {
            g_orig_strip_cr = reinterpret_cast<FnStripCrToCString>(orig);
            g_stats.a6_strip_cr_fast = true;
            any_ok = true;
        }
    }

    // 2-Layer ErrorLog Mutex Storm Elimination (4 Layer-1 sites + Layer-2 variadic LogError)
    if (cfg.enable_error_log_dedup) {
        uint32_t l1_cnt = 0u;
        if (s.rva_err_var_not_set_site && s.rva_err_var_skip_tgt &&
            InstallErrorLayer1SiteStub("STELLARIS_ErrDedup_VarNotSet",
                                       host_base + s.rva_err_var_not_set_site,
                                       host_base + s.rva_err_var_skip_tgt, 0u)) {
            ++l1_cnt;
        }
        if (s.rva_err_no_mod_scope_site && s.rva_err_var_skip_tgt &&
            InstallErrorLayer1SiteStub("STELLARIS_ErrDedup_NoModScope",
                                       host_base + s.rva_err_no_mod_scope_site,
                                       host_base + s.rva_err_var_skip_tgt, 1u)) {
            ++l1_cnt;
        }
        if (s.rva_err_trig_var_site && s.rva_err_trig_var_skip_tgt &&
            InstallErrorLayer1SiteStub("STELLARIS_ErrDedup_TrigVar",
                                       host_base + s.rva_err_trig_var_site,
                                       host_base + s.rva_err_trig_var_skip_tgt, 2u)) {
            ++l1_cnt;
        }
        if (s.rva_err_dyn_flag_site && s.rva_err_dyn_flag_skip_tgt &&
            InstallErrorLayer1SiteStub("STELLARIS_ErrDedup_DynFlag",
                                       host_base + s.rva_err_dyn_flag_site,
                                       host_base + s.rva_err_dyn_flag_skip_tgt, 3u)) {
            ++l1_cnt;
        }
        const bool l2_ok = InstallLogErrorVariadicStub(host_base, s.rva_log_error_fn, s.near_log_error_fn);
        g_stats.error_log_layer1_sites = l1_cnt;
        g_stats.error_log_dedup_hooked = (l1_cnt > 0u) || l2_ok;
        if (g_stats.error_log_dedup_hooked) any_ok = true;
    }

    return any_ok;
}

void NotifySessionReset() noexcept {
    g_err_explicit_reset_gen.fetch_add(1u, std::memory_order_release);
    for (uint32_t b = 0u; b < kSbsBanks; ++b) {
        AcquireSRWLockExclusive(&g_sbs_bank_lock[b]);
        g_sbs_bank_state[b].store(0ULL, std::memory_order_release);
        ReleaseSRWLockExclusive(&g_sbs_bank_lock[b]);
    }
    g_sbs_checked_rules.store(0u, std::memory_order_release);
    g_sbs_pure_this_state.store(0u, std::memory_order_release);
}

EngineAccelStats GetEngineAccelStats() noexcept {
    EngineAccelStats st = g_stats;
    st.error_log_dedup_skips = g_error_log_dedup_skips.load(std::memory_order_relaxed);
    return st;
}

uint32_t GetParForMtEpoch() noexcept {
    return g_parfor_mt_epoch.load(std::memory_order_acquire);
}

bool IsParForMtActive() noexcept {
    return g_parfor_mt_active.load(std::memory_order_acquire) > 0;
}

void EnterParForMtScope() noexcept {
    const uint32_t main_tid = stellaris_deep::GetMainThreadId();
    if (main_tid == 0u || GetCurrentThreadId() != main_tid) return;
    if (t_parfor_local_depth == 0u) {
        g_parfor_mt_epoch.fetch_add(1u, std::memory_order_acq_rel);
    }
    ++t_parfor_local_depth;
    g_parfor_mt_active.fetch_add(1, std::memory_order_acq_rel);
}

void LeaveParForMtScope() noexcept {
    const uint32_t main_tid = stellaris_deep::GetMainThreadId();
    if (main_tid == 0u || GetCurrentThreadId() != main_tid) return;
    if (t_parfor_local_depth == 0u) return;
    g_parfor_mt_active.fetch_sub(1, std::memory_order_acq_rel);
    if (--t_parfor_local_depth == 0u) {
        stellaris_lategame::NotifyParForBarrierDone();
        stellaris_deep::NotifyParForBarrierDone();
    }
}

uintptr_t GetEventScopeIsValidDetourAddr() noexcept {
    return g_event_scope_isvalid_detour_va.load(std::memory_order_acquire);
}

} // namespace stellaris_engine

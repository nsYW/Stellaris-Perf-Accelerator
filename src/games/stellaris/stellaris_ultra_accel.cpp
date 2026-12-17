#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "stellaris_ultra_accel.h"
#include "stellaris_2322_worker_accel.h"
#include "stellaris_common.h"
#include "stellaris_deep_accel.h"
#include "stellaris_engine_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_sigs.h"
#include "stellaris_sim_accel.h"

#include "alt_landmark_astar.h"
#include "block_cut_tree.h"
#include "supernode_bitset_conn.h"
#include "flat_dary_heap.h"
#include "gen_hash_set.h"
#include "grid_sdf_cache.h"
#include "hook_util.h"
#include "sig_engine.h"
#include "x64_len_dec.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <vector>

namespace stellaris_ultra {
namespace {

alignas(64) std::atomic<uint32_t> g_local_epoch{1u};
alignas(64) std::atomic<uint32_t> g_hooks_installed{0u};
alignas(64) std::atomic<uint32_t> g_patches_installed{0u};
uint32_t g_country_hi_delta = 0u;

using stellaris_common::ColdStatCounter;
using stellaris_common::BumpStatCold4096;
using stellaris_common::MixHash64;

sig_engine::RuntimePdataIndex g_pdata_idx;

ColdStatCounter g_stat_n4b{};
ColdStatCounter g_stat_n5{};
ColdStatCounter g_stat_n6{};
ColdStatCounter g_stat_n9{};
ColdStatCounter g_stat_n10{};
ColdStatCounter g_stat_n11{};
ColdStatCounter g_stat_n12b{};
ColdStatCounter g_stat_n14{};
ColdStatCounter g_stat_n15{};
ColdStatCounter g_stat_n16{};
ColdStatCounter g_stat_u8{};
ColdStatCounter g_stat_u9{};
ColdStatCounter g_stat_u10{};
ColdStatCounter g_stat_u11{};
ColdStatCounter g_stat_t1{};
ColdStatCounter g_stat_t2{};
ColdStatCounter g_stat_t3{};
ColdStatCounter g_stat_c2{};
ColdStatCounter g_stat_c7{};
ColdStatCounter g_stat_c8{};
ColdStatCounter g_stat_c9{};
alignas(64) std::atomic<uint32_t> g_u11_devirt_sites{0u};
alignas(64) std::atomic<bool>     g_t123_enabled{false};

__forceinline uint64_t GetCacheEpoch() noexcept {
    const uint64_t e1 = static_cast<uint64_t>(g_local_epoch.load(std::memory_order_acquire));
    const uint64_t e2 = static_cast<uint64_t>(stellaris_deep::GetDeepEpoch());
    const uint64_t e3 = static_cast<uint64_t>(stellaris_engine::GetParForMtEpoch());
    const uint64_t ep = ((e1 & 0xFFFFFull) << 44u) | ((e2 & 0x3FFFFFull) << 22u) | (e3 & 0x3FFFFFull);
    return ep ? ep : 1ull;
}

// Read-only phase epoch: omits ParForMtEpoch and preserves warm caches across inner sub-ParFors
// inside read-only AI/Focus windows (invalidated on daily tick, session reset, Focus mutation, and outer barriers).
__forceinline uint64_t GetHostileCacheEpoch() noexcept {
    const uint64_t e1 = static_cast<uint64_t>(g_local_epoch.load(std::memory_order_acquire));
    const uint64_t e2 = static_cast<uint64_t>(stellaris_deep::GetOpinionEpoch());
    const uint64_t ep = (e1 << 32u) | e2;
    return ep ? ep : 1ull;
}

struct PtrPairKey {
    const uint8_t* first  = nullptr;
    const uint8_t* second = nullptr;
    __forceinline bool operator==(const PtrPairKey& o) const noexcept {
        return first == o.first && second == o.second;
    }
};

struct PtrPairHash {
    __forceinline uint32_t operator()(const PtrPairKey& k) const noexcept {
        const uint64_t h = MixHash64(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(k.first))) ^
                           MixHash64(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(k.second)) ^ 0x9E3779B97F4A7C15ULL);
        return static_cast<uint32_t>(h ^ (h >> 32u));
    }
};

bool DecodeRel32Target(uintptr_t instr_addr, size_t instr_len, size_t disp_off, uintptr_t* out_target) noexcept {
    if (!instr_addr || !out_target || disp_off + 4u > instr_len) return false;
    int32_t disp = 0;
    if (!eng::patch::SafeReadBytes(instr_addr + disp_off, &disp, sizeof(disp))) return false;
    *out_target = static_cast<uintptr_t>(static_cast<intptr_t>(instr_addr + instr_len) + static_cast<intptr_t>(disp));
    return true;
}

bool DecodeCallE8Target(uintptr_t call_addr, uintptr_t* out_target) noexcept {
    uint8_t op = 0;
    if (!eng::patch::SafeReadBytes(call_addr, &op, 1u) || op != 0xE8u) return false;
    return DecodeRel32Target(call_addr, 5u, 1u, out_target);
}

uintptr_t FindPatternInSpan(uintptr_t start,
                            size_t max_len,
                            const uint8_t* pat,
                            const uint8_t* mask,
                            size_t pat_len) noexcept {
    if (!start || !pat || !mask || pat_len == 0u || max_len < pat_len) return 0u;
    constexpr size_t kChunk = 4096u;
    if (max_len > kChunk) max_len = kChunk;
    uint8_t buf[kChunk];
    if (!eng::patch::SafeReadBytes(start, buf, max_len)) return 0u;
    const size_t limit = max_len - pat_len;
    for (size_t i = 0u; i <= limit; ++i) {
        bool ok = true;
        for (size_t j = 0u; j < pat_len; ++j) {
            if (mask[j] && buf[i + j] != pat[j]) {
                ok = false;
                break;
            }
        }
        if (ok) return start + i;
    }
    return 0u;
}

bool EmitRel32Jmp(uint8_t*& p, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, target)) return false;
    p += 5u;
    return true;
}

bool EmitRel32Call(uint8_t*& p, uintptr_t target) noexcept {
    const intptr_t disp = static_cast<intptr_t>(target) -
                          static_cast<intptr_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (disp < INT32_MIN || disp > INT32_MAX) return false;
    *p++ = 0xE8u;
    const int32_t d = static_cast<int32_t>(disp);
    std::memcpy(p, &d, 4u);
    p += 4u;
    return true;
}

bool EmitRipMemOp(uint8_t*& p, const uint8_t* prefix, size_t prefix_len, uintptr_t target_addr, size_t trailing_imm_bytes = 0u) noexcept {
    const uintptr_t next_rip = reinterpret_cast<uintptr_t>(p) + prefix_len + 4u + trailing_imm_bytes;
    const intptr_t disp = static_cast<intptr_t>(target_addr) - static_cast<intptr_t>(next_rip);
    if (disp < INT32_MIN || disp > INT32_MAX) return false;
    std::memcpy(p, prefix, prefix_len);
    p += prefix_len;
    const int32_t d = static_cast<int32_t>(disp);
    std::memcpy(p, &d, 4u);
    p += 4u;
    return true;
}

bool HookFn(const char* name,
            uintptr_t host_base,
            uint32_t rva,
            uint8_t near_len,
            void* detour,
            void** orig_out) noexcept {
    if (!rva || near_len < 5u) return false;
    const uintptr_t addr = host_base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
    if (!eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, orig_out)) {
        return false;
    }
    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

bool HookLeafFn(const char* name,
                uintptr_t host_base,
                uint32_t rva,
                uint8_t near_len,
                void* detour,
                void** orig_out) noexcept {
    if (!rva || near_len < 5u || near_len > 24u) return false;
    if (!perf_hook::InstallNear5LeafDetour(name, host_base + rva, near_len, detour, orig_out)) {
        return false;
    }
    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

__forceinline const uint8_t* LookupPoolObject(uintptr_t pool_slot,
                                              uintptr_t null_slot,
                                              uint32_t handle,
                                              size_t id_offset) noexcept {
    return stellaris_common::ResolvePoolObj(pool_slot, handle, static_cast<uint32_t>(id_offset), null_slot);
}

__forceinline const uint8_t* ResolvePoolHitOnly(const uint8_t* pool,
                                                uint32_t handle,
                                                size_t id_offset) noexcept {
    return stellaris_common::ResolvePoolHitOnly(reinterpret_cast<uintptr_t>(&pool), handle, static_cast<uint32_t>(id_offset));
}

__forceinline bool VCallIsValidAt(const uint8_t* subobj) noexcept {
    using FnIsValid = uint8_t(__fastcall*)(const void*);
    const auto* vtbl = *reinterpret_cast<void* const* const*>(subobj);
    return reinterpret_cast<FnIsValid>(vtbl[1])(subobj) != 0u;
}

// COpinionModifier::EvaluateValue (rva_opmod_eval_val_fn)
using FnOpModEvalVal = int64_t*(__fastcall*)(const uint8_t* opmod, int64_t* out_val, void* scope);
using FnCValueEval   = int64_t*(__fastcall*)(const uint8_t* cval, int64_t* out_val, void* scope);

FnOpModEvalVal g_orig_opmod_eval_val = nullptr;
FnCValueEval   g_fn_opmod_cval_eval  = nullptr;

int64_t* __fastcall DetourOpModEvalVal(const uint8_t* opmod, int64_t* out_val, void* scope) noexcept {
    if (opmod && out_val && stellaris_sim::IsScriptProfilerOffExport()) {
        // Dynamic modifier array count at opmod + 0x80 + 0x2C = opmod + 0xAC;
        // base fixed-point constant value at opmod + 0x80 + 0x10 = opmod + 0x90.
        if (*reinterpret_cast<const int32_t*>(opmod + 0xACu) == 0) {
            thread_local uint32_t t_n4b_acc = 0u;
            BumpStatCold4096(g_stat_n4b, t_n4b_acc);
            *out_val = *reinterpret_cast<const int64_t*>(opmod + 0x90u);
            return out_val;
        }
        if (g_fn_opmod_cval_eval) {
            return g_fn_opmod_cval_eval(opmod + 0x80u, out_val, scope);
        }
    }
    return g_orig_opmod_eval_val(opmod, out_val, scope);
}

void InstallN4b(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_opmod_eval_val_fn || sigs.near_opmod_eval_val_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_opmod_eval_val_fn;
    // Scan for: 48 8D 8E 80 00 00 00 4D 8B C7 48 8B D7 E8 (lea rcx,[rsi+0x80]; mov r8,r15; mov rdx,rdi; call CValue::Eval)
    static constexpr uint8_t kPat[]  = {
        0x48u, 0x8Du, 0x8Eu, 0x80u, 0x00u, 0x00u, 0x00u,
        0x4Du, 0x8Bu, 0xC7u,
        0x48u, 0x8Bu, 0xD7u,
        0xE8u
    };
    static constexpr uint8_t kMask[] = { 1,1,1,1,1,1,1, 1,1,1, 1,1,1, 1 };
    const uintptr_t hit = FindPatternInSpan(fn_addr, 0x220u, kPat, kMask, sizeof(kPat));
    if (!hit) return;

    uintptr_t cval_eval_va = 0u;
    if (!DecodeCallE8Target(hit + 13u, &cval_eval_va)) return;

    // Verify dynamic modifier count offset (+0x2C: `48 63 41 2C` movsxd rax, [rcx+0x2C]) inside CValue::Eval
    static constexpr uint8_t kCvalCheckPat[]  = { 0x48u, 0x63u, 0x41u, 0x2Cu };
    static constexpr uint8_t kCvalCheckMask[] = { 1u, 1u, 1u, 1u };
    if (!FindPatternInSpan(cval_eval_va, 0x60u, kCvalCheckPat, kCvalCheckMask, sizeof(kCvalCheckPat))) {
        return;
    }

    g_fn_opmod_cval_eval = reinterpret_cast<FnCValueEval>(cval_eval_va);
    HookFn("N4b.OpModEvalVal",
           host_base,
           sigs.rva_opmod_eval_val_fn,
           sigs.near_opmod_eval_val_fn,
           reinterpret_cast<void*>(&DetourOpModEvalVal),
           reinterpret_cast<void**>(&g_orig_opmod_eval_val));
}

// CFleetOrder::DailyProgress (rva_fleet_order_prog_fn)
using FnFleetOrderProg   = void(__fastcall*)(uint8_t* order, uint8_t* fleet);
using FnCountryModUpdate = void(__fastcall*)(uint8_t* country_mod_holder);

FnFleetOrderProg   g_orig_fleet_order_prog     = nullptr;
FnCountryModUpdate g_fn_n5_country_mod_update  = nullptr;
uintptr_t          g_n5_country_pool_slot      = 0u;
uintptr_t          g_n5_null_country_slot      = 0u;
uintptr_t          g_n5_ship_pool_slot         = 0u;
uintptr_t          g_n5_null_ship_slot         = 0u;
uintptr_t          g_n5_mod_def_db_slot        = 0u;
uintptr_t          g_n5_target_mod_tbl_slot    = 0u;

__forceinline int64_t LookupModClamped(const uint8_t* cmod,
                                       int32_t mod_id,
                                       const uint8_t* mod_def_db) noexcept {
    int64_t val = 0;
    if (cmod) {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(cmod + 0x1Cu);
        if (cnt > 0) {
            const int32_t* keys = *reinterpret_cast<const int32_t* const*>(cmod + 0x10u);
            const int32_t idx = stellaris_sim::FindInt32KeySimd(keys, cnt, mod_id);
            if (idx >= 0) {
                const uint8_t* vals16 = *reinterpret_cast<const uint8_t* const*>(cmod + 0x38u);
                val = *reinterpret_cast<const int64_t*>(vals16 + static_cast<size_t>(idx) * 16u);
            }
        }
    }
    if (mod_def_db && mod_id >= 0) {
        // Each modifier definition record has stride 0xB0, flags uint32 at +0xA8.
        // Bit 5 (0x20): clamp to [0, 100000].
        const uint8_t* def_rec = mod_def_db + static_cast<size_t>(mod_id) * 0xB0u;
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(def_rec + 0xA8u);
        if (flags & 0x20u) {
            if (val < 0) val = 0;
            if (val > 100000) val = 100000;
        }
    }
    return val;
}

__forceinline void MarkModFlagBit29(uint8_t* mod_def_db, int32_t mod_id) noexcept {
    if (!mod_def_db || mod_id < 0) return;
    auto* flags_ptr = reinterpret_cast<uint32_t*>(mod_def_db + static_cast<size_t>(mod_id) * 0xB0u + 0xA8u);
    if ((*flags_ptr & 0x20000000u) == 0u) {
        *flags_ptr |= 0x20000000u;
    }
}

void __fastcall DetourFleetOrderProg(uint8_t* order, uint8_t* fleet) noexcept {
    if (!order || !fleet || *reinterpret_cast<const uint8_t*>(order + 0x5D0u) == 0u) {
        g_orig_fleet_order_prog(order, fleet);
        return;
    }

    const uint32_t country_handle = *reinterpret_cast<const uint32_t*>(fleet + 0x448u);
    uint8_t* country = const_cast<uint8_t*>(
        LookupPoolObject(g_n5_country_pool_slot, g_n5_null_country_slot, country_handle, 0x20u));
    if (!country) {
        g_orig_fleet_order_prog(order, fleet);
        return;
    }

    g_fn_n5_country_mod_update(country + 0x35E0u + g_country_hi_delta);
    const uint8_t* country_mod = country + 0x3630u + g_country_hi_delta;
    uint8_t* mod_def_db = g_n5_mod_def_db_slot
        ? *reinterpret_cast<uint8_t**>(g_n5_mod_def_db_slot)
        : nullptr;

    // Resolve target modifier ID matching 0x00EA3050 exactly
    bool has_target = false;
    int32_t target_id = 0x25F;
    const uint8_t* target_obj = *reinterpret_cast<const uint8_t* const*>(order + 0x30u);
    if (target_obj) {
        has_target = true;
        if (VCallIsValidAt(target_obj)) {
            const uint8_t* tbl = g_n5_target_mod_tbl_slot
                ? *reinterpret_cast<const uint8_t* const*>(g_n5_target_mod_tbl_slot)
                : nullptr;
            if (tbl) {
                const int32_t idx = *reinterpret_cast<const int32_t*>(target_obj + 8u);
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tbl + 0xA4u);
                if (idx >= 0 && idx < cnt) {
                    const int32_t* arr = *reinterpret_cast<const int32_t* const*>(tbl + 0x98u);
                    if (arr) target_id = arr[idx];
                }
            }
        }
    }

    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
    int64_t m_11c = 0;
    int64_t m_11d = 0;
    if (ship_cnt != 0) {
        const uint32_t* ship_handles = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320u);
        const uint8_t* lead_ship = LookupPoolObject(g_n5_ship_pool_slot, g_n5_null_ship_slot, ship_handles[0], 0x18u);
        if (!lead_ship) {
            g_orig_fleet_order_prog(order, fleet);
            return;
        }
        using FnGetShipMod = const uint8_t*(__fastcall*)(const void*);
        const uint8_t* sub40 = lead_ship + 0x40u;
        const auto* vtbl = *reinterpret_cast<void* const* const*>(sub40);
        const uint8_t* ship_mod = reinterpret_cast<FnGetShipMod>(vtbl[0x90u / 8u])(sub40);
        // 0x00E34020 replaces (not adds) 0x11C and 0x11D from lead ship's modifier
        m_11c = LookupModClamped(ship_mod, 0x11C, mod_def_db);
        m_11d = LookupModClamped(ship_mod, 0x11D, mod_def_db);
        MarkModFlagBit29(mod_def_db, 0x11C);
        MarkModFlagBit29(mod_def_db, 0x11D);
    } else {
        m_11c = LookupModClamped(country_mod, 0x11C, mod_def_db);
        m_11d = LookupModClamped(country_mod, 0x11D, mod_def_db);
    }

    int64_t m_target = 0;
    if (has_target) {
        if (ship_cnt != 0 && target_id == 0x11C) {
            m_target = m_11c;
        } else if (ship_cnt != 0 && target_id == 0x11D) {
            m_target = m_11d;
        } else {
            m_target = LookupModClamped(country_mod, target_id, mod_def_db);
        }
    }

    const int64_t delta = CalcFleetOrderProgressExactForTest(m_target, m_11c, m_11d);
    *reinterpret_cast<int64_t*>(order + 0x88u) += delta;

    thread_local uint32_t t_n5_acc = 0u;
    BumpStatCold4096(g_stat_n5, t_n5_acc);
}

void InstallN5(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_fleet_order_prog_fn || sigs.near_fleet_order_prog_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_fleet_order_prog_fn;
    // Locate call to build_order_mod (after cmp byte ptr [rcx+0x5D0], 0) and calc_order_prog
    static constexpr uint8_t kFlagPat[]  = { 0x80u, 0xB9u, 0xD0u, 0x05u, 0x00u, 0x00u, 0x00u };
    static constexpr uint8_t kFlagMask[] = { 1u, 1u, 1u, 1u, 1u, 1u, 1u };
    const uintptr_t flag_hit = FindPatternInSpan(fn_addr, 0x40u, kFlagPat, kFlagMask, sizeof(kFlagPat));
    if (!flag_hit) return;

    // Collect first two E8 calls after flag_hit: [0]=build_order_mod, [1]=calc_order_prog
    uint8_t body[0x80];
    if (!eng::patch::SafeReadBytes(flag_hit, body, sizeof(body))) return;
    uintptr_t build_fn = 0u;
    uintptr_t calc_fn  = 0u;
    for (size_t i = 7u; i + 5u <= sizeof(body); ++i) {
        if (body[i] == 0xE8u) {
            uintptr_t tgt = 0u;
            if (DecodeCallE8Target(flag_hit + i, &tgt)) {
                if (!build_fn) {
                    build_fn = tgt;
                } else {
                    calc_fn = tgt;
                    break;
                }
            }
            i += 4u;
        }
    }
    if (!build_fn || !calc_fn) return;

    // Decode CountryPool, NullCountry, CountryModUpdate, ShipPool, NullShip, ModDefDb from build_fn
    // CountryPool: 4C 8B 05 ?? ?? ?? ?? 4D 85 C0 (mov r8, [rip+disp]; test r8, r8)
    {
        static constexpr uint8_t p[] = { 0x4Cu, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x4Du, 0x85u, 0xC0u };
        static constexpr uint8_t m[] = { 1, 1, 1, 0, 0, 0, 0, 1, 1, 1 };
        const uintptr_t h = FindPatternInSpan(build_fn, 0x160u, p, m, sizeof(p));
        if (!h || !DecodeRel32Target(h, 7u, 3u, &g_n5_country_pool_slot)) return;
    }
    // NullCountry + CountryModUpdate: 48 8B 3D ?? ?? ?? ?? 48 8D 8F <0x35E0+delta> E8 ?? ?? ?? ??
    {
        uint8_t p[] = {
            0x48u, 0x8Bu, 0x3Du, 0, 0, 0, 0,
            0x48u, 0x8Du, 0x8Fu, 0xE0u, 0x35u, 0x00u, 0x00u,
            0xE8u
        };
        const uint32_t off_cmod_upd = 0x35E0u + g_country_hi_delta;
        std::memcpy(p + 10u, &off_cmod_upd, 4u);
        static constexpr uint8_t m[] = { 1,1,1,0,0,0,0, 1,1,1,1,1,1,1, 1 };
        const uintptr_t h = FindPatternInSpan(build_fn, 0x180u, p, m, sizeof(p));
        if (!h) return;
        if (!DecodeRel32Target(h, 7u, 3u, &g_n5_null_country_slot)) return;
        uintptr_t upd_va = 0u;
        if (!DecodeCallE8Target(h + 14u, &upd_va)) return;
        g_fn_n5_country_mod_update = reinterpret_cast<FnCountryModUpdate>(upd_va);
    }
    // ShipPool: 48 8B 15 ?? ?? ?? ?? 48 85 D2 (after cmp dword ptr [rbp+0x32C], 0)
    {
        static constexpr uint8_t p[] = { 0x83u, 0xBDu, 0x2Cu, 0x03u, 0x00u, 0x00u, 0x00u };
        static constexpr uint8_t m[] = { 1,1,1,1,1,1,1 };
        const uintptr_t h_cmp = FindPatternInSpan(build_fn, 0x200u, p, m, sizeof(p));
        if (!h_cmp) return;
        static constexpr uint8_t p2[] = { 0x48u, 0x8Bu, 0x15u, 0, 0, 0, 0, 0x48u, 0x85u, 0xD2u };
        static constexpr uint8_t m2[] = { 1,1,1,0,0,0,0, 1,1,1 };
        const uintptr_t h_sp = FindPatternInSpan(h_cmp, 0x40u, p2, m2, sizeof(p2));
        if (!h_sp || !DecodeRel32Target(h_sp, 7u, 3u, &g_n5_ship_pool_slot)) return;

        // NullShip: 48 8B 0D ?? ?? ?? ?? 48 83 C1 40
        static constexpr uint8_t p3[] = { 0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x48u, 0x83u, 0xC1u, 0x40u };
        static constexpr uint8_t m3[] = { 1,1,1,0,0,0,0, 1,1,1,1 };
        const uintptr_t h_ns = FindPatternInSpan(h_sp, 0x80u, p3, m3, sizeof(p3));
        if (!h_ns || !DecodeRel32Target(h_ns, 7u, 3u, &g_n5_null_ship_slot)) return;

        // ModDefDb: `48 8B 05 <disp32> 8B 88 E8 C3 00 00` (0x11C * 0xB0 + 0xA8 == 0xC3E8)
        static constexpr uint8_t p4[] = {
            0x48u, 0x8Bu, 0x05u, 0, 0, 0, 0,
            0x8Bu, 0x88u, 0xE8u, 0xC3u, 0x00u, 0x00u
        };
        static constexpr uint8_t m4[] = { 1,1,1,0,0,0,0, 1,1,1,1,1,1 };
        const uintptr_t h_db = FindPatternInSpan(h_ns, 0x100u, p4, m4, sizeof(p4));
        if (!h_db || !DecodeRel32Target(h_db, 7u, 3u, &g_n5_mod_def_db_slot)) return;
    }

    // Decode target_mod_tbl_slot from calc_fn: `48 8B 2D <disp32> FF 50 08` (mov rbp, [rip+disp]; call [rax+8])
    {
        static constexpr uint8_t p[] = {
            0x48u, 0x8Bu, 0x2Du, 0, 0, 0, 0,
            0xFFu, 0x50u, 0x08u
        };
        static constexpr uint8_t m[] = { 1, 1, 1, 0, 0, 0, 0, 1, 1, 1 };
        const uintptr_t h = FindPatternInSpan(calc_fn, 0x80u, p, m, sizeof(p));
        if (!h || !DecodeRel32Target(h, 7u, 3u, &g_n5_target_mod_tbl_slot)) return;
    }

    HookFn("N5.FleetOrderProg",
           host_base,
           sigs.rva_fleet_order_prog_fn,
           sigs.near_fleet_order_prog_fn,
           reinterpret_cast<void*>(&DetourFleetOrderProg),
           reinterpret_cast<void**>(&g_orig_fleet_order_prog));
}

// CPooledModifier::Clone: pops from active free-list and skips ModChildrenCopy when 0 children.
using FnPooledModClone   = uint8_t*(__fastcall*)(const uint8_t* src, uint8_t* pool);
using FnCModCopyScaledN6 = void(__fastcall*)(uint8_t* dst, const uint8_t* src, int64_t scale);
using FnCModChCopyN6     = void(__fastcall*)(uint8_t* dst, const uint8_t* src, uint8_t* pool);

FnPooledModClone   g_orig_pooled_mod_clone = nullptr;
FnCModCopyScaledN6 g_fn_n6_copy_scaled     = nullptr;
FnCModChCopyN6     g_fn_n6_children_copy   = nullptr;

uint8_t* __fastcall DetourPooledModClone(const uint8_t* src, uint8_t* pool) noexcept {
    if (!src || !pool || !g_fn_n6_copy_scaled) {
        return g_orig_pooled_mod_clone(src, pool);
    }

    // Fast free-list pop matching vanilla 0x002D7B0F..0x002D7B6B
    uint8_t* obj = *reinterpret_cast<uint8_t**>(pool);
    if (obj) {
        uint8_t* next = *reinterpret_cast<uint8_t**>(obj + 0xC0u);
        *reinterpret_cast<uint8_t**>(pool) = next;
        if (!next) {
            *reinterpret_cast<uint8_t**>(pool + 8u) = nullptr;
        }
    } else {
        uint8_t* parent_pool = *reinterpret_cast<uint8_t**>(pool + 0x10u);
        if (!parent_pool) {
            return g_orig_pooled_mod_clone(src, pool);
        }
        obj = *reinterpret_cast<uint8_t**>(parent_pool);
        if (!obj) {
            return g_orig_pooled_mod_clone(src, pool);
        }
        uint8_t* next = *reinterpret_cast<uint8_t**>(obj + 0xC0u);
        *reinterpret_cast<uint8_t**>(parent_pool) = next;
        if (!next) {
            *reinterpret_cast<uint8_t**>(parent_pool + 8u) = nullptr;
        }
    }

    *reinterpret_cast<int32_t*>(obj + 0xB8u)  = 1;
    *reinterpret_cast<uint64_t*>(obj + 0xC0u) = 0u;

    g_fn_n6_copy_scaled(obj, src, 100000);
    if (*reinterpret_cast<const int32_t*>(src + 0x9Cu) > 0 && g_fn_n6_children_copy) {
        g_fn_n6_children_copy(obj + 0x88u, src + 0x88u, pool);
    }

    thread_local uint32_t t_n6_acc = 0u;
    BumpStatCold4096(g_stat_n6, t_n6_acc);
    return obj;
}

void InstallN6(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_pooled_mod_clone_fn || sigs.near_pooled_mod_clone_fn < 5u) return;
    if (!sigs.rva_cmod_copy_scaled_fn || !sigs.rva_cmod_children_copy_fn) return;

    g_fn_n6_copy_scaled   = reinterpret_cast<FnCModCopyScaledN6>(host_base + sigs.rva_cmod_copy_scaled_fn);
    g_fn_n6_children_copy = reinterpret_cast<FnCModChCopyN6>(host_base + sigs.rva_cmod_children_copy_fn);

    HookFn("N6.PooledModClone",
           host_base,
           sigs.rva_pooled_mod_clone_fn,
           sigs.near_pooled_mod_clone_fn,
           reinterpret_cast<void*>(&DetourPooledModClone),
           reinterpret_cast<void**>(&g_orig_pooled_mod_clone));
}

// AI diplomacy acceptance L1/L2 seqlock cache + zero-tooltip localization skips.
using FnCalcDiploAcc    = int32_t(__fastcall*)(const uint8_t* action, int32_t extra_mod, void* tooltip);
using FnDiploWillAccept = uint8_t(__fastcall*)(const uint8_t* action);

FnCalcDiploAcc    g_orig_calc_diplo_acc    = nullptr;
FnDiploWillAccept g_orig_diplo_will_accept = nullptr;
const uint8_t*    g_n9_yesmen_ptr          = nullptr;
const uint8_t*    g_n9_debug_yesmen_ptr    = nullptr;
const uint8_t*    g_n9_wa_flag1_ptr        = nullptr;
const uint8_t*    g_n9_wa_flag2_ptr        = nullptr;

constexpr uint32_t kN9FlagHasCalcRes    = 1u;
constexpr uint32_t kN9FlagHasWillAccept = 2u;
constexpr uint32_t kN9FlagWillAcceptYes = 4u;

struct N9MemoEntry {
    uint64_t  epoch   = 0u;
    uintptr_t vtable  = 0u;
    uint32_t  ca      = 0u;
    uint32_t  cb      = 0u;
    uint32_t  type_id = 0u;
    int32_t   extra   = 0;
    int32_t   result  = 0;
    uint32_t  flags   = 0u;
};

struct N9TlsMemo {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    N9MemoEntry* slots = nullptr;

    ~N9TlsMemo() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline N9MemoEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) N9MemoEntry[kSlots]();
        return slots;
    }
};

struct alignas(64) N9L2Shard {
    static constexpr uint32_t kWays = 4u;
    std::atomic<uint32_t> seq{0u};
    uint32_t              rr_cursor = 0u;
    N9MemoEntry           ways[kWays]{};
};

alignas(64) N9L2Shard g_n9_l2[1024]{};
thread_local N9TlsMemo t_n9_memo;

// Dynamically verified 0-RVA diplomatic action type token IDs (fail-closed: 0xFFFFFFFF = unverified)
uint32_t g_n9_tok_res_agr    = 0xFFFFFFFFu; // ResearchAgreement
uint32_t g_n9_tok_def_pact   = 0xFFFFFFFFu; // DefensivePact
uint32_t g_n9_tok_base_only  = 0xFFFFFFFFu; // Base-only pure 2-country action
uint32_t g_n9_tok_join_fed   = 0xFFFFFFFFu; // AskToJoinFederation
uint32_t g_n9_tok_comm_pact  = 0xFFFFFFFFu; // CommercialPact
uint32_t g_n9_tok_invite_fed = 0xFFFFFFFFu; // InviteToFederation (requires action+0x50 == 0 && action+0xB0 == 0)

__forceinline bool IsVerifiedPure2CountryDiploAction(const uint8_t* action, uint32_t type_id) noexcept {
    if (type_id == 0xFFFFFFFFu) return false;
    if (type_id == g_n9_tok_res_agr ||
        type_id == g_n9_tok_def_pact ||
        type_id == g_n9_tok_base_only ||
        type_id == g_n9_tok_join_fed ||
        type_id == g_n9_tok_comm_pact) {
        return true;
    }
    if (type_id == g_n9_tok_invite_fed && action != nullptr) {
        return (action[0x50u] == 0u) && (*reinterpret_cast<const uint64_t*>(action + 0xB0u) == 0ULL);
    }
    return false;
}

__forceinline uint64_t HashN9Key(uintptr_t vtbl,
                                 uint32_t ca,
                                 uint32_t cb,
                                 uint32_t type_id,
                                 int32_t extra_mod) noexcept {
    return MixHash64((static_cast<uint64_t>(ca) << 32u) | static_cast<uint64_t>(cb)) ^
           MixHash64(static_cast<uint64_t>(type_id) | (static_cast<uint64_t>(static_cast<uint32_t>(extra_mod)) << 32u)) ^
           MixHash64(static_cast<uint64_t>(vtbl));
}

__forceinline bool N9L2Read(uint64_t h,
                            uint64_t ep,
                            uintptr_t vtbl,
                            uint32_t ca,
                            uint32_t cb,
                            uint32_t type_id,
                            int32_t extra_mod,
                            N9MemoEntry& out) noexcept {
    const N9L2Shard& sh = g_n9_l2[static_cast<uint32_t>(h >> 12u) & 1023u];
    const uint32_t s1 = sh.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) != 0u) return false;
    std::atomic_thread_fence(std::memory_order_acquire);

    bool found = false;
    for (uint32_t w = 0u; w < N9L2Shard::kWays; ++w) {
        const N9MemoEntry& e = sh.ways[w];
        if (e.epoch == ep &&
            e.vtable == vtbl &&
            e.ca == ca &&
            e.cb == cb &&
            e.type_id == type_id &&
            e.extra == extra_mod) {
            out = e;
            found = true;
            break;
        }
    }

    std::atomic_thread_fence(std::memory_order_acquire);
    const uint32_t s2 = sh.seq.load(std::memory_order_acquire);
    return found && (s1 == s2);
}

__forceinline void N9L2Publish(uint64_t h,
                               uint64_t ep,
                               uintptr_t vtbl,
                               uint32_t ca,
                               uint32_t cb,
                               uint32_t type_id,
                               int32_t extra_mod,
                               int32_t calc_res,
                               uint32_t add_flags) noexcept {
    N9L2Shard& sh = g_n9_l2[static_cast<uint32_t>(h >> 12u) & 1023u];
    uint32_t s = sh.seq.load(std::memory_order_relaxed);
    if ((s & 1u) != 0u) return;
    if (!sh.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return;
    }

    uint32_t victim = N9L2Shard::kWays;
    uint32_t stale  = N9L2Shard::kWays;
    for (uint32_t w = 0u; w < N9L2Shard::kWays; ++w) {
        const N9MemoEntry& e = sh.ways[w];
        if (e.epoch == ep &&
            e.vtable == vtbl &&
            e.ca == ca &&
            e.cb == cb &&
            e.type_id == type_id &&
            e.extra == extra_mod) {
            victim = w;
            break;
        }
        if (stale == N9L2Shard::kWays && e.epoch != ep) {
            stale = w;
        }
    }
    if (victim == N9L2Shard::kWays) {
        victim = (stale != N9L2Shard::kWays) ? stale : (sh.rr_cursor++ & (N9L2Shard::kWays - 1u));
        N9MemoEntry& dst = sh.ways[victim];
        dst.epoch   = ep;
        dst.vtable  = vtbl;
        dst.ca      = ca;
        dst.cb      = cb;
        dst.type_id = type_id;
        dst.extra   = extra_mod;
        dst.result  = calc_res;
        dst.flags   = add_flags;
    } else {
        N9MemoEntry& dst = sh.ways[victim];
        if ((add_flags & kN9FlagHasCalcRes) != 0u) {
            dst.result = calc_res;
        }
        if ((add_flags & kN9FlagHasWillAccept) != 0u) {
            dst.flags = (dst.flags & ~kN9FlagWillAcceptYes) | add_flags;
        } else {
            dst.flags |= add_flags;
        }
    }

    std::atomic_thread_fence(std::memory_order_release);
    sh.seq.store(s + 2u, std::memory_order_release);
}

using FnN9PostExtraMod  = int32_t(__fastcall*)(int32_t extra_mod, void* tooltip);
using FnN9PostActionMod = int32_t(__fastcall*)(const uint8_t* action, void* tooltip);

FnN9PostExtraMod  g_n9_fn_post_extra_mod   = nullptr;
FnN9PostActionMod g_n9_fn_post_action_mod  = nullptr;
const int32_t*    g_n9_ra_min_cap_ptr      = nullptr;
const int32_t*    g_n9_ra_max_cap_ptr      = nullptr;
const int64_t*    g_n9_ra_dist_mult_ptr    = nullptr;
uintptr_t         g_n9_ra_dist_fn_va       = 0u;
bool              g_n9_ra_prune_installed  = false;

thread_local bool    t_n9_ra_prune_active  = false;
thread_local int32_t t_n9_ra_post_bonus    = 0;
thread_local bool    t_n9_ra_was_pruned    = false;

// Returns packed int64: bit 32 set => pruned (skip 2x 0x08FE360 tech scan) and low 32 bits = safe adjusted esi.
int64_t __fastcall HelperPruneResAgrTech(int32_t running_score,
                                         const uint8_t* country_a,
                                         const uint8_t* country_b,
                                         void* tooltip) noexcept {
    if (!t_n9_ra_prune_active || tooltip != nullptr || !country_a || !country_b ||
        !g_n9_ra_min_cap_ptr || !g_n9_ra_max_cap_ptr || !g_n9_ra_dist_mult_ptr || !g_n9_ra_dist_fn_va) {
        return 0LL;
    }
    const int32_t min_cap = *g_n9_ra_min_cap_ptr;
    const int32_t max_cap = *g_n9_ra_max_cap_ptr;
    if (min_cap > max_cap) return 0LL;

    const uint8_t* pers = *reinterpret_cast<const uint8_t* const*>(country_b + 0x3888u + g_country_hi_delta);
    const int32_t  pers_mod = pers ? *reinterpret_cast<const int32_t*>(pers + 0x208u) : 0;

    using FnDistLocal = int32_t(__fastcall*)(const uint32_t*, const uint32_t*, int64_t, void*, int32_t);
    const uint32_t ca_id = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
    const uint32_t cb_id = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);
    const int32_t  dist_mod = reinterpret_cast<FnDistLocal>(g_n9_ra_dist_fn_va)(
        &ca_id, &cb_id, *g_n9_ra_dist_mult_ptr, nullptr, INT32_MIN);

    const int64_t base_no_tech = static_cast<int64_t>(running_score) +
                                 static_cast<int64_t>(pers_mod) +
                                 static_cast<int64_t>(dist_mod) +
                                 static_cast<int64_t>(t_n9_ra_post_bonus);
    if (base_no_tech + static_cast<int64_t>(max_cap) < 1LL) {
        t_n9_ra_was_pruned = true;
        thread_local uint32_t t_ra_prune_acc = 0u;
        BumpStatCold4096(g_stat_n9, t_ra_prune_acc);
        const uint32_t adj_esi = static_cast<uint32_t>(running_score + max_cap);
        return (1LL << 32) | static_cast<int64_t>(adj_esi);
    }
    if (base_no_tech + static_cast<int64_t>(min_cap) >= 1LL) {
        t_n9_ra_was_pruned = true;
        thread_local uint32_t t_ra_prune_acc = 0u;
        BumpStatCold4096(g_stat_n9, t_ra_prune_acc);
        const uint32_t adj_esi = static_cast<uint32_t>(running_score + min_cap);
        return (1LL << 32) | static_cast<int64_t>(adj_esi);
    }
    return 0LL;
}

int32_t __fastcall DetourCalcDiploAcc(const uint8_t* action, int32_t extra_mod, void* tooltip) noexcept {
    if (tooltip == nullptr &&
        action != nullptr &&
        stellaris_deep::IsInReadOnlyParForContext() &&
        (!g_n9_yesmen_ptr || *g_n9_yesmen_ptr == 0u) &&
        (!g_n9_debug_yesmen_ptr || *g_n9_debug_yesmen_ptr == 0u)) {
        const uint8_t* action_type = *reinterpret_cast<const uint8_t* const*>(action + 0x40u);
        const uint32_t type_id = action_type ? *reinterpret_cast<const uint32_t*>(action_type + 0x88u) : 0u;
        if (IsVerifiedPure2CountryDiploAction(action, type_id)) {
            const uint64_t  ep   = GetHostileCacheEpoch();
            const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(action);
            const uint32_t  ca   = *reinterpret_cast<const uint32_t*>(action + 0x20u);
            const uint32_t  cb   = *reinterpret_cast<const uint32_t*>(action + 0x24u);
            const uint64_t  h    = HashN9Key(vtbl, ca, cb, type_id, extra_mod);
            N9MemoEntry* tbl = t_n9_memo.Ensure();
            if (tbl) {
                N9MemoEntry& e = tbl[static_cast<uint32_t>(h) & N9TlsMemo::kMask];
                const bool l1_match = (e.epoch == ep &&
                                       e.vtable == vtbl &&
                                       e.ca == ca &&
                                       e.cb == cb &&
                                       e.type_id == type_id &&
                                       e.extra == extra_mod);
                if (l1_match && (e.flags & kN9FlagHasCalcRes) != 0u) {
                    thread_local uint32_t t_n9_acc = 0u;
                    BumpStatCold4096(g_stat_n9, t_n9_acc);
                    return e.result;
                }
                N9MemoEntry l2_hit{};
                if (N9L2Read(h, ep, vtbl, ca, cb, type_id, extra_mod, l2_hit) &&
                    (l2_hit.flags & kN9FlagHasCalcRes) != 0u) {
                    e = l2_hit;
                    thread_local uint32_t t_u8_l2_acc = 0u;
                    BumpStatCold4096(g_stat_u8, t_u8_l2_acc);
                    return l2_hit.result;
                }
                const int32_t res = g_orig_calc_diplo_acc(action, extra_mod, tooltip);
                if (!t_n9_ra_was_pruned) {
                    if (l1_match) {
                        e.result = res;
                        e.flags |= kN9FlagHasCalcRes;
                    } else {
                        e.epoch   = ep;
                        e.vtable  = vtbl;
                        e.ca      = ca;
                        e.cb      = cb;
                        e.type_id = type_id;
                        e.extra   = extra_mod;
                        e.result  = res;
                        e.flags   = kN9FlagHasCalcRes;
                    }
                    N9L2Publish(h, ep, vtbl, ca, cb, type_id, extra_mod, res, kN9FlagHasCalcRes);
                }
                return res;
            }
        }
    }
    return g_orig_calc_diplo_acc(action, extra_mod, tooltip);
}

__forceinline uint8_t CallOrigWillAcceptWithRaPrune(const uint8_t* action,
                                                    uint32_t type_id,
                                                    int32_t extra_mod) noexcept {
    if (g_n9_ra_prune_installed &&
        g_n9_tok_res_agr != 0xFFFFFFFFu &&
        type_id == g_n9_tok_res_agr &&
        !t_n9_ra_prune_active &&
        g_n9_fn_post_extra_mod && g_n9_fn_post_action_mod &&
        (!g_n9_yesmen_ptr || *g_n9_yesmen_ptr == 0u) &&
        (!g_n9_debug_yesmen_ptr || *g_n9_debug_yesmen_ptr == 0u)) {
        t_n9_ra_post_bonus   = g_n9_fn_post_extra_mod(extra_mod, nullptr) +
                               g_n9_fn_post_action_mod(action, nullptr);
        t_n9_ra_was_pruned   = false;
        t_n9_ra_prune_active = true;
        const uint8_t wa     = g_orig_diplo_will_accept(action);
        t_n9_ra_prune_active = false;
        t_n9_ra_was_pruned   = false;
        return wa;
    }
    return g_orig_diplo_will_accept(action);
}

uint8_t __fastcall DetourDiploWillAccept(const uint8_t* action) noexcept {
    if (action != nullptr &&
        (!g_n9_wa_flag1_ptr || *g_n9_wa_flag1_ptr == 0u) &&
        (!g_n9_wa_flag2_ptr || *g_n9_wa_flag2_ptr == 0u) &&
        (!g_n9_yesmen_ptr || *g_n9_yesmen_ptr == 0u) &&
        (!g_n9_debug_yesmen_ptr || *g_n9_debug_yesmen_ptr == 0u)) {
        const uint8_t* action_type = *reinterpret_cast<const uint8_t* const*>(action + 0x40u);
        const uint32_t type_id = action_type ? *reinterpret_cast<const uint32_t*>(action_type + 0x88u) : 0u;
        const int32_t  extra_mod = *reinterpret_cast<const int32_t*>(action + 0x4Cu);
        if (stellaris_deep::IsInReadOnlyParForContext() &&
            IsVerifiedPure2CountryDiploAction(action, type_id)) {
            const uint64_t  ep   = GetHostileCacheEpoch();
            const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(action);
            const uint32_t  ca   = *reinterpret_cast<const uint32_t*>(action + 0x20u);
            const uint32_t  cb   = *reinterpret_cast<const uint32_t*>(action + 0x24u);
            const uint64_t  h    = HashN9Key(vtbl, ca, cb, type_id, extra_mod);
            N9MemoEntry* tbl = t_n9_memo.Ensure();
            if (tbl) {
                N9MemoEntry& e = tbl[static_cast<uint32_t>(h) & N9TlsMemo::kMask];
                const bool l1_match = (e.epoch == ep &&
                                       e.vtable == vtbl &&
                                       e.ca == ca &&
                                       e.cb == cb &&
                                       e.type_id == type_id &&
                                       e.extra == extra_mod);
                if (l1_match && (e.flags & kN9FlagHasWillAccept) != 0u) {
                    thread_local uint32_t t_u8_wa_acc = 0u;
                    BumpStatCold4096(g_stat_u8, t_u8_wa_acc);
                    return (e.flags & kN9FlagWillAcceptYes) != 0u ? 1u : 0u;
                }
                N9MemoEntry l2_hit{};
                if (N9L2Read(h, ep, vtbl, ca, cb, type_id, extra_mod, l2_hit) &&
                    (l2_hit.flags & kN9FlagHasWillAccept) != 0u) {
                    e = l2_hit;
                    thread_local uint32_t t_u8_wa_acc = 0u;
                    BumpStatCold4096(g_stat_u8, t_u8_wa_acc);
                    return (l2_hit.flags & kN9FlagWillAcceptYes) != 0u ? 1u : 0u;
                }
                // Miss on WillAccept: call vanilla once with exact RA tech bound-pruning active.
                const uint8_t wa = CallOrigWillAcceptWithRaPrune(action, type_id, extra_mod);
                const uint32_t wa_flags = kN9FlagHasWillAccept | (wa ? kN9FlagWillAcceptYes : 0u);
                const bool l1_still_match = (e.epoch == ep &&
                                             e.vtable == vtbl &&
                                             e.ca == ca &&
                                             e.cb == cb &&
                                             e.type_id == type_id &&
                                             e.extra == extra_mod);
                if (l1_still_match) {
                    e.flags = (e.flags & ~kN9FlagWillAcceptYes) | wa_flags;
                } else {
                    e.epoch   = ep;
                    e.vtable  = vtbl;
                    e.ca      = ca;
                    e.cb      = cb;
                    e.type_id = type_id;
                    e.extra   = extra_mod;
                    e.result  = 0;
                    e.flags   = wa_flags;
                }
                N9L2Publish(h, ep, vtbl, ca, cb, type_id, extra_mod, e.result, wa_flags);
                return wa;
            }
        }
        return CallOrigWillAcceptWithRaPrune(action, type_id, extra_mod);
    }
    return g_orig_diplo_will_accept(action);
}

// Diplomatic distance factor (0x00C9C940): single relation lookup + ParFor TLS pair memo.
using FnDiploDistFactor = int32_t(__fastcall*)(const uint32_t* ca_id_ptr,
                                               const uint32_t* cb_id_ptr,
                                               int64_t dist_mult_fp,
                                               void* tooltip,
                                               int32_t min_val);
using FnDdfRelLookup    = const uint8_t*(__fastcall*)(const uint8_t* rel_map, const uint8_t* target_country);
using FnDdfHasBorders   = uint8_t(__fastcall*)(const uint8_t* game_rules, const uint8_t* country);

FnDiploDistFactor g_orig_diplo_dist_factor     = nullptr;
uintptr_t         g_ddf_country_pool_slot      = 0u;
uintptr_t         g_ddf_null_country_slot      = 0u;
uintptr_t         g_ddf_null_rel_holder_slot   = 0u;
uintptr_t         g_ddf_gamerules_slot         = 0u;
FnDdfRelLookup    g_ddf_fn_rel_lookup          = nullptr;
FnDdfHasBorders   g_ddf_fn_has_borders         = nullptr;

struct DdfPairEntry {
    uint64_t epoch         = 0u;
    uint32_t ca_id         = 0u;
    uint32_t cb_id         = 0u;
    int32_t  clamped_dist  = 0;
    uint8_t  is_zero_early = 0u;
    uint8_t  pad[3]{};
};

struct DdfTlsMemo {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    DdfPairEntry* slots = nullptr;

    ~DdfTlsMemo() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline DdfPairEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) DdfPairEntry[kSlots]();
        return slots;
    }
};
thread_local DdfTlsMemo t_ddf_memo;

__forceinline int32_t ComputeDiploDistFactorExact(int32_t clamped_dist,
                                                  int64_t dist_mult_fp,
                                                  int32_t min_val) noexcept {
    const int64_t dist_fp = static_cast<int64_t>(clamped_dist) * 100000LL;
    const int64_t prod    = stellaris_sim::Mul1e5Exact(dist_fp, dist_mult_fp);
    const int64_t rounded = (prod < 0LL) ? (prod - 50000LL) : (prod + 50000LL);
    int32_t res = static_cast<int32_t>(rounded / 100000LL);
    if (min_val > res) res = min_val;
    return res;
}

int32_t __fastcall DetourDiploDistFactor(const uint32_t* ca_id_ptr,
                                         const uint32_t* cb_id_ptr,
                                         int64_t dist_mult_fp,
                                         void* tooltip,
                                         int32_t min_val) noexcept {
    if (tooltip != nullptr || !ca_id_ptr || !cb_id_ptr ||
        !g_ddf_country_pool_slot || !g_ddf_null_country_slot ||
        !g_ddf_null_rel_holder_slot || !g_ddf_gamerules_slot ||
        !g_ddf_fn_rel_lookup || !g_ddf_fn_has_borders) {
        return g_orig_diplo_dist_factor(ca_id_ptr, cb_id_ptr, dist_mult_fp, tooltip, min_val);
    }

    const uint32_t ca_id    = *ca_id_ptr;
    const uint32_t cb_id    = *cb_id_ptr;
    const bool     in_pf    = stellaris_deep::IsInReadOnlyParForContext();
    uint64_t       ep       = 0u;
    DdfPairEntry*  tls_slot = nullptr;

    if (in_pf) {
        ep = GetHostileCacheEpoch();
        if (DdfPairEntry* tbl = t_ddf_memo.Ensure()) {
            const uint64_t h = MixHash64((static_cast<uint64_t>(ca_id) << 32u) | static_cast<uint64_t>(cb_id));
            tls_slot = &tbl[static_cast<uint32_t>(h) & DdfTlsMemo::kMask];
            if (tls_slot->epoch == ep && tls_slot->ca_id == ca_id && tls_slot->cb_id == cb_id) {
                thread_local uint32_t t_ddf_acc = 0u;
                BumpStatCold4096(g_stat_n9, t_ddf_acc);
                if (tls_slot->is_zero_early != 0u) return 0;
                return ComputeDiploDistFactorExact(tls_slot->clamped_dist, dist_mult_fp, min_val);
            }
        }
    }

    const uint8_t* pool   = *reinterpret_cast<const uint8_t* const*>(g_ddf_country_pool_slot);
    const uint8_t* null_c = *reinterpret_cast<const uint8_t* const*>(g_ddf_null_country_slot);
    const uint8_t* ca     = ResolvePoolHitOnly(pool, ca_id, 0x20u);
    if (!ca) ca = null_c;
    const uint8_t* cb     = ResolvePoolHitOnly(pool, cb_id, 0x20u);
    if (!cb) cb = null_c;

    // Single relation lookup (fuses 0x0C9CA12 + 0x0BB5960/0x0BC22B0!)
    const uint8_t* p3320 = *reinterpret_cast<const uint8_t* const*>(ca + 0x3320u + g_country_hi_delta);
    const uint8_t* p2f10 = *reinterpret_cast<const uint8_t* const*>(p3320 + 0x2F10u + g_country_hi_delta);
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(p2f10);
    using FnRelValid = uint8_t(__fastcall*)(const uint8_t*);
    const uint8_t* holder = ((*reinterpret_cast<const FnRelValid*>(vt + 0x88u))(p2f10) != 0u)
        ? p2f10
        : *reinterpret_cast<const uint8_t* const*>(g_ddf_null_rel_holder_slot);
    const uint8_t* rel_map = *reinterpret_cast<const uint8_t* const*>(holder + 0x10u) + 0x3000u + g_country_hi_delta;
    const uint8_t* rel     = g_ddf_fn_rel_lookup(rel_map, cb);

    bool is_zero_early = (((*reinterpret_cast<const uint32_t*>(rel + 0x120u)) >> 4u) & 1u) != 0u;
    if (!is_zero_early) {
        const uint8_t* rules = *reinterpret_cast<const uint8_t* const*>(g_ddf_gamerules_slot);
        if (g_ddf_fn_has_borders(rules, ca) == 0u || g_ddf_fn_has_borders(rules, cb) == 0u) {
            is_zero_early = true;
        }
    }

    int32_t dist = 0;
    if (!is_zero_early) {
        dist = *reinterpret_cast<const int32_t*>(rel + 0x100u);
        if (dist > 1000) dist = 1000;
    }

    if (tls_slot) {
        tls_slot->epoch         = ep;
        tls_slot->ca_id         = ca_id;
        tls_slot->cb_id         = cb_id;
        tls_slot->clamped_dist  = dist;
        tls_slot->is_zero_early = is_zero_early ? 1u : 0u;
    }

    thread_local uint32_t t_ddf_miss_acc = 0u;
    BumpStatCold4096(g_stat_n9, t_ddf_miss_acc);
    if (is_zero_early) return 0;
    return ComputeDiploDistFactorExact(dist, dist_mult_fp, min_val);
}

// Near stub at 6B `mov eax/esi, [rip+disp32]`: skips dead tooltip block when r12 == nullptr.
bool PatchDiploZeroTooltipBranch(const char* name,
                                 uintptr_t site_addr,
                                 uintptr_t skip_target,
                                 bool set_rbx_neg1) noexcept {
    uint8_t orig6[6] = {};
    if (!eng::patch::SafeReadBytes(site_addr, orig6, 6u)) return false;
    // Must be 8B 05 <disp32> (mov eax, [rip+disp32]) or 8B 35 <disp32> (mov esi, [rip+disp32])
    if (orig6[0] != 0x8Bu || (orig6[1] != 0x05u && orig6[1] != 0x35u)) return false;

    uintptr_t global_va = 0u;
    if (!DecodeRel32Target(site_addr, 6u, 2u, &global_va)) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x4Du; *p++ = 0x85u; *p++ = 0xE4u;
    *p++ = 0x75u;
    uint8_t* jnz_disp = p++;
    if (set_rbx_neg1) {
        *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xCBu; *p++ = 0xFFu;
    }
    if (!EmitRel32Jmp(p, skip_target)) return false;
    *jnz_disp = static_cast<uint8_t>(p - (jnz_disp + 1));
    const uint8_t mov_op[2] = { orig6[0], orig6[1] };
    if (!EmitRipMemOp(p, mov_op, 2u, global_va)) return false;
    if (!EmitRel32Jmp(p, site_addr + 6u)) return false;

    if (!eng::patch::InstallRawNear5Jump(name, site_addr, orig6, 6u, stub)) return false;
    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

// Locates dead-localization branches (`8B 05/35 <G>` + `E8` -> `+0xB0..+0x260` `03/8B 35/05 <G> E9`).
void PatchDiploFnZeroTooltipBranches(const char* base_name,
                                     uintptr_t fn_addr,
                                     size_t scan_len,
                                     bool check_rbx_hazard) noexcept {
    if (!fn_addr || scan_len < 0x100u || scan_len > 0x1000u) return;
    uint8_t buf[0x1000];
    if (!eng::patch::SafeReadBytes(fn_addr, buf, scan_len)) return;

    // Verify tooltip register is r12 in prologue (`4C 8B E2` = mov r12, rdx OR `4D 8B E1` = mov r12, r9)
    bool has_r12_tooltip = false;
    for (size_t i = 0u; i + 3u <= 0x40u && i + 3u <= scan_len; ++i) {
        if ((buf[i] == 0x4Cu && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xE2u) ||
            (buf[i] == 0x4Du && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xE1u)) {
            has_r12_tooltip = true;
            break;
        }
    }
    if (!has_r12_tooltip) return;

    int patched_here = 0;
    for (size_t i = 0x80u; i + 0x20u < scan_len && patched_here < 12; ++i) {
        if (buf[i] != 0x8Bu || (buf[i + 1u] != 0x05u && buf[i + 1u] != 0x35u)) continue;

        // Require `E8` call within next 24 bytes (building localization string)
        bool has_call = false;
        for (size_t k = 6u; k <= 22u && i + k + 5u <= scan_len; ++k) {
            if (buf[i + k] == 0xE8u) {
                has_call = true;
                break;
            }
        }
        if (!has_call) continue;

        uintptr_t g_site = 0u;
        if (!DecodeRel32Target(fn_addr + i, 6u, 2u, &g_site)) continue;

        // Search forward [+0x90 .. +0x250] for matching `03 35 <g_site> E9` or `8B 05 <g_site> E9`
        size_t match_end = 0u;
        for (size_t j = i + 0x90u; j + 11u <= scan_len && j <= i + 0x250u; ++j) {
            const bool is_add_esi = (buf[j] == 0x03u && buf[j + 1u] == 0x35u);
            const bool is_mov_eax = (buf[j] == 0x8Bu && buf[j + 1u] == 0x05u);
            if ((!is_add_esi && !is_mov_eax) || buf[j + 6u] != 0xE9u) continue;
            uintptr_t g_end = 0u;
            if (DecodeRel32Target(fn_addr + j, 6u, 2u, &g_end) && g_end == g_site) {
                match_end = j;
                break;
            }
        }
        if (!match_end) continue;

        // LTCG invariant: if the skipped block sets `mov rbx, -1`, the fast-skip stub must preserve rbx = -1.
        bool needs_rbx_neg1 = false;
        for (size_t k = i; k + 7u <= match_end; ++k) {
            if (buf[k] == 0x48u && buf[k + 1u] == 0xC7u && buf[k + 2u] == 0xC3u &&
                buf[k + 3u] == 0xFFu && buf[k + 4u] == 0xFFu &&
                buf[k + 5u] == 0xFFu && buf[k + 6u] == 0xFFu) {
                needs_rbx_neg1 = true;
                break;
            }
        }
        (void)check_rbx_hazard;

        if (PatchDiploZeroTooltipBranch(base_name, fn_addr + i, fn_addr + match_end, needs_rbx_neg1)) {
            ++patched_here;
            i = match_end + 10u;
        }
    }
}

// Patches personality & RA tech-diff dead-tooltip blocks when tooltip == nullptr;
// in 0x0CA2E20 tooltip is at [rbp+0xD8] and r12 must remain 0 across the skip.
void PatchDiploExtraZeroTooltipLocs(const char* name_pers,
                                    const char* name_tech,
                                    uintptr_t fn_addr,
                                    size_t scan_len) noexcept {
    if (!fn_addr || scan_len < 0x100u || scan_len > 0x1000u) return;
    uint8_t buf[0x1000];
    if (!eng::patch::SafeReadBytes(fn_addr, buf, scan_len)) return;

    // Personality 0x0C48B80 block: `74 <rel8> 48 8D 55 <disp8> E8 <rel32>`
    // where target = (je_pos + 2 + rel8) and [target - 3 .. target) == `41 03 F7` (add esi, r15d).
    for (size_t i = 0x200u; i + 16u < scan_len; ++i) {
        if (buf[i] != 0x74u) continue;
        const size_t rel8 = static_cast<size_t>(buf[i + 1u]);
        if (rel8 < 0x40u || rel8 > 0x90u) continue;
        if (buf[i + 2u] != 0x48u || buf[i + 3u] != 0x8Du || buf[i + 4u] != 0x55u) continue;
        if (buf[i + 6u] != 0xE8u) continue;
        const size_t je_tgt = i + 2u + rel8;
        if (je_tgt < 3u || je_tgt >= scan_len) continue;
        if (buf[je_tgt - 3u] != 0x41u || buf[je_tgt - 2u] != 0x03u || buf[je_tgt - 1u] != 0xF7u) continue;

        const uintptr_t site = fn_addr + i + 2u; // `lea rdx, [rbp + disp8]; call rel32` (4 + 5 = 9B)
        uintptr_t call_tgt = 0u;
        if (!DecodeCallE8Target(site + 4u, &call_tgt)) continue;

        bool is_near = false;
        uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 48u, &is_near));
        if (!stub || !is_near) continue;

        uint8_t* p = stub;
        *p++ = 0x4Du; *p++ = 0x85u; *p++ = 0xE4u;
        *p++ = 0x75u; *p++ = 0x05u;
        // fast_skip: jmp (fn_addr + je_tgt - 3) -> executes `add esi, r15d` directly
        if (!EmitRel32Jmp(p, fn_addr + je_tgt - 3u)) continue;
        // slow_path: replay `lea rdx, [rbp+disp8]` (4B) + `call call_tgt` (5B) + `jmp site+9` (5B)
        std::memcpy(p, buf + i + 2u, 4u);
        p += 4u;
        if (!EmitRel32Call(p, call_tgt)) continue;
        if (!EmitRel32Jmp(p, site + 9u)) continue;

        if (eng::patch::InstallRawNear5Jump(name_pers, site, buf + i + 2u, 9u, stub)) {
            g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
        }
        break;
    }

    // Tech-diff block in 0x0CA2E20: skip to `add esi, r15d; jmp +7` when [rbp+0xD8] == nullptr.
    if (name_tech) {
        for (size_t i = 0x800u; i + 20u < scan_len; ++i) {
            if (buf[i] != 0x45u || buf[i + 1u] != 0x85u || buf[i + 2u] != 0xFFu) continue;
            if (buf[i + 3u] != 0x0Fu || buf[i + 4u] != 0x84u) continue;
            if (buf[i + 9u] != 0x48u || buf[i + 10u] != 0x8Du || buf[i + 11u] != 0x05u) continue;
            uintptr_t je_va = 0u;
            if (!DecodeRel32Target(fn_addr + i + 3u, 6u, 2u, &je_va)) continue;
            if (je_va <= fn_addr + i + 16u || je_va >= fn_addr + scan_len - 7u) continue;
            const size_t je_off = static_cast<size_t>(je_va - fn_addr);
            if (buf[je_off - 5u] != 0x41u || buf[je_off - 4u] != 0x03u || buf[je_off - 3u] != 0xF7u ||
                buf[je_off - 2u] != 0xEBu || buf[je_off - 1u] != 0x07u) {
                continue;
            }
            if (buf[je_off] != 0x4Cu || buf[je_off + 1u] != 0x8Bu || buf[je_off + 2u] != 0xA5u ||
                buf[je_off + 3u] != 0xD8u || buf[je_off + 4u] != 0x00u) {
                continue;
            }
            const uintptr_t site = fn_addr + i + 9u; // 7B `lea rax, [rip+disp32]`
            uintptr_t str_va = 0u;
            if (!DecodeRel32Target(site, 7u, 3u, &str_va)) continue;

            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 64u, &is_near));
            if (!stub || !is_near) continue;

            uint8_t* p = stub;
            static constexpr uint8_t kCmpTip[] = {
                0x48u, 0x83u, 0xBDu, 0xD8u, 0x00u, 0x00u, 0x00u, 0x00u,
                0x75u, 0x08u,       // jnz slow_path (+3 xor r12d +5 jmp)
                0x45u, 0x33u, 0xE4u // xor r12d, r12d (keeps r12 == nullptr for subsequent pers block)
            };
            std::memcpy(p, kCmpTip, sizeof(kCmpTip));
            p += sizeof(kCmpTip);
            if (!EmitRel32Jmp(p, je_va - 5u)) continue; // executes `add esi, r15d; jmp +7`
            // slow_path: replay `lea rax, [rip+disp32]` + `jmp site+7`
            static constexpr uint8_t kLeaRax[3] = { 0x48u, 0x8Du, 0x05u };
            if (!EmitRipMemOp(p, kLeaRax, 3u, str_va)) continue;
            if (!EmitRel32Jmp(p, site + 7u)) continue;

            if (eng::patch::InstallRawNear5Jump(name_tech, site, buf + i + 9u, 7u, stub)) {
                g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
            }
            break;
        }
    }
}

uintptr_t N9FnFirstCallTarget(uintptr_t fn_va, size_t max_bytes) noexcept {
    if (!fn_va || max_bytes < 5u) return 0u;
    if (max_bytes > 0x100u) max_bytes = 0x100u;
    uint8_t buf[0x100]{};
    if (!eng::patch::SafeReadBytes(fn_va, buf, max_bytes)) return 0u;
    size_t off = 0u;
    for (int step = 0; step < 32 && off + 5u <= max_bytes; ++step) {
        const sig_x64::InsnInfo info = sig_x64::DecodeInsn(buf + off, max_bytes - off);
        if (info.len == 0u) break;
        if (info.is_direct_call_rel32) {
            return static_cast<uintptr_t>(
                static_cast<intptr_t>(fn_va + off + info.len) + static_cast<intptr_t>(info.rel32));
        }
        off += info.len;
    }
    return 0u;
}

bool N9FnCallsTarget(uintptr_t fn_va, size_t max_bytes, uintptr_t expected_va) noexcept {
    if (!fn_va || !expected_va || max_bytes < 5u) return false;
    if (max_bytes > 0x400u) max_bytes = 0x400u;
    uint8_t buf[0x400]{};
    if (!eng::patch::SafeReadBytes(fn_va, buf, max_bytes)) return false;
    size_t off = 0u;
    while (off + 5u <= max_bytes) {
        const sig_x64::InsnInfo info = sig_x64::DecodeInsn(buf + off, max_bytes - off);
        if (info.len == 0u) break;
        if (info.is_direct_call_rel32) {
            const uintptr_t tgt = static_cast<uintptr_t>(
                static_cast<intptr_t>(fn_va + off + info.len) + static_cast<intptr_t>(info.rel32));
            if (tgt == expected_va) return true;
        }
        off += info.len;
    }
    return false;
}

bool N9FnRefsAsciiCString(uintptr_t fn_va, size_t max_bytes, const char* needle, size_t needle_len_with_nul) noexcept {
    if (!fn_va || !needle || needle_len_with_nul == 0u || needle_len_with_nul > 64u || max_bytes < 7u) return false;
    if (max_bytes > 0xE00u) max_bytes = 0xE00u;
    uint8_t buf[0xE00]{};
    if (!eng::patch::SafeReadBytes(fn_va, buf, max_bytes)) return false;
    size_t off = 0u;
    while (off + 7u <= max_bytes) {
        const sig_x64::InsnInfo info = sig_x64::DecodeInsn(buf + off, max_bytes - off);
        if (info.len == 0u) break;
        if (info.has_rip_rel && buf[off + info.opcode_off] == 0x8Du) {
            const uintptr_t tgt = static_cast<uintptr_t>(
                static_cast<intptr_t>(fn_va + off + info.len) + static_cast<intptr_t>(info.disp32));
            char str_buf[64]{};
            if (eng::patch::SafeReadBytes(tgt, str_buf, needle_len_with_nul) &&
                std::memcmp(str_buf, needle, needle_len_with_nul) == 0) {
                return true;
            }
        }
        off += info.len;
    }
    return false;
}

bool N9FnHasSelfTokCmp(uintptr_t fn_va, size_t max_bytes, uint32_t tok) noexcept {
    if (!fn_va || max_bytes < 10u) return false;
    if (max_bytes > 0xA00u) max_bytes = 0xA00u;
    uint8_t pat[10] = { 0x81u, 0xB8u, 0x88u, 0x00u, 0x00u, 0x00u, 0, 0, 0, 0 };
    std::memcpy(pat + 6u, &tok, 4u);
    static constexpr uint8_t mask[10] = { 1,1,1,1,1,1,1,1,1,1 };
    return FindPatternInSpan(fn_va, max_bytes, pat, mask, sizeof(pat)) != 0u;
}

// Decodes the 6 pure 2-country diplo action token IDs from CalcDiploAcceptance (fail-closed 0xFFFFFFFF).
void ResolveN9PureDiploActionTokens(uintptr_t host_base) noexcept {
    g_n9_tok_res_agr    = 0xFFFFFFFFu;
    g_n9_tok_def_pact   = 0xFFFFFFFFu;
    g_n9_tok_base_only  = 0xFFFFFFFFu;
    g_n9_tok_join_fed   = 0xFFFFFFFFu;
    g_n9_tok_comm_pact  = 0xFFFFFFFFu;
    g_n9_tok_invite_fed = 0xFFFFFFFFu;

    const auto& sigs = stellaris_sigs::g_sigs;
    if (!host_base || !sigs.rva_calc_diplo_acc_fn) return;

    uint32_t fn_begin = sigs.rva_calc_diplo_acc_fn;
    uint32_t fn_end   = fn_begin + 0x700u;
    if (g_pdata_idx.LookupRange(sigs.rva_calc_diplo_acc_fn, fn_begin, fn_end)) {
        if (fn_end <= fn_begin) return;
    }
    const size_t fn_len = (fn_end - fn_begin <= 0x1000u) ? static_cast<size_t>(fn_end - fn_begin) : 0x1000u;
    const uintptr_t fn_va = host_base + fn_begin;
    uint8_t buf[0x1000]{};
    if (!eng::patch::SafeReadBytes(fn_va, buf, fn_len)) return;

    // Locate `mov ecx, dword ptr [rax + 0x88]` (`8B 88 88 00 00 00`)
    size_t sw_start = 0u;
    for (size_t i = 0u; i + 6u <= fn_len; ++i) {
        if (buf[i] == 0x8Bu && buf[i + 1u] == 0x88u &&
            buf[i + 2u] == 0x88u && buf[i + 3u] == 0x00u &&
            buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u) {
            sw_start = i + 6u;
            break;
        }
    }
    if (sw_start == 0u) return;

    struct WalkNode { size_t pos; uint32_t ecx_off; };
    struct CaseHit  { uint32_t tok; size_t case_off; };
    WalkNode stack[64]{};
    WalkNode visited[64]{};
    CaseHit  cases[64]{};
    uint32_t sp = 0u, vis_cnt = 0u, case_cnt = 0u;

    auto push_walk = [&](size_t p, uint32_t off) noexcept {
        if (p < sw_start || p + 2u >= fn_len || sp >= 64u || vis_cnt >= 64u) return;
        for (uint32_t v = 0u; v < vis_cnt; ++v) {
            if (visited[v].pos == p && visited[v].ecx_off == off) return;
        }
        visited[vis_cnt++] = WalkNode{ p, off };
        stack[sp++]        = WalkNode{ p, off };
    };
    auto add_case = [&](uint32_t tok, size_t cpos) noexcept {
        if (cpos >= fn_len || case_cnt >= 64u) return;
        for (uint32_t i = 0u; i < case_cnt; ++i) {
            if (cases[i].tok == tok && cases[i].case_off == cpos) return;
        }
        cases[case_cnt++] = CaseHit{ tok, cpos };
    };

    push_walk(sw_start, 0u);
    while (sp > 0u) {
        const WalkNode node = stack[--sp];
        size_t   cur      = node.pos;
        uint32_t cur_off  = node.ecx_off;
        uint32_t last_cmp = 0u;
        bool     has_cmp  = false;

        for (int step = 0; step < 64 && cur + 2u < fn_len; ++step) {
            const uint8_t b0 = buf[cur];
            const uint8_t b1 = buf[cur + 1u];
            if (b0 == 0x81u && b1 == 0xF9u && cur + 6u <= fn_len) { // cmp ecx, imm32
                uint32_t imm = 0u;
                std::memcpy(&imm, buf + cur + 2u, 4u);
                last_cmp = cur_off + imm;
                has_cmp  = true;
                cur += 6u;
                continue;
            }
            if (b0 == 0x83u && b1 == 0xF9u && cur + 3u <= fn_len) { // cmp ecx, imm8
                const int32_t imm = static_cast<int8_t>(buf[cur + 2u]);
                last_cmp = cur_off + static_cast<uint32_t>(imm);
                has_cmp  = true;
                cur += 3u;
                continue;
            }
            if (b0 == 0x81u && b1 == 0xE9u && cur + 6u <= fn_len) { // sub ecx, imm32
                uint32_t imm = 0u;
                std::memcpy(&imm, buf + cur + 2u, 4u);
                cur_off += imm;
                last_cmp = cur_off;
                has_cmp  = true;
                cur += 6u;
                continue;
            }
            if (b0 == 0x83u && b1 == 0xE9u && cur + 3u <= fn_len) { // sub ecx, imm8
                const int32_t imm = static_cast<int8_t>(buf[cur + 2u]);
                cur_off += static_cast<uint32_t>(imm);
                last_cmp = cur_off;
                has_cmp  = true;
                cur += 3u;
                continue;
            }
            if (b0 == 0x74u || b0 == 0x75u || b0 == 0x7Cu || b0 == 0x7Du || b0 == 0x7Eu || b0 == 0x7Fu) {
                const intptr_t tgt_s = static_cast<intptr_t>(cur + 2u) + static_cast<int8_t>(b1);
                const size_t nxt = cur + 2u;
                if (b0 == 0x74u && has_cmp) {
                    if (tgt_s >= 0 && static_cast<size_t>(tgt_s) < fn_len) add_case(last_cmp, static_cast<size_t>(tgt_s));
                    cur = nxt;
                    continue;
                }
                if (b0 == 0x75u && has_cmp) {
                    add_case(last_cmp, nxt);
                    break;
                }
                if (tgt_s >= 0 && static_cast<size_t>(tgt_s) < fn_len) push_walk(static_cast<size_t>(tgt_s), cur_off);
                cur = nxt;
                continue;
            }
            if (b0 == 0x0Fu && (b1 == 0x84u || b1 == 0x85u || b1 == 0x8Cu || b1 == 0x8Du || b1 == 0x8Eu || b1 == 0x8Fu) &&
                cur + 6u <= fn_len) {
                int32_t rel = 0;
                std::memcpy(&rel, buf + cur + 2u, 4u);
                const intptr_t tgt_s = static_cast<intptr_t>(cur + 6u) + static_cast<intptr_t>(rel);
                const size_t nxt = cur + 6u;
                if (b1 == 0x84u && has_cmp) {
                    if (tgt_s >= 0 && static_cast<size_t>(tgt_s) < fn_len) add_case(last_cmp, static_cast<size_t>(tgt_s));
                    cur = nxt;
                    continue;
                }
                if (b1 == 0x85u && has_cmp) {
                    add_case(last_cmp, nxt);
                    break;
                }
                if (tgt_s >= 0 && static_cast<size_t>(tgt_s) < fn_len) push_walk(static_cast<size_t>(tgt_s), cur_off);
                cur = nxt;
                continue;
            }
            break;
        }
    }

    const uintptr_t res_agr_va  = sigs.rva_diplo_res_agr_acc_fn  ? (host_base + sigs.rva_diplo_res_agr_acc_fn)  : 0u;
    const uintptr_t def_pact_va = sigs.rva_diplo_def_pact_acc_fn ? (host_base + sigs.rva_diplo_def_pact_acc_fn) : 0u;
    const uintptr_t other_va    = sigs.rva_diplo_other_acc_fn    ? (host_base + sigs.rva_diplo_other_acc_fn)    : 0u;
    uintptr_t base_acc_va = res_agr_va ? N9FnFirstCallTarget(res_agr_va, 0x80u) : 0u;
    if (base_acc_va && !N9FnRefsAsciiCString(base_acc_va, 0x100u, "BASE", 5u)) {
        base_acc_va = 0u;
    }

    uint32_t cand_res_agr = 0xFFFFFFFFu, cnt_res_agr = 0u;
    uint32_t cand_def_pact = 0xFFFFFFFFu, cnt_def_pact = 0u;
    uint32_t cand_base_only = 0xFFFFFFFFu, cnt_base_only = 0u;
    uint32_t cand_join_fed = 0xFFFFFFFFu, cnt_join_fed = 0u;
    uint32_t cand_comm_pact = 0xFFFFFFFFu, cnt_comm_pact = 0u;
    uint32_t cand_invite_fed = 0xFFFFFFFFu, cnt_invite_fed = 0u;

    for (uint32_t ci = 0u; ci < case_cnt; ++ci) {
        size_t off = cases[ci].case_off;
        uintptr_t call_va = 0u;
        bool direct_jmp = false;
        for (int step = 0; step < 6 && off + 5u <= fn_len; ++step) {
            const sig_x64::InsnInfo info = sig_x64::DecodeInsn(buf + off, fn_len - off);
            if (info.len == 0u) break;
            if (info.is_direct_call_rel32) {
                call_va = static_cast<uintptr_t>(
                    static_cast<intptr_t>(fn_va + off + info.len) + static_cast<intptr_t>(info.rel32));
                const size_t after = off + info.len;
                if (after < fn_len && (buf[after] == 0xE9u || buf[after] == 0xEBu)) {
                    direct_jmp = true;
                }
                break;
            }
            off += info.len;
        }
        if (!direct_jmp || !call_va) continue;

        const uint32_t tok = cases[ci].tok;
        if (res_agr_va && call_va == res_agr_va) {
            cand_res_agr = tok;
            ++cnt_res_agr;
        }
        if (def_pact_va && call_va == def_pact_va) {
            cand_def_pact = tok;
            ++cnt_def_pact;
        }
        if (base_acc_va && call_va == base_acc_va) {
            cand_base_only = tok;
            ++cnt_base_only;
        }
        if (other_va && N9FnCallsTarget(call_va, 0x140u, other_va)) {
            if (N9FnRefsAsciiCString(call_va, 0x700u, "ALLY_DISLIKES_YOU_FEDERATION_FACTOR", 36u)) {
                cand_join_fed = tok;
                ++cnt_join_fed;
            } else if (N9FnRefsAsciiCString(call_va, 0x700u, "DISLIKES_ALLY_FEDERATION_FACTOR", 32u) &&
                       N9FnHasSelfTokCmp(call_va, 0x900u, tok)) {
                cand_invite_fed = tok;
                ++cnt_invite_fed;
            }
        }
        if (N9FnRefsAsciiCString(call_va, 0xD00u, "COMMERCIAL_PACT_GIVEN_VALUE", 28u)) {
            cand_comm_pact = tok;
            ++cnt_comm_pact;
        }
    }

    if (cnt_res_agr    == 1u) g_n9_tok_res_agr    = cand_res_agr;
    if (cnt_def_pact   == 1u) g_n9_tok_def_pact   = cand_def_pact;
    if (cnt_base_only  == 1u) g_n9_tok_base_only  = cand_base_only;
    if (cnt_join_fed   == 1u) g_n9_tok_join_fed   = cand_join_fed;
    if (cnt_comm_pact  == 1u) g_n9_tok_comm_pact  = cand_comm_pact;
    if (cnt_invite_fed == 1u) g_n9_tok_invite_fed = cand_invite_fed;
}

void InstallN9(uintptr_t host_base) noexcept {
    ResolveN9PureDiploActionTokens(host_base);

    const auto& sigs = stellaris_sigs::g_sigs;
    if (sigs.rva_calc_diplo_acc_fn && sigs.near_calc_diplo_acc_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_calc_diplo_acc_fn;
        // Decode g_yesmen_ptr: 80 3D ?? ?? ?? ?? 00 (first cmp byte ptr [rip+disp], 0)
        static constexpr uint8_t kCmpPat[]  = { 0x80u, 0x3Du, 0, 0, 0, 0, 0x00u };
        static constexpr uint8_t kCmpMask[] = { 1, 1, 0, 0, 0, 0, 1 };
        const uintptr_t h1 = FindPatternInSpan(fn_addr, 0x60u, kCmpPat, kCmpMask, sizeof(kCmpPat));
        uintptr_t yesmen_va = 0u;
        if (h1 && DecodeRel32Target(h1, 7u, 2u, &yesmen_va)) {
            g_n9_yesmen_ptr = reinterpret_cast<const uint8_t*>(yesmen_va);
            const uintptr_t h2 = FindPatternInSpan(fn_addr + 0x100u, 0x100u, kCmpPat, kCmpMask, sizeof(kCmpPat));
            uintptr_t dbg_va = 0u;
            if (h2 && DecodeRel32Target(h2, 7u, 2u, &dbg_va)) {
                g_n9_debug_yesmen_ptr = reinterpret_cast<const uint8_t*>(dbg_va);
            }
        }

        // Decode post-acceptance bonus helpers (0x0C9A250 & 0x0C9A370) for RA exact bound-pruning:
        // 8B D8 48 8B D5 41 8B CF E8 <post_extra> 03 D8 48 8B D5 48 8B CE E8 <post_action> 03 D8
        {
            static constexpr uint8_t kPostPat[] = {
                0x8Bu, 0xD8u,
                0x48u, 0x8Bu, 0xD5u,
                0x41u, 0x8Bu, 0xCFu,
                0xE8u, 0, 0, 0, 0,
                0x03u, 0xD8u,
                0x48u, 0x8Bu, 0xD5u,
                0x48u, 0x8Bu, 0xCEu,
                0xE8u, 0, 0, 0, 0,
                0x03u, 0xD8u
            };
            static constexpr uint8_t kPostMask[] = {
                1,1, 1,1,1, 1,1,1, 1,0,0,0,0, 1,1, 1,1,1, 1,1,1, 1,0,0,0,0, 1,1
            };
            const uintptr_t h_post = FindPatternInSpan(fn_addr + 0x450u, 0x100u, kPostPat, kPostMask, sizeof(kPostPat));
            uintptr_t post_a = 0u, post_b = 0u;
            if (h_post &&
                DecodeCallE8Target(h_post + 8u, &post_a) &&
                DecodeCallE8Target(h_post + 21u, &post_b)) {
                g_n9_fn_post_extra_mod  = reinterpret_cast<FnN9PostExtraMod>(post_a);
                g_n9_fn_post_action_mod = reinterpret_cast<FnN9PostActionMod>(post_b);
            }
        }

        // Skip dead WillFederationVoteYes (0x0C971F0) calls when tooltip (rbp) == nullptr inside 0x0C99CB0:
        // Site: `83 FB 01 7D 22` followed by `call [rax+0xE0] ... call 0x0C971F0; mov eax, ebx; jmp epilogue`
        {
            static constexpr uint8_t kFedPat[] = {
                0x83u, 0xFBu, 0x01u,       // cmp ebx, 1
                0x7Du, 0x22u,              // jge +0x22
                0x48u, 0x8Bu, 0x06u,       // mov rax, [rsi]
                0x48u, 0x8Bu, 0xCEu,       // mov rcx, rsi
                0xFFu, 0x90u, 0xE0u, 0x00u, 0x00u, 0x00u // call [rax+0xE0]
            };
            static constexpr uint8_t kFedMask[] = {
                1,1,1, 1,1, 1,1,1, 1,1,1, 1,1,1,1,1,1
            };
            const uintptr_t h_fed = FindPatternInSpan(fn_addr + 0x4E0u, 0xA0u, kFedPat, kFedMask, sizeof(kFedPat));
            uint8_t tail_chk[4]{};
            if (h_fed && eng::patch::SafeReadBytes(h_fed + 0x23u, tail_chk, 4u) &&
                tail_chk[0] == 0x8Bu && tail_chk[1] == 0xC3u && tail_chk[2] == 0xEBu) {
                const uintptr_t epilogue_va = (h_fed + 0x23u) + 4u + static_cast<int8_t>(tail_chk[3]);
                const uintptr_t jge_va      = h_fed + 5u + 0x22u;
                bool is_near = false;
                uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(h_fed, 48u, &is_near));
                if (stub && is_near) {
                    uint8_t* p = stub;
                    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xEDu;
                    *p++ = 0x75u; *p++ = 0x07u;
                    *p++ = 0x8Bu; *p++ = 0xC3u;
                    if (EmitRel32Jmp(p, epilogue_va)) {
                        // slow: cmp ebx, 1 (83 FB 01); jl +5 (7C 05); jmp jge_va; jmp h_fed+5
                        *p++ = 0x83u; *p++ = 0xFBu; *p++ = 0x01u;
                        *p++ = 0x7Cu; *p++ = 0x05u;
                        if (EmitRel32Jmp(p, jge_va) &&
                            EmitRel32Jmp(p, h_fed + 5u) &&
                            eng::patch::InstallRawNear5Jump("N9.DeadFedVoteSkip", h_fed, kFedPat, 5u, stub)) {
                            g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                        }
                    }
                }
            }
        }

        HookFn("N9.CalcDiploAcc",
               host_base,
               sigs.rva_calc_diplo_acc_fn,
               sigs.near_calc_diplo_acc_fn,
               reinterpret_cast<void*>(&DetourCalcDiploAcc),
               reinterpret_cast<void**>(&g_orig_calc_diplo_acc));
    }

    if (sigs.rva_diplo_will_accept_fn && sigs.near_diplo_will_accept_fn >= 5u) {
        const uintptr_t wa_addr = host_base + sigs.rva_diplo_will_accept_fn;
        static constexpr uint8_t kCmpPat[]  = { 0x80u, 0x3Du, 0, 0, 0, 0, 0x00u };
        static constexpr uint8_t kCmpMask[] = { 1, 1, 0, 0, 0, 0, 1 };
        const uintptr_t h1 = FindPatternInSpan(wa_addr, 0x40u, kCmpPat, kCmpMask, sizeof(kCmpPat));
        uintptr_t f1_va = 0u;
        uintptr_t f2_va = 0u;
        if (h1 && DecodeRel32Target(h1, 7u, 2u, &f1_va)) {
            g_n9_wa_flag1_ptr = reinterpret_cast<const uint8_t*>(f1_va);
            const uintptr_t h2 = FindPatternInSpan(wa_addr + 0x80u, 0x60u, kCmpPat, kCmpMask, sizeof(kCmpPat));
            if (h2 && DecodeRel32Target(h2, 7u, 2u, &f2_va)) {
                g_n9_wa_flag2_ptr = reinterpret_cast<const uint8_t*>(f2_va);
            }
        }
        HookFn("U8.DiploWillAccept",
               host_base,
               sigs.rva_diplo_will_accept_fn,
               sigs.near_diplo_will_accept_fn,
               reinterpret_cast<void*>(&DetourDiploWillAccept),
               reinterpret_cast<void**>(&g_orig_diplo_will_accept));
    }

    if (sigs.rva_diplo_res_agr_acc_fn) {
        const uintptr_t ra_addr = host_base + sigs.rva_diplo_res_agr_acc_fn;
        PatchDiploFnZeroTooltipBranches("N9.ResAgrZeroTip", ra_addr, 0xD00u, false);
        PatchDiploExtraZeroTooltipLocs("N9.ResAgrPersZeroTip", "N9.ResAgrTechZeroTip", ra_addr, 0xD00u);

        // Research Agreement exact bound-pruning at 0x0CA3700 (skipping 2x 0x08FE360 when tech diff cannot flip accept/reject)
        if (g_n9_fn_post_extra_mod && g_n9_fn_post_action_mod && sigs.rva_diplo_dist_factor_fn) {
            static constexpr uint8_t kRaSitePat[] = {
                0x49u, 0x8Du, 0x8Eu, 0xA0u, 0x1Au, 0x00u, 0x00u, // lea rcx, [r14+0x1AA0]
                0x41u, 0xB1u, 0x03u,                             // mov r9b, 3
                0x41u, 0xB0u, 0x01u,                             // mov r8b, 1
                0x48u, 0x8Bu, 0xD7u,                             // mov rdx, rdi
                0xE8u                                            // call 0x08FE360
            };
            static constexpr uint8_t kRaSiteMask[] = {
                1,1,1,1,1,1,1, 1,1,1, 1,1,1, 1,1,1, 1
            };
            static constexpr uint8_t kCapPat[] = {
                0x44u, 0x8Bu, 0x3Du, 0, 0, 0, 0, // mov r15d, [rip+min_cap]
                0x45u, 0x3Bu, 0xE7u,             // cmp r12d, r15d
                0x7Cu, 0x12u,                    // jl +0x12
                0x45u, 0x8Bu, 0xFCu,             // mov r15d, r12d
                0x44u, 0x3Bu, 0x25u, 0, 0, 0, 0  // cmp r12d, [rip+max_cap]
            };
            static constexpr uint8_t kCapMask[] = {
                1,1,1,0,0,0,0, 1,1,1, 1,1, 1,1,1, 1,1,1,0,0,0,0
            };
            uint8_t kSkipPat[] = {
                0x4Cu, 0x8Bu, 0xA5u, 0xD8u, 0x00u, 0x00u, 0x00u, // mov r12, [rbp+0xD8]
                0x49u, 0x8Bu, 0x8Eu, 0x88u, 0x38u, 0x00u, 0x00u  // mov rcx, [r14+0x3888+delta]
            };
            const uint32_t off_pers = 0x3888u + g_country_hi_delta;
            std::memcpy(kSkipPat + 10u, &off_pers, 4u);
            static constexpr uint8_t kSkipMask[] = {
                1,1,1,1,1,1,1, 1,1,1,1,1,1,1
            };
            static constexpr uint8_t kDistMultPat[] = {
                0x4Cu, 0x8Bu, 0x05u, 0, 0, 0, 0, // mov r8, [rip+dist_mult]
                0x48u, 0x8Du, 0x95u              // lea rdx, [rbp+disp32]
            };
            static constexpr uint8_t kDistMultMask[] = { 1,1,1,0,0,0,0, 1,1,1 };

            const uintptr_t h_site = FindPatternInSpan(ra_addr + 0x880u, 0xE0u, kRaSitePat, kRaSiteMask, sizeof(kRaSitePat));
            const uintptr_t h_cap  = h_site ? FindPatternInSpan(h_site + 0x150u, 0x80u, kCapPat, kCapMask, sizeof(kCapPat)) : 0u;
            const uintptr_t h_skip = h_cap  ? FindPatternInSpan(h_cap + 0x100u, 0x80u, kSkipPat, kSkipMask, sizeof(kSkipPat)) : 0u;
            const uintptr_t h_dm   = h_skip ? FindPatternInSpan(h_skip + 0x90u, 0x80u, kDistMultPat, kDistMultMask, sizeof(kDistMultPat)) : 0u;

            uintptr_t min_va = 0u, max_va = 0u, dm_va = 0u;
            if (h_site && h_cap && h_skip && h_dm &&
                DecodeRel32Target(h_cap, 7u, 3u, &min_va) &&
                DecodeRel32Target(h_cap + 15u, 7u, 3u, &max_va) &&
                DecodeRel32Target(h_dm, 7u, 3u, &dm_va)) {
                g_n9_ra_min_cap_ptr   = reinterpret_cast<const int32_t*>(min_va);
                g_n9_ra_max_cap_ptr   = reinterpret_cast<const int32_t*>(max_va);
                g_n9_ra_dist_mult_ptr = reinterpret_cast<const int64_t*>(dm_va);
                g_n9_ra_dist_fn_va    = host_base + sigs.rva_diplo_dist_factor_fn;

                bool is_near = false;
                uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(h_site, 96u, &is_near));
                if (stub && is_near) {
                    uint8_t* p = stub;
                    static constexpr uint8_t kCallPrune[] = {
                        0x89u, 0xF1u,                                     // mov ecx, esi
                        0x48u, 0x89u, 0xFAu,                              // mov rdx, rdi
                        0x4Du, 0x89u, 0xF0u,                              // mov r8, r14
                        0x4Cu, 0x8Bu, 0x8Du, 0xD8u, 0x00u, 0x00u, 0x00u,  // mov r9, [rbp+0xD8]
                        0x48u, 0x83u, 0xECu, 0x20u,                       // sub rsp, 0x20
                        0x48u, 0xB8u                                      // mov rax, imm64
                    };
                    std::memcpy(p, kCallPrune, sizeof(kCallPrune));
                    p += sizeof(kCallPrune);
                    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&HelperPruneResAgrTech);
                    std::memcpy(p, &helper_va, 8u);
                    p += 8u;
                    static constexpr uint8_t kPostCall[] = {
                        0xFFu, 0xD0u,               // call rax
                        0x48u, 0x83u, 0xC4u, 0x20u, // add rsp, 0x20
                        0x48u, 0x89u, 0xC2u,        // mov rdx, rax
                        0x48u, 0xC1u, 0xEAu, 0x20u, // shr rdx, 32
                        0x85u, 0xD2u,               // test edx, edx
                        0x74u, 0x07u,               // jz slow_path (+2 mov +5 jmp)
                        0x89u, 0xC6u                // mov esi, eax
                    };
                    std::memcpy(p, kPostCall, sizeof(kPostCall));
                    p += sizeof(kPostCall);
                    if (EmitRel32Jmp(p, h_skip)) {
                        // slow_path: replay `lea rcx, [r14+0x1AA0]` (7B) + `jmp h_site+7`
                        std::memcpy(p, kRaSitePat, 7u);
                        p += 7u;
                        if (EmitRel32Jmp(p, h_site + 7u) &&
                            eng::patch::InstallRawNear5Jump("N9.ResAgrTechBoundPrune", h_site, kRaSitePat, 7u, stub)) {
                            g_n9_ra_prune_installed = true;
                            g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                        }
                    }
                }
            }
        }
    }
    if (sigs.rva_diplo_def_pact_acc_fn) {
        const uintptr_t dp_addr = host_base + sigs.rva_diplo_def_pact_acc_fn;
        PatchDiploFnZeroTooltipBranches("N9.DefPactZeroTip", dp_addr, 0xD00u, false);
        PatchDiploExtraZeroTooltipLocs("N9.DefPactPersZeroTip", nullptr, dp_addr, 0xD00u);
    }
    if (sigs.rva_diplo_other_acc_fn) {
        const uintptr_t do_addr = host_base + sigs.rva_diplo_other_acc_fn;
        PatchDiploFnZeroTooltipBranches("N9.DiploOtherZeroTip", do_addr, 0xB00u, true);
        PatchDiploExtraZeroTooltipLocs("N9.DiploOtherPersZeroTip", nullptr, do_addr, 0xB00u);
    }

    // Diplomatic Distance Factor single-lookup fusion (0x00C9C940)
    if (sigs.rva_diplo_dist_factor_fn && sigs.near_diplo_dist_factor_fn >= 5u &&
        sigs.rva_country_pool_ptr && sigs.rva_null_country_ptr &&
        sigs.rva_null_rel_holder_ptr && sigs.rva_country_rel_lookup &&
        sigs.rva_gamerules_ptr && sigs.rva_rules_has_borders_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_diplo_dist_factor_fn;
        uint8_t kDdfPat1[] = {
            0x48u, 0x8Bu, 0xAFu, 0x20u, 0x33u, 0x00u, 0x00u,
            0x48u, 0x8Bu, 0x8Du, 0x10u, 0x2Fu, 0x00u, 0x00u
        };
        const uint32_t off_3320 = 0x3320u + g_country_hi_delta;
        const uint32_t off_2f10 = 0x2F10u + g_country_hi_delta;
        std::memcpy(kDdfPat1 + 3u,  &off_3320, 4u);
        std::memcpy(kDdfPat1 + 10u, &off_2f10, 4u);
        static constexpr uint8_t kDdfPat2[] = {
            0x8Bu, 0x88u, 0x20u, 0x01u, 0x00u, 0x00u,
            0xC1u, 0xE9u, 0x04u, 0xF6u, 0xC1u, 0x01u
        };
        static constexpr uint8_t kM14[14] = { 1,1,1,1,1,1,1, 1,1,1,1,1,1,1 };
        static constexpr uint8_t kM12[12] = { 1,1,1,1,1,1, 1,1,1, 1,1,1 };
        if (FindPatternInSpan(fn_addr + 0x80u, 0x60u, kDdfPat1, kM14, sizeof(kDdfPat1)) &&
            FindPatternInSpan(fn_addr + 0xC0u, 0x50u, kDdfPat2, kM12, sizeof(kDdfPat2))) {
            g_ddf_country_pool_slot    = host_base + sigs.rva_country_pool_ptr;
            g_ddf_null_country_slot    = host_base + sigs.rva_null_country_ptr;
            g_ddf_null_rel_holder_slot = host_base + sigs.rva_null_rel_holder_ptr;
            g_ddf_gamerules_slot       = host_base + sigs.rva_gamerules_ptr;
            g_ddf_fn_rel_lookup        = reinterpret_cast<FnDdfRelLookup>(host_base + sigs.rva_country_rel_lookup);
            g_ddf_fn_has_borders       = reinterpret_cast<FnDdfHasBorders>(host_base + sigs.rva_rules_has_borders_fn);
            HookFn("N9.DiploDistFactor",
                   host_base,
                   sigs.rva_diplo_dist_factor_fn,
                   sigs.near_diplo_dist_factor_fn,
                   reinterpret_cast<void*>(&DetourDiploDistFactor),
                   reinterpret_cast<void**>(&g_orig_diplo_dist_factor));
        }
    }
}

// Mod DAG empty-skip, fleet movement calc early-out, and apply-movement duplicate-call skip.
using FnModDagDispatch = void(__fastcall*)(uint8_t* mgr, int32_t* out_counter);
using FnFleetMovCalc   = void(__fastcall*)(uint8_t* fleet_mov);

FnModDagDispatch g_orig_mod_dag_dispatch = nullptr;
FnFleetMovCalc   g_orig_fleet_mov_calc   = nullptr;

void __fastcall DetourModDagDispatch(uint8_t* mgr, int32_t* out_counter) noexcept {
    if (mgr) {
        const uint8_t* graph = *reinterpret_cast<const uint8_t* const*>(mgr + 8u);
        if (graph && *reinterpret_cast<const int32_t*>(graph + 0x7Cu) <= 0) {
            thread_local uint32_t t_n10_dag_acc = 0u;
            BumpStatCold4096(g_stat_n10, t_n10_dag_acc);
            return;
        }
    }
    g_orig_mod_dag_dispatch(mgr, out_counter);
}

void __fastcall DetourFleetMovCalc(uint8_t* fleet_mov) noexcept {
    if (fleet_mov) {
        const uint8_t* fleet = *reinterpret_cast<const uint8_t* const*>(fleet_mov + 8u);
        if (fleet) {
            const uint32_t flags = *reinterpret_cast<const uint32_t*>(fleet + 0x1268u);
            if ((flags & 0x220u) != 0x200u) {
                thread_local uint32_t t_n10_fm_acc = 0u;
                BumpStatCold4096(g_stat_n10, t_n10_fm_acc);
                return;
            }
            const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
            if (ship_cnt != 0) {
                const int32_t mia_or_done = *reinterpret_cast<const int32_t*>(fleet + 0x134Cu);
                const int32_t sub_cnt     = *reinterpret_cast<const int32_t*>(fleet + 0x1340u);
                if (mia_or_done > 0 && mia_or_done >= (ship_cnt - sub_cnt)) {
                    thread_local uint32_t t_n10_fm_acc = 0u;
                    BumpStatCold4096(g_stat_n10, t_n10_fm_acc);
                    return;
                }
            }
        }
    }
    g_orig_fleet_mov_calc(fleet_mov);
}

void InstallN10(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (sigs.rva_mod_dag_dispatch_fn && sigs.near_mod_dag_dispatch_fn >= 5u) {
        HookFn("N10.ModDagDispatch",
               host_base,
               sigs.rva_mod_dag_dispatch_fn,
               sigs.near_mod_dag_dispatch_fn,
               reinterpret_cast<void*>(&DetourModDagDispatch),
               reinterpret_cast<void**>(&g_orig_mod_dag_dispatch));
    }

    if (sigs.rva_fleet_mov_calc_fn && sigs.near_fleet_mov_calc_fn >= 5u) {
        HookFn("N10.FleetMovCalc",
               host_base,
               sigs.rva_fleet_mov_calc_fn,
               sigs.near_fleet_mov_calc_fn,
               reinterpret_cast<void*>(&DetourFleetMovCalc),
               reinterpret_cast<void**>(&g_orig_fleet_mov_calc));
    }

    // Eliminate duplicate pure call inside rva_fleet_apply_mov_fn without touching
    // any existing patches at +0x15 or +0x1B1.
    if (sigs.rva_fleet_apply_mov_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_fleet_apply_mov_fn;
        // Pattern at +0xF9: 48 8B CB E8 ?? ?? ?? ?? 84 C0 74 5D 83 BB 88 01 00 00 FF 75 54
        static constexpr uint8_t kDupPat[] = {
            0x48u, 0x8Bu, 0xCBu, 0xE8u, 0, 0, 0, 0,
            0x84u, 0xC0u, 0x74u, 0x5Du,
            0x83u, 0xBBu, 0x88u, 0x01u, 0x00u, 0x00u, 0xFFu,
            0x75u, 0x54u
        };
        static constexpr uint8_t kDupMask[] = {
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1,
            1, 1
        };
        const uintptr_t hit = FindPatternInSpan(fn_addr + 0xB0u, 0x100u, kDupPat, kDupMask, sizeof(kDupPat));
        if (hit) {
            uintptr_t call1_tgt = 0u;
            uintptr_t call2_tgt = 0u;
            // Second identical call is at hit + 0x69 (74 5D target = hit + 12 + 0x5D = hit + 0x69)
            const uintptr_t site2 = hit + 0x69u;
            uint8_t site2_bytes[12] = {};
            if (DecodeCallE8Target(hit + 3u, &call1_tgt) &&
                eng::patch::SafeReadBytes(site2 - 2u, site2_bytes, sizeof(site2_bytes)) &&
                site2_bytes[0] == 0xEBu && // jmp short before site2 (at site2 - 2)
                site2_bytes[2] == 0x48u && site2_bytes[3] == 0x8Bu && site2_bytes[4] == 0xCBu &&
                site2_bytes[5] == 0xE8u &&
                site2_bytes[10] == 0x84u && site2_bytes[11] == 0xC0u &&
                DecodeCallE8Target(site2 + 3u, &call2_tgt) &&
                call1_tgt == call2_tgt) {
                // Skip second call: je +0x5D -> +0x69 (post-check), jne +0x54 -> +0x52 (true branch).
                const uint8_t exp1[2] = { 0x74u, 0x5Du };
                const uint8_t pat1[2] = { 0x74u, 0x69u };
                const uint8_t exp2[2] = { 0x75u, 0x54u };
                const uint8_t pat2[2] = { 0x75u, 0x52u };
                if (eng::patch::InstallCodeBytesPatch("N10.FleetApplyMovDup1", hit + 10u, exp1, pat1, 2u)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
                if (eng::patch::InstallCodeBytesPatch("N10.FleetApplyMovDup2", hit + 19u, exp2, pat2, 2u)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }
}

// Casus Belli Manager Early-Out + 10-Byte In-Place Concrete IsValid Devirt
// (rva_cb_mgr_update_fn + rva_dec_potential_fn)
using FnCbMgrUpdate = void(__fastcall*)(uint8_t* cb_mgr, void* arg2, void* arg3, void* arg4, uint8_t arg5);

FnCbMgrUpdate g_orig_cb_mgr_update = nullptr;

void __fastcall DetourCbMgrUpdate(uint8_t* cb_mgr, void* arg2, void* arg3, void* arg4, uint8_t arg5) noexcept {
    if (cb_mgr && *reinterpret_cast<const int32_t*>(cb_mgr + 0x7Cu) <= 0) {
        const uint8_t* country_a = *reinterpret_cast<const uint8_t* const*>(cb_mgr + 0x10u);
        const uint8_t* ctype = country_a ? *reinterpret_cast<const uint8_t* const*>(country_a + 0x2EE8u + g_country_hi_delta) : nullptr;
        if (ctype && (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u)) >> 27u) & 1u) == 0u) {
            thread_local uint32_t t_n11_acc = 0u;
            BumpStatCold4096(g_stat_n11, t_n11_acc);
            return;
        }
    }
    g_orig_cb_mgr_update(cb_mgr, arg2, arg3, arg4, arg5);
}

// Devirtualizes verified 10B NullCountry IsValid() vcalls into 10B `cmp reg, [rip+null]; setne al`.
void ScanAndDevirtNullCountryIsValid(const char* tag,
                                     uintptr_t fn_addr,
                                     size_t scan_len,
                                     uintptr_t null_country_slot) noexcept {
    if (!fn_addr || !null_country_slot || scan_len > 0x1000u) return;
    uint8_t buf[0x1000];
    if (!eng::patch::SafeReadBytes(fn_addr, buf, scan_len)) return;

    for (size_t i = 0u; i + 19u <= scan_len; ++i) {
        // Pattern A (rcx): 48 8B 0D <disp32> | 48 83 C1 18 48 8B 01 FF 50 08 | 84 C0
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x0Du &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x83u && buf[i + 9u] == 0xC1u && buf[i + 10u] == 0x18u &&
            buf[i + 11u] == 0x48u && buf[i + 12u] == 0x8Bu && buf[i + 13u] == 0x01u &&
            buf[i + 14u] == 0xFFu && buf[i + 15u] == 0x50u && buf[i + 16u] == 0x08u &&
            buf[i + 17u] == 0x84u && buf[i + 18u] == 0xC0u) {
            uintptr_t loaded_slot = 0u;
            if (DecodeRel32Target(fn_addr + i, 7u, 3u, &loaded_slot) && loaded_slot == null_country_slot) {
                const uintptr_t patch_addr = fn_addr + i + 7u;
                const intptr_t disp = static_cast<intptr_t>(null_country_slot) - static_cast<intptr_t>(patch_addr + 7u);
                if (disp >= INT32_MIN && disp <= INT32_MAX) {
                    const int32_t d = static_cast<int32_t>(disp);
                    uint8_t patch[10] = { 0x48u, 0x3Bu, 0x0Du, 0, 0, 0, 0, 0x0Fu, 0x95u, 0xC0u };
                    std::memcpy(patch + 3u, &d, 4u);
                    if (eng::patch::InstallCodeBytesPatch(tag, patch_addr, buf + i + 7u, patch, 10u)) {
                        g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
        // Pattern B (rsi): 48 8B 35 <disp32> | 48 8D 4E 18 48 8B 01 FF 50 08 | 84 C0
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x35u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Du && buf[i + 9u] == 0x4Eu && buf[i + 10u] == 0x18u &&
            buf[i + 11u] == 0x48u && buf[i + 12u] == 0x8Bu && buf[i + 13u] == 0x01u &&
            buf[i + 14u] == 0xFFu && buf[i + 15u] == 0x50u && buf[i + 16u] == 0x08u &&
            buf[i + 17u] == 0x84u && buf[i + 18u] == 0xC0u) {
            uintptr_t loaded_slot = 0u;
            if (DecodeRel32Target(fn_addr + i, 7u, 3u, &loaded_slot) && loaded_slot == null_country_slot) {
                const uintptr_t patch_addr = fn_addr + i + 7u;
                const intptr_t disp = static_cast<intptr_t>(null_country_slot) - static_cast<intptr_t>(patch_addr + 7u);
                if (disp >= INT32_MIN && disp <= INT32_MAX) {
                    const int32_t d = static_cast<int32_t>(disp);
                    uint8_t patch[10] = { 0x48u, 0x3Bu, 0x35u, 0, 0, 0, 0, 0x0Fu, 0x95u, 0xC0u };
                    std::memcpy(patch + 3u, &d, 4u);
                    if (eng::patch::InstallCodeBytesPatch(tag, patch_addr, buf + i + 7u, patch, 10u)) {
                        g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
    }
}

void InstallN11(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (sigs.rva_cb_mgr_update_fn && sigs.near_cb_mgr_update_fn >= 5u) {
        HookFn("N11.CbMgrUpdate",
               host_base,
               sigs.rva_cb_mgr_update_fn,
               sigs.near_cb_mgr_update_fn,
               reinterpret_cast<void*>(&DetourCbMgrUpdate),
               reinterpret_cast<void**>(&g_orig_cb_mgr_update));
    }

    // Discover null_country_slot 100% 0-RVA (prefer N5 decoded slot, fallback to dec_potential scan)
    uintptr_t null_country_slot = g_n5_null_country_slot;
    if (!null_country_slot && sigs.rva_dec_potential_fn) {
        const uintptr_t dp_addr = host_base + sigs.rva_dec_potential_fn;
        static constexpr uint8_t kPat[] = {
            0x48u, 0x8Bu, 0x35u, 0, 0, 0, 0,
            0x48u, 0x8Du, 0x4Eu, 0x18u,
            0x48u, 0x8Bu, 0x01u, 0xFFu, 0x50u, 0x08u
        };
        static constexpr uint8_t kMask[] = { 1,1,1,0,0,0,0, 1,1,1,1, 1,1,1,1,1,1 };
        const uintptr_t h = FindPatternInSpan(dp_addr, 0x200u, kPat, kMask, sizeof(kPat));
        if (h) DecodeRel32Target(h, 7u, 3u, &null_country_slot);
    }

    if (null_country_slot) {
        if (sigs.rva_cb_mgr_update_fn) {
            ScanAndDevirtNullCountryIsValid("N11.DevirtCbCountry",
                                            host_base + sigs.rva_cb_mgr_update_fn,
                                            0x900u,
                                            null_country_slot);
        }
        if (sigs.rva_dec_potential_fn) {
            ScanAndDevirtNullCountryIsValid("N11.DevirtDecCountry",
                                            host_base + sigs.rva_dec_potential_fn,
                                            0x300u,
                                            null_country_slot);
        }
    }
}

// Inter-system pathfinding suite: danger memo, equivalence-class path cache,
// gateway clique virtual hubs, passable-component pruning, and 8-landmark ALT A*.
constexpr int32_t kSgMaxTopoStars = 4096;
constexpr int32_t kSgMaxHubs      = 16;
constexpr int32_t kSgNumLandmarks = 8;
constexpr int64_t kSgAltInf       = (1LL << 60);

struct ScopedBoolFlag {
    bool& flag;
    explicit ScopedBoolFlag(bool& f) noexcept : flag(f) { flag = true; }
    ~ScopedBoolFlag() noexcept { flag = false; }
    ScopedBoolFlag(const ScopedBoolFlag&) = delete;
    ScopedBoolFlag& operator=(const ScopedBoolFlag&) = delete;
};

// IsDangerousForCountry (0x00974240) & CanEnterSystemNavCheck (0x00F82D90)
using FnIsDangerousForCountry  = uint8_t(__fastcall*)(const uint8_t* star, const uint8_t* country, uint8_t check_ai, int32_t cloak_str);
using FnCanEnterSystemNavCheck = int32_t(__fastcall*)(const uint8_t* dst_star, const uint8_t* nav);
using FnTooStrongForFleet      = uint8_t(__fastcall*)(const uint8_t* dst_star, const uint8_t* fleet);
using FnCountryStarPred        = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* dst_star);

FnIsDangerousForCountry  g_orig_is_dangerous_country   = nullptr;
FnIsDangerousForCountry  g_t1_fn_is_dangerous_fallback = nullptr;
FnCanEnterSystemNavCheck g_orig_can_enter_sys_nav      = nullptr;
FnTooStrongForFleet      g_t1_fn_too_strong            = nullptr;
FnCountryStarPred        g_t1_fn_sys_unexplored        = nullptr;
FnCountryStarPred        g_t1_fn_sys_restricted        = nullptr;

struct T1DangerTlsSlot {
    uint64_t       epoch     = 0u;
    const uint8_t* country   = nullptr;
    int32_t        cloak_str = 0;
    uint8_t        check_ai  = 0u;
    uint8_t        pad[3]{};
    uint64_t       known[64]{};
    uint64_t       danger[64]{};
};

struct T1DangerTlsCache {
    static constexpr uint32_t kSlots = 128u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    T1DangerTlsSlot* slots = nullptr;

    ~T1DangerTlsCache() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline T1DangerTlsSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) T1DangerTlsSlot[kSlots]();
        return slots;
    }
};

struct alignas(64) T1DangerL2Slot {
    std::atomic<uint64_t> ep_state{0ull}; // 0=empty, odd=claiming/clearing, even=(ep63<<1) ready
    const uint8_t*        country   = nullptr;
    int32_t               cloak_str = 0;
    uint8_t               check_ai  = 0u;
    uint8_t               pad[3]{};
    std::atomic<uint64_t> known[64]{};
    std::atomic<uint64_t> danger[64]{};
};

alignas(64) T1DangerL2Slot g_t1_l2[2][128]{};
thread_local T1DangerTlsCache t_t1_danger_tls;

struct T1FindPathMemo {
    uint32_t       in_findpath = 0u;
    uint32_t       cur_gen     = 0u;
    const uint8_t* country     = nullptr;
    int32_t        cloak_str   = 0;
    uint32_t       word_gen[64]{};
    uint64_t       known[64]{};
    uint64_t       danger[64]{};

    __forceinline void Begin(const uint8_t* cty, int32_t cloak) noexcept {
        if (in_findpath == 0u) {
            ++cur_gen;
            if (cur_gen == 0u) {
                std::memset(word_gen, 0, sizeof(word_gen));
                cur_gen = 1u;
            }
            country   = cty;
            cloak_str = cloak;
        }
        ++in_findpath;
    }

    __forceinline void End() noexcept {
        if (in_findpath > 0u) {
            --in_findpath;
            if (in_findpath == 0u) {
                country   = nullptr;
                cloak_str = 0;
            }
        }
    }
};

thread_local T1FindPathMemo t_t1_fp_memo;

struct T1FindPathScope {
    bool active = false;
    T1FindPathScope(bool enable, const uint8_t* country, int32_t cloak) noexcept {
        if (enable && country) {
            t_t1_fp_memo.Begin(country, cloak);
            active = true;
        }
    }
    ~T1FindPathScope() noexcept {
        if (active) {
            t_t1_fp_memo.End();
        }
    }
    T1FindPathScope(const T1FindPathScope&) = delete;
    T1FindPathScope& operator=(const T1FindPathScope&) = delete;
};

__forceinline uint64_t HashT1DangerKey(const uint8_t* country, uint8_t check_ai, int32_t cloak_str) noexcept {
    return MixHash64(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(country))) ^
           MixHash64((static_cast<uint64_t>(static_cast<uint32_t>(cloak_str)) << 8u) |
                     static_cast<uint64_t>(check_ai));
}

uint8_t __fastcall DetourIsDangerousForCountry(const uint8_t* star,
                                               const uint8_t* country,
                                               uint8_t check_ai,
                                               int32_t cloak_str) noexcept {
    if (star != nullptr && country != nullptr && g_t123_enabled.load(std::memory_order_relaxed)) {
        const uint32_t star_id = *reinterpret_cast<const uint32_t*>(star + 8u) & 0xFFFFu;
        if (star_id < static_cast<uint32_t>(kSgMaxTopoStars)) {
            const uint32_t w   = star_id >> 6u;
            const uint64_t bit = 1ull << (star_id & 63u);

            // Mode A: Inside read-only ParallelFor (TLS 128-slot L1 + Shared 128-slot lock-free L2)
            if (stellaris_deep::IsInReadOnlyParForContext()) {
                const uint64_t ep = GetHostileCacheEpoch();
                const uint64_t h  = HashT1DangerKey(country, check_ai, cloak_str);
                T1DangerTlsSlot* tls_tbl = t_t1_danger_tls.Ensure();
                if (tls_tbl) {
                    T1DangerTlsSlot& l1 = tls_tbl[static_cast<uint32_t>(h) & T1DangerTlsCache::kMask];
                    if (l1.epoch == ep &&
                        l1.country == country &&
                        l1.cloak_str == cloak_str &&
                        l1.check_ai == check_ai) {
                        if ((l1.known[w] & bit) != 0ull) {
                            thread_local uint32_t t_t1_acc = 0u;
                            BumpStatCold4096(g_stat_t1, t_t1_acc);
                            return ((l1.danger[w] & bit) != 0ull) ? 1u : 0u;
                        }
                    } else {
                        l1.epoch     = ep;
                        l1.country   = country;
                        l1.cloak_str = cloak_str;
                        l1.check_ai  = check_ai;
                        std::memset(l1.known, 0, sizeof(l1.known));
                        std::memset(l1.danger, 0, sizeof(l1.danger));
                    }

                    // Probe shared 2-bank x 128-slot lock-free tri-state L2 (bank matches ep & 1)
                    const uint64_t ep63      = ep & 0x7FFFFFFFFFFFFFFFull;
                    const uint64_t ready_tag = ep63 << 1u;
                    const uint64_t init_tag  = ready_tag | 1ull;
                    const uint32_t bank      = static_cast<uint32_t>(ep & 1ull);
                    T1DangerL2Slot& l2 = g_t1_l2[bank][static_cast<uint32_t>(h >> 5u) & 127u];
                    if (ready_tag != 0ull && l2.ep_state.load(std::memory_order_acquire) == ready_tag) {
                        std::atomic_thread_fence(std::memory_order_acquire);
                        if (l2.country == country &&
                            l2.cloak_str == cloak_str &&
                            l2.check_ai == check_ai) {
                            // Strictly load known[w] BEFORE danger[w]
                            const uint64_t k = l2.known[w].load(std::memory_order_acquire);
                            if ((k & bit) != 0ull) {
                                const uint64_t d = l2.danger[w].load(std::memory_order_acquire);
                                std::atomic_thread_fence(std::memory_order_acquire);
                                if (l2.ep_state.load(std::memory_order_acquire) == ready_tag) {
                                    const uint8_t res = ((d & bit) != 0ull) ? 1u : 0u;
                                    if (res != 0u) l1.danger[w] |= bit;
                                    l1.known[w] |= bit;
                                    thread_local uint32_t t_t1_acc = 0u;
                                    BumpStatCold4096(g_stat_t1, t_t1_acc);
                                    return res;
                                }
                            }
                        }
                    }

                    // Miss in both L1 and L2: compute outside any lock
                    const uint8_t res = g_orig_is_dangerous_country(star, country, check_ai, cloak_str);
                    if (res != 0u) l1.danger[w] |= bit;
                    l1.known[w] |= bit;

                    // Populate shared 2-bank L2 (odd-bit clear CAS guarantees fetch_or never corrupts a newly cleared bank)
                    if (ready_tag != 0ull) {
                        uint64_t cur = l2.ep_state.load(std::memory_order_acquire);
                        if (cur != ready_tag) {
                            if ((cur & 1ull) == 0ull &&
                                l2.ep_state.compare_exchange_strong(cur, init_tag,
                                                                    std::memory_order_acq_rel,
                                                                    std::memory_order_relaxed)) {
                                for (uint32_t i = 0u; i < 64u; ++i) {
                                    l2.known[i].store(0ull, std::memory_order_relaxed);
                                    l2.danger[i].store(0ull, std::memory_order_relaxed);
                                }
                                l2.country   = country;
                                l2.cloak_str = cloak_str;
                                l2.check_ai  = check_ai;
                                if (res != 0u) l2.danger[w].store(bit, std::memory_order_relaxed);
                                l2.known[w].store(bit, std::memory_order_relaxed);
                                std::atomic_thread_fence(std::memory_order_release);
                                l2.ep_state.store(ready_tag, std::memory_order_release);
                            }
                        } else if (l2.country == country &&
                                   l2.cloak_str == cloak_str &&
                                   l2.check_ai == check_ai &&
                                   l2.ep_state.load(std::memory_order_acquire) == ready_tag) {
                            // Strictly publish danger[w] BEFORE known[w]
                            if (res != 0u) {
                                l2.danger[w].fetch_or(bit, std::memory_order_release);
                            }
                            l2.known[w].fetch_or(bit, std::memory_order_release);
                        }
                    }
                    return res;
                }
            } else if (t_t1_fp_memo.in_findpath > 0u &&
                       check_ai == 1u &&
                       t_t1_fp_memo.country == country &&
                       t_t1_fp_memo.cloak_str == cloak_str) {
                // Mode B: Outside ParFor, inside an active FindPath call (100% immutable per query)
                if (t_t1_fp_memo.word_gen[w] != t_t1_fp_memo.cur_gen) {
                    t_t1_fp_memo.word_gen[w] = t_t1_fp_memo.cur_gen;
                    t_t1_fp_memo.known[w]    = 0ull;
                    t_t1_fp_memo.danger[w]   = 0ull;
                }
                if ((t_t1_fp_memo.known[w] & bit) != 0ull) {
                    thread_local uint32_t t_t1_acc = 0u;
                    BumpStatCold4096(g_stat_t1, t_t1_acc);
                    return ((t_t1_fp_memo.danger[w] & bit) != 0ull) ? 1u : 0u;
                }
                const uint8_t res = g_orig_is_dangerous_country(star, country, check_ai, cloak_str);
                if (res != 0u) t_t1_fp_memo.danger[w] |= bit;
                t_t1_fp_memo.known[w] |= bit;
                return res;
            }
        }
    }
    return g_orig_is_dangerous_country(star, country, check_ai, cloak_str);
}

int32_t __fastcall DetourCanEnterSystemNavCheck(const uint8_t* dst_star, const uint8_t* nav) noexcept {
    if (!dst_star || !nav || !g_t1_fn_too_strong || !g_t1_fn_sys_unexplored || !g_t1_fn_sys_restricted) {
        return g_orig_can_enter_sys_nav(dst_star, nav);
    }
    const uint32_t flags   = *reinterpret_cast<const uint32_t*>(nav + 0x1Cu);
    const uint8_t* country = *reinterpret_cast<const uint8_t* const*>(nav + 0x08u);
    const int32_t  cloak   = *reinterpret_cast<const int32_t*>(nav + 0x18u);
    const uint8_t* fleet   = *reinterpret_cast<const uint8_t* const*>(nav + 0x00u);
    const bool want_b1 = (flags & 0x02u) != 0u;
    const bool want_b6 = ((flags & 0x40u) != 0u) && (fleet != nullptr);
    if (want_b1 || want_b6) {
        const uint8_t dang = g_orig_is_dangerous_country
            ? DetourIsDangerousForCountry(dst_star, country, 1u, cloak)
            : g_t1_fn_is_dangerous_fallback(dst_star, country, 1u, cloak);
        if (dang != 0u) {
            if (want_b1) return 2;
            if (g_t1_fn_too_strong(dst_star, fleet) != 0u) return 2;
        }
    }
    if ((flags & 0x01u) == 0u && g_t1_fn_sys_unexplored(country, dst_star) != 0u) return 2;
    if (g_t1_fn_sys_restricted(country, dst_star) != 0u) return 2;
    return 0;
}

void InstallT1(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (sigs.rva_is_dangerous_country_fn && sigs.near_is_dangerous_country_fn >= 5u) {
        HookFn("T1.IsDangerousForCountry",
               host_base,
               sigs.rva_is_dangerous_country_fn,
               sigs.near_is_dangerous_country_fn,
               reinterpret_cast<void*>(&DetourIsDangerousForCountry),
               reinterpret_cast<void**>(&g_orig_is_dangerous_country));
    }

    if (sigs.rva_can_enter_sys_nav_fn && sigs.near_can_enter_sys_nav_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_can_enter_sys_nav_fn;
        // Optional fallback IsDangerousForCountry call: 41 B0 01 48 8B D6 E8 ?? ?? ?? ?? 84 C0
        {
            static constexpr uint8_t p[] = {
                0x41u, 0xB0u, 0x01u, 0x48u, 0x8Bu, 0xD6u, 0xE8u, 0, 0, 0, 0, 0x84u, 0xC0u
            };
            static constexpr uint8_t m[] = { 1,1,1, 1,1,1, 1,0,0,0,0, 1,1 };
            const uintptr_t h = FindPatternInSpan(fn_addr, 0x50u, p, m, sizeof(p));
            uintptr_t va = 0u;
            if (h && DecodeCallE8Target(h + 6u, &va)) {
                g_t1_fn_is_dangerous_fallback = reinterpret_cast<FnIsDangerousForCountry>(va);
            }
        }
        // IsSystemTooStrongForFleet: 48 8B 13 48 8B CF E8 ?? ?? ?? ?? 84 C0
        uintptr_t ts_va = 0u;
        {
            static constexpr uint8_t p[] = {
                0x48u, 0x8Bu, 0x13u, 0x48u, 0x8Bu, 0xCFu, 0xE8u, 0, 0, 0, 0, 0x84u, 0xC0u
            };
            static constexpr uint8_t m[] = { 1,1,1, 1,1,1, 1,0,0,0,0, 1,1 };
            const uintptr_t h = FindPatternInSpan(fn_addr, 0xA0u, p, m, sizeof(p));
            if (!h || !DecodeCallE8Target(h + 6u, &ts_va)) return;
        }
        // CCountry::IsSystemUnexplored: F6 43 1C 01 75 ?? 48 8B D7 48 8B CE E8 ?? ?? ?? ?? 84 C0
        uintptr_t un_va = 0u;
        uintptr_t h_un  = 0u;
        {
            static constexpr uint8_t p[] = {
                0xF6u, 0x43u, 0x1Cu, 0x01u, 0x75u, 0,
                0x48u, 0x8Bu, 0xD7u, 0x48u, 0x8Bu, 0xCEu,
                0xE8u, 0, 0, 0, 0, 0x84u, 0xC0u
            };
            static constexpr uint8_t m[] = {
                1,1,1,1, 1,0,
                1,1,1, 1,1,1,
                1,0,0,0,0, 1,1
            };
            h_un = FindPatternInSpan(fn_addr, 0xA0u, p, m, sizeof(p));
            if (!h_un || !DecodeCallE8Target(h_un + 12u, &un_va)) return;
        }
        // CCountry::IsSystemRestricted: 48 8B D7 48 8B CE E8 ?? ?? ?? ?? 84 C0 after h_un + 17
        uintptr_t rs_va = 0u;
        {
            static constexpr uint8_t p[] = {
                0x48u, 0x8Bu, 0xD7u, 0x48u, 0x8Bu, 0xCEu, 0xE8u, 0, 0, 0, 0, 0x84u, 0xC0u
            };
            static constexpr uint8_t m[] = { 1,1,1, 1,1,1, 1,0,0,0,0, 1,1 };
            const uintptr_t h = FindPatternInSpan(h_un + 17u, 0x30u, p, m, sizeof(p));
            if (!h || !DecodeCallE8Target(h + 6u, &rs_va)) return;
        }

        if (g_orig_is_dangerous_country || g_t1_fn_is_dangerous_fallback) {
            g_t1_fn_too_strong     = reinterpret_cast<FnTooStrongForFleet>(ts_va);
            g_t1_fn_sys_unexplored = reinterpret_cast<FnCountryStarPred>(un_va);
            g_t1_fn_sys_restricted = reinterpret_cast<FnCountryStarPred>(rs_va);
            HookFn("T1.CanEnterSystemNavCheck",
                   host_base,
                   sigs.rva_can_enter_sys_nav_fn,
                   sigs.near_can_enter_sys_nav_fn,
                   reinterpret_cast<void*>(&DetourCanEnterSystemNavCheck),
                   reinterpret_cast<void**>(&g_orig_can_enter_sys_nav));
        }
    }
}

// CStarGraph::FindPath Core Structures & Decoded Callees
struct StarGraphNode {
    const uint8_t* star_ptr;  // +0x00
    StarGraphNode* parent;    // +0x08
    int64_t        g_score;   // +0x10
    int32_t        is_bypass; // +0x18 (0=hyperlane, 1=bypass)
    int32_t        pad;       // +0x1C
};
static_assert(sizeof(StarGraphNode) == 32u, "StarGraphNode must be 32 bytes");

struct StarGraphStateEntry {
    uint8_t state;    // 0=unvisited, 1=open, 2=closed
    uint8_t pad;
    int16_t depth;
};

using FnStarGraphFindPath  = int64_t*(__fastcall*)(int64_t* out_cost, const uint8_t* start_star, const uint8_t* goal_star, void* out_path, void* arg5, void* arg6);
using FnPopulateBypass     = void(__fastcall*)(const uint8_t* star);
using FnTlsInit            = void(__fastcall*)();
using FnCanTraverse        = int32_t(__fastcall*)(const StarGraphNode* cur_node, const uint8_t* dst_star, int32_t edge_idx, void* arg5, void* arg6);
using FnEdgeCost           = const int64_t*(__fastcall*)(int64_t* tmp_out, const uint8_t* src_star, const uint8_t* dst_star, int32_t edge_idx, void* arg5);
using FnBuildPath          = const int64_t*(__fastcall*)(const StarGraphNode* goal_node, void* unused_rdx, void* out_path);
using FnCanLeaveHyperlane  = uint8_t(__fastcall*)(const uint8_t* src_star, const uint8_t* dst_star, void* nav);
using FnCanEnterStar       = int32_t(__fastcall*)(const uint8_t* dst_star, void* nav, void* access);
using FnCanUseBypass       = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* bypass);
using FnBaseEdgeCost       = int64_t*(__fastcall*)(int64_t* out_cost, const uint8_t* src_star, const uint8_t* dst_star, int32_t edge_idx);
using FnIsDangerousCached  = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* dst_star, int32_t cloak_str);

FnStarGraphFindPath g_orig_stargraph_findpath   = nullptr;
FnPopulateBypass    g_fn_sg_populate_bypass     = nullptr;
FnTlsInit           g_fn_sg_tls_init            = nullptr;
FnCanTraverse       g_fn_sg_can_traverse        = nullptr;
FnEdgeCost          g_fn_sg_edge_cost           = nullptr;
FnBuildPath         g_fn_sg_build_path          = nullptr;
FnCanLeaveHyperlane g_fn_sg_can_leave_hl        = nullptr;
FnCanEnterStar      g_fn_sg_can_enter_star      = nullptr;
FnCanUseBypass      g_fn_sg_can_use_bypass      = nullptr;
FnBaseEdgeCost      g_fn_sg_base_cost           = nullptr;
FnIsDangerousCached g_fn_sg_is_dangerous_cached = nullptr;
uintptr_t           g_sg_star_pool_slot         = 0u;
uintptr_t           g_sg_null_star_slot         = 0u;
uintptr_t           g_sg_bypass_pool_slot       = 0u;
uintptr_t           g_sg_null_bypass_slot       = 0u;
uintptr_t           g_sg_storm_pool_slot        = 0u;
uintptr_t           g_sg_null_storm_slot        = 0u;
uintptr_t           g_sg_storm_weight_ptr       = 0u;
uintptr_t           g_sg_hl_windup_ptr          = 0u;
uintptr_t           g_sg_hl_speed_ptr           = 0u;
uint32_t            g_sg_tls_bypass_off         = 0u;
bool                g_sg_t23_ready              = false;

// Exact bit-for-bit replica of CFixedPoint::operator/ inside 0x00850490
__forceinline int64_t FixedPointDiv1e5Exact(int64_t num, int64_t den) noexcept {
    if (den == 0LL) {
        return static_cast<int64_t>(0xFFFFFFFFULL);
    }
    if (static_cast<uint64_t>(num) + 0x53E2D6238DA3ULL <= 0xA7C5AC471B46ULL) {
        return (num * 100000LL) / den;
    }
    const int64_t abs_den = (den < 0LL) ? -den : den;
    if (abs_den >= 10000000000LL) {
        const int64_t scaled_den = den / 100000LL;
        return num / scaled_den;
    }
    const int64_t q1  = num / 100000LL;
    const int64_t c1  = q1 * 100000LL;
    const int64_t rem = num - c1;
    const int64_t r9  = c1 / den;
    const int64_t r8  = c1 % den;
    return (rem * 100000LL) / den + (r8 * 100000LL) / den + r9 * 100000LL;
}

__forceinline int64_t ApplyNavEdgeModifiers(int64_t base_cost,
                                            const uint8_t* dst_star,
                                            const uint8_t* nav) noexcept {
    int64_t cost = base_cost;
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(nav + 0x1Cu);
    if ((flags & 0x04u) == 0u) {
        const uint8_t* country = *reinterpret_cast<const uint8_t* const*>(nav + 0x08u);
        const int32_t  cloak   = *reinterpret_cast<const int32_t*>(nav + 0x18u);
        if (g_fn_sg_is_dangerous_cached(country, dst_star, cloak) != 0u) {
            if (static_cast<uint64_t>(base_cost) + 0xB504F333ULL <= 0x16A09E666ULL) {
                cost = base_cost + base_cost;
            } else {
                cost = stellaris_sim::Mul1e5Exact(base_cost, 200000LL);
            }
        }
    }
    const uint8_t* storm_pool = *reinterpret_cast<const uint8_t* const*>(g_sg_storm_pool_slot);
    const uint32_t storm_h    = *reinterpret_cast<const uint32_t*>(dst_star + 0x12F8u);
    const uint8_t* storm      = ResolvePoolHitOnly(storm_pool, storm_h, 0x20u);
    if (storm && VCallIsValidAt(storm + 0x18u)) {
        cost += *reinterpret_cast<const int64_t*>(g_sg_storm_weight_ptr);
    }
    return cost;
}

// Equivalence-Class Path Cache (256-Shard 4-Way Seqlock L2 + 256-Slot TLS L1)
struct T2PathKey {
    uint64_t epoch             = 0u;
    uint32_t country_id        = 0u;
    uint32_t access_country_id = 0u;
    int32_t  access_type       = 0;
    int32_t  cloak_str         = 0;
    uint32_t nav_flags         = 0u;
    int32_t  entry_star_id     = -1;
    int16_t  start_id          = -1;
    int16_t  goal_id           = -1;

    __forceinline bool operator==(const T2PathKey& o) const noexcept {
        return epoch == o.epoch &&
               country_id == o.country_id &&
               access_country_id == o.access_country_id &&
               access_type == o.access_type &&
               cloak_str == o.cloak_str &&
               nav_flags == o.nav_flags &&
               entry_star_id == o.entry_star_id &&
               start_id == o.start_id &&
               goal_id == o.goal_id;
    }
};

struct T2PathEntry {
    T2PathKey      key{};
    int64_t        cost = -100000LL;
    uint16_t       len  = 0u;
    uint8_t        is_bypass[64]{};
    const uint8_t* stars[64]{};
};

struct T2PathTlsCache {
    static constexpr uint32_t kSlots = 256u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    T2PathEntry* slots = nullptr;

    ~T2PathTlsCache() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline T2PathEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) T2PathEntry[kSlots]();
        return slots;
    }
};

struct alignas(64) T2PathL2Shard {
    static constexpr uint32_t kWays = 4u;
    std::atomic<uint32_t> seq{0u};
    uint32_t              rr_cursor = 0u;
    T2PathEntry           ways[kWays]{};
};

alignas(64) T2PathL2Shard g_t2_l2[256]{};
thread_local T2PathTlsCache t_t2_path_tls;

__forceinline uint64_t HashT2PathKey(const T2PathKey& k) noexcept {
    const uint64_t a = (static_cast<uint64_t>(k.country_id) << 32u) | static_cast<uint64_t>(k.access_country_id);
    const uint64_t b = (static_cast<uint64_t>(static_cast<uint32_t>(k.access_type)) << 32u) |
                       static_cast<uint64_t>(static_cast<uint32_t>(k.cloak_str));
    const uint64_t c = (static_cast<uint64_t>(k.nav_flags) << 32u) |
                       static_cast<uint64_t>(static_cast<uint32_t>(k.entry_star_id));
    const uint64_t d = (static_cast<uint64_t>(static_cast<uint16_t>(k.start_id)) << 16u) |
                       static_cast<uint64_t>(static_cast<uint16_t>(k.goal_id));
    return MixHash64(a) ^ MixHash64(b ^ 0x9E3779B97F4A7C15ULL) ^ MixHash64(c) ^ MixHash64(d);
}

__forceinline bool T2PathL2Read(uint64_t h, const T2PathKey& key, T2PathEntry& out) noexcept {
    const T2PathL2Shard& sh = g_t2_l2[static_cast<uint32_t>(h >> 8u) & 255u];
    const uint32_t s1 = sh.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) != 0u) return false;
    std::atomic_thread_fence(std::memory_order_acquire);

    bool found = false;
    for (uint32_t w = 0u; w < T2PathL2Shard::kWays; ++w) {
        if (sh.ways[w].key == key) {
            out = sh.ways[w];
            found = true;
            break;
        }
    }

    std::atomic_thread_fence(std::memory_order_acquire);
    const uint32_t s2 = sh.seq.load(std::memory_order_acquire);
    return found && (s1 == s2);
}

__forceinline void T2PathL2Publish(uint64_t h, const T2PathEntry& src) noexcept {
    T2PathL2Shard& sh = g_t2_l2[static_cast<uint32_t>(h >> 8u) & 255u];
    uint32_t s = sh.seq.load(std::memory_order_relaxed);
    if ((s & 1u) != 0u) return;
    if (!sh.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return;
    }

    uint32_t victim = T2PathL2Shard::kWays;
    uint32_t stale  = T2PathL2Shard::kWays;
    for (uint32_t w = 0u; w < T2PathL2Shard::kWays; ++w) {
        if (sh.ways[w].key == src.key) {
            victim = w;
            break;
        }
        if (stale == T2PathL2Shard::kWays && sh.ways[w].key.epoch != src.key.epoch) {
            stale = w;
        }
    }
    if (victim == T2PathL2Shard::kWays) {
        victim = (stale != T2PathL2Shard::kWays) ? stale : (sh.rr_cursor++ & (T2PathL2Shard::kWays - 1u));
    }
    sh.ways[victim] = src;

    std::atomic_thread_fence(std::memory_order_release);
    sh.seq.store(s + 2u, std::memory_order_release);
}

__forceinline bool T2PathLookup(uint64_t h, const T2PathKey& key, T2PathEntry& out) noexcept {
    T2PathEntry* tls_tbl = t_t2_path_tls.Ensure();
    if (tls_tbl) {
        const T2PathEntry& l1 = tls_tbl[static_cast<uint32_t>(h) & T2PathTlsCache::kMask];
        if (l1.key == key) {
            out = l1;
            return true;
        }
    }
    if (T2PathL2Read(h, key, out)) {
        if (tls_tbl) {
            tls_tbl[static_cast<uint32_t>(h) & T2PathTlsCache::kMask] = out;
        }
        return true;
    }
    return false;
}

__forceinline void T2PathStore(uint64_t h, const T2PathEntry& entry) noexcept {
    T2PathEntry* tls_tbl = t_t2_path_tls.Ensure();
    if (tls_tbl) {
        tls_tbl[static_cast<uint32_t>(h) & T2PathTlsCache::kMask] = entry;
    }
    T2PathL2Publish(h, entry);
}

// Epoch Topology Snapshot, Gateway Virtual Hubs H_T, & 8-Landmark ALT
struct StarGraphHubMember {
    const uint8_t* bypass_ptr;
    const uint8_t* star_ptr;
    int16_t        star_id;
    int16_t        pad;
};

struct StarGraphTopoFp {
    int32_t  num_stars             = 0;
    uint32_t total_hl_edges        = 0u;
    uint32_t total_active_bypasses = 0u;
    uint64_t bypass_conn_hash      = 0u;
    int64_t  hl_windup             = 0LL;
    int64_t  hl_speed              = 0LL;
    int64_t  storm_weight          = 0LL;

    bool operator==(const StarGraphTopoFp& o) const noexcept {
        return num_stars == o.num_stars &&
               total_hl_edges == o.total_hl_edges &&
               total_active_bypasses == o.total_active_bypasses &&
               bypass_conn_hash == o.bypass_conn_hash &&
               hl_windup == o.hl_windup &&
               hl_speed == o.hl_speed &&
               storm_weight == o.storm_weight;
    }
};

struct StarGraphTopoSnap {
    struct HubEntryEdge {
        const uint8_t* src_bypass;
        int16_t        hub_idx;
        int16_t        pad;
    };
    struct DirectBypassEdge {
        const uint8_t* src_bypass;
        const uint8_t* dst_bypass;
        const uint8_t* dst_star;
        int16_t        dst_star_id;
        int16_t        pad;
        int64_t        base_cost;
    };

    StarGraphTopoFp fp{};
    int32_t num_stars   = 0;
    int32_t num_hubs    = 0;
    int32_t total_nodes = 0;

    std::vector<const uint8_t*> stars;

    const uint8_t*                  hub_type[kSgMaxHubs]{};
    int64_t                         hub_base_cost[kSgMaxHubs]{};
    std::vector<StarGraphHubMember> hub_members[kSgMaxHubs];

    std::vector<int32_t>          hl_off;
    std::vector<int16_t>          hl_dst;
    std::vector<int64_t>          hl_base;
    std::vector<int32_t>          hub_entry_off;
    std::vector<HubEntryEdge>     hub_entries;
    std::vector<int32_t>          dir_bp_off;
    std::vector<DirectBypassEdge> dir_bypasses;

    algo_core::AltLandmarks<static_cast<uint32_t>(kSgNumLandmarks)> alt;
    algo_core::SupernodeBitsetConnectivity                          bitset_conn;
    algo_core::PrunedLandmarkLabeling2Hop                           pll;
    algo_core::BlockCutTree<8>                                      bct;
    algo_core::BlockCutTree<8>::ArtBitMask                          bypassable_art_mask{};
    std::vector<int32_t>                                            full_comp_id;
    std::vector<uint8_t>                                            star_has_bypass;
    std::vector<int32_t>                                            safe_art_vertices;
    bool                                                            has_any_bypass = false;
    bool                                                            bct_ready      = false;

    void BuildBctFromTopology() noexcept {
        bct.Clear();
        bypassable_art_mask.Clear();
        full_comp_id.clear();
        star_has_bypass.clear();
        safe_art_vertices.clear();
        has_any_bypass = false;
        bct_ready      = false;

        const int32_t n = num_stars;
        if (n <= 0 || hl_off.size() < static_cast<size_t>(n) + 1u) return;

        std::vector<std::vector<int32_t>> uadj(static_cast<size_t>(n));
        for (int32_t u = 0; u < n; ++u) {
            const int32_t eb = hl_off[static_cast<size_t>(u)];
            const int32_t ee = hl_off[static_cast<size_t>(u) + 1u];
            for (int32_t e = eb; e < ee; ++e) {
                const int32_t v = static_cast<int32_t>(hl_dst[static_cast<size_t>(e)]);
                if (v < 0 || v >= n || v == u) continue;
                uadj[static_cast<size_t>(u)].push_back(v);
                uadj[static_cast<size_t>(v)].push_back(u);
            }
        }
        std::vector<int32_t> u_off(static_cast<size_t>(n) + 1u, 0);
        std::vector<int32_t> u_dst;
        u_dst.reserve(hl_dst.size() * 2u + 16u);
        for (int32_t u = 0; u < n; ++u) {
            auto& adj = uadj[static_cast<size_t>(u)];
            if (adj.size() > 1u) {
                std::sort(adj.begin(), adj.end());
                adj.erase(std::unique(adj.begin(), adj.end()), adj.end());
            }
            u_off[static_cast<size_t>(u)] = static_cast<int32_t>(u_dst.size());
            for (int32_t v : adj) u_dst.push_back(v);
        }
        u_off[static_cast<size_t>(n)] = static_cast<int32_t>(u_dst.size());

        bct.Build(n, u_off.data(), u_dst.empty() ? nullptr : u_dst.data());
        if (bct.NumNodes() != n) return;

        const int32_t n_comp = bct.NumComponents();
        std::vector<int32_t> comp_parent(static_cast<size_t>(n_comp));
        for (int32_t c = 0; c < n_comp; ++c) comp_parent[static_cast<size_t>(c)] = c;

        auto uf_find = [&](int32_t x) noexcept -> int32_t {
            int32_t r = x;
            while (comp_parent[static_cast<size_t>(r)] != r) r = comp_parent[static_cast<size_t>(r)];
            while (comp_parent[static_cast<size_t>(x)] != r) {
                const int32_t nxt = comp_parent[static_cast<size_t>(x)];
                comp_parent[static_cast<size_t>(x)] = r;
                x = nxt;
            }
            return r;
        };
        auto uf_union = [&](int32_t a, int32_t b) noexcept {
            if (a < 0 || a >= n_comp || b < 0 || b >= n_comp) return;
            const int32_t ra = uf_find(a);
            const int32_t rb = uf_find(b);
            if (ra != rb) {
                if (ra < rb) comp_parent[static_cast<size_t>(rb)] = ra;
                else         comp_parent[static_cast<size_t>(ra)] = rb;
            }
        };

        star_has_bypass.assign(static_cast<size_t>(n), 0u);
        for (int32_t h = 0; h < num_hubs; ++h) {
            const auto& mems = hub_members[h];
            if (mems.size() < 2u) continue;
            int32_t first_comp = -1;
            int32_t valid_cnt  = 0;
            for (const auto& m : mems) {
                const int32_t s = static_cast<int32_t>(m.star_id);
                if (s < 0 || s >= n) continue;
                ++valid_cnt;
                if (first_comp < 0) first_comp = bct.CompId(s);
            }
            if (valid_cnt < 2) continue;
            has_any_bypass = true;
            for (const auto& m : mems) {
                const int32_t s = static_cast<int32_t>(m.star_id);
                if (s < 0 || s >= n) continue;
                star_has_bypass[static_cast<size_t>(s)] = 1u;
                uf_union(first_comp, bct.CompId(s));
            }
        }
        if (dir_bp_off.size() >= static_cast<size_t>(n) + 1u) {
            for (int32_t u = 0; u < n; ++u) {
                const int32_t eb = dir_bp_off[static_cast<size_t>(u)];
                const int32_t ee = dir_bp_off[static_cast<size_t>(u) + 1u];
                for (int32_t e = eb; e < ee; ++e) {
                    const int32_t v = static_cast<int32_t>(dir_bypasses[static_cast<size_t>(e)].dst_star_id);
                    if (v < 0 || v >= n || v == u) continue;
                    has_any_bypass = true;
                    star_has_bypass[static_cast<size_t>(u)] = 1u;
                    star_has_bypass[static_cast<size_t>(v)] = 1u;
                    uf_union(bct.CompId(u), bct.CompId(v));
                }
            }
        }

        full_comp_id.resize(static_cast<size_t>(n));
        for (int32_t u = 0; u < n; ++u) {
            full_comp_id[static_cast<size_t>(u)] = uf_find(bct.CompId(u));
        }

        if (has_any_bypass) {
            std::vector<int32_t> comp_first_bp(static_cast<size_t>(n_comp), -1);
            for (int32_t u = 0; u < n; ++u) {
                if (star_has_bypass[static_cast<size_t>(u)] == 0u) continue;
                const int32_t c = bct.CompId(u);
                if (c < 0 || c >= n_comp) continue;
                if (comp_first_bp[static_cast<size_t>(c)] < 0) {
                    comp_first_bp[static_cast<size_t>(c)] = u;
                } else {
                    const auto m = bct.MandatoryArtMaskInclusive(comp_first_bp[static_cast<size_t>(c)], u);
                    for (size_t w = 0u; w < 8u; ++w) {
                        bypassable_art_mask.words[w] |= m.words[w];
                    }
                }
            }
        }

        const int32_t n_art = bct.NumArticulations();
        const int32_t cap_art = (n_art < static_cast<int32_t>(algo_core::BlockCutTree<8>::kMaxArtBits))
            ? n_art
            : static_cast<int32_t>(algo_core::BlockCutTree<8>::kMaxArtBits);
        safe_art_vertices.reserve(static_cast<size_t>(cap_art));
        for (int32_t aid = 0; aid < cap_art; ++aid) {
            if (!bypassable_art_mask.Test(static_cast<uint32_t>(aid))) {
                safe_art_vertices.push_back(bct.ArtVertex(aid));
            }
        }
        bct_ready = true;
    }

    __forceinline algo_core::BlockCutTree<8>::ArtBitMask MandatorySafeArtMask(int32_t src, int32_t dst) const noexcept {
        algo_core::BlockCutTree<8>::ArtBitMask req{};
        if (!bct_ready || src < 0 || src >= num_stars || dst < 0 || dst >= num_stars || src == dst) {
            return req;
        }
        if (!bct.SameComponent(src, dst)) return req;
        req = bct.MandatoryArtMask(src, dst);
        if (has_any_bypass) {
            for (size_t w = 0u; w < 8u; ++w) {
                req.words[w] &= ~bypassable_art_mask.words[w];
            }
        }
        return req;
    }

    __forceinline algo_core::BlockCutTree<8>::ArtBitMask BuildBlockedArtMaskFromPassable(
        const uint8_t* passable) const noexcept {
        algo_core::BlockCutTree<8>::ArtBitMask mask{};
        if (!bct_ready || !passable) return mask;
        for (int32_t v : safe_art_vertices) {
            if (passable[static_cast<size_t>(v)] == 0u) {
                const int32_t aid = bct.ArtId(v);
                if (aid >= 0 && static_cast<size_t>(aid) < algo_core::BlockCutTree<8>::kMaxArtBits) {
                    mask.Set(static_cast<uint32_t>(aid));
                }
            }
        }
        return mask;
    }

    __forceinline bool IsBctProvablyUnreachable(
        int32_t src,
        int32_t dst,
        const algo_core::BlockCutTree<8>::ArtBitMask& blocked_art_mask) const noexcept {
        if (!bct_ready || src < 0 || src >= num_stars || dst < 0 || dst >= num_stars) {
            return false;
        }
        if (src == dst) return false;
        if (full_comp_id[static_cast<size_t>(src)] != full_comp_id[static_cast<size_t>(dst)]) {
            return true;
        }
        if (!bct.SameComponent(src, dst)) {
            return false;
        }
        if (!has_any_bypass) {
            return bct.IsSeparatedByBlockedArts(src, dst, blocked_art_mask, false);
        }
        algo_core::BlockCutTree<8>::ArtBitMask safe_mask = blocked_art_mask;
        for (size_t w = 0u; w < 8u; ++w) {
            safe_mask.words[w] &= ~bypassable_art_mask.words[w];
        }
        return bct.IsSeparatedByBlockedArts(src, dst, safe_mask, false);
    }

    __forceinline int64_t AltHeuristic(int32_t u, int32_t goal) const noexcept {
        int64_t h = alt.ComputeLowerBound(u, goal);
        if (pll.Ready()) {
            const int64_t dp = pll.Query(u, goal);
            if (dp < algo_core::PrunedLandmarkLabeling2Hop::kInf && dp > h) {
                h = dp;
            }
        }
        return h;
    }
};

alignas(64) std::atomic<const StarGraphTopoSnap*> g_sg_topo_snap{nullptr};
alignas(64) std::atomic<uint64_t>                 g_sg_topo_checked_epoch{0u};
alignas(64) std::atomic_flag                      g_sg_topo_lock = ATOMIC_FLAG_INIT;
std::vector<const StarGraphTopoSnap*>             g_sg_topo_retired;

void AcquireTopoLock() noexcept {
    while (g_sg_topo_lock.test_and_set(std::memory_order_acquire)) {
        _mm_pause();
    }
}

void ReleaseTopoLock() noexcept {
    g_sg_topo_lock.clear(std::memory_order_release);
}

StarGraphTopoFp ComputeTopoFingerprint(const uint8_t* star_pool, int32_t num_stars) noexcept {
    StarGraphTopoFp fp{};
    fp.num_stars    = num_stars;
    fp.hl_windup    = *reinterpret_cast<const int64_t*>(g_sg_hl_windup_ptr);
    fp.hl_speed     = *reinterpret_cast<const int64_t*>(g_sg_hl_speed_ptr);
    fp.storm_weight = *reinterpret_cast<const int64_t*>(g_sg_storm_weight_ptr);

    const uint32_t star_cap   = *reinterpret_cast<const uint32_t*>(star_pool + 0x20u);
    const uint8_t* star_table = *reinterpret_cast<const uint8_t* const*>(star_pool + 0x18u);
    const uint8_t* null_star  = *reinterpret_cast<const uint8_t* const*>(g_sg_null_star_slot);
    const uint8_t* bp_pool    = *reinterpret_cast<const uint8_t* const*>(g_sg_bypass_pool_slot);
    if (!star_table) return fp;

    uint64_t hash = 0xCBF29CE484222325ULL;
    const uint32_t limit = (static_cast<uint32_t>(num_stars) < star_cap) ? static_cast<uint32_t>(num_stars) : star_cap;
    for (uint32_t u = 0u; u < limit; ++u) {
        const uint8_t* star = *reinterpret_cast<const uint8_t* const*>(star_table + static_cast<size_t>(u) * 16u + 8u);
        if (!star || star == null_star) continue;
        if ((*reinterpret_cast<const uint32_t*>(star + 8u) & 0xFFFFu) != u) continue;

        const int32_t hl_cnt = *reinterpret_cast<const int32_t*>(star + 0x65Cu);
        if (hl_cnt > 0) {
            fp.total_hl_edges += static_cast<uint32_t>(hl_cnt);
            const uint8_t* hl_base = *reinterpret_cast<const uint8_t* const*>(star + 0x650u);
            if (hl_base) {
                for (int32_t e = 0; e < hl_cnt; ++e) {
                    const uint32_t dh = *reinterpret_cast<const uint32_t*>(hl_base + static_cast<size_t>(e) * 0x20u + 8u);
                    const uint64_t hl_len = *reinterpret_cast<const uint64_t*>(hl_base + static_cast<size_t>(e) * 0x20u + 0x10u);
                    hash ^= MixHash64((static_cast<uint64_t>(u) << 32u) | static_cast<uint64_t>(dh)) ^ (hl_len * 0x9E3779B97F4A7C15ULL);
                }
            }
        }

        const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(star + 0x67Cu);
        if (bp_cnt > 0 && bp_pool) {
            const uint32_t* bp_arr = *reinterpret_cast<const uint32_t* const*>(star + 0x670u);
            if (bp_arr) {
                for (int32_t i = 0; i < bp_cnt; ++i) {
                    const uint32_t bh = bp_arr[static_cast<size_t>(i)];
                    const uint8_t* bp = ResolvePoolHitOnly(bp_pool, bh, 8u);
                    if (!bp) continue;
                    const uint8_t* bt = *reinterpret_cast<const uint8_t* const*>(bp + 0x50u);
                    const uint8_t active = *reinterpret_cast<const uint8_t*>(bp + 0x68u);
                    if (!bt || active == 0u || *reinterpret_cast<const uint8_t*>(bt + 0x664u) == 0u) continue;
                    ++fp.total_active_bypasses;
                    const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(bp + 0x4Cu);
                    const int32_t d1 = *reinterpret_cast<const int32_t*>(bt + 0x640u);
                    const int32_t d2 = *reinterpret_cast<const int32_t*>(bt + 0x644u);
                    hash ^= MixHash64((static_cast<uint64_t>(bh) << 32u) | static_cast<uint64_t>(static_cast<uint32_t>(conn_cnt))) ^
                            MixHash64((static_cast<uint64_t>(static_cast<uint32_t>(d1)) << 32u) | static_cast<uint64_t>(static_cast<uint32_t>(d2)));
                    if (conn_cnt > 0) {
                        const uint32_t* conn_arr = *reinterpret_cast<const uint32_t* const*>(bp + 0x40u);
                        if (conn_arr) {
                            for (int32_t c = 0; c < conn_cnt; ++c) {
                                hash ^= MixHash64((static_cast<uint64_t>(bh) << 32u) ^ static_cast<uint64_t>(conn_arr[static_cast<size_t>(c)]));
                            }
                        }
                    }
                }
            }
        }
    }
    fp.bypass_conn_hash = hash;
    return fp;
}

StarGraphTopoSnap* BuildTopoSnap(const uint8_t* star_pool, int32_t num_stars, const StarGraphTopoFp& fp) noexcept {
    if (!star_pool || num_stars <= 0 || num_stars > kSgMaxTopoStars) return nullptr;
    StarGraphTopoSnap* snap = new (std::nothrow) StarGraphTopoSnap();
    if (!snap) return nullptr;

    snap->fp        = fp;
    snap->num_stars = num_stars;
    snap->stars.assign(static_cast<size_t>(num_stars), nullptr);

    const uint32_t star_cap   = *reinterpret_cast<const uint32_t*>(star_pool + 0x20u);
    const uint8_t* star_table = *reinterpret_cast<const uint8_t* const*>(star_pool + 0x18u);
    const uint8_t* null_star  = *reinterpret_cast<const uint8_t* const*>(g_sg_null_star_slot);
    const uint8_t* bp_pool    = *reinterpret_cast<const uint8_t* const*>(g_sg_bypass_pool_slot);
    if (!star_table) {
        delete snap;
        return nullptr;
    }

    const uint32_t limit = (static_cast<uint32_t>(num_stars) < star_cap) ? static_cast<uint32_t>(num_stars) : star_cap;
    for (uint32_t u = 0u; u < limit; ++u) {
        const uint8_t* star = *reinterpret_cast<const uint8_t* const*>(star_table + static_cast<size_t>(u) * 16u + 8u);
        if (star && star != null_star && (*reinterpret_cast<const uint32_t*>(star + 8u) & 0xFFFFu) == u) {
            snap->stars[u] = star;
        }
    }

    // Collect candidate gateway clique types (BT->+0x654 == 0 && BT->+0x664 != 0)
    struct CliqueCand {
        const uint8_t*                  bt = nullptr;
        std::vector<StarGraphHubMember> members;
    };
    std::vector<CliqueCand> cands;
    if (bp_pool) {
        for (int32_t u = 0; u < num_stars; ++u) {
            const uint8_t* star = snap->stars[static_cast<size_t>(u)];
            if (!star) continue;
            const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(star + 0x67Cu);
            if (bp_cnt <= 0) continue;
            const uint32_t* bp_arr = *reinterpret_cast<const uint32_t* const*>(star + 0x670u);
            if (!bp_arr) continue;
            for (int32_t i = 0; i < bp_cnt; ++i) {
                const uint8_t* bp = ResolvePoolHitOnly(bp_pool, bp_arr[static_cast<size_t>(i)], 8u);
                if (!bp || *reinterpret_cast<const uint8_t*>(bp + 0x68u) == 0u) continue;
                const uint8_t* bt = *reinterpret_cast<const uint8_t* const*>(bp + 0x50u);
                if (!bt || *reinterpret_cast<const uint8_t*>(bt + 0x664u) == 0u) continue;
                if (*reinterpret_cast<const int32_t*>(bt + 0x654u) != 0) continue;

                size_t ci = cands.size();
                for (size_t k = 0u; k < cands.size(); ++k) {
                    if (cands[k].bt == bt) {
                        ci = k;
                        break;
                    }
                }
                if (ci == cands.size()) {
                    cands.push_back(CliqueCand{ bt, {} });
                }
                cands[ci].members.push_back(StarGraphHubMember{ bp, star, static_cast<int16_t>(u), 0 });
            }
        }
    }

    // Verify exact complete-clique invariant for each candidate (up to kSgMaxHubs = 16)
    const int64_t storm_lb = (fp.storm_weight < 0LL) ? fp.storm_weight : 0LL;
    snap->num_hubs = 0;
    for (size_t ci = 0u; ci < cands.size() && snap->num_hubs < kSgMaxHubs; ++ci) {
        const auto& c = cands[ci];
        const int32_t active_cnt = static_cast<int32_t>(c.members.size());
        if (active_cnt < 3) continue;

        const int32_t sum_days = *reinterpret_cast<const int32_t*>(c.bt + 0x644u) +
                                 *reinterpret_cast<const int32_t*>(c.bt + 0x640u);
        const int64_t h_cost = (static_cast<int64_t>(sum_days) + 1LL) * 100000LL;
        if (h_cost <= 0LL || (h_cost + storm_lb) < 0LL) continue;

        bool exact_clique = true;
        for (int32_t mi = 0; mi < active_cnt && exact_clique; ++mi) {
            const uint8_t* bp = c.members[static_cast<size_t>(mi)].bypass_ptr;
            const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(bp + 0x4Cu);
            if (conn_cnt != active_cnt - 1) {
                exact_clique = false;
                break;
            }
            const uint32_t* conn_arr = *reinterpret_cast<const uint32_t* const*>(bp + 0x40u);
            if (!conn_arr) {
                exact_clique = false;
                break;
            }
            for (int32_t k = 0; k < conn_cnt; ++k) {
                const uint8_t* dst_bp = ResolvePoolHitOnly(bp_pool, conn_arr[static_cast<size_t>(k)], 8u);
                if (!dst_bp || dst_bp == bp ||
                    *reinterpret_cast<const uint8_t*>(dst_bp + 0x68u) == 0u ||
                    *reinterpret_cast<const uint8_t* const*>(dst_bp + 0x50u) != c.bt) {
                    exact_clique = false;
                    break;
                }
                const uint32_t dst_sh = *reinterpret_cast<const uint32_t*>(dst_bp + 0x78u);
                const int32_t dst_sid = static_cast<int32_t>(dst_sh & 0xFFFFu);
                if (dst_sid < 0 || dst_sid >= num_stars || !snap->stars[static_cast<size_t>(dst_sid)]) {
                    exact_clique = false;
                    break;
                }
            }
        }
        if (exact_clique) {
            const int32_t h = snap->num_hubs++;
            snap->hub_type[h]      = c.bt;
            snap->hub_base_cost[h] = h_cost;
            snap->hub_members[h]   = c.members;
        }
    }

    const int32_t total_nodes = num_stars + snap->num_hubs;
    snap->total_nodes = total_nodes;

    auto find_hub_for_bt = [&](const uint8_t* bt) -> int32_t {
        for (int32_t h = 0; h < snap->num_hubs; ++h) {
            if (snap->hub_type[h] == bt) return h;
        }
        return -1;
    };

    // Build per-star hyperlane / hub-entry / direct-bypass CSR arrays and lower-bound G_lb
    snap->hl_off.assign(static_cast<size_t>(num_stars) + 1u, 0);
    snap->hub_entry_off.assign(static_cast<size_t>(num_stars) + 1u, 0);
    snap->dir_bp_off.assign(static_cast<size_t>(num_stars) + 1u, 0);
    snap->hl_dst.reserve(static_cast<size_t>(fp.total_hl_edges) + 16u);
    snap->hl_base.reserve(static_cast<size_t>(fp.total_hl_edges) + 16u);

    std::vector<int32_t>                    lb_off(static_cast<size_t>(total_nodes) + 1u, 0);
    std::vector<algo_core::AltDirectedEdge> lb_edges;
    lb_edges.reserve(static_cast<size_t>(fp.total_hl_edges) + static_cast<size_t>(fp.total_active_bypasses) * 2u + 32u);

    bool all_nonneg = true;
    for (int32_t u = 0; u < num_stars; ++u) {
        snap->hl_off[static_cast<size_t>(u)]        = static_cast<int32_t>(snap->hl_dst.size());
        snap->hub_entry_off[static_cast<size_t>(u)] = static_cast<int32_t>(snap->hub_entries.size());
        snap->dir_bp_off[static_cast<size_t>(u)]    = static_cast<int32_t>(snap->dir_bypasses.size());
        lb_off[static_cast<size_t>(u)]              = static_cast<int32_t>(lb_edges.size());

        const uint8_t* star = snap->stars[static_cast<size_t>(u)];
        if (!star) continue;

        const int32_t hl_cnt = *reinterpret_cast<const int32_t*>(star + 0x65Cu);
        if (hl_cnt > 0) {
            const uint8_t* hl_base = *reinterpret_cast<const uint8_t* const*>(star + 0x650u);
            if (hl_base) {
                for (int32_t e = 0; e < hl_cnt; ++e) {
                    const uint32_t dh = *reinterpret_cast<const uint32_t*>(hl_base + static_cast<size_t>(e) * 0x20u + 8u);
                    const int32_t dst_id = static_cast<int32_t>(dh & 0xFFFFu);
                    if (dst_id < 0 || dst_id >= num_stars || !snap->stars[static_cast<size_t>(dst_id)]) continue;
                    const int64_t hl_len = *reinterpret_cast<const int64_t*>(hl_base + static_cast<size_t>(e) * 0x20u + 0x10u);
                    const int64_t base_hl = (fp.hl_windup + 100000LL) + FixedPointDiv1e5Exact(hl_len, fp.hl_speed);
                    const int64_t w_lb = base_hl + storm_lb;
                    if (base_hl < 0LL || w_lb < 0LL) all_nonneg = false;
                    snap->hl_dst.push_back(static_cast<int16_t>(dst_id));
                    snap->hl_base.push_back(base_hl);
                    lb_edges.push_back(algo_core::AltDirectedEdge{ dst_id, w_lb });
                }
            }
        }

        const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(star + 0x67Cu);
        if (bp_cnt > 0 && bp_pool) {
            const uint32_t* bp_arr = *reinterpret_cast<const uint32_t* const*>(star + 0x670u);
            if (bp_arr) {
                for (int32_t i = 0; i < bp_cnt; ++i) {
                    const uint8_t* src_bp = ResolvePoolHitOnly(bp_pool, bp_arr[static_cast<size_t>(i)], 8u);
                    if (!src_bp || *reinterpret_cast<const uint8_t*>(src_bp + 0x68u) == 0u) continue;
                    const uint8_t* bt = *reinterpret_cast<const uint8_t* const*>(src_bp + 0x50u);
                    if (!bt || *reinterpret_cast<const uint8_t*>(bt + 0x664u) == 0u) continue;

                    const int32_t h = find_hub_for_bt(bt);
                    if (h >= 0) {
                        snap->hub_entries.push_back(StarGraphTopoSnap::HubEntryEdge{ src_bp, static_cast<int16_t>(h), 0 });
                        lb_edges.push_back(algo_core::AltDirectedEdge{ num_stars + h, 0LL });
                    } else {
                        const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(src_bp + 0x4Cu);
                        const uint32_t* conn_arr = (conn_cnt > 0)
                            ? *reinterpret_cast<const uint32_t* const*>(src_bp + 0x40u)
                            : nullptr;
                        if (!conn_arr) continue;
                        for (int32_t k = 0; k < conn_cnt; ++k) {
                            const uint8_t* dst_bp = ResolvePoolHitOnly(bp_pool, conn_arr[static_cast<size_t>(k)], 8u);
                            if (!dst_bp || *reinterpret_cast<const uint8_t*>(dst_bp + 0x68u) == 0u) continue;
                            const uint8_t* dst_bt = *reinterpret_cast<const uint8_t* const*>(dst_bp + 0x50u);
                            if (!dst_bt || *reinterpret_cast<const uint8_t*>(dst_bt + 0x664u) == 0u) continue;
                            const uint32_t dst_sh = *reinterpret_cast<const uint32_t*>(dst_bp + 0x78u);
                            const int32_t dst_id = static_cast<int32_t>(dst_sh & 0xFFFFu);
                            if (dst_id < 0 || dst_id >= num_stars) continue;
                            const uint8_t* dst_star = snap->stars[static_cast<size_t>(dst_id)];
                            if (!dst_star || dst_star == star) continue;
                            const int32_t sd = *reinterpret_cast<const int32_t*>(dst_bt + 0x644u) +
                                               *reinterpret_cast<const int32_t*>(dst_bt + 0x640u);
                            const int64_t base_bp = (static_cast<int64_t>(sd) + 1LL) * 100000LL;
                            const int64_t w_lb = base_bp + storm_lb;
                            if (base_bp < 0LL || w_lb < 0LL) all_nonneg = false;
                            snap->dir_bypasses.push_back(StarGraphTopoSnap::DirectBypassEdge{
                                src_bp, dst_bp, dst_star, static_cast<int16_t>(dst_id), 0, base_bp
                            });
                            lb_edges.push_back(algo_core::AltDirectedEdge{ dst_id, w_lb });
                        }
                    }
                }
            }
        }
    }
    snap->hl_off[static_cast<size_t>(num_stars)]        = static_cast<int32_t>(snap->hl_dst.size());
    snap->hub_entry_off[static_cast<size_t>(num_stars)] = static_cast<int32_t>(snap->hub_entries.size());
    snap->dir_bp_off[static_cast<size_t>(num_stars)]    = static_cast<int32_t>(snap->dir_bypasses.size());

    for (int32_t h = 0; h < snap->num_hubs; ++h) {
        lb_off[static_cast<size_t>(num_stars + h)] = static_cast<int32_t>(lb_edges.size());
        const int64_t w_lb = snap->hub_base_cost[h] + storm_lb;
        if (snap->hub_base_cost[h] <= 0LL || w_lb < 0LL) all_nonneg = false;
        for (const auto& m : snap->hub_members[h]) {
            lb_edges.push_back(algo_core::AltDirectedEdge{ static_cast<int32_t>(m.star_id), w_lb });
        }
    }
    lb_off[static_cast<size_t>(total_nodes)] = static_cast<int32_t>(lb_edges.size());

    if (num_stars <= algo_core::SupernodeBitsetConnectivity::kMaxNodes) {
        snap->bitset_conn.BuildFromCsr(num_stars, snap->hl_off.data(), snap->hl_dst.data());
    } else {
        snap->bitset_conn.Clear();
    }
    snap->BuildBctFromTopology();

    if (all_nonneg) {
        snap->alt.Build(num_stars, total_nodes, lb_off, lb_edges);
        // Build exact 2-Hop PLL on the admissible undirected lower-bound graph (<= 2048 nodes):
        // hyperlanes + direct bypasses symmetrized via min-weight; hub edges split w_lb/2 both ways
        // so every star->hub->star path has exact weight w_lb and hub->star has w_lb/2 <= w_lb!
        if (total_nodes <= algo_core::SupernodeBitsetConnectivity::kMaxNodes) {
            std::vector<std::vector<algo_core::PrunedLandmarkLabeling2Hop::WeightedEdge>> uadj(
                static_cast<size_t>(total_nodes));
            auto add_undir = [&](int32_t a, int32_t b, int64_t w) {
                if (a < 0 || a >= total_nodes || b < 0 || b >= total_nodes || a == b || w < 0LL) return;
                auto insert_min = [&](int32_t from, int32_t to, int64_t wt) {
                    for (auto& e : uadj[static_cast<size_t>(from)]) {
                        if (e.dst == to) {
                            if (wt < e.w) e.w = wt;
                            return;
                        }
                    }
                    uadj[static_cast<size_t>(from)].push_back(
                        algo_core::PrunedLandmarkLabeling2Hop::WeightedEdge{ to, wt });
                };
                insert_min(a, b, w);
                insert_min(b, a, w);
            };
            for (int32_t u = 0; u < num_stars; ++u) {
                const int32_t eb = lb_off[static_cast<size_t>(u)];
                const int32_t ee = lb_off[static_cast<size_t>(u) + 1u];
                for (int32_t e = eb; e < ee; ++e) {
                    const auto& le = lb_edges[static_cast<size_t>(e)];
                    if (le.dst < num_stars) {
                        add_undir(u, le.dst, le.weight);
                    }
                }
            }
            for (int32_t h = 0; h < snap->num_hubs; ++h) {
                const int64_t half_w = (snap->hub_base_cost[h] + storm_lb) >> 1;
                const int32_t hnode  = num_stars + h;
                for (const auto& m : snap->hub_members[h]) {
                    add_undir(static_cast<int32_t>(m.star_id), hnode, half_w > 0LL ? half_w : 0LL);
                }
            }
            std::vector<int32_t> pll_off(static_cast<size_t>(total_nodes) + 1u, 0);
            std::vector<algo_core::PrunedLandmarkLabeling2Hop::WeightedEdge> pll_edges;
            for (int32_t u = 0; u < total_nodes; ++u) {
                pll_off[static_cast<size_t>(u)] = static_cast<int32_t>(pll_edges.size());
                for (const auto& e : uadj[static_cast<size_t>(u)]) pll_edges.push_back(e);
            }
            pll_off[static_cast<size_t>(total_nodes)] = static_cast<int32_t>(pll_edges.size());
            snap->pll.BuildUndirected(total_nodes, pll_off, pll_edges);
        } else {
            snap->pll.Clear();
        }
    } else {
        snap->alt.Clear();
        snap->pll.Clear();
    }
    return snap;
}

const StarGraphTopoSnap* GetOrBuildTopoSnap(const uint8_t* star_pool, int32_t num_stars) noexcept {
    if (!g_sg_t23_ready || !star_pool || num_stars <= 0 || num_stars > kSgMaxTopoStars) return nullptr;
    const uint64_t ep = GetHostileCacheEpoch();
    if (g_sg_topo_checked_epoch.load(std::memory_order_acquire) == ep) {
        const StarGraphTopoSnap* snap = g_sg_topo_snap.load(std::memory_order_acquire);
        if (snap && snap->num_stars == num_stars) return snap;
    }

    AcquireTopoLock();
    if (g_sg_topo_checked_epoch.load(std::memory_order_relaxed) == ep) {
        const StarGraphTopoSnap* snap = g_sg_topo_snap.load(std::memory_order_acquire);
        ReleaseTopoLock();
        return (snap && snap->num_stars == num_stars) ? snap : nullptr;
    }

    const StarGraphTopoFp fp = ComputeTopoFingerprint(star_pool, num_stars);
    const StarGraphTopoSnap* cur = g_sg_topo_snap.load(std::memory_order_relaxed);
    if (cur && cur->fp == fp) {
        g_sg_topo_checked_epoch.store(ep, std::memory_order_release);
        ReleaseTopoLock();
        return cur;
    }

    StarGraphTopoSnap* next = BuildTopoSnap(star_pool, num_stars, fp);
    if (next) {
        if (cur) g_sg_topo_retired.push_back(cur);
        g_sg_topo_snap.store(next, std::memory_order_release);
        g_sg_topo_checked_epoch.store(ep, std::memory_order_release);
    }
    ReleaseTopoLock();
    return next;
}

// Lazy Dynamic Passable-Component O(1) Unreachable Pruning (16-Slot TLS)
struct T2cCompKey {
    uint64_t epoch             = 0u;
    uint32_t country_id        = 0u;
    uint32_t access_country_id = 0u;
    int32_t  access_type       = 0;
    int32_t  cloak_str         = 0;
    uint32_t nav_flags_comp    = 0u; // nav_flags & 0x0Bu

    __forceinline bool operator==(const T2cCompKey& o) const noexcept {
        return epoch == o.epoch &&
               country_id == o.country_id &&
               access_country_id == o.access_country_id &&
               access_type == o.access_type &&
               cloak_str == o.cloak_str &&
               nav_flags_comp == o.nav_flags_comp;
    }
};

struct T2cCompTlsSlot {
    T2cCompKey                             key{};
    const StarGraphTopoSnap*               topo_ptr    = nullptr;
    uint32_t                               query_count = 0u;
    int32_t                                num_stars   = 0;
    int32_t                                total_nodes = 0;
    bool                                   built       = false;
    bool                                   bct_built   = false;
    algo_core::BlockCutTree<8>::ArtBitMask blocked_art_mask{};
    std::vector<uint8_t>                   passable;
    std::vector<uint16_t>                  comp;
};

struct T2cCompTlsCache {
    static constexpr uint32_t kSlots = 64u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    T2cCompTlsSlot* slots = nullptr;

    ~T2cCompTlsCache() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline T2cCompTlsSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) T2cCompTlsSlot[kSlots]();
        return slots;
    }
};

thread_local T2cCompTlsCache t_t2c_comp_tls;

void BuildT2cBctBlockedMask(T2cCompTlsSlot& slot,
                            const StarGraphTopoSnap* topo,
                            void* arg5,
                            void* arg6) noexcept {
    slot.blocked_art_mask.Clear();
    slot.bct_built = false;
    if (!topo || !topo->bct_ready) return;
    slot.num_stars   = topo->num_stars;
    slot.total_nodes = topo->total_nodes;
    for (int32_t v : topo->safe_art_vertices) {
        const uint8_t* star = topo->stars[static_cast<size_t>(v)];
        if (!star || g_fn_sg_can_enter_star(star, arg5, arg6) != 0) {
            const int32_t aid = topo->bct.ArtId(v);
            if (aid >= 0 && static_cast<size_t>(aid) < algo_core::BlockCutTree<8>::kMaxArtBits) {
                slot.blocked_art_mask.Set(static_cast<uint32_t>(aid));
            }
        }
    }
    slot.bct_built = true;
}

void BuildT2cComponents(T2cCompTlsSlot& slot,
                        const StarGraphTopoSnap* topo,
                        const uint8_t* country,
                        void* arg5,
                        void* arg6,
                        uint32_t nav_flags_comp) noexcept {
    const int32_t n  = topo->num_stars;
    const int32_t tn = topo->total_nodes;
    slot.num_stars   = n;
    slot.total_nodes = tn;
    slot.passable.assign(static_cast<size_t>(n), 0u);
    slot.comp.resize(static_cast<size_t>(tn));

    const bool reuse_bct_arts = (slot.bct_built && topo->bct_ready && slot.topo_ptr == topo);
    for (int32_t u = 0; u < n; ++u) {
        const uint8_t* star = topo->stars[static_cast<size_t>(u)];
        if (!star) continue;
        if (reuse_bct_arts) {
            const int32_t aid = topo->bct.ArtId(u);
            if (aid >= 0 &&
                static_cast<size_t>(aid) < algo_core::BlockCutTree<8>::kMaxArtBits &&
                !topo->bypassable_art_mask.Test(static_cast<uint32_t>(aid))) {
                slot.passable[static_cast<size_t>(u)] =
                    slot.blocked_art_mask.Test(static_cast<uint32_t>(aid)) ? 0u : 1u;
                continue;
            }
        }
        if (g_fn_sg_can_enter_star(star, arg5, arg6) == 0) {
            slot.passable[static_cast<size_t>(u)] = 1u;
        }
    }
    for (int32_t i = 0; i < tn; ++i) {
        slot.comp[static_cast<size_t>(i)] = static_cast<uint16_t>(i);
    }

    auto uf_find = [&](int32_t x) -> int32_t {
        int32_t r = x;
        while (static_cast<int32_t>(slot.comp[static_cast<size_t>(r)]) != r) {
            r = static_cast<int32_t>(slot.comp[static_cast<size_t>(r)]);
        }
        while (static_cast<int32_t>(slot.comp[static_cast<size_t>(x)]) != r) {
            const int32_t next = static_cast<int32_t>(slot.comp[static_cast<size_t>(x)]);
            slot.comp[static_cast<size_t>(x)] = static_cast<uint16_t>(r);
            x = next;
        }
        return r;
    };
    auto uf_union = [&](int32_t a, int32_t b) {
        const int32_t ra = uf_find(a);
        const int32_t rb = uf_find(b);
        if (ra != rb) {
            if (ra < rb) slot.comp[static_cast<size_t>(rb)] = static_cast<uint16_t>(ra);
            else         slot.comp[static_cast<size_t>(ra)] = static_cast<uint16_t>(rb);
        }
    };

    const bool allow_hl = (nav_flags_comp & 0x08u) != 0u;

    // Bit-parallel L1D SupernodeBitsetConnectivity labels all hyperlane components in ~1-2 us,
    // avoiding scalar Union-Find pointer chasing across 3000-4000 hyperlane edges!
    if (allow_hl && topo->bitset_conn.Ready() && n <= algo_core::SupernodeBitsetConnectivity::kMaxNodes) {
        topo->bitset_conn.LabelComponents(
            n, true, slot.passable.data(), slot.comp.data(),
            [](int32_t, auto&&) noexcept {});
        for (int32_t i = n; i < tn; ++i) {
            slot.comp[static_cast<size_t>(i)] = static_cast<uint16_t>(i);
        }
        // Only merge the tiny set of country-gated hub & direct bypass edges (~5-40 edges)
        for (int32_t u = 0; u < n; ++u) {
            if (slot.passable[static_cast<size_t>(u)] == 0u) continue;
            {
                const int32_t eb = topo->hub_entry_off[static_cast<size_t>(u)];
                const int32_t ee = topo->hub_entry_off[static_cast<size_t>(u) + 1u];
                for (int32_t e = eb; e < ee; ++e) {
                    const auto& he = topo->hub_entries[static_cast<size_t>(e)];
                    if (g_fn_sg_can_use_bypass(country, he.src_bypass) != 0u) {
                        uf_union(u, n + static_cast<int32_t>(he.hub_idx));
                    }
                }
            }
            {
                const int32_t eb = topo->dir_bp_off[static_cast<size_t>(u)];
                const int32_t ee = topo->dir_bp_off[static_cast<size_t>(u) + 1u];
                const uint8_t* last_src = nullptr;
                bool last_src_ok = false;
                for (int32_t e = eb; e < ee; ++e) {
                    const auto& be = topo->dir_bypasses[static_cast<size_t>(e)];
                    if (slot.passable[static_cast<size_t>(be.dst_star_id)] == 0u) continue;
                    if (be.src_bypass != last_src) {
                        last_src    = be.src_bypass;
                        last_src_ok = (g_fn_sg_can_use_bypass(country, be.src_bypass) != 0u);
                    }
                    if (!last_src_ok) continue;
                    if (g_fn_sg_can_use_bypass(country, be.dst_bypass) != 0u) {
                        uf_union(u, static_cast<int32_t>(be.dst_star_id));
                    }
                }
            }
        }
    } else {
        for (int32_t u = 0; u < n; ++u) {
            if (slot.passable[static_cast<size_t>(u)] == 0u) continue;
            if (allow_hl) {
                const int32_t eb = topo->hl_off[static_cast<size_t>(u)];
                const int32_t ee = topo->hl_off[static_cast<size_t>(u) + 1u];
                for (int32_t e = eb; e < ee; ++e) {
                    const int32_t v = static_cast<int32_t>(topo->hl_dst[static_cast<size_t>(e)]);
                    if (slot.passable[static_cast<size_t>(v)] != 0u) {
                        uf_union(u, v);
                    }
                }
            }
            {
                const int32_t eb = topo->hub_entry_off[static_cast<size_t>(u)];
                const int32_t ee = topo->hub_entry_off[static_cast<size_t>(u) + 1u];
                for (int32_t e = eb; e < ee; ++e) {
                    const auto& he = topo->hub_entries[static_cast<size_t>(e)];
                    if (g_fn_sg_can_use_bypass(country, he.src_bypass) != 0u) {
                        uf_union(u, n + static_cast<int32_t>(he.hub_idx));
                    }
                }
            }
            {
                const int32_t eb = topo->dir_bp_off[static_cast<size_t>(u)];
                const int32_t ee = topo->dir_bp_off[static_cast<size_t>(u) + 1u];
                const uint8_t* last_src = nullptr;
                bool last_src_ok = false;
                for (int32_t e = eb; e < ee; ++e) {
                    const auto& be = topo->dir_bypasses[static_cast<size_t>(e)];
                    if (slot.passable[static_cast<size_t>(be.dst_star_id)] == 0u) continue;
                    if (be.src_bypass != last_src) {
                        last_src    = be.src_bypass;
                        last_src_ok = (g_fn_sg_can_use_bypass(country, be.src_bypass) != 0u);
                    }
                    if (!last_src_ok) continue;
                    if (g_fn_sg_can_use_bypass(country, be.dst_bypass) != 0u) {
                        uf_union(u, static_cast<int32_t>(be.dst_star_id));
                    }
                }
            }
        }
    }

    for (int32_t i = 0; i < tn; ++i) {
        slot.comp[static_cast<size_t>(i)] = static_cast<uint16_t>(uf_find(i));
    }
    slot.built = true;
}

bool T2cIsProvablyUnreachable(const T2cCompTlsSlot& slot,
                              const StarGraphTopoSnap* topo,
                              const uint8_t* country,
                              uint32_t nav_flags_comp,
                              int32_t start_id,
                              int32_t goal_id) noexcept {
    if (!slot.built || slot.num_stars != topo->num_stars || slot.total_nodes != topo->total_nodes) {
        return false;
    }
    if (slot.passable[static_cast<size_t>(goal_id)] == 0u) return true;
    const uint16_t goal_comp = slot.comp[static_cast<size_t>(goal_id)];
    if (slot.passable[static_cast<size_t>(start_id)] != 0u) {
        return slot.comp[static_cast<size_t>(start_id)] != goal_comp;
    }

    // Trapped start_id (!passable[start_id]): check all direct out-neighbors of start_id
    if ((nav_flags_comp & 0x08u) != 0u) {
        const int32_t eb = topo->hl_off[static_cast<size_t>(start_id)];
        const int32_t ee = topo->hl_off[static_cast<size_t>(start_id) + 1u];
        for (int32_t e = eb; e < ee; ++e) {
            const int32_t v = static_cast<int32_t>(topo->hl_dst[static_cast<size_t>(e)]);
            if (slot.passable[static_cast<size_t>(v)] != 0u && slot.comp[static_cast<size_t>(v)] == goal_comp) {
                return false;
            }
        }
    }
    {
        const int32_t n  = topo->num_stars;
        const int32_t eb = topo->hub_entry_off[static_cast<size_t>(start_id)];
        const int32_t ee = topo->hub_entry_off[static_cast<size_t>(start_id) + 1u];
        for (int32_t e = eb; e < ee; ++e) {
            const auto& he = topo->hub_entries[static_cast<size_t>(e)];
            if (slot.comp[static_cast<size_t>(n + static_cast<int32_t>(he.hub_idx))] == goal_comp &&
                g_fn_sg_can_use_bypass(country, he.src_bypass) != 0u) {
                return false;
            }
        }
    }
    {
        const int32_t eb = topo->dir_bp_off[static_cast<size_t>(start_id)];
        const int32_t ee = topo->dir_bp_off[static_cast<size_t>(start_id) + 1u];
        const uint8_t* last_src = nullptr;
        bool last_src_ok = false;
        for (int32_t e = eb; e < ee; ++e) {
            const auto& be = topo->dir_bypasses[static_cast<size_t>(e)];
            if (slot.passable[static_cast<size_t>(be.dst_star_id)] == 0u ||
                slot.comp[static_cast<size_t>(be.dst_star_id)] != goal_comp) {
                continue;
            }
            if (be.src_bypass != last_src) {
                last_src    = be.src_bypass;
                last_src_ok = (g_fn_sg_can_use_bypass(country, be.src_bypass) != 0u);
            }
            if (!last_src_ok) continue;
            if (g_fn_sg_can_use_bypass(country, be.dst_bypass) != 0u) {
                return false;
            }
        }
    }
    return true;
}

void ResetT123SessionState() noexcept {
    for (uint32_t b = 0u; b < 2u; ++b) {
        for (uint32_t i = 0u; i < 128u; ++i) {
            g_t1_l2[b][i].ep_state.store(0ull, std::memory_order_release);
        }
    }
    for (uint32_t i = 0u; i < 256u; ++i) {
        const uint32_t s = g_t2_l2[i].seq.load(std::memory_order_relaxed) & ~1u;
        g_t2_l2[i].seq.store(s + 1u, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        for (uint32_t w = 0u; w < T2PathL2Shard::kWays; ++w) {
            g_t2_l2[i].ways[w].key.epoch = 0u;
        }
        g_t2_l2[i].seq.store(s + 2u, std::memory_order_release);
    }

    AcquireTopoLock();
    const StarGraphTopoSnap* cur = g_sg_topo_snap.exchange(nullptr, std::memory_order_acq_rel);
    g_sg_topo_checked_epoch.store(0u, std::memory_order_release);
    delete cur;
    for (const StarGraphTopoSnap* p : g_sg_topo_retired) {
        delete p;
    }
    g_sg_topo_retired.clear();
    ReleaseTopoLock();
}

// Generation-Stamped TLS Workspace (+ T2b + T3, backed by Indexed4AryHeap)
struct StarGraphTlsWorkspace {
    bool                                                    in_use  = false;
    uint32_t                                                cur_gen = 0u;
    std::vector<uint32_t>                                   gen;
    std::vector<StarGraphStateEntry>                        state;
    std::vector<StarGraphNode>                              nodes;
    eng::algo::Indexed4AryHeap<algo_core::AltAStarKey, uint32_t> heap;
    std::vector<uint32_t>                                   enter_gen;
    std::vector<uint8_t>                                    enter_res;

    bool Prepare(int32_t total_nodes) noexcept {
        if (total_nodes <= 0 || total_nodes > 32767) return false;
        const size_t n = static_cast<size_t>(total_nodes);
        if (gen.size() < n) {
            gen.assign(n, 0u);
            state.resize(n);
            nodes.resize(n);
            enter_gen.assign(n, 0u);
            enter_res.resize(n);
            heap.ResizeIndex(n);
            heap.ReserveHeap(n + 16u);
            cur_gen = 0u;
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::memset(gen.data(), 0, gen.size() * sizeof(uint32_t));
            std::memset(enter_gen.data(), 0, enter_gen.size() * sizeof(uint32_t));
            cur_gen = 1u;
        }
        heap.BeginEpoch();
        return true;
    }

    __forceinline uint8_t GetState(int32_t id) const noexcept {
        return (gen[static_cast<size_t>(id)] == cur_gen) ? state[static_cast<size_t>(id)].state : 0u;
    }

    __forceinline void SetClosed(int32_t id) noexcept {
        gen[static_cast<size_t>(id)] = cur_gen;
        state[static_cast<size_t>(id)].state = 2u;
    }

    __forceinline void PushHeap(int16_t node_id, int64_t f, int64_t g, int16_t depth, uint8_t tie_prio) noexcept {
        gen[static_cast<size_t>(node_id)]         = cur_gen;
        state[static_cast<size_t>(node_id)].state = 1u;
        state[static_cast<size_t>(node_id)].depth = depth;
        heap.PushOrDecrease(static_cast<uint32_t>(node_id),
                            algo_core::AltAStarKey{ f, g, static_cast<int32_t>(depth), tie_prio, { 0u, 0u, 0u } });
    }

    __forceinline void PushHeap(int16_t star_id, int64_t g) noexcept {
        PushHeap(star_id, g, g, 0, 0u);
    }

    __forceinline void DecreaseKey(int16_t node_id, int64_t new_f, int64_t new_g, int16_t new_depth, uint8_t tie_prio) noexcept {
        state[static_cast<size_t>(node_id)].depth = new_depth;
        heap.PushOrDecrease(static_cast<uint32_t>(node_id),
                            algo_core::AltAStarKey{ new_f, new_g, static_cast<int32_t>(new_depth), tie_prio, { 0u, 0u, 0u } });
    }

    __forceinline void DecreaseKey(int16_t star_id, int64_t new_g) noexcept {
        DecreaseKey(star_id, new_g, new_g, 0, 0u);
    }

    __forceinline int16_t PopMin() noexcept {
        return static_cast<int16_t>(heap.Pop().id);
    }

    static __forceinline int32_t NodeDepth(const StarGraphNode* n) noexcept {
        int32_t d = 0;
        while (n) {
            ++d;
            n = n->parent;
        }
        return d;
    }
};

thread_local StarGraphTlsWorkspace t_sg_ws;

int64_t* __fastcall DetourStarGraphFindPath(int64_t* out_cost,
                                            const uint8_t* start_star,
                                            const uint8_t* goal_star,
                                            void* out_path,
                                            void* arg5,
                                            void* arg6) noexcept {
    if (!out_cost || !start_star || !goal_star || t_sg_ws.in_use) {
        return g_orig_stargraph_findpath(out_cost, start_star, goal_star, out_path, arg5, arg6);
    }

    const uint8_t* star_pool = *reinterpret_cast<const uint8_t* const*>(g_sg_star_pool_slot);
    if (!star_pool) {
        return g_orig_stargraph_findpath(out_cost, start_star, goal_star, out_path, arg5, arg6);
    }

    const int32_t num_stars = *reinterpret_cast<const int32_t*>(star_pool + 0x24u) + 1;
    if (num_stars <= 0 || num_stars > 32767) {
        return g_orig_stargraph_findpath(out_cost, start_star, goal_star, out_path, arg5, arg6);
    }

    const int16_t start_id = *reinterpret_cast<const int16_t*>(start_star + 8u);
    if (start_id < 0 || static_cast<int32_t>(start_id) >= num_stars) {
        *out_cost = -100000LL;
        return out_cost;
    }

    // Trivial start == goal check (matches vanilla: cost 0 without CanEnterStar check)
    if (start_star == goal_star) {
        StarGraphNode snode{ start_star, nullptr, 0LL, 0, 0 };
        const int64_t* res_ptr = g_fn_sg_build_path(&snode, nullptr, out_path);
        *out_cost = *res_ptr;
        return out_cost;
    }

    const int16_t goal_id = *reinterpret_cast<const int16_t*>(goal_star + 8u);
    if (goal_id < 0 || static_cast<int32_t>(goal_id) >= num_stars) {
        *out_cost = -100000LL;
        return out_cost;
    }

    const bool t123_on = g_t123_enabled.load(std::memory_order_relaxed);
    const uint8_t* nav     = static_cast<const uint8_t*>(arg5);
    const uint8_t* access  = static_cast<const uint8_t*>(arg6);
    const uint8_t* country = nav ? *reinterpret_cast<const uint8_t* const*>(nav + 0x08u) : nullptr;
    const int32_t  cloak   = nav ? *reinterpret_cast<const int32_t*>(nav + 0x18u) : 0;

    // Activate per-FindPath per-FindPath danger memo (RAII-scoped)
    T1FindPathScope fp_scope(t123_on, country, cloak);

    // Equivalence-Class Path Cache (ParFor + sound profile)
    const bool in_parfor = stellaris_deep::IsInReadOnlyParForContext();
    bool       t2_can_cache = false;
    uint64_t   t2_hash      = 0u;
    T2PathKey  t2_key{};
    uint32_t   nav_flags    = 0u;
    uint32_t   country_id   = 0u;
    uint32_t   acc_cty_id   = 0u;
    int32_t    access_type  = 0;
    const uint8_t* fleet    = nullptr;

    if (t123_on && in_parfor && nav != nullptr && access != nullptr && country != nullptr && num_stars <= kSgMaxTopoStars) {
        nav_flags = *reinterpret_cast<const uint32_t*>(nav + 0x1Cu) & 0x7Fu;
        fleet     = *reinterpret_cast<const uint8_t* const*>(nav + 0x00u);
        const uint8_t* acc_cty = *reinterpret_cast<const uint8_t* const*>(access + 0x00u);
        if (acc_cty != nullptr && (((nav_flags & 0x40u) == 0u) || (fleet == nullptr))) {
            country_id  = *reinterpret_cast<const uint32_t*>(country + 0x20u);
            acc_cty_id  = *reinterpret_cast<const uint32_t*>(acc_cty + 0x20u);
            access_type = *reinterpret_cast<const int32_t*>(access + 0x08u);
            const uint8_t* entry_star = *reinterpret_cast<const uint8_t* const*>(nav + 0x10u);
            const uint8_t* null_star  = *reinterpret_cast<const uint8_t* const*>(g_sg_null_star_slot);
            const int32_t entry_id = ((nav_flags & 0x08u) == 0u || !entry_star || entry_star == null_star)
                ? -1
                : static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(entry_star + 8u) & 0xFFFFu);

            t2_key.epoch             = GetHostileCacheEpoch();
            t2_key.country_id        = country_id;
            t2_key.access_country_id = acc_cty_id;
            t2_key.access_type       = access_type;
            t2_key.cloak_str         = cloak;
            t2_key.nav_flags         = nav_flags;
            t2_key.entry_star_id     = entry_id;
            t2_key.start_id          = start_id;
            t2_key.goal_id           = goal_id;
            t2_hash                  = HashT2PathKey(t2_key);
            t2_can_cache             = true;

            T2PathEntry hit{};
            if (T2PathLookup(t2_hash, t2_key, hit)) {
                thread_local uint32_t t_t2_acc = 0u;
                BumpStatCold4096(g_stat_t2, t_t2_acc);
                if (hit.cost == -100000LL || hit.len == 0u || hit.len > 64u) {
                    *out_cost = -100000LL;
                    return out_cost;
                }
                StarGraphNode chain[64];
                const uint16_t len = hit.len;
                for (uint16_t i = 0u; i < len; ++i) {
                    chain[i].star_ptr  = hit.stars[i];
                    chain[i].parent    = (i == 0u) ? nullptr : &chain[i - 1u];
                    chain[i].g_score   = (i + 1u == len) ? hit.cost : 0LL;
                    chain[i].is_bypass = static_cast<int32_t>(hit.is_bypass[i]);
                    chain[i].pad       = 0;
                }
                const int64_t* res_ptr = g_fn_sg_build_path(&chain[len - 1u], nullptr, out_path);
                *out_cost = *res_ptr;
                return out_cost;
            }
        }
    }

    // O(1) immediate goal rejection (always active when CanEnterStar is decoded)
    if (g_fn_sg_can_enter_star != nullptr && nav != nullptr && access != nullptr) {
        if (g_fn_sg_can_enter_star(goal_star, arg5, arg6) != 0) {
            if (t2_can_cache) {
                T2PathEntry miss_e{};
                miss_e.key  = t2_key;
                miss_e.cost = -100000LL;
                miss_e.len  = 0u;
                T2PathStore(t2_hash, miss_e);
            }
            *out_cost = -100000LL;
            return out_cost;
        }
    }

    // Fast Path (ParFor + valid epoch topology snapshot)
    const StarGraphTopoSnap* topo = (t123_on && in_parfor && g_sg_t23_ready && nav != nullptr && access != nullptr && country != nullptr && num_stars <= kSgMaxTopoStars)
        ? GetOrBuildTopoSnap(star_pool, num_stars)
        : nullptr;

    if (topo != nullptr &&
        topo->num_stars == num_stars &&
        topo->stars[static_cast<size_t>(start_id)] == start_star &&
        topo->stars[static_cast<size_t>(goal_id)] == goal_star) {
        if (topo->bct_ready &&
            topo->full_comp_id[static_cast<size_t>(start_id)] != topo->full_comp_id[static_cast<size_t>(goal_id)]) {
            if (t2_can_cache) {
                T2PathEntry miss_e{};
                miss_e.key  = t2_key;
                miss_e.cost = -100000LL;
                miss_e.len  = 0u;
                T2PathStore(t2_hash, miss_e);
            }
            *out_cost = -100000LL;
            return out_cost;
        }

        const uint32_t eff_nav_flags = *reinterpret_cast<const uint32_t*>(nav + 0x1Cu) & 0x7Fu;
        const uint32_t nav_flags_comp = eff_nav_flags & 0x0Bu;

        // Lazy Dynamic Passable-Component O(1) Unreachable Pruning
        T2cCompTlsSlot* comp_slot = nullptr;
        if (t2_can_cache) {
            T2cCompTlsSlot* ctbl = t_t2c_comp_tls.Ensure();
            if (ctbl) {
                T2cCompKey ck{};
                ck.epoch             = t2_key.epoch;
                ck.country_id        = country_id;
                ck.access_country_id = acc_cty_id;
                ck.access_type       = access_type;
                ck.cloak_str         = cloak;
                ck.nav_flags_comp    = nav_flags_comp;
                const uint64_t ch = MixHash64((static_cast<uint64_t>(country_id) << 32u) | static_cast<uint64_t>(acc_cty_id)) ^
                                    MixHash64((static_cast<uint64_t>(static_cast<uint32_t>(access_type)) << 32u) |
                                              static_cast<uint64_t>(static_cast<uint32_t>(cloak))) ^
                                    MixHash64(static_cast<uint64_t>(nav_flags_comp));
                comp_slot = &ctbl[static_cast<uint32_t>(ch) & T2cCompTlsCache::kMask];
                if (!(comp_slot->key == ck) || comp_slot->topo_ptr != topo) {
                    comp_slot->key         = ck;
                    comp_slot->topo_ptr    = topo;
                    comp_slot->query_count = 0u;
                    comp_slot->built       = false;
                    comp_slot->bct_built   = false;
                }
                ++comp_slot->query_count;

                bool t2c_rejected = false;
                if (!comp_slot->built && topo->bct_ready) {
                    if (comp_slot->query_count == 1u) {
                        const auto req = topo->MandatorySafeArtMask(start_id, goal_id);
                        for (size_t w = 0u; w < 8u && !t2c_rejected; ++w) {
                            uint64_t bits = req.words[w];
                            while (bits != 0ULL) {
                                const uint32_t bit = ::eng::algo::bits::Ctz64(bits);
                                bits &= (bits - 1ULL);
                                const int32_t v = topo->bct.ArtVertex(static_cast<int32_t>((w << 6) | bit));
                                if (v >= 0 && v < num_stars) {
                                    const uint8_t* sptr = topo->stars[static_cast<size_t>(v)];
                                    if (!sptr || g_fn_sg_can_enter_star(sptr, arg5, arg6) != 0) {
                                        t2c_rejected = true;
                                        break;
                                    }
                                }
                            }
                        }
                    } else {
                        if (!comp_slot->bct_built) {
                            BuildT2cBctBlockedMask(*comp_slot, topo, arg5, arg6);
                        }
                        if (comp_slot->bct_built &&
                            topo->IsBctProvablyUnreachable(start_id, goal_id, comp_slot->blocked_art_mask)) {
                            t2c_rejected = true;
                        } else {
                            BuildT2cComponents(*comp_slot, topo, country, arg5, arg6, nav_flags_comp);
                        }
                    }
                } else if (!comp_slot->built && comp_slot->query_count >= 2u) {
                    BuildT2cComponents(*comp_slot, topo, country, arg5, arg6, nav_flags_comp);
                }
                if (!t2c_rejected && comp_slot->built &&
                    T2cIsProvablyUnreachable(*comp_slot, topo, country, nav_flags_comp, start_id, goal_id)) {
                    t2c_rejected = true;
                }
                if (t2c_rejected) {
                    thread_local uint32_t t_t2_acc = 0u;
                    BumpStatCold4096(g_stat_t2, t_t2_acc);
                    T2PathEntry miss_e{};
                    miss_e.key  = t2_key;
                    miss_e.cost = -100000LL;
                    miss_e.len  = 0u;
                    T2PathStore(t2_hash, miss_e);
                    *out_cost = -100000LL;
                    return out_cost;
                }
            }
        }

        // Quick directed-landmark dead-end check before preparing heap
        const int64_t h0 = topo->AltHeuristic(start_id, goal_id);
        if (h0 >= kSgAltInf) {
            if (t2_can_cache) {
                T2PathEntry miss_e{};
                miss_e.key  = t2_key;
                miss_e.cost = -100000LL;
                miss_e.len  = 0u;
                T2PathStore(t2_hash, miss_e);
            }
            if (comp_slot && !comp_slot->built) {
                BuildT2cComponents(*comp_slot, topo, country, arg5, arg6, nav_flags_comp);
            }
            *out_cost = -100000LL;
            return out_cost;
        }

        if (!t_sg_ws.Prepare(topo->total_nodes)) {
            return g_orig_stargraph_findpath(out_cost, start_star, goal_star, out_path, arg5, arg6);
        }
        ScopedBoolFlag ws_guard(t_sg_ws.in_use);

        // Pre-seed goal_id as passable (already verified above)
        t_sg_ws.enter_gen[static_cast<size_t>(goal_id)] = t_sg_ws.cur_gen;
        t_sg_ws.enter_res[static_cast<size_t>(goal_id)] = 0u;

        auto cached_can_enter = [&](int32_t sid, const uint8_t* sptr) noexcept -> uint8_t {
            if (t_sg_ws.enter_gen[static_cast<size_t>(sid)] == t_sg_ws.cur_gen) {
                return t_sg_ws.enter_res[static_cast<size_t>(sid)];
            }
            const uint8_t res = (g_fn_sg_can_enter_star(sptr, arg5, arg6) != 0) ? 2u : 0u;
            t_sg_ws.enter_gen[static_cast<size_t>(sid)] = t_sg_ws.cur_gen;
            t_sg_ws.enter_res[static_cast<size_t>(sid)] = res;
            return res;
        };

        StarGraphNode& snode = t_sg_ws.nodes[static_cast<size_t>(start_id)];
        snode.star_ptr  = start_star;
        snode.parent    = nullptr;
        snode.g_score   = 0LL;
        snode.is_bypass = 0;
        snode.pad       = 0;
        t_sg_ws.PushHeap(start_id, h0, 0LL, 0, 0u);

        int64_t best_goal_g = kSgAltInf;
        bool found = false;
        const bool allow_hl = (eff_nav_flags & 0x08u) != 0u;

        auto relax_star = [&](int32_t dst_id,
                              const uint8_t* dst_star,
                              StarGraphNode* parent_node,
                              int64_t cand_g,
                              int16_t cand_depth,
                              int32_t is_bp) noexcept {
            const int64_t h = topo->AltHeuristic(dst_id, goal_id);
            if (h >= kSgAltInf) return;
            const int64_t cand_f = cand_g + h;
            if (topo->alt.valid && best_goal_g < kSgAltInf && cand_f > best_goal_g) return;

            const uint8_t st = t_sg_ws.GetState(dst_id);
            StarGraphNode* dst_node = &t_sg_ws.nodes[static_cast<size_t>(dst_id)];
            const uint8_t prio = (dst_id == static_cast<int32_t>(goal_id)) ? 2u : 0u;
            if (st == 1u) {
                if (cand_g < dst_node->g_score ||
                    (cand_g == dst_node->g_score && cand_depth < t_sg_ws.state[static_cast<size_t>(dst_id)].depth)) {
                    dst_node->parent    = parent_node;
                    dst_node->g_score   = cand_g;
                    dst_node->is_bypass = is_bp;
                    t_sg_ws.DecreaseKey(static_cast<int16_t>(dst_id), cand_f, cand_g, cand_depth, prio);
                    if (dst_id == static_cast<int32_t>(goal_id) && cand_g < best_goal_g) {
                        best_goal_g = cand_g;
                    }
                }
            } else {
                dst_node->star_ptr  = dst_star;
                dst_node->parent    = parent_node;
                dst_node->g_score   = cand_g;
                dst_node->is_bypass = is_bp;
                dst_node->pad       = 0;
                t_sg_ws.PushHeap(static_cast<int16_t>(dst_id), cand_f, cand_g, cand_depth, prio);
                if (dst_id == static_cast<int32_t>(goal_id) && cand_g < best_goal_g) {
                    best_goal_g = cand_g;
                }
            }
        };

        while (!t_sg_ws.heap.Empty()) {
            if (topo->alt.valid && best_goal_g < kSgAltInf && t_sg_ws.heap.Top().key.f_score > best_goal_g) {
                found = true;
                break;
            }
            const int16_t cur_id = t_sg_ws.PopMin();
            t_sg_ws.SetClosed(cur_id);

            if (cur_id == goal_id) {
                found = true;
                break;
            }

            if (static_cast<int32_t>(cur_id) < num_stars) {
                StarGraphNode* cur_node  = &t_sg_ws.nodes[static_cast<size_t>(cur_id)];
                const uint8_t* cur_star  = cur_node->star_ptr;
                const int64_t  cur_g     = cur_node->g_score;
                const int16_t  cur_depth = t_sg_ws.state[static_cast<size_t>(cur_id)].depth;
                const int16_t  next_dep  = static_cast<int16_t>(cur_depth + 1);

                if (allow_hl) {
                    const int32_t eb = topo->hl_off[static_cast<size_t>(cur_id)];
                    const int32_t ee = topo->hl_off[static_cast<size_t>(cur_id) + 1u];
                    for (int32_t e = eb; e < ee; ++e) {
                        const int32_t dst_id = static_cast<int32_t>(topo->hl_dst[static_cast<size_t>(e)]);
                        if (t_sg_ws.GetState(dst_id) == 2u) continue;
                        const uint8_t* dst_star = topo->stars[static_cast<size_t>(dst_id)];
                        if (!dst_star || dst_star == cur_star) continue;
                        if (g_fn_sg_can_leave_hl(cur_star, dst_star, arg5) == 0u) continue;
                        if (cached_can_enter(dst_id, dst_star) != 0u) {
                            t_sg_ws.SetClosed(dst_id);
                            continue;
                        }
                        const int64_t ec = ApplyNavEdgeModifiers(topo->hl_base[static_cast<size_t>(e)], dst_star, nav);
                        relax_star(dst_id, dst_star, cur_node, cur_g + ec, next_dep, 0);
                    }
                }

                // B) Contracted Gateway Hub Entries (0-cost edge u -> hub_h)
                {
                    const int32_t eb = topo->hub_entry_off[static_cast<size_t>(cur_id)];
                    const int32_t ee = topo->hub_entry_off[static_cast<size_t>(cur_id) + 1u];
                    for (int32_t e = eb; e < ee; ++e) {
                        const auto& he = topo->hub_entries[static_cast<size_t>(e)];
                        const int32_t hub_id = num_stars + static_cast<int32_t>(he.hub_idx);
                        const uint8_t hst = t_sg_ws.GetState(hub_id);
                        if (hst == 2u) continue;
                        StarGraphNode* hnode = &t_sg_ws.nodes[static_cast<size_t>(hub_id)];
                        if (hst == 1u && hnode->parent == cur_node) continue;
                        if (g_fn_sg_can_use_bypass(country, he.src_bypass) == 0u) continue;
                        const int64_t hh = topo->AltHeuristic(hub_id, goal_id);
                        if (hh >= kSgAltInf) continue;
                        const int64_t hf = cur_g + hh;
                        if (topo->alt.valid && best_goal_g < kSgAltInf && hf > best_goal_g) continue;
                        if (hst == 1u) {
                            if (cur_g < hnode->g_score ||
                                (cur_g == hnode->g_score && cur_depth < t_sg_ws.state[static_cast<size_t>(hub_id)].depth)) {
                                hnode->parent  = cur_node;
                                hnode->g_score = cur_g;
                                t_sg_ws.DecreaseKey(static_cast<int16_t>(hub_id), hf, cur_g, cur_depth, 1u);
                            }
                        } else {
                            hnode->star_ptr  = nullptr;
                            hnode->parent    = cur_node;
                            hnode->g_score   = cur_g;
                            hnode->is_bypass = 1;
                            hnode->pad       = 0;
                            t_sg_ws.PushHeap(static_cast<int16_t>(hub_id), hf, cur_g, cur_depth, 1u);
                        }
                    }
                }

                // C) Direct (non-hub) bypass edges (zero PopulateBypass / BypassHasTarget!)
                {
                    const int32_t eb = topo->dir_bp_off[static_cast<size_t>(cur_id)];
                    const int32_t ee = topo->dir_bp_off[static_cast<size_t>(cur_id) + 1u];
                    const uint8_t* last_src = nullptr;
                    bool last_src_ok = false;
                    for (int32_t e = eb; e < ee; ++e) {
                        const auto& be = topo->dir_bypasses[static_cast<size_t>(e)];
                        const int32_t dst_id = static_cast<int32_t>(be.dst_star_id);
                        if (t_sg_ws.GetState(dst_id) == 2u) continue;
                        if (be.src_bypass != last_src) {
                            last_src    = be.src_bypass;
                            last_src_ok = (g_fn_sg_can_use_bypass(country, be.src_bypass) != 0u);
                        }
                        if (!last_src_ok) continue;
                        if (g_fn_sg_can_use_bypass(country, be.dst_bypass) == 0u) continue;
                        if (cached_can_enter(dst_id, be.dst_star) != 0u) {
                            t_sg_ws.SetClosed(dst_id);
                            continue;
                        }
                        const int64_t ec = ApplyNavEdgeModifiers(be.base_cost, be.dst_star, nav);
                        relax_star(dst_id, be.dst_star, cur_node, cur_g + ec, next_dep, 1);
                    }
                }
            } else {
                // Virtual hub expansion (popped AT MOST ONCE per FindPath!)
                const int32_t h = static_cast<int32_t>(cur_id) - num_stars;
                StarGraphNode* u_node   = t_sg_ws.nodes[static_cast<size_t>(cur_id)].parent;
                const uint8_t* u_star   = u_node->star_ptr;
                const int64_t  u_g      = u_node->g_score;
                const int16_t  next_dep = static_cast<int16_t>(t_sg_ws.state[static_cast<size_t>(cur_id)].depth + 1);
                const int64_t  h_base   = topo->hub_base_cost[h];

                for (const auto& m : topo->hub_members[h]) {
                    const int32_t v_id = static_cast<int32_t>(m.star_id);
                    if (m.star_ptr == u_star || t_sg_ws.GetState(v_id) == 2u) continue;
                    if (g_fn_sg_can_use_bypass(country, m.bypass_ptr) == 0u) continue;
                    if (cached_can_enter(v_id, m.star_ptr) != 0u) {
                        t_sg_ws.SetClosed(v_id);
                        continue;
                    }
                    const int64_t ec = ApplyNavEdgeModifiers(h_base, m.star_ptr, nav);
                    relax_star(v_id, m.star_ptr, u_node, u_g + ec, next_dep, 1);
                }
            }
        }

        thread_local uint32_t t_t3_acc = 0u;
        BumpStatCold4096(g_stat_t3, t_t3_acc);
        thread_local uint32_t t_n12b_acc = 0u;
        BumpStatCold4096(g_stat_n12b, t_n12b_acc);

        if (found) {
            StarGraphNode* gnode = &t_sg_ws.nodes[static_cast<size_t>(goal_id)];
            if (t2_can_cache) {
                uint16_t plen = 0u;
                for (const StarGraphNode* p = gnode; p != nullptr && plen <= 64u; p = p->parent) {
                    ++plen;
                }
                if (plen >= 1u && plen <= 64u) {
                    T2PathEntry pe{};
                    pe.key  = t2_key;
                    pe.cost = gnode->g_score;
                    pe.len  = plen;
                    uint16_t idx = plen;
                    for (const StarGraphNode* p = gnode; p != nullptr; p = p->parent) {
                        --idx;
                        pe.stars[idx]     = p->star_ptr;
                        pe.is_bypass[idx] = static_cast<uint8_t>(p->is_bypass ? 1u : 0u);
                    }
                    T2PathStore(t2_hash, pe);
                }
            }
            const int64_t* res_ptr = g_fn_sg_build_path(gnode, nullptr, out_path);
            *out_cost = *res_ptr;
            return out_cost;
        }

        if (t2_can_cache) {
            T2PathEntry miss_e{};
            miss_e.key  = t2_key;
            miss_e.cost = -100000LL;
            miss_e.len  = 0u;
            T2PathStore(t2_hash, miss_e);
        }
        if (comp_slot && !comp_slot->built) {
            BuildT2cComponents(*comp_slot, topo, country, arg5, arg6, nav_flags_comp);
        }
        *out_cost = -100000LL;
        return out_cost;
    }

    // Serial / fallback path (generation-stamped Dijkstra + per-FindPath memo + O(1) goal rejection)
    if (!t_sg_ws.Prepare(num_stars)) {
        return g_orig_stargraph_findpath(out_cost, start_star, goal_star, out_path, arg5, arg6);
    }
    ScopedBoolFlag ws_guard(t_sg_ws.in_use);

    StarGraphNode& snode = t_sg_ws.nodes[static_cast<size_t>(start_id)];
    snode.star_ptr  = start_star;
    snode.parent    = nullptr;
    snode.g_score   = 0LL;
    snode.is_bypass = 0;
    snode.pad       = 0;
    t_sg_ws.PushHeap(start_id, 0LL);

    bool found = false;
    while (!t_sg_ws.heap.Empty()) {
        const int16_t cur_id = t_sg_ws.PopMin();
        t_sg_ws.SetClosed(cur_id);
        StarGraphNode* cur_node = &t_sg_ws.nodes[static_cast<size_t>(cur_id)];
        const uint8_t* cur_star = cur_node->star_ptr;

        if (cur_star == goal_star) {
            const int64_t* res_ptr = g_fn_sg_build_path(cur_node, nullptr, out_path);
            *out_cost = *res_ptr;
            found = true;
            break;
        }

        const int32_t hl_cnt = *reinterpret_cast<const int32_t*>(cur_star + 0x65Cu);
        int32_t total_edges  = hl_cnt;
        const uint32_t* bypass_handles = nullptr;
        if (*reinterpret_cast<const int32_t*>(cur_star + 0x67Cu) != 0) {
            g_fn_sg_populate_bypass(cur_star);
            uint8_t* tls_base = *reinterpret_cast<uint8_t* const*>(__readgsqword(0x58u));
            if (tls_base[0x10u] == 0u) {
                g_fn_sg_tls_init();
            }
            const uint8_t* tls_arr = tls_base + g_sg_tls_bypass_off;
            total_edges += *reinterpret_cast<const int32_t*>(tls_arr + 0x14u);
            bypass_handles = *reinterpret_cast<const uint32_t* const*>(tls_arr + 0x08u);
        }

        const uint8_t* hl_base = (hl_cnt > 0)
            ? *reinterpret_cast<const uint8_t* const*>(cur_star + 0x650u)
            : nullptr;

        for (int32_t edge_idx = 0; edge_idx < total_edges; ++edge_idx) {
            uint32_t dst_handle = 0u;
            if (edge_idx < hl_cnt) {
                dst_handle = *reinterpret_cast<const uint32_t*>(hl_base + static_cast<size_t>(edge_idx) * 0x20u + 8u);
            } else {
                const uint32_t bh = bypass_handles[static_cast<size_t>(edge_idx - hl_cnt)];
                const uint8_t* bypass = LookupPoolObject(g_sg_bypass_pool_slot, g_sg_null_bypass_slot, bh, 8u);
                dst_handle = *reinterpret_cast<const uint32_t*>(bypass + 0x78u);
            }

            const int16_t dst_id = static_cast<int16_t>(dst_handle & 0xFFFFu);
            if (dst_id < 0 || static_cast<int32_t>(dst_id) >= num_stars) continue;

            const uint8_t dst_st = t_sg_ws.GetState(dst_id);
            if (dst_st == 2u) continue;

            const uint8_t* dst_star = LookupPoolObject(g_sg_star_pool_slot, g_sg_null_star_slot, dst_handle, 8u);
            const int32_t trav = g_fn_sg_can_traverse(cur_node, dst_star, edge_idx, arg5, arg6);
            if (trav == 1) continue;
            if (trav == 2) {
                t_sg_ws.SetClosed(dst_id);
                continue;
            }

            StarGraphNode* dst_node = &t_sg_ws.nodes[static_cast<size_t>(dst_id)];
            int64_t tmp_edge_cost = 0;
            if (dst_st == 1u) {
                const int64_t ec = *g_fn_sg_edge_cost(&tmp_edge_cost, cur_star, dst_node->star_ptr, edge_idx, arg5);
                const int64_t cand_g = cur_node->g_score + ec;
                bool better = (cand_g < dst_node->g_score);
                if (!better && cand_g == dst_node->g_score) {
                    better = (1 + StarGraphTlsWorkspace::NodeDepth(cur_node) < StarGraphTlsWorkspace::NodeDepth(dst_node));
                }
                if (better) {
                    dst_node->parent    = cur_node;
                    dst_node->g_score   = cand_g;
                    dst_node->is_bypass = (edge_idx >= hl_cnt) ? 1 : 0;
                    t_sg_ws.DecreaseKey(dst_id, cand_g);
                }
            } else {
                const int64_t ec = *g_fn_sg_edge_cost(&tmp_edge_cost, cur_star, dst_star, edge_idx, arg5);
                const int64_t cand_g = cur_node->g_score + ec;
                dst_node->star_ptr  = dst_star;
                dst_node->parent    = cur_node;
                dst_node->g_score   = cand_g;
                dst_node->is_bypass = (edge_idx >= hl_cnt) ? 1 : 0;
                dst_node->pad       = 0;
                t_sg_ws.PushHeap(dst_id, cand_g);
            }
        }
    }

    thread_local uint32_t t_n12b_acc = 0u;
    BumpStatCold4096(g_stat_n12b, t_n12b_acc);
    if (!found) {
        *out_cost = -100000LL;
    }
    return out_cost;
}

void InstallN12b(uintptr_t host_base, bool enable_t123) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_stargraph_findpath_fn || sigs.near_stargraph_findpath_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_stargraph_findpath_fn;
    // StarPool slot: 48 8B 05 ?? ?? ?? ?? 44 8B 78 24
    {
        static constexpr uint8_t p[] = { 0x48u, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x44u, 0x8Bu, 0x78u, 0x24u };
        static constexpr uint8_t m[] = { 1,1,1,0,0,0,0, 1,1,1,1 };
        const uintptr_t h = FindPatternInSpan(fn_addr, 0x60u, p, m, sizeof(p));
        if (!h || !DecodeRel32Target(h, 7u, 3u, &g_sg_star_pool_slot)) return;
    }
    // PopulateBypass + TlsInit + tls_bypass_off:
    // 83 B9 7C 06 00 00 00 74 ?? E8 <populate> ... E8 <tls_init> B8 <tls_off32>
    {
        static constexpr uint8_t p[] = { 0x83u, 0xB9u, 0x7Cu, 0x06u, 0x00u, 0x00u, 0x00u, 0x74u, 0, 0xE8u };
        static constexpr uint8_t m[] = { 1,1,1,1,1,1,1, 1, 0, 1 };
        const uintptr_t h = FindPatternInSpan(fn_addr + 0x400u, 0x100u, p, m, sizeof(p));
        if (!h) return;
        uintptr_t pop_va = 0u;
        if (!DecodeCallE8Target(h + 9u, &pop_va)) return;
        g_fn_sg_populate_bypass = reinterpret_cast<FnPopulateBypass>(pop_va);

        // Next E8 within 0x30 bytes is TlsInit, immediately followed by B8 <u32>
        uint8_t tail[0x34] = {};
        if (!eng::patch::SafeReadBytes(h + 14u, tail, sizeof(tail))) return;
        bool got_tls = false;
        for (size_t i = 0u; i + 10u <= sizeof(tail); ++i) {
            if (tail[i] == 0xE8u && tail[i + 5u] == 0xB8u) {
                uintptr_t tls_va = 0u;
                if (DecodeCallE8Target(h + 14u + i, &tls_va)) {
                    g_fn_sg_tls_init = reinterpret_cast<FnTlsInit>(tls_va);
                    std::memcpy(&g_sg_tls_bypass_off, tail + i + 6u, 4u);
                    got_tls = true;
                    break;
                }
            }
        }
        if (!got_tls || g_sg_tls_bypass_off == 0u) return;
    }
    // BypassPool, NullBypass, NullStar, CanTraverse, EdgeCost:
    uintptr_t ct_va = 0u;
    uintptr_t ec_va = 0u;
    {
        static constexpr uint8_t p_bp[] = { 0x48u, 0x83u, 0x3Du, 0, 0, 0, 0, 0x00u, 0x74u };
        static constexpr uint8_t m_bp[] = { 1,1,1,0,0,0,0, 1, 1 };
        const uintptr_t h_bp = FindPatternInSpan(fn_addr + 0x4C0u, 0xA0u, p_bp, m_bp, sizeof(p_bp));
        if (!h_bp || !DecodeRel32Target(h_bp, 8u, 3u, &g_sg_bypass_pool_slot)) return;

        // NullBypass: 48 8B 05 ?? ?? ?? ?? 8B 58 78 (mov rax, [rip+disp]; mov ebx, [rax+0x78])
        static constexpr uint8_t p_nb[] = { 0x48u, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x8Bu, 0x58u, 0x78u };
        static constexpr uint8_t m_nb[] = { 1,1,1,0,0,0,0, 1,1,1 };
        const uintptr_t h_nb = FindPatternInSpan(h_bp, 0x70u, p_nb, m_nb, sizeof(p_nb));
        if (!h_nb || !DecodeRel32Target(h_nb, 7u, 3u, &g_sg_null_bypass_slot)) return;

        // CanTraverse: E8 <CanTraverse> 83 E8 01
        static constexpr uint8_t p_ct[] = { 0xE8u, 0, 0, 0, 0, 0x83u, 0xE8u, 0x01u };
        static constexpr uint8_t m_ct[] = { 1, 0, 0, 0, 0, 1, 1, 1 };
        const uintptr_t h_ct = FindPatternInSpan(h_nb, 0x100u, p_ct, m_ct, sizeof(p_ct));
        if (!h_ct || !DecodeCallE8Target(h_ct, &ct_va)) return;
        g_fn_sg_can_traverse = reinterpret_cast<FnCanTraverse>(ct_va);

        // Scan backwards up to 0x30 bytes before h_ct for `48 8B 35 ?? ?? ?? ??` (NullStar)
        static constexpr uint8_t p_ns[] = { 0x48u, 0x8Bu, 0x35u };
        static constexpr uint8_t m_ns[] = { 1, 1, 1 };
        const uintptr_t h_ns = FindPatternInSpan(h_ct - 0x30u, 0x30u, p_ns, m_ns, sizeof(p_ns));
        if (!h_ns || !DecodeRel32Target(h_ns, 7u, 3u, &g_sg_null_star_slot)) return;

        // EdgeCost: first E8 after h_ct within 0x70 bytes
        static constexpr uint8_t p_ec[] = { 0xE8u, 0, 0, 0, 0, 0x48u, 0x8Bu, 0x00u };
        static constexpr uint8_t m_ec[] = { 1, 0, 0, 0, 0, 1, 1, 1 };
        const uintptr_t h_ec = FindPatternInSpan(h_ct + 8u, 0x70u, p_ec, m_ec, sizeof(p_ec));
        if (!h_ec || !DecodeCallE8Target(h_ec, &ec_va)) return;
        g_fn_sg_edge_cost = reinterpret_cast<FnEdgeCost>(ec_va);
    }
    // BuildPath: 49 8B CD E8 <build_path> 48 8B 08 (mov rcx, r13; call BuildPath; mov rcx, [rax])
    {
        static constexpr uint8_t p[] = { 0x49u, 0x8Bu, 0xCDu, 0xE8u, 0, 0, 0, 0, 0x48u, 0x8Bu, 0x08u };
        static constexpr uint8_t m[] = { 1,1,1, 1, 0,0,0,0, 1,1,1 };
        const uintptr_t h = FindPatternInSpan(fn_addr + 0x980u, 0x100u, p, m, sizeof(p));
        uintptr_t bp_va = 0u;
        if (!h || !DecodeCallE8Target(h + 3u, &bp_va)) return;
        g_fn_sg_build_path = reinterpret_cast<FnBuildPath>(bp_va);
    }

    // Additional 0-RVA decodes for T2 + T3 (non-fatal: graceful fallback to Dijkstra)
    g_sg_t23_ready = false;
    if (enable_t123 && ct_va && ec_va) {
        // From CanTraverse (0x00F82660): CanLeaveHyperlane, CanEnterStar, CanUseBypass
        {
            static constexpr uint8_t p_cl[] = { 0xE8u, 0, 0, 0, 0, 0x84u, 0xC0u, 0x0Fu, 0x84u };
            static constexpr uint8_t m_cl[] = { 1,0,0,0,0, 1,1, 1,1 };
            const uintptr_t h_cl = FindPatternInSpan(ct_va + 0x30u, 0x40u, p_cl, m_cl, sizeof(p_cl));
            uintptr_t va = 0u;
            if (h_cl && DecodeCallE8Target(h_cl, &va)) {
                g_fn_sg_can_leave_hl = reinterpret_cast<FnCanLeaveHyperlane>(va);
            }

            static constexpr uint8_t p_ce[] = {
                0x48u, 0x8Bu, 0xD5u, 0x49u, 0x8Bu, 0xCCu, 0xE8u, 0, 0, 0, 0, 0xE9u
            };
            static constexpr uint8_t m_ce[] = { 1,1,1, 1,1,1, 1,0,0,0,0, 1 };
            const uintptr_t h_ce = FindPatternInSpan(ct_va + 0x50u, 0x30u, p_ce, m_ce, sizeof(p_ce));
            va = 0u;
            if (h_ce && DecodeCallE8Target(h_ce + 6u, &va)) {
                g_fn_sg_can_enter_star = reinterpret_cast<FnCanEnterStar>(va);
            }

            static constexpr uint8_t p_cb[] = {
                0x48u, 0x8Bu, 0x4Du, 0x08u, 0x48u, 0x8Bu, 0xD3u, 0xE8u, 0, 0, 0, 0, 0x84u, 0xC0u
            };
            static constexpr uint8_t m_cb[] = { 1,1,1,1, 1,1,1, 1,0,0,0,0, 1,1 };
            const uintptr_t h_cb = FindPatternInSpan(ct_va + 0x120u, 0x70u, p_cb, m_cb, sizeof(p_cb));
            va = 0u;
            if (h_cb && DecodeCallE8Target(h_cb + 7u, &va)) {
                g_fn_sg_can_use_bypass = reinterpret_cast<FnCanUseBypass>(va);
            }
        }

        // From EdgeCost (0x00F83090): BaseCost, StormPool, NullStorm, StormWeight
        uintptr_t base_cost_va = 0u;
        {
            static constexpr uint8_t p_bc[] = { 0x48u, 0x8Du, 0x4Cu, 0x24u, 0x30u, 0xE8u };
            static constexpr uint8_t m_bc[] = { 1,1,1,1,1, 1 };
            const uintptr_t h_bc = FindPatternInSpan(ec_va, 0x30u, p_bc, m_bc, sizeof(p_bc));
            if (h_bc && DecodeCallE8Target(h_bc + 5u, &base_cost_va)) {
                g_fn_sg_base_cost = reinterpret_cast<FnBaseEdgeCost>(base_cost_va);
            }

            static constexpr uint8_t p_sp[] = {
                0x48u, 0x8Bu, 0x15u, 0, 0, 0, 0,
                0x48u, 0x85u, 0xD2u, 0x74u, 0,
                0x44u, 0x8Bu, 0x87u, 0xF8u, 0x12u, 0x00u, 0x00u
            };
            static constexpr uint8_t m_sp[] = {
                1,1,1,0,0,0,0,
                1,1,1, 1,0,
                1,1,1,1,1,1,1
            };
            const uintptr_t h_sp = FindPatternInSpan(ec_va + 0xB0u, 0x50u, p_sp, m_sp, sizeof(p_sp));
            if (h_sp && DecodeRel32Target(h_sp, 7u, 3u, &g_sg_storm_pool_slot)) {
                static constexpr uint8_t p_ns[] = {
                    0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0,
                    0x48u, 0x8Bu, 0x41u, 0x18u,
                    0x48u, 0x83u, 0xC1u, 0x18u,
                    0xFFu, 0x50u, 0x08u
                };
                static constexpr uint8_t m_ns[] = {
                    1,1,1,0,0,0,0,
                    1,1,1,1,
                    1,1,1,1,
                    1,1,1
                };
                const uintptr_t h_ns = FindPatternInSpan(h_sp + 0x20u, 0x40u, p_ns, m_ns, sizeof(p_ns));
                if (h_ns && DecodeRel32Target(h_ns, 7u, 3u, &g_sg_null_storm_slot)) {
                    static constexpr uint8_t p_sw[] = {
                        0x48u, 0x0Fu, 0x45u, 0x0Du, 0, 0, 0, 0, 0x48u, 0x03u, 0xCBu
                    };
                    static constexpr uint8_t m_sw[] = { 1,1,1,1,0,0,0,0, 1,1,1 };
                    const uintptr_t h_sw = FindPatternInSpan(h_ns + 0x10u, 0x30u, p_sw, m_sw, sizeof(p_sw));
                    if (h_sw) {
                        DecodeRel32Target(h_sw, 8u, 4u, &g_sg_storm_weight_ptr);
                    }
                }
            }
        }

        // From BaseCost (0x00850490): hl_windup_ptr and hl_speed_ptr
        if (base_cost_va) {
            static constexpr uint8_t p_hl[] = {
                0x48u, 0x8Bu, 0x1Du, 0, 0, 0, 0,
                0x4Cu, 0x8Bu, 0x15u, 0, 0, 0, 0,
                0x48u, 0x81u, 0xC3u, 0xA0u, 0x86u, 0x01u, 0x00u
            };
            static constexpr uint8_t m_hl[] = {
                1,1,1,0,0,0,0,
                1,1,1,0,0,0,0,
                1,1,1,1,1,1,1
            };
            const uintptr_t h_hl = FindPatternInSpan(base_cost_va + 0x20u, 0x40u, p_hl, m_hl, sizeof(p_hl));
            if (h_hl) {
                DecodeRel32Target(h_hl, 7u, 3u, &g_sg_hl_windup_ptr);
                DecodeRel32Target(h_hl + 7u, 7u, 3u, &g_sg_hl_speed_ptr);
            }
        }

        if (sigs.rva_is_dangerous_cached_fn) {
            g_fn_sg_is_dangerous_cached = reinterpret_cast<FnIsDangerousCached>(host_base + sigs.rva_is_dangerous_cached_fn);
        }

        g_sg_t23_ready = (g_fn_sg_can_leave_hl != nullptr &&
                          g_fn_sg_can_enter_star != nullptr &&
                          g_fn_sg_can_use_bypass != nullptr &&
                          g_fn_sg_base_cost != nullptr &&
                          g_fn_sg_is_dangerous_cached != nullptr &&
                          g_sg_storm_pool_slot != 0u &&
                          g_sg_null_storm_slot != 0u &&
                          g_sg_storm_weight_ptr != 0u &&
                          g_sg_hl_windup_ptr != 0u &&
                          g_sg_hl_speed_ptr != 0u);
    }

    HookFn("N12b.StarGraphFindPath",
           host_base,
           sigs.rva_stargraph_findpath_fn,
           sigs.near_stargraph_findpath_fn,
           reinterpret_cast<void*>(&DetourStarGraphFindPath),
           reinterpret_cast<void**>(&g_orig_stargraph_findpath));
}

// Ethic attraction memo + ship daily repair / UpdateStats / weapon-ratio patches.
using FnEthicCountryAttr = int64_t*(__fastcall*)(const uint8_t* ethic, int64_t* out_val, const uint8_t* country, uint32_t seed);

FnEthicCountryAttr g_orig_ethic_country_attr = nullptr;

struct N14EthicEntry {
    uint64_t  epoch      = 0u;
    uintptr_t ethic_ptr  = 0u;
    uint32_t  country_id = 0u;
    uint32_t  seed       = 0u;
    int64_t   value      = 0;
};

struct N14TlsEthicMemo {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    N14EthicEntry* slots = nullptr;

    ~N14TlsEthicMemo() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline N14EthicEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) N14EthicEntry[kSlots]();
        return slots;
    }
};

thread_local N14TlsEthicMemo t_n14_ethic_memo;

int64_t* __fastcall DetourEthicCountryAttr(const uint8_t* ethic,
                                           int64_t* out_val,
                                           const uint8_t* country,
                                           uint32_t seed) noexcept {
    if (ethic && out_val && stellaris_sim::IsScriptProfilerOffExport()) {
        // Fast path: 0 dynamic attraction modifiers -> max(0, base_value)
        if (*reinterpret_cast<const int32_t*>(ethic + 0x504u) == 0) {
            int64_t base = *reinterpret_cast<const int64_t*>(ethic + 0x4E8u);
            *out_val = (base > 0) ? base : 0;
            thread_local uint32_t t_n14_acc = 0u;
            BumpStatCold4096(g_stat_n14, t_n14_acc);
            return out_val;
        }
        if (country && stellaris_deep::IsInReadOnlyParForContext()) {
            const uint64_t  ep   = GetCacheEpoch();
            const uintptr_t eptr = reinterpret_cast<uintptr_t>(ethic);
            const uint32_t  cid  = *reinterpret_cast<const uint32_t*>(country + 0x20u);
            const uint64_t  h    = MixHash64(static_cast<uint64_t>(eptr)) ^
                                   MixHash64((static_cast<uint64_t>(cid) << 32u) | static_cast<uint64_t>(seed));
            N14EthicEntry* tbl = t_n14_ethic_memo.Ensure();
            if (tbl) {
                N14EthicEntry& e = tbl[static_cast<uint32_t>(h) & N14TlsEthicMemo::kMask];
                if (e.epoch == ep && e.ethic_ptr == eptr && e.country_id == cid && e.seed == seed) {
                    *out_val = e.value;
                    thread_local uint32_t t_n14_acc = 0u;
                    BumpStatCold4096(g_stat_n14, t_n14_acc);
                    return out_val;
                }
                int64_t* res = g_orig_ethic_country_attr(ethic, out_val, country, seed);
                e.epoch      = ep;
                e.ethic_ptr  = eptr;
                e.country_id = cid;
                e.seed       = seed;
                e.value      = *res;
                return res;
            }
        }
    }
    return g_orig_ethic_country_attr(ethic, out_val, country, seed);
}

void InstallN14(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    if (sigs.rva_ethic_country_attr_fn && sigs.near_ethic_country_attr_fn >= 5u) {
        HookFn("N14.EthicCountryAttr",
               host_base,
               sigs.rva_ethic_country_attr_fn,
               sigs.near_ethic_country_attr_fn,
               reinterpret_cast<void*>(&DetourEthicCountryAttr),
               reinterpret_cast<void**>(&g_orig_ethic_country_attr));
    }

    // CShip::DailyRepair: hoist fleet state byte check `[r8+0x1280]` before CountryPool lookup
    if (sigs.rva_ship_daily_repair_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_ship_daily_repair_fn;
        // Site at +0x5F: 41 8B 80 48 04 00 00 (mov eax, dword ptr [r8+0x448], 7 bytes)
        static constexpr uint8_t kSitePat[]  = { 0x41u, 0x8Bu, 0x80u, 0x48u, 0x04u, 0x00u, 0x00u };
        static constexpr uint8_t kSiteMask[] = { 1, 1, 1, 1, 1, 1, 1 };
        const uintptr_t site = FindPatternInSpan(fn_addr + 0x40u, 0x50u, kSitePat, kSiteMask, sizeof(kSitePat));

        // Skip target: 40 32 F6 89 75 77 49 8B CE (xor sil, sil; mov [rbp+0x77], esi; mov rcx, r14)
        static constexpr uint8_t kTgtPat[]  = { 0x40u, 0x32u, 0xF6u, 0x89u, 0x75u, 0x77u, 0x49u, 0x8Bu, 0xCEu };
        static constexpr uint8_t kTgtMask[] = { 1, 1, 1, 1, 1, 1, 1, 1, 1 };
        const uintptr_t skip_tgt = site ? FindPatternInSpan(site + 0x80u, 0x160u, kTgtPat, kTgtMask, sizeof(kTgtPat)) : 0u;
        if (site && skip_tgt) {
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 64u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                // Only fleet states {5, 6, 9} at [r8+0x1280] enter repair check; eax is dead at site+0x5F.
                static constexpr uint8_t kHead[] = {
                    0x41u, 0x0Fu, 0xB6u, 0x80u, 0x80u, 0x12u, 0x00u, 0x00u, // movzx eax, byte ptr [r8+0x1280]
                    0x83u, 0xE8u, 0x05u,                                    // sub eax, 5
                    0xA8u, 0xFAu                                            // test al, 0xFA
                };
                std::memcpy(p, kHead, sizeof(kHead));
                p += sizeof(kHead);
                *p++ = 0x75u; uint8_t* jnz_skip = p++;
                *p++ = 0x3Cu; *p++ = 0x05u;
                *p++ = 0x74u; uint8_t* je_skip  = p++;
                std::memcpy(p, kSitePat, 7u);
                p += 7u;
                if (EmitRel32Jmp(p, site + 7u)) {
                    *jnz_skip = static_cast<uint8_t>(p - (jnz_skip + 1));
                    *je_skip  = static_cast<uint8_t>(p - (je_skip + 1));
                    if (EmitRel32Jmp(p, skip_tgt) &&
                        eng::patch::InstallRawNear5Jump("N14.ShipDailyRepairSkip", site, kSitePat, 7u, stub)) {
                        g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
    }

    // CShip::UpdateStats: skip 2 duplicate FleetPool lookups (rbx already holds fleet!)
    if (sigs.rva_ship_upd_stats_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_ship_upd_stats_fn;
        // Pattern: 48 85 D2 74 2D 44 8B 86 58 0A 00 00 ... (57 bytes total to `48 8B 46 40`)
        static constexpr uint8_t kDupPat[] = {
            0x48u, 0x85u, 0xD2u, 0x74u, 0x2Du,
            0x44u, 0x8Bu, 0x86u, 0x58u, 0x0Au, 0x00u, 0x00u
        };
        static constexpr uint8_t kDupMask[] = { 1,1,1,1,1, 1,1,1,1,1,1,1 };
        const uintptr_t hit1 = FindPatternInSpan(fn_addr + 0x100u, 0x70u, kDupPat, kDupMask, sizeof(kDupPat));
        const uintptr_t hit2 = hit1 ? FindPatternInSpan(hit1 + 0x50u, 0x70u, kDupPat, kDupMask, sizeof(kDupPat)) : 0u;
        const uint8_t exp_hdr[3] = { 0x48u, 0x85u, 0xD2u };
        const uint8_t jmp_hdr[3] = { 0xEBu, 0x37u, 0x90u };
        uint8_t tail_chk[4] = {};
        if (hit1 && eng::patch::SafeReadBytes(hit1 + 0x39u, tail_chk, 4u) &&
            tail_chk[0] == 0x48u && tail_chk[1] == 0x8Bu && tail_chk[2] == 0x46u && tail_chk[3] == 0x40u) {
            if (eng::patch::InstallCodeBytesPatch("N14.ShipUpdStatsDup1", hit1, exp_hdr, jmp_hdr, 3u)) {
                g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
            }
        }
        if (hit2 && eng::patch::SafeReadBytes(hit2 + 0x39u, tail_chk, 4u) &&
            tail_chk[0] == 0x48u && tail_chk[1] == 0x8Bu && tail_chk[2] == 0x46u && tail_chk[3] == 0x40u) {
            if (eng::patch::InstallCodeBytesPatch("N14.ShipUpdStatsDup2", hit2, exp_hdr, jmp_hdr, 3u)) {
                g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    }

    // AutoShipDesigner weapon ratios: NOP duplicate 23-byte `test rcx,rcx; je; mov rax,[rcx]; call [rax+8]; test al,al; je`
    if (sigs.rva_ship_wep_ratios_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_ship_wep_ratios_fn;
        static constexpr uint8_t kPat[] = {
            0x48u, 0x85u, 0xC9u,
            0x0Fu, 0x84u, 0, 0, 0, 0,
            0x48u, 0x8Bu, 0x01u,
            0xFFu, 0x50u, 0x08u,
            0x84u, 0xC0u,
            0x0Fu, 0x84u, 0, 0, 0, 0,
            0x49u, 0x8Bu, 0x45u, 0x08u
        };
        static constexpr uint8_t kMask[] = {
            1,1,1, 1,1,0,0,0,0, 1,1,1, 1,1,1, 1,1, 1,1,0,0,0,0, 1,1,1,1
        };
        const uintptr_t hit = FindPatternInSpan(fn_addr + 0xB0u, 0x70u, kPat, kMask, sizeof(kPat));
        if (hit) {
            uint8_t exp23[23] = {};
            uint8_t nop23[23];
            std::memset(nop23, 0x90, sizeof(nop23));
            if (eng::patch::SafeReadBytes(hit, exp23, 23u) &&
                eng::patch::InstallCodeBytesPatch("N14.ShipWepRatiosDupIsValid", hit, exp23, nop23, 23u)) {
                g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    }
}

// Habitability modifiers (LTCG-wrapped pure leaf), zero-heap CalcHabitabilityFull, species collection.
struct HabCtx {
    uint8_t* flag_a;
    uint8_t* flag_b;
    int64_t* val_a;
    int64_t* val_b;
};

using FnApplyHabMods      = void(__fastcall*)(HabCtx* ctx, const uint8_t* mod);
using FnCollectOwnedSpec  = int32_t(__fastcall*)(const uint8_t* country, int32_t max_out, const uint8_t** out_buf);
using FnCollectPlanetSpec = void(__fastcall*)(const uint8_t* planet, void* arg2, void* arg3);
using FnGetBaseSpecies    = const uint8_t*(__fastcall*)(const uint8_t* species);

FnApplyHabMods      g_orig_apply_hab_mods      = nullptr;
FnCollectOwnedSpec  g_orig_collect_owned_spec  = nullptr;
FnCollectPlanetSpec g_orig_collect_planet_spec = nullptr;

uintptr_t        g_n15_mod_def_db_slot   = 0u;
uintptr_t        g_n15_planet_pool_slot  = 0u;
uintptr_t        g_n15_null_planet_slot  = 0u;
uintptr_t        g_n15_pg_pool_slot      = 0u;
uintptr_t        g_n15_null_pg_slot      = 0u;
uintptr_t        g_n15_sp_pool_slot      = 0u;
uintptr_t        g_n15_null_sp_slot      = 0u;
FnGetBaseSpecies g_fn_n15_base_species   = nullptr;

void __fastcall DetourApplyHabMods(HabCtx* ctx, const uint8_t* mod) noexcept {
    if (!ctx || !mod) return;
    const int32_t key_cnt = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    const int32_t val_cnt = *reinterpret_cast<const int32_t*>(mod + 0x44u);
    const int32_t* keys   = (key_cnt > 0) ? *reinterpret_cast<const int32_t* const*>(mod + 0x10u) : nullptr;
    const int64_t* vals16 = (val_cnt > 0) ? *reinterpret_cast<const int64_t* const*>(mod + 0x38u) : nullptr;

    int64_t min_1e4   = 0;
    bool    clamp_1e4 = false;
    int64_t min_1e6   = 0;
    bool    clamp_1e6 = false;
    const uint8_t* db = g_n15_mod_def_db_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_n15_mod_def_db_slot)
        : nullptr;
    if (db) {
        // 0x1E4 * 0xB0 = 0x14CC0; min at +0xA0 (= 0x14D60), flags at +0xA8 (= 0x14D68)
        // 0x1E6 * 0xB0 = 0x14E20; min at +0xA0 (= 0x14EC0), flags at +0xA8 (= 0x14EC8)
        min_1e4   = *reinterpret_cast<const int64_t*>(db + 0x14D60u);
        clamp_1e4 = ((*reinterpret_cast<const uint32_t*>(db + 0x14D68u)) & 0x20u) != 0u;
        min_1e6   = *reinterpret_cast<const int64_t*>(db + 0x14EC0u);
        clamp_1e6 = ((*reinterpret_cast<const uint32_t*>(db + 0x14EC8u)) & 0x20u) != 0u;
    }

    ApplyHabModsSse2ForTest(keys,
                            key_cnt,
                            vals16,
                            val_cnt,
                            min_1e4,
                            clamp_1e4,
                            min_1e6,
                            clamp_1e6,
                            *ctx->flag_a,
                            *ctx->flag_b,
                            *ctx->val_a,
                            *ctx->val_b);
}

struct N15SpeciesSet {
    std::unique_ptr<algo_core::GenHashSet<const uint8_t*, 2048u>> set;

    bool Reset() noexcept {
        if (!set) {
            set.reset(new (std::nothrow) algo_core::GenHashSet<const uint8_t*, 2048u>());
            if (!set) return false;
        }
        set->Clear();
        return true;
    }

    __forceinline bool Insert(const uint8_t* ptr) noexcept {
        return set->Insert(ptr);
    }
};

thread_local N15SpeciesSet t_n15_species_set;

int32_t __fastcall DetourCollectOwnedSpecies(const uint8_t* country,
                                             int32_t max_out,
                                             const uint8_t** out_buf) noexcept {
    if (!country) return g_orig_collect_owned_spec(country, max_out, out_buf);

    const int32_t planets_cnt = *reinterpret_cast<const int32_t*>(country + 0x2B4Cu + g_country_hi_delta);
    if (planets_cnt <= 0) {
        thread_local uint32_t t_n15_acc = 0u;
        BumpStatCold4096(g_stat_n15, t_n15_acc);
        return 0;
    }

    if (!t_n15_species_set.Reset()) {
        return g_orig_collect_owned_spec(country, max_out, out_buf);
    }

    const uint32_t* planet_handles = *reinterpret_cast<const uint32_t* const*>(country + 0x2B40u + g_country_hi_delta);
    int32_t unique_cnt = 0;

    for (int32_t p = 0; p < planets_cnt; ++p) {
        const uint8_t* planet = LookupPoolObject(g_n15_planet_pool_slot, g_n15_null_planet_slot, planet_handles[p], 0x10u);
        if (!planet) continue;
        const int32_t pg_cnt = *reinterpret_cast<const int32_t*>(planet + 0x2Cu);
        if (pg_cnt <= 0) continue;
        const uint32_t* pg_handles = *reinterpret_cast<const uint32_t* const*>(planet + 0x20u);
        for (int32_t g = 0; g < pg_cnt; ++g) {
            const uint8_t* pg = LookupPoolObject(g_n15_pg_pool_slot, g_n15_null_pg_slot, pg_handles[g], 0x10u);
            if (!pg) continue;
            const uint32_t sp_h = *reinterpret_cast<const uint32_t*>(pg + 0x198u);
            const uint8_t* sp = LookupPoolObject(g_n15_sp_pool_slot, g_n15_null_sp_slot, sp_h, 0x10u);
            if (!sp || !VCallIsValidAt(sp + 8u)) continue;

            const uint8_t* base_sp = g_fn_n15_base_species(sp);
            if (t_n15_species_set.Insert(base_sp)) {
                if (unique_cnt >= 1024) {
                    // Load factor safety: fall back cleanly if an empire ever exceeds 1024 unique base species
                    return g_orig_collect_owned_spec(country, max_out, out_buf);
                }
                if (unique_cnt < max_out && out_buf) {
                    out_buf[unique_cnt] = sp;
                }
                ++unique_cnt;
            }
        }
    }

    thread_local uint32_t t_n15_acc = 0u;
    BumpStatCold4096(g_stat_n15, t_n15_acc);
    return unique_cnt;
}

void __fastcall DetourCollectPlanetSpecies(const uint8_t* planet, void* arg2, void* arg3) noexcept {
    if (!planet || *reinterpret_cast<const int32_t*>(planet + 0x2Cu) <= 0) {
        thread_local uint32_t t_n15_pl_acc = 0u;
        BumpStatCold4096(g_stat_n15, t_n15_pl_acc);
        return;
    }
    g_orig_collect_planet_spec(planet, arg2, arg3);
}

void InstallN15(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    // ApplyHabitabilityModifiers (TRUE PURE LEAF -> LTCG-safe wrapper!)
    if (sigs.rva_apply_hab_mods_fn && sigs.near_apply_hab_mods_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_apply_hab_mods_fn;
        // Decode mod_def_db_slot: 48 8B 05/0D/15/35 ?? ?? ?? ?? followed by +0x14D60 / +0x14D68
        static constexpr uint8_t kPat[]  = { 0x60u, 0x4Du, 0x01u, 0x00u };
        static constexpr uint8_t kMask[] = { 1, 1, 1, 1 };
        const uintptr_t h_off = FindPatternInSpan(fn_addr, 0x100u, kPat, kMask, sizeof(kPat));
        if (h_off) {
            uint8_t prev[0x28] = {};
            if (eng::patch::SafeReadBytes(h_off - 0x20u, prev, 0x20u)) {
                for (int k = 0x18; k >= 0; --k) {
                    if ((prev[k] == 0x48u || prev[k] == 0x4Cu) &&
                        prev[k + 1] == 0x8Bu &&
                        ((prev[k + 2] & 0xC7u) == 0x05u)) {
                        DecodeRel32Target((h_off - 0x20u) + static_cast<size_t>(k), 7u, 3u, &g_n15_mod_def_db_slot);
                        break;
                    }
                }
            }
        }
        if (!g_n15_mod_def_db_slot) {
            g_n15_mod_def_db_slot = g_n5_mod_def_db_slot;
        }
        if (g_n15_mod_def_db_slot) {
            HookLeafFn("N15.ApplyHabModsLeaf",
                       host_base,
                       sigs.rva_apply_hab_mods_fn,
                       sigs.near_apply_hab_mods_fn,
                       reinterpret_cast<void*>(&DetourApplyHabMods),
                       reinterpret_cast<void**>(&g_orig_apply_hab_mods));
        }
    }

    // CalcHabitabilityFull: eliminate heap malloc/free of 2-element stack array
    // Uses verified unused 8-byte stack padding [rsp+0x58..0x5F].
    if (sigs.rva_calc_hab_full_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_calc_hab_full_fn;
        // Alloc site (+0xAE): 8D 4B 04 E8 ?? ?? ?? ?? 48 8B F0 89 38
        static constexpr uint8_t kAllocPat[]  = { 0x8Du, 0x4Bu, 0x04u, 0xE8u, 0, 0, 0, 0, 0x48u, 0x8Bu, 0xF0u, 0x89u, 0x38u };
        static constexpr uint8_t kAllocMask[] = { 1,1,1, 1, 0,0,0,0, 1,1,1, 1,1 };
        const uintptr_t alloc_site = FindPatternInSpan(fn_addr + 0x90u, 0x50u, kAllocPat, kAllocMask, sizeof(kAllocPat));

        // Post-alloc target (+0x223): 0F 57 C0 0F 11 44 24 68 48 C7 44 24 78 04 00 00 00
        static constexpr uint8_t kPostPat[]  = { 0x0Fu, 0x57u, 0xC0u, 0x0Fu, 0x11u, 0x44u, 0x24u, 0x68u, 0x48u, 0xC7u, 0x44u, 0x24u, 0x78u, 0x04u, 0x00u, 0x00u, 0x00u };
        static constexpr uint8_t kPostMask[] = { 1,1,1, 1,1,1,1,1, 1,1,1,1,1,1,1,1,1 };
        const uintptr_t post_tgt = alloc_site ? FindPatternInSpan(alloc_site + 0x100u, 0x100u, kPostPat, kPostMask, sizeof(kPostPat)) : 0u;

        // Free site (+0x397): 48 8B 4C 24 48 48 85 C9 74 05 E8 ?? ?? ?? ??
        static constexpr uint8_t kFreePat[]  = { 0x48u, 0x8Bu, 0x4Cu, 0x24u, 0x48u, 0x48u, 0x85u, 0xC9u, 0x74u, 0x05u, 0xE8u };
        static constexpr uint8_t kFreeMask[] = { 1,1,1,1,1, 1,1,1, 1,1, 1 };
        const uintptr_t free_site = post_tgt ? FindPatternInSpan(post_tgt + 0x100u, 0x100u, kFreePat, kFreeMask, sizeof(kFreePat)) : 0u;

        if (alloc_site && post_tgt && free_site) {
            // Inline 2-element stack array in unused [rsp+0x58..0x5F], jumping to post_tgt.
            constexpr size_t kPatchLen = 43u;
            const intptr_t jmp_disp = static_cast<intptr_t>(post_tgt) - static_cast<intptr_t>(alloc_site + kPatchLen);
            if (static_cast<size_t>(post_tgt - alloc_site) >= kPatchLen &&
                jmp_disp >= INT32_MIN && jmp_disp <= INT32_MAX) {
                uint8_t exp_alloc[kPatchLen] = {};
                uint8_t pat_alloc[kPatchLen] = {
                    0x89u, 0x7Cu, 0x24u, 0x58u,
                    0xC7u, 0x44u, 0x24u, 0x5Cu, 0x14u, 0x00u, 0x00u, 0x00u,
                    0x48u, 0x8Du, 0x44u, 0x24u, 0x58u,
                    0x48u, 0x89u, 0x44u, 0x24u, 0x48u,
                    0xC7u, 0x44u, 0x24u, 0x50u, 0x02u, 0x00u, 0x00u, 0x00u,
                    0xC7u, 0x44u, 0x24u, 0x54u, 0x02u, 0x00u, 0x00u, 0x00u,
                    0xE9u, 0, 0, 0, 0
                };
                const int32_t d = static_cast<int32_t>(jmp_disp);
                std::memcpy(pat_alloc + 39u, &d, 4u);

                // Patch free_site FIRST so no concurrent thread can ever free our stack pointer!
                const uint8_t exp_free[2] = { 0x48u, 0x8Bu };
                const uint8_t pat_free[2] = { 0xEBu, 0x0Du }; // jmp short +13 (skips all 15 bytes of free check)
                if (eng::patch::SafeReadBytes(alloc_site, exp_alloc, kPatchLen) &&
                    eng::patch::InstallCodeBytesPatch("N15.CalcHabSkipFree", free_site, exp_free, pat_free, 2u)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                    if (eng::patch::InstallCodeBytesPatch("N15.CalcHabStackArr", alloc_site, exp_alloc, pat_alloc, kPatchLen)) {
                        g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
    }

    // CCountry::CollectOwnedSpecies (fast generation-stamped hash set)
    if (sigs.rva_collect_owned_spec_fn && sigs.near_collect_owned_spec_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_collect_owned_spec_fn;
        // Decode all 6 pool/null slots + GetBaseSpecies (0x00503000) directly from function body
        // PlanetPool + NullPlanet: 4C 8B 0D <planet_pool> 4C 8B 05 <null_planet>
        static constexpr uint8_t p_pl[] = { 0x4Cu, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x4Cu, 0x8Bu, 0x05u };
        static constexpr uint8_t m_pl[] = { 1,1,1,0,0,0,0, 1,1,1 };
        const uintptr_t h_pl = FindPatternInSpan(fn_addr + 0xA0u, 0x60u, p_pl, m_pl, sizeof(p_pl));
        bool ok = h_pl &&
                  DecodeRel32Target(h_pl, 7u, 3u, &g_n15_planet_pool_slot) &&
                  DecodeRel32Target(h_pl + 7u, 7u, 3u, &g_n15_null_planet_slot);

        // PopGroupPool: 4C 8B 05 <pg_pool> 4D 85 C0
        uintptr_t h_pg = 0u;
        if (ok) {
            static constexpr uint8_t p_pg[] = { 0x4Cu, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x4Du, 0x85u, 0xC0u };
            static constexpr uint8_t m_pg[] = { 1,1,1,0,0,0,0, 1,1,1 };
            h_pg = FindPatternInSpan(h_pl + 0x50u, 0x80u, p_pg, m_pg, sizeof(p_pg));
            ok = h_pg && DecodeRel32Target(h_pg, 7u, 3u, &g_n15_pg_pool_slot);
        }
        // NullPopGroup + SpeciesPool: 48 8B 0D <null_pg> 8B 81 98 01 00 00 4C 8B 05 <sp_pool>
        uintptr_t h_sp = 0u;
        if (ok) {
            static constexpr uint8_t p_np[] = {
                0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0,
                0x8Bu, 0x81u, 0x98u, 0x01u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0x05u
            };
            static constexpr uint8_t m_np[] = { 1,1,1,0,0,0,0, 1,1,1,1,1,1, 1,1,1 };
            h_sp = FindPatternInSpan(h_pg + 0x20u, 0x50u, p_np, m_np, sizeof(p_np));
            ok = h_sp &&
                 DecodeRel32Target(h_sp, 7u, 3u, &g_n15_null_pg_slot) &&
                 DecodeRel32Target(h_sp + 13u, 7u, 3u, &g_n15_sp_pool_slot);
        }
        // NullSpecies + GetBaseSpecies: 48 8B 3D <null_sp> 48 8D 4F 08 ... 48 8B CF E8 <base_sp>
        if (ok) {
            static constexpr uint8_t p_ns[] = { 0x48u, 0x8Bu, 0x3Du, 0, 0, 0, 0, 0x48u, 0x8Du, 0x4Fu, 0x08u };
            static constexpr uint8_t m_ns[] = { 1,1,1,0,0,0,0, 1,1,1,1 };
            const uintptr_t h_ns = FindPatternInSpan(h_sp + 0x20u, 0x50u, p_ns, m_ns, sizeof(p_ns));
            ok = h_ns && DecodeRel32Target(h_ns, 7u, 3u, &g_n15_null_sp_slot);
            if (ok) {
                static constexpr uint8_t p_bs[] = { 0x48u, 0x8Bu, 0xCFu, 0xE8u };
                static constexpr uint8_t m_bs[] = { 1, 1, 1, 1 };
                const uintptr_t h_bs = FindPatternInSpan(h_ns + 11u, 0x30u, p_bs, m_bs, sizeof(p_bs));
                uintptr_t bs_va = 0u;
                ok = h_bs && DecodeCallE8Target(h_bs + 3u, &bs_va);
                if (ok) g_fn_n15_base_species = reinterpret_cast<FnGetBaseSpecies>(bs_va);
            }
        }
        if (ok) {
            HookFn("N15.CollectOwnedSpecies",
                   host_base,
                   sigs.rva_collect_owned_spec_fn,
                   sigs.near_collect_owned_spec_fn,
                   reinterpret_cast<void*>(&DetourCollectOwnedSpecies),
                   reinterpret_cast<void**>(&g_orig_collect_owned_spec));
        }
    }

    if (sigs.rva_collect_planet_spec_fn && sigs.near_collect_planet_spec_fn >= 5u) {
        HookFn("N15.CollectPlanetSpecies",
               host_base,
               sigs.rva_collect_planet_spec_fn,
               sigs.near_collect_planet_spec_fn,
               reinterpret_cast<void*>(&DetourCollectPlanetSpecies),
               reinterpret_cast<void**>(&g_orig_collect_planet_spec));
    }
}

// Triggered mods/resources, TimedFlags::TickDaily (LTCG leaf), CalcIntelFromPacts, TechPrerequisite.
using FnPlanetPopMig    = uint32_t(__fastcall*)(const uint8_t* planet, const uint8_t* pop_group, int32_t min_tier, uint32_t mask_flags);
using FnTimedFlagsTick  = void(__fastcall*)(uint8_t* flags);
using FnIntelFromPacts  = int64_t*(__fastcall*)(int64_t* out_max_intel, const uint8_t* country_a, const uint8_t* country_b, uint64_t* out_mask, void* tooltip_arg5);

FnPlanetPopMig    g_orig_planet_pop_mig   = nullptr;
FnTimedFlagsTick  g_orig_timed_flags_tick = nullptr;
FnIntelFromPacts  g_orig_intel_from_pacts = nullptr;

uint32_t __fastcall DetourPlanetPopMig(const uint8_t* planet,
                                       const uint8_t* pop_group,
                                       int32_t min_tier,
                                       uint32_t mask_flags) noexcept {
    if (mask_flags == 0u ||
        ((mask_flags & 1u) == 0u && planet != nullptr && *reinterpret_cast<const int32_t*>(planet + 0x44u) <= 0)) {
        thread_local uint32_t t_n16_mig_acc = 0u;
        BumpStatCold4096(g_stat_n16, t_n16_mig_acc);
        return 0u;
    }
    return g_orig_planet_pop_mig(planet, pop_group, min_tier, mask_flags);
}

void __fastcall DetourTimedFlagsTick(uint8_t* flags) noexcept {
    if (!flags) return;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(flags + 0x1Cu);
    if (cnt <= 0) return;

    int32_t* timers = *reinterpret_cast<int32_t**>(flags + 0x40u);
    if (!timers) return;

    const __m128i v_one  = _mm_set1_epi32(1);
    const __m128i v_neg1 = _mm_set1_epi32(-1);

    auto expire_at = [&](int32_t k) noexcept {
        // Exact vanilla swap-with-last + pop_back across all 3 parallel arrays:
        // +0x10 (uint16_t ids), +0x28 (int32_t f28), +0x40 (int32_t timers)
        const int32_t n_ids = *reinterpret_cast<const int32_t*>(flags + 0x1Cu);
        uint16_t* ids = *reinterpret_cast<uint16_t**>(flags + 0x10u);
        ids[k] = ids[n_ids - 1];
        if (n_ids != 0) *reinterpret_cast<int32_t*>(flags + 0x1Cu) = n_ids - 1;

        const int32_t n_f28 = *reinterpret_cast<const int32_t*>(flags + 0x34u);
        int32_t* f28 = *reinterpret_cast<int32_t**>(flags + 0x28u);
        f28[k] = f28[n_f28 - 1];
        if (n_f28 != 0) *reinterpret_cast<int32_t*>(flags + 0x34u) = n_f28 - 1;

        int32_t* t_arr = *reinterpret_cast<int32_t**>(flags + 0x40u);
        const int32_t n_t = *reinterpret_cast<const int32_t*>(flags + 0x4Cu);
        t_arr[k] = t_arr[n_t - 1];
        if (n_t != 0) {
            // Exact pop_back equivalent of CPdxArray::RemoveRange(flags + 0x38, n_t - 1, n_t):
            // shift count = size - end = n_t - n_t = 0, so it solely decrements size by 1.
            *reinterpret_cast<int32_t*>(flags + 0x4Cu) = n_t - 1;
        }
    };

    int32_t i = cnt - 1;
    // Descending 4-wide baseline SSE2 fast loop (zero branches when no lane == 1)
    while (i >= 3) {
        const int32_t base = i - 3;
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(timers + base));
        const __m128i eq1 = _mm_cmpeq_epi32(v, v_one);
        if (_mm_movemask_epi8(eq1) == 0) {
            // Decrement every lane >= 0 (leave negative timers <= -1 untouched):
            // cmpgt(v, -1) is 0xFFFFFFFF (-1) iff v >= 0, else 0.
            const __m128i dec = _mm_add_epi32(v, _mm_cmpgt_epi32(v, v_neg1));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(timers + base), dec);
            i -= 4;
        } else {
            for (int32_t k = i; k >= base; --k) {
                const int32_t t = timers[k];
                if (t > -1) {
                    const int32_t nt = t - 1;
                    timers[k] = nt;
                    if (nt == 0) {
                        expire_at(k);
                    }
                }
            }
            i -= 4;
        }
    }

    for (; i >= 0; --i) {
        const int32_t t = timers[i];
        if (t > -1) {
            const int32_t nt = t - 1;
            timers[i] = nt;
            if (nt == 0) {
                expire_at(i);
            }
        }
    }
}

struct N16IntelEntry {
    uint64_t epoch     = 0u;
    uint32_t ca_id     = 0u;
    uint32_t cb_id     = 0u;
    int64_t  max_intel = 0;
    uint64_t mask_bits = 0u;
};

struct N16TlsIntelMemo {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    N16IntelEntry* slots = nullptr;

    ~N16TlsIntelMemo() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline N16IntelEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) N16IntelEntry[kSlots]();
        return slots;
    }
};

thread_local N16TlsIntelMemo t_n16_intel_memo;

struct N16IntelHandoff {
    uint64_t epoch     = 0u;
    uint32_t ca_id     = 0u;
    uint32_t cb_id     = 0u;
    int64_t  max_intel = 0;
    uint64_t mask_bits = 0u;
    bool     valid     = false;
};
thread_local N16IntelHandoff t_n16_intel_handoff{};
uintptr_t g_n16_intel_ret_first  = 0u; // Return address inside first CIntelEntry::Update helper (0x0891900)
uintptr_t g_n16_intel_ret_second = 0u; // Return address inside second CIntelEntry::Update helper (0x08915A0)

int64_t* __fastcall DetourIntelFromPacts(int64_t* out_max_intel,
                                         const uint8_t* country_a,
                                         const uint8_t* country_b,
                                         uint64_t* out_mask,
                                         void* tooltip_arg5) noexcept {
    if (tooltip_arg5 == nullptr &&
        out_max_intel != nullptr &&
        country_a != nullptr &&
        country_b != nullptr) {
        const uint64_t ep    = GetHostileCacheEpoch();
        const uint32_t ca_id = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
        const uint32_t cb_id = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);

        if (stellaris_deep::IsInReadOnlyParForContext()) {
            const uint64_t h   = MixHash64((static_cast<uint64_t>(ca_id) << 32u) | static_cast<uint64_t>(cb_id));
            N16IntelEntry* tbl = t_n16_intel_memo.Ensure();
            if (tbl) {
                N16IntelEntry& e = tbl[static_cast<uint32_t>(h) & N16TlsIntelMemo::kMask];
                if (e.epoch == ep && e.ca_id == ca_id && e.cb_id == cb_id) {
                    *out_max_intel = e.max_intel;
                    if (out_mask) *out_mask |= e.mask_bits;
                    thread_local uint32_t t_n16_intel_acc = 0u;
                    BumpStatCold4096(g_stat_n16, t_n16_intel_acc);
                    return out_max_intel;
                }
                uint64_t local_mask = 0u;
                int64_t* res = g_orig_intel_from_pacts(out_max_intel, country_a, country_b, &local_mask, tooltip_arg5);
                e.epoch     = ep;
                e.ca_id     = ca_id;
                e.cb_id     = cb_id;
                e.max_intel = *res;
                e.mask_bits = local_mask;
                if (out_mask) *out_mask |= local_mask;
                return res;
            }
        } else if (g_n16_intel_ret_first && g_n16_intel_ret_second) {
            const uintptr_t ret_va = reinterpret_cast<uintptr_t>(_ReturnAddress());
            if (ret_va == g_n16_intel_ret_second &&
                t_n16_intel_handoff.valid &&
                t_n16_intel_handoff.epoch == ep &&
                t_n16_intel_handoff.ca_id == ca_id &&
                t_n16_intel_handoff.cb_id == cb_id) {
                t_n16_intel_handoff.valid = false;
                *out_max_intel = t_n16_intel_handoff.max_intel;
                if (out_mask) *out_mask |= t_n16_intel_handoff.mask_bits;
                thread_local uint32_t t_n16_fuse_acc = 0u;
                BumpStatCold4096(g_stat_n16, t_n16_fuse_acc);
                return out_max_intel;
            }
            if (ret_va == g_n16_intel_ret_first) {
                uint64_t local_mask = 0u;
                int64_t* res = g_orig_intel_from_pacts(out_max_intel, country_a, country_b, &local_mask, tooltip_arg5);
                t_n16_intel_handoff.epoch     = ep;
                t_n16_intel_handoff.ca_id     = ca_id;
                t_n16_intel_handoff.cb_id     = cb_id;
                t_n16_intel_handoff.max_intel = *res;
                t_n16_intel_handoff.mask_bits = local_mask;
                t_n16_intel_handoff.valid     = true;
                if (out_mask) *out_mask |= local_mask;
                return res;
            }
            t_n16_intel_handoff.valid = false;
        }
    } else {
        t_n16_intel_handoff.valid = false;
    }
    return g_orig_intel_from_pacts(out_max_intel, country_a, country_b, out_mask, tooltip_arg5);
}

// Intel DB constant seqlock tables (0x05CFE00, 0x0890B20, 0x05D00C0), Fed-ID & GalCom lookups.
using FnIntelLevelFlags = uint64_t(__fastcall*)(const uint8_t* intel_level);
using FnIntelPactFlags  = uint64_t(__fastcall*)(const uint8_t* ctx, int32_t pact_enum);
using FnIntelGetLevel   = const void*(__fastcall*)(const uint8_t* db, int64_t intel);
using FnFedIntelCheck   = uint8_t(__fastcall*)(const uint8_t* rel, uint8_t check_fed);

FnIntelLevelFlags g_orig_intel_level_flags = nullptr;
FnIntelPactFlags  g_orig_intel_pact_flags  = nullptr;
FnIntelGetLevel   g_orig_intel_get_level   = nullptr;
FnFedIntelCheck   g_orig_fed_intel_a       = nullptr;
FnFedIntelCheck   g_orig_fed_intel_b       = nullptr;

uintptr_t g_intel_cat_db_slot       = 0u;
uintptr_t g_null_intel_level_slot   = 0u;
uintptr_t g_intel_country_pool_slot = 0u;
uintptr_t g_intel_null_country_slot = 0u;

struct IntelLevelFlagSlot {
    std::atomic<uint32_t> seq{0u};
    int32_t               db_cnt{0};
    const void*           level_ptr{nullptr};
    const void*           db_ptr{nullptr};
    const void*           arr_ptr{nullptr};
    int32_t               arr_cnt{0};
    uint32_t              pad{0u};
    uint64_t              flags{0u};
};
constexpr uint32_t kIntelLevelFlagSlots = 64u;
alignas(64) IntelLevelFlagSlot g_ilf_table[kIntelLevelFlagSlots]{};

uint64_t __fastcall DetourIntelLevelFlags(const uint8_t* intel_level) noexcept {
    if (!intel_level || !g_intel_cat_db_slot) {
        return g_orig_intel_level_flags(intel_level);
    }
    const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_intel_cat_db_slot);
    if (!db) return g_orig_intel_level_flags(intel_level);

    const int32_t db_cnt  = *reinterpret_cast<const int32_t*>(db + 0x64u);
    const void*   arr_ptr = *reinterpret_cast<const void* const*>(intel_level + 0xA8u);
    const int32_t arr_cnt = *reinterpret_cast<const int32_t*>(intel_level + 0xB4u);
    if (arr_cnt <= 0) return 0ull;

    const uint32_t base_idx = static_cast<uint32_t>(
        MixHash64(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(intel_level)))) & (kIntelLevelFlagSlots - 1u);

    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        const IntelLevelFlagSlot& sl = g_ilf_table[(base_idx + probe) & (kIntelLevelFlagSlots - 1u)];
        const uint32_t s1 = sl.seq.load(std::memory_order_acquire);
        if (s1 == 0u) break;
        if ((s1 & 1u) != 0u) continue;
        std::atomic_thread_fence(std::memory_order_acquire);
        const void*    k_lvl = sl.level_ptr;
        const void*    k_db  = sl.db_ptr;
        const int32_t  k_dc  = sl.db_cnt;
        const void*    k_ap  = sl.arr_ptr;
        const int32_t  k_ac  = sl.arr_cnt;
        const uint64_t fl    = sl.flags;
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t s2 = sl.seq.load(std::memory_order_acquire);
        if (s1 == s2 && k_lvl == intel_level && k_db == db && k_dc == db_cnt && k_ap == arr_ptr && k_ac == arr_cnt) {
            thread_local uint32_t t_ilf_acc = 0u;
            BumpStatCold4096(g_stat_n16, t_ilf_acc);
            return fl;
        }
    }

    const uint64_t res = g_orig_intel_level_flags(intel_level);
    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        IntelLevelFlagSlot& sl = g_ilf_table[(base_idx + probe) & (kIntelLevelFlagSlots - 1u)];
        uint32_t s = sl.seq.load(std::memory_order_relaxed);
        if ((s & 1u) != 0u) continue;
        if (s != 0u && sl.level_ptr != intel_level && sl.db_ptr == db && sl.db_cnt == db_cnt) continue;
        if (sl.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            sl.level_ptr = intel_level;
            sl.db_ptr    = db;
            sl.db_cnt    = db_cnt;
            sl.arr_ptr   = arr_ptr;
            sl.arr_cnt   = arr_cnt;
            sl.flags     = res;
            std::atomic_thread_fence(std::memory_order_release);
            sl.seq.store(s + 2u, std::memory_order_release);
            break;
        }
    }
    return res;
}

struct IntelPactFlagSlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              pad{0u};
    const void*           db_ptr{nullptr};
    uint64_t              flags{0u};
};
alignas(64) IntelPactFlagSlot g_ipf_table[32]{};

uint64_t __fastcall DetourIntelPactFlags(const uint8_t* ctx, int32_t pact_enum) noexcept {
    if (!ctx || *reinterpret_cast<const void* const*>(ctx + 8u) != nullptr ||
        pact_enum < 0 || pact_enum >= 32) {
        return g_orig_intel_pact_flags(ctx, pact_enum);
    }
    const void* db = *reinterpret_cast<const void* const*>(ctx);
    if (!db) return g_orig_intel_pact_flags(ctx, pact_enum);

    IntelPactFlagSlot& sl = g_ipf_table[pact_enum];
    const uint32_t s1 = sl.seq.load(std::memory_order_acquire);
    if (s1 != 0u && (s1 & 1u) == 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const void*    k_db = sl.db_ptr;
        const uint64_t fl   = sl.flags;
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t s2 = sl.seq.load(std::memory_order_acquire);
        if (s1 == s2 && k_db == db) {
            thread_local uint32_t t_ipf_acc = 0u;
            BumpStatCold4096(g_stat_n16, t_ipf_acc);
            return fl;
        }
    }

    const uint64_t res = g_orig_intel_pact_flags(ctx, pact_enum);
    uint32_t s = sl.seq.load(std::memory_order_relaxed);
    if ((s & 1u) == 0u &&
        sl.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        sl.db_ptr = db;
        sl.flags  = res;
        std::atomic_thread_fence(std::memory_order_release);
        sl.seq.store(s + 2u, std::memory_order_release);
    }
    return res;
}

const void* __fastcall DetourIntelGetLevel(const uint8_t* db, int64_t intel) noexcept {
    if (!db || !g_null_intel_level_slot) {
        return g_orig_intel_get_level(db, intel);
    }
    const int32_t cnt = *reinterpret_cast<const int32_t*>(db + 0x64u);
    if (cnt > 0) {
        const uint8_t* const* arr = *reinterpret_cast<const uint8_t* const* const*>(db + 0x58u);
        const int32_t lvl = static_cast<int32_t>(intel / 100000LL);
        for (int32_t i = 0; i < cnt; ++i) {
            const uint8_t* e = arr[i];
            if (*reinterpret_cast<const int32_t*>(e + 0x94u) == 2) {
                const int32_t* mm = *reinterpret_cast<const int32_t* const*>(e + 0x88u);
                const int32_t lo = mm[0];
                const int32_t hi = mm[1];
                if (lo <= hi && lvl >= lo && lvl <= hi) {
                    return e;
                }
            }
        }
    }
    return *reinterpret_cast<const void* const*>(g_null_intel_level_slot);
}

__forceinline bool IsSameFederationPossibleFast(const uint8_t* rel) noexcept {
    const uint8_t* pool   = *reinterpret_cast<const uint8_t* const*>(g_intel_country_pool_slot);
    const uint8_t* null_c = *reinterpret_cast<const uint8_t* const*>(g_intel_null_country_slot);
    const uint8_t* ca     = ResolvePoolHitOnly(pool, *reinterpret_cast<const uint32_t*>(rel + 0x08u), 0x20u);
    if (!ca) ca = null_c;
    if (!ca) return true;
    const uint32_t fed_a  = *reinterpret_cast<const uint32_t*>(ca + 0x20B8u);
    if (fed_a == 0xFFFFFFFFu) return false;
    const uint8_t* cb     = ResolvePoolHitOnly(pool, *reinterpret_cast<const uint32_t*>(rel + 0x0Cu), 0x20u);
    if (!cb) cb = null_c;
    if (!cb) return true;
    const uint32_t fed_b  = *reinterpret_cast<const uint32_t*>(cb + 0x20B8u);
    return (fed_a == fed_b);
}

uint8_t __fastcall DetourFedIntelA(const uint8_t* rel, uint8_t check_fed) noexcept {
    if (!rel || !g_intel_country_pool_slot || !g_intel_null_country_slot) {
        return g_orig_fed_intel_a(rel, check_fed);
    }
    if (((*reinterpret_cast<const uint32_t*>(rel + 0x120u)) >> 11u) & 1u) return 1u;
    if (check_fed == 0u) return 0u;
    if (!IsSameFederationPossibleFast(rel)) {
        thread_local uint32_t t_feda_acc = 0u;
        BumpStatCold4096(g_stat_n16, t_feda_acc);
        return 0u;
    }
    return g_orig_fed_intel_a(rel, check_fed);
}

uint8_t __fastcall DetourFedIntelB(const uint8_t* rel, uint8_t check_fed) noexcept {
    if (!rel || !g_intel_country_pool_slot || !g_intel_null_country_slot) {
        return g_orig_fed_intel_b(rel, check_fed);
    }
    if (((*reinterpret_cast<const uint32_t*>(rel + 0x120u)) >> 27u) & 1u) return 1u;
    if (check_fed == 0u) return 0u;
    if (!IsSameFederationPossibleFast(rel)) {
        thread_local uint32_t t_fedb_acc = 0u;
        BumpStatCold4096(g_stat_n16, t_fedb_acc);
        return 0u;
    }
    return g_orig_fed_intel_b(rel, check_fed);
}

struct GalComTlsSet {
    uint64_t        epoch   = 0u;
    const uint8_t*  gal_com = nullptr;
    const uint32_t* arr     = nullptr;
    int32_t         cnt     = -1;
    algo_core::GenHashSet<uint32_t, 512u> set{};

    __forceinline bool Contains(uint32_t id) const noexcept {
        return set.Contains(id);
    }

    void Rebuild(uint64_t ep, const uint8_t* gc, const uint32_t* data, int32_t n) noexcept {
        epoch   = ep;
        gal_com = gc;
        arr     = data;
        cnt     = n;
        set.Clear();
        for (int32_t i = 0; i < n; ++i) {
            set.Insert(data[i]);
        }
    }
};
thread_local GalComTlsSet t_galcom_tls;

// Returns bitmask: bit 0 = cb_id in GalCom, bit 1 = ca_id in GalCom
uint32_t __fastcall HelperGalComBothCheck(const uint8_t* gal_com, uint32_t ca_id, uint32_t cb_id) noexcept {
    if (!gal_com) return 0u;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(gal_com + 0x194u);
    if (cnt <= 0) return 0u;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(gal_com + 0x188u);
    if (!arr) return 0u;

    if (cnt <= 256 && stellaris_deep::IsInReadOnlyParForContext()) {
        const uint64_t ep = GetHostileCacheEpoch();
        if (t_galcom_tls.epoch != ep || t_galcom_tls.gal_com != gal_com ||
            t_galcom_tls.arr != arr || t_galcom_tls.cnt != cnt) {
            t_galcom_tls.Rebuild(ep, gal_com, arr, cnt);
        }
        const uint32_t has_b = t_galcom_tls.Contains(cb_id) ? 1u : 0u;
        const uint32_t has_a = t_galcom_tls.Contains(ca_id) ? 2u : 0u;
        return has_b | has_a;
    }

    // Single-pass baseline-SSE2 4-wide scan for BOTH ca_id and cb_id
    uint32_t mask = 0u;
    const __m128i va = _mm_set1_epi32(static_cast<int32_t>(ca_id));
    const __m128i vb = _mm_set1_epi32(static_cast<int32_t>(cb_id));
    int32_t i = 0;
    for (; i + 4 <= cnt && mask != 3u; i += 4) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        if ((mask & 1u) == 0u && _mm_movemask_epi8(_mm_cmpeq_epi32(v, vb)) != 0) mask |= 1u;
        if ((mask & 2u) == 0u && _mm_movemask_epi8(_mm_cmpeq_epi32(v, va)) != 0) mask |= 2u;
    }
    for (; i < cnt && mask != 3u; ++i) {
        const uint32_t v = arr[i];
        if (v == cb_id) mask |= 1u;
        if (v == ca_id) mask |= 2u;
    }
    return mask;
}

// CCountry::UpdatePolicies (0x00804700): Compact Active-Policy Index +
// Single Reused Stack CEventScope (eliminates 61x30 scan + ~150 scope ctors)
using FnCountryUpdatePolicies = void(__fastcall*)(uint8_t* country);
using FnUltraScopeDtor        = void(__fastcall*)(void* scope);
using FnUltraCrtNew           = void*(__fastcall*)(size_t bytes);

FnCountryUpdatePolicies g_orig_country_update_policies = nullptr;
uintptr_t               g_pol_db_slot                  = 0u;
const float*            g_pol_grow_factor_ptr          = nullptr;
const uint8_t*          g_pol_free_flag_ptr            = nullptr;
uintptr_t               g_pol_scope_vtbl_a             = 0u;
uintptr_t               g_pol_scope_vtbl_b             = 0u;
FnUltraScopeDtor        g_pol_fn_scope_dtor            = nullptr;
FnUltraCrtNew           g_pol_fn_crt_new               = nullptr;

__forceinline void InitUltraCountryScope(stellaris_common::LightEventScope& out, uint32_t country_id) noexcept {
    stellaris_common::InitLightScopeBase(out.raw, g_pol_scope_vtbl_a, g_pol_scope_vtbl_b);
    const uint64_t type_country = 4ull;
    std::memcpy(out.raw + 0x08u, &type_country, sizeof(type_country));
    std::memcpy(out.raw + 0x10u, &country_id, sizeof(country_id));
}

__forceinline bool IsUltraLightScopeClean(const stellaris_common::LightEventScope& sc) noexcept {
    const void* arr_ptr = *reinterpret_cast<const void* const*>(sc.raw + 0x78u);
    return stellaris_common::IsSimpleEventScopeFast(sc.raw) && (arr_ptr == (sc.raw + 0x88u));
}

__forceinline void PushPdxPtrArrayExact(uint8_t* arr, const uint8_t* item) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const int32_t cap   = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    if (count < cap) {
        const uint8_t** data = *reinterpret_cast<const uint8_t***>(arr + 0x08u);
        data[count] = item;
        *reinterpret_cast<int32_t*>(arr + 0x14u) = count + 1;
        return;
    }
    const float grow = g_pol_grow_factor_ptr ? *g_pol_grow_factor_ptr : 1.5f;
    int32_t new_cap = static_cast<int32_t>(static_cast<float>(cap) * grow);
    if (new_cap < count + 1) new_cap = count + 1;
    const size_t bytes = static_cast<size_t>(static_cast<uint32_t>(new_cap)) * 8u;
    const uint8_t** new_buf = static_cast<const uint8_t**>(g_pol_fn_crt_new(bytes));
    const uint8_t** old_buf = *reinterpret_cast<const uint8_t***>(arr + 0x08u);
    if (count > 0 && old_buf) {
        std::memcpy(new_buf, old_buf, static_cast<size_t>(count) * 8u);
    }
    new_buf[count] = item;
    *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(arr);
    using FnFreeArr = void(__fastcall*)(uint8_t*);
    (*reinterpret_cast<const FnFreeArr*>(vt + 0x18u))(arr);
    *reinterpret_cast<const uint8_t***>(arr + 0x08u) = new_buf;
    *reinterpret_cast<int32_t*>(arr + 0x10u)         = new_cap;
    *reinterpret_cast<int32_t*>(arr + 0x14u)         = count + 1;
}

void __fastcall DetourCountryUpdatePolicies(uint8_t* country) noexcept {
    if (!country || !g_pol_db_slot || !g_pol_free_flag_ptr ||
        !g_pol_scope_vtbl_a || !g_pol_scope_vtbl_b ||
        !g_pol_fn_scope_dtor || !g_pol_fn_crt_new ||
        !stellaris_sim::IsScriptProfilerOffExport()) {
        g_orig_country_update_policies(country);
        return;
    }

    const uint8_t* pol_db = *reinterpret_cast<const uint8_t* const*>(g_pol_db_slot);
    if (!pol_db) {
        g_orig_country_update_policies(country);
        return;
    }

    const int32_t active_cnt = *reinterpret_cast<const int32_t*>(country + 0x2044u);
    if (active_cnt < 0 || active_cnt > 128) {
        g_orig_country_update_policies(country);
        return;
    }

    // Build compact 256-slot stack active-policy index (fallback if any duplicate policy pointer)
    constexpr uint32_t kActSlots = 256u;
    constexpr uint32_t kActMask  = kActSlots - 1u;
    const uint8_t* act_pol[kActSlots]{};
    const uint8_t* act_opt[kActSlots]{};

    if (active_cnt > 0) {
        const uint8_t* act_base = *reinterpret_cast<const uint8_t* const*>(country + 0x2038u);
        if (!act_base) {
            g_orig_country_update_policies(country);
            return;
        }
        for (int32_t a = 0; a < active_cnt; ++a) {
            const uint8_t* entry = act_base + static_cast<size_t>(a) * 0x20u;
            const uint8_t* p_ptr = *reinterpret_cast<const uint8_t* const*>(entry + 0x08u);
            const uint8_t* o_ptr = *reinterpret_cast<const uint8_t* const*>(entry + 0x10u);
            uint32_t slot = static_cast<uint32_t>(
                (reinterpret_cast<uintptr_t>(p_ptr) * 11400714819323198485ull) >> 56u) & kActMask;
            for (;;) {
                if (act_pol[slot] == nullptr) {
                    act_pol[slot] = p_ptr;
                    act_opt[slot] = o_ptr;
                    break;
                }
                if (act_pol[slot] == p_ptr) {
                    // Duplicate active policy entry -> preserve exact vanilla loop semantics
                    g_orig_country_update_policies(country);
                    return;
                }
                slot = (slot + 1u) & kActMask;
            }
        }
    }

    // Clear the 3 policy output arrays (+0x180, +0x198, +0x1B0) identically to 0x0804714..0x0804722
    *reinterpret_cast<int32_t*>(country + 0x1C4u) = 0;
    *reinterpret_cast<int32_t*>(country + 0x1ACu) = 0;
    *reinterpret_cast<int32_t*>(country + 0x194u) = 0;

    const int32_t num_policies = *reinterpret_cast<const int32_t*>(pol_db + 0x64u);
    if (num_policies <= 0) return;
    const uint8_t* const* policies = *reinterpret_cast<const uint8_t* const* const*>(pol_db + 0x58u);
    if (!policies) return;

    const uint32_t country_id = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    stellaris_common::LightEventScope scope;
    InitUltraCountryScope(scope, country_id);

    auto eval_trigger_reused = [&](const uint8_t* trig) noexcept -> bool {
        const uint8_t r = stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(trig), scope.raw);
        if (!IsUltraLightScopeClean(scope)) {
            stellaris_common::TeardownLightScope(scope, g_pol_fn_scope_dtor);
            InitUltraCountryScope(scope, country_id);
        }
        return r != 0u;
    };

    auto check_prereqs = [&](const uint8_t* owner_obj, size_t arr_off, size_t cnt_off) noexcept -> bool {
        const int32_t pc = *reinterpret_cast<const int32_t*>(owner_obj + cnt_off);
        if (pc <= 0) return true;
        const uint8_t* const* pa = *reinterpret_cast<const uint8_t* const* const*>(owner_obj + arr_off);
        using FnPrereq = uint8_t(__fastcall*)(const uint8_t*, const uint8_t*, void*, uint8_t);
        for (int32_t k = 0; k < pc; ++k) {
            const uint8_t* pr = pa[k];
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(pr);
            if ((*reinterpret_cast<const FnPrereq*>(vt + 8u))(pr, country, nullptr, 1u) == 0u) {
                return false;
            }
        }
        return true;
    };

    auto eval_policy_potential = [&](const uint8_t* pol) noexcept -> bool {
        if (pol[0x71u] != 0u) return false;
        if (!check_prereqs(pol, 0x308u, 0x314u)) return false;
        if (*reinterpret_cast<const int32_t*>(pol + 0x114u) == 0) return true;
        return eval_trigger_reused(pol + 0x88u);
    };

    auto eval_option_valid = [&](const uint8_t* opt) noexcept -> bool {
        if (*g_pol_free_flag_ptr != 0u) return true;
        if (!check_prereqs(opt, 0x3D0u, 0x3DCu)) return false;
        if (*reinterpret_cast<const int32_t*>(opt + 0xCCu) != 0) {
            if (!eval_trigger_reused(opt + 0x40u)) return false;
        }
        if (*reinterpret_cast<const int32_t*>(opt + 0x1A4u) == 0) return true;
        return eval_trigger_reused(opt + 0x118u);
    };

    using FnOptValidVcall = uint8_t(__fastcall*)(const uint8_t*);

    for (int32_t pi = 0; pi < num_policies; ++pi) {
        const uint8_t* pol = policies[pi];
        const uint8_t* found_opt = nullptr;
        bool found = false;
        if (active_cnt > 0) {
            uint32_t slot = static_cast<uint32_t>(
                (reinterpret_cast<uintptr_t>(pol) * 11400714819323198485ull) >> 56u) & kActMask;
            for (;;) {
                if (act_pol[slot] == nullptr) break;
                if (act_pol[slot] == pol) {
                    found     = true;
                    found_opt = act_opt[slot];
                    break;
                }
                slot = (slot + 1u) & kActMask;
            }
        }

        if (found) {
            if (!eval_policy_potential(pol)) {
                PushPdxPtrArrayExact(country + 0x1B0u, pol);
            } else if (!found_opt) {
                PushPdxPtrArrayExact(country + 0x198u, pol);
            } else {
                const uintptr_t ovt = *reinterpret_cast<const uintptr_t*>(found_opt);
                if ((*reinterpret_cast<const FnOptValidVcall*>(ovt + 0x38u))(found_opt) == 0u ||
                    !eval_option_valid(found_opt)) {
                    PushPdxPtrArrayExact(country + 0x198u, pol);
                }
            }
        } else {
            if (eval_policy_potential(pol)) {
                PushPdxPtrArrayExact(country + 0x180u, pol);
            }
        }
    }

    stellaris_common::TeardownLightScope(scope, g_pol_fn_scope_dtor);
    thread_local uint32_t t_pol_acc = 0u;
    BumpStatCold4096(g_stat_n16, t_pol_acc);
}

// Triggered-modifiers skip stub (Building/District/Zone): when profiler == 0, bypasses
// CString alloc and skips empty count ([base+arr_off+0x14] <= 0); replays displaced bytes if on.
enum class TrigSiteKind : uint8_t {
    BldgOrDist, // rbx+arr_off, rcx=[rbp+0x67], rdx=rdi+8
    ZoneSite1,  // r15+arr_off, rcx=rdi, rdx=rbx+8
    ZoneSite2   // r15+arr_off, rcx=[rbp+0x67], rdx=rbx+8
};

bool InstallTrigColModSkipStub(const char* name,
                               uintptr_t site_addr,
                               size_t disp_len,
                               uintptr_t exit_addr,
                               uintptr_t prof_flag_va,
                               uintptr_t collect_fn_va,
                               uint32_t arr_off,
                               TrigSiteKind kind) noexcept {
    if (!site_addr || disp_len < 5u || disp_len > 16u || !exit_addr || !prof_flag_va || !collect_fn_va) {
        return false;
    }
    uint8_t orig[16] = {};
    if (!eng::patch::SafeReadBytes(site_addr, orig, disp_len)) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    static constexpr uint8_t kCmpProf[] = { 0x80u, 0x3Du };
    if (!EmitRipMemOp(p, kCmpProf, 2u, prof_flag_va, 1u)) return false;
    *p++ = 0x00u;

    *p++ = 0x75u;
    uint8_t* jnz_slow = p++;

    // Fast path (profiler OFF): check triggered-mods count at [base + arr_off + 0x14]
    const uint32_t cnt_off = arr_off + 0x14u;
    if (kind == TrigSiteKind::BldgOrDist) {
        *p++ = 0x83u; *p++ = 0xBBu;
        std::memcpy(p, &cnt_off, 4u); p += 4u;
        *p++ = 0x00u;
    } else {
        *p++ = 0x41u; *p++ = 0x83u; *p++ = 0xBFu;
        std::memcpy(p, &cnt_off, 4u); p += 4u;
        *p++ = 0x00u;
    }
    *p++ = 0x7Eu;
    uint8_t* jle_done = p++;

    // Non-empty count, profiler OFF: set up args and call collect_fn directly (zero CString alloc/free!)
    if (kind == TrigSiteKind::BldgOrDist) {
        *p++ = 0x4Cu; *p++ = 0x8Du; *p++ = 0x83u;
        std::memcpy(p, &arr_off, 4u); p += 4u;
        *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x57u; *p++ = 0x08u;
        *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x4Du; *p++ = 0x67u;
    } else if (kind == TrigSiteKind::ZoneSite1) {
        *p++ = 0x4Du; *p++ = 0x8Du; *p++ = 0x87u;
        std::memcpy(p, &arr_off, 4u); p += 4u;
        *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x53u; *p++ = 0x08u;
        *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xCFu;
    } else {
        *p++ = 0x4Du; *p++ = 0x8Du; *p++ = 0x87u;
        std::memcpy(p, &arr_off, 4u); p += 4u;
        *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x53u; *p++ = 0x08u;
        *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x4Du; *p++ = 0x67u;
    }
    *p++ = 0x45u; *p++ = 0x31u; *p++ = 0xC9u;
    if (!EmitRel32Call(p, collect_fn_va)) return false;

    *jle_done = static_cast<uint8_t>(p - (jle_done + 1));
    if (!EmitRel32Jmp(p, exit_addr)) return false;

    // slow_path (profiler ON): replay original displaced bytes (zero RIP-rel in displaced bytes)
    *jnz_slow = static_cast<uint8_t>(p - (jnz_slow + 1));
    std::memcpy(p, orig, disp_len);
    p += disp_len;
    if (!EmitRel32Jmp(p, site_addr + disp_len)) return false;

    if (!eng::patch::InstallRawNear5Jump(name, site_addr, orig, disp_len, stub)) return false;
    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

using FnEconAddTrigRes = void(__fastcall*)(const uint8_t* unit, uint8_t* out_tbl, uint8_t* scope, int64_t scale);
using FnN16ScopeIsVal  = uint8_t(__fastcall*)(const void* scope);
using FnN16TrigEval    = uint8_t(__fastcall*)(const void* trig, uint8_t* scope);
using FnN16SvEval      = int64_t*(__fastcall*)(const uint8_t* sv, int64_t* out_val, uint8_t* scope);

FnEconAddTrigRes g_orig_econ_add_trig_res = nullptr;
FnN16SvEval      g_n16_fn_sv_eval         = nullptr;

void __fastcall DetourEconAddTrigRes(const uint8_t* unit,
                                     uint8_t* out_tbl,
                                     uint8_t* scope,
                                     int64_t scale) noexcept {
    if (!unit) return;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(unit + 0x14u);
    if (cnt <= 0) return;

    if (!out_tbl || !scope || !g_n16_fn_sv_eval) {
        g_orig_econ_add_trig_res(unit, out_tbl, scope, scale);
        return;
    }

    const uint8_t* trig_arr = *reinterpret_cast<const uint8_t* const*>(unit + 0x08u);
    const uint8_t* res_arr  = *reinterpret_cast<const uint8_t* const*>(unit + 0x20u);
    const uint8_t* sv_arr   = *reinterpret_cast<const uint8_t* const*>(unit + 0x38u);
    if (!trig_arr || !res_arr || !sv_arr) {
        g_orig_econ_add_trig_res(unit, out_tbl, scope, scale);
        return;
    }

    // Hoist scope->IsValid() ONCE per call instead of re-evaluating on every triggered block!
    int8_t scope_valid = -1; // -1 = unchecked, 0 = false, 1 = true

    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* trig = trig_arr + static_cast<size_t>(i) * 0xD8u;
        if (*reinterpret_cast<const int32_t*>(trig + 0x8Cu) != 0) {
            if (scope_valid < 0) {
                const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(scope);
                scope_valid = (*reinterpret_cast<const FnN16ScopeIsVal*>(svt + 0x38u))(scope) != 0u ? 1 : 0;
            }
            if (scope_valid == 0) continue;
            const uintptr_t tvt = *reinterpret_cast<const uintptr_t*>(trig);
            if ((*reinterpret_cast<const FnN16TrigEval*>(tvt + 0x08u))(trig, scope) == 0u) {
                continue;
            }
        }

        const uint8_t* sv = sv_arr + static_cast<size_t>(i) * 0x3D0u;
        int64_t sv_val = 0LL;
        if (*reinterpret_cast<const uint64_t*>(sv + 0x3B8u) == 0ULL) {
            // Constant CScriptValue inline fast-path (verified 0x003E4EB9..0x003E4ECA)
            sv_val = *reinterpret_cast<const int64_t*>(sv + 0x3C8u);
        } else {
            int64_t tmp = 0LL;
            sv_val = *g_n16_fn_sv_eval(sv, &tmp, scope);
        }

        const int64_t eff_scale = stellaris_sim::Mul1e5Exact(sv_val, scale);
        if (eff_scale == 0LL) continue;

        const uint8_t* dst_hdr = *reinterpret_cast<const uint8_t* const*>(out_tbl);
        const uint8_t* src_hdr = *reinterpret_cast<const uint8_t* const*>(res_arr + static_cast<size_t>(i) * 0x20u);
        if (!dst_hdr || !src_hdr) continue;

        const int32_t n = *reinterpret_cast<const int32_t*>(dst_hdr + 0x0Cu);
        if (n <= 0) continue;

        int64_t*       dst_p = *reinterpret_cast<int64_t* const*>(dst_hdr);
        const int64_t* src_p = *reinterpret_cast<const int64_t* const*>(src_hdr);
        if (!dst_p || !src_p) continue;

        if (eff_scale == 100000LL) {
            int32_t k = 0;
            for (; k + 4 <= n; k += 4) {
                const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst_p + k));
                const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + k));
                const __m128i d1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst_p + k + 2));
                const __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + k + 2));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + k),     _mm_add_epi64(d0, s0));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + k + 2), _mm_add_epi64(d1, s1));
            }
            for (; k + 2 <= n; k += 2) {
                const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst_p + k));
                const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + k));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + k), _mm_add_epi64(d0, s0));
            }
            if (k < n) dst_p[k] += src_p[k];
        } else {
            for (int32_t k = 0; k < n; ++k) {
                const int64_t v = src_p[k];
                if (v != 0LL) {
                    dst_p[k] += stellaris_sim::Mul1e5Exact(v, eff_scale);
                }
            }
        }
    }

    thread_local uint32_t t_n16_econ_acc = 0u;
    BumpStatCold4096(g_stat_n16, t_n16_econ_acc);
}

void InstallN16(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    // Building / District / Zone triggered-modifiers profiler-string & empty skips
    uintptr_t collect_fn_va = 0u;
    uintptr_t prof_flag_va  = 0u;
    if (sigs.rva_bldg_trig_col_mod_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_bldg_trig_col_mod_fn;
        // Find `lea r8, [rbx + 0x6D8]` -> `call collect_fn`
        static constexpr uint8_t kCallPat[] = {
            0x4Cu, 0x8Du, 0x83u, 0xD8u, 0x06u, 0x00u, 0x00u,
            0x48u, 0x8Du, 0x57u, 0x08u,
            0x4Cu, 0x8Du, 0x4Du, 0xCFu,
            0x48u, 0x8Bu, 0x4Du, 0x67u,
            0xE8u
        };
        static constexpr uint8_t kCallMask[] = { 1,1,1,1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1 };
        const uintptr_t h_call = FindPatternInSpan(fn_addr + 0xF0u, 0x80u, kCallPat, kCallMask, sizeof(kCallPat));
        if (h_call && DecodeCallE8Target(h_call + 19u, &collect_fn_va)) {
            // Decode g_bScriptProfiler from collect_fn: `44 38 25 <disp32>` (cmp [rip+disp], r12b)
            static constexpr uint8_t kProfPat[]  = { 0x44u, 0x38u, 0x25u };
            static constexpr uint8_t kProfMask[] = { 1, 1, 1 };
            const uintptr_t h_prof = FindPatternInSpan(collect_fn_va, 0x50u, kProfPat, kProfMask, sizeof(kProfPat));
            if (h_prof) DecodeRel32Target(h_prof, 7u, 3u, &prof_flag_va);
        }
    }

    if (collect_fn_va && prof_flag_va) {
        // Building (rva_bldg_trig_col_mod_fn): site `+0x82` (7 bytes: 44 89 45 87 0F 57 C0), exit `+0x158`
        if (sigs.rva_bldg_trig_col_mod_fn) {
            const uintptr_t fn_addr = host_base + sigs.rva_bldg_trig_col_mod_fn;
            static constexpr uint8_t kSite[] = { 0x44u, 0x89u, 0x45u, 0x87u, 0x0Fu, 0x57u, 0xC0u };
            static constexpr uint8_t kExit[] = { 0x44u, 0x89u, 0x75u, 0x7Fu, 0x44u, 0x89u, 0x75u, 0x57u };
            static constexpr uint8_t kM7[]   = { 1,1,1,1,1,1,1 };
            static constexpr uint8_t kM8[]   = { 1,1,1,1,1,1,1,1 };
            const uintptr_t s = FindPatternInSpan(fn_addr + 0x60u, 0x50u, kSite, kM7, sizeof(kSite));
            const uintptr_t e = s ? FindPatternInSpan(s + 0xA0u, 0x70u, kExit, kM8, sizeof(kExit)) : 0u;
            if (s && e) {
                InstallTrigColModSkipStub("N16.BldgTrigColMod", s, 7u, e, prof_flag_va, collect_fn_va, 0x6D8u, TrigSiteKind::BldgOrDist);
            }
        }
        // District (rva_dist_trig_col_mod_fn): site `+0x82` (7 bytes: 44 89 45 87 0F 57 C0), exit `+0x158`
        if (sigs.rva_dist_trig_col_mod_fn) {
            const uintptr_t fn_addr = host_base + sigs.rva_dist_trig_col_mod_fn;
            static constexpr uint8_t kSite[] = { 0x44u, 0x89u, 0x45u, 0x87u, 0x0Fu, 0x57u, 0xC0u };
            static constexpr uint8_t kExit[] = { 0x44u, 0x89u, 0x75u, 0x7Fu, 0x44u, 0x89u, 0x75u, 0x57u };
            static constexpr uint8_t kM7[]   = { 1,1,1,1,1,1,1 };
            static constexpr uint8_t kM8[]   = { 1,1,1,1,1,1,1,1 };
            const uintptr_t s = FindPatternInSpan(fn_addr + 0x60u, 0x50u, kSite, kM7, sizeof(kSite));
            const uintptr_t e = s ? FindPatternInSpan(s + 0xA0u, 0x70u, kExit, kM8, sizeof(kExit)) : 0u;
            if (s && e) {
                InstallTrigColModSkipStub("N16.DistTrigColMod", s, 7u, e, prof_flag_va, collect_fn_va, 0x850u, TrigSiteKind::BldgOrDist);
            }
        }
        // Zone (rva_zone_trig_col_mod_fn): Site 1 (+0x77 -> +0x145) and Site 2 (+0x14E -> +0x21B)
        if (sigs.rva_zone_trig_col_mod_fn) {
            const uintptr_t fn_addr = host_base + sigs.rva_zone_trig_col_mod_fn;
            static constexpr uint8_t kS1[] = { 0x44u, 0x89u, 0x65u, 0x9Fu, 0x0Fu, 0x57u, 0xC0u };
            static constexpr uint8_t kE1[] = { 0x89u, 0x75u, 0x57u, 0x8Bu, 0x7Bu, 0x1Cu };
            static constexpr uint8_t kS2[] = { 0x33u, 0xC0u, 0x89u, 0x45u, 0x9Fu, 0x0Fu, 0x57u, 0xC0u };
            static constexpr uint8_t kE2[] = { 0x89u, 0x75u, 0x7Fu, 0x89u, 0x75u, 0x57u };
            static constexpr uint8_t kM7[] = { 1,1,1,1,1,1,1 };
            static constexpr uint8_t kM6[] = { 1,1,1,1,1,1 };
            static constexpr uint8_t kM8[] = { 1,1,1,1,1,1,1,1 };
            const uintptr_t s1 = FindPatternInSpan(fn_addr + 0x50u, 0x50u, kS1, kM7, sizeof(kS1));
            const uintptr_t e1 = s1 ? FindPatternInSpan(s1 + 0xA0u, 0x60u, kE1, kM6, sizeof(kE1)) : 0u;
            const uintptr_t s2 = e1 ? FindPatternInSpan(e1, 0x20u, kS2, kM8, sizeof(kS2)) : 0u;
            const uintptr_t e2 = s2 ? FindPatternInSpan(s2 + 0xA0u, 0x60u, kE2, kM6, sizeof(kE2)) : 0u;
            if (s1 && e1) {
                InstallTrigColModSkipStub("N16.ZoneTrigColMod1", s1, 7u, e1, prof_flag_va, collect_fn_va, 0xEB8u, TrigSiteKind::ZoneSite1);
            }
            if (s2 && e2) {
                InstallTrigColModSkipStub("N16.ZoneTrigColMod2", s2, 8u, e2, prof_flag_va, collect_fn_va, 0xED0u, TrigSiteKind::ZoneSite2);
            }
        }
    }

    if (sigs.rva_planet_pop_cmp_fn && sigs.near_planet_pop_cmp_fn >= 5u) {
        HookFn("N16.PlanetPopMig",
               host_base,
               sigs.rva_planet_pop_cmp_fn,
               sigs.near_planet_pop_cmp_fn,
               reinterpret_cast<void*>(&DetourPlanetPopMig),
               reinterpret_cast<void**>(&g_orig_planet_pop_mig));
    }

    // CTimedFlags::TickDaily (TRUE PURE LEAF -> LTCG-safe wrapper, SSE2 4-wide!)
    if (sigs.rva_timed_flags_tick_fn && sigs.near_timed_flags_tick_fn >= 5u) {
        HookLeafFn("N16.TimedFlagsTickLeaf",
                   host_base,
                   sigs.rva_timed_flags_tick_fn,
                   sigs.near_timed_flags_tick_fn,
                   reinterpret_cast<void*>(&DetourTimedFlagsTick),
                   reinterpret_cast<void**>(&g_orig_timed_flags_tick));
    }

    // CEconomicUnit::AddTriggeredResources: hoisted IsValid + constant CScriptValue + scale==0 skip + SSE2/zero-skip
    if (sigs.rva_econ_add_trig_res_fn && sigs.near_econ_add_trig_res_fn >= 5u && sigs.rva_mtth_eval_sv) {
        g_n16_fn_sv_eval = reinterpret_cast<FnN16SvEval>(host_base + sigs.rva_mtth_eval_sv);
        HookFn("N16.EconAddTrigResFull",
               host_base,
               sigs.rva_econ_add_trig_res_fn,
               sigs.near_econ_add_trig_res_fn,
               reinterpret_cast<void*>(&DetourEconAddTrigRes),
               reinterpret_cast<void**>(&g_orig_econ_add_trig_res));
    }

    // CIntelManager::CalcIntelFromPacts ParFor memo + duplicate main-thread call fusion
    if (sigs.rva_intel_from_pacts_fn && sigs.near_intel_from_pacts_fn >= 5u) {
        if (sigs.rva_intel_entry_update_fn) {
            const uintptr_t upd_va   = host_base + sigs.rva_intel_entry_update_fn;
            const uintptr_t pacts_va = host_base + sigs.rva_intel_from_pacts_fn;
            uint8_t upd_buf[0x340]{};
            if (eng::patch::SafeReadBytes(upd_va, upd_buf, sizeof(upd_buf))) {
                uintptr_t ret1 = 0u, ret2 = 0u;
                for (size_t i = 0x80u; i + 5u <= sizeof(upd_buf) && !ret2; ++i) {
                    if (upd_buf[i] != 0xE8u) continue;
                    uintptr_t callee = 0u;
                    if (!DecodeCallE8Target(upd_va + i, &callee)) continue;
                    if (callee <= host_base || callee >= host_base + 0x04000000u) continue;
                    uint8_t sub_buf[0x340]{};
                    if (!eng::patch::SafeReadBytes(callee, sub_buf, sizeof(sub_buf))) continue;
                    for (size_t j = 0u; j + 5u <= sizeof(sub_buf); ++j) {
                        if (sub_buf[j] != 0xE8u) continue;
                        uintptr_t sub_tgt = 0u;
                        if (DecodeCallE8Target(callee + j, &sub_tgt) && sub_tgt == pacts_va) {
                            const uintptr_t ret_va = callee + j + 5u;
                            if (!ret1) ret1 = ret_va;
                            else if (ret_va != ret1) { ret2 = ret_va; break; }
                        }
                    }
                }
                if (ret1 && ret2 && ret1 != ret2) {
                    g_n16_intel_ret_first  = ret1;
                    g_n16_intel_ret_second = ret2;
                }
            }
        }
        HookFn("N16.IntelFromPacts",
               host_base,
               sigs.rva_intel_from_pacts_fn,
               sigs.near_intel_from_pacts_fn,
               reinterpret_cast<void*>(&DetourIntelFromPacts),
               reinterpret_cast<void**>(&g_orig_intel_from_pacts));
    }

    // CAnySpeciesTrigger::Evaluate: skip 0x160-byte CEventScope init/dtor when species count <= 0
    if (sigs.rva_any_species_trig_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_any_species_trig_fn;
        // Site (+0x86): 44 8B F0 45 33 E4 (6 bytes: mov r14d, eax; xor r12d, r12d)
        static constexpr uint8_t kSite[] = { 0x44u, 0x8Bu, 0xF0u, 0x45u, 0x33u, 0xE4u };
        static constexpr uint8_t kM6[]   = { 1,1,1, 1,1,1 };
        const uintptr_t site = FindPatternInSpan(fn_addr + 0x60u, 0x50u, kSite, kM6, sizeof(kSite));
        // Exit (+0x26A): 48 89 9D C8 00 00 00 (mov [rbp+0xC8], rbx)
        static constexpr uint8_t kExit[] = { 0x48u, 0x89u, 0x9Du, 0xC8u, 0x00u, 0x00u, 0x00u };
        static constexpr uint8_t kM7[]   = { 1,1,1,1,1,1,1 };
        const uintptr_t exit_tgt = site ? FindPatternInSpan(site + 0x180u, 0xA0u, kExit, kM7, sizeof(kExit)) : 0u;
        if (site && exit_tgt) {
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 32u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                std::memcpy(p, kSite, 6u);
                p += 6u;
                *p++ = 0x45u; *p++ = 0x85u; *p++ = 0xF6u; // test r14d, r14d
                *p++ = 0x7Fu; *p++ = 0x05u;               // jg +5 (past jmp exit_tgt)
                if (EmitRel32Jmp(p, exit_tgt) &&
                    EmitRel32Jmp(p, site + 6u) &&
                    eng::patch::InstallRawNear5Jump("N16.AnySpeciesEmptySkip", site, kSite, 6u, stub)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }

    // CTechPrerequisite::IsFulfilled: 0-push pure-asm shrink-wrap fast path when r8 == nullptr
    // Uses ONLY {rax, r10, r11}, zero stack writes, preserves rcx/rdx/r8/r9 & all callee-saved regs!
    if (sigs.rva_tech_prereq_isful_fn && sigs.near_tech_prereq_isful_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_tech_prereq_isful_fn;
        uint8_t orig5[5] = {};
        bool is_near = false;
        uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(fn_addr, 128u, &is_near));
        // Verify prologue begins with exact 5-byte non-RIP-rel `48 89 5C 24 10` (mov [rsp+0x10], rbx)
        if (stub && is_near &&
            sigs.near_tech_prereq_isful_fn == 5u &&
            eng::patch::SafeReadBytes(fn_addr, orig5, 5u) &&
            orig5[0] == 0x48u && orig5[1] == 0x89u && orig5[2] == 0x5Cu &&
            orig5[3] == 0x24u && orig5[4] == 0x10u) {
            // Also verify the exact offsets (+0x1AE4, +0x1AD8, +0x1AC0) inside the target function body
            static constexpr uint8_t kOffPat[]  = { 0x8Bu, 0x8Au, 0xE4u, 0x1Au, 0x00u, 0x00u };
            static constexpr uint8_t kOffMask[] = { 1, 1, 1, 1, 1, 1 };
            if (FindPatternInSpan(fn_addr, 0x60u, kOffPat, kOffMask, sizeof(kOffPat))) {
                uint8_t* p = stub;
                *p++ = 0x4Du; *p++ = 0x85u; *p++ = 0xC0u;
                *p++ = 0x75u; uint8_t* jnz_slow = p++;

                static constexpr uint8_t kS1[] = {
                    0x44u, 0x8Bu, 0x92u, 0xE4u, 0x1Au, 0x00u, 0x00u,
                    0x45u, 0x85u, 0xD2u
                };
                std::memcpy(p, kS1, sizeof(kS1)); p += sizeof(kS1);
                *p++ = 0x74u; uint8_t* jz_zero1 = p++;

                static constexpr uint8_t kS2[] = {
                    0x48u, 0x8Bu, 0x41u, 0x18u,
                    0x48u, 0x63u, 0x40u, 0x08u,
                    0x85u, 0xC0u
                };
                std::memcpy(p, kS2, sizeof(kS2)); p += sizeof(kS2);
                *p++ = 0x78u; uint8_t* js_zero2 = p++;
                *p++ = 0x44u; *p++ = 0x39u; *p++ = 0xD0u;
                *p++ = 0x7Du; uint8_t* jge_zero3 = p++;

                static constexpr uint8_t kS3[] = {
                    0x4Cu, 0x8Bu, 0x9Au, 0xD8u, 0x1Au, 0x00u, 0x00u,
                    0x4Du, 0x63u, 0x14u, 0x83u,
                    0x45u, 0x85u, 0xD2u
                };
                std::memcpy(p, kS3, sizeof(kS3)); p += sizeof(kS3);
                *p++ = 0x78u; uint8_t* js_zero4 = p++;

                static constexpr uint8_t kS4[] = {
                    0x4Fu, 0x8Du, 0x14u, 0x92u,
                    0x4Cu, 0x8Bu, 0x9Au, 0xC0u, 0x1Au, 0x00u, 0x00u,
                    0x8Bu, 0x41u, 0x10u,
                    0x43u, 0x39u, 0x44u, 0xD3u, 0x08u,
                    0x0Fu, 0x9Du, 0xC0u,
                    0x0Fu, 0xB6u, 0xC0u,
                    0xC3u
                };
                std::memcpy(p, kS4, sizeof(kS4)); p += sizeof(kS4);

                *jz_zero1  = static_cast<uint8_t>(p - (jz_zero1 + 1));
                *js_zero2  = static_cast<uint8_t>(p - (js_zero2 + 1));
                *jge_zero3 = static_cast<uint8_t>(p - (jge_zero3 + 1));
                *js_zero4  = static_cast<uint8_t>(p - (js_zero4 + 1));
                *p++ = 0x31u; *p++ = 0xC0u;
                *p++ = 0xC3u;

                // slow_path (r8 != nullptr): replay displaced 5B + jump to fn_addr + 5
                *jnz_slow = static_cast<uint8_t>(p - (jnz_slow + 1));
                std::memcpy(p, orig5, 5u); p += 5u;
                if (EmitRel32Jmp(p, fn_addr + 5u) &&
                    eng::patch::InstallRawNear5Jump("N16.TechPrereqShrinkWrap", fn_addr, orig5, 5u, stub)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }

    // Intel DB constant tables + Fed-ID fast check + GalCom O(1) TLS/SSE2 lookup
    if (sigs.rva_intel_level_flags_fn && sigs.near_intel_level_flags_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_intel_level_flags_fn;
        static constexpr uint8_t kCatPat[] = { 0x4Cu, 0x8Bu, 0x35u };
        static constexpr uint8_t kM3[]     = { 1, 1, 1 };
        const uintptr_t h_cat = FindPatternInSpan(fn_addr, 0x40u, kCatPat, kM3, sizeof(kCatPat));
        if (h_cat && DecodeRel32Target(h_cat, 7u, 3u, &g_intel_cat_db_slot)) {
            HookFn("N16.IntelLevelFlags",
                   host_base,
                   sigs.rva_intel_level_flags_fn,
                   sigs.near_intel_level_flags_fn,
                   reinterpret_cast<void*>(&DetourIntelLevelFlags),
                   reinterpret_cast<void**>(&g_orig_intel_level_flags));
        }
    }

    if (sigs.rva_intel_pact_flags_fn && sigs.near_intel_pact_flags_fn >= 5u) {
        HookFn("N16.IntelPactFlags",
               host_base,
               sigs.rva_intel_pact_flags_fn,
               sigs.near_intel_pact_flags_fn,
               reinterpret_cast<void*>(&DetourIntelPactFlags),
               reinterpret_cast<void**>(&g_orig_intel_pact_flags));
    }

    if (sigs.rva_intel_get_level_fn && sigs.near_intel_get_level_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_intel_get_level_fn;
        static constexpr uint8_t kNullLvlPat[] = {
            0x48u, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x48u, 0x83u, 0xC4u, 0x08u, 0xC3u
        };
        static constexpr uint8_t kNullLvlM[] = { 1,1,1,0,0,0,0, 1,1,1,1, 1 };
        const uintptr_t h_nl = FindPatternInSpan(fn_addr + 0x60u, 0x40u, kNullLvlPat, kNullLvlM, sizeof(kNullLvlPat));
        if (h_nl && DecodeRel32Target(h_nl, 7u, 3u, &g_null_intel_level_slot)) {
            // Pure leaf function -> use LTCG-safe register-preserving wrapper
            HookLeafFn("N16.IntelGetLevel",
                       host_base,
                       sigs.rva_intel_get_level_fn,
                       sigs.near_intel_get_level_fn,
                       reinterpret_cast<void*>(&DetourIntelGetLevel),
                       reinterpret_cast<void**>(&g_orig_intel_get_level));
        }
    }

    if (sigs.rva_country_pool_ptr && sigs.rva_null_country_ptr) {
        g_intel_country_pool_slot = host_base + sigs.rva_country_pool_ptr;
        g_intel_null_country_slot = host_base + sigs.rva_null_country_ptr;

        if (sigs.rva_fed_intel_a_fn && sigs.near_fed_intel_a_fn >= 5u) {
            const uintptr_t fn_addr = host_base + sigs.rva_fed_intel_a_fn;
            static constexpr uint8_t kBit11[] = { 0xC1u, 0xE8u, 0x0Bu, 0xA8u, 0x01u };
            static constexpr uint8_t kM5[]    = { 1, 1, 1, 1, 1 };
            if (FindPatternInSpan(fn_addr, 0x30u, kBit11, kM5, sizeof(kBit11))) {
                HookFn("N16.FedIntelA",
                       host_base,
                       sigs.rva_fed_intel_a_fn,
                       sigs.near_fed_intel_a_fn,
                       reinterpret_cast<void*>(&DetourFedIntelA),
                       reinterpret_cast<void**>(&g_orig_fed_intel_a));
            }
        }
        if (sigs.rva_fed_intel_b_fn && sigs.near_fed_intel_b_fn >= 5u) {
            const uintptr_t fn_addr = host_base + sigs.rva_fed_intel_b_fn;
            static constexpr uint8_t kBit27[] = { 0xC1u, 0xE8u, 0x1Bu, 0xA8u, 0x01u };
            static constexpr uint8_t kM5[]    = { 1, 1, 1, 1, 1 };
            if (FindPatternInSpan(fn_addr, 0x30u, kBit27, kM5, sizeof(kBit27))) {
                HookFn("N16.FedIntelB",
                       host_base,
                       sigs.rva_fed_intel_b_fn,
                       sigs.near_fed_intel_b_fn,
                       reinterpret_cast<void*>(&DetourFedIntelB),
                       reinterpret_cast<void**>(&g_orig_fed_intel_b));
            }
        }
    }

    if (sigs.rva_intel_from_pacts_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_intel_from_pacts_fn;
        static constexpr uint8_t kGcPat[] = {
            0x41u, 0x8Bu, 0x95u, 0x94u, 0x01u, 0x00u, 0x00u,
            0x85u, 0xD2u, 0x7Eu, 0x20u,
            0x49u, 0x8Bu, 0x85u, 0x88u, 0x01u, 0x00u, 0x00u
        };
        static constexpr uint8_t kGcM[18] = { 1,1,1,1,1,1,1, 1,1,1,1, 1,1,1,1,1,1,1 };
        static constexpr uint8_t kBothPat[] = {
            0xBAu, 0x03u, 0x00u, 0x00u, 0x00u,
            0x48u, 0x8Du, 0x4Cu, 0x24u, 0x20u, 0xE8u
        };
        static constexpr uint8_t kBothM[11] = { 1,1,1,1,1, 1,1,1,1,1, 1 };
        static constexpr uint8_t kSkipPat[] = {
            0x41u, 0x0Fu, 0xB6u, 0x85u, 0x50u, 0x03u, 0x00u, 0x00u
        };
        static constexpr uint8_t kSkipM[8] = { 1,1,1,1,1,1,1,1 };

        const uintptr_t gc_site  = FindPatternInSpan(fn_addr + 0x150u, 0x60u, kGcPat, kGcM, sizeof(kGcPat));
        const uintptr_t both_tgt = gc_site ? FindPatternInSpan(gc_site + 0x50u, 0x30u, kBothPat, kBothM, sizeof(kBothPat)) : 0u;
        const uintptr_t skip_tgt = both_tgt ? FindPatternInSpan(both_tgt + 0x15u, 0x30u, kSkipPat, kSkipM, sizeof(kSkipPat)) : 0u;
        if (gc_site && both_tgt && skip_tgt) {
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(gc_site, 64u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                static constexpr uint8_t kHead[] = {
                    0x48u, 0x83u, 0xECu, 0x20u,       // sub rsp, 0x20
                    0x4Cu, 0x89u, 0xE9u,              // mov rcx, r13 (gal_com)
                    0x41u, 0x8Bu, 0x57u, 0x20u,       // mov edx, [r15 + 0x20] (ca_id)
                    0x45u, 0x89u, 0xC8u,              // mov r8d, r9d (cb_id)
                    0x48u, 0xB8u                      // mov rax, imm64
                };
                std::memcpy(p, kHead, sizeof(kHead)); p += sizeof(kHead);
                const uintptr_t fn_va = reinterpret_cast<uintptr_t>(&HelperGalComBothCheck);
                std::memcpy(p, &fn_va, 8u); p += 8u;
                static constexpr uint8_t kMid[] = {
                    0xFFu, 0xD0u,                     // call rax
                    0x48u, 0x83u, 0xC4u, 0x20u,       // add rsp, 0x20
                    0x33u, 0xDBu,                     // xor ebx, ebx
                    0xA8u, 0x01u,                     // test al, 1
                    0x75u, 0x05u,                     // jnz +5
                    0xBBu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,// mov ebx, -1
                    0x3Cu, 0x03u,                     // cmp al, 3
                    0x74u, 0x05u                      // je +5 (past jmp skip_tgt)
                };
                std::memcpy(p, kMid, sizeof(kMid)); p += sizeof(kMid);
                if (EmitRel32Jmp(p, skip_tgt) &&
                    EmitRel32Jmp(p, both_tgt) &&
                    eng::patch::InstallRawNear5Jump("N16.GalComFastCheck", gc_site, kGcPat, 7u, stub)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }

    // CCountry::UpdatePolicies (0x00804700): compact active-policy index + single reused CEventScope
    if (sigs.rva_country_update_policies_fn && sigs.near_country_update_policies_fn >= 5u &&
        sigs.rva_event_scope_vtbl_a && sigs.rva_event_scope_vtbl_b &&
        sigs.rva_event_scope_dtor_fn && sigs.rva_crt_new_fn) {
        const uintptr_t fn_addr = host_base + sigs.rva_country_update_policies_fn;
        static constexpr uint8_t kPdbPat[]  = { 0x48u, 0x8Bu, 0x05u };
        static constexpr uint8_t kM3[]      = { 1, 1, 1 };
        static constexpr uint8_t kGrowPat[] = { 0xF3u, 0x0Fu, 0x10u, 0x35u };
        static constexpr uint8_t kM4[]      = { 1, 1, 1, 1 };
        static constexpr uint8_t kOptPat[]  = {
            0x45u, 0x33u, 0xC0u, 0x49u, 0x8Bu, 0xD6u, 0xE8u, 0,0,0,0, 0x84u, 0xC0u, 0x0Fu, 0x84u
        };
        static constexpr uint8_t kOptM[15]  = { 1,1,1, 1,1,1, 1,0,0,0,0, 1,1, 1,1 };
        static constexpr uint8_t kFreePat[] = { 0x44u, 0x38u, 0x3Du, 0,0,0,0, 0x0Fu, 0x85u };
        static constexpr uint8_t kFreeM[9]  = { 1,1,1,0,0,0,0, 1,1 };

        const uintptr_t h_pdb  = FindPatternInSpan(fn_addr, 0x20u, kPdbPat, kM3, sizeof(kPdbPat));
        const uintptr_t h_grow = FindPatternInSpan(fn_addr + 0x50u, 0x30u, kGrowPat, kM4, sizeof(kGrowPat));
        const uintptr_t h_opt  = FindPatternInSpan(fn_addr + 0xB5u, 0x30u, kOptPat, kOptM, sizeof(kOptPat));
        uintptr_t grow_va = 0u, opt_fn_va = 0u, free_flag_va = 0u;
        if (h_pdb && h_grow && h_opt &&
            DecodeRel32Target(h_pdb, 7u, 3u, &g_pol_db_slot) &&
            DecodeRel32Target(h_grow, 8u, 4u, &grow_va) &&
            DecodeCallE8Target(h_opt + 6u, &opt_fn_va)) {
            const uintptr_t h_free = FindPatternInSpan(opt_fn_va + 0x20u, 0x30u, kFreePat, kFreeM, sizeof(kFreePat));
            if (h_free && DecodeRel32Target(h_free, 7u, 3u, &free_flag_va)) {
                g_pol_grow_factor_ptr = reinterpret_cast<const float*>(grow_va);
                g_pol_free_flag_ptr   = reinterpret_cast<const uint8_t*>(free_flag_va);
                g_pol_scope_vtbl_a    = host_base + sigs.rva_event_scope_vtbl_a;
                g_pol_scope_vtbl_b    = host_base + sigs.rva_event_scope_vtbl_b;
                g_pol_fn_scope_dtor   = reinterpret_cast<FnUltraScopeDtor>(host_base + sigs.rva_event_scope_dtor_fn);
                g_pol_fn_crt_new      = reinterpret_cast<FnUltraCrtNew>(host_base + sigs.rva_crt_new_fn);
                HookFn("N16.CountryUpdatePolicies",
                       host_base,
                       sigs.rva_country_update_policies_fn,
                       sigs.near_country_update_policies_fn,
                       reinterpret_cast<void*>(&DetourCountryUpdatePolicies),
                       reinterpret_cast<void**>(&g_orig_country_update_policies));
            }
        }
    }
}

// ModMgr::RecalcWorker Hoist (0x03A0750) + EnsureUpToDate (0x02D1A20) +
// CModifierNode::AddNode TLS Filtered-View Cache (0x06EA180)
using FnModRecalcWorker    = void(__fastcall*)(uint8_t* ctx);
using FnModNodeEnsureUpd   = void(__fastcall*)(uint8_t* node);
using FnModNodeAddNode     = void(__fastcall*)(uint8_t* dst, uint8_t* src, int64_t scale, uint32_t allow_mask);
using FnU9TlsCtxGet        = uint8_t*(__fastcall*)(void* reg);
using FnU9GetTlsFreeList   = uint8_t*(__fastcall*)(uint8_t* pool_mgr);
using FnU9CModAddModifier  = void(__fastcall*)(uint8_t* dst_cmod, const uint8_t* src_cmod, uint8_t* dst_pool, int64_t scale, uint32_t allow_mask, uint32_t deny_mask, const void* source_obj);
using FnU9ModNodeAddDep    = void(__fastcall*)(uint8_t* dst, uint8_t* src);
using FnU9OwnerRecalc      = void(__fastcall*)(void* owner, uint8_t* node);
using FnU9CModIsEmpty      = uint8_t(__fastcall*)(const void* cmod);

alignas(64) std::atomic<uint32_t> g_modnode_content_gen[65536]{};
alignas(64) std::atomic<bool>     g_u9_recalc_hooked{false};
alignas(64) std::atomic<bool>     g_u9_ensure_hooked{false};

FnModRecalcWorker   g_orig_mod_recalc_worker    = nullptr;
FnModNodeEnsureUpd  g_orig_modnode_ensure_upd   = nullptr;
FnModNodeAddNode    g_orig_modnode_add_node     = nullptr;
FnU9TlsCtxGet       g_u9_fn_tls_ctx_get         = nullptr;
void*               g_u9_tls_ctx_reg            = nullptr;
const int32_t*      g_u9_init_guard_ptr         = nullptr;
uint32_t            g_u9_tls_epoch_off          = 0x14u;
FnU9GetTlsFreeList  g_u9_fn_tls_freelist        = nullptr;
uintptr_t           g_u9_modmgr_slot            = 0u;
uintptr_t           g_u9_mod_def_db_slot        = 0u;
const int32_t*      g_u9_mod_def_cnt_slot       = nullptr;
FnU9CModAddModifier g_u9_fn_cmod_add_mod        = nullptr;
FnU9ModNodeAddDep   g_u9_fn_add_dep             = nullptr;

// Compact 4B-stride modifier scope_mask LUT (replaces 176B-stride g_ModDefDB + id*0xB0 + 0x9C)
struct U9ModCatLutSnap {
    const uint8_t*             db_base = nullptr;
    uint32_t                   cap     = 0u;
    std::unique_ptr<uint32_t[]> data;
};
alignas(64) std::atomic<uint32_t>               g_u9_cat_lock{0u};
alignas(64) std::atomic<const U9ModCatLutSnap*> g_u9_cat_snap{nullptr};
std::vector<std::unique_ptr<U9ModCatLutSnap>>   g_u9_cat_retired;

const U9ModCatLutSnap* EnsureU9ModCatLutSlow(const uint8_t* db, uint32_t need_id) noexcept {
    if (!db || need_id >= 262144u) return nullptr;
    if (g_u9_cat_lock.exchange(1u, std::memory_order_acquire) != 0u) return nullptr;
    const U9ModCatLutSnap* cur = g_u9_cat_snap.load(std::memory_order_relaxed);
    if (cur && cur->db_base == db && need_id < cur->cap) {
        g_u9_cat_lock.store(0u, std::memory_order_release);
        return cur;
    }
    uint32_t new_cap = (g_u9_mod_def_cnt_slot && *g_u9_mod_def_cnt_slot > 0)
        ? static_cast<uint32_t>(*g_u9_mod_def_cnt_slot)
        : 4096u;
    if (new_cap <= need_id) new_cap = need_id + 1024u;
    if (new_cap > 262144u) new_cap = 262144u;
    auto ns = std::make_unique<U9ModCatLutSnap>();
    ns->db_base = db;
    ns->cap     = new_cap;
    ns->data    = std::make_unique<uint32_t[]>(new_cap);
    for (uint32_t i = 0u; i < new_cap; ++i) {
        ns->data[i] = *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(i) * 0xB0u + 0x9Cu);
    }
    const U9ModCatLutSnap* pub = ns.get();
    g_u9_cat_retired.push_back(std::move(ns));
    g_u9_cat_snap.store(pub, std::memory_order_release);
    g_u9_cat_lock.store(0u, std::memory_order_release);
    return pub;
}

struct U9FilteredEntry16 {
    int64_t  val;
    int32_t  id;
    uint32_t pad;
};
static_assert(sizeof(U9FilteredEntry16) == 16u, "U9FilteredEntry16 must be 16 bytes");

struct U9FilteredViewSlot {
    uintptr_t         src_node        = 0u;
    uintptr_t         src_entries_ptr = 0u;
    uint64_t          first_last_hash = 0u;
    uint32_t          src_id          = 0u;
    uint32_t          eff_allow       = 0u;
    uint32_t          content_gen     = 0u;
    uint32_t          cmod_mut_gen    = 0u;
    uint32_t          deep_ep         = 0u;
    int32_t           src_cnt         = 0;
    int32_t           filtered_cnt    = -1; // -1=invalid, 0=empty, 1..64=compact, 65=overflow
    bool              keys_fit_u16    = true;
    uint16_t          keys_u16[64]{};
    int64_t           vals_i64[64]{};
};

struct U9TlsFilteredViewCache {
    static constexpr uint32_t kSlots = 256u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    U9FilteredViewSlot* slots = nullptr;

    ~U9TlsFilteredViewCache() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline U9FilteredViewSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) U9FilteredViewSlot[kSlots]();
        return slots;
    }
};

thread_local U9TlsFilteredViewCache t_u9_fv_cache;

void __fastcall DetourModRecalcWorker(uint8_t* ctx) noexcept {
    if (!ctx || !g_u9_fn_tls_ctx_get || !g_u9_tls_ctx_reg || !g_u9_init_guard_ptr || !g_u9_fn_tls_freelist) {
        g_orig_mod_recalc_worker(ctx);
        return;
    }

    // Ensure MSVC thread-safe static init of g_u9_tls_ctx_reg has completed before hoisting.
    const uint8_t* const* tls_arr = reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58u));
    const int32_t tls_epoch = *reinterpret_cast<const int32_t*>(tls_arr[0] + g_u9_tls_epoch_off);
    if (*g_u9_init_guard_ptr > tls_epoch) {
        g_orig_mod_recalc_worker(ctx);
        return;
    }

    const int32_t total = *reinterpret_cast<const int32_t*>(ctx + 0x18u);
    const int32_t chunk = *reinterpret_cast<const int32_t*>(ctx + 0x20u);
    int32_t idx = static_cast<int32_t>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(ctx), static_cast<long>(chunk)));
    if (idx >= total) return;

    // Hoist per-thread crash metadata and modifier pool free-list ONCE for the entire worker invocation!
    uint8_t* crash_meta    = g_u9_fn_tls_ctx_get(g_u9_tls_ctx_reg);
    uint8_t* mgr           = *reinterpret_cast<uint8_t**>(ctx + 0x30u);
    uint8_t* tls_free_list = g_u9_fn_tls_freelist(mgr + 0x48u);

    for (;;) {
        const int32_t end = (idx + chunk < total) ? (idx + chunk) : total;
        for (; idx < end; ++idx) {
            if (crash_meta) *reinterpret_cast<int32_t*>(crash_meta + 0x10u) = idx;
            uint8_t** nodes_vec = **reinterpret_cast<uint8_t****>(ctx + 0x28u);
            uint8_t* node = nodes_vec[idx];
            const uint32_t node_id = *reinterpret_cast<const uint32_t*>(node + 8u);
            if (crash_meta) *reinterpret_cast<uint32_t*>(crash_meta + 0x10u) = node_id;

            *reinterpret_cast<uint8_t**>(node + 0x160u) = tls_free_list;
            void* owner = *reinterpret_cast<void**>(node + 0x48u);
            if (owner) {
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(owner);
                (*reinterpret_cast<const FnU9OwnerRecalc*>(vt + 0x10u))(owner, node);
            }
            *reinterpret_cast<uint8_t*>(node + 0x108u) = 0u;
            *reinterpret_cast<uint64_t*>(node + 0x160u) = 0u;

            // Exact vanilla free-list splice [node+0x150..0x158] -> tls_free_list
            uint8_t* fl_tail   = *reinterpret_cast<uint8_t**>(tls_free_list + 8u);
            uint8_t* node_head = *reinterpret_cast<uint8_t**>(node + 0x150u);
            if (fl_tail) {
                *reinterpret_cast<uint8_t**>(fl_tail + 0xC0u) = node_head;
            } else {
                *reinterpret_cast<uint8_t**>(tls_free_list) = node_head;
            }
            uint8_t* node_tail = *reinterpret_cast<uint8_t**>(node + 0x158u);
            if (node_tail) {
                *reinterpret_cast<uint8_t**>(tls_free_list + 8u) = node_tail;
            }
            *reinterpret_cast<uint64_t*>(node + 0x150u) = 0u;
            *reinterpret_cast<uint64_t*>(node + 0x158u) = 0u;

            g_modnode_content_gen[node_id & 65535u].fetch_add(1u, std::memory_order_release);
        }

        if (end == total) break;
        idx = static_cast<int32_t>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(ctx), static_cast<long>(chunk)));
        if (idx >= total) break;
    }

    thread_local uint32_t t_u9_wrk_acc = 0u;
    BumpStatCold4096(g_stat_u9, t_u9_wrk_acc);
}

void __fastcall DetourModNodeEnsureUpToDate(uint8_t* node) noexcept {
    if (!node) return;
    const int32_t nid = *reinterpret_cast<const int32_t*>(node + 8u);
    if (nid == -1 || *reinterpret_cast<const uint8_t*>(node + 0x108u) == 0u) {
        return;
    }
    g_orig_modnode_ensure_upd(node);
    g_modnode_content_gen[static_cast<uint32_t>(nid) & 65535u].fetch_add(1u, std::memory_order_release);
}

void __fastcall DetourModNodeAddNode(uint8_t* dst,
                                     uint8_t* src,
                                     int64_t scale,
                                     uint32_t allow_mask) noexcept {
    if (!dst || !src || !g_u9_modmgr_slot || !g_u9_mod_def_db_slot ||
        !g_u9_fn_cmod_add_mod || !g_u9_fn_add_dep) {
        g_orig_modnode_add_node(dst, src, scale, allow_mask);
        return;
    }

    const int32_t src_id = *reinterpret_cast<const int32_t*>(src + 8u);
    if (src_id != -1 && *reinterpret_cast<const uint8_t*>(src + 0x108u) != 0u) {
        DetourModNodeEnsureUpToDate(src);
    }

    const int32_t dst_id = *reinterpret_cast<const int32_t*>(dst + 8u);
    auto bump_dst_gen = [dst_id]() noexcept {
        if (dst_id != -1) {
            g_modnode_content_gen[static_cast<uint32_t>(dst_id) & 65535u].fetch_add(1u, std::memory_order_release);
        }
    };

    const uint8_t* modmgr = *reinterpret_cast<const uint8_t* const*>(g_u9_modmgr_slot);
    const uint8_t* db     = *reinterpret_cast<const uint8_t* const*>(g_u9_mod_def_db_slot);
    // Fallback only when invalidation tracking is active or src is still dirty (breakdown > 0 now supported!)
    if (!modmgr || !db ||
        *reinterpret_cast<const uint8_t*>(modmgr + 0x988u) != 0u ||
        *reinterpret_cast<const uint8_t*>(src + 0x108u) != 0u) {
        g_orig_modnode_add_node(dst, src, scale, allow_mask);
        bump_dst_gen();
        return;
    }

    const uint8_t* src_cmod = src + 0x50u;
    const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(src_cmod);
    if ((*reinterpret_cast<const FnU9CModIsEmpty*>(svt + 0x40u))(src_cmod) != 0u) {
        g_u9_fn_add_dep(dst, src);
        thread_local uint32_t t_u9_acc = 0u;
        BumpStatCold4096(g_stat_u9, t_u9_acc);
        return;
    }

    const int32_t src_key_cnt = *reinterpret_cast<const int32_t*>(src_cmod + 0x1Cu);
    const int32_t src_cnt     = *reinterpret_cast<const int32_t*>(src_cmod + 0x44u);
    const uint8_t* src_entries = *reinterpret_cast<const uint8_t* const*>(src_cmod + 0x38u);
    if (src_key_cnt <= 0 || src_cnt <= 0 || !src_entries) {
        g_u9_fn_add_dep(dst, src);
        return;
    }

    if (src_id == -1 || !stellaris_deep::IsInReadOnlyParForContext()) {
        g_u9_fn_cmod_add_mod(dst + 0x50u, src_cmod, dst + 0x150u, scale, allow_mask, 0u, nullptr);
        g_u9_fn_add_dep(dst, src);
        bump_dst_gen();
        return;
    }

    const uint32_t eff_allow    = (*reinterpret_cast<const uint32_t*>(dst + 0xFCu)) & allow_mask;
    const uint32_t content_gen  = g_modnode_content_gen[static_cast<uint32_t>(src_id) & 65535u].load(std::memory_order_acquire);
    const uint32_t cmod_mut_gen = stellaris_lategame::GetCModMutGen(src_cmod);
    const uint32_t cur_deep_ep  = stellaris_deep::GetDeepEpoch();

    // Belt-and-suspenders content guard: hash first & last (id, val) entries
    const auto* e_first = reinterpret_cast<const U9FilteredEntry16*>(src_entries);
    const auto* e_last  = e_first + (src_cnt - 1);
    const uint64_t fl_hash = MixHash64(static_cast<uint64_t>(e_first->val) ^ (static_cast<uint64_t>(static_cast<uint32_t>(e_first->id)) << 32u)) ^
                             MixHash64(static_cast<uint64_t>(e_last->val)  ^ (static_cast<uint64_t>(static_cast<uint32_t>(e_last->id)) << 32u) ^ 0x9E3779B97F4A7C15ull);

    U9FilteredViewSlot* cache = t_u9_fv_cache.Ensure();
    if (!cache) {
        g_u9_fn_cmod_add_mod(dst + 0x50u, src_cmod, dst + 0x150u, scale, allow_mask, 0u, nullptr);
        g_u9_fn_add_dep(dst, src);
        bump_dst_gen();
        return;
    }

    const uintptr_t src_u = reinterpret_cast<uintptr_t>(src);
    const uintptr_t ent_u = reinterpret_cast<uintptr_t>(src_entries);
    const uint64_t  h     = MixHash64(static_cast<uint64_t>(src_u) ^ (static_cast<uint64_t>(eff_allow) << 17u));
    U9FilteredViewSlot& slot = cache[static_cast<uint32_t>(h) & U9TlsFilteredViewCache::kMask];

    const bool hit = (slot.filtered_cnt >= 0 &&
                      slot.deep_ep == cur_deep_ep &&
                      slot.src_node == src_u &&
                      slot.src_id == static_cast<uint32_t>(src_id) &&
                      slot.eff_allow == eff_allow &&
                      slot.content_gen == content_gen &&
                      slot.cmod_mut_gen == cmod_mut_gen &&
                      slot.src_entries_ptr == ent_u &&
                      slot.src_cnt == src_cnt &&
                      slot.first_last_hash == fl_hash);

    if (!hit) {
        const U9ModCatLutSnap* cat_lut = g_u9_cat_snap.load(std::memory_order_acquire);
        int32_t fcnt = 0;
        bool fit_u16 = true;
        for (int32_t i = 0; i < src_cnt; ++i) {
            const int32_t  mid = e_first[i].id;
            const uint32_t uid = static_cast<uint32_t>(mid);
            uint32_t scope_mask = 0u;
            if (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap) [[likely]] {
                scope_mask = cat_lut->data[uid];
            } else {
                cat_lut = EnsureU9ModCatLutSlow(db, uid);
                scope_mask = (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap)
                    ? cat_lut->data[uid]
                    : *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(uid) * 0xB0u + 0x9Cu);
            }
            if ((scope_mask & eff_allow) != 0u) {
                if (fcnt < 64) {
                    slot.keys_u16[fcnt] = static_cast<uint16_t>(mid);
                    slot.vals_i64[fcnt] = e_first[i].val;
                    if (uid > 0xFFFFu) fit_u16 = false;
                    ++fcnt;
                } else {
                    fcnt = 65;
                    break;
                }
            }
        }
        slot.src_node        = src_u;
        slot.src_entries_ptr = ent_u;
        slot.first_last_hash = fl_hash;
        slot.src_id          = static_cast<uint32_t>(src_id);
        slot.eff_allow       = eff_allow;
        slot.content_gen     = content_gen;
        slot.cmod_mut_gen    = cmod_mut_gen;
        slot.deep_ep         = cur_deep_ep;
        slot.src_cnt         = src_cnt;
        slot.filtered_cnt    = fcnt;
        slot.keys_fit_u16    = fit_u16;
    } else {
        thread_local uint32_t t_u9_hit_acc = 0u;
        BumpStatCold4096(g_stat_u9, t_u9_hit_acc);
    }

    if (slot.filtered_cnt == 0) {
        g_u9_fn_add_dep(dst, src);
        return;
    }

    // Always pass real src_cmod on fallback (breakdown, non-u16 key, overflow, or inactive merge hook)
    if (slot.filtered_cnt > 64 || !slot.keys_fit_u16 ||
        !stellaris_lategame::CModifierAddPreFiltered(dst + 0x50u,
                                                     slot.keys_u16,
                                                     slot.vals_i64,
                                                     slot.filtered_cnt,
                                                     scale)) {
        g_u9_fn_cmod_add_mod(dst + 0x50u, src_cmod, dst + 0x150u, scale, allow_mask, 0u, nullptr);
    }
    g_u9_fn_add_dep(dst, src);
    bump_dst_gen();
}

void InstallU9(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    if (sigs.rva_mod_recalc_worker_fn && sigs.near_mod_recalc_worker_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_mod_recalc_worker_fn;
        // Pattern at +0x83: 39 05 <guard> 0F 8F <rel32> 48 8D 0D <reg> E8 <tls_ctx_get>
        static constexpr uint8_t kCtxPat[] = {
            0x39u, 0x05u, 0, 0, 0, 0,
            0x0Fu, 0x8Fu, 0, 0, 0, 0,
            0x48u, 0x8Du, 0x0Du, 0, 0, 0, 0,
            0xE8u
        };
        static constexpr uint8_t kCtxMask[] = {
            1,1,0,0,0,0, 1,1,0,0,0,0, 1,1,1,0,0,0,0, 1
        };
        const uintptr_t h_ctx = FindPatternInSpan(fn_addr + 0x60u, 0x60u, kCtxPat, kCtxMask, sizeof(kCtxPat));
        // FreeList call: 49 8B 4E 30 48 83 C1 48 E8 <tls_freelist>
        static constexpr uint8_t kFlPat[]  = { 0x49u, 0x8Bu, 0x4Eu, 0x30u, 0x48u, 0x83u, 0xC1u, 0x48u, 0xE8u };
        static constexpr uint8_t kFlMask[] = { 1,1,1,1, 1,1,1,1, 1 };
        const uintptr_t h_fl = FindPatternInSpan(fn_addr + 0xB0u, 0x60u, kFlPat, kFlMask, sizeof(kFlPat));

        uintptr_t guard_va = 0u, reg_va = 0u, ctx_fn_va = 0u, fl_fn_va = 0u;
        if (h_ctx && h_fl &&
            DecodeRel32Target(h_ctx, 6u, 2u, &guard_va) &&
            DecodeRel32Target(h_ctx + 12u, 7u, 3u, &reg_va) &&
            DecodeCallE8Target(h_ctx + 19u, &ctx_fn_va) &&
            DecodeCallE8Target(h_fl + 8u, &fl_fn_va)) {
            // Decode TLS epoch offset from `B9 <imm32>` (`mov ecx, 0x14`) near +0x44
            static constexpr uint8_t kMovEcxPat[]  = { 0xB9u, 0, 0, 0, 0 };
            static constexpr uint8_t kMovEcxMask[] = { 1, 0, 0, 0, 0 };
            const uintptr_t h_off = FindPatternInSpan(fn_addr + 0x38u, 0x20u, kMovEcxPat, kMovEcxMask, sizeof(kMovEcxPat));
            if (h_off) {
                uint32_t off32 = 0u;
                if (eng::patch::SafeReadBytes(h_off + 1u, &off32, sizeof(off32)) && off32 > 0u && off32 < 0x1000u) {
                    g_u9_tls_epoch_off = off32;
                }
            }
            g_u9_init_guard_ptr  = reinterpret_cast<const int32_t*>(guard_va);
            g_u9_tls_ctx_reg     = reinterpret_cast<void*>(reg_va);
            g_u9_fn_tls_ctx_get  = reinterpret_cast<FnU9TlsCtxGet>(ctx_fn_va);
            g_u9_fn_tls_freelist = reinterpret_cast<FnU9GetTlsFreeList>(fl_fn_va);
            if (HookFn("U9.ModRecalcWorker",
                       host_base,
                       sigs.rva_mod_recalc_worker_fn,
                       sigs.near_mod_recalc_worker_fn,
                       reinterpret_cast<void*>(&DetourModRecalcWorker),
                       reinterpret_cast<void**>(&g_orig_mod_recalc_worker))) {
                g_u9_recalc_hooked.store(true, std::memory_order_release);
            }
        }
    }

    if (sigs.rva_modnode_ensure_uptodate_fn && sigs.near_modnode_ensure_uptodate_fn >= 5u) {
        if (HookFn("U9.ModNodeEnsureUpToDate",
                   host_base,
                   sigs.rva_modnode_ensure_uptodate_fn,
                   sigs.near_modnode_ensure_uptodate_fn,
                   reinterpret_cast<void*>(&DetourModNodeEnsureUpToDate),
                   reinterpret_cast<void**>(&g_orig_modnode_ensure_upd))) {
            g_u9_ensure_hooked.store(true, std::memory_order_release);
        }
    }

    if (sigs.rva_modnode_add_node_fn && sigs.near_modnode_add_node_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_modnode_add_node_fn;
        g_u9_modmgr_slot     = sigs.rva_modmgr_ptr ? (host_base + sigs.rva_modmgr_ptr) : 0u;
        g_u9_mod_def_db_slot = sigs.rva_mod_def_db_ptr ? (host_base + sigs.rva_mod_def_db_ptr) : 0u;
        g_u9_mod_def_cnt_slot = sigs.rva_mod_def_db_cnt ? reinterpret_cast<const int32_t*>(host_base + sigs.rva_mod_def_db_cnt) : nullptr;
        if (sigs.rva_cmod_add_modifier) {
            g_u9_fn_cmod_add_mod = reinterpret_cast<FnU9CModAddModifier>(host_base + sigs.rva_cmod_add_modifier);
        }
        // Decode AddDependent tail-jump `E9 <disp32>` right after `pop r14; pop rdi; pop rsi` (`41 5E 5F 5E E9`)
        static constexpr uint8_t kTailPat[]  = { 0x41u, 0x5Eu, 0x5Fu, 0x5Eu, 0xE9u };
        static constexpr uint8_t kTailMask[] = { 1, 1, 1, 1, 1 };
        const uintptr_t h_tail = FindPatternInSpan(fn_addr + 0xD0u, 0x50u, kTailPat, kTailMask, sizeof(kTailPat));
        uintptr_t dep_va = 0u;
        if (h_tail && DecodeRel32Target(h_tail + 4u, 5u, 1u, &dep_va)) {
            g_u9_fn_add_dep = reinterpret_cast<FnU9ModNodeAddDep>(dep_va);
        } else if (sigs.rva_modnode_add_dep_fn) {
            g_u9_fn_add_dep = reinterpret_cast<FnU9ModNodeAddDep>(host_base + sigs.rva_modnode_add_dep_fn);
        }
        if (g_u9_modmgr_slot && g_u9_mod_def_db_slot && g_u9_fn_cmod_add_mod && g_u9_fn_add_dep) {
            HookFn("U9.ModNodeAddNode",
                   host_base,
                   sigs.rva_modnode_add_node_fn,
                   sigs.near_modnode_add_node_fn,
                   reinterpret_cast<void*>(&DetourModNodeAddNode),
                   reinterpret_cast<void**>(&g_orig_modnode_add_node));
        }
    }
}

// PopGroup suite: CollectColonizableSpeciesPopGroups, RHTable::operator=, CalcHappiness, CalcMod16E.
using FnCollectColonizableSp = void(__fastcall*)(const uint8_t* country, uint8_t* out_pg_arr);
using FnU10CollectPlanets    = void(__fastcall*)(const uint8_t* country, void* out_planets_arr, const uint8_t* null_planet);
using FnU10ResolveScObj      = const uint8_t*(__fastcall*)(const void* sc_handle);
using FnU10GetOwnerHandle    = const uint32_t*(__fastcall*)(const void* sc_obj, uint32_t* out_h);
using FnU10CanColonize       = uint8_t(__fastcall*)(const void* game_rules, const uint8_t* owner, const uint8_t* species, void* tooltip);
using FnU10PgArrPush         = void(__fastcall*)(uint8_t* out_pg_arr, const uint32_t* pg_handle_ptr);
using FnU10CrtNew            = void*(__fastcall*)(size_t bytes);
using FnU10CrtDelete         = void(__fastcall*)(void* ptr);
using FnU10GetRhSentinel     = const void*(__fastcall*)();
using FnRHTableU64Assign     = uint8_t*(__fastcall*)(uint8_t* dst, const uint8_t* src);
using FnPopCalcHappiness     = int64_t*(__fastcall*)(const uint8_t* pop_group, int64_t* out_val, const uint8_t* r8_mod, void* tooltip);
using FnPopCalcMod16E        = int64_t*(__fastcall*)(const uint8_t* pop_group, int64_t* out_val, void* tooltip);

FnCollectColonizableSp g_orig_collect_col_sp     = nullptr;
FnRHTableU64Assign     g_orig_rh_u64_assign      = nullptr;
FnPopCalcHappiness     g_orig_pop_calc_happiness = nullptr;
FnPopCalcMod16E        g_orig_pop_calc_mod16e    = nullptr;

uintptr_t            g_u10_planet_arr_vtbl    = 0u;
FnU10CollectPlanets  g_u10_fn_collect_planets = nullptr;
uintptr_t            g_u10_planet_pool_slot   = 0u;
uintptr_t            g_u10_null_planet_slot   = 0u;
FnU10ResolveScObj    g_u10_fn_resolve_scobj   = nullptr;
uintptr_t            g_u10_country_pool_slot  = 0u;
uintptr_t            g_u10_null_country_slot  = 0u;
uintptr_t            g_u10_pg_pool_slot       = 0u;
uintptr_t            g_u10_null_pg_slot       = 0u;
uintptr_t            g_u10_sp_pool_slot       = 0u;
uintptr_t            g_u10_null_sp_slot       = 0u;
uintptr_t            g_u10_gamerules_slot     = 0u;
FnU10CanColonize     g_u10_fn_can_colonize    = nullptr;
FnU10PgArrPush       g_u10_fn_pg_arr_push     = nullptr;
FnU10CrtNew          g_u10_fn_crt_new         = nullptr;
FnU10CrtDelete       g_u10_fn_crt_delete      = nullptr;
FnU10GetRhSentinel   g_u10_fn_rh_sentinel     = nullptr;
const int32_t*       g_u10_cheat_happy_ptr    = nullptr;
const int64_t*       g_u10_base_happy_ptr     = nullptr;
uintptr_t            g_u10_happy_sp_pool_slot = 0u;
uintptr_t            g_u10_happy_null_sp_slot = 0u;
uintptr_t            g_u10_mod_def_db_slot    = 0u;
const int64_t*       g_u10_mod16e_base_ptr    = nullptr;

struct U10AcceptedSpSet {
    std::unique_ptr<algo_core::GenHashSet<const uint8_t*, 8192u>> set;

    bool Reset() noexcept {
        if (!set) {
            set.reset(new (std::nothrow) algo_core::GenHashSet<const uint8_t*, 8192u>());
            if (!set) return false;
        }
        set->Clear();
        return true;
    }

    __forceinline bool Contains(const uint8_t* ptr) const noexcept { return set->Contains(ptr); }
    __forceinline bool Insert(const uint8_t* ptr) noexcept { return set->Insert(ptr); }
    __forceinline size_t Size() const noexcept { return set ? set->Size() : 0u; }
};

struct U10RejectedPairSet {
    std::unique_ptr<algo_core::GenHashSet<PtrPairKey, 4096u, PtrPairHash>> set;

    bool Reset() noexcept {
        if (!set) {
            set.reset(new (std::nothrow) algo_core::GenHashSet<PtrPairKey, 4096u, PtrPairHash>());
            if (!set) return false;
        }
        set->Clear();
        return true;
    }

    __forceinline bool Contains(const uint8_t* owner, const uint8_t* sp) const noexcept {
        return set->Contains(PtrPairKey{ owner, sp });
    }

    __forceinline void InsertIfRoom(const uint8_t* owner, const uint8_t* sp) noexcept {
        if (set->Size() < (algo_core::GenHashSet<PtrPairKey, 4096u, PtrPairHash>::Capacity() / 2u)) {
            set->Insert(PtrPairKey{ owner, sp });
        }
    }
};

thread_local U10AcceptedSpSet   t_col_accepted_sp;
thread_local U10RejectedPairSet t_col_rejected_pair;
thread_local bool               t_col_in_use = false;

void __fastcall DetourCollectColonizableSp(const uint8_t* country, uint8_t* out_pg_arr) noexcept {
    if (!country || !out_pg_arr || t_col_in_use ||
        !g_u10_planet_arr_vtbl || !g_u10_fn_collect_planets || !g_u10_fn_resolve_scobj ||
        !g_u10_fn_can_colonize || !g_u10_fn_pg_arr_push || !g_u10_fn_crt_delete ||
        !t_col_accepted_sp.Reset() || !t_col_rejected_pair.Reset()) {
        g_orig_collect_col_sp(country, out_pg_arr);
        return;
    }

    t_col_in_use = true;

    struct PdxU32Arr {
        uintptr_t vtable;
        uint32_t* data;
        int32_t   cap;
        int32_t   size;
    };
    PdxU32Arr planets_arr{ g_u10_planet_arr_vtbl, nullptr, 0, 0 };
    const uint8_t* null_planet = *reinterpret_cast<const uint8_t* const*>(g_u10_null_planet_slot);
    g_u10_fn_collect_planets(country, &planets_arr, null_planet);

    const uint8_t* game_rules  = *reinterpret_cast<const uint8_t* const*>(g_u10_gamerules_slot);
    const int32_t  pl_cnt      = planets_arr.size;
    const uint32_t* pl_data    = planets_arr.data;
    const int32_t  init_out_sz = *reinterpret_cast<const int32_t*>(out_pg_arr + 0x14u);

    for (int32_t pi = 0; pi < pl_cnt; ++pi) {
        const uint8_t* planet = LookupPoolObject(g_u10_planet_pool_slot, g_u10_null_planet_slot, pl_data[pi], 0x10u);
        if (!planet) continue;
        // Skip empty planets BEFORE resolving owner_country!
        const int32_t pg_cnt = *reinterpret_cast<const int32_t*>(planet + 0x2Cu);
        if (pg_cnt <= 0) continue;

        const void* sc_handle = *reinterpret_cast<const void* const*>(planet + 0x10F8u);
        const uint8_t* sc_obj = g_u10_fn_resolve_scobj(sc_handle);
        uint32_t tmp_owner_h  = 0u;
        const uintptr_t sc_vt = *reinterpret_cast<const uintptr_t*>(sc_obj);
        const uint32_t* owner_h_ptr = (*reinterpret_cast<const FnU10GetOwnerHandle*>(sc_vt + 0x58u))(sc_obj, &tmp_owner_h);
        const uint8_t* owner  = LookupPoolObject(g_u10_country_pool_slot, g_u10_null_country_slot, *owner_h_ptr, 0x20u);
        const uint8_t* ctype  = owner ? *reinterpret_cast<const uint8_t* const*>(owner + 0x2EE8u + g_country_hi_delta) : nullptr;
        const bool bypass     = (ctype != nullptr) && (((*reinterpret_cast<const uint8_t*>(ctype + 0x80u)) & 1u) != 0u);

        const uint32_t* pg_handles = *reinterpret_cast<const uint32_t* const*>(planet + 0x20u);
        for (int32_t gi = 0; gi < pg_cnt; ++gi) {
            const uint32_t pg_h = pg_handles[gi];
            const uint8_t* pg = LookupPoolObject(g_u10_pg_pool_slot, g_u10_null_pg_slot, pg_h, 0x10u);
            if (*reinterpret_cast<const int32_t*>(pg + 0x3D0u) <= 0) continue;

            const uint32_t sp_h = *reinterpret_cast<const uint32_t*>(pg + 0x198u);
            const uint8_t* sp = LookupPoolObject(g_u10_sp_pool_slot, g_u10_null_sp_slot, sp_h, 0x10u);
            if (t_col_accepted_sp.Contains(sp)) continue;

            if (!bypass) {
                if (t_col_rejected_pair.Contains(owner, sp)) continue;
                if (g_u10_fn_can_colonize(game_rules, owner, sp, nullptr) == 0u) {
                    t_col_rejected_pair.InsertIfRoom(owner, sp);
                    continue;
                }
            }

            if (t_col_accepted_sp.Size() >= 4096u) {
                *reinterpret_cast<int32_t*>(out_pg_arr + 0x14u) = init_out_sz;
                if (planets_arr.data) {
                    g_u10_fn_crt_delete(planets_arr.data);
                }
                t_col_in_use = false;
                g_orig_collect_col_sp(country, out_pg_arr);
                return;
            }
            t_col_accepted_sp.Insert(sp);
            g_u10_fn_pg_arr_push(out_pg_arr, &pg_h);
        }
    }

    if (planets_arr.data) {
        g_u10_fn_crt_delete(planets_arr.data);
    }

    t_col_in_use = false;
    thread_local uint32_t t_u10_col_acc = 0u;
    BumpStatCold4096(g_stat_u10, t_u10_col_acc);
}

bool RHTableU64AssignCore(uint8_t* dst,
                          const uint8_t* src,
                          const void* sentinel,
                          void* (*alloc_fn)(size_t),
                          void (*free_fn)(void*),
                          bool allow_rehash,
                          bool* out_used_zero_alloc) noexcept {
    if (out_used_zero_alloc) *out_used_zero_alloc = false;
    if (!dst || !src) return false;
    if (dst == src) return true;

    const int32_t src_sz = *reinterpret_cast<const int32_t*>(src + 0x10u);
    const float   src_lf = *reinterpret_cast<const float*>(src + 0x1Cu);

    if (src_sz == 0) {
        int32_t dst_sz = *reinterpret_cast<const int32_t*>(dst + 0x10u);
        uint8_t* dst_b = *reinterpret_cast<uint8_t**>(dst + 0x08u);
        if (dst_sz > 0 && dst_b && dst_b != sentinel) {
            uint8_t* p = dst_b + 4u;
            while (dst_sz > 0) {
                if (*p != 0u) {
                    *p = 0u;
                    --dst_sz;
                }
                p += 24u;
            }
            *reinterpret_cast<int32_t*>(dst + 0x10u) = 0;
        }
        *reinterpret_cast<float*>(dst + 0x1Cu) = src_lf;
        if (out_used_zero_alloc) *out_used_zero_alloc = true;
        return true;
    }

    if (!(src_lf > 0.0f) || src_sz < 0) return false;
    const float inv_lf = 1.0f / src_lf;
    const float factor = (inv_lf > 1.9f) ? inv_lf : 1.9f;
    const int32_t raw  = static_cast<int32_t>(factor * static_cast<float>(src_sz) + 1.0f);
    if (raw < 2 || raw > (1 << 30)) return false;

    unsigned long bsr = 0u;
    _BitScanReverse(&bsr, static_cast<unsigned long>(raw - 1));
    const int32_t p_new = static_cast<int32_t>(bsr + 1u);
    if (p_new < 1 || p_new > 30) return false;

    const uint32_t new_cap     = 1u << static_cast<uint32_t>(p_new);
    const int32_t  new_mask    = static_cast<int32_t>(new_cap - 1u);
    const uint8_t  new_max_psl = static_cast<uint8_t>(p_new + 2);
    const size_t   total_bkts  = static_cast<size_t>(new_cap) + static_cast<size_t>(new_max_psl) + 1u;
    const size_t   total_bytes = total_bkts * 24u;

    const uint8_t* src_b       = *reinterpret_cast<const uint8_t* const*>(src + 0x08u);
    const int32_t  src_mask    = *reinterpret_cast<const int32_t*>(src + 0x14u);
    const uint8_t  src_max_psl = *reinterpret_cast<const uint8_t*>(src + 0x18u);

    if (src_b && src_b != sentinel && src_mask == new_mask && src_max_psl == new_max_psl) {
        uint8_t* dst_b       = *reinterpret_cast<uint8_t**>(dst + 0x08u);
        const int32_t dst_m  = *reinterpret_cast<const int32_t*>(dst + 0x14u);
        const uint8_t dst_mp = *reinterpret_cast<const uint8_t*>(dst + 0x18u);

        *reinterpret_cast<float*>(dst + 0x1Cu) = src_lf;
        if (dst_b && dst_b != sentinel && dst_m == new_mask && dst_mp == new_max_psl) {
            std::memcpy(dst_b, src_b, total_bytes);
            *reinterpret_cast<int32_t*>(dst + 0x10u) = src_sz;
            if (out_used_zero_alloc) *out_used_zero_alloc = true;
            return true;
        }
        if (!alloc_fn) return false;
        uint8_t* new_buf = static_cast<uint8_t*>(alloc_fn(total_bytes));
        if (!new_buf) return false;
        std::memcpy(new_buf, src_b, total_bytes);
        if (dst_b && dst_b != sentinel && free_fn) {
            free_fn(dst_b);
        }
        *reinterpret_cast<uint8_t**>(dst + 0x08u) = new_buf;
        *reinterpret_cast<int32_t*>(dst + 0x10u)  = src_sz;
        *reinterpret_cast<int32_t*>(dst + 0x14u)  = new_mask;
        *reinterpret_cast<uint8_t*>(dst + 0x18u)  = new_max_psl;
        return true;
    }

    if (!allow_rehash || !alloc_fn || !src_b || src_b == sentinel) return false;

    // Full Robin Hood rehash fallback (used by offline unit tests when geometry changes)
    uint8_t* new_buf = static_cast<uint8_t*>(alloc_fn(total_bytes));
    if (!new_buf) return false;
    for (size_t i = 0u; i + 1u < total_bkts; ++i) {
        new_buf[i * 24u + 4u] = 0u;
    }
    new_buf[(total_bkts - 1u) * 24u + 4u] = 0xFFu;

    int32_t rem = src_sz;
    const uint8_t* sp = src_b;
    while (rem > 0) {
        if (sp[4] != 0u) {
            uint32_t ins_hash = *reinterpret_cast<const uint32_t*>(sp);
            uint64_t ins_key  = *reinterpret_cast<const uint64_t*>(sp + 8u);
            uint64_t ins_val  = *reinterpret_cast<const uint64_t*>(sp + 16u);
            uint8_t  ins_psl  = 1u;
            size_t   slot_idx = static_cast<size_t>(ins_hash & static_cast<uint32_t>(new_mask));
            for (;;) {
                uint8_t* b = new_buf + slot_idx * 24u;
                const uint8_t cur_psl = b[4];
                if (cur_psl == 0u) {
                    *reinterpret_cast<uint32_t*>(b)       = ins_hash;
                    b[4]                                  = ins_psl;
                    *reinterpret_cast<uint64_t*>(b + 8u)  = ins_key;
                    *reinterpret_cast<uint64_t*>(b + 16u) = ins_val;
                    break;
                }
                if (cur_psl < ins_psl) {
                    std::swap(ins_hash, *reinterpret_cast<uint32_t*>(b));
                    std::swap(ins_psl, b[4]);
                    std::swap(ins_key, *reinterpret_cast<uint64_t*>(b + 8u));
                    std::swap(ins_val, *reinterpret_cast<uint64_t*>(b + 16u));
                }
                ++slot_idx;
                ++ins_psl;
            }
            --rem;
        }
        sp += 24u;
    }

    uint8_t* old_b = *reinterpret_cast<uint8_t**>(dst + 0x08u);
    if (old_b && old_b != sentinel && free_fn) {
        free_fn(old_b);
    }
    *reinterpret_cast<uint8_t**>(dst + 0x08u) = new_buf;
    *reinterpret_cast<int32_t*>(dst + 0x10u)  = src_sz;
    *reinterpret_cast<int32_t*>(dst + 0x14u)  = new_mask;
    *reinterpret_cast<uint8_t*>(dst + 0x18u)  = new_max_psl;
    *reinterpret_cast<float*>(dst + 0x1Cu)    = src_lf;
    return true;
}

uint8_t* __fastcall DetourRHTableU64Assign(uint8_t* dst, const uint8_t* src) noexcept {
    if (dst && src && g_u10_fn_rh_sentinel && g_u10_fn_crt_new && g_u10_fn_crt_delete) {
        const void* sentinel = g_u10_fn_rh_sentinel();
        if (RHTableU64AssignCore(dst, src, sentinel, g_u10_fn_crt_new, g_u10_fn_crt_delete, false, nullptr)) {
            thread_local uint32_t t_u10_rh_acc = 0u;
            BumpStatCold4096(g_stat_u10, t_u10_rh_acc);
            return dst;
        }
    }
    return g_orig_rh_u64_assign(dst, src);
}

int64_t* __fastcall DetourPopCalcHappiness(const uint8_t* pop_group,
                                           int64_t* out_val,
                                           const uint8_t* r8_mod,
                                           void* tooltip) noexcept {
    if (tooltip == nullptr &&
        pop_group != nullptr &&
        out_val != nullptr &&
        r8_mod != nullptr &&
        g_u10_cheat_happy_ptr != nullptr &&
        *g_u10_cheat_happy_ptr < 0 &&
        g_u10_base_happy_ptr != nullptr &&
        g_u10_mod_def_db_slot != 0u &&
        g_u10_happy_sp_pool_slot != 0u) {
        const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_u10_mod_def_db_slot);
        if (db) {
            const uint32_t sp_h   = *reinterpret_cast<const uint32_t*>(pop_group + 0x198u);
            const uint8_t* sp     = LookupPoolObject(g_u10_happy_sp_pool_slot, g_u10_happy_null_sp_slot, sp_h, 0x10u);
            const uint8_t* sp_cls = sp ? *reinterpret_cast<const uint8_t* const*>(sp + 0x18u) : nullptr;
            const uint8_t* arch   = sp_cls ? *reinterpret_cast<const uint8_t* const*>(sp_cls + 0x1D8u) : nullptr;
            if (!arch) {
                return g_orig_pop_calc_happiness(pop_group, out_val, r8_mod, tooltip);
            }
            const bool has_arch   = (*reinterpret_cast<const uint8_t*>(arch + 0x261u) != 0u);
            const int32_t arch_id = has_arch ? *reinterpret_cast<const int32_t*>(arch + 0x1E8u) : -1;

            const bool is_enslaved = (((*reinterpret_cast<const uint8_t*>(pop_group + 0x188u)) >> 5u) & 1u) != 0u;

            const uint8_t* pop_cat = *reinterpret_cast<const uint8_t* const*>(pop_group + 0x1A0u);
            const bool has_cat     = (pop_cat != nullptr) && VCallIsValidAt(pop_cat);
            const int32_t cat_id   = has_cat ? *reinterpret_cast<const int32_t*>(pop_cat + 0xB38u) : -1;

            auto mod_has_bit5 = [db](int32_t mid) noexcept -> bool {
                if (mid < 0) return false;
                return ((*reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(mid) * 0xB0u + 0xA8u)) & 0x20u) != 0u;
            };

            uint32_t clamp_mask = 0u;
            if (mod_has_bit5(2))                     clamp_mask |= (1u << 0u);
            if (has_arch && mod_has_bit5(arch_id))   clamp_mask |= (1u << 1u);
            if (is_enslaved && mod_has_bit5(0x19))   clamp_mask |= (1u << 2u);
            if (has_cat && mod_has_bit5(cat_id))     clamp_mask |= (1u << 3u);
            if (mod_has_bit5(0x24C))                 clamp_mask |= (1u << 4u);

            const int32_t  key_cnt = *reinterpret_cast<const int32_t*>(r8_mod + 0x1Cu);
            const int32_t  val_cnt = *reinterpret_cast<const int32_t*>(r8_mod + 0x44u);
            const int32_t* keys    = (key_cnt > 0) ? *reinterpret_cast<const int32_t* const*>(r8_mod + 0x10u) : nullptr;
            const int64_t* vals16  = (val_cnt > 0) ? *reinterpret_cast<const int64_t* const*>(r8_mod + 0x38u) : nullptr;

            *out_val = CalcHappinessSse2ForTest(keys,
                                                key_cnt,
                                                vals16,
                                                val_cnt,
                                                *g_u10_base_happy_ptr,
                                                has_arch,
                                                arch_id,
                                                is_enslaved,
                                                has_cat,
                                                cat_id,
                                                clamp_mask);
            thread_local uint32_t t_u10_hap_acc = 0u;
            BumpStatCold4096(g_stat_u10, t_u10_hap_acc);
            return out_val;
        }
    }
    return g_orig_pop_calc_happiness(pop_group, out_val, r8_mod, tooltip);
}

int64_t* __fastcall DetourPopCalcMod16E(const uint8_t* pop_group,
                                        int64_t* out_val,
                                        void* tooltip) noexcept {
    if (tooltip == nullptr &&
        pop_group != nullptr &&
        out_val != nullptr &&
        g_u10_mod16e_base_ptr != nullptr &&
        g_u10_mod_def_db_slot != 0u) {
        const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_u10_mod_def_db_slot);
        if (db) {
            const int64_t  min_clamp  = *reinterpret_cast<const int64_t*>(db + 0xFC40u);
            const bool     clamp_bit5 = ((*reinterpret_cast<const uint32_t*>(db + 0xFC48u)) & 0x20u) != 0u;
            const int32_t  key_cnt    = *reinterpret_cast<const int32_t*>(pop_group + 0x84u);
            const int32_t  val_cnt    = *reinterpret_cast<const int32_t*>(pop_group + 0xACu);
            const int32_t* keys       = (key_cnt > 0) ? *reinterpret_cast<const int32_t* const*>(pop_group + 0x78u) : nullptr;
            const int64_t* vals16     = (val_cnt > 0) ? *reinterpret_cast<const int64_t* const*>(pop_group + 0xA0u) : nullptr;
            const int32_t  pop_size   = *reinterpret_cast<const int32_t*>(pop_group + 0x3D0u);

            *out_val = CalcMod16ESse2ForTest(keys,
                                             key_cnt,
                                             vals16,
                                             val_cnt,
                                             *g_u10_mod16e_base_ptr,
                                             min_clamp,
                                             clamp_bit5,
                                             pop_size);
            thread_local uint32_t t_u10_16e_acc = 0u;
            BumpStatCold4096(g_stat_u10, t_u10_16e_acc);
            return out_val;
        }
    }
    return g_orig_pop_calc_mod16e(pop_group, out_val, tooltip);
}

void InstallU10(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    g_u10_mod_def_db_slot = sigs.rva_mod_def_db_ptr ? (host_base + sigs.rva_mod_def_db_ptr) : g_n5_mod_def_db_slot;
    g_u10_fn_crt_new      = sigs.rva_crt_new_fn ? reinterpret_cast<FnU10CrtNew>(host_base + sigs.rva_crt_new_fn) : nullptr;
    g_u10_fn_crt_delete   = sigs.rva_crt_free_fn ? reinterpret_cast<FnU10CrtDelete>(host_base + sigs.rva_crt_free_fn) : nullptr;

    if (sigs.rva_collect_colonizable_sp_fn && sigs.near_collect_colonizable_sp_fn >= 5u &&
        sigs.rva_collect_planet_spec_fn) {
        const uintptr_t col_fn = host_base + sigs.rva_collect_colonizable_sp_fn;
        const uintptr_t pl_fn  = host_base + sigs.rva_collect_planet_spec_fn;

        // From 0x0826A20:
        // +0x44: 4C 8D 35 <vtbl> ... 4C 8B 05 <null_planet> 48 8D 54 24 20 48 8B CB E8 <collect_planets>
        static constexpr uint8_t kVtblPat[] = { 0x4Cu, 0x8Du, 0x35u, 0, 0, 0, 0, 0x4Cu, 0x89u, 0x74u, 0x24u, 0x20u };
        static constexpr uint8_t kVtblM[]   = { 1,1,1,0,0,0,0, 1,1,1,1,1 };
        const uintptr_t h_vt = FindPatternInSpan(col_fn + 0x30u, 0x30u, kVtblPat, kVtblM, sizeof(kVtblPat));

        static constexpr uint8_t kCpPat[] = {
            0x4Cu, 0x8Bu, 0x05u, 0, 0, 0, 0,
            0x48u, 0x8Du, 0x54u, 0x24u, 0x20u,
            0x48u, 0x8Bu, 0xCBu,
            0xE8u
        };
        static constexpr uint8_t kCpM[] = { 1,1,1,0,0,0,0, 1,1,1,1,1, 1,1,1, 1 };
        const uintptr_t h_cp = FindPatternInSpan(col_fn + 0x48u, 0x38u, kCpPat, kCpM, sizeof(kCpPat));

        static constexpr uint8_t kPpPat[] = { 0x8Bu, 0x03u, 0x4Cu, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x4Du, 0x85u, 0xC0u };
        static constexpr uint8_t kPpM[]   = { 1,1, 1,1,1,0,0,0,0, 1,1,1 };
        const uintptr_t h_pp = FindPatternInSpan(col_fn + 0x70u, 0x30u, kPpPat, kPpM, sizeof(kPpPat));

        // From 0x0ED4630 (+0x17, past InstallN15 entry hook): 48 8B 89 F8 10 00 00 4C 8B E2 E8 <resolve_scobj>
        static constexpr uint8_t kScPat[] = { 0x48u, 0x8Bu, 0x89u, 0xF8u, 0x10u, 0x00u, 0x00u, 0x4Cu, 0x8Bu, 0xE2u, 0xE8u };
        static constexpr uint8_t kScM[]   = { 1,1,1,1,1,1,1, 1,1,1, 1 };
        const uintptr_t h_sc = FindPatternInSpan(pl_fn + 0x10u, 0x28u, kScPat, kScM, sizeof(kScPat));

        // +0xB7: 4C 8B 1D <pg_pool> 4C 8B 0D <null_pg> 48 8B 3D <sp_pool> 4C 8B 15 <null_sp>
        static constexpr uint8_t kPoolsPat[] = {
            0x4Cu, 0x8Bu, 0x1Du, 0, 0, 0, 0,
            0x4Cu, 0x8Bu, 0x0Du, 0, 0, 0, 0,
            0x48u, 0x8Bu, 0x3Du, 0, 0, 0, 0,
            0x4Cu, 0x8Bu, 0x15u
        };
        static constexpr uint8_t kPoolsM[] = {
            1,1,1,0,0,0,0, 1,1,1,0,0,0,0, 1,1,1,0,0,0,0, 1,1,1
        };
        const uintptr_t h_pools = FindPatternInSpan(pl_fn + 0x70u, 0x40u, kPoolsPat, kPoolsM, sizeof(kPoolsPat));

        // +0x20D: 48 8B 0D <gamerules> 45 33 C9 48 8B D6 E8 <can_colonize>
        static constexpr uint8_t kCanPat[] = {
            0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0,
            0x45u, 0x33u, 0xC9u,
            0x48u, 0x8Bu, 0xD6u,
            0xE8u
        };
        static constexpr uint8_t kCanM[] = { 1,1,1,0,0,0,0, 1,1,1, 1,1,1, 1 };
        const uintptr_t h_can = FindPatternInSpan(pl_fn + 0x1F0u, 0x50u, kCanPat, kCanM, sizeof(kCanPat));

        // +0x2A9: 48 8D 54 24 70 49 8B CC E8 <pg_arr_push>
        static constexpr uint8_t kPushPat[] = { 0x48u, 0x8Du, 0x54u, 0x24u, 0x70u, 0x49u, 0x8Bu, 0xCCu, 0xE8u };
        static constexpr uint8_t kPushM[]   = { 1,1,1,1,1, 1,1,1, 1 };
        const uintptr_t h_push = FindPatternInSpan(pl_fn + 0x290u, 0x40u, kPushPat, kPushM, sizeof(kPushPat));

        uintptr_t cp_fn_va = 0u, sc_fn_va = 0u, can_fn_va = 0u, push_fn_va = 0u;
        g_u10_country_pool_slot = sigs.rva_country_pool_ptr ? (host_base + sigs.rva_country_pool_ptr) : g_n5_country_pool_slot;
        g_u10_null_country_slot = sigs.rva_null_country_ptr ? (host_base + sigs.rva_null_country_ptr) : g_n5_null_country_slot;

        if (h_vt && h_cp && h_pp && h_sc && h_pools && h_can && h_push &&
            g_u10_country_pool_slot && g_u10_null_country_slot && g_u10_fn_crt_delete &&
            DecodeRel32Target(h_vt, 7u, 3u, &g_u10_planet_arr_vtbl) &&
            DecodeRel32Target(h_cp, 7u, 3u, &g_u10_null_planet_slot) &&
            DecodeCallE8Target(h_cp + 15u, &cp_fn_va) &&
            DecodeRel32Target(h_pp + 2u, 7u, 3u, &g_u10_planet_pool_slot) &&
            DecodeCallE8Target(h_sc + 10u, &sc_fn_va) &&
            DecodeRel32Target(h_pools, 7u, 3u, &g_u10_pg_pool_slot) &&
            DecodeRel32Target(h_pools + 7u, 7u, 3u, &g_u10_null_pg_slot) &&
            DecodeRel32Target(h_pools + 14u, 7u, 3u, &g_u10_sp_pool_slot) &&
            DecodeRel32Target(h_pools + 21u, 7u, 3u, &g_u10_null_sp_slot) &&
            DecodeRel32Target(h_can, 7u, 3u, &g_u10_gamerules_slot) &&
            DecodeCallE8Target(h_can + 13u, &can_fn_va) &&
            DecodeCallE8Target(h_push + 8u, &push_fn_va)) {
            g_u10_fn_collect_planets = reinterpret_cast<FnU10CollectPlanets>(cp_fn_va);
            g_u10_fn_resolve_scobj   = reinterpret_cast<FnU10ResolveScObj>(sc_fn_va);
            g_u10_fn_can_colonize    = reinterpret_cast<FnU10CanColonize>(can_fn_va);
            g_u10_fn_pg_arr_push     = reinterpret_cast<FnU10PgArrPush>(push_fn_va);
            HookFn("U10.CollectColonizableSp",
                   host_base,
                   sigs.rva_collect_colonizable_sp_fn,
                   sigs.near_collect_colonizable_sp_fn,
                   reinterpret_cast<void*>(&DetourCollectColonizableSp),
                   reinterpret_cast<void**>(&g_orig_collect_col_sp));
        }
    }

    if (sigs.rva_rh_u64_assign_fn && sigs.near_rh_u64_assign_fn >= 5u &&
        g_u10_fn_crt_new && g_u10_fn_crt_delete) {
        const uintptr_t fn_addr = host_base + sigs.rva_rh_u64_assign_fn;
        // Find `mov rcx, rbx; call 0x074E4E0` (`48 8B CB E8`)
        static constexpr uint8_t kResPat[]  = { 0x48u, 0x8Bu, 0xCBu, 0xE8u };
        static constexpr uint8_t kResMask[] = { 1, 1, 1, 1 };
        const uintptr_t h_res = FindPatternInSpan(fn_addr + 0x80u, 0x30u, kResPat, kResMask, sizeof(kResPat));
        uintptr_t reserve_va = 0u;
        if (h_res && DecodeCallE8Target(h_res + 3u, &reserve_va)) {
            // Inside 0x074E4E0: `C6 41 04 FF E8 <get_sentinel> 48 3B E8`
            static constexpr uint8_t kSentPat[]  = { 0xC6u, 0x41u, 0x04u, 0xFFu, 0xE8u, 0, 0, 0, 0, 0x48u, 0x3Bu, 0xE8u };
            static constexpr uint8_t kSentMask[] = { 1,1,1,1, 1, 0,0,0,0, 1,1,1 };
            const uintptr_t h_sent = FindPatternInSpan(reserve_va + 0x80u, 0x40u, kSentPat, kSentMask, sizeof(kSentPat));
            uintptr_t sent_va = 0u;
            if (h_sent && DecodeCallE8Target(h_sent + 4u, &sent_va)) {
                g_u10_fn_rh_sentinel = reinterpret_cast<FnU10GetRhSentinel>(sent_va);
                HookFn("U10.RHTableU64Assign",
                       host_base,
                       sigs.rva_rh_u64_assign_fn,
                       sigs.near_rh_u64_assign_fn,
                       reinterpret_cast<void*>(&DetourRHTableU64Assign),
                       reinterpret_cast<void**>(&g_orig_rh_u64_assign));
            }
        }
    }

    if (sigs.rva_pop_calc_happiness_fn && sigs.near_pop_calc_happiness_fn >= 5u && g_u10_mod_def_db_slot) {
        const uintptr_t fn_addr = host_base + sigs.rva_pop_calc_happiness_fn;
        // Cheat happy global (+0x44): 8B 05 <disp32> 85 C0 0F 88
        static constexpr uint8_t kChPat[] = { 0x8Bu, 0x05u, 0, 0, 0, 0, 0x85u, 0xC0u, 0x0Fu, 0x88u };
        static constexpr uint8_t kChM[]   = { 1,1,0,0,0,0, 1,1, 1,1 };
        const uintptr_t h_ch = FindPatternInSpan(fn_addr + 0x30u, 0x30u, kChPat, kChM, sizeof(kChPat));

        // Base happy global (+0x90A): 48 03 3D <disp32> 49 03 FE 48 03 FE 48 03 FB
        static constexpr uint8_t kBhPat[] = {
            0x48u, 0x03u, 0x3Du, 0, 0, 0, 0,
            0x49u, 0x03u, 0xFEu,
            0x48u, 0x03u, 0xFEu,
            0x48u, 0x03u, 0xFBu
        };
        static constexpr uint8_t kBhM[] = { 1,1,1,0,0,0,0, 1,1,1, 1,1,1, 1,1,1 };
        const uintptr_t h_bh = FindPatternInSpan(fn_addr + 0x8E0u, 0x60u, kBhPat, kBhM, sizeof(kBhPat));

        // SpeciesPool (+0x3EF) & NullSpecies (+0x421)
        static constexpr uint8_t kSpPat[] = { 0x41u, 0x8Bu, 0x84u, 0x24u, 0x98u, 0x01u, 0x00u, 0x00u, 0x4Cu, 0x8Bu, 0x05u };
        static constexpr uint8_t kSpM[]   = { 1,1,1,1,1,1,1,1, 1,1,1 };
        const uintptr_t h_sp = FindPatternInSpan(fn_addr + 0x3C0u, 0x60u, kSpPat, kSpM, sizeof(kSpPat));

        static constexpr uint8_t kNsPat[] = { 0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x48u, 0x8Bu, 0x41u, 0x18u };
        static constexpr uint8_t kNsM[]   = { 1,1,1,0,0,0,0, 1,1,1,1 };
        const uintptr_t h_ns = h_sp ? FindPatternInSpan(h_sp + 0x20u, 0x40u, kNsPat, kNsM, sizeof(kNsPat)) : 0u;

        uintptr_t ch_va = 0u, bh_va = 0u;
        if (h_ch && h_bh && h_sp && h_ns &&
            DecodeRel32Target(h_ch, 6u, 2u, &ch_va) &&
            DecodeRel32Target(h_bh, 7u, 3u, &bh_va) &&
            DecodeRel32Target(h_sp + 8u, 7u, 3u, &g_u10_happy_sp_pool_slot) &&
            DecodeRel32Target(h_ns, 7u, 3u, &g_u10_happy_null_sp_slot)) {
            g_u10_cheat_happy_ptr = reinterpret_cast<const int32_t*>(ch_va);
            g_u10_base_happy_ptr  = reinterpret_cast<const int64_t*>(bh_va);
            HookFn("U10.PopCalcHappiness",
                   host_base,
                   sigs.rva_pop_calc_happiness_fn,
                   sigs.near_pop_calc_happiness_fn,
                   reinterpret_cast<void*>(&DetourPopCalcHappiness),
                   reinterpret_cast<void**>(&g_orig_pop_calc_happiness));
        }
    }

    if (sigs.rva_pop_calc_mod16e_fn && sigs.near_pop_calc_mod16e_fn >= 5u && g_u10_mod_def_db_slot) {
        const uintptr_t fn_addr = host_base + sigs.rva_pop_calc_mod16e_fn;
        // +0x2E: 4C 8B 0D <base_val> 4C 8B 05 <mod_def_db> 4D 8B 90 40 FC 00 00
        static constexpr uint8_t kPat[] = {
            0x4Cu, 0x8Bu, 0x0Du, 0, 0, 0, 0,
            0x4Cu, 0x8Bu, 0x05u, 0, 0, 0, 0,
            0x4Du, 0x8Bu, 0x90u, 0x40u, 0xFCu, 0x00u, 0x00u
        };
        static constexpr uint8_t kM[] = {
            1,1,1,0,0,0,0, 1,1,1,0,0,0,0, 1,1,1,1,1,1,1
        };
        const uintptr_t h = FindPatternInSpan(fn_addr + 0x20u, 0x30u, kPat, kM, sizeof(kPat));
        uintptr_t base_va = 0u;
        if (h && DecodeRel32Target(h, 7u, 3u, &base_va)) {
            g_u10_mod16e_base_ptr = reinterpret_cast<const int64_t*>(base_va);
            HookFn("U10.PopCalcMod16E",
                   host_base,
                   sigs.rva_pop_calc_mod16e_fn,
                   sigs.near_pop_calc_mod16e_fn,
                   reinterpret_cast<void*>(&DetourPopCalcMod16E),
                   reinterpret_cast<void**>(&g_orig_pop_calc_mod16e));
        }
    }
}

// Shared leaves: CB Loop-2 hoist, GetParentSpeciesOrSelf, GetSpeciesRights, pool IsValid devirt.
using FnU11GetRelFlags        = const uint32_t*(__fastcall*)(const uint8_t* country_a, uint32_t* out_flags, const uint8_t* country_b);
using FnU11CbPotential        = uint8_t(__fastcall*)(const uint8_t* cb_type, uint8_t* event_scope);
using FnU11CbIsValid          = uint8_t(__fastcall*)(const uint8_t* cb_type, uint8_t* event_scope);
using FnU11CbAlreadyHas       = uint8_t(__fastcall*)(const uint8_t* cb_mgr, const uint8_t* cb_type, const uint8_t* country_b);
using FnU11CbAddNew           = void(__fastcall*)(uint8_t* out_arr, int32_t insert_idx, const uint8_t* const* cb_ptr_ref, const uint8_t* const* country_ptr_ref);
using FnSpeciesParentOrSelf   = const uint8_t*(__fastcall*)(const uint8_t* sp);
using FnGetSpeciesRights      = void*(__fastcall*)(uint8_t* mgr, const uint8_t* sp, uint8_t* out_found);
using FnU11OwnerSpecies       = const uint8_t*(__fastcall*)(const uint8_t* owner);
using FnU11RightsLookup       = void*(__fastcall*)(uint8_t* mgr, const uint8_t* sp);

uintptr_t             g_u11_gamestate_slot           = 0u;
uintptr_t             g_u11_country_pool_slot        = 0u;
uintptr_t             g_u11_null_country_slot        = 0u;
FnU11GetRelFlags      g_u11_fn_get_rel_flags         = nullptr;
FnU11CbPotential      g_u11_fn_cb_potential          = nullptr;
FnU11CbIsValid        g_u11_fn_cb_isvalid            = nullptr;
FnU11CbAlreadyHas     g_u11_fn_cb_already_has        = nullptr;
FnU11CbAddNew         g_u11_fn_cb_add_new            = nullptr;

FnSpeciesParentOrSelf g_orig_species_parent_or_self  = nullptr;
uintptr_t             g_u11_sp_pool_slot             = 0u;
uintptr_t             g_u11_null_sp_slot             = 0u;

FnGetSpeciesRights    g_orig_get_species_rights      = nullptr;
uintptr_t             g_u11_null_rights_mgr_slot     = 0u;
FnU11OwnerSpecies     g_u11_fn_owner_sp1             = nullptr;
FnU11OwnerSpecies     g_u11_fn_owner_sp2             = nullptr;
FnU11RightsLookup     g_u11_fn_rights_find           = nullptr;
FnU11RightsLookup     g_u11_fn_rights_default        = nullptr;
uintptr_t             g_u11_icf_ret_true_va          = 0u;

struct U11CbDedupSet {
    std::unique_ptr<algo_core::GenHashSet<PtrPairKey, 1024u, PtrPairHash>> set;

    bool Reset() noexcept {
        if (!set) {
            set.reset(new (std::nothrow) algo_core::GenHashSet<PtrPairKey, 1024u, PtrPairHash>());
            if (!set) return false;
        }
        set->Clear();
        return true;
    }

    __forceinline void Insert(const uint8_t* cb, const uint8_t* c) noexcept {
        set->Insert(PtrPairKey{ cb, c });
    }

    __forceinline bool Contains(const uint8_t* cb, const uint8_t* c) const noexcept {
        return set->Contains(PtrPairKey{ cb, c });
    }
};

thread_local std::vector<const uint8_t*> t_u11_cb_valid_b;
thread_local U11CbDedupSet               t_u11_cb_dedup_set;
thread_local bool                        t_u11_cb_in_use = false;

// Casus Belli factorization (A_only /\ B_only /\ R_pair): unknown vtables default to R_pair;
// B_only memoized in 64-bit atomic table keyed on (epoch24, cb_idx12, country_b_id24, phase).
uintptr_t g_u11_host_base = 0u;

uintptr_t g_u11_trig_eval_profiled   = 0u;
uintptr_t g_u11_scope_change_eval    = 0u;
uintptr_t g_u11_has_flag_eval        = 0u;
uintptr_t g_u11_has_valid_civic_eval = 0u;
uintptr_t g_u11_is_country_type_eval = 0u;
uintptr_t g_u11_has_modifier_eval    = 0u;
uintptr_t g_u11_has_trait_a_eval     = 0u;
uintptr_t g_u11_has_trait_b_eval     = 0u;
uintptr_t g_u11_if_trig_eval         = 0u;
uintptr_t g_u11_any_rel_country_eval = 0u;
uintptr_t g_u11_any_country_eval     = 0u;

constexpr size_t kU11BadCalleeMax = 24u;
uint32_t g_u11_bad_callee_rvas[kU11BadCalleeMax]{};
size_t   g_u11_bad_callee_cnt = 0u;

struct U11LeafPuritySlot {
    std::atomic<uint32_t> seq{0u};
    uint8_t               is_pure{0u};
    uint8_t               pad[3]{};
    uintptr_t             v3_addr{0u};
};
alignas(64) U11LeafPuritySlot g_u11_leaf_purity_cache[4096u]{};

struct U11ScriptedPureSlot {
    std::atomic<const void*> trig{nullptr};
    std::atomic<uint8_t>     res{0u}; // 0=empty, 1=impure, 2=pure
};
constexpr uint32_t kU11ScriptedPureSlots = 2048u;
alignas(64) U11ScriptedPureSlot g_u11_scripted_pure_memo[kU11ScriptedPureSlots]{};

constexpr int32_t  kU11MaxCbChildren = 48;
constexpr uint32_t kU11CbPlanArenaCap = 2048u;
constexpr uint32_t kU11CbPlanL2Cap    = 4096u;
constexpr uint32_t kU11CbPlanL2Mask   = kU11CbPlanL2Cap - 1u;

struct U11CbTrigPlan {
    const void* trig_ptr     = nullptr;
    const void* children_ptr = nullptr;
    int32_t     child_count  = 0;
    uint32_t    reset_gen    = 0u;
    uint16_t    plan_id      = 0u;
    uint8_t     valid        = 0u;
    uint8_t     a_cnt        = 0u;
    uint8_t     b_cnt        = 0u;
    uint8_t     r_cnt        = 0u;
    uint8_t     pad0[2]{};
    uint8_t     a_idx[kU11MaxCbChildren]{};
    uint8_t     b_idx[kU11MaxCbChildren]{};
    uint8_t     r_idx[kU11MaxCbChildren]{};
};

alignas(64) std::atomic<uint32_t>              g_u11_cb_reset_gen{1u};
U11CbTrigPlan                                  g_u11_cb_plan_arena[kU11CbPlanArenaCap]{};
alignas(64) std::atomic<uint32_t>              g_u11_cb_plan_arena_next{0u};
alignas(64) std::atomic<const U11CbTrigPlan*>  g_u11_cb_plan_l2[kU11CbPlanL2Cap]{};

// Lock-free 2-bit-state atomic table for B_only conjuncts (65536 heap-allocated slots = 512 KB):
// [63..40] ep24 | [39..28] plan_id12 | [27..4] country_b_id24 | [3..2] reserved | [1..0] state (1=F, 2=T)
constexpr uint32_t kU11CbBCacheSlots = 65536u;
constexpr uint32_t kU11CbBCacheMask  = kU11CbBCacheSlots - 1u;
std::unique_ptr<std::atomic<uint64_t>[]> g_u11_cb_b_cache;

// TLS A_only conjunct memo for Loop 1 (0x0BC3B80): avoids re-evaluating A_only across a country's existing CB entries
struct U11CbACacheEntry {
    uint64_t epoch        = 0u;
    uint32_t country_a_id = 0u;
    uint16_t plan_id      = 0u;
    uint8_t  res          = 0u;
    uint8_t  pad          = 0u;
};
struct U11CbATlsCache {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    U11CbACacheEntry* slots = nullptr;
    ~U11CbATlsCache() noexcept { delete[] slots; slots = nullptr; }
    __forceinline U11CbACacheEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) U11CbACacheEntry[kSlots]();
        return slots;
    }
};
thread_local U11CbATlsCache t_u11_cb_a_cache;

void InitU11CbClassifier(uintptr_t host_base) noexcept {
    g_u11_host_base = host_base;
    if (!host_base) return;
    if (g_pdata_idx.Empty() || g_pdata_idx.module_base != host_base) {
        g_pdata_idx.Init(host_base);
    }

    const auto& s = stellaris_sigs::g_sigs;
    g_u11_trig_eval_profiled   = s.rva_trigger_eval_profiled   ? (host_base + s.rva_trigger_eval_profiled)   : 0u;
    g_u11_scope_change_eval    = s.rva_scope_change_eval_fn    ? (host_base + s.rva_scope_change_eval_fn)    : 0u;
    g_u11_has_flag_eval        = s.rva_has_flag_base_eval      ? (host_base + s.rva_has_flag_base_eval)      : 0u;
    g_u11_has_valid_civic_eval = s.rva_has_valid_civic_trig_fn ? (host_base + s.rva_has_valid_civic_trig_fn) : 0u;
    g_u11_is_country_type_eval = s.rva_is_country_type_trig_fn ? (host_base + s.rva_is_country_type_trig_fn) : 0u;
    g_u11_has_modifier_eval    = s.rva_has_modifier_trig_fn    ? (host_base + s.rva_has_modifier_trig_fn)    : 0u;
    g_u11_has_trait_a_eval     = s.rva_has_trait_a_trig_fn     ? (host_base + s.rva_has_trait_a_trig_fn)     : 0u;
    g_u11_has_trait_b_eval     = s.rva_has_trait_b_trig_fn     ? (host_base + s.rva_has_trait_b_trig_fn)     : 0u;
    g_u11_if_trig_eval         = s.rva_if_trig_fn              ? (host_base + s.rva_if_trig_fn)              : 0u;
    g_u11_any_rel_country_eval = s.rva_any_rel_country_trig_fn ? (host_base + s.rva_any_rel_country_trig_fn) : 0u;
    g_u11_any_country_eval     = s.rva_any_country_trig_fn     ? (host_base + s.rva_any_country_trig_fn)     : 0u;

    g_u11_bad_callee_cnt = 0u;
    auto add_bad = [](uint32_t rva) noexcept {
        if (rva != 0u && g_u11_bad_callee_cnt < kU11BadCalleeMax) {
            g_u11_bad_callee_rvas[g_u11_bad_callee_cnt++] = rva;
        }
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
    add_bad(s.rva_resolve_dyn_flag_fn);
    add_bad(s.rva_exists_trig_eval_fn);
}

__forceinline bool IsU11BadCalleeRva(uint32_t rva) noexcept {
    for (size_t i = 0u; i < g_u11_bad_callee_cnt; ++i) {
        if (g_u11_bad_callee_rvas[i] == rva) return true;
    }
    return false;
}

bool ScanU11LeafPureRec(uint32_t fn_rva, int depth) noexcept {
    if (IsU11BadCalleeRva(fn_rva)) return false;
    if (!g_pdata_idx.IsInText(fn_rva)) return false;
    uint32_t b = 0u, e = 0u;
    if (!g_pdata_idx.LookupRange(fn_rva, b, e)) return false;
    if ((e - b) > 2048u) return false;

    const uint8_t* base = reinterpret_cast<const uint8_t*>(g_u11_host_base);
    if (depth == 0) {
        for (uint32_t p = b; p + 3u <= e; ++p) {
            const uint8_t op0 = base[p];
            if (op0 == 0xFFu && (base[p + 1u] >= 0x50u && base[p + 1u] <= 0x57u) && base[p + 2u] == 0x10u) {
                return false;
            }
            if ((op0 == 0x48u || op0 == 0x4Cu) && base[p + 1u] == 0x8Bu && p + 4u <= e) {
                const uint8_t modrm = base[p + 2u];
                const uint8_t disp  = base[p + 3u];
                if ((modrm & 0xC7u) == 0x42u && (disp == 0x30u || disp == 0x38u || disp == 0x40u || disp == 0x48u)) {
                    return false;
                }
            }
        }
    }

    for (uint32_t p = b; p + 5u <= e; ++p) {
        if (base[p] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, base + p + 1u, 4u);
            const int64_t tgt64 = static_cast<int64_t>(p) + 5 + static_cast<int64_t>(rel);
            if (tgt64 >= static_cast<int64_t>(g_pdata_idx.text_start_rva) &&
                tgt64 < static_cast<int64_t>(g_pdata_idx.text_end_rva)) {
                const uint32_t tgt = static_cast<uint32_t>(tgt64);
                if (IsU11BadCalleeRva(tgt)) return false;
                if (depth < 2 && tgt != b) {
                    if (!ScanU11LeafPureRec(tgt, depth + 1)) return false;
                }
            }
        }
    }
    return true;
}

bool IsU11LeafV3ScopeLocalPure(uintptr_t v3_addr) noexcept {
    if (v3_addr <= g_u11_host_base) return false;
    if (v3_addr == g_u11_has_valid_civic_eval ||
        v3_addr == g_u11_is_country_type_eval ||
        v3_addr == g_u11_has_modifier_eval ||
        v3_addr == g_u11_has_trait_a_eval ||
        v3_addr == g_u11_has_trait_b_eval) {
        return true;
    }
    const uint32_t idx = static_cast<uint32_t>((v3_addr * 11400714819323198485ull) >> 52u) & 4095u;
    U11LeafPuritySlot& slot = g_u11_leaf_purity_cache[idx];
    const uint32_t s1 = slot.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uintptr_t ka = slot.v3_addr;
        const uint8_t   ip = slot.is_pure;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_acquire) == s1 && ka == v3_addr) {
            return ip != 0u;
        }
    }

    const uint32_t rva = static_cast<uint32_t>(v3_addr - g_u11_host_base);
    const bool pure = ScanU11LeafPureRec(rva, 0);

    uint32_t cur = slot.seq.load(std::memory_order_relaxed);
    if ((cur & 1u) == 0u &&
        slot.seq.compare_exchange_strong(cur, cur + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        slot.v3_addr = v3_addr;
        slot.is_pure = pure ? 1u : 0u;
        std::atomic_thread_fence(std::memory_order_release);
        slot.seq.store(cur + 2u, std::memory_order_release);
    }
    return pure;
}

bool IsU11SubtreeScopeLocalPure(const uint8_t* trig, int depth) noexcept {
    if (!trig || depth > 8) return false;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0ull) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (v2 != g_u11_trig_eval_profiled) return false;

    if (kind == 1u || kind == 2u || kind == 3u) {
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsU11SubtreeScopeLocalPure(ch[i], depth + 1)) return false;
        }
        return true;
    }
    if (g_u11_if_trig_eval && v3 == g_u11_if_trig_eval) {
        // CIfTrigger: limit embedded at +0xC0, then children at +0x80/+0x8C, optional else ptr at +0x180
        if (!IsU11SubtreeScopeLocalPure(trig + 0xC0u, depth + 1)) return false;
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsU11SubtreeScopeLocalPure(ch[i], depth + 1)) return false;
        }
        const uint8_t* else_trig = *reinterpret_cast<const uint8_t* const*>(trig + 0x180u);
        if (else_trig && !IsU11SubtreeScopeLocalPure(else_trig, depth + 1)) return false;
        return true;
    }
    if ((g_u11_any_rel_country_eval && v3 == g_u11_any_rel_country_eval) ||
        (g_u11_any_country_eval && v3 == g_u11_any_country_eval)) {
        // Pure any_relation / any_country: iterates countries pushing child scope; pure iff all children are scope-local pure
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return false;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsU11SubtreeScopeLocalPure(ch[i], depth + 1)) return false;
        }
        return true;
    }
    if (kind == 4u) {
        if (depth >= 8 || trig[0xE8u] != 1u) return false;
        const uint8_t* inner = *reinterpret_cast<const uint8_t* const*>(trig + 0xD0u);
        if (!inner) return false;
        const uint32_t h = static_cast<uint32_t>(
            (reinterpret_cast<uintptr_t>(trig) * 11400714819323198485ull) >> 53u) & (kU11ScriptedPureSlots - 1u);
        U11ScriptedPureSlot& slot = g_u11_scripted_pure_memo[h];
        const void* cached = slot.trig.load(std::memory_order_acquire);
        if (cached == trig) {
            const uint8_t r = slot.res.load(std::memory_order_acquire);
            if (r != 0u) return (r == 2u);
        }
        const bool pure = IsU11SubtreeScopeLocalPure(inner, depth + 1);
        const void* expected = nullptr;
        if (cached == nullptr &&
            slot.trig.compare_exchange_strong(expected, trig, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            slot.res.store(pure ? 2u : 1u, std::memory_order_release);
        }
        return pure;
    }
    if (g_u11_has_flag_eval && v3 == g_u11_has_flag_eval) {
        return (*reinterpret_cast<const uint64_t*>(trig + 0x248u) == 0ull);
    }
    return IsU11LeafV3ScopeLocalPure(v3);
}

// 2-bit dependency mask: 0 = global/const, 1 = A_only, 2 = B_only, 3 = R_pair/unknown
constexpr uint8_t kU11DepNone = 0u;
constexpr uint8_t kU11DepA    = 1u;
constexpr uint8_t kU11DepB    = 2u;
constexpr uint8_t kU11DepPair = 3u;

uint8_t ClassifyU11Subtree(const uint8_t* trig, uint8_t cur_scope, bool scope_pushed, int depth) noexcept {
    if (!trig || depth > 8) return kU11DepPair;
    if (trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(trig + 0x30u) != 0ull) return kU11DepPair;

    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);

    // Safe local CScopeChangeTrigger (`from = { ... }` as B_only, `root/this/prev = { ... }` as A_only)
    if (v2 == g_u11_scope_change_eval) {
        if (scope_pushed) return kU11DepPair;
        const uint8_t* link = *reinterpret_cast<const uint8_t* const*>(trig + 0xC8u);
        if (!link || *reinterpret_cast<const void* const*>(link + 0x188u) != nullptr) return kU11DepPair;
        const uint32_t tok = *reinterpret_cast<const uint32_t*>(link + 0x68u);
        uint8_t target_scope = kU11DepPair;
        const uint32_t tok_from  = stellaris_worker2322::GetScopeTokenFrom();
        const uint32_t tok_this  = stellaris_worker2322::GetScopeTokenThis();
        const uint32_t tok_root  = stellaris_worker2322::GetScopeTokenRoot();
        const uint32_t tok_owner = stellaris_worker2322::GetScopeTokenOwner();
        if (tok == 0xFFFFFFFFu) {
            return kU11DepPair;
        } else if (tok == tok_from) {
            target_scope = kU11DepB;
        } else if (tok == tok_this || tok == tok_root || tok == tok_owner) {
            target_scope = kU11DepA;
        } else {
            return kU11DepPair;
        }
        const uint8_t* const* ich = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t icnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (icnt < 0 || icnt > kU11MaxCbChildren) return kU11DepPair;
        uint8_t dep = target_scope;
        for (int32_t j = 0; j < icnt; ++j) {
            dep |= ClassifyU11Subtree(ich[j], target_scope, true, depth + 1);
            if (dep == kU11DepPair) return kU11DepPair;
        }
        return dep;
    }

    if (v2 != g_u11_trig_eval_profiled) return kU11DepPair;

    // Boolean combinators (AND / OR / NOT): do not push a new scope, so `NOT = { from = { ... } }` => B_only
    if (kind == 1u || kind == 2u || kind == 3u) {
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return kU11DepPair;
        uint8_t dep = kU11DepNone;
        for (int32_t i = 0; i < cnt; ++i) {
            dep |= ClassifyU11Subtree(ch[i], cur_scope, scope_pushed, depth + 1);
            if (dep == kU11DepPair) return kU11DepPair;
        }
        return dep;
    }

    // CIfTrigger: union of limit (+0xC0), then children (+0x80/+0x8C), and optional else (+0x180)
    if (g_u11_if_trig_eval && v3 == g_u11_if_trig_eval) {
        uint8_t dep = ClassifyU11Subtree(trig + 0xC0u, cur_scope, scope_pushed, depth + 1);
        if (dep == kU11DepPair) return kU11DepPair;
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return kU11DepPair;
        for (int32_t i = 0; i < cnt; ++i) {
            dep |= ClassifyU11Subtree(ch[i], cur_scope, scope_pushed, depth + 1);
            if (dep == kU11DepPair) return kU11DepPair;
        }
        const uint8_t* else_trig = *reinterpret_cast<const uint8_t* const*>(trig + 0x180u);
        if (else_trig) {
            dep |= ClassifyU11Subtree(else_trig, cur_scope, scope_pushed, depth + 1);
        }
        return dep;
    }

    // Pure any_relation (depends only on cur_scope) & any_country (global/independent of A and B)
    if (g_u11_any_rel_country_eval && v3 == g_u11_any_rel_country_eval) {
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return kU11DepPair;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsU11SubtreeScopeLocalPure(ch[i], depth + 1)) return kU11DepPair;
        }
        return cur_scope;
    }
    if (g_u11_any_country_eval && v3 == g_u11_any_country_eval) {
        const uint8_t* const* ch = *reinterpret_cast<const uint8_t* const* const*>(trig + 0x80u);
        const int32_t cnt = *reinterpret_cast<const int32_t*>(trig + 0x8Cu);
        if (cnt < 0 || cnt > kU11MaxCbChildren) return kU11DepPair;
        for (int32_t i = 0; i < cnt; ++i) {
            if (!IsU11SubtreeScopeLocalPure(ch[i], depth + 1)) return kU11DepPair;
        }
        return kU11DepNone;
    }

    // Scripted trigger wrapper (does not push scope)
    if (kind == 4u) {
        if (depth >= 8 || trig[0xE8u] != 1u) return kU11DepPair;
        const uint8_t* inner = *reinterpret_cast<const uint8_t* const*>(trig + 0xD0u);
        if (!inner) return kU11DepPair;
        if (IsU11SubtreeScopeLocalPure(trig, depth)) return cur_scope;
        return ClassifyU11Subtree(inner, cur_scope, scope_pushed, depth + 1);
    }

    // Pure leaf triggers
    if (g_u11_has_flag_eval && v3 == g_u11_has_flag_eval) {
        return (*reinterpret_cast<const uint64_t*>(trig + 0x248u) == 0ull) ? cur_scope : kU11DepPair;
    }
    return IsU11LeafV3ScopeLocalPure(v3) ? cur_scope : kU11DepPair;
}

const U11CbTrigPlan* GetOrBuildU11CbPlan(const uint8_t* root_trig) noexcept {
    if (!root_trig || !g_u11_trig_eval_profiled || !g_u11_scope_change_eval) return nullptr;
    const uint32_t cur_gen = g_u11_cb_reset_gen.load(std::memory_order_acquire);
    const void*    cur_ch  = *reinterpret_cast<const void* const*>(root_trig + 0x80u);
    const int32_t  cur_cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (cur_cnt <= 0 || cur_cnt > kU11MaxCbChildren) return nullptr;

    const uint64_t kh      = reinterpret_cast<uintptr_t>(root_trig) * 11400714819323198485ull;
    const uint32_t l2_base = static_cast<uint32_t>(kh >> 52u) & kU11CbPlanL2Mask;
    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        const U11CbTrigPlan* p = g_u11_cb_plan_l2[(l2_base + probe) & kU11CbPlanL2Mask].load(std::memory_order_acquire);
        if (!p) break;
        if (p->trig_ptr == root_trig && p->reset_gen == cur_gen &&
            p->children_ptr == cur_ch && p->child_count == cur_cnt) {
            return p;
        }
    }

    // Verify top-level CAndTrigger layout before classifying
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(root_trig);
    uintptr_t v2 = 0u, v3 = 0u;
    const uint8_t kind = stellaris_sim::InspectTriggerVtable(vt, v2, v3);
    if (kind != 1u || v2 != g_u11_trig_eval_profiled) return nullptr;
    if (root_trig[0x08u] != 0u || *reinterpret_cast<const uint64_t*>(root_trig + 0x30u) != 0ull) return nullptr;

    if (g_u11_cb_plan_arena_next.load(std::memory_order_relaxed) >= kU11CbPlanArenaCap) return nullptr;

    U11CbTrigPlan plan{};
    plan.trig_ptr     = root_trig;
    plan.children_ptr = cur_ch;
    plan.child_count  = cur_cnt;
    plan.reset_gen    = cur_gen;
    plan.valid        = 1u;

    const auto* children = reinterpret_cast<const uint8_t* const*>(cur_ch);
    for (int32_t ci = 0; ci < cur_cnt; ++ci) {
        const uint8_t* c = children[ci];
        if (!c) {
            plan.r_idx[plan.r_cnt++] = static_cast<uint8_t>(ci);
            continue;
        }
        const uint8_t dep = ClassifyU11Subtree(c, kU11DepA, false, 0);
        if (dep == kU11DepNone || dep == kU11DepA) {
            plan.a_idx[plan.a_cnt++] = static_cast<uint8_t>(ci);
        } else if (dep == kU11DepB) {
            plan.b_idx[plan.b_cnt++] = static_cast<uint8_t>(ci);
        } else {
            plan.r_idx[plan.r_cnt++] = static_cast<uint8_t>(ci);
        }
    }

    const uint32_t aidx = g_u11_cb_plan_arena_next.fetch_add(1u, std::memory_order_relaxed);
    if (aidx >= kU11CbPlanArenaCap) return nullptr;
    plan.plan_id = static_cast<uint16_t>(aidx);
    g_u11_cb_plan_arena[aidx] = plan;
    const U11CbTrigPlan* pub = &g_u11_cb_plan_arena[aidx];

    for (uint32_t probe = 0u; probe < 8u; ++probe) {
        std::atomic<const U11CbTrigPlan*>& cell = g_u11_cb_plan_l2[(l2_base + probe) & kU11CbPlanL2Mask];
        const U11CbTrigPlan* expected = nullptr;
        if (cell.compare_exchange_strong(expected, pub, std::memory_order_release, std::memory_order_acquire)) {
            return pub;
        }
        if (expected && expected->trig_ptr == root_trig && expected->reset_gen == cur_gen &&
            expected->children_ptr == cur_ch && expected->child_count == cur_cnt) {
            return expected;
        }
    }
    return pub;
}

__forceinline bool EvalU11ChildSlice(const uint8_t* root_trig,
                                     const uint8_t* idx_list,
                                     uint8_t idx_cnt,
                                     void* scope) noexcept {
    void* const* ch  = *reinterpret_cast<void* const* const*>(root_trig + 0x80u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(root_trig + 0x8Cu);
    if (!ch || cnt <= 0) return true;
    for (uint8_t k = 0u; k < idx_cnt; ++k) {
        const int32_t ci = static_cast<int32_t>(idx_list[k]);
        if (ci >= cnt) return false;
        if (stellaris_sim::FastEvalChildDirect(ch[ci], scope) == 0u) return false;
    }
    return true;
}

__forceinline bool EvalU11CbAConjCached(const uint8_t* root_trig,
                                        const U11CbTrigPlan* plan,
                                        uint32_t country_a_id,
                                        bool in_parfor,
                                        uint64_t ep,
                                        void* event_scope) noexcept {
    if (plan->a_cnt == 0u) return true;
    if (!in_parfor) {
        return EvalU11ChildSlice(root_trig, plan->a_idx, plan->a_cnt, event_scope);
    }
    if (U11CbACacheEntry* tbl = t_u11_cb_a_cache.Ensure()) {
        const uint64_t key = (static_cast<uint64_t>(country_a_id) << 16u) | static_cast<uint64_t>(plan->plan_id);
        U11CbACacheEntry& e = tbl[static_cast<uint32_t>(MixHash64(key)) & U11CbATlsCache::kMask];
        if (e.epoch == ep && e.country_a_id == country_a_id && e.plan_id == plan->plan_id) {
            return e.res != 0u;
        }
        const bool res = EvalU11ChildSlice(root_trig, plan->a_idx, plan->a_cnt, event_scope);
        e.epoch        = ep;
        e.country_a_id = country_a_id;
        e.plan_id      = plan->plan_id;
        e.res          = res ? 1u : 0u;
        return res;
    }
    return EvalU11ChildSlice(root_trig, plan->a_idx, plan->a_cnt, event_scope);
}

__forceinline bool EvalU11CbBConjCached(const uint8_t* root_trig,
                                        const U11CbTrigPlan* plan,
                                        int32_t cb_idx,
                                        uint32_t country_b_id,
                                        uint32_t phase,
                                        bool in_parfor,
                                        uint32_t ep24,
                                        void* event_scope) noexcept {
    (void)cb_idx;
    (void)phase;
    if (plan->b_cnt == 0u) return true;
    if (!in_parfor || !g_u11_cb_b_cache || plan->plan_id >= 4096u) {
        return EvalU11ChildSlice(root_trig, plan->b_idx, plan->b_cnt, event_scope);
    }
    const uint64_t tag =
        (static_cast<uint64_t>(ep24) << 40u) |
        (static_cast<uint64_t>(static_cast<uint32_t>(plan->plan_id) & 0xFFFu) << 28u) |
        (static_cast<uint64_t>(country_b_id & 0xFFFFFFu) << 4u);
    const uint32_t slot_idx = static_cast<uint32_t>(MixHash64(tag)) & kU11CbBCacheMask;
    const uint64_t cur = g_u11_cb_b_cache[slot_idx].load(std::memory_order_relaxed);
    if ((cur & ~3ull) == tag && (cur & 3ull) != 0ull) {
        return (cur & 3ull) == 2ull;
    }
    const bool res = EvalU11ChildSlice(root_trig, plan->b_idx, plan->b_cnt, event_scope);
    g_u11_cb_b_cache[slot_idx].store(tag | (res ? 2ull : 1ull), std::memory_order_relaxed);
    return res;
}

void __fastcall RunCbMgrLoop2Fast(uint8_t* rbp_frame) noexcept {
    if (!rbp_frame) return;

    const uint8_t* cb_db = *reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x40u);
    if (!cb_db) return;
    const int32_t cb_cnt = *reinterpret_cast<const int32_t*>(cb_db + 0x64u);
    if (cb_cnt <= 0) return;

    // O(1) country_A bit-27 gate (skips entire CB_count * country_count nested loop!)
    const uint8_t* country_a = *reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x38u);
    if (!country_a) return;
    const uint8_t* ctype_a = *reinterpret_cast<const uint8_t* const*>(country_a + 0x2EE8u + g_country_hi_delta);
    if (!ctype_a || (((*reinterpret_cast<const uint32_t*>(ctype_a + 0x80u)) >> 27u) & 1u) == 0u) {
        thread_local uint32_t t_u11_cb_acc = 0u;
        BumpStatCold4096(g_stat_u11, t_u11_cb_acc);
        return;
    }

    // Pre-filter valid target countries (valid_B) ONCE outside the outer CB loop
    std::vector<const uint8_t*> local_valid_b;
    const bool use_tls_vec = !t_u11_cb_in_use;
    if (use_tls_vec) {
        t_u11_cb_in_use = true;
        t_u11_cb_valid_b.clear();
    }
    std::vector<const uint8_t*>& valid_b = use_tls_vec ? t_u11_cb_valid_b : local_valid_b;

    const bool has_single_b  = (*reinterpret_cast<const uint8_t*>(rbp_frame + 0x00u) != 0u);
    const bool has_single_cb = (*reinterpret_cast<const uint8_t*>(rbp_frame + 0x01u) != 0u);

    const int32_t   a_rel_cnt = *reinterpret_cast<const int32_t*>(country_a + 0x2C6Cu + g_country_hi_delta);
    const uint32_t* a_rel_arr = (a_rel_cnt > 0) ? *reinterpret_cast<const uint32_t* const*>(country_a + 0x2C60u + g_country_hi_delta) : nullptr;
    const uint8_t*  null_c    = *reinterpret_cast<const uint8_t* const*>(g_u11_null_country_slot);

    auto test_and_push_b = [&](const uint8_t* country_b) noexcept {
        if (!country_b || country_b == null_c || country_b == country_a) return;
        // Concrete country IsValid check (fast vtable check with fallback)
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(country_b + 0x18u);
        if (!g_u11_icf_ret_true_va || *reinterpret_cast<const uintptr_t*>(vt + 8u) != g_u11_icf_ret_true_va) {
            if (!VCallIsValidAt(country_b + 0x18u)) return;
        }
        // Inline fast-path of 0x07A46C0 (CCountry::GetRelationFlags) bit 3
        const uint32_t b_idx = *reinterpret_cast<const uint32_t*>(country_b + 0x20u) & 0xFFFFFFu;
        uint32_t rel_flags = 0u;
        if (static_cast<int32_t>(b_idx) < a_rel_cnt && a_rel_arr) {
            rel_flags = a_rel_arr[b_idx];
        } else {
            uint32_t tmp_rf = 0u;
            rel_flags = *g_u11_fn_get_rel_flags(country_a, &tmp_rf, country_b);
        }
        if (((rel_flags >> 3u) & 1u) == 0u) return;

        const uint8_t* ctype_b = *reinterpret_cast<const uint8_t* const*>(country_b + 0x2EE8u + g_country_hi_delta);
        if (!ctype_b || (((*reinterpret_cast<const uint32_t*>(ctype_b + 0x80u)) >> 27u) & 1u) == 0u) return;

        valid_b.push_back(country_b);
    };

    if (has_single_b) {
        test_and_push_b(*reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x3B8u));
    } else {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(g_u11_gamestate_slot);
        if (gs) {
            const int32_t   c_cnt = *reinterpret_cast<const int32_t*>(gs + 0x35Cu);
            const uint32_t* c_arr = *reinterpret_cast<const uint32_t* const*>(gs + 0x350u);
            const uint8_t*  cpool = *reinterpret_cast<const uint8_t* const*>(g_u11_country_pool_slot);
            for (int32_t ci = 0; ci < c_cnt; ++ci) {
                const uint8_t* cb_obj = ResolvePoolHitOnly(cpool, c_arr[ci], 0x20u);
                if (cb_obj) test_and_push_b(cb_obj);
            }
        }
    }

    if (valid_b.empty()) {
        if (use_tls_vec) t_u11_cb_in_use = false;
        thread_local uint32_t t_u11_cb_acc = 0u;
        BumpStatCold4096(g_stat_u11, t_u11_cb_acc);
        return;
    }

    // Prepare O(1) dedup set over existing (cb_type, country_b) pairs in [rbp+0x18] (count [rbp+0x24])
    const int32_t  dedup_cnt = *reinterpret_cast<const int32_t*>(rbp_frame + 0x24u);
    const uint8_t* dedup_arr = (dedup_cnt > 0) ? *reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x18u) : nullptr;
    const bool use_hash_dedup = use_tls_vec && (dedup_cnt > 8) && (dedup_cnt < 512) &&
                                (dedup_arr != nullptr) && t_u11_cb_dedup_set.Reset();
    if (use_hash_dedup) {
        for (int32_t d = 0; d < dedup_cnt; ++d) {
            const uint8_t* p0 = *reinterpret_cast<const uint8_t* const*>(dedup_arr + static_cast<size_t>(d) * 16u);
            const uint8_t* p1 = *reinterpret_cast<const uint8_t* const*>(dedup_arr + static_cast<size_t>(d) * 16u + 8u);
            t_u11_cb_dedup_set.Insert(p0, p1);
        }
    }

    auto is_deduped = [&](const uint8_t* cb_type, const uint8_t* cb_country) noexcept -> bool {
        if (dedup_cnt <= 0 || !dedup_arr) return false;
        if (use_hash_dedup) return t_u11_cb_dedup_set.Contains(cb_type, cb_country);
        for (int32_t d = 0; d < dedup_cnt; ++d) {
            const uint8_t* p0 = *reinterpret_cast<const uint8_t* const*>(dedup_arr + static_cast<size_t>(d) * 16u);
            const uint8_t* p1 = *reinterpret_cast<const uint8_t* const*>(dedup_arr + static_cast<size_t>(d) * 16u + 8u);
            if (p0 == cb_type && p1 == cb_country) return true;
        }
        return false;
    };

    const uint8_t* const* cb_arr   = *reinterpret_cast<const uint8_t* const* const*>(cb_db + 0x58u);
    const uint8_t* single_cb       = *reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x3C0u);
    const uint8_t* cb_mgr          = *reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x3B0u);
    uint8_t*       out_arr         = *reinterpret_cast<uint8_t**>(rbp_frame + 0x3C8u) + 0x18u;
    uint8_t*       event_scope     = rbp_frame + 0x70u;

    // Pre-check O(1) hashset of existing active CBs in cb_mgr (+0x70 arr stride 0x20, +0x7C cnt)
    // Verified 0x0076DEF0: entry+0x08 = cb_type_ptr, entry+0x14 = target_country_id
    struct ActiveCbKey {
        const uint8_t* cb_type   = nullptr;
        uint32_t       target_id = 0u;
        __forceinline bool operator==(const ActiveCbKey& o) const noexcept {
            return cb_type == o.cb_type && target_id == o.target_id;
        }
    };
    struct ActiveCbKeyHash {
        __forceinline uint32_t operator()(const ActiveCbKey& k) const noexcept {
            return static_cast<uint32_t>(
                ((reinterpret_cast<uintptr_t>(k.cb_type) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
                (static_cast<uint64_t>(k.target_id) * 0xBF58476D1CE4E5B9ULL));
        }
    };
    struct ActiveCbHashSet {
        std::unique_ptr<algo_core::GenHashSet<ActiveCbKey, 512u, ActiveCbKeyHash>> set;
        bool Reset() noexcept {
            if (!set) {
                set.reset(new (std::nothrow) algo_core::GenHashSet<ActiveCbKey, 512u, ActiveCbKeyHash>());
                if (!set) return false;
            }
            set->Clear();
            return true;
        }
        __forceinline void Insert(const uint8_t* cb_type, uint32_t target_id) noexcept {
            set->Insert(ActiveCbKey{ cb_type, target_id });
        }
        __forceinline bool Contains(const uint8_t* cb_type, uint32_t target_id) const noexcept {
            return set->Contains(ActiveCbKey{ cb_type, target_id });
        }
    };
    thread_local ActiveCbHashSet t_u11_active_cb_set;

    const int32_t  active_cnt = cb_mgr ? *reinterpret_cast<const int32_t*>(cb_mgr + 0x7Cu) : 0;
    const uint8_t* active_arr = (active_cnt > 0 && cb_mgr)
        ? *reinterpret_cast<const uint8_t* const*>(cb_mgr + 0x70u)
        : nullptr;
    bool active_set_ready = false;
    if (active_cnt == 0) {
        active_set_ready = true;
    } else if (use_tls_vec && active_arr && active_cnt > 0 && active_cnt <= 256 && t_u11_active_cb_set.Reset()) {
        for (int32_t k = 0; k < active_cnt; ++k) {
            const uint8_t* e = active_arr + static_cast<size_t>(k) * 0x20u;
            t_u11_active_cb_set.Insert(*reinterpret_cast<const uint8_t* const*>(e + 0x08u),
                                       *reinterpret_cast<const uint32_t*>(e + 0x14u));
        }
        active_set_ready = true;
    }

    const bool     prof_off  = stellaris_sim::IsScriptProfilerOffExport();
    const bool     in_parfor = prof_off && stellaris_deep::IsInReadOnlyParForContext();
    uint32_t       ep24      = 1u;
    if (in_parfor) {
        const uint64_t ep = GetHostileCacheEpoch();
        ep24 = static_cast<uint32_t>((ep ^ (ep >> 24u) ^ (ep >> 44u)) & 0xFFFFFFu);
        if (ep24 == 0u) ep24 = 1u;
    }

    for (int32_t i = 0; i < cb_cnt; ++i) {
        const uint8_t* cb_type = cb_arr[i];
        if (has_single_cb && cb_type != single_cb) continue;

        // O(1) disabled CB gate OUTSIDE valid_b (exact match with 0x08AB83E)
        if (!cb_type || cb_type[0x71u] != 0u) continue;

        const int32_t        pot_cnt  = *reinterpret_cast<const int32_t*>(cb_type + 0x10Cu);
        const int32_t        val_cnt  = *reinterpret_cast<const int32_t*>(cb_type + 0x1E4u);
        const U11CbTrigPlan* pot_plan = nullptr;
        const U11CbTrigPlan* val_plan = nullptr;

        if (prof_off) {
            if (pot_cnt > 0) {
                pot_plan = GetOrBuildU11CbPlan(cb_type + 0x80u);
                if (pot_plan && pot_plan->a_cnt > 0u &&
                    !EvalU11ChildSlice(cb_type + 0x80u, pot_plan->a_idx, pot_plan->a_cnt, event_scope)) {
                    continue;
                }
            }
            if (val_cnt > 0) {
                val_plan = GetOrBuildU11CbPlan(cb_type + 0x158u);
                if (val_plan && val_plan->a_cnt > 0u &&
                    !EvalU11ChildSlice(cb_type + 0x158u, val_plan->a_idx, val_plan->a_cnt, event_scope)) {
                    continue;
                }
            }
        }

        *reinterpret_cast<const uint8_t**>(rbp_frame + 0x48u) = cb_type;
        for (const uint8_t* cb_country : valid_b) {
            if (is_deduped(cb_type, cb_country)) continue;

            const uint32_t b_id = *reinterpret_cast<const uint32_t*>(cb_country + 0x20u);
            // Pre-check AlreadyHasCb in O(1) BEFORE evaluating expensive residual triggers!
            if (active_set_ready) {
                if (active_cnt > 0 && t_u11_active_cb_set.Contains(cb_type, b_id)) continue;
            } else if (active_cnt > 0 && g_u11_fn_cb_already_has(cb_mgr, cb_type, cb_country) != 0u) {
                continue;
            }
            *reinterpret_cast<const uint8_t**>(rbp_frame + 0x60u) = cb_country;
            *reinterpret_cast<uint64_t*>(rbp_frame + 0x1E8u)      = 4ull;
            *reinterpret_cast<uint32_t*>(rbp_frame + 0x1F0u)      = b_id;
            *reinterpret_cast<uint64_t*>(rbp_frame + 0x1F4u)      = 0ull;
            *reinterpret_cast<uint64_t*>(rbp_frame + 0x1FCu)      = 0ull;

            if (prof_off) {
                if (pot_cnt > 0) {
                    if (pot_plan) {
                        if (pot_plan->b_cnt > 0u &&
                            !EvalU11CbBConjCached(cb_type + 0x80u, pot_plan, i, b_id, 0u, in_parfor, ep24, event_scope)) {
                            continue;
                        }
                        if (pot_plan->r_cnt > 0u &&
                            !EvalU11ChildSlice(cb_type + 0x80u, pot_plan->r_idx, pot_plan->r_cnt, event_scope)) {
                            continue;
                        }
                    } else if (g_u11_fn_cb_potential(cb_type, event_scope) == 0u) {
                        continue;
                    }
                }
                if (val_cnt > 0) {
                    if (val_plan) {
                        if (val_plan->b_cnt > 0u &&
                            !EvalU11CbBConjCached(cb_type + 0x158u, val_plan, i, b_id, 1u, in_parfor, ep24, event_scope)) {
                            continue;
                        }
                        if (val_plan->r_cnt > 0u &&
                            !EvalU11ChildSlice(cb_type + 0x158u, val_plan->r_idx, val_plan->r_cnt, event_scope)) {
                            continue;
                        }
                    } else if (g_u11_fn_cb_isvalid(cb_type, event_scope) == 0u) {
                        continue;
                    }
                }
            } else {
                if (g_u11_fn_cb_potential(cb_type, event_scope) == 0u) continue;
                if (g_u11_fn_cb_isvalid(cb_type, event_scope) == 0u) continue;
            }

            // AlreadyHasCb already verified pre-trigger above!
            const int32_t ins_idx = *reinterpret_cast<const int32_t*>(out_arr + 0x14u);
            g_u11_fn_cb_add_new(out_arr,
                                ins_idx,
                                reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x48u),
                                reinterpret_cast<const uint8_t* const*>(rbp_frame + 0x60u));
        }
    }

    if (use_tls_vec) t_u11_cb_in_use = false;
    thread_local uint32_t t_u11_cb_acc = 0u;
    BumpStatCold4096(g_stat_u11, t_u11_cb_acc);
}

// Loop-1 CB Entry Validation (0x00BC3B80) + CCountry::HasClaimOn (0x0076E130)
using FnU11CbEntryIsValid  = uint8_t(__fastcall*)(const uint8_t* cb_entry,
                                                  void* event_scope,
                                                  uint8_t* from_slot_rbp,
                                                  uint8_t flag_r9b);
using FnU11CbShouldDestroy = uint8_t(__fastcall*)(const uint8_t* cb_type, void* event_scope);
using FnU11CountryHasClaim = uint8_t(__fastcall*)(const uint8_t* claim_mgr, const uint8_t* target_country);

FnU11CbEntryIsValid  g_orig_cb_entry_isvalid    = nullptr;
FnU11CbShouldDestroy g_u11_fn_cb_should_destroy = nullptr;
FnU11CountryHasClaim g_orig_country_has_claim   = nullptr;
uintptr_t            g_u11_galobj_pool_slot     = 0u;
uintptr_t            g_u11_null_galobj_slot     = 0u;

__forceinline bool IsU11CountryValidFast(const uint8_t* c, const uint8_t* null_c) noexcept {
    if (!c || c == null_c) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(c + 0x18u);
    if (g_u11_icf_ret_true_va && *reinterpret_cast<const uintptr_t*>(vt + 8u) == g_u11_icf_ret_true_va) {
        return true;
    }
    return VCallIsValidAt(c + 0x18u);
}

__forceinline bool EvalU11CbTrigFactored(const uint8_t* root_trig,
                                         uint32_t ca_id,
                                         uint32_t cb_id,
                                         bool in_parfor,
                                         uint64_t ep,
                                         uint32_t ep24,
                                         void* event_scope,
                                         const U11CbTrigPlan* plan) noexcept {
    if (plan->a_cnt > 0u &&
        !EvalU11CbAConjCached(root_trig, plan, ca_id, in_parfor, ep, event_scope)) {
        return false;
    }
    if (plan->b_cnt > 0u &&
        !EvalU11CbBConjCached(root_trig, plan, 0, cb_id, 0u, in_parfor, ep24, event_scope)) {
        return false;
    }
    if (plan->r_cnt > 0u &&
        !EvalU11ChildSlice(root_trig, plan->r_idx, plan->r_cnt, event_scope)) {
        return false;
    }
    return true;
}

uint8_t __fastcall DetourCbEntryIsValid(const uint8_t* cb_entry,
                                        void* event_scope,
                                        uint8_t* from_slot_rbp,
                                        uint8_t flag_r9b) noexcept {
    if (!cb_entry || !event_scope || !from_slot_rbp ||
        !g_u11_country_pool_slot || !g_u11_null_country_slot ||
        !g_u11_fn_get_rel_flags || !g_u11_fn_cb_potential ||
        !g_u11_fn_cb_isvalid || !g_u11_fn_cb_should_destroy) {
        return g_orig_cb_entry_isvalid(cb_entry, event_scope, from_slot_rbp, flag_r9b);
    }

    const uint8_t* cpool  = *reinterpret_cast<const uint8_t* const*>(g_u11_country_pool_slot);
    const uint8_t* null_c = *reinterpret_cast<const uint8_t* const*>(g_u11_null_country_slot);
    const uint32_t ca_h   = *reinterpret_cast<const uint32_t*>(cb_entry + 0x10u);
    const uint32_t cb_h   = *reinterpret_cast<const uint32_t*>(cb_entry + 0x14u);

    const uint8_t* ca = ResolvePoolHitOnly(cpool, ca_h, 0x20u);
    if (!ca) ca = null_c;
    const uint8_t* cb = ResolvePoolHitOnly(cpool, cb_h, 0x20u);
    if (!cb) cb = null_c;

    if (!IsU11CountryValidFast(ca, null_c) || !IsU11CountryValidFast(cb, null_c) || ca == cb) {
        return 1u;
    }

    const int32_t   a_rel_cnt = *reinterpret_cast<const int32_t*>(ca + 0x2C6Cu + g_country_hi_delta);
    const uint32_t* a_rel_arr = (a_rel_cnt > 0) ? *reinterpret_cast<const uint32_t* const*>(ca + 0x2C60u + g_country_hi_delta) : nullptr;
    const uint32_t  b_idx     = *reinterpret_cast<const uint32_t*>(cb + 0x20u) & 0xFFFFFFu;
    uint32_t rel_flags = 0u;
    if (static_cast<int32_t>(b_idx) < a_rel_cnt && a_rel_arr) {
        rel_flags = a_rel_arr[b_idx];
    } else {
        uint32_t tmp_rf = 0u;
        rel_flags = *g_u11_fn_get_rel_flags(ca, &tmp_rf, cb);
    }
    if (((rel_flags >> 3u) & 1u) == 0u) return 1u;

    const uint8_t* ctype_a = *reinterpret_cast<const uint8_t* const*>(ca + 0x2EE8u + g_country_hi_delta);
    if (!ctype_a || (((*reinterpret_cast<const uint32_t*>(ctype_a + 0x80u)) >> 27u) & 1u) == 0u) return 1u;
    const uint8_t* ctype_b = *reinterpret_cast<const uint8_t* const*>(cb + 0x2EE8u + g_country_hi_delta);
    if (!ctype_b || (((*reinterpret_cast<const uint32_t*>(ctype_b + 0x80u)) >> 27u) & 1u) == 0u) return 1u;

    const uint8_t* cb_type = *reinterpret_cast<const uint8_t* const*>(cb_entry + 0x08u);
    if (!cb_type) return 1u;
    {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(cb_type);
        if (!g_u11_icf_ret_true_va || *reinterpret_cast<const uintptr_t*>(vt + 8u) != g_u11_icf_ret_true_va) {
            if (!VCallIsValidAt(cb_type)) return 1u;
        }
    }

    const uint32_t ca_id = *reinterpret_cast<const uint32_t*>(ca + 0x20u);
    const uint32_t cb_id = *reinterpret_cast<const uint32_t*>(cb + 0x20u);
    auto set_from = [&](uint32_t id) noexcept {
        *reinterpret_cast<uint64_t*>(from_slot_rbp + 0x08u) = 4ull;
        *reinterpret_cast<uint32_t*>(from_slot_rbp + 0x10u) = id;
        *reinterpret_cast<uint64_t*>(from_slot_rbp + 0x14u) = 0ull;
        *reinterpret_cast<uint64_t*>(from_slot_rbp + 0x1Cu) = 0ull;
    };
    set_from(cb_id);

    const bool prof_off  = stellaris_sim::IsScriptProfilerOffExport();
    const bool in_parfor = prof_off && stellaris_deep::IsInReadOnlyParForContext();
    uint64_t   ep        = 0u;
    uint32_t   ep24      = 1u;
    if (in_parfor) {
        ep   = GetHostileCacheEpoch();
        ep24 = static_cast<uint32_t>((ep ^ (ep >> 24u) ^ (ep >> 44u)) & 0xFFFFFFu);
        if (ep24 == 0u) ep24 = 1u;
    }

    if (prof_off) {
        if (cb_type[0x71u] != 0u) return 1u;
        const int32_t pot_cnt = *reinterpret_cast<const int32_t*>(cb_type + 0x10Cu);
        if (pot_cnt > 0) {
            if (const U11CbTrigPlan* pot_plan = GetOrBuildU11CbPlan(cb_type + 0x80u)) {
                if (!EvalU11CbTrigFactored(cb_type + 0x80u, ca_id, cb_id, in_parfor, ep, ep24, event_scope, pot_plan)) {
                    thread_local uint32_t t_cb1_acc = 0u;
                    BumpStatCold4096(g_stat_u11, t_cb1_acc);
                    return 1u;
                }
            } else if (g_u11_fn_cb_potential(cb_type, static_cast<uint8_t*>(event_scope)) == 0u) {
                return 1u;
            }
        }
    } else {
        if (g_u11_fn_cb_potential(cb_type, static_cast<uint8_t*>(event_scope)) == 0u) return 1u;
    }

    const int32_t timer = *reinterpret_cast<const int32_t*>(cb_entry + 0x18u);
    if (timer < 0) {
        set_from(cb_id);
        if (prof_off) {
            const int32_t val_cnt = *reinterpret_cast<const int32_t*>(cb_type + 0x1E4u);
            if (val_cnt <= 0) return 0u;
            if (const U11CbTrigPlan* val_plan = GetOrBuildU11CbPlan(cb_type + 0x158u)) {
                const bool ok = EvalU11CbTrigFactored(cb_type + 0x158u, ca_id, cb_id, in_parfor, ep, ep24, event_scope, val_plan);
                thread_local uint32_t t_cb1_acc = 0u;
                BumpStatCold4096(g_stat_u11, t_cb1_acc);
                return ok ? 0u : 1u;
            }
        }
        return (g_u11_fn_cb_isvalid(cb_type, static_cast<uint8_t*>(event_scope)) == 0u) ? 1u : 0u;
    }
    if (timer == 0) return 1u;
    if (flag_r9b != 0u && timer == 1) return 1u;

    set_from(cb_id);
    if (prof_off) {
        const int32_t dest_cnt = *reinterpret_cast<const int32_t*>(cb_type + 0x2BCu);
        if (dest_cnt == 0) return 0u;
        if (const U11CbTrigPlan* dest_plan = GetOrBuildU11CbPlan(cb_type + 0x230u)) {
            const bool keep = EvalU11CbTrigFactored(cb_type + 0x230u, ca_id, cb_id, in_parfor, ep, ep24, event_scope, dest_plan);
            thread_local uint32_t t_cb1_acc = 0u;
            BumpStatCold4096(g_stat_u11, t_cb1_acc);
            return keep ? 0u : 1u;
        }
    }
    return g_u11_fn_cb_should_destroy(cb_type, event_scope);
}

struct U11ClaimSummaryEntry {
    uint64_t epoch        = 0u;
    uint32_t target_b_id  = 0u;
    uint8_t  any_claim    = 0u;
    uint8_t  has_overflow = 0u;
    uint8_t  pad[2]{};
    uint64_t bits[16]{}; // 1024-bit claimant bitset for country_idx < 1024
};

struct U11ClaimTlsCache {
    static constexpr uint32_t kSlots = 512u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    U11ClaimSummaryEntry* slots = nullptr;
    ~U11ClaimTlsCache() noexcept { delete[] slots; slots = nullptr; }
    __forceinline U11ClaimSummaryEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) U11ClaimSummaryEntry[kSlots]();
        return slots;
    }
};
thread_local U11ClaimTlsCache t_u11_claim_cache;

uint8_t __fastcall DetourCountryHasClaimOn(const uint8_t* claim_mgr, const uint8_t* target_country) noexcept {
    if (!claim_mgr || !target_country ||
        !g_u11_galobj_pool_slot || !g_u11_null_galobj_slot ||
        !g_u11_country_pool_slot || !g_u11_null_country_slot) {
        return g_orig_country_has_claim(claim_mgr, target_country);
    }

    const int32_t sys_cnt = *reinterpret_cast<const int32_t*>(target_country + 0x333Cu + g_country_hi_delta);
    if (sys_cnt <= 0) return 0u;
    const uint32_t* sys_arr = *reinterpret_cast<const uint32_t* const*>(target_country + 0x3330u + g_country_hi_delta);
    if (!sys_arr) return 0u;

    const uint8_t* claimant = *reinterpret_cast<const uint8_t* const*>(claim_mgr + 0x10u);
    const uint8_t* cpool    = *reinterpret_cast<const uint8_t* const*>(g_u11_country_pool_slot);
    const uint8_t* null_c   = *reinterpret_cast<const uint8_t* const*>(g_u11_null_country_slot);

    // 0x0773CE0 requires claimant->IsValid() == true; invalid/null claimant can never have a valid claim
    if (!IsU11CountryValidFast(claimant, null_c)) return 0u;

    const uint32_t claimant_id = *reinterpret_cast<const uint32_t*>(claimant + 0x20u);
    if (ResolvePoolHitOnly(cpool, claimant_id, 0x20u) != claimant) {
        return g_orig_country_has_claim(claim_mgr, target_country);
    }

    const uint8_t* gpool  = *reinterpret_cast<const uint8_t* const*>(g_u11_galobj_pool_slot);
    const uint8_t* null_g = *reinterpret_cast<const uint8_t* const*>(g_u11_null_galobj_slot);

    if (stellaris_deep::IsInReadOnlyParForContext()) {
        if (U11ClaimSummaryEntry* tbl = t_u11_claim_cache.Ensure()) {
            const uint64_t ep    = GetHostileCacheEpoch();
            const uint32_t tb_id = *reinterpret_cast<const uint32_t*>(target_country + 0x20u);
            U11ClaimSummaryEntry& e = tbl[static_cast<uint32_t>(MixHash64(tb_id)) & U11ClaimTlsCache::kMask];
            if (e.epoch != ep || e.target_b_id != tb_id) {
                e.epoch        = ep;
                e.target_b_id  = tb_id;
                e.any_claim    = 0u;
                e.has_overflow = 0u;
                std::memset(e.bits, 0, sizeof(e.bits));

                for (int32_t s = 0; s < sys_cnt; ++s) {
                    const uint8_t* sys = ResolvePoolHitOnly(gpool, sys_arr[s], 0x08u);
                    if (!sys) sys = null_g;
                    if (!sys) continue;
                    const int32_t c_cnt = *reinterpret_cast<const int32_t*>(sys + 0x624u);
                    if (c_cnt <= 0) continue;
                    const uint8_t* c_arr = *reinterpret_cast<const uint8_t* const*>(sys + 0x618u);
                    if (!c_arr) continue;

                    for (int32_t k = 0; k < c_cnt; ++k) {
                        const uint8_t* ent = c_arr + static_cast<size_t>(k) * 24u;
                        const uint32_t ch  = *reinterpret_cast<const uint32_t*>(ent + 0x08u);
                        const uint8_t* cobj = ResolvePoolHitOnly(cpool, ch, 0x20u);
                        if (!cobj) continue; // resolves to g_NullCountry (invalid)
                        // Preserve exact first-match semantics of 0x0962780 on duplicate claimant entries
                        bool dup_earlier = false;
                        for (int32_t j = 0; j < k; ++j) {
                            if (*reinterpret_cast<const uint32_t*>(c_arr + static_cast<size_t>(j) * 24u + 0x08u) == ch) {
                                dup_earlier = true;
                                break;
                            }
                        }
                        if (dup_earlier) continue;
                        if (*reinterpret_cast<const int32_t*>(ent + 0x10u) <= 0) continue;
                        if (!IsU11CountryValidFast(cobj, null_c)) continue;

                        e.any_claim = 1u;
                        const uint32_t cidx = ch & 0xFFFFFFu;
                        if (cidx < 1024u) {
                            e.bits[cidx >> 6u] |= (1ull << (cidx & 63u));
                        } else {
                            e.has_overflow = 1u;
                        }
                    }
                }
            }
            thread_local uint32_t t_clm_acc = 0u;
            BumpStatCold4096(g_stat_u11, t_clm_acc);
            if (!e.any_claim) return 0u;
            const uint32_t cidx = claimant_id & 0xFFFFFFu;
            if (cidx < 1024u) {
                return ((e.bits[cidx >> 6u] >> (cidx & 63u)) & 1ull) ? 1u : 0u;
            }
            if (!e.has_overflow) return 0u;
        }
    }

    // Fast inlined scan (zero stack CClaim construction, zero per-claim IsValid() vcalls)
    for (int32_t s = 0; s < sys_cnt; ++s) {
        const uint8_t* sys = ResolvePoolHitOnly(gpool, sys_arr[s], 0x08u);
        if (!sys) sys = null_g;
        if (!sys) continue;
        const int32_t c_cnt = *reinterpret_cast<const int32_t*>(sys + 0x624u);
        if (c_cnt <= 0) continue;
        const uint8_t* c_arr = *reinterpret_cast<const uint8_t* const*>(sys + 0x618u);
        if (!c_arr) continue;
        for (int32_t k = 0; k < c_cnt; ++k) {
            const uint8_t* ent = c_arr + static_cast<size_t>(k) * 24u;
            if (*reinterpret_cast<const uint32_t*>(ent + 0x08u) == claimant_id) {
                if (*reinterpret_cast<const int32_t*>(ent + 0x10u) > 0) return 1u;
                break; // 0x0962780 breaks on first matching claimant entry
            }
        }
    }
    return 0u;
}

__forceinline const uint8_t* ResolveSpeciesParentFast(const uint8_t* sp) noexcept {
    const uint8_t* pool = g_u11_sp_pool_slot ? *reinterpret_cast<const uint8_t* const*>(g_u11_sp_pool_slot) : nullptr;
    const uint8_t* parent = ResolvePoolHitOnly(pool, *reinterpret_cast<const uint32_t*>(sp + 0x38u), 0x10u);
    return parent ? parent : sp;
}

const uint8_t* __fastcall DetourSpeciesParentOrSelf(const uint8_t* sp) noexcept {
    if (!sp || !g_u11_sp_pool_slot) {
        return g_orig_species_parent_or_self(sp);
    }
    thread_local uint32_t t_u11_sp_acc = 0u;
    BumpStatCold4096(g_stat_u11, t_u11_sp_acc);
    return ResolveSpeciesParentFast(sp);
}

__forceinline bool IsSpeciesValidFast(const uint8_t* sp) noexcept {
    if (!sp) return false;
    const uint8_t* null_sp = g_u11_null_sp_slot ? *reinterpret_cast<const uint8_t* const*>(g_u11_null_sp_slot) : nullptr;
    if (null_sp && sp == null_sp) return false;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(sp + 8u);
    if (g_u11_icf_ret_true_va && *reinterpret_cast<const uintptr_t*>(vt + 8u) == g_u11_icf_ret_true_va) {
        return true;
    }
    return VCallIsValidAt(sp + 8u);
}

void* __fastcall DetourGetSpeciesRights(uint8_t* mgr, const uint8_t* sp, uint8_t* out_found) noexcept {
    if (!mgr || !sp || !out_found ||
        !g_u11_null_rights_mgr_slot || !g_u11_fn_owner_sp1 || !g_u11_fn_owner_sp2 ||
        !g_u11_fn_rights_find || !g_u11_fn_rights_default) {
        return g_orig_get_species_rights(mgr, sp, out_found);
    }

    if (!IsSpeciesValidFast(sp)) {
        *out_found = 1u;
        return mgr + 0x1B0u;
    }

    // Iterative parent walk (replaces up to 6 redundant IsValid() vcalls + double GetParentSpeciesOrSelf + recursion)
    for (int depth = 0; depth < 64; ++depth) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(sp + 0x53Cu);
        if ((flags & 1u) == 0u) {
            // Exact vanilla parity: does NOT write *out_found on this branch!
            return *reinterpret_cast<uint8_t**>(g_u11_null_rights_mgr_slot) + 0x1B0u;
        }
        if ((flags & 8u) == 0u) break;
        const uint8_t* parent = ResolveSpeciesParentFast(sp);
        if (parent == sp || !IsSpeciesValidFast(parent)) break;
        sp = parent;
    }

    const uint8_t* owner = *reinterpret_cast<const uint8_t* const*>(mgr + 0x10u);
    if (sp == g_u11_fn_owner_sp1(owner)) {
        *out_found = 1u;
        return mgr + 0x20u;
    }
    if (sp == g_u11_fn_owner_sp2(owner)) {
        *out_found = 1u;
        return mgr + 0xE8u;
    }
    if (void* found = g_u11_fn_rights_find(mgr, sp)) {
        *out_found = 1u;
        return found;
    }
    *out_found = 0u;
    thread_local uint32_t t_u11_sr_acc = 0u;
    BumpStatCold4096(g_stat_u11, t_u11_sr_acc);
    return g_u11_fn_rights_default(mgr, sp);
}

// Concrete-pool IsValid() devirtualizer: whitelists only single-class pools where live
// vtable == B0 01 C3, null returns false, and no branch targets [i+9 .. test al, al).
struct DevirtPoolSpec {
    uintptr_t null_slot;
    uint8_t   gen_off;
    uint8_t   iface_off;
    uint8_t   vtbl_off;
};

__forceinline bool IsVolatileGpr(uint8_t reg) noexcept {
    // Win64 volatile GPRs: rax(0), rcx(1), rdx(2), r8(8), r9(9), r10(10), r11(11)
    return (reg == 0u || reg == 1u || reg == 2u || (reg >= 8u && reg <= 11u));
}

// Decodes `call qword ptr [vtbl_reg + vtbl_off]` (3B or 4B): returns length (3 or 4) if exact match, else 0.
size_t MatchCallVtblSlot(const uint8_t* p, size_t rem, uint8_t vtbl_reg, uint8_t vtbl_off) noexcept {
    if (vtbl_reg == 4u || vtbl_reg == 12u) return 0u; // rsp/r12 require SIB
    if (vtbl_reg < 8u) {
        if (rem < 3u) return 0u;
        if (p[0] == 0xFFu && p[1] == static_cast<uint8_t>(0x50u | vtbl_reg) && p[2] == vtbl_off) {
            return 3u;
        }
        return 0u;
    }
    if (rem < 4u) return 0u;
    if (p[0] == 0x41u && p[1] == 0xFFu && p[2] == static_cast<uint8_t>(0x50u | (vtbl_reg & 7u)) && p[3] == vtbl_off) {
        return 4u;
    }
    return 0u;
}

// Decodes `lea rcx, [obj_reg + iface_off]` (4B, or 5B SIB for r12) or `add rcx, iface_off` (4B when obj_reg==1).
size_t MatchLeaOrAddRcx(const uint8_t* p, size_t rem, uint8_t obj_reg, uint8_t iface_off) noexcept {
    if (obj_reg == 4u) return 0u;
    if (obj_reg == 12u) {
        if (rem >= 5u && p[0] == 0x49u && p[1] == 0x8Du && p[2] == 0x4Cu && p[3] == 0x24u && p[4] == iface_off) {
            return 5u;
        }
        return 0u;
    }
    if (rem < 4u) return 0u;
    if (obj_reg == 1u && p[0] == 0x48u && p[1] == 0x83u && p[2] == 0xC1u && p[3] == iface_off) {
        return 4u;
    }
    const uint8_t want_rex = (obj_reg >= 8u) ? 0x49u : 0x48u;
    const uint8_t want_mrm = static_cast<uint8_t>(0x48u | (obj_reg & 7u)); // mod=01, reg=1(rcx), rm=obj_reg&7
    if (p[0] == want_rex && p[1] == 0x8Du && p[2] == want_mrm && p[3] == iface_off) {
        return 4u;
    }
    return 0u;
}

// Decodes `mov rcx, obj_reg` (3B).
size_t MatchMovRcxReg(const uint8_t* p, size_t rem, uint8_t obj_reg) noexcept {
    if (rem < 3u) return 0u;
    // 48/49 8B C8..CF (mov rcx, rm) OR 48/4C 89 <reg=obj, rm=1>
    const uint8_t rex_8b = (obj_reg >= 8u) ? 0x49u : 0x48u;
    if (p[0] == rex_8b && p[1] == 0x8Bu && p[2] == static_cast<uint8_t>(0xC8u | (obj_reg & 7u))) {
        return 3u;
    }
    const uint8_t rex_89 = (obj_reg >= 8u) ? 0x4Cu : 0x48u;
    if (p[0] == rex_89 && p[1] == 0x89u && p[2] == static_cast<uint8_t>(0xC1u | ((obj_reg & 7u) << 3u))) {
        return 3u;
    }
    return 0u;
}

// Decodes `mov vtbl_reg, [base_reg + disp8]` (or `[base_reg]` when disp8 == 0), including r12 SIB (`49/4D 8B ... 24`).
// Requires vtbl_reg to be a volatile non-rcx GPR (`{rax, rdx, r8, r9, r10, r11}`).
size_t MatchLoadVtbl(const uint8_t* p, size_t rem, uint8_t base_reg, uint8_t disp8, uint8_t& out_vtbl) noexcept {
    if (rem < 3u || base_reg == 4u) return 0u;
    const uint8_t rex = p[0];
    if ((rex & 0xFAu) != 0x48u || p[1] != 0x8Bu) return 0u; // REX.W=1, X=0, R/B allowed
    const uint8_t rex_r = (rex & 0x04u) ? 8u : 0u;
    const uint8_t rex_b = (rex & 0x01u) ? 8u : 0u;
    const uint8_t mrm   = p[2];
    const uint8_t mod   = mrm >> 6u;
    const uint8_t dst   = static_cast<uint8_t>(((mrm >> 3u) & 7u) | rex_r);
    const uint8_t rm    = static_cast<uint8_t>((mrm & 7u) | rex_b);
    if (rm != base_reg || dst == 1u || !IsVolatileGpr(dst)) return 0u;
    if (base_reg == 12u) {
        if (rem < 4u || p[3] != 0x24u) return 0u;
        if (disp8 == 0u) {
            if (mod == 0u) {
                out_vtbl = dst;
                return 4u; // e.g. 49 8B 04 24 = mov rax, [r12]
            }
            if (mod == 1u && rem >= 5u && p[4] == 0u) {
                out_vtbl = dst;
                return 5u;
            }
            return 0u;
        }
        if (mod == 1u && rem >= 5u && p[4] == disp8) {
            out_vtbl = dst;
            return 5u;
        }
        return 0u;
    }
    if (disp8 == 0u) {
        if (mod == 0u && (base_reg & 7u) != 5u) {
            out_vtbl = dst;
            return 3u;
        }
        if (mod == 1u && rem >= 4u && p[3] == 0u) {
            out_vtbl = dst;
            return 4u;
        }
        return 0u;
    }
    if (mod == 1u && rem >= 4u && p[3] == disp8) {
        out_vtbl = dst;
        return 4u;
    }
    return 0u;
}

// Matches strict zero-side-effect volatile-only IsValid() tail right after `mov obj_reg, [rip+null_slot]`
size_t MatchStrictIsValidTail(const uint8_t* tail,
                              size_t rem,
                              uint8_t obj_reg,
                              uint8_t iface_off,
                              uint8_t vtbl_off) noexcept {
    if (rem < 8u) return 0u;
    uint8_t vtbl = 0u;

    if (iface_off != 0u) {
        // Shape A1/A3: lea/add rcx, [obj_reg + iface_off]; mov vtbl, [rcx]; call [vtbl + vtbl_off]; test al, al
        if (const size_t l1 = MatchLeaOrAddRcx(tail, rem, obj_reg, iface_off)) {
            if (const size_t l2 = MatchLoadVtbl(tail + l1, rem - l1, 1u, 0u, vtbl)) {
                if (const size_t l3 = MatchCallVtblSlot(tail + l1 + l2, rem - l1 - l2, vtbl, vtbl_off)) {
                    const size_t tot = l1 + l2 + l3;
                    if (tot >= 6u && tot + 2u <= rem && tail[tot] == 0x84u && tail[tot + 1u] == 0xC0u) return tot;
                }
            }
        }
        // Shape A2/A4: mov vtbl, [obj_reg + iface_off]; lea/add rcx, [obj_reg + iface_off]; call [vtbl + vtbl_off]; test al, al
        if (const size_t l1 = MatchLoadVtbl(tail, rem, obj_reg, iface_off, vtbl)) {
            if (const size_t l2 = MatchLeaOrAddRcx(tail + l1, rem - l1, obj_reg, iface_off)) {
                if (const size_t l3 = MatchCallVtblSlot(tail + l1 + l2, rem - l1 - l2, vtbl, vtbl_off)) {
                    const size_t tot = l1 + l2 + l3;
                    if (tot >= 6u && tot + 2u <= rem && tail[tot] == 0x84u && tail[tot + 1u] == 0xC0u) return tot;
                }
            }
        }
        return 0u;
    }

    // iface_off == 0:
    // Shape B3 (obj_reg == rcx): mov vtbl, [rcx]; call [vtbl + vtbl_off]; test al, al
    if (obj_reg == 1u) {
        if (const size_t l1 = MatchLoadVtbl(tail, rem, 1u, 0u, vtbl)) {
            if (const size_t l2 = MatchCallVtblSlot(tail + l1, rem - l1, vtbl, vtbl_off)) {
                const size_t tot = l1 + l2;
                if (tot >= 6u && tot + 2u <= rem && tail[tot] == 0x84u && tail[tot + 1u] == 0xC0u) return tot;
            }
        }
    }
    // Shape B1: mov vtbl, [obj_reg]; mov rcx, obj_reg; call [vtbl + vtbl_off]; test al, al
    if (const size_t l1 = MatchLoadVtbl(tail, rem, obj_reg, 0u, vtbl)) {
        if (const size_t l2 = MatchMovRcxReg(tail + l1, rem - l1, obj_reg)) {
            if (const size_t l3 = MatchCallVtblSlot(tail + l1 + l2, rem - l1 - l2, vtbl, vtbl_off)) {
                const size_t tot = l1 + l2 + l3;
                if (tot >= 6u && tot + 2u <= rem && tail[tot] == 0x84u && tail[tot + 1u] == 0xC0u) return tot;
            }
        }
    }
    // Shape B2: mov rcx, obj_reg; mov vtbl, [rcx or obj_reg]; call [vtbl + vtbl_off]; test al, al
    if (const size_t l1 = MatchMovRcxReg(tail, rem, obj_reg)) {
        size_t l2 = MatchLoadVtbl(tail + l1, rem - l1, 1u, 0u, vtbl);
        if (!l2) l2 = MatchLoadVtbl(tail + l1, rem - l1, obj_reg, 0u, vtbl);
        if (l2) {
            if (const size_t l3 = MatchCallVtblSlot(tail + l1 + l2, rem - l1 - l2, vtbl, vtbl_off)) {
                const size_t tot = l1 + l2 + l3;
                if (tot >= 6u && tot + 2u <= rem && tail[tot] == 0x84u && tail[tot + 1u] == 0xC0u) return tot;
            }
        }
    }
    return 0u;
}

// Verifies no other branch inside the enclosing .pdata function targets [merge_addr, merge_addr + tail_len).
bool VerifyNoIncomingBranchToMerge(uintptr_t site_addr, uintptr_t merge_addr, size_t tail_len) noexcept {
    const uintptr_t lookup_va = site_addr ? site_addr : merge_addr;
    DWORD64 img_base = 0u;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(static_cast<DWORD64>(lookup_va), &img_base, nullptr);
    if (!rf || !img_base || rf->EndAddress <= rf->BeginAddress) return false;
    const uintptr_t fn_start = static_cast<uintptr_t>(img_base) + rf->BeginAddress;
    const uintptr_t fn_end   = static_cast<uintptr_t>(img_base) + rf->EndAddress;
    if (lookup_va < fn_start || merge_addr + tail_len > fn_end) return false;

    const size_t fn_len = fn_end - fn_start;
    if (fn_len > 0x20000u) return false; // sanity cap
    const auto* fn_bytes = reinterpret_cast<const uint8_t*>(fn_start);
    const uintptr_t merge_end = merge_addr + tail_len;

    size_t off = 0u;
    while (off < fn_len) {
        const uintptr_t cur_va = fn_start + off;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn_bytes + off, fn_len - off);
        if (ins.len == 0u || off + ins.len > fn_len) {
            ++off;
            continue;
        }
        if (cur_va != site_addr) {
            uintptr_t tgt = 0u;
            bool has_tgt = false;
            if (ins.is_rel8_branch && ins.imm_size == 1u && off + ins.imm_off < fn_len) {
                const int8_t rel8 = static_cast<int8_t>(fn_bytes[off + ins.imm_off]);
                tgt = static_cast<uintptr_t>(static_cast<intptr_t>(cur_va + ins.len) + static_cast<intptr_t>(rel8));
                has_tgt = true;
            } else if (ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) {
                tgt = static_cast<uintptr_t>(static_cast<intptr_t>(cur_va + ins.len) + static_cast<intptr_t>(ins.rel32));
                has_tgt = true;
            }
            if (has_tgt && tgt >= merge_addr && tgt < merge_end) {
                return false;
            }
        }
        off += ins.len;
    }
    return true;
}

bool VerifyNullObjReturnsFalse(uintptr_t null_slot,
                               uint8_t iface_off,
                               uint8_t vtbl_off,
                               uintptr_t icf_va) noexcept {
    if (!null_slot) return false;
    const uint8_t* null_obj = nullptr;
    if (!eng::patch::SafeReadBytes(null_slot, &null_obj, sizeof(null_obj))) return false;
    if (null_obj == nullptr) return true; // Null singleton not yet constructed; static spec verified.
    uintptr_t vtbl = 0u;
    uintptr_t vfn  = 0u;
    uint8_t   fb[3] = {};
    if (!eng::patch::SafeReadBytes(reinterpret_cast<uintptr_t>(null_obj) + iface_off, &vtbl, sizeof(vtbl)) ||
        !vtbl ||
        !eng::patch::SafeReadBytes(vtbl + vtbl_off, &vfn, sizeof(vfn)) ||
        !vfn ||
        vfn == icf_va ||
        !eng::patch::SafeReadBytes(vfn, fb, 3u)) {
        return false;
    }
    return (fb[2] == 0xC3u) &&
           ((fb[0] == 0x32u && fb[1] == 0xC0u) || // xor al, al; ret
            (fb[0] == 0x30u && fb[1] == 0xC0u) || // xor al, al; ret
            (fb[0] == 0x33u && fb[1] == 0xC0u) || // xor eax, eax; ret
            (fb[0] == 0xB0u && fb[1] == 0x00u));  // mov al, 0; ret
}

void InstallGlobalPoolIsValidDevirt(uintptr_t host_base, bool enable_c5_expand) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_icf_ret_true_fn) return;

    const uintptr_t icf_va = host_base + sigs.rva_icf_ret_true_fn;
    uint8_t icf3[3] = {};
    if (!eng::patch::SafeReadBytes(icf_va, icf3, 3u) ||
        icf3[0] != 0xB0u || icf3[1] != 0x01u || icf3[2] != 0xC3u) {
        return;
    }
    g_u11_icf_ret_true_va = icf_va;

    const uintptr_t null_country_slot  = sigs.rva_null_country_ptr     ? (host_base + sigs.rva_null_country_ptr)     : g_n5_null_country_slot;
    const uintptr_t null_species_slot  = g_u11_null_sp_slot            ? g_u11_null_sp_slot                          : g_n15_null_sp_slot;
    const uintptr_t null_galobj_slot   = sigs.rva_invalid_galactic_obj ? (host_base + sigs.rva_invalid_galactic_obj) : 0u;
    const uintptr_t null_planet_slot   = sigs.rva_null_planet_obj_ptr  ? (host_base + sigs.rva_null_planet_obj_ptr)  : 0u;
    const uintptr_t null_fleet_slot    = sigs.rva_null_fleet_ptr       ? (host_base + sigs.rva_null_fleet_ptr)       : 0u;
    const uintptr_t null_ship_slot     = sigs.rva_null_ship_ptr        ? (host_base + sigs.rva_null_ship_ptr)        : g_n5_null_ship_slot;
    const uintptr_t null_sb_obj_slot   = sigs.rva_null_sb_obj_ptr      ? (host_base + sigs.rva_null_sb_obj_ptr)      : 0u;
    const uintptr_t null_popgroup_slot = sigs.rva_null_popgroup_ptr    ? (host_base + sigs.rva_null_popgroup_ptr)    : 0u;
    const uintptr_t null_buildq_slot   = sigs.rva_null_buildq_ptr      ? (host_base + sigs.rva_null_buildq_ptr)      : 0u;
    const uintptr_t null_bypass_slot   = sigs.rva_null_bypass_ptr      ? (host_base + sigs.rva_null_bypass_ptr)      : 0u;

    DevirtPoolSpec specs[12]{};
    uint32_t spec_cnt = 0u;
    auto try_add_spec = [&](uintptr_t slot, uint8_t gen_off, uint8_t iface_off, uint8_t vtbl_off) noexcept {
        if (!slot || spec_cnt >= 12u) return;
        if (!VerifyNullObjReturnsFalse(slot, iface_off, vtbl_off, icf_va)) return;
        specs[spec_cnt++] = DevirtPoolSpec{ slot, gen_off, iface_off, vtbl_off };
    };

    try_add_spec(null_country_slot, 0x20u, 0x18u, 0x08u);
    try_add_spec(null_species_slot, 0x10u, 0x08u, 0x08u);
    try_add_spec(null_galobj_slot,  0x08u, 0x00u, 0x08u);
    if (enable_c5_expand) {
        try_add_spec(null_planet_slot,   0x18u, 0x00u, 0x20u);
        try_add_spec(null_fleet_slot,    0x30u, 0x18u, 0x20u);
        try_add_spec(null_ship_slot,     0x18u, 0x00u, 0x20u);
        try_add_spec(null_sb_obj_slot,   0x08u, 0x00u, 0x08u);
        try_add_spec(null_popgroup_slot, 0x10u, 0x08u, 0x08u);
        try_add_spec(null_buildq_slot,   0x08u, 0x00u, 0x08u);
        try_add_spec(null_bypass_slot,   0x08u, 0x00u, 0x08u);
    }
    if (spec_cnt == 0u) return;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(host_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(host_base + static_cast<size_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const auto* secs = IMAGE_FIRST_SECTION(nt);
    uintptr_t text_base = 0u;
    size_t    text_size = 0u;
    for (WORD s = 0u; s < nt->FileHeader.NumberOfSections; ++s) {
        if (std::memcmp(secs[s].Name, ".text", 5u) == 0) {
            text_base = host_base + secs[s].VirtualAddress;
            text_size = secs[s].Misc.VirtualSize;
            break;
        }
    }
    if (!text_base || text_size < 0x100u) return;

    const auto* code = reinterpret_cast<const uint8_t*>(text_base);
    uint32_t devirt_count = 0u;
    constexpr uint32_t kMaxDevirtSites = 8192u;

    for (size_t i = 5u; i + 28u < text_size && devirt_count < kMaxDevirtSites; ++i) {
        if (code[i] != 0x74u || code[i + 1u] != 0x07u) continue;
        const uint8_t b0 = code[i + 2u];
        if ((b0 != 0x48u && b0 != 0x4Cu) || code[i + 3u] != 0x8Bu || (code[i + 4u] & 0xC7u) != 0x05u) continue;

        int32_t disp32 = 0;
        std::memcpy(&disp32, code + i + 5u, 4u);
        const uintptr_t site_va   = text_base + i;
        const uintptr_t loaded_va = static_cast<uintptr_t>(static_cast<intptr_t>(site_va + 9u) + static_cast<intptr_t>(disp32));

        const uint8_t obj_reg = static_cast<uint8_t>(((code[i + 4u] >> 3u) & 7u) | ((b0 == 0x4Cu) ? 8u : 0u));

        size_t tail_len = 0u;
        for (uint32_t k = 0u; k < spec_cnt; ++k) {
            if (specs[k].null_slot != loaded_va) continue;
            const DevirtPoolSpec& sp = specs[k];

            // Verify exact preceding `cmp dword ptr [obj_reg + gen_off], reg32` ending at `i`
            bool cmp_ok = false;
            if (code[i - 3u] == 0x39u && (code[i - 2u] & 0xC0u) == 0x40u && code[i - 1u] == sp.gen_off) {
                const uint8_t cmp_base = code[i - 2u] & 7u;
                if (cmp_base == obj_reg) cmp_ok = true;
            } else if ((code[i - 4u] == 0x41u || code[i - 4u] == 0x44u || code[i - 4u] == 0x45u) &&
                       code[i - 3u] == 0x39u && (code[i - 2u] & 0xC0u) == 0x40u && code[i - 1u] == sp.gen_off) {
                const uint8_t cmp_base = static_cast<uint8_t>((code[i - 2u] & 7u) | ((code[i - 4u] & 1u) ? 8u : 0u));
                if (cmp_base == obj_reg) cmp_ok = true;
            } else if (obj_reg == 12u &&
                       (code[i - 5u] == 0x41u || code[i - 5u] == 0x45u) &&
                       code[i - 4u] == 0x39u &&
                       (code[i - 3u] & 0xC7u) == 0x44u &&
                       code[i - 2u] == 0x24u &&
                       code[i - 1u] == sp.gen_off) {
                cmp_ok = true;
            }
            if (!cmp_ok) continue;

            const size_t cand = MatchStrictIsValidTail(code + i + 9u, 18u, obj_reg, sp.iface_off, sp.vtbl_off);
            if (cand >= 6u && cand <= 16u) {
                tail_len = cand;
                break;
            }
        }
        if (tail_len < 6u || tail_len > 16u) continue;

        if (!VerifyNoIncomingBranchToMerge(site_va, site_va + 9u, tail_len)) continue;

        // Contiguous patch [i..i+9+tail_len): je +11; mov obj,[null]; xor al,al; jmp +2; mov al,1; NOPs.
        const size_t total_patch = 9u + tail_len;
        uint8_t expected[28]{};
        uint8_t patched[28]{};
        std::memcpy(expected, code + i, total_patch);
        std::memcpy(patched,  code + i, total_patch);
        patched[1]  = 0x0Bu;
        patched[9]  = 0x30u; // xor al, al
        patched[10] = 0xC0u;
        patched[11] = 0xEBu; // jmp short +2
        patched[12] = 0x02u;
        patched[13] = 0xB0u; // mov al, 1
        patched[14] = 0x01u;
        for (size_t z = 15u; z < total_patch; ++z) {
            patched[z] = 0x90u;
        }

        if (eng::patch::InstallCodeBytesPatch("U11.GlobalPoolIsValidDevirt", site_va, expected, patched, total_patch)) {
            ++devirt_count;
            g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
            i += total_patch;
        }
    }

    // Dominated redundant r12->IsValid() vcall inside CCountry::UpdateSystemAccessAndStatusCache
    // At +0x132 (`0x0820262`): `49 8B 04 24 49 8B CC FF 50 08` (dominated by `0x0820219 je` with r12 unchanged).
    if (enable_c5_expand && sigs.rva_sys_access_update) {
        const uintptr_t fn_addr = host_base + sigs.rva_sys_access_update;
        static constexpr uint8_t kSysAccPat[] = {
            0x3Cu, 0x03u,                         // cmp al, 3
            0x0Fu, 0x82u, 0, 0, 0, 0,             // jb rel32
            0x49u, 0x8Bu, 0x04u, 0x24u,           // mov rax, [r12]
            0x49u, 0x8Bu, 0xCCu,                  // mov rcx, r12
            0xFFu, 0x50u, 0x08u,                  // call [rax + 8]
            0x84u, 0xC0u                          // test al, al
        };
        static constexpr uint8_t kSysAccM[] = {
            1,1, 1,1,0,0,0,0, 1,1,1,1, 1,1,1, 1,1,1, 1,1
        };
        const uintptr_t h = FindPatternInSpan(fn_addr + 0x100u, 0x80u, kSysAccPat, kSysAccM, sizeof(kSysAccPat));
        if (h) {
            const uintptr_t patch_va = h + 8u;
            if (VerifyNoIncomingBranchToMerge(0u, patch_va, 10u)) {
                static constexpr uint8_t kExp10[10] = {
                    0x49u, 0x8Bu, 0x04u, 0x24u, 0x49u, 0x8Bu, 0xCCu, 0xFFu, 0x50u, 0x08u
                };
                static constexpr uint8_t kPat10[10] = {
                    0xB0u, 0x01u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u
                };
                if (eng::patch::InstallCodeBytesPatch("C5.SysAccessRedundantIsValid", patch_va, kExp10, kPat10, 10u)) {
                    ++devirt_count;
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }

    g_u11_devirt_sites.store(devirt_count, std::memory_order_relaxed);
}

void InstallU11(uintptr_t host_base, bool enable_c5_expand) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    InitU11CbClassifier(host_base);
    if (!g_u11_cb_b_cache) {
        g_u11_cb_b_cache.reset(new (std::nothrow) std::atomic<uint64_t>[kU11CbBCacheSlots]());
        if (g_u11_cb_b_cache) {
            for (uint32_t i = 0u; i < kU11CbBCacheSlots; ++i) {
                g_u11_cb_b_cache[i].store(0ull, std::memory_order_relaxed);
            }
        }
    }
    if (sigs.rva_icf_ret_true_fn) {
        const uintptr_t va = host_base + sigs.rva_icf_ret_true_fn;
        uint8_t b3[3] = {};
        if (eng::patch::SafeReadBytes(va, b3, 3u) && b3[0] == 0xB0u && b3[1] == 0x01u && b3[2] == 0xC3u) {
            g_u11_icf_ret_true_va = va;
        }
    }

    // CCasusBelliManager::Update Loop-2 Hoist (0x076F423..0x076F625)
    if (sigs.rva_cb_loop_entry_site && sigs.rva_cb_loop_exit_tgt && sigs.rva_cb_dedup_new_tgt &&
        sigs.rva_cb_potential_fn && sigs.rva_cb_isvalid_fn && sigs.rva_country_get_rel_flags_fn &&
        sigs.rva_gamestate_ptr && sigs.rva_country_pool_ptr && sigs.rva_null_country_ptr) {
        const uintptr_t site_addr = host_base + sigs.rva_cb_loop_entry_site - 0x1Du; // 0x076F423
        const uintptr_t exit_addr = host_base + sigs.rva_cb_loop_exit_tgt;           // 0x076F625
        const uintptr_t new_addr  = host_base + sigs.rva_cb_dedup_new_tgt;           // 0x076F56C

        // Verify untouched 17B header at 0x076F423 + verify jle target == exit_addr
        static constexpr uint8_t kLoop2Hdr[] = {
            0x45u, 0x33u, 0xEDu,
            0x44u, 0x89u, 0x6Du, 0x04u,            // mov [rbp+4], r13d
            0x48u, 0x8Bu, 0x55u, 0x40u,            // mov rdx, [rbp+0x40]
            0x44u, 0x39u, 0x6Au, 0x64u,            // cmp [rdx+0x64], r13d
            0x0Fu, 0x8Eu                           // jle rel32
        };
        uint8_t hdr_buf[21]{};
        uintptr_t jle_tgt = 0u;
        if (eng::patch::SafeReadBytes(site_addr, hdr_buf, sizeof(hdr_buf)) &&
            std::memcmp(hdr_buf, kLoop2Hdr, sizeof(kLoop2Hdr)) == 0 &&
            DecodeRel32Target(site_addr + 15u, 6u, 2u, &jle_tgt) &&
            jle_tgt == exit_addr) {
            // Decode AlreadyHasCb (0x076DEF0) and AddNewCb (0x0772F70) from untouched 0x076F56C span
            static constexpr uint8_t kHasPat[]  = { 0x48u, 0x8Bu, 0x8Du, 0xB0u, 0x03u, 0x00u, 0x00u, 0xE8u };
            static constexpr uint8_t kHasMask[] = { 1,1,1,1,1,1,1, 1 };
            static constexpr uint8_t kAddPat[]  = { 0x4Cu, 0x8Du, 0x4Du, 0x60u, 0x4Cu, 0x8Du, 0x45u, 0x48u, 0x8Bu, 0x51u, 0x14u, 0xE8u };
            static constexpr uint8_t kAddMask[] = { 1,1,1,1, 1,1,1,1, 1,1,1, 1 };
            const uintptr_t h_has = FindPatternInSpan(new_addr + 0x40u, 0x30u, kHasPat, kHasMask, sizeof(kHasPat));
            const uintptr_t h_add = FindPatternInSpan(new_addr + 0x60u, 0x30u, kAddPat, kAddMask, sizeof(kAddPat));
            uintptr_t has_va = 0u, add_va = 0u;
            if (h_has && h_add &&
                DecodeCallE8Target(h_has + 7u, &has_va) &&
                DecodeCallE8Target(h_add + 11u, &add_va)) {
                g_u11_gamestate_slot    = host_base + sigs.rva_gamestate_ptr;
                g_u11_country_pool_slot = host_base + sigs.rva_country_pool_ptr;
                g_u11_null_country_slot = host_base + sigs.rva_null_country_ptr;
                g_u11_fn_get_rel_flags  = reinterpret_cast<FnU11GetRelFlags>(host_base + sigs.rva_country_get_rel_flags_fn);
                g_u11_fn_cb_potential   = reinterpret_cast<FnU11CbPotential>(host_base + sigs.rva_cb_potential_fn);
                g_u11_fn_cb_isvalid     = reinterpret_cast<FnU11CbIsValid>(host_base + sigs.rva_cb_isvalid_fn);
                g_u11_fn_cb_already_has = reinterpret_cast<FnU11CbAlreadyHas>(has_va);
                g_u11_fn_cb_add_new     = reinterpret_cast<FnU11CbAddNew>(add_va);

                bool is_near = false;
                uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site_addr, 48u, &is_near));
                if (stub && is_near) {
                    // At 0x076F423, rsp % 16 == 0 (8 pushes + sub rsp, 0x388 + 16B-aligned alloca).
                    uint8_t* p = stub;
                    static constexpr uint8_t kCallHead[] = {
                        0x48u, 0x83u, 0xECu, 0x20u, // sub rsp, 0x20
                        0x48u, 0x89u, 0xE9u,        // mov rcx, rbp
                        0x48u, 0xB8u                // mov rax, imm64
                    };
                    std::memcpy(p, kCallHead, sizeof(kCallHead));
                    p += sizeof(kCallHead);
                    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&RunCbMgrLoop2Fast);
                    std::memcpy(p, &helper_va, 8u);
                    p += 8u;
                    static constexpr uint8_t kCallTail[] = {
                        0xFFu, 0xD0u,               // call rax
                        0x48u, 0x83u, 0xC4u, 0x20u  // add rsp, 0x20
                    };
                    std::memcpy(p, kCallTail, sizeof(kCallTail));
                    p += sizeof(kCallTail);
                    if (EmitRel32Jmp(p, exit_addr) &&
                        eng::patch::InstallRawNear5Jump("U11.CbMgrLoop2Hoist", site_addr, hdr_buf, 7u, stub)) {
                        g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
    }

    // Loop-1 CB Entry IsValid (0x00BC3B80): reuses U11CbTrigPlan + 65536 B-cache + TLS A-cache
    if (sigs.rva_cb_entry_isvalid_fn && sigs.near_cb_entry_isvalid_fn >= 5u &&
        sigs.rva_cb_potential_fn && sigs.rva_cb_isvalid_fn &&
        sigs.rva_country_get_rel_flags_fn && sigs.rva_country_pool_ptr && sigs.rva_null_country_ptr) {
        const uintptr_t fn_addr = host_base + sigs.rva_cb_entry_isvalid_fn;
        // Decode 0x08ABB30 (ShouldDestroy) from tail `48 8B 4E 08 E8 <rel32> EB 02`
        static constexpr uint8_t kDestPat[]  = { 0x48u, 0x8Bu, 0x4Eu, 0x08u, 0xE8u, 0, 0, 0, 0, 0xEBu, 0x02u };
        static constexpr uint8_t kDestMask[] = { 1,1,1,1, 1, 0,0,0,0, 1,1 };
        const uintptr_t h_dest = FindPatternInSpan(fn_addr + 0x200u, 0x50u, kDestPat, kDestMask, sizeof(kDestPat));
        uintptr_t dest_va = 0u;
        if (h_dest && DecodeCallE8Target(h_dest + 4u, &dest_va)) {
            g_u11_country_pool_slot    = host_base + sigs.rva_country_pool_ptr;
            g_u11_null_country_slot    = host_base + sigs.rva_null_country_ptr;
            g_u11_fn_get_rel_flags     = reinterpret_cast<FnU11GetRelFlags>(host_base + sigs.rva_country_get_rel_flags_fn);
            g_u11_fn_cb_potential      = reinterpret_cast<FnU11CbPotential>(host_base + sigs.rva_cb_potential_fn);
            g_u11_fn_cb_isvalid        = reinterpret_cast<FnU11CbIsValid>(host_base + sigs.rva_cb_isvalid_fn);
            g_u11_fn_cb_should_destroy = reinterpret_cast<FnU11CbShouldDestroy>(dest_va);
            HookFn("U11.CbEntryIsValid",
                   host_base,
                   sigs.rva_cb_entry_isvalid_fn,
                   sigs.near_cb_entry_isvalid_fn,
                   reinterpret_cast<void*>(&DetourCbEntryIsValid),
                   reinterpret_cast<void**>(&g_orig_cb_entry_isvalid));
        }
    }

    // CCountry::HasClaimOn (0x0076E130): per-epoch target-B claimant bitset + fast inlined scan
    if (sigs.rva_country_has_claim_fn && sigs.near_country_has_claim_fn >= 5u &&
        sigs.rva_country_pool_ptr && sigs.rva_null_country_ptr) {
        const uintptr_t fn_addr = host_base + sigs.rva_country_has_claim_fn;
        // +0x30: 48 8B 0D <g_GalacticObjPool> 48 85 C9 74 24
        static constexpr uint8_t kGpPat[]  = { 0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x48u, 0x85u, 0xC9u, 0x74u };
        static constexpr uint8_t kGpMask[] = { 1,1,1,0,0,0,0, 1,1,1, 1 };
        // +0x60: 48 8B 0D <g_NullGalacticObj> 4C 8B C6
        static constexpr uint8_t kNgPat[]  = { 0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x4Cu, 0x8Bu, 0xC6u };
        static constexpr uint8_t kNgMask[] = { 1,1,1,0,0,0,0, 1,1,1 };
        const uintptr_t h_gp = FindPatternInSpan(fn_addr + 0x20u, 0x30u, kGpPat, kGpMask, sizeof(kGpPat));
        const uintptr_t h_ng = h_gp ? FindPatternInSpan(h_gp + 0x20u, 0x30u, kNgPat, kNgMask, sizeof(kNgPat)) : 0u;
        if (h_gp && h_ng &&
            DecodeRel32Target(h_gp, 7u, 3u, &g_u11_galobj_pool_slot) &&
            DecodeRel32Target(h_ng, 7u, 3u, &g_u11_null_galobj_slot)) {
            g_u11_country_pool_slot = host_base + sigs.rva_country_pool_ptr;
            g_u11_null_country_slot = host_base + sigs.rva_null_country_ptr;
            HookFn("U11.CountryHasClaimOn",
                   host_base,
                   sigs.rva_country_has_claim_fn,
                   sigs.near_country_has_claim_fn,
                   reinterpret_cast<void*>(&DetourCountryHasClaimOn),
                   reinterpret_cast<void**>(&g_orig_country_has_claim));
        }
    }

    if (sigs.rva_species_parent_or_self_fn && sigs.near_species_parent_or_self_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_species_parent_or_self_fn;
        // +0x06: 48 8B 15 <sp_pool>, +0x3F: 48 8B 0D <null_sp>
        static constexpr uint8_t kSpPat[] = { 0x48u, 0x8Bu, 0x15u, 0, 0, 0, 0, 0x48u, 0x8Bu, 0xD9u };
        static constexpr uint8_t kSpM[]   = { 1,1,1,0,0,0,0, 1,1,1 };
        static constexpr uint8_t kNsPat[] = { 0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x48u, 0x8Bu, 0x41u, 0x08u };
        static constexpr uint8_t kNsM[]   = { 1,1,1,0,0,0,0, 1,1,1,1 };
        const uintptr_t h_sp = FindPatternInSpan(fn_addr, 0x18u, kSpPat, kSpM, sizeof(kSpPat));
        const uintptr_t h_ns = FindPatternInSpan(fn_addr + 0x30u, 0x20u, kNsPat, kNsM, sizeof(kNsPat));
        if (h_sp && h_ns &&
            DecodeRel32Target(h_sp, 7u, 3u, &g_u11_sp_pool_slot) &&
            DecodeRel32Target(h_ns, 7u, 3u, &g_u11_null_sp_slot)) {
            HookFn("U11.SpeciesParentOrSelf",
                   host_base,
                   sigs.rva_species_parent_or_self_fn,
                   sigs.near_species_parent_or_self_fn,
                   reinterpret_cast<void*>(&DetourSpeciesParentOrSelf),
                   reinterpret_cast<void**>(&g_orig_species_parent_or_self));
        }
    }

    if (sigs.rva_get_species_rights_fn && sigs.near_get_species_rights_fn >= 5u && g_u11_sp_pool_slot) {
        const uintptr_t fn_addr = host_base + sigs.rva_get_species_rights_fn;
        // +0x54: 48 8B 05 <null_rights_mgr> 48 05 B0 01 00 00
        static constexpr uint8_t kNrPat[]  = { 0x48u, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x48u, 0x05u, 0xB0u, 0x01u, 0x00u, 0x00u };
        static constexpr uint8_t kNrM[]    = { 1,1,1,0,0,0,0, 1,1,1,1,1,1 };
        // +0xBE: 4C 8B 4B 10 49 8B C9 E8 <owner_sp1>
        static constexpr uint8_t kSp1Pat[] = { 0x4Cu, 0x8Bu, 0x4Bu, 0x10u, 0x49u, 0x8Bu, 0xC9u, 0xE8u };
        static constexpr uint8_t kSp1M[]   = { 1,1,1,1, 1,1,1, 1 };
        // +0xD8: 49 8B C9 E8 <owner_sp2> 48 3B F8
        static constexpr uint8_t kSp2Pat[] = { 0x49u, 0x8Bu, 0xC9u, 0xE8u, 0, 0, 0, 0, 0x48u, 0x3Bu, 0xF8u };
        static constexpr uint8_t kSp2M[]   = { 1,1,1, 1, 0,0,0,0, 1,1,1 };
        // +0xF1: 48 8B D7 48 8B CB E8 <rights_find> 48 85 C0
        static constexpr uint8_t kFndPat[] = { 0x48u, 0x8Bu, 0xD7u, 0x48u, 0x8Bu, 0xCBu, 0xE8u, 0, 0, 0, 0, 0x48u, 0x85u, 0xC0u };
        static constexpr uint8_t kFndM[]   = { 1,1,1, 1,1,1, 1, 0,0,0,0, 1,1,1 };
        // +0x109: C6 06 00 48 8B CB E8 <rights_default>
        static constexpr uint8_t kDefPat[] = { 0xC6u, 0x06u, 0x00u, 0x48u, 0x8Bu, 0xCBu, 0xE8u };
        static constexpr uint8_t kDefM[]   = { 1,1,1, 1,1,1, 1 };

        const uintptr_t h_nr  = FindPatternInSpan(fn_addr + 0x40u, 0x30u, kNrPat, kNrM, sizeof(kNrPat));
        const uintptr_t h_sp1 = FindPatternInSpan(fn_addr + 0xB0u, 0x30u, kSp1Pat, kSp1M, sizeof(kSp1Pat));
        const uintptr_t h_sp2 = h_sp1 ? FindPatternInSpan(h_sp1 + 12u, 0x30u, kSp2Pat, kSp2M, sizeof(kSp2Pat)) : 0u;
        const uintptr_t h_fnd = h_sp2 ? FindPatternInSpan(h_sp2 + 11u, 0x30u, kFndPat, kFndM, sizeof(kFndPat)) : 0u;
        const uintptr_t h_def = h_fnd ? FindPatternInSpan(h_fnd + 14u, 0x20u, kDefPat, kDefM, sizeof(kDefPat)) : 0u;

        uintptr_t sp1_va = 0u, sp2_va = 0u, fnd_va = 0u, def_va = 0u;
        if (h_nr && h_sp1 && h_sp2 && h_fnd && h_def &&
            DecodeRel32Target(h_nr, 7u, 3u, &g_u11_null_rights_mgr_slot) &&
            DecodeCallE8Target(h_sp1 + 7u, &sp1_va) &&
            DecodeCallE8Target(h_sp2 + 3u, &sp2_va) &&
            DecodeCallE8Target(h_fnd + 6u, &fnd_va) &&
            DecodeCallE8Target(h_def + 6u, &def_va)) {
            g_u11_fn_owner_sp1      = reinterpret_cast<FnU11OwnerSpecies>(sp1_va);
            g_u11_fn_owner_sp2      = reinterpret_cast<FnU11OwnerSpecies>(sp2_va);
            g_u11_fn_rights_find    = reinterpret_cast<FnU11RightsLookup>(fnd_va);
            g_u11_fn_rights_default = reinterpret_cast<FnU11RightsLookup>(def_va);
            HookFn("U11.GetSpeciesRights",
                   host_base,
                   sigs.rva_get_species_rights_fn,
                   sigs.near_get_species_rights_fn,
                   reinterpret_cast<void*>(&DetourGetSpeciesRights),
                   reinterpret_cast<void**>(&g_orig_get_species_rights));
        }
    }

    // Global In-Place 6B Concrete-Pool IsValid() Devirtualizer
    InstallGlobalPoolIsValidDevirt(host_base, enable_c5_expand);
}

// CStrategicResource::IsVisibleToCountry (0x009B3A60)
// 256-slot TLS L1 + 2-bank lock-free atomic 2-bit L2 (1024 country slots x 64 res)
using FnResIsVisible = uint8_t(__fastcall*)(const uint8_t* res, uint32_t country_id);
FnResIsVisible g_orig_res_is_visible = nullptr;

struct C2L1Slot {
    uint64_t       epoch      = 0u;
    const uint8_t* res        = nullptr;
    uint32_t       country_id = 0u;
    uint8_t        vis        = 0u;
    uint8_t        pad[3]{};
};

struct C2TlsL1 {
    static constexpr uint32_t kSlots = 512u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    C2L1Slot* slots = nullptr;

    ~C2TlsL1() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline C2L1Slot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) C2L1Slot[kSlots]();
        return slots;
    }
};

struct C2L2Slot {
    static constexpr uint32_t kWordCount = 8u; // 256 resources x 2 bits (supports vanilla + overhaul mods)
    static constexpr uint32_t kMaxResId  = kWordCount * 32u;
    std::atomic<uint64_t> ep_state{0ull}; // 0=empty, odd=claiming/clearing, even=(ep63<<1) ready
    std::atomic<uint32_t> slot_cid{0u};   // exact country_id generation tag
    uint32_t              pad = 0u;
    std::atomic<uint64_t> words[kWordCount]{}; // 256 resources x 2 bits: 00=miss, 10=false, 11=true
};

constexpr uint32_t kC2MaxCountrySlots = 1024u;
C2L2Slot g_c2_l2[2][kC2MaxCountrySlots]{};
thread_local C2TlsL1 t_c2_l1;

__forceinline uint32_t C2CountrySlot(uint32_t country_id) noexcept {
    if (country_id == 0xFFFFFFFFu) return 0u;
    const uint32_t idx = country_id & 0xFFFFFFu;
    return (idx + 1u < kC2MaxCountrySlots) ? (idx + 1u) : kC2MaxCountrySlots;
}

uint8_t __fastcall DetourResIsVisible(const uint8_t* res, uint32_t country_id) noexcept {
    if (res &&
        stellaris_deep::IsInReadOnlyParForContext() &&
        stellaris_sim::IsScriptProfilerOffExport()) {
        const uint64_t ep64      = GetHostileCacheEpoch();
        const uint64_t ep63      = ep64 & 0x7FFFFFFFFFFFFFFFull;
        const uint64_t ready_tag = ep63 << 1u;
        const uint64_t init_tag  = ready_tag | 1ull;

        C2L1Slot* l1 = t_c2_l1.Ensure();
        const uint32_t l1_idx = static_cast<uint32_t>(
            MixHash64(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(res)) ^
                      (static_cast<uint64_t>(country_id) << 17u))) & C2TlsL1::kMask;

        if (l1) {
            const C2L1Slot& e = l1[l1_idx];
            if (e.epoch == ep64 && e.res == res && e.country_id == country_id) {
                thread_local uint32_t t_c2_l1_acc = 0u;
                BumpStatCold4096(g_stat_c2, t_c2_l1_acc);
                return e.vis;
            }
        }

        const uint32_t c_slot = C2CountrySlot(country_id);
        const uint32_t res_id = static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(res + 0x08u));
        const bool l2_ok = (c_slot < kC2MaxCountrySlots) && (res_id < C2L2Slot::kMaxResId) && (ready_tag != 0ull);
        const uint32_t bank = (static_cast<uint32_t>(ep64) ^ static_cast<uint32_t>(ep64 >> 32u)) & 1u;

        if (l2_ok) {
            const C2L2Slot& sl = g_c2_l2[bank][c_slot];
            const uint64_t st1 = sl.ep_state.load(std::memory_order_acquire);
            if (st1 == ready_tag) {
                std::atomic_thread_fence(std::memory_order_acquire);
                const uint32_t cid   = sl.slot_cid.load(std::memory_order_relaxed);
                const uint32_t widx  = res_id >> 5u;
                const uint32_t shift = (res_id & 31u) * 2u;
                const uint64_t word  = sl.words[widx].load(std::memory_order_relaxed);
                std::atomic_thread_fence(std::memory_order_acquire);
                const uint64_t st2   = sl.ep_state.load(std::memory_order_acquire);
                if (st2 == ready_tag && cid == country_id) {
                    const uint32_t code = static_cast<uint32_t>((word >> shift) & 3ull);
                    if ((code & 2u) != 0u) {
                        const uint8_t vis = static_cast<uint8_t>(code & 1u);
                        if (l1) {
                            l1[l1_idx] = C2L1Slot{ ep64, res, country_id, vis, { 0u, 0u, 0u } };
                        }
                        thread_local uint32_t t_c2_l2_acc = 0u;
                        BumpStatCold4096(g_stat_c2, t_c2_l2_acc);
                        return vis;
                    }
                }
            }
        }

        const uint8_t vis = g_orig_res_is_visible(res, country_id);

        if (l2_ok) {
            C2L2Slot& sl = g_c2_l2[bank][c_slot];
            const uint32_t widx  = res_id >> 5u;
            const uint32_t shift = (res_id & 31u) * 2u;
            const uint64_t bits  = static_cast<uint64_t>(2u | (vis & 1u)) << shift;

            uint64_t cur = sl.ep_state.load(std::memory_order_acquire);
            if (cur != ready_tag) {
                if ((cur & 1ull) == 0ull &&
                    sl.ep_state.compare_exchange_strong(cur, init_tag,
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_relaxed)) {
                    for (uint32_t wi = 0u; wi < C2L2Slot::kWordCount; ++wi) {
                        sl.words[wi].store(0ull, std::memory_order_relaxed);
                    }
                    sl.slot_cid.store(country_id, std::memory_order_relaxed);
                    sl.words[widx].store(bits, std::memory_order_relaxed);
                    std::atomic_thread_fence(std::memory_order_release);
                    sl.ep_state.store(ready_tag, std::memory_order_release);
                }
            } else if (sl.slot_cid.load(std::memory_order_acquire) == country_id &&
                       sl.ep_state.load(std::memory_order_acquire) == ready_tag) {
                sl.words[widx].fetch_or(bits, std::memory_order_release);
            }
        }

        if (l1) {
            l1[l1_idx] = C2L1Slot{ ep64, res, country_id, vis, { 0u, 0u, 0u } };
        }
        return vis;
    }

    return g_orig_res_is_visible(res, country_id);
}

void InstallC2(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_res_is_visible_fn || sigs.near_res_is_visible_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_res_is_visible_fn;
    // Verify `movsxd rax, dword ptr [r14 + 8]` (`49 63 46 08`) for res_id at +0x08
    static constexpr uint8_t kResIdPat[]  = { 0x49u, 0x63u, 0x46u, 0x08u };
    static constexpr uint8_t kResIdMask[] = { 1u, 1u, 1u, 1u };
    if (!FindPatternInSpan(fn_addr + 0x80u, 0x80u, kResIdPat, kResIdMask, sizeof(kResIdPat))) {
        return;
    }

    HookFn("C2.ResIsVisibleToCountry",
           host_base,
           sigs.rva_res_is_visible_fn,
           sigs.near_res_is_visible_fn,
           reinterpret_cast<void*>(&DetourResIsVisible),
           reinterpret_cast<void**>(&g_orig_res_is_visible));
}

// CEconResourceTable Reset / AddInPlace / CEconUnitNet CalcNet
// (0x00BD8390, 0x00BDAE90, 0x00BD98C0) — Baseline SSE2 + memset
static_assert(sizeof(EconFlatI64Arr) == 0x10u, "EconFlatI64Arr size mismatch");
static_assert(offsetof(EconFlatI64Arr, count) == 0x0Cu, "EconFlatI64Arr count offset mismatch");
static_assert(sizeof(EconSubEntry) == 0x20u, "EconSubEntry stride mismatch");
static_assert(sizeof(EconResourceTableTest) == 0x38u, "EconResourceTableTest size mismatch");
static_assert(offsetof(EconResourceTableTest, subs_data) == 0x28u, "EconResourceTableTest subs_data offset mismatch");
static_assert(offsetof(EconResourceTableTest, subs_cnt) == 0x34u, "EconResourceTableTest subs_cnt offset mismatch");
static_assert(sizeof(EconUnitNetTest) == 0xA8u, "EconUnitNetTest size mismatch");
static_assert(offsetof(EconUnitNetTest, upkeep) == 0x38u, "EconUnitNetTest upkeep offset mismatch");
static_assert(offsetof(EconUnitNetTest, balance) == 0x70u, "EconUnitNetTest balance offset mismatch");

using FnEconTblReset = void(__fastcall*)(uint8_t* self, uint64_t a2, uint64_t a3, uint64_t a4);
using FnEconTblAdd   = void(__fastcall*)(uint8_t* dst, const uint8_t* src);
using FnEconUnitNet  = void(__fastcall*)(uint8_t* unit);

FnEconTblReset g_orig_econ_tbl_reset = nullptr;
FnEconTblAdd   g_orig_econ_tbl_add   = nullptr;
FnEconUnitNet  g_orig_econ_unit_net  = nullptr;

__forceinline void AddI64Sse2(int64_t* dst, const int64_t* src, int32_t count) noexcept {
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        const __m128i d1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i + 2));
        const __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i + 2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i),     _mm_add_epi64(d0, s0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i + 2), _mm_add_epi64(d1, s1));
    }
    if (i + 2 <= count) {
        const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_add_epi64(d0, s0));
        i += 2;
    }
    if (i < count) {
        dst[i] += src[i];
    }
}

__forceinline void SubI64Sse2(int64_t* dst, const int64_t* src, int32_t count) noexcept {
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        const __m128i d1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i + 2));
        const __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i + 2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i),     _mm_sub_epi64(d0, s0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i + 2), _mm_sub_epi64(d1, s1));
    }
    if (i + 2 <= count) {
        const __m128i d0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_sub_epi64(d0, s0));
        i += 2;
    }
    if (i < count) {
        dst[i] -= src[i];
    }
}

__forceinline void FusedAddSubI64Sse2(int64_t* dst,
                                      const int64_t* inc,
                                      const int64_t* upk,
                                      int32_t count) noexcept {
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m128i b0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i i0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inc + i));
        const __m128i u0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(upk + i));
        const __m128i b1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i + 2));
        const __m128i i1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inc + i + 2));
        const __m128i u1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(upk + i + 2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i),     _mm_sub_epi64(_mm_add_epi64(b0, i0), u0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i + 2), _mm_sub_epi64(_mm_add_epi64(b1, i1), u1));
    }
    if (i + 2 <= count) {
        const __m128i b0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + i));
        const __m128i i0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inc + i));
        const __m128i u0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(upk + i));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), _mm_sub_epi64(_mm_add_epi64(b0, i0), u0));
        i += 2;
    }
    if (i < count) {
        dst[i] = (dst[i] + inc[i]) - upk[i];
    }
}

__forceinline void EconTblResetCore(uint8_t* self) noexcept {
    const auto* tot = *reinterpret_cast<const EconFlatI64Arr* const*>(self);
    if (tot && tot->data && tot->count > 0) {
        std::memset(tot->data, 0, static_cast<size_t>(tot->count) * sizeof(int64_t));
    }
    const int32_t sub_cnt = *reinterpret_cast<const int32_t*>(self + 0x34u);
    if (sub_cnt > 0) {
        const auto* subs = *reinterpret_cast<const EconSubEntry* const*>(self + 0x28u);
        if (subs) {
            for (int32_t j = 0; j < sub_cnt; ++j) {
                const EconFlatI64Arr* sub = subs[j].arr;
                if (sub && sub->data && sub->count > 0) {
                    std::memset(sub->data, 0, static_cast<size_t>(sub->count) * sizeof(int64_t));
                }
            }
        }
    }
}

__forceinline void EconTblAddCore(uint8_t* dst, const uint8_t* src) noexcept {
    const auto* d_tot = *reinterpret_cast<const EconFlatI64Arr* const*>(dst);
    const auto* s_tot = *reinterpret_cast<const EconFlatI64Arr* const*>(src);
    if (d_tot && s_tot && d_tot->count > 0 && d_tot->data && s_tot->data) {
        AddI64Sse2(d_tot->data, s_tot->data, d_tot->count);
    }
    const int32_t sub_cnt = *reinterpret_cast<const int32_t*>(dst + 0x34u);
    if (sub_cnt > 0) {
        const auto* d_subs = *reinterpret_cast<const EconSubEntry* const*>(dst + 0x28u);
        const auto* s_subs = *reinterpret_cast<const EconSubEntry* const*>(src + 0x28u);
        if (d_subs && s_subs) {
            for (int32_t j = 0; j < sub_cnt; ++j) {
                const EconFlatI64Arr* ds = d_subs[j].arr;
                const EconFlatI64Arr* ss = s_subs[j].arr;
                if (ds && ss && ds->count > 0 && ds->data && ss->data) {
                    AddI64Sse2(ds->data, ss->data, ds->count);
                }
            }
        }
    }
}

__forceinline void EconUnitNetCore(uint8_t* unit) noexcept {
    // Layout: income (+0x00), upkeep (+0x38), balance (+0x70)
    const auto* i_tot = *reinterpret_cast<const EconFlatI64Arr* const*>(unit + 0x00u);
    const auto* u_tot = *reinterpret_cast<const EconFlatI64Arr* const*>(unit + 0x38u);
    const auto* b_tot = *reinterpret_cast<const EconFlatI64Arr* const*>(unit + 0x70u);
    if (b_tot && i_tot && u_tot && b_tot->count > 0 && b_tot->data && i_tot->data && u_tot->data) {
        const int32_t cnt = b_tot->count;
        if (b_tot->data != i_tot->data && b_tot->data != u_tot->data &&
            i_tot->count >= cnt && u_tot->count >= cnt) {
            FusedAddSubI64Sse2(b_tot->data, i_tot->data, u_tot->data, cnt);
        } else {
            AddI64Sse2(b_tot->data, i_tot->data, cnt);
            SubI64Sse2(b_tot->data, u_tot->data, cnt);
        }
    }

    const int32_t sub_cnt = *reinterpret_cast<const int32_t*>(unit + 0xA4u);
    if (sub_cnt > 0) {
        const auto* i_subs = *reinterpret_cast<const EconSubEntry* const*>(unit + 0x28u);
        const auto* u_subs = *reinterpret_cast<const EconSubEntry* const*>(unit + 0x60u);
        const auto* b_subs = *reinterpret_cast<const EconSubEntry* const*>(unit + 0x98u);
        if (b_subs && i_subs && u_subs) {
            for (int32_t j = 0; j < sub_cnt; ++j) {
                const EconFlatI64Arr* bs = b_subs[j].arr;
                const EconFlatI64Arr* is = i_subs[j].arr;
                const EconFlatI64Arr* us = u_subs[j].arr;
                if (bs && is && us && bs->count > 0 && bs->data && is->data && us->data) {
                    const int32_t cnt = bs->count;
                    if (bs->data != is->data && bs->data != us->data &&
                        is->count >= cnt && us->count >= cnt) {
                        FusedAddSubI64Sse2(bs->data, is->data, us->data, cnt);
                    } else {
                        AddI64Sse2(bs->data, is->data, cnt);
                        SubI64Sse2(bs->data, us->data, cnt);
                    }
                }
            }
        }
    }
}

void __fastcall DetourEconTblReset(uint8_t* self, uint64_t a2, uint64_t a3, uint64_t a4) noexcept {
    if (!self || *reinterpret_cast<const int32_t*>(self + 0x34u) == 0) {
        g_orig_econ_tbl_reset(self, a2, a3, a4);
        return;
    }
    EconTblResetCore(self);
    thread_local uint32_t t_c7_rst_acc = 0u;
    BumpStatCold4096(g_stat_c7, t_c7_rst_acc);
}

void __fastcall DetourEconTblAdd(uint8_t* dst, const uint8_t* src) noexcept {
    if (!dst || !src) {
        g_orig_econ_tbl_add(dst, src);
        return;
    }
    EconTblAddCore(dst, src);
    thread_local uint32_t t_c7_add_acc = 0u;
    BumpStatCold4096(g_stat_c7, t_c7_add_acc);
}

void __fastcall DetourEconUnitNet(uint8_t* unit) noexcept {
    if (!unit) {
        g_orig_econ_unit_net(unit);
        return;
    }
    EconUnitNetCore(unit);
    thread_local uint32_t t_c7_net_acc = 0u;
    BumpStatCold4096(g_stat_c7, t_c7_net_acc);
}

using FnEconUnitClear = void(__fastcall*)(uint8_t* self);
FnEconUnitClear g_orig_econ_unit_clear = nullptr;

__forceinline void ZeroEconFlatArrFast(const EconFlatI64Arr* arr) noexcept {
    if (arr && arr->data && arr->count > 0) {
        std::memset(arr->data, 0, static_cast<size_t>(arr->count) * sizeof(int64_t));
    }
}

void __fastcall DetourEconUnitClear(uint8_t* self) noexcept {
    if (!self) {
        g_orig_econ_unit_clear(self);
        return;
    }
    // Verified 0x00BD89F0: resets 9 CEconResourceTable members at {0x08,0x40,0x78, 0x110,0x148,0x180, 0x218,0x250,0x288},
    // 3x helper 0x00BD9820 (+0x08, +0x110, +0x218 each zeroing +0xE8/+0xC8/+0xA8), plus +0x320 and +0x340!
    static constexpr size_t kTblOffs[9] = {
        0x78u, 0x40u, 0x08u, 0x180u, 0x148u, 0x110u, 0x288u, 0x250u, 0x218u
    };
    for (size_t off : kTblOffs) {
        if (*reinterpret_cast<const int32_t*>(self + off + 0x34u) == 0) {
            g_orig_econ_unit_clear(self);
            return;
        }
    }
    for (size_t off : kTblOffs) {
        EconTblResetCore(self + off);
    }
    static constexpr size_t kTriBases[3] = { 0x08u, 0x110u, 0x218u };
    for (size_t base : kTriBases) {
        ZeroEconFlatArrFast(*reinterpret_cast<const EconFlatI64Arr* const*>(self + base + 0xE8u));
        ZeroEconFlatArrFast(*reinterpret_cast<const EconFlatI64Arr* const*>(self + base + 0xC8u));
        ZeroEconFlatArrFast(*reinterpret_cast<const EconFlatI64Arr* const*>(self + base + 0xA8u));
    }
    ZeroEconFlatArrFast(*reinterpret_cast<const EconFlatI64Arr* const*>(self + 0x320u));
    ZeroEconFlatArrFast(*reinterpret_cast<const EconFlatI64Arr* const*>(self + 0x340u));

    thread_local uint32_t t_c7_clr_acc = 0u;
    BumpStatCold4096(g_stat_c7, t_c7_clr_acc);
}

void InstallC7(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    if (sigs.rva_econ_tbl_reset_fn && sigs.near_econ_tbl_reset_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_econ_tbl_reset_fn;
        static constexpr uint8_t kP1[] = { 0x8Bu, 0x49u, 0x34u };
        static constexpr uint8_t kM1[] = { 1u, 1u, 1u };
        static constexpr uint8_t kP2[] = { 0x4Cu, 0x8Bu, 0x43u, 0x28u };
        static constexpr uint8_t kM2[] = { 1u, 1u, 1u, 1u };
        if (FindPatternInSpan(fn_addr, 0x20u, kP1, kM1, sizeof(kP1)) &&
            FindPatternInSpan(fn_addr + 0x50u, 0x30u, kP2, kM2, sizeof(kP2))) {
            HookFn("C7.EconTblReset",
                   host_base,
                   sigs.rva_econ_tbl_reset_fn,
                   sigs.near_econ_tbl_reset_fn,
                   reinterpret_cast<void*>(&DetourEconTblReset),
                   reinterpret_cast<void**>(&g_orig_econ_tbl_reset));
        }
    }

    if (sigs.rva_econ_tbl_add_fn && sigs.near_econ_tbl_add_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_econ_tbl_add_fn;
        static constexpr uint8_t kP1[] = { 0x4Cu, 0x63u, 0x48u, 0x0Cu };
        static constexpr uint8_t kM1[] = { 1u, 1u, 1u, 1u };
        static constexpr uint8_t kP2[] = { 0x48u, 0x63u, 0x5Eu, 0x34u };
        static constexpr uint8_t kM2[] = { 1u, 1u, 1u, 1u };
        if (FindPatternInSpan(fn_addr, 0x28u, kP1, kM1, sizeof(kP1)) &&
            FindPatternInSpan(fn_addr + 0x40u, 0x20u, kP2, kM2, sizeof(kP2))) {
            HookFn("C7.EconTblAdd",
                   host_base,
                   sigs.rva_econ_tbl_add_fn,
                   sigs.near_econ_tbl_add_fn,
                   reinterpret_cast<void*>(&DetourEconTblAdd),
                   reinterpret_cast<void**>(&g_orig_econ_tbl_add));
        }
    }

    if (sigs.rva_econ_unit_net_fn && sigs.near_econ_unit_net_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_econ_unit_net_fn;
        static constexpr uint8_t kP1[] = { 0x48u, 0x83u, 0xC1u, 0x70u, 0xE8u };
        static constexpr uint8_t kM1[] = { 1u, 1u, 1u, 1u, 1u };
        const uintptr_t h = FindPatternInSpan(fn_addr + 0x08u, 0x20u, kP1, kM1, sizeof(kP1));
        uintptr_t add_tgt = 0u;
        if (h && DecodeCallE8Target(h + 4u, &add_tgt) &&
            (!sigs.rva_econ_tbl_add_fn || add_tgt == host_base + sigs.rva_econ_tbl_add_fn)) {
            HookFn("C7.EconUnitNet",
                   host_base,
                   sigs.rva_econ_unit_net_fn,
                   sigs.near_econ_unit_net_fn,
                   reinterpret_cast<void*>(&DetourEconUnitNet),
                   reinterpret_cast<void**>(&g_orig_econ_unit_net));
        }
    }

    // CEconUnit::Clear (0x00BD89F0) batched 9-table reset (eliminates 9x trampoline hops!)
    if (sigs.rva_econ_unit_clear_fn && sigs.near_econ_unit_clear_fn >= 5u) {
        HookFn("C7.EconUnitClearBatched",
               host_base,
               sigs.rva_econ_unit_clear_fn,
               sigs.near_econ_unit_clear_fn,
               reinterpret_cast<void*>(&DetourEconUnitClear),
               reinterpret_cast<void**>(&g_orig_econ_unit_clear));
    }
}

// CSensorData::UpdateSurveyedSystems (0x00BE2440)
// Per-epoch 2-bank flat SysSurveyMeta + PlanetSysMap cache during ParFor
using FnUpdSurveyedSys    = void(__fastcall*)(uint8_t* sensor_data, void* unused_rdx, const uint8_t* sys_id_arr);
using FnResolveSurveyObj  = const uint8_t*(__fastcall*)(int32_t obj_type, uint32_t obj_id);

FnUpdSurveyedSys   g_orig_upd_surveyed_sys    = nullptr;
FnResolveSurveyObj g_c8_fn_resolve_survey_obj = nullptr;
uintptr_t          g_c8_galobj_pool_slot      = 0u;
uintptr_t          g_c8_null_galobj_slot      = 0u;
uintptr_t          g_c8_country_pool_slot     = 0u;
uintptr_t          g_c8_null_country_slot     = 0u;
uintptr_t          g_c8_planet_pool_slot      = 0u;
uintptr_t          g_c8_null_planet_slot      = 0u;
std::atomic<uintptr_t> g_c8_verified_planet_vtbl{0u};

struct C8SysMeta {
    const uint8_t* owner_ptr = nullptr;
    uint32_t       full_id   = 0xFFFFFFFFu;
    int32_t        req_count = 0;
    uint8_t        valid     = 0u;
    uint8_t        pad[7]{};
};

struct C8PlanetMeta {
    uint32_t full_id       = 0xFFFFFFFFu;
    uint32_t sys_idx_valid = 0u; // bit 31 = fast valid sys_idx in low 24b; bit 30 = exotic vtable fallback
};

struct C8EpochSnap {
    std::atomic<uint64_t>     ready_ep{0ull};
    SRWLOCK                   rw_lock = SRWLOCK_INIT;
    std::vector<C8SysMeta>    sys_meta;
    std::vector<C8PlanetMeta> planet_map;
    uint32_t                  sys_cap        = 0u;
    uint32_t                  planet_cap     = 0u;
    const uint8_t*            null_sys_owner = nullptr;
};

C8EpochSnap g_c8_snaps[2]{};

bool VerifyPlanetGetSysVtbl(uintptr_t vtbl_ptr) noexcept {
    if (!vtbl_ptr) return false;
    if (g_c8_verified_planet_vtbl.load(std::memory_order_acquire) == vtbl_ptr) return true;

    uintptr_t fn_va = 0u;
    if (!eng::patch::SafeReadBytes(vtbl_ptr + 0x80u, &fn_va, sizeof(fn_va)) || !fn_va) return false;

    uint8_t code[16]{};
    if (!eng::patch::SafeReadBytes(fn_va, code, sizeof(code))) return false;
    // Exact match for `0x002C8D60`: `48 8B 15 <g_GalObjPool> 48 85 D2 74 2A 44 8B 41 30`
    if (code[0] != 0x48u || code[1] != 0x8Bu || code[2] != 0x15u ||
        code[7] != 0x48u || code[8] != 0x85u || code[9] != 0xD2u ||
        code[10] != 0x74u || code[11] != 0x2Au ||
        code[12] != 0x44u || code[13] != 0x8Bu || code[14] != 0x41u || code[15] != 0x30u) {
        return false;
    }
    uintptr_t decoded_pool = 0u;
    if (!DecodeRel32Target(fn_va, 7u, 3u, &decoded_pool) || decoded_pool != g_c8_galobj_pool_slot) {
        return false;
    }
    g_c8_verified_planet_vtbl.store(vtbl_ptr, std::memory_order_release);
    return true;
}

void BuildC8EpochSnap(C8EpochSnap& snap, uint64_t ep64) noexcept {
    AcquireSRWLockExclusive(&snap.rw_lock);
    if (snap.ready_ep.load(std::memory_order_acquire) == ep64) {
        ReleaseSRWLockExclusive(&snap.rw_lock);
        return;
    }

    const uint8_t* gal_pool     = *reinterpret_cast<const uint8_t* const*>(g_c8_galobj_pool_slot);
    const uint8_t* null_gal     = *reinterpret_cast<const uint8_t* const*>(g_c8_null_galobj_slot);
    const uint8_t* planet_pool  = *reinterpret_cast<const uint8_t* const*>(g_c8_planet_pool_slot);

    const uint8_t* null_owner = nullptr;
    if (null_gal) {
        const uint32_t null_owner_h = *reinterpret_cast<const uint32_t*>(null_gal + 0x1598u);
        null_owner = LookupPoolObject(g_c8_country_pool_slot, g_c8_null_country_slot, null_owner_h, 0x20u);
    }
    snap.null_sys_owner = null_owner;

    const uint32_t sys_cap = gal_pool ? *reinterpret_cast<const uint32_t*>(gal_pool + 0x20u) : 0u;
    snap.sys_cap = sys_cap;
    snap.sys_meta.resize(sys_cap);
    if (sys_cap > 0u) {
        const uint8_t* sys_tbl = *reinterpret_cast<const uint8_t* const*>(gal_pool + 0x18u);
        for (uint32_t i = 0u; i < sys_cap; ++i) {
            C8SysMeta m{};
            const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(sys_tbl + static_cast<size_t>(i) * 16u + 8u);
            if (sys) {
                bool is_valid = false;
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(sys);
                if (g_u11_icf_ret_true_va && *reinterpret_cast<const uintptr_t*>(vt + 8u) == g_u11_icf_ret_true_va) {
                    is_valid = true;
                } else {
                    is_valid = VCallIsValidAt(sys);
                }
                const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(sys + 0x1598u);
                m.owner_ptr = LookupPoolObject(g_c8_country_pool_slot, g_c8_null_country_slot, owner_h, 0x20u);
                m.full_id   = *reinterpret_cast<const uint32_t*>(sys + 0x08u);
                m.req_count = *reinterpret_cast<const int32_t*>(sys + 0x60Cu) +
                              *reinterpret_cast<const int32_t*>(sys + 0x564u);
                m.valid     = is_valid ? 1u : 0u;
            }
            snap.sys_meta[i] = m;
        }
    }

    const uint32_t pl_cap = planet_pool ? *reinterpret_cast<const uint32_t*>(planet_pool + 0x20u) : 0u;
    snap.planet_cap = pl_cap;
    snap.planet_map.resize(pl_cap);
    if (pl_cap > 0u) {
        const uint8_t* pl_tbl = *reinterpret_cast<const uint8_t* const*>(planet_pool + 0x18u);
        for (uint32_t i = 0u; i < pl_cap; ++i) {
            C8PlanetMeta pm{};
            const uint8_t* pl = *reinterpret_cast<const uint8_t* const*>(pl_tbl + static_cast<size_t>(i) * 16u + 8u);
            if (pl) {
                pm.full_id = *reinterpret_cast<const uint32_t*>(pl + 0x18u);
                const uintptr_t vt20 = *reinterpret_cast<const uintptr_t*>(pl + 0x20u);
                if (VerifyPlanetGetSysVtbl(vt20)) {
                    const uint32_t sys_h = *reinterpret_cast<const uint32_t*>(pl + 0x50u);
                    const uint32_t sidx  = sys_h & 0xFFFFFFu;
                    if (sidx < sys_cap && snap.sys_meta[sidx].valid != 0u && snap.sys_meta[sidx].full_id == sys_h) {
                        pm.sys_idx_valid = 0x80000000u | sidx;
                    } else {
                        pm.sys_idx_valid = 0u;
                    }
                } else {
                    pm.sys_idx_valid = 0x40000000u; // Exotic vtable -> inline fallback
                }
            }
            snap.planet_map[i] = pm;
        }
    }

    snap.ready_ep.store(ep64, std::memory_order_release);
    ReleaseSRWLockExclusive(&snap.rw_lock);
}

__forceinline void C8ProcessSurveyedFallback(int32_t obj_type,
                                             uint32_t obj_id,
                                             int32_t num_sys,
                                             uint8_t* counts,
                                             uint8_t* flags) noexcept {
    const uint8_t* obj_iface = g_c8_fn_resolve_survey_obj(obj_type, obj_id);
    using FnGetSys = const uint8_t*(__fastcall*)(const void*);
    const auto* vt_obj = *reinterpret_cast<void* const* const*>(obj_iface);
    const uint8_t* sys = reinterpret_cast<FnGetSys>(vt_obj[0x80u / 8u])(obj_iface);

    bool valid = false;
    const uintptr_t vt_sys = *reinterpret_cast<const uintptr_t*>(sys);
    if (g_u11_icf_ret_true_va && *reinterpret_cast<const uintptr_t*>(vt_sys + 8u) == g_u11_icf_ret_true_va) {
        valid = true;
    } else {
        valid = VCallIsValidAt(sys);
    }
    if (!valid) return;

    const uint32_t sidx = *reinterpret_cast<const uint32_t*>(sys + 0x08u) & 0xFFFFFFu;
    if (num_sys <= 0 || sidx >= static_cast<uint32_t>(num_sys)) return;
    const int32_t req = *reinterpret_cast<const int32_t*>(sys + 0x60Cu) +
                        *reinterpret_cast<const int32_t*>(sys + 0x564u);
    const uint8_t c = ++counts[sidx];
    if (static_cast<int32_t>(c) >= req) {
        flags[sidx] |= 8u;
    }
}

void __fastcall DetourUpdateSurveyedSystems(uint8_t* sensor_data,
                                            void* unused_rdx,
                                            const uint8_t* sys_id_arr) noexcept {
    if (!sensor_data || !sys_id_arr || !stellaris_deep::IsInReadOnlyParForContext() ||
        !g_c8_fn_resolve_survey_obj || !g_c8_galobj_pool_slot || !g_c8_planet_pool_slot) {
        g_orig_upd_surveyed_sys(sensor_data, unused_rdx, sys_id_arr);
        return;
    }

    const uint8_t* country = *reinterpret_cast<const uint8_t* const*>(sensor_data);
    bool country_valid = false;
    if (country) {
        const uint8_t* null_c = *reinterpret_cast<const uint8_t* const*>(g_c8_null_country_slot);
        if (country != null_c) {
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(country + 0x18u);
            if (g_u11_icf_ret_true_va && *reinterpret_cast<const uintptr_t*>(vt + 8u) == g_u11_icf_ret_true_va) {
                country_valid = true;
            } else {
                country_valid = VCallIsValidAt(country + 0x18u);
            }
        }
    }

    uint8_t* flags = *reinterpret_cast<uint8_t**>(sensor_data + 0x18u);
    const uint32_t* sys_ids = *reinterpret_cast<const uint32_t* const*>(sys_id_arr + 0x08u);
    const int32_t   sys_cnt = *reinterpret_cast<const int32_t*>(sys_id_arr + 0x14u);

    bool needs_survey = false;
    if (country_valid) {
        const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
        needs_survey = ctype && (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u)) >> 0x15u) & 1u) != 0u;
    }
    if (!needs_survey) {
        for (int32_t i = 0; i < sys_cnt; ++i) {
            flags[sys_ids[i] & 0xFFFFFFu] |= 8u;
        }
        thread_local uint32_t t_c8_skip_acc = 0u;
        BumpStatCold4096(g_stat_c8, t_c8_skip_acc);
        return;
    }

    const uint64_t ep64 = GetHostileCacheEpoch();
    C8EpochSnap& snap = g_c8_snaps[(static_cast<uint32_t>(ep64) ^ static_cast<uint32_t>(ep64 >> 32u)) & 1u];
    AcquireSRWLockShared(&snap.rw_lock);
    if (snap.ready_ep.load(std::memory_order_acquire) != ep64) {
        ReleaseSRWLockShared(&snap.rw_lock);
        BuildC8EpochSnap(snap, ep64);
        AcquireSRWLockShared(&snap.rw_lock);
        if (snap.ready_ep.load(std::memory_order_acquire) != ep64) {
            ReleaseSRWLockShared(&snap.rw_lock);
            g_orig_upd_surveyed_sys(sensor_data, unused_rdx, sys_id_arr);
            return;
        }
    }

    const C8SysMeta*    smeta      = snap.sys_meta.data();
    const uint32_t      scap       = snap.sys_cap;
    const uint8_t*      null_owner = snap.null_sys_owner;

    // Loop 1: Mark owned systems as surveyed using flat SysSurveyMeta
    for (int32_t i = 0; i < sys_cnt; ++i) {
        const uint32_t sys_h = sys_ids[i];
        const uint32_t idx   = sys_h & 0xFFFFFFu;
        const uint8_t* owner = (idx < scap && smeta[idx].full_id == sys_h) ? smeta[idx].owner_ptr : null_owner;
        if (owner == country) {
            flags[idx] |= 8u;
        }
    }

    // Loop 2: Count surveyed objects per system using O(1) PlanetSysMap (inline fallback for type != 0)
    const int32_t num_sys = *reinterpret_cast<const int32_t*>(sensor_data + 0x24u);
    uint8_t stack_counts[8192];
    std::vector<uint8_t> heap_counts;
    uint8_t* counts = nullptr;
    if (num_sys > 0) {
        if (num_sys <= 8192) {
            std::memset(stack_counts, 0, static_cast<size_t>(num_sys));
            counts = stack_counts;
        } else {
            heap_counts.assign(static_cast<size_t>(num_sys), 0u);
            counts = heap_counts.data();
        }
    }

    const uint8_t* entries   = *reinterpret_cast<const uint8_t* const*>(country + 0x1E18u);
    const int32_t  entry_cnt = *reinterpret_cast<const int32_t*>(country + 0x1E24u);
    const C8PlanetMeta* pmap = snap.planet_map.data();
    const uint32_t      pcap = snap.planet_cap;

    for (int32_t i = 0; i < entry_cnt; ++i) {
        const uint8_t* e = entries + static_cast<size_t>(i) * 0x10u;
        const int32_t  obj_type = *reinterpret_cast<const int32_t*>(e + 0x08u);
        const uint32_t obj_id   = *reinterpret_cast<const uint32_t*>(e + 0x0Cu);
        if (obj_type == 0) {
            const uint32_t pidx = obj_id & 0xFFFFFFu;
            if (pidx < pcap) {
                const C8PlanetMeta pm = pmap[pidx];
                if (pm.full_id == obj_id) {
                    if ((pm.sys_idx_valid & 0x80000000u) != 0u) {
                        const uint32_t sidx = pm.sys_idx_valid & 0x00FFFFFFu;
                        if (num_sys > 0 && sidx < static_cast<uint32_t>(num_sys)) {
                            const uint8_t c = ++counts[sidx];
                            if (static_cast<int32_t>(c) >= smeta[sidx].req_count) {
                                flags[sidx] |= 8u;
                            }
                        }
                    } else if ((pm.sys_idx_valid & 0x40000000u) != 0u) {
                        C8ProcessSurveyedFallback(obj_type, obj_id, num_sys, counts, flags);
                    }
                }
            }
        } else {
            C8ProcessSurveyedFallback(obj_type, obj_id, num_sys, counts, flags);
        }
    }

    ReleaseSRWLockShared(&snap.rw_lock);
    thread_local uint32_t t_c8_acc = 0u;
    BumpStatCold4096(g_stat_c8, t_c8_acc);
}

void InstallC8(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_upd_surveyed_sys_fn || sigs.near_upd_surveyed_sys_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_upd_surveyed_sys_fn;
    static constexpr uint8_t kPoolsPat[] = {
        0x48u, 0x8Bu, 0x1Du, 0, 0, 0, 0,
        0x4Cu, 0x8Bu, 0x15u, 0, 0, 0, 0,
        0x48u, 0x8Bu, 0x3Du, 0, 0, 0, 0,
        0x4Cu, 0x8Bu, 0x1Du
    };
    static constexpr uint8_t kPoolsM[] = {
        1,1,1,0,0,0,0, 1,1,1,0,0,0,0, 1,1,1,0,0,0,0, 1,1,1
    };
    const uintptr_t h_pools = FindPatternInSpan(fn_addr + 0x58u, 0x40u, kPoolsPat, kPoolsM, sizeof(kPoolsPat));

    static constexpr uint8_t kResPat[] = { 0x8Bu, 0x53u, 0x0Cu, 0x8Bu, 0x4Bu, 0x08u, 0xE8u };
    static constexpr uint8_t kResM[]   = { 1,1,1, 1,1,1, 1 };
    const uintptr_t h_res = FindPatternInSpan(fn_addr + 0x150u, 0x40u, kResPat, kResM, sizeof(kResPat));

    uintptr_t res_fn_va = 0u;
    if (!h_pools || !h_res ||
        !DecodeRel32Target(h_pools + 0u,  7u, 3u, &g_c8_galobj_pool_slot) ||
        !DecodeRel32Target(h_pools + 7u,  7u, 3u, &g_c8_null_galobj_slot) ||
        !DecodeRel32Target(h_pools + 14u, 7u, 3u, &g_c8_country_pool_slot) ||
        !DecodeRel32Target(h_pools + 21u, 7u, 3u, &g_c8_null_country_slot) ||
        !DecodeCallE8Target(h_res + 6u, &res_fn_va)) {
        return;
    }

    // Decode g_PlanetPool and g_NullPlanet from type == 0 branch inside 0x00F787C0
    static constexpr uint8_t kJePat[] = { 0x85u, 0xC9u, 0x0Fu, 0x84u };
    static constexpr uint8_t kJeM[]   = { 1,1, 1,1 };
    const uintptr_t h_je = FindPatternInSpan(res_fn_va, 0x10u, kJePat, kJeM, sizeof(kJePat));
    uintptr_t t0_va = 0u;
    if (!h_je || !DecodeRel32Target(h_je + 2u, 6u, 2u, &t0_va)) return;

    static constexpr uint8_t kPpPat[] = { 0x48u, 0x8Bu, 0x05u, 0, 0, 0, 0, 0x48u, 0x85u, 0xC0u };
    static constexpr uint8_t kPpM[]   = { 1,1,1,0,0,0,0, 1,1,1 };
    static constexpr uint8_t kNpPat[] = { 0x48u, 0x8Bu, 0x0Du, 0, 0, 0, 0, 0x33u, 0xD2u, 0x48u, 0x8Du, 0x41u, 0x20u };
    static constexpr uint8_t kNpM[]   = { 1,1,1,0,0,0,0, 1,1, 1,1,1,1 };
    const uintptr_t h_pp = FindPatternInSpan(t0_va, 0x10u, kPpPat, kPpM, sizeof(kPpPat));
    const uintptr_t h_np = FindPatternInSpan(t0_va + 0x20u, 0x20u, kNpPat, kNpM, sizeof(kNpPat));
    if (!h_pp || !h_np ||
        !DecodeRel32Target(h_pp, 7u, 3u, &g_c8_planet_pool_slot) ||
        !DecodeRel32Target(h_np, 7u, 3u, &g_c8_null_planet_slot)) {
        return;
    }

    g_c8_fn_resolve_survey_obj = reinterpret_cast<FnResolveSurveyObj>(res_fn_va);
    HookFn("C8.UpdateSurveyedSystems",
           host_base,
           sigs.rva_upd_surveyed_sys_fn,
           sigs.near_upd_surveyed_sys_fn,
           reinterpret_cast<void*>(&DetourUpdateSurveyedSystems),
           reinterpret_cast<void**>(&g_orig_upd_surveyed_sys));
}

// TickTimedModifiers (0x008846F0)
// Hoist data/count + prefetch + skip 0x0074E3D0 when zero modifiers expire
using FnTickTimedMods    = uint8_t(__fastcall*)(uint8_t* arr);
using FnEraseTimedRange  = int32_t(__fastcall*)(uint8_t* arr, int32_t first_idx, int32_t last_idx);

FnTickTimedMods   g_orig_tick_timed_mods = nullptr;
FnEraseTimedRange g_c9a_fn_erase_range   = nullptr;

uint8_t __fastcall DetourTickTimedModifiers(uint8_t* arr) noexcept {
    if (!arr || !g_c9a_fn_erase_range) {
        return g_orig_tick_timed_mods(arr);
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (count <= 0) {
        thread_local uint32_t t_c9a_empty_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_c9a_empty_acc);
        return 0u;
    }

    uint8_t* const data = *reinterpret_cast<uint8_t* const*>(arr + 0x08u);
    if (!data) {
        return g_orig_tick_timed_mods(arr);
    }

    int32_t first_exp = -1;
    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(data + static_cast<size_t>(i + 4) * 0x28u), _MM_HINT_T0);
        }
        int32_t* const days_ptr = reinterpret_cast<int32_t*>(data + static_cast<size_t>(i) * 0x28u + 0x10u);
        const int32_t d = *days_ptr;
        if (d > -1) {
            const int32_t nd = d - 1;
            *days_ptr = nd;
            if (nd <= 0) {
                first_exp = i;
                break;
            }
        }
    }

    if (first_exp < 0) {
        thread_local uint32_t t_c9a_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_c9a_acc);
        return 0u;
    }

    // Exact vanilla compaction loop from first_exp + 1 .. count - 1
    int32_t write_idx = first_exp;
    for (int32_t r = first_exp + 1; r < count; ++r) {
        if (r + 4 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(data + static_cast<size_t>(r + 4) * 0x28u), _MM_HINT_T0);
        }
        uint8_t* const src_e = data + static_cast<size_t>(r) * 0x28u;
        int32_t* const days_ptr = reinterpret_cast<int32_t*>(src_e + 0x10u);
        const int32_t d = *days_ptr;
        if (d > -1) {
            const int32_t nd = d - 1;
            *days_ptr = nd;
            if (nd <= 0) continue;
        }
        uint8_t* const dst_e = data + static_cast<size_t>(write_idx) * 0x28u;
        *reinterpret_cast<uint64_t*>(dst_e + 0x08u) = *reinterpret_cast<const uint64_t*>(src_e + 0x08u);
        *reinterpret_cast<int32_t*>(dst_e + 0x10u)  = *reinterpret_cast<const int32_t*>(src_e + 0x10u);
        *reinterpret_cast<uint64_t*>(dst_e + 0x18u) = *reinterpret_cast<const uint64_t*>(src_e + 0x18u);
        *reinterpret_cast<uint8_t*>(dst_e + 0x20u)  = *reinterpret_cast<const uint8_t*>(src_e + 0x20u);
        ++write_idx;
    }

    const int32_t removed = g_c9a_fn_erase_range(arr, write_idx, count);
    return (removed > 0) ? 1u : 0u;
}

void InstallC9a(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_tick_timed_mods_fn || sigs.near_tick_timed_mods_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_tick_timed_mods_fn;
    static constexpr uint8_t kDecPat[] = { 0x83u, 0xF9u, 0xFFu, 0x7Eu, 0x12u, 0xFFu, 0xC9u };
    static constexpr uint8_t kDecM[]   = { 1,1,1, 1,1, 1,1 };
    if (!FindPatternInSpan(fn_addr + 0x18u, 0x30u, kDecPat, kDecM, sizeof(kDecPat))) return;

    static constexpr uint8_t kErPat[] = {
        0x8Bu, 0xD3u, 0x49u, 0x8Bu, 0xC9u, 0xE8u, 0, 0, 0, 0, 0x85u, 0xC0u, 0x0Fu, 0x9Fu, 0xC0u
    };
    static constexpr uint8_t kErM[] = { 1,1, 1,1,1, 1, 0,0,0,0, 1,1, 1,1,1 };
    const uintptr_t h_er = FindPatternInSpan(fn_addr + 0xA0u, 0x40u, kErPat, kErM, sizeof(kErPat));
    uintptr_t erase_va = 0u;
    if (!h_er || !DecodeCallE8Target(h_er + 5u, &erase_va)) return;

    // Verify zero-side-effect early return when last <= first inside 0x0074E3D0
    static constexpr uint8_t kZeroPat[] = { 0x45u, 0x2Bu, 0xF3u, 0x45u, 0x85u, 0xF6u, 0x7Fu, 0x0Eu, 0x33u, 0xC0u };
    static constexpr uint8_t kZeroM[]   = { 1,1,1, 1,1,1, 1,1, 1,1 };
    if (!FindPatternInSpan(erase_va + 0x08u, 0x20u, kZeroPat, kZeroM, sizeof(kZeroPat))) return;

    g_c9a_fn_erase_range = reinterpret_cast<FnEraseTimedRange>(erase_va);
    HookFn("C9a.TickTimedModifiers",
           host_base,
           sigs.rva_tick_timed_mods_fn,
           sigs.near_tick_timed_mods_fn,
           reinterpret_cast<void*>(&DetourTickTimedModifiers),
           reinterpret_cast<void**>(&g_orig_tick_timed_mods));
}

// CTechnology::GetModifier (0x0085B3F0)
// Unconditional O(1) swap_count == 0 fast path + 64-slot TLS cache for swaps
using FnTechGetMod = const uint8_t*(__fastcall*)(const uint8_t* tech, const uint8_t* country);
FnTechGetMod g_orig_tech_get_mod = nullptr;

struct C9bSwapEntry {
    uint64_t       epoch   = 0u;
    const uint8_t* tech    = nullptr;
    const uint8_t* country = nullptr;
    const uint8_t* result  = nullptr;
};

struct C9bTlsCache {
    static constexpr uint32_t kSlots = 64u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    C9bSwapEntry slots[kSlots]{};
};

thread_local C9bTlsCache t_c9b_swap_cache;

const uint8_t* __fastcall DetourTechGetModifier(const uint8_t* tech, const uint8_t* country) noexcept {
    if (tech && *reinterpret_cast<const int32_t*>(tech + 0xA2Cu) == 0) {
        thread_local uint32_t t_c9b_fast_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_c9b_fast_acc);
        return tech + 0x128u;
    }

    if (tech && country && stellaris_deep::IsInReadOnlyParForContext()) {
        const uint64_t ep64 = GetCacheEpoch();
        const uint32_t idx = static_cast<uint32_t>(
            MixHash64(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tech)) ^
                      (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(country)) >> 4u))) & C9bTlsCache::kMask;
        C9bSwapEntry& slot = t_c9b_swap_cache.slots[idx];
        if (slot.epoch == ep64 && slot.tech == tech && slot.country == country) {
            thread_local uint32_t t_c9b_swap_acc = 0u;
            BumpStatCold4096(g_stat_c9, t_c9b_swap_acc);
            return slot.result;
        }
        const uint8_t* res = g_orig_tech_get_mod(tech, country);
        slot = C9bSwapEntry{ ep64, tech, country, res };
        return res;
    }

    return g_orig_tech_get_mod(tech, country);
}

void InstallC9b(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_tech_get_mod_fn || sigs.near_tech_get_mod_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_tech_get_mod_fn;
    static constexpr uint8_t kCallPat[] = { 0x48u, 0x8Du, 0x54u, 0x24u, 0x20u, 0x49u, 0x8Bu, 0xCEu, 0xE8u };
    static constexpr uint8_t kCallM[]   = { 1,1,1,1,1, 1,1,1, 1 };
    const uintptr_t h_call = FindPatternInSpan(fn_addr + 0x190u, 0x40u, kCallPat, kCallM, sizeof(kCallPat));
    uintptr_t swap_fn_va = 0u;
    if (!h_call || !DecodeCallE8Target(h_call + 8u, &swap_fn_va)) return;

    static constexpr uint8_t kLea128Pat[] = { 0x49u, 0x8Du, 0xB6u, 0x28u, 0x01u, 0x00u, 0x00u };
    static constexpr uint8_t kLea128M[]   = { 1,1,1,1,1,1,1 };
    static constexpr uint8_t kA2CPat[]    = { 0x48u, 0x63u, 0x83u, 0x2Cu, 0x0Au, 0x00u, 0x00u };
    static constexpr uint8_t kA2CM[]      = { 1,1,1,1,1,1,1 };
    if (!FindPatternInSpan(fn_addr + 0x1B0u, 0x40u, kLea128Pat, kLea128M, sizeof(kLea128Pat)) ||
        !FindPatternInSpan(swap_fn_va + 0x40u, 0x40u, kA2CPat, kA2CM, sizeof(kA2CPat))) {
        return;
    }

    HookFn("C9b.TechGetModifier",
           host_base,
           sigs.rva_tech_get_mod_fn,
           sigs.near_tech_get_mod_fn,
           reinterpret_cast<void*>(&DetourTechGetModifier),
           reinterpret_cast<void**>(&g_orig_tech_get_mod));
}

// CBorderTexture::AddSystem (0x00AA4710)
// Row-major baseline-SSE2 4-pixel fast-skip Voronoi rasterizer
using FnBorderAddSys    = void(__fastcall*)(uint8_t* tex, const uint8_t* gal_obj, uint8_t force_repaint);
using FnBorderIntelUpd  = void(__fastcall*)(uint8_t* country);
using FnC9cU32Insert    = void(__fastcall*)(uint8_t* arr, int32_t insert_idx, const uint32_t* val_ptr);
using FnC9cUnionRect    = void(__fastcall*)(int32_t* dst_rect, const int32_t* add_rect);

struct C9cBBox {
    int32_t min_x;
    int32_t min_y;
    int32_t max_x;
    int32_t max_y;
};

struct VoronoiRleSpan {
    uint32_t pix_off;
    uint16_t len;
    uint16_t pad;
};

struct VoronoiSysRle {
    std::vector<VoronoiRleSpan> spans;
};

struct VoronoiRleTable {
    const uint32_t*                                grid_ptr  = nullptr;
    int32_t                                        width     = 0;
    uint32_t                                       sys_cnt   = 0u;
    uint32_t                                       reset_gen = 0u;
    std::unique_ptr<std::atomic<const VoronoiSysRle*>[]> sys_rles;
};

alignas(64) std::atomic<uint32_t>               g_voronoi_rle_lock{0u};
alignas(64) std::atomic<const VoronoiRleTable*> g_voronoi_rle_tbl{nullptr};
std::vector<std::unique_ptr<VoronoiRleTable>>   g_voronoi_rle_retired_tbls;
std::vector<std::unique_ptr<VoronoiSysRle>>     g_voronoi_rle_retired_sys;

FnBorderAddSys          g_orig_border_add_sys          = nullptr;
FnBorderIntelUpd        g_orig_border_intel_upd        = nullptr;
FnC9cU32Insert          g_c9c_fn_u32_insert            = nullptr;
FnC9cUnionRect          g_c9c_fn_union_rect            = nullptr;
const uint32_t*         g_c9c_voronoi_grid_sys_cnt_ptr = nullptr;
const uint32_t*         g_c9c_voronoi_bbox_cnt_ptr     = nullptr;
const C9cBBox* const*   g_c9c_voronoi_bboxes_ptr       = nullptr;
const uint32_t* const*  g_c9c_voronoi_grid_ptr         = nullptr;
const int32_t*          g_c9c_core_sys_cnt_ptr         = nullptr;
const uint32_t* const*  g_c9c_core_sys_arr_ptr         = nullptr;
const int32_t*          g_c9c_core_rect_ptr            = nullptr;
const uint8_t* const*   g_c9c_galobj_db_slot           = nullptr;
const uint8_t* const*   g_c9c_null_galobj_slot         = nullptr;

const VoronoiSysRle* GetOrBuildVoronoiSysRle(const uint32_t* grid,
                                             int32_t width,
                                             uint32_t sys_cnt,
                                             uint32_t sys_idx,
                                             uint32_t sys_id,
                                             const C9cBBox& bb) noexcept {
    if (!grid || width <= 0 || sys_idx >= sys_cnt || sys_cnt > 65536u) return nullptr;
    const uint32_t rgen = g_u11_cb_reset_gen.load(std::memory_order_acquire);
    const VoronoiRleTable* tbl = g_voronoi_rle_tbl.load(std::memory_order_acquire);
    if (!tbl || tbl->grid_ptr != grid || tbl->width != width || tbl->sys_cnt != sys_cnt || tbl->reset_gen != rgen) {
        if (g_voronoi_rle_lock.exchange(1u, std::memory_order_acquire) != 0u) return nullptr;
        tbl = g_voronoi_rle_tbl.load(std::memory_order_relaxed);
        if (!tbl || tbl->grid_ptr != grid || tbl->width != width || tbl->sys_cnt != sys_cnt || tbl->reset_gen != rgen) {
            auto nt = std::make_unique<VoronoiRleTable>();
            nt->grid_ptr  = grid;
            nt->width     = width;
            nt->sys_cnt   = sys_cnt;
            nt->reset_gen = rgen;
            nt->sys_rles  = std::make_unique<std::atomic<const VoronoiSysRle*>[]>(sys_cnt);
            for (uint32_t i = 0u; i < sys_cnt; ++i) {
                nt->sys_rles[i].store(nullptr, std::memory_order_relaxed);
            }
            const VoronoiRleTable* pub = nt.get();
            g_voronoi_rle_retired_tbls.push_back(std::move(nt));
            g_voronoi_rle_tbl.store(pub, std::memory_order_release);
            tbl = pub;
        }
        g_voronoi_rle_lock.store(0u, std::memory_order_release);
    }

    const VoronoiSysRle* rle = tbl->sys_rles[sys_idx].load(std::memory_order_acquire);
    if (rle) return rle;

    auto built = std::make_unique<VoronoiSysRle>();
    if (bb.min_x <= bb.max_x && bb.min_y <= bb.max_y) {
        built->spans.reserve(static_cast<size_t>(bb.max_y - bb.min_y + 1));
        for (int32_t y = bb.min_y; y <= bb.max_y; ++y) {
            const uint32_t row_off = static_cast<uint32_t>(static_cast<int64_t>(y) * static_cast<int64_t>(width));
            const uint32_t* g_row  = grid + row_off;
            int32_t x = bb.min_x;
            while (x <= bb.max_x) {
                if (g_row[x] != sys_id) { ++x; continue; }
                const int32_t start = x;
                ++x;
                while (x <= bb.max_x && g_row[x] == sys_id && (x - start) < 65535) ++x;
                built->spans.push_back(VoronoiRleSpan{
                    row_off + static_cast<uint32_t>(start),
                    static_cast<uint16_t>(x - start),
                    0u
                });
            }
        }
    }

    while (g_voronoi_rle_lock.exchange(1u, std::memory_order_acquire) != 0u) _mm_pause();
    const VoronoiSysRle* existing = tbl->sys_rles[sys_idx].load(std::memory_order_relaxed);
    if (!existing) {
        const VoronoiSysRle* pub = built.get();
        g_voronoi_rle_retired_sys.push_back(std::move(built));
        tbl->sys_rles[sys_idx].store(pub, std::memory_order_release);
        existing = pub;
    }
    g_voronoi_rle_lock.store(0u, std::memory_order_release);
    return existing;
}

__forceinline void RasterizeVoronoiRleSse2(uint8_t* pix, const VoronoiSysRle& rle) noexcept {
    const __m128i v_zero = _mm_setzero_si128();
    for (const VoronoiRleSpan& sp : rle.spans) {
        uint8_t* dst = pix + sp.pix_off;
        uint32_t rem = sp.len;
        while (rem >= 16u) {
            const __m128i cur = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst));
            const __m128i eq0 = _mm_cmpeq_epi8(cur, v_zero);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst), _mm_or_si128(cur, eq0));
            dst += 16u;
            rem -= 16u;
        }
        while (rem >= 4u) {
            uint32_t cur4 = 0u;
            std::memcpy(&cur4, dst, 4u);
            if (cur4 == 0u) {
                const uint32_t ff4 = 0xFFFFFFFFu;
                std::memcpy(dst, &ff4, 4u);
            } else {
                if (dst[0] == 0u) dst[0] = 0xFFu;
                if (dst[1] == 0u) dst[1] = 0xFFu;
                if (dst[2] == 0u) dst[2] = 0xFFu;
                if (dst[3] == 0u) dst[3] = 0xFFu;
            }
            dst += 4u;
            rem -= 4u;
        }
        while (rem > 0u) {
            if (*dst == 0u) *dst = 0xFFu;
            ++dst;
            --rem;
        }
    }
}

void __fastcall DetourBorderAddSystem(uint8_t* tex, const uint8_t* gal_obj, uint8_t force_repaint) noexcept {
    if (!tex || !gal_obj || !g_c9c_fn_u32_insert || !g_c9c_fn_union_rect ||
        !g_c9c_voronoi_grid_sys_cnt_ptr || !g_c9c_voronoi_bbox_cnt_ptr ||
        !g_c9c_voronoi_bboxes_ptr || !g_c9c_voronoi_grid_ptr ||
        !g_c9c_core_sys_cnt_ptr || !g_c9c_core_sys_arr_ptr || !g_c9c_core_rect_ptr) {
        g_orig_border_add_sys(tex, gal_obj, force_repaint);
        return;
    }

    const uint32_t sys_id      = *reinterpret_cast<const uint32_t*>(gal_obj + 0x08u);
    const uint32_t sys_idx     = sys_id & 0xFFFFFFu;
    const uint32_t grid_sys_cnt = *g_c9c_voronoi_grid_sys_cnt_ptr;
    if (sys_idx >= grid_sys_cnt) return;
    if (sys_idx >= *g_c9c_voronoi_bbox_cnt_ptr) return;

    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(tex + 0x50u);
    const int32_t   cnt = *reinterpret_cast<const int32_t*>(tex + 0x5Cu);
    bool found = false;
    if (cnt > 0 && arr) {
        const uint32_t* it = std::lower_bound(arr, arr + cnt, sys_id);
        found = (it != arr + cnt && *it == sys_id);
    }

    if (found) {
        if (force_repaint == 0u) return;
    } else {
        const int32_t ins_idx = (cnt > 0 && arr)
            ? static_cast<int32_t>(std::upper_bound(arr, arr + cnt, sys_id) - arr)
            : 0;
        uint32_t id_copy = sys_id;
        g_c9c_fn_u32_insert(tex + 0x48u, ins_idx, &id_copy);
    }

    const C9cBBox* bboxes = *g_c9c_voronoi_bboxes_ptr;
    const C9cBBox  bb     = bboxes[sys_idx];
    const uint32_t* grid  = *g_c9c_voronoi_grid_ptr;
    uint8_t*        pix   = *reinterpret_cast<uint8_t**>(tex + 0x10u);
    const int32_t   width = *reinterpret_cast<const int32_t*>(tex + 0x20u);

    // Loop 1: Static per-system Voronoi RLE spans (zero grid[] reads on repeat rasterization!)
    if (const VoronoiSysRle* rle = GetOrBuildVoronoiSysRle(grid, width, grid_sys_cnt, sys_idx, sys_id, bb)) {
        RasterizeVoronoiRleSse2(pix, *rle);
    } else {
        BorderRasterRowMajorForTest(grid, pix, width, bb.min_x, bb.min_y, bb.max_x, bb.max_y, sys_id);
    }

    // Dirty rect & system counter update (exact match with 0x00AA4855..0x00AA48B7)
    ++(*reinterpret_cast<int32_t*>(tex + 0x30u));
    int32_t& rx = *reinterpret_cast<int32_t*>(tex + 0x34u);
    int32_t& ry = *reinterpret_cast<int32_t*>(tex + 0x38u);
    int32_t& rw = *reinterpret_cast<int32_t*>(tex + 0x3Cu);
    int32_t& rh = *reinterpret_cast<int32_t*>(tex + 0x40u);

    const int32_t dx = bb.max_x - bb.min_x;
    const int32_t dy = bb.max_y - bb.min_y;
    if (bb.min_x < rx) {
        rw = (rw - bb.min_x) + rx;
        rx = bb.min_x;
    }
    if (bb.max_x > rx + rw) {
        rw = (bb.min_x - rx) + dx;
    }
    if (bb.min_y < ry) {
        rh = rh + (ry - bb.min_y);
        ry = bb.min_y;
    }
    if (bb.max_y > ry + rh) {
        rh = (bb.min_y - ry) + dy;
    }

    // Loop 2: Galactic core / surrounded hole fill (exact match with 0x00AA48B8..0x00AA49EB)
    if (*reinterpret_cast<const uint8_t*>(tex + 0x60u) == 0u) {
        const int32_t core_cnt = *g_c9c_core_sys_cnt_ptr;
        if (core_cnt > 0) {
            const uint32_t* core_ids = *g_c9c_core_sys_arr_ptr;
            bool in_core = false;
            for (int32_t i = 0; i < core_cnt; ++i) {
                if (core_ids[i] == sys_id) {
                    in_core = true;
                    break;
                }
            }
            if (in_core) {
                const uint32_t* cur_arr = *reinterpret_cast<const uint32_t* const*>(tex + 0x50u);
                const int32_t   cur_cnt = *reinterpret_cast<const int32_t*>(tex + 0x5Cu);
                bool all_present = (cur_cnt > 0 && cur_arr != nullptr);
                if (all_present) {
                    for (int32_t i = 0; i < core_cnt; ++i) {
                        if (!std::binary_search(cur_arr, cur_arr + cur_cnt, core_ids[i])) {
                            all_present = false;
                            break;
                        }
                    }
                }
                if (all_present) {
                    const int32_t cx = g_c9c_core_rect_ptr[0];
                    const int32_t cy = g_c9c_core_rect_ptr[1];
                    const int32_t cw = g_c9c_core_rect_ptr[2];
                    const int32_t ch = g_c9c_core_rect_ptr[3];
                    BorderRasterRowMajorForTest(grid, pix, width, cx, cy, cx + cw, cy + ch, 0xFFFFFFFFu);
                    g_c9c_fn_union_rect(reinterpret_cast<int32_t*>(tex + 0x34u), g_c9c_core_rect_ptr);
                    *reinterpret_cast<uint8_t*>(tex + 0x60u) = 1u;
                }
            }
        }
    }

    thread_local uint32_t t_c9c_acc = 0u;
    BumpStatCold4096(g_stat_c9, t_c9c_acc);
}

// Border intel system-add loop (0x00810DF0): 128B stack bitset + SSE2 16B/iter -> 99.9% skip!
void __fastcall DetourBorderIntelUpd(uint8_t* country) noexcept {
    if (!country || !g_c9c_galobj_db_slot || !g_c9c_null_galobj_slot) {
        g_orig_border_intel_upd(country);
        return;
    }
    const int32_t n = *reinterpret_cast<const int32_t*>(country + 0x6Cu);
    if (n <= 0) return;

    const uint8_t* intel  = *reinterpret_cast<const uint8_t* const*>(country + 0x60u);
    uint8_t*       tex    = *reinterpret_cast<uint8_t**>(country + 0x2C88u + g_country_hi_delta);
    const uint8_t* gal_db = *g_c9c_galobj_db_slot;
    const uint8_t* null_g = *g_c9c_null_galobj_slot;
    if (!intel || !tex || !gal_db || !null_g) {
        g_orig_border_intel_upd(country);
        return;
    }

    const uint32_t un      = static_cast<uint32_t>(n);
    const uint32_t gal_cnt = *reinterpret_cast<const uint32_t*>(gal_db + 0x20u);
    const uint8_t* gal_arr = *reinterpret_cast<const uint8_t* const*>(gal_db + 0x18u);

    auto resolve_gal = [&](uint32_t idx) noexcept -> const uint8_t* {
        if (idx < gal_cnt && gal_arr) {
            const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(gal_arr + static_cast<size_t>(idx) * 16u + 8u);
            if (obj) return obj;
        }
        return null_g;
    };

    // Build present bitset in ONE sequential pass over tex->arr[0..cnt-1] (128B stack for <= 1024 systems)
    uint64_t stack_bits[16]{};
    std::vector<uint64_t> heap_bits;
    uint64_t* bits = stack_bits;
    const uint32_t n_words = (un + 63u) >> 6u;
    if (n_words > 16u) {
        heap_bits.assign(n_words, 0ULL);
        bits = heap_bits.data();
    }

    const uint32_t* tex_arr = *reinterpret_cast<const uint32_t* const*>(tex + 0x50u);
    const int32_t   tex_cnt = *reinterpret_cast<const int32_t*>(tex + 0x5Cu);
    if (tex_cnt > 0 && tex_arr) {
        for (int32_t k = 0; k < tex_cnt; ++k) {
            const uint32_t sid = tex_arr[k];
            const uint32_t idx = sid & 0xFFFFFFu;
            if (idx < un) {
                if (sid == idx) {
                    bits[idx >> 6u] |= (1ULL << (idx & 63u));
                } else {
                    const uint8_t* g = resolve_gal(idx);
                    if (*reinterpret_cast<const uint32_t*>(g + 0x08u) == sid) {
                        bits[idx >> 6u] |= (1ULL << (idx & 63u));
                    }
                }
            }
        }
    }

    // Scan intel[0..n-1] with baseline SSE2 16 bytes/iter: call AddSystem ONLY when intel[i] >= 1 && bit == 0!
    const __m128i v_zero = _mm_setzero_si128();
    uint32_t i = 0u;
    for (; i + 16u <= un; i += 16u) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(intel + i));
        const __m128i eq = _mm_cmpeq_epi8(v, v_zero);
        const uint32_t nz_mask = static_cast<uint32_t>(~_mm_movemask_epi8(eq)) & 0xFFFFu;
        if (nz_mask == 0u) continue;
        const uint32_t pres_mask = static_cast<uint32_t>(bits[i >> 6u] >> (i & 63u)) & 0xFFFFu;
        uint32_t todo = nz_mask & ~pres_mask;
        while (todo != 0u) {
            unsigned long b = 0u;
            _BitScanForward(&b, todo);
            todo &= (todo - 1u);
            DetourBorderAddSystem(tex, resolve_gal(i + static_cast<uint32_t>(b)), 0u);
        }
    }
    for (; i < un; ++i) {
        if (intel[i] >= 1u && ((bits[i >> 6u] >> (i & 63u)) & 1ULL) == 0ULL) {
            DetourBorderAddSystem(tex, resolve_gal(i), 0u);
        }
    }

    thread_local uint32_t t_c9c_intel_acc = 0u;
    BumpStatCold4096(g_stat_c9, t_c9c_intel_acc);
}

void InstallC9c(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_border_add_sys_fn || sigs.near_border_add_sys_fn < 5u) return;

    const uintptr_t fn_addr = host_base + sigs.rva_border_add_sys_fn;

    static constexpr uint8_t kP1[] = {
        0x3Bu, 0x35u, 0,0,0,0, 0x0Fu, 0x83u, 0,0,0,0,
        0x3Bu, 0x35u, 0,0,0,0, 0x0Fu, 0x83u
    };
    static constexpr uint8_t kM1[] = {
        1,1, 0,0,0,0, 1,1, 0,0,0,0,
        1,1, 0,0,0,0, 1,1
    };
    static constexpr uint8_t kP2[] = {
        0x4Cu, 0x8Du, 0x44u, 0x24u, 0x58u,
        0x48u, 0xC1u, 0xFAu, 0x02u,
        0xE8u, 0,0,0,0,
        0x48u, 0x8Bu, 0x05u
    };
    static constexpr uint8_t kM2[] = {
        1,1,1,1,1, 1,1,1,1, 1,0,0,0,0, 1,1,1
    };
    static constexpr uint8_t kP3[] = {
        0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x39u, 0x3Cu, 0x90u, 0x75u, 0x0Eu
    };
    static constexpr uint8_t kM3[] = { 1,1,1, 0,0,0,0, 1,1,1, 1,1 };
    static constexpr uint8_t kP4[] = {
        0x48u, 0x63u, 0x15u, 0,0,0,0,
        0x33u, 0xC0u, 0x85u, 0xD2u,
        0x0Fu, 0x8Eu, 0,0,0,0,
        0x48u, 0x8Bu, 0x35u
    };
    static constexpr uint8_t kM4[] = {
        1,1,1,0,0,0,0, 1,1,1,1, 1,1,0,0,0,0, 1,1,1
    };
    static constexpr uint8_t kP5[] = {
        0x48u, 0x8Du, 0x15u, 0,0,0,0,
        0x48u, 0x8Du, 0x4Bu, 0x34u,
        0xE8u, 0,0,0,0,
        0xC6u, 0x43u, 0x60u, 0x01u
    };
    static constexpr uint8_t kM5[] = {
        1,1,1,0,0,0,0, 1,1,1,1, 1,0,0,0,0, 1,1,1,1
    };

    const uintptr_t h1 = FindPatternInSpan(fn_addr + 0x18u,  0x28u, kP1, kM1, sizeof(kP1));
    const uintptr_t h2 = FindPatternInSpan(fn_addr + 0xC8u,  0x30u, kP2, kM2, sizeof(kP2));
    const uintptr_t h3 = FindPatternInSpan(fn_addr + 0x108u, 0x30u, kP3, kM3, sizeof(kP3));
    const uintptr_t h4 = FindPatternInSpan(fn_addr + 0x1A0u, 0x40u, kP4, kM4, sizeof(kP4));
    const uintptr_t h5 = FindPatternInSpan(fn_addr + 0x2B0u, 0x40u, kP5, kM5, sizeof(kP5));

    uintptr_t grid_cnt_va = 0u, bbox_cnt_va = 0u, ins_va = 0u, bboxes_va = 0u;
    uintptr_t grid_va = 0u, core_cnt_va = 0u, core_arr_va = 0u, core_rect_va = 0u, union_va = 0u;
    if (!h1 || !h2 || !h3 || !h4 || !h5 ||
        !DecodeRel32Target(h1, 6u, 2u, &grid_cnt_va) ||
        !DecodeRel32Target(h1 + 12u, 6u, 2u, &bbox_cnt_va) ||
        !DecodeCallE8Target(h2 + 9u, &ins_va) ||
        !DecodeRel32Target(h2 + 14u, 7u, 3u, &bboxes_va) ||
        !DecodeRel32Target(h3, 7u, 3u, &grid_va) ||
        !DecodeRel32Target(h4, 7u, 3u, &core_cnt_va) ||
        !DecodeRel32Target(h4 + 17u, 7u, 3u, &core_arr_va) ||
        !DecodeRel32Target(h5, 7u, 3u, &core_rect_va) ||
        !DecodeCallE8Target(h5 + 11u, &union_va)) {
        return;
    }

    g_c9c_voronoi_grid_sys_cnt_ptr = reinterpret_cast<const uint32_t*>(grid_cnt_va);
    g_c9c_voronoi_bbox_cnt_ptr     = reinterpret_cast<const uint32_t*>(bbox_cnt_va);
    g_c9c_fn_u32_insert            = reinterpret_cast<FnC9cU32Insert>(ins_va);
    g_c9c_voronoi_bboxes_ptr       = reinterpret_cast<const C9cBBox* const*>(bboxes_va);
    g_c9c_voronoi_grid_ptr         = reinterpret_cast<const uint32_t* const*>(grid_va);
    g_c9c_core_sys_cnt_ptr         = reinterpret_cast<const int32_t*>(core_cnt_va);
    g_c9c_core_sys_arr_ptr         = reinterpret_cast<const uint32_t* const*>(core_arr_va);
    g_c9c_core_rect_ptr            = reinterpret_cast<const int32_t*>(core_rect_va);
    g_c9c_fn_union_rect            = reinterpret_cast<FnC9cUnionRect>(union_va);

    HookFn("C9c.BorderTextureAddSystem",
           host_base,
           sigs.rva_border_add_sys_fn,
           sigs.near_border_add_sys_fn,
           reinterpret_cast<void*>(&DetourBorderAddSystem),
           reinterpret_cast<void**>(&g_orig_border_add_sys));

    if (sigs.rva_border_intel_upd_fn && sigs.near_border_intel_upd_fn >= 5u &&
        sigs.rva_galactic_obj_db && sigs.rva_invalid_galactic_obj) {
        g_c9c_galobj_db_slot   = reinterpret_cast<const uint8_t* const*>(host_base + sigs.rva_galactic_obj_db);
        g_c9c_null_galobj_slot = reinterpret_cast<const uint8_t* const*>(host_base + sigs.rva_invalid_galactic_obj);
        HookFn("C9c.BorderIntelUpdFastSkip",
               host_base,
               sigs.rva_border_intel_upd_fn,
               sigs.near_border_intel_upd_fn,
               reinterpret_cast<void*>(&DetourBorderIntelUpd),
               reinterpret_cast<void**>(&g_orig_border_intel_upd));
    }
}

// CFleet::GetFlagshipDesign (0x00D79490)
// Direct ShipPool lookup + devirtualized CShip::IsValid() (+0x20)
using FnFleetFlagshipDes = void*(__fastcall*)(const uint8_t* fleet);

FnFleetFlagshipDes g_orig_fleet_flagship_des = nullptr;
uintptr_t          g_c9e_ship_pool_slot      = 0u;
uintptr_t          g_c9e_null_ship_slot      = 0u;

void* __fastcall DetourFleetGetFlagshipDesign(const uint8_t* fleet) noexcept {
    if (!fleet || !g_c9e_ship_pool_slot || !g_c9e_null_ship_slot) {
        return g_orig_fleet_flagship_des(fleet);
    }
    if (*reinterpret_cast<const int32_t*>(fleet + 0x32Cu) == 0) {
        thread_local uint32_t t_c9e_empty_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_c9e_empty_acc);
        return nullptr;
    }

    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_c9e_ship_pool_slot);
    const uint32_t* ship_ids = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320u);
    const uint8_t* ship = ResolvePoolHitOnly(pool, ship_ids[0], 0x18u);
    const uint8_t* null_ship = *reinterpret_cast<const uint8_t* const*>(g_c9e_null_ship_slot);
    if (!ship || ship == null_ship) {
        return nullptr;
    }

    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(ship);
    if (g_u11_icf_ret_true_va && *reinterpret_cast<const uintptr_t*>(vtbl + 0x20u) == g_u11_icf_ret_true_va) {
        thread_local uint32_t t_c9e_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_c9e_acc);
        return *reinterpret_cast<void* const*>(ship + 0xA28u);
    }

    using FnShipValid = uint8_t(__fastcall*)(const void*);
    const auto fn_valid = *reinterpret_cast<const FnShipValid*>(vtbl + 0x20u);
    return (fn_valid(ship) != 0u) ? *reinterpret_cast<void* const*>(ship + 0xA28u) : nullptr;
}

void InstallC9e(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;
    if (!sigs.rva_fleet_flagship_des_fn || sigs.near_fleet_flagship_des_fn < 5u) return;
    if (!sigs.rva_icf_ret_true_fn) return;

    const uintptr_t icf_va = host_base + sigs.rva_icf_ret_true_fn;
    uint8_t icf3[3]{};
    if (!eng::patch::SafeReadBytes(icf_va, icf3, 3u) ||
        icf3[0] != 0xB0u || icf3[1] != 0x01u || icf3[2] != 0xC3u) {
        return;
    }
    if (!g_u11_icf_ret_true_va) g_u11_icf_ret_true_va = icf_va;

    const uintptr_t fn_addr = host_base + sigs.rva_fleet_flagship_des_fn;
    static constexpr uint8_t kSpPat[] = { 0x48u, 0x8Bu, 0x15u, 0,0,0,0, 0x48u, 0x85u, 0xD2u };
    static constexpr uint8_t kSpM[]   = { 1,1,1, 0,0,0,0, 1,1,1 };
    static constexpr uint8_t kNsPat[] = {
        0x48u, 0x8Bu, 0x1Du, 0,0,0,0,
        0x48u, 0x8Bu, 0x03u, 0x48u, 0x8Bu, 0xCBu, 0xFFu, 0x50u, 0x20u
    };
    static constexpr uint8_t kNsM[]   = { 1,1,1, 0,0,0,0, 1,1,1, 1,1,1, 1,1,1 };
    static constexpr uint8_t kDesPat[] = { 0x48u, 0x8Bu, 0x83u, 0x28u, 0x0Au, 0x00u, 0x00u };
    static constexpr uint8_t kDesM[]   = { 1,1,1,1,1,1,1 };

    const uintptr_t h_sp  = FindPatternInSpan(fn_addr + 0x06u, 0x20u, kSpPat, kSpM, sizeof(kSpPat));
    const uintptr_t h_ns  = FindPatternInSpan(fn_addr + 0x40u, 0x28u, kNsPat, kNsM, sizeof(kNsPat));
    const uintptr_t h_des = FindPatternInSpan(fn_addr + 0x55u, 0x20u, kDesPat, kDesM, sizeof(kDesPat));
    if (!h_sp || !h_ns || !h_des ||
        !DecodeRel32Target(h_sp, 7u, 3u, &g_c9e_ship_pool_slot) ||
        !DecodeRel32Target(h_ns, 7u, 3u, &g_c9e_null_ship_slot)) {
        return;
    }

    if (!VerifyNullObjReturnsFalse(g_c9e_null_ship_slot, 0x00u, 0x20u, icf_va)) {
        return;
    }

    HookFn("C9e.FleetGetFlagshipDesign",
           host_base,
           sigs.rva_fleet_flagship_des_fn,
           sigs.near_fleet_flagship_des_fn,
           reinterpret_cast<void*>(&DetourFleetGetFlagshipDesign),
           reinterpret_cast<void**>(&g_orig_fleet_flagship_des));
}

// Sector Hyperlane FIFO BFS (0x00A566D0 / 0x00A57070): TLS gen-stamped FIFO with exact hop parity.
using FnSectorBfs = uint16_t(__fastcall*)(const uint8_t* start_sys,
                                          const uint8_t* goal_sys,
                                          uint16_t* out_fail_slot,
                                          const uint32_t* p_country_id,
                                          const uint8_t* const* p_sector_ptr,
                                          const uint16_t* p_max_hops);

FnSectorBfs g_orig_sector_bfs_exact   = nullptr;
FnSectorBfs g_orig_sector_bfs_free    = nullptr;
uintptr_t   g_secbfs_galobj_pool_slot = 0u;
uintptr_t   g_secbfs_null_galobj_slot = 0u;

struct SectorBfsQueueItem {
    const uint8_t* sys  = nullptr;
    uint16_t       dist = 0u;
    uint16_t       pad[3]{};
};

struct SectorBfsTlsScratch {
    std::vector<uint32_t>           vis_gen;
    std::vector<SectorBfsQueueItem> queue;
    uint32_t                        cur_gen = 0u;

    inline bool Prepare(size_t n) noexcept {
        if (vis_gen.size() < n) {
            try {
                vis_gen.assign(n, 0u);
                cur_gen = 0u;
            } catch (...) {
                return false;
            }
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::memset(vis_gen.data(), 0, vis_gen.size() * sizeof(uint32_t));
            cur_gen = 1u;
        }
        queue.clear();
        return true;
    }
};

thread_local SectorBfsTlsScratch t_secbfs_scratch;
thread_local bool                t_secbfs_in_use = false;

template <bool kExactSector>
uint16_t RunSectorBfsFast(const uint8_t* start_sys,
                          const uint8_t* goal_sys,
                          uint16_t* out_fail_slot,
                          const uint32_t* p_country_id,
                          const uint8_t* const* p_sector_ptr,
                          const uint16_t* p_max_hops,
                          FnSectorBfs orig_fn) noexcept {
    if (!start_sys || !goal_sys || !out_fail_slot || !p_country_id || !p_sector_ptr || !p_max_hops ||
        !g_secbfs_galobj_pool_slot || !g_secbfs_null_galobj_slot || t_secbfs_in_use) {
        return orig_fn(start_sys, goal_sys, out_fail_slot, p_country_id, p_sector_ptr, p_max_hops);
    }

    const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_secbfs_galobj_pool_slot);
    if (!db) {
        return orig_fn(start_sys, goal_sys, out_fail_slot, p_country_id, p_sector_ptr, p_max_hops);
    }
    const int32_t max_plus_1 = *reinterpret_cast<const int32_t*>(db + 0x24u) + 1;
    if (max_plus_1 <= 0) {
        *out_fail_slot = 0xFFFFu;
        return 0xFFFFu;
    }

    const uint32_t start_idx = *reinterpret_cast<const uint32_t*>(start_sys + 0x08u) & 0xFFFFFFu;
    if (static_cast<int32_t>(start_idx) >= max_plus_1) {
        *out_fail_slot = 0xFFFFu;
        return 0xFFFFu;
    }
    if (start_sys == goal_sys) {
        return 0u;
    }

    t_secbfs_in_use = true;
    if (!t_secbfs_scratch.Prepare(static_cast<size_t>(max_plus_1))) {
        t_secbfs_in_use = false;
        return orig_fn(start_sys, goal_sys, out_fail_slot, p_country_id, p_sector_ptr, p_max_hops);
    }

    const uint32_t  target_cid = *p_country_id;
    const uint8_t*  sec_ptr    = *p_sector_ptr;
    const uint32_t  target_sid = sec_ptr ? *reinterpret_cast<const uint32_t*>(sec_ptr + 0x08u) : 0xFFFFFFFFu;
    const uint16_t  max_hops   = *p_max_hops;
    const uint8_t*  null_sys   = *reinterpret_cast<const uint8_t* const*>(g_secbfs_null_galobj_slot);
    const uint32_t  gen        = t_secbfs_scratch.cur_gen;
    uint32_t* const vis        = t_secbfs_scratch.vis_gen.data();

    vis[start_idx] = gen;
    t_secbfs_scratch.queue.push_back(SectorBfsQueueItem{ start_sys, 0u, { 0u, 0u, 0u } });

    size_t head = 0u;
    while (head < t_secbfs_scratch.queue.size()) {
        const SectorBfsQueueItem cur = t_secbfs_scratch.queue[head++];
        // Vanilla expands nodes while cur.dist <= max_hops (so goal at max_hops+1 returns max_hops+1).
        if (cur.dist > max_hops) continue;

        const int32_t  edge_cnt = *reinterpret_cast<const int32_t*>(cur.sys + 0x65Cu);
        if (edge_cnt <= 0) continue;
        const uint8_t* edges = *reinterpret_cast<const uint8_t* const*>(cur.sys + 0x650u);
        if (!edges) continue;

        const uint16_t next_dist = static_cast<uint16_t>(cur.dist + 1u);
        for (int32_t k = 0; k < edge_cnt; ++k) {
            const uint32_t h  = *reinterpret_cast<const uint32_t*>(edges + static_cast<size_t>(k) * 0x20u + 0x08u);
            const uint8_t* nb = ResolvePoolHitOnly(db, h, 0x08u);
            if (!nb) nb = null_sys;
            if (!nb) continue;

            const uint32_t nb_idx = *reinterpret_cast<const uint32_t*>(nb + 0x08u) & 0xFFFFFFu;
            if (static_cast<int32_t>(nb_idx) >= max_plus_1) continue;
            if (vis[nb_idx] == gen) continue;

            if (*reinterpret_cast<const uint32_t*>(nb + 0x1598u) != target_cid) continue;
            const uint32_t nb_sec = *reinterpret_cast<const uint32_t*>(nb + 0x644u);
            if constexpr (kExactSector) {
                if (nb_sec != target_sid) continue;
            } else {
                if (nb_sec != 0xFFFFFFFFu && nb_sec != target_sid) continue;
            }

            if (nb == goal_sys) {
                t_secbfs_in_use = false;
                thread_local uint32_t t_sbfs_acc = 0u;
                BumpStatCold4096(g_stat_n12b, t_sbfs_acc);
                return next_dist;
            }

            vis[nb_idx] = gen;
            if (next_dist <= max_hops) {
                try {
                    t_secbfs_scratch.queue.push_back(SectorBfsQueueItem{ nb, next_dist, { 0u, 0u, 0u } });
                } catch (...) {
                    t_secbfs_in_use = false;
                    return orig_fn(start_sys, goal_sys, out_fail_slot, p_country_id, p_sector_ptr, p_max_hops);
                }
            }
        }
    }

    t_secbfs_in_use = false;
    thread_local uint32_t t_sbfs_miss_acc = 0u;
    BumpStatCold4096(g_stat_n12b, t_sbfs_miss_acc);
    *out_fail_slot = 0xFFFFu;
    return 0xFFFFu;
}

uint16_t __fastcall DetourSectorBfsExact(const uint8_t* start_sys,
                                         const uint8_t* goal_sys,
                                         uint16_t* out_fail_slot,
                                         const uint32_t* p_country_id,
                                         const uint8_t* const* p_sector_ptr,
                                         const uint16_t* p_max_hops) noexcept {
    return RunSectorBfsFast<true>(start_sys, goal_sys, out_fail_slot, p_country_id, p_sector_ptr, p_max_hops,
                                  g_orig_sector_bfs_exact);
}

uint16_t __fastcall DetourSectorBfsFree(const uint8_t* start_sys,
                                        const uint8_t* goal_sys,
                                        uint16_t* out_fail_slot,
                                        const uint32_t* p_country_id,
                                        const uint8_t* const* p_sector_ptr,
                                        const uint16_t* p_max_hops) noexcept {
    return RunSectorBfsFast<false>(start_sys, goal_sys, out_fail_slot, p_country_id, p_sector_ptr, p_max_hops,
                                   g_orig_sector_bfs_free);
}

// Galaxy Dijkstra (0x0083E140 / 0x0083EC10): TLS scratch preserving 32B node layout for 0x0849D70.
struct GDijkNode32 {
    const uint8_t* sys_ptr    = nullptr;
    GDijkNode32*   parent_ptr = nullptr;
    int64_t        cost       = 0;
    int32_t        is_bypass  = 0;
    int32_t        pad        = 0;
};
static_assert(sizeof(GDijkNode32) == 32u, "GDijkNode32 must match vanilla 32B node layout");

struct GDijkMeta {
    uint32_t gen   = 0u;
    uint16_t depth = 0u;
    uint8_t  state = 0u; // 0=unvisited, 1=open, 2=closed
    uint8_t  pad   = 0u;
};

struct GDijkTlsWorkspace {
    std::vector<GDijkMeta>                         meta;
    std::vector<GDijkNode32>                       nodes;
    eng::algo::Indexed4AryHeap<int64_t, uint32_t>  heap;
    uint32_t                                       cur_gen = 0u;

    inline bool Prepare(size_t n) noexcept {
        if (meta.size() < n) {
            try {
                meta.assign(n, GDijkMeta{});
                nodes.resize(n);
                heap.ResizeIndex(n);
                heap.ReserveHeap(n + 16u);
                cur_gen = 0u;
            } catch (...) {
                return false;
            }
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            for (size_t i = 0u; i < meta.size(); ++i) meta[i].gen = 0u;
            cur_gen = 1u;
        }
        heap.BeginEpoch();
        return true;
    }

    __forceinline void Push(int32_t idx, int64_t cost) {
        heap.PushOrDecrease(static_cast<uint32_t>(idx), cost);
    }

    __forceinline void DecreaseKey(int32_t idx, int64_t new_cost) noexcept {
        heap.PushOrDecrease(static_cast<uint32_t>(idx), new_cost);
    }

    __forceinline int32_t PopMin() noexcept {
        return static_cast<int32_t>(heap.Pop().id);
    }
};

thread_local GDijkTlsWorkspace t_gdijk_ws;
thread_local bool              t_gdijk_in_use = false;

using FnGalaxyDijkstra   = void*(__fastcall*)(void* out_16b,
                                              const uint8_t* start_sys,
                                              const uint8_t* goal_sys,
                                              void* arg4_recon,
                                              const void* filter_ctx,
                                              void* arg6_recon,
                                              void* arg7_recon);
using FnGDijkCollectBp   = void(__fastcall*)(const uint8_t* cur_sys);
using FnGDijkEdgeFilter  = int32_t(__fastcall*)(const GDijkNode32* cur_node,
                                                const uint8_t* nb_sys,
                                                int32_t edge_idx,
                                                const void* filter_ctx);
using FnGDijkEdgeCost    = int64_t*(__fastcall*)(int64_t* out_cost,
                                                 const uint8_t* cur_sys,
                                                 const uint8_t* nb_sys,
                                                 int32_t edge_idx);
using FnGDijkReconstruct = void*(__fastcall*)(void* out_16b,
                                              const GDijkNode32* goal_node,
                                              uintptr_t unused_r8,
                                              void* arg4_recon,
                                              uintptr_t unused_arg5,
                                              void* arg6_recon,
                                              void* arg7_recon);

FnGalaxyDijkstra   g_orig_galaxy_dijkstra_w   = nullptr;
FnGalaxyDijkstra   g_orig_galaxy_dijkstra_u   = nullptr;
FnGDijkCollectBp   g_gdijk_fn_collect_bp      = nullptr;
FnGDijkEdgeFilter  g_gdijk_fn_edge_filter     = nullptr;
FnGDijkEdgeCost    g_gdijk_fn_edge_cost       = nullptr;
FnGDijkReconstruct g_gdijk_fn_reconstruct     = nullptr;
uintptr_t          g_gdijk_galobj_pool_slot   = 0u;
uintptr_t          g_gdijk_null_galobj_slot   = 0u;
uintptr_t          g_gdijk_bypass_pool_slot   = 0u;
uintptr_t          g_gdijk_null_bypass_slot   = 0u;
uint32_t           g_gdijk_tls_bp_off         = 0u;

__forceinline void* WriteGDijkFailOut(void* out_16b) noexcept {
    auto* p = reinterpret_cast<uint8_t*>(out_16b);
    *reinterpret_cast<int64_t*>(p)       = -100000LL;
    *reinterpret_cast<uint16_t*>(p + 8u) = 0xFFFFu;
    *reinterpret_cast<uint16_t*>(p + 10u) = 0u;
    *reinterpret_cast<uint32_t*>(p + 12u) = 0u;
    return out_16b;
}

template <bool kWeighted>
void* RunGalaxyDijkstraFast(void* out_16b,
                            const uint8_t* start_sys,
                            const uint8_t* goal_sys,
                            void* arg4_recon,
                            const void* filter_ctx,
                            void* arg6_recon,
                            void* arg7_recon,
                            FnGalaxyDijkstra orig_fn) noexcept {
    if (!out_16b || !start_sys || !goal_sys || t_gdijk_in_use ||
        !g_gdijk_galobj_pool_slot || !g_gdijk_null_galobj_slot ||
        !g_gdijk_bypass_pool_slot || !g_gdijk_null_bypass_slot ||
        !g_gdijk_fn_collect_bp || !g_gdijk_fn_edge_filter ||
        !g_gdijk_fn_reconstruct || (kWeighted && !g_gdijk_fn_edge_cost) ||
        g_gdijk_tls_bp_off == 0u) {
        return orig_fn(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx, arg6_recon, arg7_recon);
    }

    const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_gdijk_galobj_pool_slot);
    if (!db) {
        return orig_fn(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx, arg6_recon, arg7_recon);
    }
    const int32_t max_plus_1 = *reinterpret_cast<const int32_t*>(db + 0x24u) + 1;
    if (max_plus_1 <= 0) return WriteGDijkFailOut(out_16b);

    const uint32_t start_idx = *reinterpret_cast<const uint32_t*>(start_sys + 0x08u) & 0xFFFFFFu;
    if (static_cast<int32_t>(start_idx) >= max_plus_1) {
        return WriteGDijkFailOut(out_16b);
    }

    t_gdijk_in_use = true;
    if (!t_gdijk_ws.Prepare(static_cast<size_t>(max_plus_1))) {
        t_gdijk_in_use = false;
        return orig_fn(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx, arg6_recon, arg7_recon);
    }

    const uint32_t gen = t_gdijk_ws.cur_gen;
    GDijkMeta*   const meta  = t_gdijk_ws.meta.data();
    GDijkNode32* const nodes = t_gdijk_ws.nodes.data();

    nodes[start_idx] = GDijkNode32{ start_sys, nullptr, 0LL, 0, 0 };
    meta[start_idx]  = GDijkMeta{ gen, 0u, 1u, 0u };
    try {
        t_gdijk_ws.Push(static_cast<int32_t>(start_idx), 0LL);
    } catch (...) {
        t_gdijk_in_use = false;
        return orig_fn(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx, arg6_recon, arg7_recon);
    }

    const uint8_t* const null_sys = *reinterpret_cast<const uint8_t* const*>(g_gdijk_null_galobj_slot);
    const uint8_t* const bp_pool  = *reinterpret_cast<const uint8_t* const*>(g_gdijk_bypass_pool_slot);
    const uint8_t* const null_bp  = *reinterpret_cast<const uint8_t* const*>(g_gdijk_null_bypass_slot);

    while (!t_gdijk_ws.heap.Empty()) {
        const int32_t cur_idx = t_gdijk_ws.PopMin();
        meta[cur_idx].state = 2u;
        GDijkNode32* const cur_node = &nodes[cur_idx];
        const uint8_t* const cur_sys = cur_node->sys_ptr;

        if (cur_sys == goal_sys) {
            g_gdijk_fn_reconstruct(out_16b, cur_node, 0u, arg4_recon, 0u, arg6_recon, arg7_recon);
            t_gdijk_in_use = false;
            thread_local uint32_t t_gdijk_acc = 0u;
            BumpStatCold4096(g_stat_n12b, t_gdijk_acc);
            return out_16b;
        }

        const int32_t   num_hl   = *reinterpret_cast<const int32_t*>(cur_sys + 0x65Cu);
        const uint8_t*  hl_edges = (num_hl > 0) ? *reinterpret_cast<const uint8_t* const*>(cur_sys + 0x650u) : nullptr;
        int32_t         num_bp   = 0;
        const uint32_t* bp_ids   = nullptr;

        if (*reinterpret_cast<const int32_t*>(cur_sys + 0x67Cu) != 0) {
            g_gdijk_fn_collect_bp(cur_sys);
            const uint8_t* const* tls_arr = reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58u));
            if (tls_arr && tls_arr[0]) {
                const uint8_t* tls_bp = tls_arr[0] + g_gdijk_tls_bp_off;
                num_bp = *reinterpret_cast<const int32_t*>(tls_bp + 0x14u);
                if (num_bp > 0) bp_ids = *reinterpret_cast<const uint32_t* const*>(tls_bp + 0x08u);
            }
        }

        const int32_t  total_edges = num_hl + num_bp;
        const uint16_t next_depth  = static_cast<uint16_t>(meta[cur_idx].depth + 1u);
        const int64_t  cur_cost    = cur_node->cost;

        for (int32_t e = 0; e < total_edges; ++e) {
            const uint8_t* nb_sys = nullptr;
            if (e < num_hl) {
                if (!hl_edges) continue;
                const uint32_t h = *reinterpret_cast<const uint32_t*>(hl_edges + static_cast<size_t>(e) * 0x20u + 0x08u);
                nb_sys = ResolvePoolHitOnly(db, h, 0x08u);
                if (!nb_sys) nb_sys = null_sys;
            } else {
                if (!bp_ids) continue;
                const uint32_t bp_h = bp_ids[e - num_hl];
                const uint8_t* bp   = ResolvePoolHitOnly(bp_pool, bp_h, 0x08u);
                if (!bp) bp = null_bp;
                if (!bp) continue;
                const uint32_t sys_h = *reinterpret_cast<const uint32_t*>(bp + 0x78u);
                nb_sys = ResolvePoolHitOnly(db, sys_h, 0x08u);
                if (!nb_sys) nb_sys = null_sys;
            }
            if (!nb_sys) continue;

            const uint32_t nb_idx = *reinterpret_cast<const uint32_t*>(nb_sys + 0x08u) & 0xFFFFFFu;
            if (static_cast<int32_t>(nb_idx) >= max_plus_1) continue;

            GDijkMeta& nb_meta = meta[nb_idx];
            const uint8_t nb_st = (nb_meta.gen == gen) ? nb_meta.state : 0u;
            if (nb_st == 2u) continue;

            // Fast inline filter: 0x084A3E0 returns 0 immediately when (e < num_hl && cur_sys != nb_sys)
            if (e >= num_hl || cur_sys == nb_sys) {
                const int32_t fres = g_gdijk_fn_edge_filter(cur_node, nb_sys, e, filter_ctx);
                if (fres == 1) continue;
                if (fres == 2) {
                    nb_meta.gen   = gen;
                    nb_meta.state = 2u;
                    continue;
                }
            }

            int64_t edge_cost = 100000LL;
            if constexpr (kWeighted) {
                g_gdijk_fn_edge_cost(&edge_cost, cur_sys, nb_sys, e);
            }
            const int64_t new_cost = cur_cost + edge_cost;
            GDijkNode32* const nb_node = &nodes[nb_idx];

            if (nb_st == 1u) {
                if (new_cost < nb_node->cost ||
                    (new_cost == nb_node->cost && next_depth < nb_meta.depth)) {
                    nb_node->parent_ptr = cur_node;
                    nb_node->cost       = new_cost;
                    nb_node->is_bypass  = (e >= num_hl) ? 1 : 0;
                    nb_meta.depth       = next_depth;
                    t_gdijk_ws.DecreaseKey(static_cast<int32_t>(nb_idx), new_cost);
                }
            } else {
                nb_node->sys_ptr    = nb_sys;
                nb_node->parent_ptr = cur_node;
                nb_node->cost       = new_cost;
                nb_node->is_bypass  = (e >= num_hl) ? 1 : 0;
                nb_node->pad        = 0;
                nb_meta.gen         = gen;
                nb_meta.state       = 1u;
                nb_meta.depth       = next_depth;
                try {
                    t_gdijk_ws.Push(static_cast<int32_t>(nb_idx), new_cost);
                } catch (...) {
                    t_gdijk_in_use = false;
                    return orig_fn(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx, arg6_recon, arg7_recon);
                }
            }
        }
    }

    t_gdijk_in_use = false;
    thread_local uint32_t t_gdijk_fail_acc = 0u;
    BumpStatCold4096(g_stat_n12b, t_gdijk_fail_acc);
    return WriteGDijkFailOut(out_16b);
}

void* __fastcall DetourGalaxyDijkstraW(void* out_16b,
                                       const uint8_t* start_sys,
                                       const uint8_t* goal_sys,
                                       void* arg4_recon,
                                       const void* filter_ctx,
                                       void* arg6_recon,
                                       void* arg7_recon) noexcept {
    return RunGalaxyDijkstraFast<true>(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx,
                                       arg6_recon, arg7_recon, g_orig_galaxy_dijkstra_w);
}

void* __fastcall DetourGalaxyDijkstraU(void* out_16b,
                                       const uint8_t* start_sys,
                                       const uint8_t* goal_sys,
                                       void* arg4_recon,
                                       const void* filter_ctx,
                                       void* arg6_recon,
                                       void* arg7_recon) noexcept {
    return RunGalaxyDijkstraFast<false>(out_16b, start_sys, goal_sys, arg4_recon, filter_ctx,
                                        arg6_recon, arg7_recon, g_orig_galaxy_dijkstra_u);
}

// Colony species collection (0x007C8C80) & Planet BestHab (0x00B25A90) TLS ParFor memos.
using FnCollectColSpecies   = int32_t(__fastcall*)(const uint8_t* country, int32_t buf_cap, const uint8_t** out_buf);
using FnCollectOwnedColSp   = int32_t(__fastcall*)(const uint8_t* country, int32_t buf_cap, const uint8_t** out_buf, uint8_t flag);
using FnCanColonizeRule     = uint8_t(__fastcall*)(const uint8_t* game_rules, const uint8_t* country, const uint8_t* sp, uint8_t flag);
using FnCalcHabFull7        = int64_t*(__fastcall*)(int64_t* out_hab, const uint8_t* sp, const uint8_t* planet,
                                                    const uint8_t* country, const uint8_t* planet_class,
                                                    void* arg6, void* arg7);
using FnPlanetBestHab       = int64_t*(__fastcall*)(int64_t* out_hab, const uint8_t* country, const uint8_t* planet,
                                                    const uint8_t* planet_class, const uint8_t** out_best_species,
                                                    uint8_t include_non_owned);

FnCollectColSpecies g_orig_collect_col_species    = nullptr;
FnCollectOwnedColSp g_pbest_fn_collect_owned_sp   = nullptr;
FnCanColonizeRule   g_pbest_fn_can_colonize_rule  = nullptr;
FnCalcHabFull7      g_pbest_fn_calc_hab_full      = nullptr;
FnPlanetBestHab     g_orig_planet_best_hab        = nullptr;
uintptr_t           g_pbest_min_hab_slot          = 0u;
uintptr_t           g_pbest_gamestate_slot        = 0u;
uintptr_t           g_pbest_null_species_slot     = 0u;
uintptr_t           g_pbest_gamerules_slot        = 0u;
uint32_t            g_pbest_can_col_vtbl_off      = 0u;

struct ColSpMemoSlot {
    uint64_t                    epoch      = 0u;
    uint32_t                    country_id = 0u;
    int32_t                     buf_cap    = 0;
    std::vector<const uint8_t*> items;
};

struct ColSpTlsMemo {
    static constexpr uint32_t kSlots = 128u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    ColSpMemoSlot* slots = nullptr;
    ~ColSpTlsMemo() noexcept { delete[] slots; slots = nullptr; }
    __forceinline ColSpMemoSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) ColSpMemoSlot[kSlots]();
        return slots;
    }
};
thread_local ColSpTlsMemo t_col_sp_all_memo;
thread_local ColSpTlsMemo t_col_sp_owned_memo;

int32_t __fastcall DetourCollectColSpecies(const uint8_t* country, int32_t buf_cap, const uint8_t** out_buf) noexcept {
    if (country && out_buf && buf_cap > 0 && stellaris_deep::IsInReadOnlyParForContext()) {
        if (ColSpMemoSlot* tbl = t_col_sp_all_memo.Ensure()) {
            const uint64_t ep  = GetHostileCacheEpoch();
            const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + 0x20u);
            ColSpMemoSlot& e = tbl[static_cast<uint32_t>(MixHash64(cid)) & ColSpTlsMemo::kMask];
            if (e.epoch == ep && e.country_id == cid && e.buf_cap == buf_cap) {
                const int32_t n = static_cast<int32_t>(e.items.size());
                if (n > 0) std::memcpy(out_buf, e.items.data(), static_cast<size_t>(n) * sizeof(const uint8_t*));
                thread_local uint32_t t_cs_acc = 0u;
                BumpStatCold4096(g_stat_n15, t_cs_acc);
                return n;
            }
            const int32_t n = g_orig_collect_col_species(country, buf_cap, out_buf);
            if (n >= 0 && n <= buf_cap) {
                try {
                    e.items.assign(out_buf, out_buf + n);
                    e.epoch      = ep;
                    e.country_id = cid;
                    e.buf_cap    = buf_cap;
                } catch (...) {
                    e.epoch = 0u;
                }
            }
            return n;
        }
    }
    return g_orig_collect_col_species(country, buf_cap, out_buf);
}

struct BestHabMemoEntry {
    uint64_t       epoch     = 0u;
    uint32_t       cid       = 0u;
    uint8_t        inc_non   = 0u;
    uint8_t        pad[3]{};
    const uint8_t* planet    = nullptr;
    const uint8_t* eff_pc    = nullptr;
    int64_t        best_hab  = 0;
    const uint8_t* best_sp   = nullptr;
};

struct BestHabTlsMemo {
    static constexpr uint32_t kSlots = 2048u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    BestHabMemoEntry* slots = nullptr;
    ~BestHabTlsMemo() noexcept { delete[] slots; slots = nullptr; }
    __forceinline BestHabMemoEntry* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) BestHabMemoEntry[kSlots]();
        return slots;
    }
};
thread_local BestHabTlsMemo              t_pbest_memo;
thread_local std::vector<const uint8_t*> t_pbest_sp_buf;
thread_local bool                        t_pbest_buf_in_use = false;

int64_t* __fastcall DetourPlanetBestHab(int64_t* out_hab,
                                        const uint8_t* country,
                                        const uint8_t* planet,
                                        const uint8_t* planet_class,
                                        const uint8_t** out_best_species,
                                        uint8_t include_non_owned) noexcept {
    if (!out_hab || !country || !planet || !planet_class ||
        !g_pbest_min_hab_slot || !g_pbest_gamestate_slot || !g_pbest_null_species_slot ||
        !g_pbest_gamerules_slot || !g_pbest_can_col_vtbl_off || !g_pbest_fn_collect_owned_sp ||
        !g_pbest_fn_can_colonize_rule || !g_pbest_fn_calc_hab_full) {
        return g_orig_planet_best_hab(out_hab, country, planet, planet_class, out_best_species, include_non_owned);
    }

    // Hoist planet_class->IsValid() outside the species loop
    const uint8_t* eff_pc = VCallIsValidAt(planet_class)
        ? planet_class
        : *reinterpret_cast<const uint8_t* const*>(planet + 0x128u);

    const bool in_pf = stellaris_deep::IsInReadOnlyParForContext();
    uint64_t   ep    = 0u;
    uint32_t   cid   = 0u;
    BestHabMemoEntry* memo_slot = nullptr;

    if (in_pf) {
        ep  = GetHostileCacheEpoch();
        cid = *reinterpret_cast<const uint32_t*>(country + 0x20u);
        if (BestHabMemoEntry* tbl = t_pbest_memo.Ensure()) {
            const uint64_t h = MixHash64(reinterpret_cast<uintptr_t>(planet) ^
                                         (static_cast<uint64_t>(cid) << 32u) ^
                                         (static_cast<uint64_t>(include_non_owned) << 1u)) ^
                               MixHash64(reinterpret_cast<uintptr_t>(eff_pc));
            memo_slot = &tbl[static_cast<uint32_t>(h) & BestHabTlsMemo::kMask];
            if (memo_slot->epoch == ep && memo_slot->cid == cid &&
                memo_slot->planet == planet && memo_slot->eff_pc == eff_pc &&
                memo_slot->inc_non == include_non_owned) {
                *out_hab = memo_slot->best_hab;
                if (out_best_species) *out_best_species = memo_slot->best_sp;
                thread_local uint32_t t_pb_acc = 0u;
                BumpStatCold4096(g_stat_n15, t_pb_acc);
                return out_hab;
            }
        }
    }

    const int64_t  min_hab  = *reinterpret_cast<const int64_t*>(g_pbest_min_hab_slot);
    const uint8_t* gs       = *reinterpret_cast<const uint8_t* const*>(g_pbest_gamestate_slot);
    const int32_t  sp_cap   = gs ? *reinterpret_cast<const int32_t*>(gs + 0x204u) : 0;
    const uint8_t* null_sp  = *reinterpret_cast<const uint8_t* const*>(g_pbest_null_species_slot);
    const uint8_t* rules    = *reinterpret_cast<const uint8_t* const*>(g_pbest_gamerules_slot);

    *out_hab = -100000LL;
    if (out_best_species) *out_best_species = null_sp;

    const uint8_t** sp_ptr = nullptr;
    int32_t         sp_cnt = 0;

    std::vector<const uint8_t*> local_buf;
    const bool use_tls = !t_pbest_buf_in_use;
    if (use_tls) t_pbest_buf_in_use = true;
    std::vector<const uint8_t*>& sp_buf = use_tls ? t_pbest_sp_buf : local_buf;

    if (sp_cap > 0) {
        bool got_from_memo = false;
        if (in_pf && include_non_owned == 0u) {
            if (ColSpMemoSlot* tbl = t_col_sp_owned_memo.Ensure()) {
                ColSpMemoSlot& ce = tbl[static_cast<uint32_t>(MixHash64(cid)) & ColSpTlsMemo::kMask];
                if (ce.epoch == ep && ce.country_id == cid && ce.buf_cap == sp_cap) {
                    sp_cnt        = static_cast<int32_t>(ce.items.size());
                    sp_ptr        = sp_cnt > 0 ? ce.items.data() : nullptr;
                    got_from_memo = true;
                }
            }
        }
        if (!got_from_memo) {
            try {
                if (sp_buf.size() < static_cast<size_t>(sp_cap)) {
                    sp_buf.resize(static_cast<size_t>(sp_cap));
                }
            } catch (...) {
                if (use_tls) t_pbest_buf_in_use = false;
                return g_orig_planet_best_hab(out_hab, country, planet, planet_class, out_best_species, include_non_owned);
            }
            std::memset(sp_buf.data(), 0, static_cast<size_t>(sp_cap) * sizeof(const uint8_t*));
            if (include_non_owned != 0u) {
                sp_cnt = DetourCollectColSpecies(country, sp_cap, sp_buf.data());
            } else {
                sp_cnt = g_pbest_fn_collect_owned_sp(country, sp_cap, sp_buf.data(), 0u);
                if (in_pf && sp_cnt >= 0 && sp_cnt <= sp_cap) {
                    if (ColSpMemoSlot* tbl = t_col_sp_owned_memo.Ensure()) {
                        ColSpMemoSlot& ce = tbl[static_cast<uint32_t>(MixHash64(cid)) & ColSpTlsMemo::kMask];
                        try {
                            ce.items.assign(sp_buf.data(), sp_buf.data() + sp_cnt);
                            ce.epoch      = ep;
                            ce.country_id = cid;
                            ce.buf_cap    = sp_cap;
                        } catch (...) {
                            ce.epoch = 0u;
                        }
                    }
                }
            }
            sp_ptr = sp_buf.data();
        }
    }

    int64_t        best_hab = -100000LL;
    const uint8_t* best_sp  = null_sp;

    if (sp_cnt > 0 && sp_ptr) {
        using FnPlanetCanColSp = uint8_t(__fastcall*)(const uint8_t* planet_this, uint32_t sp_id, uint8_t flag);
        const uintptr_t pvtbl  = *reinterpret_cast<const uintptr_t*>(planet);
        const auto fn_can_col  = *reinterpret_cast<const FnPlanetCanColSp*>(pvtbl + g_pbest_can_col_vtbl_off);
        for (int32_t i = 0; i < sp_cnt; ++i) {
            const uint8_t* sp = sp_ptr[i];
            if (!sp) continue;
            if (fn_can_col(planet, *reinterpret_cast<const uint32_t*>(sp + 0x10u), 0u) == 0u) continue;
            if (g_pbest_fn_can_colonize_rule(rules, country, sp, 0u) == 0u) continue;
            int64_t tmp_hab = 0;
            g_pbest_fn_calc_hab_full(&tmp_hab, sp, planet, country, eff_pc, nullptr, nullptr);
            if (tmp_hab > best_hab) {
                best_hab = tmp_hab;
                best_sp  = sp;
            }
        }
    }

    if (best_hab < min_hab) best_hab = min_hab;
    *out_hab = best_hab;
    if (out_best_species) *out_best_species = best_sp;

    if (memo_slot) {
        memo_slot->epoch    = ep;
        memo_slot->cid      = cid;
        memo_slot->inc_non  = include_non_owned;
        memo_slot->planet   = planet;
        memo_slot->eff_pc   = eff_pc;
        memo_slot->best_hab = best_hab;
        memo_slot->best_sp  = best_sp;
    }

    if (use_tls) t_pbest_buf_in_use = false;
    thread_local uint32_t t_pb_run_acc = 0u;
    BumpStatCold4096(g_stat_n15, t_pb_run_acc);
    return out_hab;
}

void InstallEndgamePathAndColony(uintptr_t host_base, bool enable_path, bool enable_colony) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    if (enable_path &&
        sigs.rva_sector_bfs_exact_fn && sigs.near_sector_bfs_exact_fn >= 5u &&
        sigs.rva_sector_bfs_free_fn && sigs.near_sector_bfs_free_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_sector_bfs_exact_fn;
        // +0x34: 4C 8B 25 <g_GalacticObjPool> 45 8B 4C 24 24
        static constexpr uint8_t kDbPat[]  = { 0x4Cu, 0x8Bu, 0x25u, 0,0,0,0, 0x45u, 0x8Bu, 0x4Cu, 0x24u, 0x24u };
        static constexpr uint8_t kDbMask[] = { 1,1,1, 0,0,0,0, 1,1,1,1,1 };
        const uintptr_t h_db = FindPatternInSpan(fn_addr + 0x20u, 0x30u, kDbPat, kDbMask, sizeof(kDbPat));
        uintptr_t null_gal_va = g_u11_null_galobj_slot;
        if (!null_gal_va) {
            // Fallback: decode g_NullGalacticObj from SectorBfsExact body (`48 8B 05/0D/15/1D/35 <disp>` after cmp [r+8], edx)
            static constexpr uint8_t kNgPat[]  = { 0x39u, 0x42u, 0x08u, 0x74u, 0x07u, 0x48u, 0x8Bu, 0x15u };
            static constexpr uint8_t kNgMask[] = { 1,1,1, 1,1, 1,1,1 };
            const uintptr_t h_ng = FindPatternInSpan(fn_addr + 0x500u, 0x220u, kNgPat, kNgMask, sizeof(kNgPat));
            if (h_ng) DecodeRel32Target(h_ng + 5u, 7u, 3u, &null_gal_va);
        }
        if (h_db && null_gal_va && DecodeRel32Target(h_db, 7u, 3u, &g_secbfs_galobj_pool_slot)) {
            g_secbfs_null_galobj_slot = null_gal_va;
            HookFn("Path.SectorBfsExact",
                   host_base,
                   sigs.rva_sector_bfs_exact_fn,
                   sigs.near_sector_bfs_exact_fn,
                   reinterpret_cast<void*>(&DetourSectorBfsExact),
                   reinterpret_cast<void**>(&g_orig_sector_bfs_exact));
            HookFn("Path.SectorBfsFree",
                   host_base,
                   sigs.rva_sector_bfs_free_fn,
                   sigs.near_sector_bfs_free_fn,
                   reinterpret_cast<void*>(&DetourSectorBfsFree),
                   reinterpret_cast<void**>(&g_orig_sector_bfs_free));
        }
    }

    if (enable_path &&
        sigs.rva_galaxy_dijkstra_w_fn && sigs.near_galaxy_dijkstra_w_fn >= 5u &&
        sigs.rva_galaxy_dijkstra_u_fn && sigs.near_galaxy_dijkstra_u_fn >= 5u &&
        sigs.rva_hyperlane_edge_cost_fn && sigs.rva_bypass_pool_ptr && sigs.rva_null_bypass_ptr) {
        const uintptr_t fn_addr = host_base + sigs.rva_galaxy_dijkstra_w_fn;
        // +0x2E: 48 8B 05 <g_GalacticObjPool> 44 8B 78 24
        static constexpr uint8_t kDbPat[]  = { 0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x44u, 0x8Bu, 0x78u, 0x24u };
        static constexpr uint8_t kDbMask[] = { 1,1,1, 0,0,0,0, 1,1,1,1 };
        // +0x459: 83 B9 7C 06 00 00 00 74 ?? E8 <0x0C02F30>
        static constexpr uint8_t kBpPat[]  = { 0x83u, 0xB9u, 0x7Cu, 0x06u, 0x00u, 0x00u, 0x00u, 0x74u, 0, 0xE8u };
        static constexpr uint8_t kBpMask[] = { 1,1,1,1,1,1,1, 1,0, 1 };
        // +0x483: B8 <tls_off_u32> 8B 44 18 14
        static constexpr uint8_t kTlsPat[]  = { 0xB8u, 0,0,0,0, 0x8Bu, 0x44u, 0x18u, 0x14u };
        static constexpr uint8_t kTlsMask[] = { 1, 0,0,0,0, 1,1,1,1 };
        // +0x5B5: 45 8B C4 48 8B D6 49 8B CD E8 <0x084A3E0>
        static constexpr uint8_t kFltPat[]  = { 0x45u, 0x8Bu, 0xC4u, 0x48u, 0x8Bu, 0xD6u, 0x49u, 0x8Bu, 0xCDu, 0xE8u };
        static constexpr uint8_t kFltMask[] = { 1,1,1, 1,1,1, 1,1,1, 1 };
        // +0xA22: 49 8B D5 48 8B 9D C0 00 00 00 48 8B CB E8 <0x0849D70>
        static constexpr uint8_t kRecPat[]  = { 0x49u, 0x8Bu, 0xD5u, 0x48u, 0x8Bu, 0x9Du, 0xC0u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xCBu, 0xE8u };
        static constexpr uint8_t kRecMask[] = { 1,1,1, 1,1,1,1,1,1,1, 1,1,1, 1 };

        const uintptr_t h_db  = FindPatternInSpan(fn_addr + 0x20u, 0x30u, kDbPat, kDbMask, sizeof(kDbPat));
        const uintptr_t h_bp  = FindPatternInSpan(fn_addr + 0x420u, 0x80u, kBpPat, kBpMask, sizeof(kBpPat));
        const uintptr_t h_tls = h_bp ? FindPatternInSpan(h_bp + 0x10u, 0x50u, kTlsPat, kTlsMask, sizeof(kTlsPat)) : 0u;
        const uintptr_t h_flt = FindPatternInSpan(fn_addr + 0x580u, 0x80u, kFltPat, kFltMask, sizeof(kFltPat));
        const uintptr_t h_rec = FindPatternInSpan(fn_addr + 0xA00u, 0x60u, kRecPat, kRecMask, sizeof(kRecPat));

        uintptr_t gal_va = 0u, bp_fn = 0u, flt_fn = 0u, rec_fn = 0u;
        uint32_t  tls_off = 0u;
        uintptr_t null_gal_va = g_secbfs_null_galobj_slot ? g_secbfs_null_galobj_slot : g_u11_null_galobj_slot;
        if (!null_gal_va && h_flt) {
            // Right before kFltPat: `48 8B 35 <g_NullGalacticObj>`
            uint8_t pre[16]{};
            if (eng::patch::SafeReadBytes(h_flt - 14u, pre, 14u) && pre[0] == 0x48u && pre[1] == 0x8Bu && pre[2] == 0x35u) {
                DecodeRel32Target(h_flt - 14u, 7u, 3u, &null_gal_va);
            }
        }
        if (h_db && h_bp && h_tls && h_flt && h_rec && null_gal_va &&
            DecodeRel32Target(h_db, 7u, 3u, &gal_va) &&
            DecodeCallE8Target(h_bp + 9u, &bp_fn) &&
            DecodeCallE8Target(h_flt + 9u, &flt_fn) &&
            DecodeCallE8Target(h_rec + 13u, &rec_fn) &&
            eng::patch::SafeReadBytes(h_tls + 1u, &tls_off, 4u) && tls_off != 0u) {
            g_gdijk_galobj_pool_slot = gal_va;
            g_gdijk_null_galobj_slot = null_gal_va;
            g_gdijk_bypass_pool_slot = host_base + sigs.rva_bypass_pool_ptr;
            g_gdijk_null_bypass_slot = host_base + sigs.rva_null_bypass_ptr;
            g_gdijk_tls_bp_off       = tls_off;
            g_gdijk_fn_collect_bp    = reinterpret_cast<FnGDijkCollectBp>(bp_fn);
            g_gdijk_fn_edge_filter   = reinterpret_cast<FnGDijkEdgeFilter>(flt_fn);
            g_gdijk_fn_edge_cost     = reinterpret_cast<FnGDijkEdgeCost>(host_base + sigs.rva_hyperlane_edge_cost_fn);
            g_gdijk_fn_reconstruct   = reinterpret_cast<FnGDijkReconstruct>(rec_fn);

            HookFn("Path.GalaxyDijkstraW",
                   host_base,
                   sigs.rva_galaxy_dijkstra_w_fn,
                   sigs.near_galaxy_dijkstra_w_fn,
                   reinterpret_cast<void*>(&DetourGalaxyDijkstraW),
                   reinterpret_cast<void**>(&g_orig_galaxy_dijkstra_w));
            HookFn("Path.GalaxyDijkstraU",
                   host_base,
                   sigs.rva_galaxy_dijkstra_u_fn,
                   sigs.near_galaxy_dijkstra_u_fn,
                   reinterpret_cast<void*>(&DetourGalaxyDijkstraU),
                   reinterpret_cast<void**>(&g_orig_galaxy_dijkstra_u));
        }
    }

    if (enable_colony &&
        sigs.rva_collect_col_species_fn && sigs.near_collect_col_species_fn >= 5u) {
        HookFn("Colony.CollectColSpecies",
               host_base,
               sigs.rva_collect_col_species_fn,
               sigs.near_collect_col_species_fn,
               reinterpret_cast<void*>(&DetourCollectColSpecies),
               reinterpret_cast<void**>(&g_orig_collect_col_species));
    }

    if (enable_colony &&
        g_orig_collect_col_species != nullptr &&
        sigs.rva_planet_best_hab_fn && sigs.near_planet_best_hab_fn >= 5u &&
        sigs.rva_calc_hab_full_fn && sigs.rva_gamestate_ptr && sigs.rva_gamerules_ptr) {
        const uintptr_t fn_addr = host_base + sigs.rva_planet_best_hab_fn;
        // +0x2F: 48 8B 1D <g_MinHab>
        static constexpr uint8_t kMinPat[] = { 0x48u, 0xC7u, 0x01u, 0x60u, 0x79u, 0xFEu, 0xFFu, 0x48u, 0x8Bu, 0x1Du };
        static constexpr uint8_t kMinM[]   = { 1,1,1,1,1,1,1, 1,1,1 };
        // +0xF1: 45 33 C9 E8 <0x07C91D0>
        static constexpr uint8_t kOwnPat[] = { 0x45u, 0x33u, 0xC9u, 0xE8u };
        static constexpr uint8_t kOwnM[]   = { 1,1,1, 1 };
        // +0x108: 48 8B 05 <g_NullSpecies> 49 89 04 24
        static constexpr uint8_t kNsPat[]  = { 0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x49u, 0x89u, 0x04u, 0x24u };
        static constexpr uint8_t kNsM[]    = { 1,1,1, 0,0,0,0, 1,1,1,1 };
        // +0x14C: 48 8B 0D <g_GameRules> E8 <0x062C470>
        static constexpr uint8_t kCrPat[]  = { 0x48u, 0x8Bu, 0x0Du, 0,0,0,0, 0xE8u };
        static constexpr uint8_t kCrM[]    = { 1,1,1, 0,0,0,0, 1 };
        // Dynamically resolve planet->CanColonize(sp_id, 0) vtable slot displacement
        static constexpr uint8_t kCcFullPat[]  = {
            0x48u, 0x8Bu, 0x06u, 0x45u, 0x33u, 0xC0u, 0x8Bu, 0x57u, 0x10u, 0x48u, 0x8Bu, 0xCEu, 0xFFu, 0x90u
        };
        static constexpr uint8_t kCcFullM[]    = { 1,1,1, 1,1,1, 1,1,1, 1,1,1, 1,1 };
        static constexpr uint8_t kCcShortPat[] = { 0x48u, 0x8Bu, 0xCEu, 0xFFu, 0x90u };
        static constexpr uint8_t kCcShortM[]   = { 1,1,1, 1,1 };

        const uintptr_t h_min = FindPatternInSpan(fn_addr + 0x20u, 0x28u, kMinPat, kMinM, sizeof(kMinPat));
        const uintptr_t h_own = FindPatternInSpan(fn_addr + 0xE0u, 0x30u, kOwnPat, kOwnM, sizeof(kOwnPat));
        const uintptr_t h_ns  = FindPatternInSpan(fn_addr + 0xF8u, 0x30u, kNsPat, kNsM, sizeof(kNsPat));
        const uintptr_t h_cr  = FindPatternInSpan(fn_addr + 0x138u, 0x30u, kCrPat, kCrM, sizeof(kCrPat));
        const uintptr_t h_cc_full  = FindPatternInSpan(fn_addr + 0x110u, 0x60u, kCcFullPat, kCcFullM, sizeof(kCcFullPat));
        const uintptr_t h_cc_short = h_cc_full ? 0u : FindPatternInSpan(fn_addr + 0x110u, 0x60u, kCcShortPat, kCcShortM, sizeof(kCcShortPat));
        const uintptr_t cc_disp_va = h_cc_full ? (h_cc_full + sizeof(kCcFullPat))
                                               : (h_cc_short ? (h_cc_short + sizeof(kCcShortPat)) : 0u);

        uintptr_t min_va = 0u, own_fn = 0u, ns_va = 0u, cr_fn = 0u;
        uint32_t  can_col_vtbl_off = 0u;
        const bool can_col_ok = cc_disp_va != 0u &&
            eng::patch::SafeReadBytes(cc_disp_va, &can_col_vtbl_off, sizeof(can_col_vtbl_off)) &&
            can_col_vtbl_off >= 0x100u && can_col_vtbl_off <= 0x800u &&
            (can_col_vtbl_off & 7u) == 0u;
        if (h_min && h_own && h_ns && h_cr && can_col_ok &&
            DecodeRel32Target(h_min + 7u, 7u, 3u, &min_va) &&
            DecodeCallE8Target(h_own + 3u, &own_fn) &&
            DecodeRel32Target(h_ns, 7u, 3u, &ns_va) &&
            DecodeCallE8Target(h_cr + 7u, &cr_fn)) {
            g_pbest_min_hab_slot         = min_va;
            g_pbest_gamestate_slot       = host_base + sigs.rva_gamestate_ptr;
            g_pbest_null_species_slot    = ns_va;
            g_pbest_gamerules_slot       = host_base + sigs.rva_gamerules_ptr;
            g_pbest_can_col_vtbl_off     = can_col_vtbl_off;
            g_pbest_fn_collect_owned_sp  = reinterpret_cast<FnCollectOwnedColSp>(own_fn);
            g_pbest_fn_can_colonize_rule = reinterpret_cast<FnCanColonizeRule>(cr_fn);
            g_pbest_fn_calc_hab_full     = reinterpret_cast<FnCalcHabFull7>(host_base + sigs.rva_calc_hab_full_fn);

            HookFn("Colony.PlanetBestHab",
                   host_base,
                   sigs.rva_planet_best_hab_fn,
                   sigs.near_planet_best_hab_fn,
                   reinterpret_cast<void*>(&DetourPlanetBestHab),
                   reinterpret_cast<void**>(&g_orig_planet_best_hab));
        }
    }
}

// Border SDF (0x15167E0 / 0x15168E0) & influence field (0x15F6490) acceleration.
using FnBorderSdfRow   = void(__fastcall*)(uint32_t row, int32_t dy_dir, uint32_t width, uint8_t* grid_vec);
using FnBorderSdfGen   = void(__fastcall*)(uint8_t* self, uint8_t* region_desc, const uint8_t* union_find,
                                           uint16_t target_comp, const uint8_t* owner_map);
using FnSdfArrResize   = void(__fastcall*)(uint8_t* byte_arr, int32_t new_size);
using FnBorderField    = uint8_t(__fastcall*)(const uint8_t* field, uint16_t x_u16, uint16_t y_u16);
using FnBorderFieldGen = void(__fastcall*)(uint8_t* field);
using FnBorderCcBuild  = void(__fastcall*)(uint8_t* cc);

FnBorderSdfRow   g_orig_border_sdf_row    = nullptr;
FnBorderSdfGen   g_orig_border_sdf_gen    = nullptr;
FnSdfArrResize   g_sdf_fn_arr_resize      = nullptr;
FnBorderField    g_orig_border_field_px   = nullptr;
FnBorderFieldGen g_orig_border_field_gen  = nullptr;
FnBorderCcBuild  g_orig_border_cc_build   = nullptr;
const uint32_t*  g_sdf_downsample_ptr     = nullptr;
const float*     g_sdf_radius_ptr         = nullptr;
const uint8_t*   g_sdf_blur_enable_ptr    = nullptr;
const uint32_t*  g_sdf_blur_iters_ptr     = nullptr;
const uint8_t*   g_sdf_dump_flag_ptr      = nullptr;
const float*     g_bf_init_best_ptr       = nullptr;
const uint8_t*   g_bf_dbg_flag1_ptr       = nullptr;
const uint8_t*   g_bf_dbg_flag2_ptr       = nullptr;
uintptr_t        g_bf_eval_pixel_va       = 0u;

// BorderSdfGenerate TLS scratch + 256-entry region shape-hash cache (~12 MB cap, algo_core::SdfRegionCache)
struct BorderSdfTlsScratch {
    std::vector<uint8_t>  is_target_lbl;
    std::vector<uint64_t> mask_words;
    std::vector<uint8_t>  out_copy;
};
thread_local BorderSdfTlsScratch t_sdf_scratch;

struct BorderSdfRegionCacheSync {
    SRWLOCK                                                lock = SRWLOCK_INIT;
    algo_core::SdfRegionCache<256u, 12u * 1024u * 1024u>   cache;
};
BorderSdfRegionCacheSync g_sdf_region_cache;

void __fastcall DetourBorderSdfRowSweep(uint32_t row, int32_t dy_dir, uint32_t width, uint8_t* grid_vec) noexcept {
    if (!grid_vec) {
        g_orig_border_sdf_row(row, dy_dir, width, grid_vec);
        return;
    }
    auto* cells = *reinterpret_cast<algo_core::SdfCell2D**>(grid_vec + 0x08u);
    algo_core::SdfRowSweep(cells, row, dy_dir, width);
}

void __fastcall DetourBorderSdfGenerate(uint8_t* self,
                                        uint8_t* region_desc,
                                        const uint8_t* union_find,
                                        uint16_t target_comp,
                                        const uint8_t* owner_map) noexcept {
    if (!self || !region_desc || !union_find || !owner_map ||
        !g_sdf_downsample_ptr || !g_sdf_radius_ptr || !g_sdf_blur_enable_ptr ||
        !g_sdf_blur_iters_ptr || !g_sdf_dump_flag_ptr || !g_sdf_fn_arr_resize ||
        *g_sdf_dump_flag_ptr != 0u) {
        g_orig_border_sdf_gen(self, region_desc, union_find, target_comp, owner_map);
        return;
    }

    const int32_t min_x = *reinterpret_cast<const int32_t*>(region_desc + 0x10u);
    const int32_t min_y = *reinterpret_cast<const int32_t*>(region_desc + 0x14u);
    const int32_t max_x = *reinterpret_cast<const int32_t*>(region_desc + 0x18u);
    const int32_t max_y = *reinterpret_cast<const int32_t*>(region_desc + 0x1Cu);
    if (max_x < min_x || max_y < min_y) return;

    const uint32_t w = static_cast<uint32_t>(max_x - min_x);
    const uint32_t h = static_cast<uint32_t>(max_y - min_y);
    const uint32_t ds = *g_sdf_downsample_ptr;
    if (ds == 0u) {
        g_orig_border_sdf_gen(self, region_desc, union_find, target_comp, owner_map);
        return;
    }
    const uint32_t out_w  = w / ds;
    const uint32_t out_h  = h / ds;
    const uint32_t pixels = w * h;
    const uint32_t bytes_needed = pixels * 12u;
    if (bytes_needed > *reinterpret_cast<const uint32_t*>(self + 0xD8u)) return;

    auto* const cells = *reinterpret_cast<algo_core::SdfCell2D**>(self + 0xD0u);
    if (!cells) return;

    uint8_t* const out_arr = region_desc + 0x20u;
    const float    R          = *g_sdf_radius_ptr;
    const uint8_t  blur_en    = (*g_sdf_blur_enable_ptr != 0u) ? 1u : 0u;
    const uint32_t blur_iters = blur_en ? *g_sdf_blur_iters_ptr : 0u;
    uint32_t r_bits = 0u;
    std::memcpy(&r_bits, &R, 4u);

    // Precompute O(1) is_target_lbl[uf_count] LUT once (eliminates per-pixel UF parent chasing!)
    const uint32_t map_stride   = static_cast<uint32_t>(*reinterpret_cast<const uint16_t*>(self + 0x2Eu));
    const int32_t  target_owner = *reinterpret_cast<const int32_t*>(region_desc + 0x38u);
    const uint16_t* const uf_labels = *reinterpret_cast<const uint16_t* const*>(union_find + 0x28u);
    const uint16_t* const uf_parent = *reinterpret_cast<const uint16_t* const*>(union_find + 0x40u);
    const uint32_t uf_count     = static_cast<uint32_t>(*reinterpret_cast<const uint16_t*>(union_find + 0x38u));

    auto& scratch = t_sdf_scratch;
    if (scratch.is_target_lbl.size() < uf_count) {
        scratch.is_target_lbl.resize(uf_count);
    }
    uint8_t* const target_lut = uf_count > 0u ? scratch.is_target_lbl.data() : nullptr;
    for (uint32_t i = 0u; i < uf_count; ++i) {
        uint16_t lbl = static_cast<uint16_t>(i);
        uint16_t par = uf_parent[lbl];
        while (lbl != par) {
            lbl = par;
            par = uf_parent[lbl];
        }
        target_lut[i] = (lbl == target_comp) ? 1u : 0u;
    }

    // Pack inside-pixel bitmask and probe 256-entry region shape-hash cache
    const uint32_t final_len = blur_en ? (out_w * out_h) : pixels;
    const bool     can_cache = (pixels > 0u && final_len > 0u && final_len <= 262144u);
    const size_t   nwords    = (static_cast<size_t>(pixels) + 63u) >> 6u;
    const bool     owner_ok  = (target_owner >= 0 && target_owner <= 255);
    const uint8_t  owner_u8  = static_cast<uint8_t>(target_owner & 0xFF);

    algo_core::SdfRegionCacheKey cache_key{};

    if (can_cache) {
        if (scratch.mask_words.size() < nwords) {
            scratch.mask_words.resize(nwords);
        }
        uint64_t* const mwords = scratch.mask_words.data();
        uint64_t cur_word = 0u;
        uint32_t bit_pos  = 0u;
        size_t   widx     = 0u;

        for (uint32_t y = 0u; y < h; ++y) {
            uint32_t map_idx = (static_cast<uint32_t>(min_y) + y) * map_stride + static_cast<uint32_t>(min_x);
            for (uint32_t x = 0u; x < w; ++x, ++map_idx) {
                uint8_t inside = 0u;
                if (owner_ok && owner_map[map_idx] == owner_u8) {
                    const uint16_t lbl = uf_labels[map_idx];
                    if (static_cast<uint32_t>(lbl) < uf_count) [[likely]] {
                        inside = target_lut[lbl];
                    } else {
                        uint16_t cur = lbl;
                        uint16_t par = uf_parent[cur];
                        while (cur != par) {
                            cur = par;
                            par = uf_parent[cur];
                        }
                        if (cur == target_comp) inside = 1u;
                    }
                }
                cur_word |= (static_cast<uint64_t>(inside) << bit_pos);
                if (++bit_pos == 64u) {
                    mwords[widx++] = cur_word;
                    cur_word = 0u;
                    bit_pos  = 0u;
                }
            }
        }
        if (bit_pos != 0u) {
            mwords[widx++] = cur_word;
        }

        uint64_t shape_h1 = 0u;
        uint64_t shape_h2 = 0u;
        algo_core::HashBitmaskShape128(w, h, ds, r_bits, blur_en, blur_iters, mwords, nwords, shape_h1, shape_h2);
        cache_key = algo_core::SdfRegionCacheKey{ shape_h1, shape_h2, w, h, ds, r_bits, blur_iters, blur_en };

        AcquireSRWLockShared(&g_sdf_region_cache.lock);
        const bool cache_hit = g_sdf_region_cache.cache.LookupUnlocked(cache_key, final_len, scratch.out_copy);
        ReleaseSRWLockShared(&g_sdf_region_cache.lock);

        if (cache_hit) {
            g_sdf_fn_arr_resize(out_arr, static_cast<int32_t>(final_len));
            uint8_t* const out_px = *reinterpret_cast<uint8_t**>(out_arr + 0x08u);
            if (out_px) {
                std::memcpy(out_px, scratch.out_copy.data(), final_len);
            }
            *reinterpret_cast<uint32_t*>(region_desc + 0x3Cu) = out_w;
            *reinterpret_cast<uint32_t*>(region_desc + 0x40u) = out_h;
            thread_local uint32_t t_sdf_hit_acc = 0u;
            BumpStatCold4096(g_stat_c9, t_sdf_hit_acc);
            return;
        }

        algo_core::UnpackBitmaskToSdfCells(mwords, nwords, pixels, cells);
    } else {
        for (uint32_t y = 0u; y < h; ++y) {
            uint32_t map_idx = (static_cast<uint32_t>(min_y) + y) * map_stride + static_cast<uint32_t>(min_x);
            uint32_t cell_idx = y * w;
            for (uint32_t x = 0u; x < w; ++x, ++map_idx, ++cell_idx) {
                uint8_t inside = 0u;
                if (owner_ok && owner_map[map_idx] == owner_u8) {
                    const uint16_t lbl = uf_labels[map_idx];
                    if (static_cast<uint32_t>(lbl) < uf_count) [[likely]] {
                        inside = target_lut[lbl];
                    } else {
                        uint16_t cur = lbl;
                        uint16_t par = uf_parent[cur];
                        while (cur != par) {
                            cur = par;
                            par = uf_parent[cur];
                        }
                        if (cur == target_comp) inside = 1u;
                    }
                }
                algo_core::SdfCell2D& c = cells[cell_idx];
                c.dx      = 0x7F;
                c.dy      = 0x7F;
                c.dist_sq = inside ? -32258 : 32258; // 0xFFFF81FE : 0x7E02
                c.inside  = inside;
            }
        }
    }

    algo_core::SdfSweepFull2D(cells, w, h);

    g_sdf_fn_arr_resize(out_arr, static_cast<int32_t>(pixels));
    uint8_t* out_px = *reinterpret_cast<uint8_t**>(out_arr + 0x08u);
    if (!out_px && pixels > 0u) return;

    algo_core::QuantizeSdfCellsU8(cells, pixels, R, out_px);

    if (ds > 1u && out_h > 0u && out_w > 0u) {
        algo_core::BoxDownsampleU8InPlace(out_px, w, h, ds);
    }

    // Optional 3x3 in-place blur passes (exact kernel {1,1,1; 1,2,1; 1,1,1} / 10)
    if (blur_en != 0u) {
        g_sdf_fn_arr_resize(out_arr, static_cast<int32_t>(out_w * out_h));
        out_px = *reinterpret_cast<uint8_t**>(out_arr + 0x08u);
        if (out_px && blur_iters > 0u && out_h > 2u && out_w > 2u) {
            algo_core::Blur3x3Weighted10InPlace(out_px, out_w, out_h, blur_iters);
        }
    }

    // Populate shape-hash cache on miss (bounded to 12 MB total)
    if (can_cache && out_px) {
        AcquireSRWLockExclusive(&g_sdf_region_cache.lock);
        g_sdf_region_cache.cache.StoreUnlocked(cache_key, out_w, out_h, out_px, final_len);
        ReleaseSRWLockExclusive(&g_sdf_region_cache.lock);
    }

    *reinterpret_cast<uint32_t*>(region_desc + 0x3Cu) = out_w;
    *reinterpret_cast<uint32_t*>(region_desc + 0x40u) = out_h;
    thread_local uint32_t t_sdf_acc = 0u;
    BumpStatCold4096(g_stat_c9, t_sdf_acc);
}

// BorderFieldEvalPixel (hoisted cutoffs, 0 divss per pixel!) + CBorderField::Generate 32x32 dirty-cell cache
struct BorderFieldTlsScores {
    float    scores[256]{};
    uint32_t stamp[256]{};
    uint32_t gen = 0u;
    uint32_t cached_bits[5]{}; // w_seg_nz, w_pt_nz, w_seg_0, w_pt_0, falloff
    float    cut_pt_0   = 0.0f;
    float    cut_pt_nz  = 0.0f;
    float    cut_seg_0  = 0.0f;
    float    cut_seg_nz = 0.0f;
    uint8_t  cut_valid  = 0u;

    __forceinline uint32_t NextGen() noexcept {
        ++gen;
        if (gen == 0u) {
            std::memset(stamp, 0, sizeof(stamp));
            gen = 1u;
        }
        return gen;
    }

    __forceinline void EnsureCutoffs(const uint8_t* field) noexcept {
        uint32_t cur_bits[5]{};
        std::memcpy(cur_bits, field + 0xD850u, sizeof(cur_bits));
        if (cut_valid &&
            cur_bits[0] == cached_bits[0] && cur_bits[1] == cached_bits[1] &&
            cur_bits[2] == cached_bits[2] && cur_bits[3] == cached_bits[3] &&
            cur_bits[4] == cached_bits[4]) [[likely]] {
            return;
        }
        std::memcpy(cached_bits, cur_bits, sizeof(cur_bits));
        const float w_seg_nz = *reinterpret_cast<const float*>(field + 0xD850u);
        const float w_pt_nz  = *reinterpret_cast<const float*>(field + 0xD854u);
        const float w_seg_0  = *reinterpret_cast<const float*>(field + 0xD858u);
        const float w_pt_0   = *reinterpret_cast<const float*>(field + 0xD85Cu);
        const float falloff  = *reinterpret_cast<const float*>(field + 0xD860u);
        if (falloff > 0.0f) {
            const float inv_f = 1.00001f / falloff;
            cut_pt_0   = (w_pt_0   > 0.0f) ? (w_pt_0   * inv_f) : 0.0f;
            cut_pt_nz  = (w_pt_nz  > 0.0f) ? (w_pt_nz  * inv_f) : 0.0f;
            cut_seg_0  = (w_seg_0  > 0.0f) ? (w_seg_0  * inv_f) : 0.0f;
            cut_seg_nz = (w_seg_nz > 0.0f) ? (w_seg_nz * inv_f) : 0.0f;
        } else {
            cut_pt_0 = cut_pt_nz = cut_seg_0 = cut_seg_nz = 0.0f;
        }
        cut_valid = 1u;
    }
};
thread_local BorderFieldTlsScores t_bf_scores;

__forceinline uint8_t EvalBorderFieldPixelCore(const uint8_t* field,
                                               size_t cell_off,
                                               int32_t pt_cnt,
                                               int32_t seg_cnt,
                                               float px,
                                               float py,
                                               float init_best,
                                               int32_t max_pts,
                                               const uint8_t* pts,
                                               float falloff,
                                               float w_pt_0,
                                               float w_pt_nz,
                                               float w_seg_0,
                                               float w_seg_nz,
                                               float cut_pt_0,
                                               float cut_pt_nz,
                                               float cut_seg_0,
                                               float cut_seg_nz,
                                               BorderFieldTlsScores& tls) noexcept {
    const uint32_t gen = tls.NextGen();
    float* const    sc = tls.scores;
    uint32_t* const st = tls.stamp;

    float   best_score = init_best;
    uint8_t best_owner = 0u;
    const __m128 v_zero = _mm_setzero_ps();

    if (pt_cnt > 0) {
        const uint16_t* const pt_ids = *reinterpret_cast<const uint16_t* const*>(field + cell_off + 0x20u);
        for (int32_t k = 0; k < pt_cnt; ++k) {
            const int32_t id = static_cast<int32_t>(pt_ids[k]);
            if (id >= max_pts) continue;
            const uint8_t* const pt = pts + static_cast<size_t>(id) * 12u;
            const uint8_t owner = pt[0];
            const float dx = px - *reinterpret_cast<const float*>(pt + 4u);
            const float dy = py - *reinterpret_cast<const float*>(pt + 8u);
            const float d2 = (dy * dy + dx * dx) + 0.0f;

            const float cut = (owner == 0u) ? cut_pt_0 : cut_pt_nz;
            if (best_score >= 0.0f && cut > 0.0f && d2 > cut) continue;

            const float num = (owner == 0u) ? w_pt_0 : w_pt_nz;
            const float raw = (num / d2) - falloff;
            const float contrib = _mm_cvtss_f32(_mm_max_ss(_mm_set_ss(raw), v_zero));
            const float prev = (st[owner] == gen) ? sc[owner] : 0.0f;
            const float s = contrib + prev;
            sc[owner] = s;
            st[owner] = gen;
            if (s > best_score) {
                best_owner = owner;
                best_score = s;
            }
        }
    }

    if (seg_cnt > 0) {
        const uint16_t* const seg_ids = *reinterpret_cast<const uint16_t* const*>(field + cell_off + 0x38u);
        const uint8_t* const  segs    = *reinterpret_cast<const uint8_t* const*>(field + 0xC038u);
        for (int32_t k = 0; k < seg_cnt; ++k) {
            const uint8_t* const seg = segs + static_cast<size_t>(seg_ids[k]) * 16u;
            const size_t i0 = static_cast<size_t>(*reinterpret_cast<const uint16_t*>(seg + 0u));
            const size_t i1 = static_cast<size_t>(*reinterpret_cast<const uint16_t*>(seg + 2u));
            const uint8_t* const p0 = pts + i0 * 12u;
            const uint8_t* const p1 = pts + i1 * 12u;

            const uint8_t owner = p0[0];
            const float x0 = *reinterpret_cast<const float*>(p0 + 4u);
            const float y0 = *reinterpret_cast<const float*>(p0 + 8u);
            const float x1 = *reinterpret_cast<const float*>(p1 + 4u);
            const float y1 = *reinterpret_cast<const float*>(p1 + 8u);

            const float vx   = x1 - x0;
            const float vy   = y1 - y0;
            const float len2 = (vy * vy + vx * vx) + 0.0f;
            const float num  = (owner == 0u) ? w_seg_0 : w_seg_nz;
            const float cut  = (owner == 0u) ? cut_seg_0 : cut_seg_nz;

            float ratio = 0.0f;
            if (len2 == 0.0f) {
                const float dx = x0 - px;
                const float dy = y0 - py;
                const float d2 = (dx * dx + dy * dy) + 0.0f;
                if (best_score >= 0.0f && cut > 0.0f && d2 > cut) continue;
                ratio = num / d2;
            } else {
                const float qx0 = px - x0;
                const float qy0 = py - y0;
                const float dot = qx0 * vx + qy0 * vy;
                if (0.0f > dot) {
                    const float d2 = (qy0 * qy0 + qx0 * qx0) + 0.0f;
                    if (best_score >= 0.0f && cut > 0.0f && d2 > cut) continue;
                    ratio = num / d2;
                } else if (dot > len2) {
                    const float qx1 = px - x1;
                    const float qy1 = py - y1;
                    const float d2  = (qy1 * qy1 + qx1 * qx1) + 0.0f;
                    if (best_score >= 0.0f && cut > 0.0f && d2 > cut) continue;
                    ratio = num / d2;
                } else {
                    const double cross  = static_cast<double>(qx0) * static_cast<double>(vy) -
                                          static_cast<double>(qy0) * static_cast<double>(vx);
                    const double cross2 = cross * cross;
                    if (best_score >= 0.0f && cut > 0.0f &&
                        cross2 > static_cast<double>(cut) * static_cast<double>(len2)) {
                        continue;
                    }
                    ratio = static_cast<float>((static_cast<double>(num) * static_cast<double>(len2)) / cross2);
                }
            }

            const float raw     = ratio - falloff;
            const float contrib = _mm_cvtss_f32(_mm_max_ss(_mm_set_ss(raw), v_zero));
            const float prev    = (st[owner] == gen) ? sc[owner] : 0.0f;
            const float s       = contrib + prev;
            sc[owner] = s;
            st[owner] = gen;
            if (s > best_score) {
                best_owner = owner;
                best_score = s;
            }
        }
    }

    return best_owner;
}

uint8_t __fastcall DetourBorderFieldEvalPixel(const uint8_t* field, uint16_t x_u16, uint16_t y_u16) noexcept {
    if (!field || !g_bf_init_best_ptr) {
        return g_orig_border_field_px(field, x_u16, y_u16);
    }
    const uint16_t dim = *reinterpret_cast<const uint16_t*>(field + 0x08u);
    if (x_u16 >= dim || y_u16 >= dim) return 0u;

    const uint32_t cell_dim = static_cast<uint32_t>(dim) >> 5u;
    if (cell_dim == 0u) return g_orig_border_field_px(field, x_u16, y_u16);

    uint32_t gx = 0u, gy = 0u;
    if ((cell_dim & (cell_dim - 1u)) == 0u) {
        unsigned long shift = 0u;
        _BitScanForward(&shift, cell_dim);
        gy = static_cast<uint32_t>(y_u16) >> shift;
        gx = static_cast<uint32_t>(x_u16) >> shift;
    } else {
        gy = static_cast<uint32_t>(y_u16) / cell_dim;
        gx = static_cast<uint32_t>(x_u16) / cell_dim;
    }

    const size_t  cell_off = static_cast<size_t>(static_cast<int32_t>((gy << 5u) + gx)) * 48u;
    const int32_t pt_cnt   = *reinterpret_cast<const int32_t*>(field + cell_off + 0x2Cu);
    const int32_t seg_cnt  = *reinterpret_cast<const int32_t*>(field + cell_off + 0x44u);
    if (pt_cnt <= 0 && seg_cnt <= 0) return 0u;

    auto& tls = t_bf_scores;
    tls.EnsureCutoffs(field);

    return EvalBorderFieldPixelCore(
        field,
        cell_off,
        pt_cnt,
        seg_cnt,
        static_cast<float>(static_cast<int32_t>(x_u16)),
        static_cast<float>(static_cast<int32_t>(y_u16)),
        *g_bf_init_best_ptr,
        *reinterpret_cast<const int32_t*>(field + 0xD884u),
        *reinterpret_cast<const uint8_t* const*>(field + 0xD878u),
        *reinterpret_cast<const float*>(field + 0xD860u),
        *reinterpret_cast<const float*>(field + 0xD85Cu),
        *reinterpret_cast<const float*>(field + 0xD854u),
        *reinterpret_cast<const float*>(field + 0xD858u),
        *reinterpret_cast<const float*>(field + 0xD850u),
        tls.cut_pt_0,
        tls.cut_pt_nz,
        tls.cut_seg_0,
        tls.cut_seg_nz,
        tls);
}

// Per-field 32x32 dirty-cell hash cache for CBorderField::Generate (0x15FD960)
struct BorderFieldCacheSlot {
    uintptr_t            field_ptr = 0u;
    uint32_t             dim       = 0u;
    uint64_t             hdr_hash  = 0u;
    uint64_t             lru_stamp = 0u;
    uint64_t             cell_hash[1024]{};
    std::vector<uint8_t> prev_owner_map;
};

struct BorderFieldCellCache {
    static constexpr uint32_t kMaxFields = 4u;
    SRWLOCK                   lock       = SRWLOCK_INIT;
    uint64_t                  lru_clock  = 0u;
    BorderFieldCacheSlot*     slots      = nullptr;

    void Clear() noexcept {
        AcquireSRWLockExclusive(&lock);
        if (slots) {
            for (uint32_t i = 0u; i < kMaxFields; ++i) {
                slots[i].field_ptr = 0u;
                slots[i].dim       = 0u;
                slots[i].hdr_hash  = 0u;
                std::vector<uint8_t>().swap(slots[i].prev_owner_map);
            }
        }
        ReleaseSRWLockExclusive(&lock);
    }
};
BorderFieldCellCache g_bf_cell_cache;

void HashBorderFieldCells(const uint8_t* field,
                          uint32_t dim,
                          uint64_t& out_hdr_hash,
                          uint64_t out_cell_hash[1024]) noexcept {
    constexpr uint64_t kFnvPrime = 0x00000100000001B3ULL;
    uint32_t w_bits[5]{};
    std::memcpy(w_bits, field + 0xD850u, sizeof(w_bits));
    uint32_t init_bits = 0u;
    std::memcpy(&init_bits, g_bf_init_best_ptr, 4u);

    uint64_t hdr = 0xCBF29CE484222325ULL;
    hdr = (hdr ^ static_cast<uint64_t>(dim)) * kFnvPrime;
    hdr = (hdr ^ static_cast<uint64_t>(init_bits)) * kFnvPrime;
    for (uint32_t i = 0u; i < 5u; ++i) {
        hdr = (hdr ^ static_cast<uint64_t>(w_bits[i])) * kFnvPrime;
    }
    out_hdr_hash = MixHash64(hdr);

    const int32_t  max_pts  = *reinterpret_cast<const int32_t*>(field + 0xD884u);
    const uint8_t* pts      = *reinterpret_cast<const uint8_t* const*>(field + 0xD878u);
    const int32_t  max_segs = *reinterpret_cast<const int32_t*>(field + 0xC044u);
    const uint8_t* segs     = *reinterpret_cast<const uint8_t* const*>(field + 0xC038u);

    for (uint32_t c = 0u; c < 1024u; ++c) {
        const size_t  cell_off = static_cast<size_t>(c) * 48u;
        const int32_t pt_cnt   = *reinterpret_cast<const int32_t*>(field + cell_off + 0x2Cu);
        const int32_t seg_cnt  = *reinterpret_cast<const int32_t*>(field + cell_off + 0x44u);
        if (pt_cnt <= 0 && seg_cnt <= 0) {
            out_cell_hash[c] = 0x517CC1B727220A95ULL;
            continue;
        }
        uint64_t h = 0xCBF29CE484222325ULL;
        h = (h ^ ((static_cast<uint64_t>(static_cast<uint32_t>(pt_cnt)) << 32u) |
                   static_cast<uint64_t>(static_cast<uint32_t>(seg_cnt)))) * kFnvPrime;

        if (pt_cnt > 0) {
            const uint16_t* const pt_ids = *reinterpret_cast<const uint16_t* const*>(field + cell_off + 0x20u);
            if (pt_ids) {
                for (int32_t k = 0; k < pt_cnt; ++k) {
                    const int32_t id = static_cast<int32_t>(pt_ids[k]);
                    h = (h ^ static_cast<uint64_t>(static_cast<uint32_t>(id))) * kFnvPrime;
                    if (pts && id >= 0 && id < max_pts) {
                        const uint8_t* const pt = pts + static_cast<size_t>(id) * 12u;
                        uint64_t lo = 0u;
                        uint32_t hi = 0u;
                        std::memcpy(&lo, pt, 8u);
                        std::memcpy(&hi, pt + 8u, 4u);
                        h = (h ^ lo) * kFnvPrime;
                        h = (h ^ static_cast<uint64_t>(hi)) * kFnvPrime;
                    }
                }
            }
        }
        if (seg_cnt > 0) {
            const uint16_t* const seg_ids = *reinterpret_cast<const uint16_t* const*>(field + cell_off + 0x38u);
            if (seg_ids) {
                for (int32_t k = 0; k < seg_cnt; ++k) {
                    const int32_t sid = static_cast<int32_t>(seg_ids[k]);
                    h = (h ^ (static_cast<uint64_t>(static_cast<uint32_t>(sid)) ^ 0xA5A50000ULL)) * kFnvPrime;
                    if (segs && sid >= 0 && sid < max_segs) {
                        const uint8_t* const seg = segs + static_cast<size_t>(sid) * 16u;
                        uint64_t s0 = 0u, s1 = 0u;
                        std::memcpy(&s0, seg, 8u);
                        std::memcpy(&s1, seg + 8u, 8u);
                        h = (h ^ s0) * kFnvPrime;
                        h = (h ^ s1) * kFnvPrime;
                        if (pts) {
                            const int32_t i0 = static_cast<int32_t>(*reinterpret_cast<const uint16_t*>(seg + 0u));
                            const int32_t i1 = static_cast<int32_t>(*reinterpret_cast<const uint16_t*>(seg + 2u));
                            if (i0 < max_pts) {
                                const uint8_t* const p0 = pts + static_cast<size_t>(i0) * 12u;
                                uint64_t lo = 0u; uint32_t hi = 0u;
                                std::memcpy(&lo, p0, 8u); std::memcpy(&hi, p0 + 8u, 4u);
                                h = (h ^ lo) * kFnvPrime;
                                h = (h ^ static_cast<uint64_t>(hi)) * kFnvPrime;
                            }
                            if (i1 < max_pts) {
                                const uint8_t* const p1 = pts + static_cast<size_t>(i1) * 12u;
                                uint64_t lo = 0u; uint32_t hi = 0u;
                                std::memcpy(&lo, p1, 8u); std::memcpy(&hi, p1 + 8u, 4u);
                                h = (h ^ lo) * kFnvPrime;
                                h = (h ^ static_cast<uint64_t>(hi)) * kFnvPrime;
                            }
                        }
                    }
                }
            }
        }
        out_cell_hash[c] = MixHash64(h);
    }
}

void __fastcall DetourBorderFieldGenerate(uint8_t* field) noexcept {
    if (!field || !g_bf_init_best_ptr || !g_bf_eval_pixel_va ||
        (g_bf_dbg_flag1_ptr && *g_bf_dbg_flag1_ptr != 0u) ||
        (g_bf_dbg_flag2_ptr && *g_bf_dbg_flag2_ptr != 0u)) {
        g_orig_border_field_gen(field);
        return;
    }

    const uint16_t dim_u16 = *reinterpret_cast<const uint16_t*>(field + 0x08u);
    const uint32_t dim     = static_cast<uint32_t>(dim_u16);
    uint8_t* const owner_map = *reinterpret_cast<uint8_t**>(field + 0x10u);
    const uintptr_t vt     = *reinterpret_cast<const uintptr_t*>(field);
    const uintptr_t v30    = vt ? *reinterpret_cast<const uintptr_t*>(vt + 0x30u) : 0u;
    if (!owner_map || dim < 32u || dim > 4096u || (dim & 31u) != 0u || v30 != g_bf_eval_pixel_va) {
        g_orig_border_field_gen(field);
        return;
    }

    const size_t total_px = static_cast<size_t>(dim) * static_cast<size_t>(dim);
    const bool flags_sized = (*reinterpret_cast<const int32_t*>(field + 0xC02Cu) >= static_cast<int32_t>(total_px));

    uint64_t hdr_hash = 0u;
    uint64_t new_cell_hash[1024];
    HashBorderFieldCells(field, dim, hdr_hash, new_cell_hash);

    const uintptr_t field_key = reinterpret_cast<uintptr_t>(field);
    const uint32_t  cell_dim  = dim >> 5u;
    uint8_t dirty_mask[1024]{};
    uint32_t dirty_cnt = 1024u;
    bool have_cache = false;

    if (flags_sized) {
        AcquireSRWLockShared(&g_bf_cell_cache.lock);
        if (g_bf_cell_cache.slots) {
            for (uint32_t i = 0u; i < BorderFieldCellCache::kMaxFields; ++i) {
                const BorderFieldCacheSlot& s = g_bf_cell_cache.slots[i];
                if (s.field_ptr == field_key && s.dim == dim && s.hdr_hash == hdr_hash &&
                    s.prev_owner_map.size() == total_px) {
                    have_cache = true;
                    dirty_cnt  = 0u;
                    for (uint32_t c = 0u; c < 1024u; ++c) {
                        if (s.cell_hash[c] != new_cell_hash[c]) {
                            dirty_mask[c] = 1u;
                            ++dirty_cnt;
                        }
                    }
                    if (dirty_cnt == 0u) {
                        std::memcpy(owner_map, s.prev_owner_map.data(), total_px);
                    } else if (dirty_cnt <= 512u) {
                        const uint8_t* const prev = s.prev_owner_map.data();
                        for (uint32_t gy = 0u; gy < 32u; ++gy) {
                            const uint32_t y0 = gy * cell_dim;
                            for (uint32_t gx = 0u; gx < 32u; ++gx) {
                                const uint32_t c = (gy << 5u) + gx;
                                if (dirty_mask[c] != 0u) continue;
                                const uint32_t x0 = gx * cell_dim;
                                for (uint32_t dy = 0u; dy < cell_dim; ++dy) {
                                    const size_t row_off = static_cast<size_t>(y0 + dy) * dim + x0;
                                    std::memcpy(owner_map + row_off, prev + row_off, cell_dim);
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
        ReleaseSRWLockShared(&g_bf_cell_cache.lock);
    }

    if (have_cache && dirty_cnt == 0u) {
        thread_local uint32_t t_bf_hit_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_bf_hit_acc);
        return;
    }

    if (have_cache && dirty_cnt <= 512u) {
        auto& tls = t_bf_scores;
        tls.EnsureCutoffs(field);
        const float          init_best = *g_bf_init_best_ptr;
        const int32_t        max_pts   = *reinterpret_cast<const int32_t*>(field + 0xD884u);
        const uint8_t* const pts       = *reinterpret_cast<const uint8_t* const*>(field + 0xD878u);
        const float          falloff   = *reinterpret_cast<const float*>(field + 0xD860u);
        const float          w_pt_0    = *reinterpret_cast<const float*>(field + 0xD85Cu);
        const float          w_pt_nz   = *reinterpret_cast<const float*>(field + 0xD854u);
        const float          w_seg_0   = *reinterpret_cast<const float*>(field + 0xD858u);
        const float          w_seg_nz  = *reinterpret_cast<const float*>(field + 0xD850u);

        for (uint32_t gy = 0u; gy < 32u; ++gy) {
            const uint32_t y0 = gy * cell_dim;
            for (uint32_t gx = 0u; gx < 32u; ++gx) {
                const uint32_t c = (gy << 5u) + gx;
                if (dirty_mask[c] == 0u) continue;
                const uint32_t x0       = gx * cell_dim;
                const size_t   cell_off = static_cast<size_t>(c) * 48u;
                const int32_t  pt_cnt   = *reinterpret_cast<const int32_t*>(field + cell_off + 0x2Cu);
                const int32_t  seg_cnt  = *reinterpret_cast<const int32_t*>(field + cell_off + 0x44u);
                if (pt_cnt <= 0 && seg_cnt <= 0) {
                    for (uint32_t dy = 0u; dy < cell_dim; ++dy) {
                        std::memset(owner_map + static_cast<size_t>(y0 + dy) * dim + x0, 0, cell_dim);
                    }
                } else {
                    for (uint32_t dy = 0u; dy < cell_dim; ++dy) {
                        const uint32_t y  = y0 + dy;
                        const float    py = static_cast<float>(static_cast<int32_t>(y));
                        uint8_t* const row_out = owner_map + static_cast<size_t>(y) * dim + x0;
                        for (uint32_t dx = 0u; dx < cell_dim; ++dx) {
                            row_out[dx] = EvalBorderFieldPixelCore(
                                field, cell_off, pt_cnt, seg_cnt,
                                static_cast<float>(static_cast<int32_t>(x0 + dx)), py,
                                init_best, max_pts, pts, falloff,
                                w_pt_0, w_pt_nz, w_seg_0, w_seg_nz,
                                tls.cut_pt_0, tls.cut_pt_nz, tls.cut_seg_0, tls.cut_seg_nz,
                                tls);
                        }
                    }
                }
            }
        }

        AcquireSRWLockExclusive(&g_bf_cell_cache.lock);
        if (g_bf_cell_cache.slots) {
            for (uint32_t i = 0u; i < BorderFieldCellCache::kMaxFields; ++i) {
                BorderFieldCacheSlot& s = g_bf_cell_cache.slots[i];
                if (s.field_ptr == field_key && s.dim == dim && s.hdr_hash == hdr_hash &&
                    s.prev_owner_map.size() == total_px) {
                    s.lru_stamp = ++g_bf_cell_cache.lru_clock;
                    uint8_t* const prev = s.prev_owner_map.data();
                    for (uint32_t gy = 0u; gy < 32u; ++gy) {
                        const uint32_t y0 = gy * cell_dim;
                        for (uint32_t gx = 0u; gx < 32u; ++gx) {
                            const uint32_t c = (gy << 5u) + gx;
                            if (dirty_mask[c] == 0u) continue;
                            s.cell_hash[c] = new_cell_hash[c];
                            const uint32_t x0 = gx * cell_dim;
                            for (uint32_t dy = 0u; dy < cell_dim; ++dy) {
                                const size_t row_off = static_cast<size_t>(y0 + dy) * dim + x0;
                                std::memcpy(prev + row_off, owner_map + row_off, cell_dim);
                            }
                        }
                    }
                    break;
                }
            }
        }
        ReleaseSRWLockExclusive(&g_bf_cell_cache.lock);
        thread_local uint32_t t_bf_part_acc = 0u;
        BumpStatCold4096(g_stat_c9, t_bf_part_acc);
        return;
    }

    g_orig_border_field_gen(field);

    AcquireSRWLockExclusive(&g_bf_cell_cache.lock);
    if (!g_bf_cell_cache.slots) {
        g_bf_cell_cache.slots = new (std::nothrow) BorderFieldCacheSlot[BorderFieldCellCache::kMaxFields]();
    }
    if (g_bf_cell_cache.slots) {
        uint32_t target_idx = 0u;
        uint64_t best_lru   = UINT64_MAX;
        for (uint32_t i = 0u; i < BorderFieldCellCache::kMaxFields; ++i) {
            if (g_bf_cell_cache.slots[i].field_ptr == field_key) {
                target_idx = i;
                break;
            }
            if (g_bf_cell_cache.slots[i].field_ptr == 0u) {
                target_idx = i;
                best_lru   = 0u;
            } else if (g_bf_cell_cache.slots[i].lru_stamp < best_lru) {
                best_lru   = g_bf_cell_cache.slots[i].lru_stamp;
                target_idx = i;
            }
        }
        BorderFieldCacheSlot& s = g_bf_cell_cache.slots[target_idx];
        s.field_ptr = field_key;
        s.dim       = dim;
        s.hdr_hash  = hdr_hash;
        s.lru_stamp = ++g_bf_cell_cache.lru_clock;
        std::memcpy(s.cell_hash, new_cell_hash, sizeof(s.cell_hash));
        s.prev_owner_map.resize(total_px);
        std::memcpy(s.prev_owner_map.data(), owner_map, total_px);
    }
    ReleaseSRWLockExclusive(&g_bf_cell_cache.lock);
}

// CConnectedComponents::Build (0x15F7CB0) — 100% bit-exact inline 3-neighbor scanline UF + SSE2 zero-run skip
struct BorderCcBBox {
    uint16_t min_x;
    uint16_t min_y;
    uint16_t max_x;
    uint16_t max_y;
};
static_assert(sizeof(BorderCcBBox) == 8u, "BorderCcBBox must be 8 bytes");

__forceinline uint16_t BorderCcFindRoot(uint16_t* uf_parent, uint16_t lbl) noexcept {
    uint16_t par = uf_parent[lbl];
    while (lbl != par) {
        const uint16_t gp = uf_parent[par];
        uf_parent[lbl] = gp; // path halving: preserves every root & uf_parent[root]==root!
        lbl = gp;
        par = uf_parent[lbl];
    }
    return lbl;
}

__forceinline void BorderCcMergeInline(uint16_t* uf_parent,
                                       uint16_t* comp_max_depth,
                                       uint32_t* comp_deepest_idx,
                                       BorderCcBBox* comp_bbox,
                                       uint16_t dst_root,
                                       uint16_t src_root) noexcept {
    const uint16_t sd = comp_max_depth[src_root];
    if (comp_max_depth[dst_root] < sd) {
        comp_max_depth[dst_root]   = sd;
        comp_deepest_idx[dst_root] = comp_deepest_idx[src_root];
    }
    BorderCcBBox& bd = comp_bbox[dst_root];
    const BorderCcBBox& bs = comp_bbox[src_root];
    const uint32_t bd_any = static_cast<uint32_t>(bd.min_x) | static_cast<uint32_t>(bd.min_y) |
                            static_cast<uint32_t>(bd.max_x) | static_cast<uint32_t>(bd.max_y);
    const uint32_t bs_any = static_cast<uint32_t>(bs.min_x) | static_cast<uint32_t>(bs.min_y) |
                            static_cast<uint32_t>(bs.max_x) | static_cast<uint32_t>(bs.max_y);
    if (bd_any == 0u) {
        bd = bs;
    } else if (bs_any != 0u) {
        if (bs.min_x < bd.min_x) bd.min_x = bs.min_x;
        if (bs.min_y < bd.min_y) bd.min_y = bs.min_y;
        if (bs.max_x > bd.max_x) bd.max_x = bs.max_x;
        if (bs.max_y > bd.max_y) bd.max_y = bs.max_y;
    }
    uf_parent[src_root] = dst_root;
}

__forceinline void BorderCcUpdateBBox(BorderCcBBox& b, uint16_t x, uint16_t y) noexcept {
    const uint32_t b_any = static_cast<uint32_t>(b.min_x) | static_cast<uint32_t>(b.min_y) |
                           static_cast<uint32_t>(b.max_x) | static_cast<uint32_t>(b.max_y);
    if (b_any == 0u) {
        b.min_x = x;
        b.min_y = y;
        b.max_x = x;
        b.max_y = y;
    } else {
        if (x < b.min_x)  b.min_x = x;
        if (y < b.min_y)  b.min_y = y;
        if (x >= b.max_x) b.max_x = static_cast<uint16_t>(x + 1u);
        if (y >= b.max_y) b.max_y = static_cast<uint16_t>(y + 1u);
    }
}

void __fastcall DetourBorderCcBuild(uint8_t* self) noexcept {
    if (!self) return;
    const uint8_t* const  owner_map        = *reinterpret_cast<const uint8_t* const*>(self + 0x08u);
    const uint32_t        dim              = static_cast<uint32_t>(*reinterpret_cast<const uint16_t*>(self + 0x10u));
    uint16_t* const       labels           = *reinterpret_cast<uint16_t**>(self + 0x28u);
    uint16_t* const       depths           = *reinterpret_cast<uint16_t**>(self + 0x30u);
    uint16_t* const       uf_parent        = *reinterpret_cast<uint16_t**>(self + 0x40u);
    uint16_t* const       comp_max_depth   = *reinterpret_cast<uint16_t**>(self + 0x48u);
    uint32_t* const       comp_deepest_idx = *reinterpret_cast<uint32_t**>(self + 0x50u);
    auto* const           comp_bbox        = *reinterpret_cast<BorderCcBBox**>(self + 0x58u);
    if (!owner_map || !labels || !depths || !uf_parent || !comp_max_depth || !comp_deepest_idx || !comp_bbox) {
        g_orig_border_cc_build(self);
        return;
    }

    uint16_t next_label = *reinterpret_cast<const uint16_t*>(self + 0x38u);
    const __m128i vzero = _mm_setzero_si128();

    auto process_neighbor = [&](uint32_t nb_idx, uint8_t owner, uint16_t& min_depth, uint16_t& best_lbl) noexcept {
        if (owner_map[nb_idx] != owner) {
            min_depth = 0u;
        } else {
            const uint16_t nd = depths[nb_idx];
            if (nd < min_depth) min_depth = nd;
            const uint16_t root = BorderCcFindRoot(uf_parent, labels[nb_idx]);
            if (best_lbl == 0u || best_lbl == root) {
                best_lbl = root;
            } else if (best_lbl < root) {
                BorderCcMergeInline(uf_parent, comp_max_depth, comp_deepest_idx, comp_bbox, best_lbl, root);
            } else {
                BorderCcMergeInline(uf_parent, comp_max_depth, comp_deepest_idx, comp_bbox, root, best_lbl);
                best_lbl = root;
            }
        }
    };

    for (uint32_t y = 0u; y < dim; ++y) {
        const uint32_t cur_row_base  = y * dim;
        const uint32_t prev_row_base = cur_row_base - dim; // valid when y > 0
        const uint8_t* const row_own = owner_map + cur_row_base;
        const uint16_t y16           = static_cast<uint16_t>(y);

        uint32_t x = 0u;
        while (x < dim) {
            // Baseline SSE2 zero-run skip: skip 16 unclaimed (owner == 0) pixels per step!
            while (x + 16u <= dim) {
                const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(row_own + x));
                const uint32_t nz_mask = static_cast<uint32_t>(~_mm_movemask_epi8(_mm_cmpeq_epi8(v, vzero))) & 0xFFFFu;
                if (nz_mask == 0u) {
                    x += 16u;
                    continue;
                }
                unsigned long first_nz = 0u;
                _BitScanForward(&first_nz, nz_mask);
                x += static_cast<uint32_t>(first_nz);
                break;
            }
            if (x >= dim) break;
            const uint8_t owner = row_own[x];
            if (owner == 0u) {
                ++x;
                continue;
            }

            uint16_t min_depth = 0xFFFFu;
            uint16_t best_lbl  = 0u;
            // Exact vanilla neighbor order: TOP, TOP-LEFT, LEFT!
            if (y > 0u) {
                process_neighbor(prev_row_base + x, owner, min_depth, best_lbl);
                if (x > 0u) {
                    process_neighbor(prev_row_base + x - 1u, owner, min_depth, best_lbl);
                    process_neighbor(cur_row_base + x - 1u, owner, min_depth, best_lbl);
                }
            } else if (x > 0u) {
                process_neighbor(cur_row_base + x - 1u, owner, min_depth, best_lbl);
            }

            const uint16_t depth   = static_cast<uint16_t>(min_depth + 1u); // wraps 0xFFFF -> 0 at (0,0), exact!
            const uint32_t cur_idx = cur_row_base + x;
            const uint16_t x16     = static_cast<uint16_t>(x);

            if (best_lbl != 0u) {
                labels[cur_idx] = best_lbl;
                depths[cur_idx] = depth;
                if (comp_max_depth[best_lbl] < depth) {
                    comp_max_depth[best_lbl]   = depth;
                    comp_deepest_idx[best_lbl] = cur_idx;
                }
                BorderCcUpdateBBox(comp_bbox[best_lbl], x16, y16);
            } else {
                const uint16_t nl = next_label;
                labels[cur_idx]      = nl;
                depths[cur_idx]      = depth;
                uf_parent[nl]        = nl;
                comp_max_depth[nl]   = depth;
                comp_deepest_idx[nl] = cur_idx;
                BorderCcUpdateBBox(comp_bbox[nl], x16, y16);
                next_label = static_cast<uint16_t>(nl + 1u);
            }
            ++x;
        }
    }

    *reinterpret_cast<uint16_t*>(self + 0x38u) = next_label;
    thread_local uint32_t t_cc_acc = 0u;
    BumpStatCold4096(g_stat_c9, t_cc_acc);
}

void InstallBorderSdfAccel(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    if (sigs.rva_border_sdf_row_fn && sigs.near_border_sdf_row_fn >= 5u) {
        HookFn("Border.SdfRowSweep",
               host_base,
               sigs.rva_border_sdf_row_fn,
               sigs.near_border_sdf_row_fn,
               reinterpret_cast<void*>(&DetourBorderSdfRowSweep),
               reinterpret_cast<void**>(&g_orig_border_sdf_row));
    }

    if (sigs.rva_border_sdf_gen_fn && sigs.near_border_sdf_gen_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_border_sdf_gen_fn;
        // +0x8C: F7 35 <g_Downsample>
        static constexpr uint8_t kDsPat[]  = { 0x33u, 0xD2u, 0x8Bu, 0xC7u, 0xF7u, 0x35u };
        static constexpr uint8_t kDsMask[] = { 1,1, 1,1, 1,1 };
        // +0xFD: F3 44 0F 10 1D <g_Radius>
        static constexpr uint8_t kRadPat[]  = { 0xF3u, 0x44u, 0x0Fu, 0x10u, 0x1Du };
        static constexpr uint8_t kRadMask[] = { 1,1,1,1,1 };
        // +0x880: 48 8B 4E 08 E8 <0x1515BB0 DumpSdfImageDebug>
        static constexpr uint8_t kDmpPat[]  = { 0x48u, 0x8Bu, 0x4Eu, 0x08u, 0xE8u };
        static constexpr uint8_t kDmpMask[] = { 1,1,1,1, 1 };
        // +0xA2A: 80 3D <g_BlurEnable> 00 0F 84
        static constexpr uint8_t kBePat[]   = { 0x80u, 0x3Du, 0,0,0,0, 0x00u, 0x0Fu, 0x84u };
        static constexpr uint8_t kBeMask[]  = { 1,1, 0,0,0,0, 1, 1,1 };
        // +0xA64: 48 8B CE E8 <0x082D870 CArray<u8>::Resize>
        static constexpr uint8_t kRszPat[]  = { 0x48u, 0x8Bu, 0xCEu, 0xE8u };
        static constexpr uint8_t kRszMask[] = { 1,1,1, 1 };
        // +0xA6F: 39 3D <g_BlurIters> 0F 86
        static constexpr uint8_t kBiPat[]   = { 0x39u, 0x3Du, 0,0,0,0, 0x0Fu, 0x86u };
        static constexpr uint8_t kBiMask[]  = { 1,1, 0,0,0,0, 1,1 };

        const uintptr_t h_ds  = FindPatternInSpan(fn_addr + 0x78u, 0x30u, kDsPat, kDsMask, sizeof(kDsPat));
        const uintptr_t h_rad = FindPatternInSpan(fn_addr + 0xE8u, 0x30u, kRadPat, kRadMask, sizeof(kRadPat));
        const uintptr_t h_dmp = FindPatternInSpan(fn_addr + 0x850u, 0x60u, kDmpPat, kDmpMask, sizeof(kDmpPat));
        const uintptr_t h_be  = FindPatternInSpan(fn_addr + 0xA00u, 0x60u, kBePat, kBeMask, sizeof(kBePat));
        const uintptr_t h_rsz = h_be ? FindPatternInSpan(h_be + 0x20u, 0x40u, kRszPat, kRszMask, sizeof(kRszPat)) : 0u;
        const uintptr_t h_bi  = h_rsz ? FindPatternInSpan(h_rsz, 0x20u, kBiPat, kBiMask, sizeof(kBiPat)) : 0u;

        uintptr_t ds_va = 0u, rad_va = 0u, dmp_fn = 0u, be_va = 0u, rsz_fn = 0u, bi_va = 0u, dmp_flag_va = 0u;
        if (h_ds && h_rad && h_dmp && h_be && h_rsz && h_bi &&
            DecodeRel32Target(h_ds + 4u, 6u, 2u, &ds_va) &&
            DecodeRel32Target(h_rad, 9u, 5u, &rad_va) &&
            DecodeCallE8Target(h_dmp + 4u, &dmp_fn) &&
            DecodeRel32Target(h_be, 7u, 2u, &be_va) &&
            DecodeCallE8Target(h_rsz + 3u, &rsz_fn) &&
            DecodeRel32Target(h_bi, 6u, 2u, &bi_va)) {
            // Decode dump flag from DumpSdfImageDebug (0x1515BB0 + 0x37: `44 38 25 <g_DumpFlag>`)
            static constexpr uint8_t kDfPat[]  = { 0x44u, 0x38u, 0x25u, 0,0,0,0, 0x0Fu, 0x84u };
            static constexpr uint8_t kDfMask[] = { 1,1,1, 0,0,0,0, 1,1 };
            const uintptr_t h_df = FindPatternInSpan(dmp_fn + 0x28u, 0x30u, kDfPat, kDfMask, sizeof(kDfPat));
            if (h_df && DecodeRel32Target(h_df, 7u, 3u, &dmp_flag_va)) {
                g_sdf_downsample_ptr  = reinterpret_cast<const uint32_t*>(ds_va);
                g_sdf_radius_ptr      = reinterpret_cast<const float*>(rad_va);
                g_sdf_blur_enable_ptr = reinterpret_cast<const uint8_t*>(be_va);
                g_sdf_blur_iters_ptr  = reinterpret_cast<const uint32_t*>(bi_va);
                g_sdf_dump_flag_ptr   = reinterpret_cast<const uint8_t*>(dmp_flag_va);
                g_sdf_fn_arr_resize   = reinterpret_cast<FnSdfArrResize>(rsz_fn);
                HookFn("Border.SdfGenerate",
                       host_base,
                       sigs.rva_border_sdf_gen_fn,
                       sigs.near_border_sdf_gen_fn,
                       reinterpret_cast<void*>(&DetourBorderSdfGenerate),
                       reinterpret_cast<void**>(&g_orig_border_sdf_gen));
            }
        }
    }

    if (sigs.rva_border_field_pixel_fn && sigs.near_border_field_pixel_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_border_field_pixel_fn;
        // +0x4D: F3 0F 10 35 <g_InitBestScore>
        static constexpr uint8_t kIbPat[]  = { 0xF3u, 0x0Fu, 0x10u, 0x35u };
        static constexpr uint8_t kIbMask[] = { 1,1,1,1 };
        const uintptr_t h_ib = FindPatternInSpan(fn_addr + 0x38u, 0x30u, kIbPat, kIbMask, sizeof(kIbPat));
        uintptr_t ib_va = 0u;
        if (h_ib && DecodeRel32Target(h_ib, 8u, 4u, &ib_va)) {
            g_bf_init_best_ptr = reinterpret_cast<const float*>(ib_va);
            g_bf_eval_pixel_va = fn_addr;
            HookFn("Border.FieldEvalPixel",
                   host_base,
                   sigs.rva_border_field_pixel_fn,
                   sigs.near_border_field_pixel_fn,
                   reinterpret_cast<void*>(&DetourBorderFieldEvalPixel),
                   reinterpret_cast<void**>(&g_orig_border_field_px));
        }
    }

    if (sigs.rva_border_field_gen_fn && sigs.near_border_field_gen_fn >= 5u &&
        g_bf_init_best_ptr && g_bf_eval_pixel_va) {
        const uintptr_t fn_addr = host_base + sigs.rva_border_field_gen_fn;
        static constexpr uint8_t kDbg1P[] = { 0x44u, 0x38u, 0x2Du, 0,0,0,0, 0x74u };
        static constexpr uint8_t kDbg1M[] = { 1,1,1, 0,0,0,0, 1 };
        static constexpr uint8_t kDbg2P[] = { 0x80u, 0x3Du, 0,0,0,0, 0x00u, 0x74u };
        static constexpr uint8_t kDbg2M[] = { 1,1, 0,0,0,0, 1, 1 };
        const uintptr_t h_d1 = FindPatternInSpan(fn_addr + 0x0Cu, 0x24u, kDbg1P, kDbg1M, sizeof(kDbg1P));
        const uintptr_t h_d2 = FindPatternInSpan(fn_addr + 0x650u, 0xA0u, kDbg2P, kDbg2M, sizeof(kDbg2P));
        uintptr_t d1_va = 0u, d2_va = 0u;
        if (h_d1 && DecodeRel32Target(h_d1, 7u, 3u, &d1_va) &&
            h_d2 && DecodeRel32Target(h_d2, 7u, 2u, &d2_va)) {
            g_bf_dbg_flag1_ptr = reinterpret_cast<const uint8_t*>(d1_va);
            g_bf_dbg_flag2_ptr = reinterpret_cast<const uint8_t*>(d2_va);
            HookFn("Border.FieldGenerateCellCache",
                   host_base,
                   sigs.rva_border_field_gen_fn,
                   sigs.near_border_field_gen_fn,
                   reinterpret_cast<void*>(&DetourBorderFieldGenerate),
                   reinterpret_cast<void**>(&g_orig_border_field_gen));
        }
    }

    if (sigs.rva_border_cc_build_fn && sigs.near_border_cc_build_fn >= 5u) {
        HookFn("Border.ConnectedComponentsFast",
               host_base,
               sigs.rva_border_cc_build_fn,
               sigs.near_border_cc_build_fn,
               reinterpret_cast<void*>(&DetourBorderCcBuild),
               reinterpret_cast<void**>(&g_orig_border_cc_build));
    }
}

// ShipSize Upkeep (0x017CFD00), DiploActTrig (0x005B7930), AI LPT Schedule (0x00C93650)
using FnShipSizeUpkeep  = void(__fastcall*)(uint8_t* ship, uint8_t* a2, uint8_t* a3, uint8_t* out_r14);
using FnSuGetDesign     = const uint8_t*(__fastcall*)(const uint8_t* ship_518);
using FnSuGetMask       = void(__fastcall*)(uint8_t* ship, void* mask_struct);
using FnSuFillUpkeep    = void(__fastcall*)(uint8_t* ship_510, void* scratch_tbl, int64_t scale_1e5);

FnShipSizeUpkeep       g_orig_ship_size_upkeep = nullptr;
const uint8_t* const*  g_su_res_db_slot        = nullptr;
uintptr_t              g_su_mask_vtbl          = 0u;
uintptr_t              g_su_subs_vtbl          = 0u;
FnSuGetMask            g_su_fn_get_mask        = nullptr;
FnSuFillUpkeep         g_su_fn_fill_upkeep     = nullptr;

struct SuArrHdr {
    int64_t* data;
    int32_t  cap;
    int32_t  count;
    void*    alloc;
};
static_assert(sizeof(SuArrHdr) == 0x18u, "SuArrHdr must be 24 bytes");

struct SuSubSlot {
    SuArrHdr* ptr;
    SuArrHdr  hdr;
};
static_assert(sizeof(SuSubSlot) == 0x20u, "SuSubSlot must be 32 bytes");

struct SuScratchTbl {
    SuArrHdr*  tot_ptr;
    SuArrHdr   tot_hdr;
    uintptr_t  subs_vt;
    SuSubSlot* subs_arr;
    int32_t    subs_cap;
    int32_t    subs_cnt;
};
static_assert(sizeof(SuScratchTbl) == 0x38u, "SuScratchTbl must be 56 bytes");

struct SuMaskStruct {
    void*     hdr_ptr;    // +0x00 -> &data_ptr
    int64_t*  data_ptr;   // +0x08
    int32_t   cap;        // +0x10
    int32_t   count;      // +0x14
    void*     alloc_ptr;  // +0x18 -> &alloc_vtbl
    uintptr_t alloc_vtbl; // +0x20
    int64_t*  alloc_buf;  // +0x28
    int32_t   alloc_cap;  // +0x30
    int32_t   pad34;      // +0x34
};
static_assert(sizeof(SuMaskStruct) == 0x38u, "SuMaskStruct must be 56 bytes");

struct ShipUpkeepScratchTls {
    std::vector<int64_t>   flat_vals;
    std::vector<int64_t>   mask_buf;
    std::vector<SuSubSlot> sub_slots;
    int32_t                cur_res_cnt = 0;
    int32_t                cur_sub_cnt = 0;
    bool                   in_use      = false;
};
thread_local ShipUpkeepScratchTls t_su_scratch;

__forceinline void MaskClearI64Sse2(int64_t* dst, const int64_t* mask, int32_t count) noexcept {
    // Baseline SSE2 only: clear dst[k] to 0 wherever mask[k] != 0
    const __m128i v_zero = _mm_setzero_si128();
    int32_t k = 0;
    for (; k + 2 <= count; k += 2) {
        const __m128i vm  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(mask + k));
        const __m128i eq32 = _mm_cmpeq_epi32(vm, v_zero);
        const __m128i eq64 = _mm_and_si128(eq32, _mm_shuffle_epi32(eq32, 0xB1));
        const __m128i vd  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + k));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + k), _mm_and_si128(vd, eq64));
    }
    if (k < count && mask[k] != 0LL) dst[k] = 0LL;
}

__forceinline void AtomicAddZeroSkipI64(int64_t* dst, const int64_t* src, int32_t count) noexcept {
    for (int32_t k = 0; k < count; ++k) {
        const int64_t v = src[k];
        if (v != 0LL) {
            _InterlockedExchangeAdd64(reinterpret_cast<volatile long long*>(dst + k), static_cast<long long>(v));
        }
    }
}

void __fastcall DetourShipSizeUpkeep(uint8_t* ship, uint8_t* a2, uint8_t* a3, uint8_t* out_r14) noexcept {
    if (!ship || !a3 || !out_r14) {
        g_orig_ship_size_upkeep(ship, a2, a3, out_r14);
        return;
    }
    // Exact fast-exits (0x017CFD39..0x017CFD6A)
    if ((a3[9] & 1u) != 0u) return;
    const uint8_t* s518 = ship + 0x518u;
    const uintptr_t vt  = *reinterpret_cast<const uintptr_t*>(s518);
    const uint8_t* des  = (*reinterpret_cast<const FnSuGetDesign*>(vt + 0x10u))(s518);
    if (!des) return;
    const uint32_t c12c = *reinterpret_cast<const uint32_t*>(des + 0x12Cu) - 1u;
    if (c12c <= 1u) return;
    if (((*reinterpret_cast<const uint32_t*>(des + 0x30u) >> 12u) & 1u) != 0u) return;

    // Only accelerate the hot a3[8] == 5 path when script profiler is OFF and not re-entering
    if (a3[8] != 5u || !stellaris_sim::IsScriptProfilerOffExport() ||
        !g_su_res_db_slot || !g_su_mask_vtbl || !g_su_subs_vtbl ||
        !g_su_fn_get_mask || !g_su_fn_fill_upkeep || t_su_scratch.in_use) {
        g_orig_ship_size_upkeep(ship, a2, a3, out_r14);
        return;
    }

    const uint8_t* res_db = *g_su_res_db_slot;
    if (!res_db) {
        g_orig_ship_size_upkeep(ship, a2, a3, out_r14);
        return;
    }
    const int32_t res_cnt = *reinterpret_cast<const int32_t*>(res_db + 0x64u);
    const int32_t sub_cnt = *reinterpret_cast<const int32_t*>(out_r14 + 0x2Cu);
    if (res_cnt <= 0 || res_cnt > 4096 || sub_cnt < 0 || sub_cnt > 4096) {
        g_orig_ship_size_upkeep(ship, a2, a3, out_r14);
        return;
    }

    auto& sc = t_su_scratch;
    sc.in_use = true;

    const size_t total_i64 = static_cast<size_t>(sub_cnt + 1) * static_cast<size_t>(res_cnt);
    if (sc.flat_vals.size() < total_i64) {
        sc.flat_vals.resize(total_i64, 0LL);
    }
    std::memset(sc.flat_vals.data(), 0, total_i64 * sizeof(int64_t));

    if (sc.mask_buf.size() < static_cast<size_t>(res_cnt)) {
        sc.mask_buf.resize(static_cast<size_t>(res_cnt), 0LL);
    }
    std::memset(sc.mask_buf.data(), 0, static_cast<size_t>(res_cnt) * sizeof(int64_t));

    if (sc.sub_slots.size() < static_cast<size_t>(sub_cnt)) {
        sc.sub_slots.resize(static_cast<size_t>(sub_cnt));
    }

    // Build stack SuMaskStruct matching [rbp+0x48..0x7F] and invoke 0x00DB64A0
    SuMaskStruct mask_s{};
    mask_s.hdr_ptr    = &mask_s.data_ptr;
    mask_s.data_ptr   = sc.mask_buf.data();
    mask_s.cap        = res_cnt;
    mask_s.count      = res_cnt;
    mask_s.alloc_ptr  = &mask_s.alloc_vtbl;
    mask_s.alloc_vtbl = g_su_mask_vtbl;
    mask_s.alloc_buf  = sc.mask_buf.data();
    mask_s.alloc_cap  = res_cnt;
    g_su_fn_get_mask(ship, &mask_s);

    // Build scratch SuScratchTbl backed 100% by C++ TLS vectors (zero malloc/free!)
    SuScratchTbl tbl{};
    tbl.tot_ptr       = &tbl.tot_hdr;
    tbl.tot_hdr.data  = sc.flat_vals.data();
    tbl.tot_hdr.cap   = res_cnt;
    tbl.tot_hdr.count = res_cnt;
    tbl.tot_hdr.alloc = nullptr;
    tbl.subs_vt       = g_su_subs_vtbl;
    tbl.subs_arr      = (sub_cnt > 0) ? sc.sub_slots.data() : nullptr;
    tbl.subs_cap      = sub_cnt;
    tbl.subs_cnt      = sub_cnt;

    for (int32_t j = 0; j < sub_cnt; ++j) {
        SuSubSlot& ss = sc.sub_slots[static_cast<size_t>(j)];
        ss.ptr       = &ss.hdr;
        ss.hdr.data  = sc.flat_vals.data() + static_cast<size_t>(j + 1) * static_cast<size_t>(res_cnt);
        ss.hdr.cap   = res_cnt;
        ss.hdr.count = res_cnt;
        ss.hdr.alloc = nullptr;
    }

    g_su_fn_fill_upkeep(ship + 0x510u, &tbl, 100000LL);

    // SSE2 mask-clear total & sub-tables (matches 0x017CFF57..0x017CFFE9)
    const int64_t* mask_p = mask_s.data_ptr;
    const int32_t mask_lim = (mask_s.count < res_cnt) ? mask_s.count : res_cnt;
    bool any_mask = false;
    if (mask_p != nullptr) {
        for (int32_t k = 0; k < mask_lim; ++k) {
            if (mask_p[k] != 0LL) { any_mask = true; break; }
        }
    }
    if (any_mask) {
        MaskClearI64Sse2(tbl.tot_hdr.data, mask_p, mask_lim);
        for (int32_t j = 0; j < sub_cnt; ++j) {
            MaskClearI64Sse2(sc.sub_slots[static_cast<size_t>(j)].hdr.data, mask_p, mask_lim);
        }
    }

    // Zero-skip atomic merge into out_r14 (exact thread-safe match with 0x017D02E0!)
    const int32_t out_tot_cnt = *reinterpret_cast<const int32_t*>(out_r14 + 0x14u);
    int64_t*      out_tot_dat = *reinterpret_cast<int64_t* const*>(out_r14 + 0x08u);
    if (out_tot_cnt > 0 && out_tot_dat) {
        const int32_t n = (out_tot_cnt < res_cnt) ? out_tot_cnt : res_cnt;
        AtomicAddZeroSkipI64(out_tot_dat, tbl.tot_hdr.data, n);
    }
    const int32_t out_sub_cnt = *reinterpret_cast<const int32_t*>(out_r14 + 0x2Cu);
    if (out_sub_cnt > 0) {
        const uint8_t* out_subs = *reinterpret_cast<const uint8_t* const*>(out_r14 + 0x20u);
        if (out_subs) {
            const int32_t lim = (out_sub_cnt < sub_cnt) ? out_sub_cnt : sub_cnt;
            for (int32_t j = 0; j < lim; ++j) {
                const uint8_t* os  = out_subs + static_cast<size_t>(j) * 0x18u;
                const int32_t  oc  = *reinterpret_cast<const int32_t*>(os + 0x14u);
                int64_t*       od  = *reinterpret_cast<int64_t* const*>(os + 0x08u);
                if (oc > 0 && od) {
                    const int32_t n = (oc < res_cnt) ? oc : res_cnt;
                    AtomicAddZeroSkipI64(od, sc.sub_slots[static_cast<size_t>(j)].hdr.data, n);
                }
            }
        }
    }

    // Free any buffer grown off our TLS mask_buf by g_su_fn_get_mask so it can never leak
    if (mask_s.data_ptr != nullptr && mask_s.data_ptr != sc.mask_buf.data() && mask_s.alloc_ptr != nullptr) {
        using FnSuFree = void(__fastcall*)(void* alloc, void* ptr);
        const uintptr_t avt = *reinterpret_cast<const uintptr_t*>(mask_s.alloc_ptr);
        if (avt != 0u) {
            (*reinterpret_cast<const FnSuFree*>(avt + 0x10u))(mask_s.alloc_ptr, mask_s.data_ptr);
        }
    }

    sc.in_use = false;
}

// CDiploAction trigger eval (0x005B7930): dual POD LightEventScope + ParFor (action, A, B) memo
using FnDiploActTrig = uint8_t(__fastcall*)(const uint8_t* action,
                                            const uint8_t* country_a,
                                            const uint8_t* country_b,
                                            void* out_tooltip);
using FnDiploTrigV2  = uint8_t(__fastcall*)(const uint8_t* trig, void* scope);

FnDiploActTrig   g_orig_diplo_act_trig   = nullptr;
uintptr_t        g_diplo_scope_vtbl_a    = 0u;
uintptr_t        g_diplo_scope_vtbl_b    = 0u;
FnUltraScopeDtor g_diplo_fn_scope_dtor   = nullptr;

struct DiploActMemoSlot {
    const void* action = nullptr;
    uint32_t    a_id   = 0xFFFFFFFFu;
    uint32_t    b_id   = 0xFFFFFFFFu;
    uint32_t    ep     = 0u;
    uint8_t     res    = 0u;
    uint8_t     pad[3]{};
};

struct DiploActMemoTls {
    static constexpr uint32_t kSlots = 2048u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    DiploActMemoSlot* slots = nullptr;

    ~DiploActMemoTls() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline DiploActMemoSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) DiploActMemoSlot[kSlots]();
        return slots;
    }
};
thread_local DiploActMemoTls t_diplo_act_memo;

__forceinline void InitDiploPodScope(uint64_t (&q)[46], uint32_t country_id, void* from_ptr) noexcept {
    std::memset(q, 0, sizeof(q));
    uint8_t* b = reinterpret_cast<uint8_t*>(q);
    *reinterpret_cast<uintptr_t*>(b + 0x00u) = g_diplo_scope_vtbl_a;
    *reinterpret_cast<uint64_t*>(b + 0x08u)  = 4ULL;
    *reinterpret_cast<uint32_t*>(b + 0x10u)  = country_id;
    *reinterpret_cast<uint32_t*>(b + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(b + 0x30u)     = b;
    *reinterpret_cast<void**>(b + 0x38u)     = from_ptr ? from_ptr : b;
    *reinterpret_cast<void**>(b + 0x40u)     = b;
    *reinterpret_cast<uint32_t*>(b + 0x68u)  = 0xEDE419C6u;
    *reinterpret_cast<uintptr_t*>(b + 0x70u) = g_diplo_scope_vtbl_b;
    *reinterpret_cast<void**>(b + 0x78u)     = b + 0x88u;
    *reinterpret_cast<int32_t*>(b + 0x80u)   = 4;
    *reinterpret_cast<int32_t*>(b + 0x84u)   = 0;
}

__forceinline void TeardownDiploPodScope(uint64_t (&q)[46]) noexcept {
    uint8_t* b = reinterpret_cast<uint8_t*>(q);
    const uintptr_t any_ptr =
        *reinterpret_cast<const uintptr_t*>(b + 0x48u) |
        *reinterpret_cast<const uintptr_t*>(b + 0x50u) |
        *reinterpret_cast<const uintptr_t*>(b + 0x58u) |
        *reinterpret_cast<const uintptr_t*>(b + 0x60u);
    const int32_t arr_cnt = *reinterpret_cast<const int32_t*>(b + 0x84u);
    const void*   arr_ptr = *reinterpret_cast<const void* const*>(b + 0x78u);
    if ((any_ptr != 0u || arr_cnt != 0 || arr_ptr != (b + 0x88u)) && g_diplo_fn_scope_dtor) {
        g_diplo_fn_scope_dtor(b);
    }
}

uint8_t __fastcall DetourDiploActTrig(const uint8_t* action,
                                      const uint8_t* country_a,
                                      const uint8_t* country_b,
                                      void* out_tooltip) noexcept {
    if (!action) return 1u;
    if (*reinterpret_cast<const int32_t*>(action + 0x304u) == 0) return 1u;

    if (out_tooltip != nullptr || !country_a || !country_b ||
        !g_diplo_scope_vtbl_a || !g_diplo_scope_vtbl_b || !g_diplo_fn_scope_dtor ||
        !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_diplo_act_trig(action, country_a, country_b, out_tooltip);
    }

    const uint32_t a_id = *reinterpret_cast<const uint32_t*>(country_a + 0x20u);
    const uint32_t b_id = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);

    const bool in_ro = stellaris_deep::IsInReadOnlyParForContext();
    DiploActMemoSlot* slot = nullptr;
    uint32_t ep = 0u;
    if (in_ro) {
        ep = stellaris_deep::GetDeepEpoch();
        if (DiploActMemoSlot* tbl = t_diplo_act_memo.Ensure()) {
            const uint32_t h = static_cast<uint32_t>(
                ((reinterpret_cast<uintptr_t>(action) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
                (static_cast<uint64_t>(a_id) * 0xBF58476D1CE4E5B9ULL) ^
                (static_cast<uint64_t>(b_id) * 0x94D049BB133111EBULL));
            slot = &tbl[h & DiploActMemoTls::kMask];
            if (slot->ep == ep && slot->action == action && slot->a_id == a_id && slot->b_id == b_id) {
                return slot->res;
            }
        }
    }

    uint64_t scope_b[46];
    uint64_t scope_a[46];
    InitDiploPodScope(scope_b, b_id, nullptr);
    InitDiploPodScope(scope_a, a_id, scope_b);

    const uint8_t* trig = action + 0x278u;
    const uintptr_t tvt = *reinterpret_cast<const uintptr_t*>(trig);
    const uint8_t res   = (*reinterpret_cast<const FnDiploTrigV2*>(tvt + 0x10u))(trig, scope_a);

    TeardownDiploPodScope(scope_b);
    TeardownDiploPodScope(scope_a);

    if (slot) {
        slot->action = action;
        slot->a_id   = a_id;
        slot->b_id   = b_id;
        slot->ep     = ep;
        slot->res    = res;
    }
    return res;
}

// CAIManager::ParallelUpdate (0x00C93650) Deterministic LPT Scheduling (Cadence Timers + Empire Size)
// Mid-function stub at `mov [rbp+0x40], rdi; cmp byte ptr [rip+disp32], 0` -> zero double-hook!
const uint8_t* const* g_ai_lpt_country_pool_slot = nullptr;

struct AiLptEntry {
    void*    ai_ptr;
    uint32_t weight;
    uint32_t orig_idx;
};
std::vector<AiLptEntry> g_ai_lpt_entries;
std::vector<void*>      g_ai_lpt_sorted;

void* const* __fastcall PrepareAiLptSchedule(void* const* orig_arr, int32_t count) noexcept {
    if (!orig_arr || count <= 2 || count > 8192 || !g_ai_lpt_country_pool_slot) {
        return orig_arr;
    }
    const uint8_t* cpool = *g_ai_lpt_country_pool_slot;
    if (!cpool) return orig_arr;

    const uint32_t pool_cnt = *reinterpret_cast<const uint32_t*>(cpool + 0x20u);
    const uint8_t* pool_arr = *reinterpret_cast<const uint8_t* const*>(cpool + 0x18u);
    if (!pool_arr) return orig_arr;

    const size_t n = static_cast<size_t>(count);
    g_ai_lpt_entries.resize(n);
    g_ai_lpt_sorted.resize(n);

    for (size_t i = 0u; i < n; ++i) {
        const uint8_t* ai = reinterpret_cast<const uint8_t*>(orig_arr[i]);
        uint32_t weight = 0u;
        if (ai) {
            // Verified 0x01CB8484 & 0x01CC10F0: +0x328 cid, +0x334 weekly, +0x338 monthly, +0x33C yearly, +0x354 modules
            const uint32_t cid        = *reinterpret_cast<const uint32_t*>(ai + 0x328u);
            const bool     do_weekly  = (*reinterpret_cast<const int32_t*>(ai + 0x334u) <= 1);
            const bool     do_monthly = (*reinterpret_cast<const int32_t*>(ai + 0x338u) <= 1);
            const bool     do_yearly  = (*reinterpret_cast<const int32_t*>(ai + 0x33Cu) <= 1);
            uint32_t base_size = 1u;
            const int32_t active_mods = *reinterpret_cast<const int32_t*>(ai + 0x354u);
            if (active_mods > 0) base_size += static_cast<uint32_t>(active_mods) * 4u;
            const uint32_t idx = cid & 0xFFFFFFu;
            if (idx < pool_cnt) {
                const uint8_t* c = *reinterpret_cast<const uint8_t* const*>(pool_arr + static_cast<size_t>(idx) * 16u + 8u);
                if (c && *reinterpret_cast<const uint32_t*>(c + 0x20u) == cid) {
                    // Verified 0x00CF9449: true owned-planet count at c + 0x3464 + g_country_hi_delta (0x34A4 on v4.6.2)
                    const int32_t planets = *reinterpret_cast<const int32_t*>(c + 0x3464u + g_country_hi_delta);
                    const int32_t fleets  = *reinterpret_cast<const int32_t*>(c + 0x1F84u);
                    if (planets > 0) base_size += static_cast<uint32_t>(planets) * 16u;
                    if (fleets > 0)  base_size += static_cast<uint32_t>(fleets);
                }
            }
            const uint32_t mult = 1u + (do_weekly ? 8u : 0u) + (do_monthly ? 4u : 0u) + (do_yearly ? 4u : 0u);
            weight = base_size * mult;
        }
        g_ai_lpt_entries[i] = AiLptEntry{ orig_arr[i], weight, static_cast<uint32_t>(i) };
    }

    std::sort(g_ai_lpt_entries.begin(), g_ai_lpt_entries.end(),
              [](const AiLptEntry& a, const AiLptEntry& b) noexcept {
                  if (a.weight != b.weight) return a.weight > b.weight;
                  return a.orig_idx < b.orig_idx;
              });

    for (size_t i = 0u; i < n; ++i) {
        g_ai_lpt_sorted[i] = g_ai_lpt_entries[i].ai_ptr;
    }
    return g_ai_lpt_sorted.data();
}

void InstallEndgameDeepUltra(uintptr_t host_base) noexcept {
    const auto& sigs = stellaris_sigs::g_sigs;

    // CShipSize Upkeep (0x017CFD00): TLS scratch table + SSE2 mask-clear + zero-skip atomic merge
    if (sigs.rva_ship_size_upkeep_fn && sigs.near_ship_size_upkeep_fn >= 5u) {
        const uintptr_t fn_addr = host_base + sigs.rva_ship_size_upkeep_fn;
        static constexpr uint8_t kResDbP[]  = { 0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x48u, 0x63u, 0x50u, 0x64u };
        static constexpr uint8_t kResDbM[]  = { 1,1,1, 0,0,0,0, 1,1,1,1 };
        static constexpr uint8_t kMaskVtP[] = { 0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x48u, 0x89u, 0x45u, 0x68u };
        static constexpr uint8_t kMaskVtM[] = { 1,1,1, 0,0,0,0, 1,1,1,1 };
        static constexpr uint8_t kGetMP[]   = { 0x48u, 0x8Du, 0x55u, 0x48u, 0x48u, 0x8Bu, 0xCEu, 0xE8u };
        static constexpr uint8_t kGetMM[]   = { 1,1,1,1, 1,1,1, 1 };
        static constexpr uint8_t kSubVtP[]  = { 0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x48u, 0x89u, 0x45u, 0x20u };
        static constexpr uint8_t kSubVtM[]  = { 1,1,1, 0,0,0,0, 1,1,1,1 };
        static constexpr uint8_t kFillP[]   = { 0x41u, 0xB8u, 0xA0u, 0x86u, 0x01u, 0x00u, 0x48u, 0x8Du, 0x55u, 0x00u, 0xE8u };
        static constexpr uint8_t kFillM[]   = { 1,1,1,1,1,1, 1,1,1,1, 1 };

        const uintptr_t h_res  = FindPatternInSpan(fn_addr + 0x150u, 0x80u, kResDbP,  kResDbM,  sizeof(kResDbP));
        const uintptr_t h_mvt  = h_res ? FindPatternInSpan(h_res, 0xA0u, kMaskVtP, kMaskVtM, sizeof(kMaskVtP)) : 0u;
        const uintptr_t h_getm = h_mvt ? FindPatternInSpan(h_mvt, 0x40u, kGetMP,   kGetMM,   sizeof(kGetMP))   : 0u;
        const uintptr_t h_svt  = h_getm ? FindPatternInSpan(h_getm, 0x40u, kSubVtP, kSubVtM, sizeof(kSubVtP))  : 0u;
        const uintptr_t h_fill = h_svt ? FindPatternInSpan(h_svt, 0x60u, kFillP,   kFillM,   sizeof(kFillP))   : 0u;

        uintptr_t res_va = 0u, mvt_va = 0u, getm_va = 0u, svt_va = 0u, fill_va = 0u;
        if (h_res && h_mvt && h_getm && h_svt && h_fill &&
            DecodeRel32Target(h_res,  7u, 3u, &res_va) &&
            DecodeRel32Target(h_mvt,  7u, 3u, &mvt_va) &&
            DecodeCallE8Target(h_getm + 7u, &getm_va) &&
            DecodeRel32Target(h_svt,  7u, 3u, &svt_va) &&
            DecodeCallE8Target(h_fill + 10u, &fill_va)) {
            g_su_res_db_slot    = reinterpret_cast<const uint8_t* const*>(res_va);
            g_su_mask_vtbl      = mvt_va;
            g_su_fn_get_mask    = reinterpret_cast<FnSuGetMask>(getm_va);
            g_su_subs_vtbl      = svt_va;
            g_su_fn_fill_upkeep = reinterpret_cast<FnSuFillUpkeep>(fill_va);
            HookFn("Ultra.ShipSizeUpkeepScratch",
                   host_base,
                   sigs.rva_ship_size_upkeep_fn,
                   sigs.near_ship_size_upkeep_fn,
                   reinterpret_cast<void*>(&DetourShipSizeUpkeep),
                   reinterpret_cast<void**>(&g_orig_ship_size_upkeep));
        }
    }

    // CDiploAction trigger eval (0x005B7930): dual POD LightEventScope + ParFor memo
    if (sigs.rva_diplo_act_trig_fn && sigs.near_diplo_act_trig_fn >= 5u &&
        sigs.rva_event_scope_vtbl_a && sigs.rva_event_scope_vtbl_b && sigs.rva_event_scope_dtor_fn) {
        g_diplo_scope_vtbl_a  = host_base + sigs.rva_event_scope_vtbl_a;
        g_diplo_scope_vtbl_b  = host_base + sigs.rva_event_scope_vtbl_b;
        g_diplo_fn_scope_dtor = reinterpret_cast<FnUltraScopeDtor>(host_base + sigs.rva_event_scope_dtor_fn);
        HookFn("Ultra.DiploActTrigPodMemo",
               host_base,
               sigs.rva_diplo_act_trig_fn,
               sigs.near_diplo_act_trig_fn,
               reinterpret_cast<void*>(&DetourDiploActTrig),
               reinterpret_cast<void**>(&g_orig_diplo_act_trig));
    }

    // CAIManager::ParallelUpdate (0x00C93650) LPT Largest-Empire-First Scheduling (mid-function, zero double-hook!)
    if (sigs.rva_ai_par_update_fn && sigs.rva_country_pool_ptr) {
        g_ai_lpt_country_pool_slot = reinterpret_cast<const uint8_t* const*>(host_base + sigs.rva_country_pool_ptr);
        const uintptr_t fn_addr = host_base + sigs.rva_ai_par_update_fn;
        // Pattern at +0xAD: `48 89 7D 40 80 3D ?? ?? ?? ?? 00 0F 84`
        static constexpr uint8_t kLptP[] = {
            0x48u, 0x89u, 0x7Du, 0x40u,
            0x80u, 0x3Du, 0,0,0,0, 0x00u,
            0x0Fu, 0x84u
        };
        static constexpr uint8_t kLptM[] = { 1,1,1,1, 1,1,0,0,0,0,1, 1,1 };
        const uintptr_t site = FindPatternInSpan(fn_addr + 0x70u, 0xA0u, kLptP, kLptM, sizeof(kLptP));
        uintptr_t flag_va = 0u;
        uint8_t orig[11]{};
        if (site && eng::patch::SafeReadBytes(site, orig, sizeof(orig)) &&
            DecodeRel32Target(site + 4u, 7u, 2u, &flag_va)) {
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 192u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                // Save rbx + all Win64 volatile GPRs (rax, rcx, rdx, r8..r11)
                *p++ = 0x53u;                                           // push rbx
                *p++ = 0x50u;                                           // push rax
                *p++ = 0x51u;                                           // push rcx
                *p++ = 0x52u;                                           // push rdx
                *p++ = 0x41u; *p++ = 0x50u;                             // push r8
                *p++ = 0x41u; *p++ = 0x51u;                             // push r9
                *p++ = 0x41u; *p++ = 0x52u;                             // push r10
                *p++ = 0x41u; *p++ = 0x53u;                             // push r11
                // Align stack to 16B and reserve 0x20 shadow space + 0x60 for xmm0..xmm5
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;               // mov rbx, rsp
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
                *p++ = 0x48u; *p++ = 0x81u; *p++ = 0xECu;               // sub rsp, 0x80
                *p++ = 0x80u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
                // Save volatile xmm0..xmm5
                *p++ = 0x0Fu; *p++ = 0x11u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x20u; // movups [rsp+0x20], xmm0
                *p++ = 0x0Fu; *p++ = 0x11u; *p++ = 0x4Cu; *p++ = 0x24u; *p++ = 0x30u; // movups [rsp+0x30], xmm1
                *p++ = 0x0Fu; *p++ = 0x11u; *p++ = 0x54u; *p++ = 0x24u; *p++ = 0x40u; // movups [rsp+0x40], xmm2
                *p++ = 0x0Fu; *p++ = 0x11u; *p++ = 0x5Cu; *p++ = 0x24u; *p++ = 0x50u; // movups [rsp+0x50], xmm3
                *p++ = 0x0Fu; *p++ = 0x11u; *p++ = 0x64u; *p++ = 0x24u; *p++ = 0x60u; // movups [rsp+0x60], xmm4
                *p++ = 0x0Fu; *p++ = 0x11u; *p++ = 0x6Cu; *p++ = 0x24u; *p++ = 0x70u; // movups [rsp+0x70], xmm5
                // Call PrepareAiLptSchedule(rdi, r14d) -> rax
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u;               // mov rcx, rdi
                *p++ = 0x44u; *p++ = 0x89u; *p++ = 0xF2u;               // mov edx, r14d
                *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, PrepareAiLptSchedule
                const uint64_t helper_va = reinterpret_cast<uint64_t>(&PrepareAiLptSchedule);
                std::memcpy(p, &helper_va, 8u); p += 8u;
                *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
                // Write returned sorted pointer into [rbp+0x40]
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0x45u; *p++ = 0x40u; // mov [rbp+0x40], rax
                // Restore volatile xmm0..xmm5, rsp, and all saved GPRs
                *p++ = 0x0Fu; *p++ = 0x10u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x20u; // movups xmm0, [rsp+0x20]
                *p++ = 0x0Fu; *p++ = 0x10u; *p++ = 0x4Cu; *p++ = 0x24u; *p++ = 0x30u; // movups xmm1, [rsp+0x30]
                *p++ = 0x0Fu; *p++ = 0x10u; *p++ = 0x54u; *p++ = 0x24u; *p++ = 0x40u; // movups xmm2, [rsp+0x40]
                *p++ = 0x0Fu; *p++ = 0x10u; *p++ = 0x5Cu; *p++ = 0x24u; *p++ = 0x50u; // movups xmm3, [rsp+0x50]
                *p++ = 0x0Fu; *p++ = 0x10u; *p++ = 0x64u; *p++ = 0x24u; *p++ = 0x60u; // movups xmm4, [rsp+0x60]
                *p++ = 0x0Fu; *p++ = 0x10u; *p++ = 0x6Cu; *p++ = 0x24u; *p++ = 0x70u; // movups xmm5, [rsp+0x70]
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;               // mov rsp, rbx
                *p++ = 0x41u; *p++ = 0x5Bu;                             // pop r11
                *p++ = 0x41u; *p++ = 0x5Au;                             // pop r10
                *p++ = 0x41u; *p++ = 0x59u;                             // pop r9
                *p++ = 0x41u; *p++ = 0x58u;                             // pop r8
                *p++ = 0x5Au;                                           // pop rdx
                *p++ = 0x59u;                                           // pop rcx
                *p++ = 0x58u;                                           // pop rax
                *p++ = 0x5Bu;                                           // pop rbx
                // Replay cmp byte ptr [flag_va], 0 while preserving original rax and EFLAGS
                *p++ = 0x50u;                                           // push rax
                *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, flag_va
                const uint64_t fv64 = static_cast<uint64_t>(flag_va);
                std::memcpy(p, &fv64, 8u); p += 8u;
                *p++ = 0x80u; *p++ = 0x38u; *p++ = 0x00u;               // cmp byte ptr [rax], 0
                *p++ = 0x58u;                                           // pop rax (flags unaffected)
                if (EmitRel32Jmp(p, site + 11u) &&
                    eng::patch::InstallRawNear5Jump("Ultra.AiParUpdateLptSchedule", site, orig, sizeof(orig), stub)) {
                    g_patches_installed.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    }
}

} // anonymous namespace

uint32_t GetModNodeContentGen(uint32_t node_id) noexcept {
    return g_modnode_content_gen[node_id & 65535u].load(std::memory_order_acquire);
}

bool IsModNodeGenTrackingReady() noexcept {
    return g_u9_recalc_hooked.load(std::memory_order_acquire) &&
           g_u9_ensure_hooked.load(std::memory_order_acquire);
}

bool InitUltraAccel(uintptr_t host_base, const UltraAccelConfig& cfg) {
    if (!host_base) return false;

    g_pdata_idx.Init(host_base);
    g_country_hi_delta = stellaris_sigs::g_sigs.off_country_hi_delta;
    g_t123_enabled.store(cfg.enable_t123_stargraph_nav, std::memory_order_release);

    if (cfg.enable_n4b_opmod_val)         InstallN4b(host_base);
    if (cfg.enable_n5_fleet_order_prog)   InstallN5(host_base);
    if (cfg.enable_n6_pooled_mod_cache)   InstallN6(host_base);
    if (cfg.enable_n9_diplo_acc)          InstallN9(host_base);
    if (cfg.enable_n10_dag_and_fleet_mov) InstallN10(host_base);
    if (cfg.enable_n11_cb_and_devirt)     InstallN11(host_base);
    if (cfg.enable_t123_stargraph_nav)    InstallT1(host_base);
    if (cfg.enable_n12b_stargraph_astar)  InstallN12b(host_base, cfg.enable_t123_stargraph_nav);
    if (cfg.enable_n14_ethic_and_ship)    InstallN14(host_base);
    if (cfg.enable_n15_hab_and_species)   InstallN15(host_base);
    if (cfg.enable_n16_micro_batch)       InstallN16(host_base);
    if (cfg.enable_u9_mod_recalc_cache)   InstallU9(host_base);
    if (cfg.enable_u10_popgroup_suite)    InstallU10(host_base);
    if (cfg.enable_u11_shared_leaves) {
        InstallU11(host_base, cfg.enable_c5_devirt_expand);
    } else if (cfg.enable_c5_devirt_expand) {
        InstallGlobalPoolIsValidDevirt(host_base, true);
    }
    if (cfg.enable_n12b_stargraph_astar || cfg.enable_n15_hab_and_species) {
        InstallEndgamePathAndColony(host_base, cfg.enable_n12b_stargraph_astar, cfg.enable_n15_hab_and_species);
    }
    if (cfg.enable_c2_res_is_visible)     InstallC2(host_base);
    if (cfg.enable_c7_econ_tbl_simd)      InstallC7(host_base);
    if (cfg.enable_c8_surveyed_sys_cache) InstallC8(host_base);
    if (cfg.enable_c9_micro_suite) {
        InstallC9a(host_base);
        InstallC9b(host_base);
        InstallC9c(host_base);
        InstallC9e(host_base);
        InstallBorderSdfAccel(host_base);
    }
    if (cfg.enable_endgame_deep_ultra)    InstallEndgameDeepUltra(host_base);

    // Caller (plugin_main) calls eng::patch::SealNearPool() once after all modules finish installing.
    return (g_hooks_installed.load(std::memory_order_relaxed) +
            g_patches_installed.load(std::memory_order_relaxed)) > 0u;
}

void NotifyDailyTick() noexcept {
    g_local_epoch.fetch_add(1u, std::memory_order_release);
}

void NotifySessionReset() noexcept {
    g_local_epoch.fetch_add(1u, std::memory_order_release);
    g_u11_cb_reset_gen.fetch_add(1u, std::memory_order_release);
    for (uint32_t i = 0u; i < kU11CbPlanL2Cap; ++i) {
        g_u11_cb_plan_l2[i].store(nullptr, std::memory_order_release);
    }
    g_u11_cb_plan_arena_next.store(0u, std::memory_order_release);
    for (uint32_t i = 0u; i < kU11ScriptedPureSlots; ++i) {
        g_u11_scripted_pure_memo[i].res.store(0u, std::memory_order_release);
        g_u11_scripted_pure_memo[i].trig.store(nullptr, std::memory_order_release);
    }
    if (g_u11_cb_b_cache) {
        for (uint32_t i = 0u; i < kU11CbBCacheSlots; ++i) {
            g_u11_cb_b_cache[i].store(0ull, std::memory_order_relaxed);
        }
    }
    for (uint32_t i = 0u; i < kIntelLevelFlagSlots; ++i) {
        auto& sl = g_ilf_table[i];
        const uint32_t s = sl.seq.load(std::memory_order_relaxed) & ~1u;
        sl.seq.store(s + 1u, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        sl.db_cnt    = 0;
        sl.level_ptr = nullptr;
        sl.db_ptr    = nullptr;
        sl.arr_ptr   = nullptr;
        sl.arr_cnt   = 0;
        sl.flags     = 0ull;
        sl.seq.store(0u, std::memory_order_release);
    }
    for (uint32_t i = 0u; i < 32u; ++i) {
        auto& sl = g_ipf_table[i];
        const uint32_t s = sl.seq.load(std::memory_order_relaxed) & ~1u;
        sl.seq.store(s + 1u, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        sl.db_ptr = nullptr;
        sl.flags  = 0ull;
        sl.seq.store(0u, std::memory_order_release);
    }
    for (uint32_t b = 0u; b < 2u; ++b) {
        for (uint32_t i = 0u; i < kC2MaxCountrySlots; ++i) {
            g_c2_l2[b][i].ep_state.store(0ull, std::memory_order_release);
        }
        AcquireSRWLockExclusive(&g_c8_snaps[b].rw_lock);
        g_c8_snaps[b].ready_ep.store(0ull, std::memory_order_release);
        ReleaseSRWLockExclusive(&g_c8_snaps[b].rw_lock);
    }
    g_u9_cat_snap.store(nullptr, std::memory_order_release);
    g_voronoi_rle_tbl.store(nullptr, std::memory_order_release);
    g_bf_cell_cache.Clear();
    AcquireSRWLockExclusive(&g_sdf_region_cache.lock);
    g_sdf_region_cache.cache.ClearUnlocked();
    ReleaseSRWLockExclusive(&g_sdf_region_cache.lock);
    ResetT123SessionState();
}

UltraAccelStats GetUltraAccelStats() noexcept {
    UltraAccelStats s{};
    s.hooks_installed       = g_hooks_installed.load(std::memory_order_relaxed);
    s.patches_installed     = g_patches_installed.load(std::memory_order_relaxed);
    s.n4b_const_hits        = g_stat_n4b.val.load(std::memory_order_relaxed);
    s.n5_fast_hits          = g_stat_n5.val.load(std::memory_order_relaxed);
    s.n6_clone_hits         = g_stat_n6.val.load(std::memory_order_relaxed);
    s.n9_memo_hits          = g_stat_n9.val.load(std::memory_order_relaxed);
    s.n10_fast_skips        = g_stat_n10.val.load(std::memory_order_relaxed);
    s.n11_cb_skips          = g_stat_n11.val.load(std::memory_order_relaxed);
    s.n12b_fast_paths       = g_stat_n12b.val.load(std::memory_order_relaxed);
    s.n14_ethic_hits        = g_stat_n14.val.load(std::memory_order_relaxed);
    s.n15_species_hits      = g_stat_n15.val.load(std::memory_order_relaxed);
    s.n16_fast_hits         = g_stat_n16.val.load(std::memory_order_relaxed);
    s.u8_l2_and_wa_hits     = g_stat_u8.val.load(std::memory_order_relaxed);
    s.u9_modnode_hits       = g_stat_u9.val.load(std::memory_order_relaxed);
    s.u10_popgroup_hits     = g_stat_u10.val.load(std::memory_order_relaxed);
    s.u11_leaf_hits         = g_stat_u11.val.load(std::memory_order_relaxed);
    s.u11_devirt_sites      = g_u11_devirt_sites.load(std::memory_order_relaxed);
    s.t1_danger_hits        = g_stat_t1.val.load(std::memory_order_relaxed);
    s.t2_path_and_comp_hits = g_stat_t2.val.load(std::memory_order_relaxed);
    s.t3_alt_queries        = g_stat_t3.val.load(std::memory_order_relaxed);
    s.c2_res_vis_hits       = g_stat_c2.val.load(std::memory_order_relaxed);
    s.c7_econ_tbl_ops       = g_stat_c7.val.load(std::memory_order_relaxed);
    s.c8_surveyed_fast_runs = g_stat_c8.val.load(std::memory_order_relaxed);
    s.c9_micro_hits         = g_stat_c9.val.load(std::memory_order_relaxed);
    return s;
}

int64_t CalcFleetOrderProgressExactForTest(int64_t m_target,
                                           int64_t m_11c,
                                           int64_t m_11d) noexcept {
    return stellaris_sim::Mul1e5Exact(m_target + 100000 + m_11d, m_11c + 100000);
}

void ApplyHabModsSse2ForTest(const int32_t* keys,
                             int32_t key_cnt,
                             const int64_t* vals16_as_i64pair,
                             int32_t val_cnt,
                             int64_t min_1e4,
                             bool clamp_1e4,
                             int64_t min_1e6,
                             bool clamp_1e6,
                             uint8_t& flag_a,
                             uint8_t& flag_b,
                             int64_t& val_a,
                             int64_t& val_b) noexcept {
    // Fused single-pass baseline-SSE2 scan of `keys` for {0x1E4, 0x1E6}
    int32_t idx_1e4 = -1;
    int32_t idx_1e6 = -1;
    if (keys && key_cnt > 0) {
        const __m128i v_1e4 = _mm_set1_epi32(0x1E4);
        const __m128i v_1e6 = _mm_set1_epi32(0x1E6);
        int32_t i = 0;
        for (; i + 4 <= key_cnt; i += 4) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
            if (idx_1e4 < 0) {
                const int m4 = _mm_movemask_epi8(_mm_cmpeq_epi32(v, v_1e4));
                if (m4 != 0) {
                    unsigned long bit = 0u;
                    _BitScanForward(&bit, static_cast<unsigned long>(m4));
                    idx_1e4 = i + static_cast<int32_t>(bit >> 2u);
                }
            }
            if (idx_1e6 < 0) {
                const int m6 = _mm_movemask_epi8(_mm_cmpeq_epi32(v, v_1e6));
                if (m6 != 0) {
                    unsigned long bit = 0u;
                    _BitScanForward(&bit, static_cast<unsigned long>(m6));
                    idx_1e6 = i + static_cast<int32_t>(bit >> 2u);
                }
            }
            if (idx_1e4 >= 0 && idx_1e6 >= 0) break;
        }
        for (; i < key_cnt && (idx_1e4 < 0 || idx_1e6 < 0); ++i) {
            if (idx_1e4 < 0 && keys[i] == 0x1E4) idx_1e4 = i;
            if (idx_1e6 < 0 && keys[i] == 0x1E6) idx_1e6 = i;
        }
    }

    // Single-pass scan of `vals16` (16B entries: [0]=int64 value, [1] low32=uint32 mod_id) for {0x1E3, 0x1E5}
    bool    has_1e3 = false;
    int64_t v_1e3   = 0;
    bool    has_1e5 = false;
    int64_t v_1e5   = 0;
    if (vals16_as_i64pair && val_cnt > 0) {
        for (int32_t i = 0; i < val_cnt; ++i) {
            const uint32_t id = static_cast<uint32_t>(vals16_as_i64pair[static_cast<size_t>(i) * 2u + 1u]);
            if (!has_1e3 && id == 0x1E3u) {
                has_1e3 = true;
                v_1e3   = vals16_as_i64pair[static_cast<size_t>(i) * 2u];
                if (has_1e5) break;
            } else if (!has_1e5 && id == 0x1E5u) {
                has_1e5 = true;
                v_1e5   = vals16_as_i64pair[static_cast<size_t>(i) * 2u];
                if (has_1e3) break;
            }
        }
    }

    // Apply in exact vanilla 0x00B22E90 order:
    // (a) 0x1E3 additive adjustment to val_a + flag_a |= 1
    if (has_1e3) {
        val_a  += v_1e3;
        flag_a |= 1u;
    }

    // (b) 0x1E4 multiplier (optionally clamped to [0, 100000] if bit 5 set),
    // mult_a = max(m4 + 100000, min_1e4), val_a = min(Mul1e5Exact(val_a, mult_a), val_b)
    {
        int64_t m4 = 0;
        if (idx_1e4 >= 0 && vals16_as_i64pair && idx_1e4 < val_cnt) {
            m4 = vals16_as_i64pair[static_cast<size_t>(idx_1e4) * 2u];
            if (clamp_1e4) {
                if (m4 < 0) m4 = 0;
                else if (m4 > 100000) m4 = 100000;
            }
        }
        int64_t mult_a = m4 + 100000;
        if (min_1e4 > mult_a) mult_a = min_1e4;
        const int64_t new_a = stellaris_sim::Mul1e5Exact(val_a, mult_a);
        if (mult_a != 100000) flag_a |= 1u;
        val_a = (new_a < val_b) ? new_a : val_b;
    }

    // (c) 0x1E5 additive adjustment to val_b + flag_b |= 1
    if (has_1e5) {
        val_b  += v_1e5;
        flag_b |= 1u;
    }

    // (d) 0x1E6 multiplier (optionally clamped to [0, 100000] if bit 5 set),
    // mult_b = max(m6 + 100000, min_1e6), val_b = max(Mul1e5Exact(val_b, mult_b), val_a)
    {
        int64_t m6 = 0;
        if (idx_1e6 >= 0 && vals16_as_i64pair && idx_1e6 < val_cnt) {
            m6 = vals16_as_i64pair[static_cast<size_t>(idx_1e6) * 2u];
            if (clamp_1e6) {
                if (m6 < 0) m6 = 0;
                else if (m6 > 100000) m6 = 100000;
            }
        }
        int64_t mult_b = m6 + 100000;
        if (min_1e6 > mult_b) mult_b = min_1e6;
        const int64_t new_b = stellaris_sim::Mul1e5Exact(val_b, mult_b);
        if (mult_b != 100000) flag_b |= 1u;
        val_b = (val_a > new_b) ? val_a : new_b;
    }
}

int32_t TimedFlagsTickSse2ForTest(uint16_t* ids,
                                  int32_t* f28,
                                  int32_t* timers,
                                  int32_t count) noexcept {
    if (!ids || !f28 || !timers || count <= 0) return count;

    const __m128i v_one  = _mm_set1_epi32(1);
    const __m128i v_neg1 = _mm_set1_epi32(-1);
    int32_t cur_count = count;
    int32_t i = count - 1;

    while (i >= 3) {
        const int32_t base = i - 3;
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(timers + base));
        const __m128i eq1 = _mm_cmpeq_epi32(v, v_one);
        if (_mm_movemask_epi8(eq1) == 0) {
            const __m128i dec = _mm_add_epi32(v, _mm_cmpgt_epi32(v, v_neg1));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(timers + base), dec);
            i -= 4;
        } else {
            for (int32_t k = i; k >= base; --k) {
                const int32_t t = timers[k];
                if (t > -1) {
                    const int32_t nt = t - 1;
                    timers[k] = nt;
                    if (nt == 0) {
                        const int32_t last = cur_count - 1;
                        ids[k]    = ids[last];
                        f28[k]    = f28[last];
                        timers[k] = timers[last];
                        --cur_count;
                    }
                }
            }
            i -= 4;
        }
    }

    for (; i >= 0; --i) {
        const int32_t t = timers[i];
        if (t > -1) {
            const int32_t nt = t - 1;
            timers[i] = nt;
            if (nt == 0) {
                const int32_t last = cur_count - 1;
                ids[i]    = ids[last];
                f28[i]    = f28[last];
                timers[i] = timers[last];
                --cur_count;
            }
        }
    }

    return cur_count;
}

int64_t StarGraphGenResetForTest(int32_t num_stars,
                                 int32_t start_id,
                                 int32_t goal_id,
                                 const int32_t* adj_offsets,
                                 const int32_t* adj_targets,
                                 const int64_t* adj_costs,
                                 int32_t* out_path,
                                 int32_t max_path,
                                 int32_t* out_path_len,
                                 uint32_t num_runs) noexcept {
    if (out_path_len) *out_path_len = 0;
    if (num_stars <= 0 || num_stars > 32767 || start_id < 0 || start_id >= num_stars ||
        goal_id < 0 || goal_id >= num_stars || !adj_offsets || !adj_targets || !adj_costs || num_runs == 0u) {
        return -100000;
    }

    StarGraphTlsWorkspace ws;
    int64_t last_cost = -100000;

    for (uint32_t run = 0u; run < num_runs; ++run) {
        if (!ws.Prepare(num_stars)) return -100000;

        StarGraphNode& snode = ws.nodes[static_cast<size_t>(start_id)];
        snode.star_ptr  = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(start_id + 1));
        snode.parent    = nullptr;
        snode.g_score   = 0;
        snode.is_bypass = 0;
        snode.pad       = 0;
        ws.PushHeap(static_cast<int16_t>(start_id), 0);

        last_cost = -100000;
        while (!ws.heap.Empty()) {
            const int16_t cur_id = ws.PopMin();
            ws.SetClosed(cur_id);
            StarGraphNode* cur_node = &ws.nodes[static_cast<size_t>(cur_id)];
            if (static_cast<int32_t>(cur_id) == goal_id) {
                last_cost = cur_node->g_score;
                if (run + 1u == num_runs && out_path && max_path > 0) {
                    int32_t len = 0;
                    for (const StarGraphNode* p = cur_node; p != nullptr && len < max_path; p = p->parent) {
                        out_path[len++] = static_cast<int32_t>(reinterpret_cast<uintptr_t>(p->star_ptr)) - 1;
                    }
                    std::reverse(out_path, out_path + len);
                    if (out_path_len) *out_path_len = len;
                }
                break;
            }

            const int32_t e_begin = adj_offsets[cur_id];
            const int32_t e_end   = adj_offsets[cur_id + 1];
            for (int32_t e = e_begin; e < e_end; ++e) {
                const int32_t dst_id = adj_targets[e];
                if (dst_id < 0 || dst_id >= num_stars) continue;
                const uint8_t dst_st = ws.GetState(dst_id);
                if (dst_st == 2u) continue;

                StarGraphNode* dst_node = &ws.nodes[static_cast<size_t>(dst_id)];
                const int64_t cand_g = cur_node->g_score + adj_costs[e];
                if (dst_st == 1u) {
                    bool better = (cand_g < dst_node->g_score);
                    if (!better && cand_g == dst_node->g_score) {
                        better = (1 + StarGraphTlsWorkspace::NodeDepth(cur_node) < StarGraphTlsWorkspace::NodeDepth(dst_node));
                    }
                    if (better) {
                        dst_node->parent  = cur_node;
                        dst_node->g_score = cand_g;
                        ws.DecreaseKey(static_cast<int16_t>(dst_id), cand_g);
                    }
                } else {
                    dst_node->star_ptr  = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(dst_id + 1));
                    dst_node->parent    = cur_node;
                    dst_node->g_score   = cand_g;
                    dst_node->is_bypass = 0;
                    dst_node->pad       = 0;
                    ws.PushHeap(static_cast<int16_t>(dst_id), cand_g);
                }
            }
        }
    }

    return last_cost;
}

void RHTableU64AssignForTest(uint8_t* dst_table,
                             const uint8_t* src_table,
                             const void* empty_sentinel,
                             void* (*alloc_fn)(size_t),
                             void (*free_fn)(void*),
                             bool* out_used_zero_alloc) noexcept {
    RHTableU64AssignCore(dst_table, src_table, empty_sentinel, alloc_fn, free_fn, true, out_used_zero_alloc);
}

int64_t CalcHappinessSse2ForTest(const int32_t* keys,
                                 int32_t key_cnt,
                                 const int64_t* vals16_as_i64pair,
                                 int32_t val_cnt,
                                 int64_t base_happiness,
                                 bool has_arch,
                                 int32_t arch_mod_id,
                                 bool is_enslaved,
                                 bool has_cat,
                                 int32_t cat_mod_id,
                                 uint32_t clamp_bit5_mask) noexcept {
    // Single-pass SSE2 scan over active subset of {2, arch_mod_id, 0x19, cat_mod_id, 0x24C}.
    const int32_t ids[5]  = { 2, arch_mod_id, 0x19, cat_mod_id, 0x24C };
    const bool active[5]  = { true, has_arch, is_enslaved, has_cat, true };
    int32_t found_idx[5]  = { -1, -1, -1, -1, -1 };

    if (keys && key_cnt > 0 && vals16_as_i64pair && val_cnt > 0) {
        const __m128i v_id0 = _mm_set1_epi32(ids[0]);
        const __m128i v_id1 = _mm_set1_epi32(ids[1]);
        const __m128i v_id2 = _mm_set1_epi32(ids[2]);
        const __m128i v_id3 = _mm_set1_epi32(ids[3]);
        const __m128i v_id4 = _mm_set1_epi32(ids[4]);

        int32_t remaining = 2 + (has_arch ? 1 : 0) + (is_enslaved ? 1 : 0) + (has_cat ? 1 : 0);
        int32_t i = 0;

        auto check_lane = [&](int slot, const __m128i& v, const __m128i& target) noexcept {
            if (!active[slot] || found_idx[slot] >= 0) return;
            const int mask = _mm_movemask_epi8(_mm_cmpeq_epi32(v, target));
            if (mask != 0) {
                unsigned long bit = 0u;
                _BitScanForward(&bit, static_cast<unsigned long>(mask));
                found_idx[slot] = i + static_cast<int32_t>(bit >> 2u);
                --remaining;
            }
        };

        for (; i + 4 <= key_cnt && remaining > 0; i += 4) {
            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
            check_lane(0, v, v_id0);
            check_lane(1, v, v_id1);
            check_lane(2, v, v_id2);
            check_lane(3, v, v_id3);
            check_lane(4, v, v_id4);
        }
        for (; i < key_cnt && remaining > 0; ++i) {
            const int32_t k = keys[i];
            for (int s = 0; s < 5; ++s) {
                if (active[s] && found_idx[s] < 0 && k == ids[s]) {
                    found_idx[s] = i;
                    --remaining;
                }
            }
        }
    }

    int64_t vals[5] = { 0, 0, 0, 0, 0 };
    if (vals16_as_i64pair && val_cnt > 0) {
        for (int s = 0; s < 5; ++s) {
            const int32_t idx = found_idx[s];
            if (idx >= 0 && idx < val_cnt) {
                int64_t v = vals16_as_i64pair[static_cast<size_t>(idx) * 2u];
                if (((clamp_bit5_mask >> static_cast<uint32_t>(s)) & 1u) != 0u) {
                    if (v < 0) v = 0;
                    else if (v > 100000) v = 100000;
                }
                vals[s] = v;
            }
        }
    }

    const int64_t sum = vals[0] + base_happiness + vals[1] + vals[2] + vals[3];
    const int64_t floor_val = vals[4];
    if (sum < floor_val) return floor_val;
    return (sum > 100000) ? 100000 : sum;
}

int64_t CalcMod16ESse2ForTest(const int32_t* keys,
                              int32_t key_cnt,
                              const int64_t* vals16_as_i64pair,
                              int32_t val_cnt,
                              int64_t base_val,
                              int64_t min_clamp,
                              bool clamp_bit5,
                              int32_t pop_size) noexcept {
    int64_t m = 0;
    if (keys && key_cnt > 0 && vals16_as_i64pair && val_cnt > 0) {
        const int32_t idx = stellaris_sim::FindInt32KeySimd(keys, key_cnt, 0x16E);
        if (idx >= 0 && idx < val_cnt) {
            m = vals16_as_i64pair[static_cast<size_t>(idx) * 2u];
            if (clamp_bit5) {
                if (m < 0) m = 0;
                else if (m > 100000) m = 100000;
            }
        }
    }
    int64_t mult = m + 100000;
    if (min_clamp > mult) mult = min_clamp;
    const int64_t per_pop = stellaris_sim::Mul1e5Exact(mult, base_val);
    return static_cast<int64_t>(pop_size) * per_pop;
}

bool StarGraphAltHubForTest(int32_t num_stars,
                            int32_t start_id,
                            int32_t goal_id,
                            const int32_t* hl_offsets,
                            const StarGraphTestEdge* hl_edges,
                            const StarGraphTestHub* hubs,
                            int32_t num_hubs,
                            const uint8_t* node_blocked,
                            const uint8_t* node_dangerous,
                            int64_t storm_weight,
                            const uint8_t* node_storm,
                            StarGraphTestResult* out_ref_dijkstra,
                            StarGraphTestResult* out_alt_hub) noexcept {
    StarGraphTestResult ref_res{};
    StarGraphTestResult alt_res{};
    if (out_ref_dijkstra) *out_ref_dijkstra = ref_res;
    if (out_alt_hub)      *out_alt_hub      = alt_res;

    if (num_stars <= 0 || num_stars > kSgMaxTopoStars ||
        start_id < 0 || start_id >= num_stars ||
        goal_id < 0 || goal_id >= num_stars ||
        !hl_offsets || num_hubs < 0 || num_hubs > kSgMaxHubs) {
        return false;
    }

    if (start_id == goal_id) {
        ref_res = StarGraphTestResult{ 0LL, 0, 1 };
        alt_res = StarGraphTestResult{ 0LL, 0, 1 };
        if (out_ref_dijkstra) *out_ref_dijkstra = ref_res;
        if (out_alt_hub)      *out_alt_hub      = alt_res;
        return true;
    }

    if (node_blocked && node_blocked[goal_id] != 0u) {
        ref_res = StarGraphTestResult{ -100000LL, 0, 0 };
        alt_res = StarGraphTestResult{ -100000LL, 0, 0 };
        if (out_ref_dijkstra) *out_ref_dijkstra = ref_res;
        if (out_alt_hub)      *out_alt_hub      = alt_res;
        return true;
    }

    auto apply_mods = [&](int64_t base_cost, int32_t dst) noexcept -> int64_t {
        int64_t c = base_cost;
        if (node_dangerous && node_dangerous[dst] != 0u) {
            if (static_cast<uint64_t>(base_cost) + 0xB504F333ULL <= 0x16A09E666ULL) {
                c = base_cost + base_cost;
            } else {
                c = stellaris_sim::Mul1e5Exact(base_cost, 200000LL);
            }
        }
        if (node_storm && node_storm[dst] != 0u) {
            c += storm_weight;
        }
        return c;
    };

    std::vector<std::vector<int32_t>> star_hubs(static_cast<size_t>(num_stars));
    for (int32_t h = 0; h < num_hubs; ++h) {
        if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
        for (int32_t m = 0; m < hubs[h].member_count; ++m) {
            const int32_t sid = hubs[h].members[m];
            if (sid < 0 || sid >= num_stars) continue;
            const bool usable = (!hubs[h].member_usable || hubs[h].member_usable[m] != 0u);
            if (usable) {
                star_hubs[static_cast<size_t>(sid)].push_back(h);
            }
        }
    }

    {
        StarGraphTlsWorkspace ws_ref;
        if (!ws_ref.Prepare(num_stars)) return false;

        StarGraphNode& snode = ws_ref.nodes[static_cast<size_t>(start_id)];
        snode.star_ptr  = nullptr;
        snode.parent    = nullptr;
        snode.g_score   = 0LL;
        snode.is_bypass = 0;
        snode.pad       = 0;
        ws_ref.PushHeap(static_cast<int16_t>(start_id), 0LL, 0LL, 0, 0u);

        while (!ws_ref.heap.Empty()) {
            const int16_t cur_id = ws_ref.PopMin();
            ws_ref.SetClosed(cur_id);
            ++ref_res.expanded_nodes;

            if (static_cast<int32_t>(cur_id) == goal_id) {
                ref_res.cost = ws_ref.nodes[static_cast<size_t>(cur_id)].g_score;
                ref_res.hops = static_cast<int32_t>(ws_ref.state[static_cast<size_t>(cur_id)].depth);
                break;
            }

            const int64_t cur_g = ws_ref.nodes[static_cast<size_t>(cur_id)].g_score;
            const int16_t next_dep = static_cast<int16_t>(ws_ref.state[static_cast<size_t>(cur_id)].depth + 1);

            auto relax_ref = [&](int32_t dst_id, int64_t ec) noexcept {
                if (dst_id < 0 || dst_id >= num_stars || dst_id == static_cast<int32_t>(cur_id)) return;
                if (node_blocked && node_blocked[dst_id] != 0u) return;
                const uint8_t st = ws_ref.GetState(dst_id);
                if (st == 2u) return;
                const int64_t cand_g = cur_g + ec;
                StarGraphNode* dn = &ws_ref.nodes[static_cast<size_t>(dst_id)];
                const uint8_t prio = (dst_id == goal_id) ? 2u : 0u;
                if (st == 1u) {
                    if (cand_g < dn->g_score ||
                        (cand_g == dn->g_score && next_dep < ws_ref.state[static_cast<size_t>(dst_id)].depth)) {
                        dn->g_score = cand_g;
                        ws_ref.DecreaseKey(static_cast<int16_t>(dst_id), cand_g, cand_g, next_dep, prio);
                    }
                } else {
                    dn->g_score = cand_g;
                    ws_ref.PushHeap(static_cast<int16_t>(dst_id), cand_g, cand_g, next_dep, prio);
                }
            };

            if (hl_edges) {
                const int32_t eb = hl_offsets[cur_id];
                const int32_t ee = hl_offsets[cur_id + 1];
                for (int32_t e = eb; e < ee; ++e) {
                    const int32_t dst_id = hl_edges[e].dst;
                    relax_ref(dst_id, apply_mods(hl_edges[e].base_cost, dst_id));
                }
            }
            for (int32_t h : star_hubs[static_cast<size_t>(cur_id)]) {
                const auto& hb = hubs[h];
                for (int32_t m = 0; m < hb.member_count; ++m) {
                    if (hb.member_usable && hb.member_usable[m] == 0u) continue;
                    const int32_t v = hb.members[m];
                    if (v == static_cast<int32_t>(cur_id)) continue;
                    relax_ref(v, apply_mods(hb.base_cost, v));
                }
            }
        }
    }

    {
        const int32_t total_nodes = num_stars + num_hubs;
        const int64_t storm_lb = (storm_weight < 0LL) ? storm_weight : 0LL;

        std::vector<int32_t>                    lb_off(static_cast<size_t>(total_nodes) + 1u, 0);
        std::vector<algo_core::AltDirectedEdge> lb_edges;
        bool all_nonneg = true;

        for (int32_t u = 0; u < num_stars; ++u) {
            lb_off[static_cast<size_t>(u)] = static_cast<int32_t>(lb_edges.size());
            if (hl_edges) {
                const int32_t eb = hl_offsets[u];
                const int32_t ee = hl_offsets[u + 1];
                for (int32_t e = eb; e < ee; ++e) {
                    const int32_t dst = hl_edges[e].dst;
                    if (dst < 0 || dst >= num_stars) continue;
                    const int64_t w_lb = hl_edges[e].base_cost + storm_lb;
                    if (hl_edges[e].base_cost < 0LL || w_lb < 0LL) all_nonneg = false;
                    lb_edges.push_back(algo_core::AltDirectedEdge{ dst, w_lb });
                }
            }
            for (int32_t h : star_hubs[static_cast<size_t>(u)]) {
                lb_edges.push_back(algo_core::AltDirectedEdge{ num_stars + h, 0LL });
            }
        }
        for (int32_t h = 0; h < num_hubs; ++h) {
            lb_off[static_cast<size_t>(num_stars + h)] = static_cast<int32_t>(lb_edges.size());
            if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
            const int64_t w_lb = hubs[h].base_cost + storm_lb;
            if (hubs[h].base_cost <= 0LL || w_lb < 0LL) all_nonneg = false;
            for (int32_t m = 0; m < hubs[h].member_count; ++m) {
                const int32_t v = hubs[h].members[m];
                if (v < 0 || v >= num_stars) continue;
                lb_edges.push_back(algo_core::AltDirectedEdge{ v, w_lb });
            }
        }
        lb_off[static_cast<size_t>(total_nodes)] = static_cast<int32_t>(lb_edges.size());

        StarGraphTopoSnap snap;
        snap.num_stars   = num_stars;
        snap.num_hubs    = num_hubs;
        snap.total_nodes = total_nodes;
        if (all_nonneg) {
            snap.alt.Build(num_stars, total_nodes, lb_off, lb_edges);
        } else {
            snap.alt.Clear();
        }

        const int64_t h0 = snap.AltHeuristic(start_id, goal_id);
        if (h0 < kSgAltInf) {
            StarGraphTlsWorkspace ws_alt;
            if (!ws_alt.Prepare(total_nodes)) return false;

            StarGraphNode& snode = ws_alt.nodes[static_cast<size_t>(start_id)];
            snode.star_ptr  = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(start_id + 1));
            snode.parent    = nullptr;
            snode.g_score   = 0LL;
            snode.is_bypass = 0;
            snode.pad       = 0;
            ws_alt.PushHeap(static_cast<int16_t>(start_id), h0, 0LL, 0, 0u);

            int64_t best_goal_g = kSgAltInf;
            bool found = false;

            auto relax_alt = [&](int32_t dst_id, StarGraphNode* pnode, int64_t cand_g, int16_t cand_dep) noexcept {
                if (dst_id < 0 || dst_id >= num_stars) return;
                if (node_blocked && node_blocked[dst_id] != 0u) {
                    ws_alt.SetClosed(dst_id);
                    return;
                }
                const uint8_t st = ws_alt.GetState(dst_id);
                if (st == 2u) return;
                const int64_t h = snap.AltHeuristic(dst_id, goal_id);
                if (h >= kSgAltInf) return;
                const int64_t cand_f = cand_g + h;
                if (snap.alt.valid && best_goal_g < kSgAltInf && cand_f > best_goal_g) return;

                StarGraphNode* dn = &ws_alt.nodes[static_cast<size_t>(dst_id)];
                const uint8_t prio = (dst_id == goal_id) ? 2u : 0u;
                if (st == 1u) {
                    if (cand_g < dn->g_score ||
                        (cand_g == dn->g_score && cand_dep < ws_alt.state[static_cast<size_t>(dst_id)].depth)) {
                        dn->parent  = pnode;
                        dn->g_score = cand_g;
                        ws_alt.DecreaseKey(static_cast<int16_t>(dst_id), cand_f, cand_g, cand_dep, prio);
                        if (dst_id == goal_id && cand_g < best_goal_g) best_goal_g = cand_g;
                    }
                } else {
                    dn->star_ptr = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(dst_id + 1));
                    dn->parent   = pnode;
                    dn->g_score  = cand_g;
                    ws_alt.PushHeap(static_cast<int16_t>(dst_id), cand_f, cand_g, cand_dep, prio);
                    if (dst_id == goal_id && cand_g < best_goal_g) best_goal_g = cand_g;
                }
            };

            while (!ws_alt.heap.Empty()) {
                if (snap.alt.valid && best_goal_g < kSgAltInf && ws_alt.heap.Top().key.f_score > best_goal_g) {
                    found = true;
                    break;
                }
                const int16_t cur_id = ws_alt.PopMin();
                ws_alt.SetClosed(cur_id);
                ++alt_res.expanded_nodes;

                if (static_cast<int32_t>(cur_id) == goal_id) {
                    found = true;
                    break;
                }

                if (static_cast<int32_t>(cur_id) < num_stars) {
                    StarGraphNode* cur_node = &ws_alt.nodes[static_cast<size_t>(cur_id)];
                    const int64_t cur_g     = cur_node->g_score;
                    const int16_t cur_dep   = ws_alt.state[static_cast<size_t>(cur_id)].depth;
                    const int16_t next_dep  = static_cast<int16_t>(cur_dep + 1);

                    if (hl_edges) {
                        const int32_t eb = hl_offsets[cur_id];
                        const int32_t ee = hl_offsets[cur_id + 1];
                        for (int32_t e = eb; e < ee; ++e) {
                            const int32_t dst_id = hl_edges[e].dst;
                            if (dst_id == static_cast<int32_t>(cur_id)) continue;
                            relax_alt(dst_id, cur_node, cur_g + apply_mods(hl_edges[e].base_cost, dst_id), next_dep);
                        }
                    }
                    for (int32_t h : star_hubs[static_cast<size_t>(cur_id)]) {
                        const int32_t hub_id = num_stars + h;
                        const uint8_t hst = ws_alt.GetState(hub_id);
                        if (hst == 2u) continue;
                        const int64_t hh = snap.AltHeuristic(hub_id, goal_id);
                        if (hh >= kSgAltInf) continue;
                        const int64_t hf = cur_g + hh;
                        if (snap.alt.valid && best_goal_g < kSgAltInf && hf > best_goal_g) continue;
                        StarGraphNode* hnode = &ws_alt.nodes[static_cast<size_t>(hub_id)];
                        if (hst == 1u) {
                            if (cur_g < hnode->g_score ||
                                (cur_g == hnode->g_score && cur_dep < ws_alt.state[static_cast<size_t>(hub_id)].depth)) {
                                hnode->parent  = cur_node;
                                hnode->g_score = cur_g;
                                ws_alt.DecreaseKey(static_cast<int16_t>(hub_id), hf, cur_g, cur_dep, 1u);
                            }
                        } else {
                            hnode->star_ptr = nullptr;
                            hnode->parent   = cur_node;
                            hnode->g_score  = cur_g;
                            ws_alt.PushHeap(static_cast<int16_t>(hub_id), hf, cur_g, cur_dep, 1u);
                        }
                    }
                } else {
                    const int32_t h = static_cast<int32_t>(cur_id) - num_stars;
                    StarGraphNode* u_node = ws_alt.nodes[static_cast<size_t>(cur_id)].parent;
                    const int32_t u_id = static_cast<int32_t>(reinterpret_cast<uintptr_t>(u_node->star_ptr)) - 1;
                    const int64_t u_g  = u_node->g_score;
                    const int16_t next_dep = static_cast<int16_t>(ws_alt.state[static_cast<size_t>(cur_id)].depth + 1);
                    const auto& hb = hubs[h];
                    for (int32_t m = 0; m < hb.member_count; ++m) {
                        if (hb.member_usable && hb.member_usable[m] == 0u) continue;
                        const int32_t v = hb.members[m];
                        if (v == u_id) continue;
                        relax_alt(v, u_node, u_g + apply_mods(hb.base_cost, v), next_dep);
                    }
                }
            }

            if (found) {
                alt_res.cost = ws_alt.nodes[static_cast<size_t>(goal_id)].g_score;
                alt_res.hops = static_cast<int32_t>(ws_alt.state[static_cast<size_t>(goal_id)].depth);
            }
        }
    }

    if (out_ref_dijkstra) *out_ref_dijkstra = ref_res;
    if (out_alt_hub)      *out_alt_hub      = alt_res;
    return (ref_res.cost == alt_res.cost && ref_res.hops == alt_res.hops);
}

bool ReachabilityCompPruneForTest(int32_t num_stars,
                                  int32_t start_id,
                                  int32_t goal_id,
                                  const int32_t* adj_offsets,
                                  const int32_t* adj_targets,
                                  const StarGraphTestHub* hubs,
                                  int32_t num_hubs,
                                  const uint8_t* passable,
                                  bool* out_bfs_reachable) noexcept {
    if (out_bfs_reachable) *out_bfs_reachable = false;
    if (num_stars <= 0 || num_stars > kSgMaxTopoStars ||
        start_id < 0 || start_id >= num_stars ||
        goal_id < 0 || goal_id >= num_stars ||
        !adj_offsets || !passable || num_hubs < 0 || num_hubs > kSgMaxHubs) {
        return false;
    }

    if (start_id == goal_id) {
        if (out_bfs_reachable) *out_bfs_reachable = true;
        return true;
    }

    if (out_bfs_reachable) {
        if (passable[goal_id] != 0u) {
            std::vector<std::vector<int32_t>> star_hubs(static_cast<size_t>(num_stars));
            for (int32_t h = 0; h < num_hubs; ++h) {
                if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
                for (int32_t m = 0; m < hubs[h].member_count; ++m) {
                    const int32_t sid = hubs[h].members[m];
                    if (sid >= 0 && sid < num_stars && (!hubs[h].member_usable || hubs[h].member_usable[m] != 0u)) {
                        star_hubs[static_cast<size_t>(sid)].push_back(h);
                    }
                }
            }
            std::vector<uint8_t> vis(static_cast<size_t>(num_stars), 0u);
            std::vector<int32_t> q;
            q.reserve(static_cast<size_t>(num_stars));
            vis[static_cast<size_t>(start_id)] = 1u;
            q.push_back(start_id);
            size_t head = 0u;
            while (head < q.size()) {
                const int32_t u = q[head++];
                if (u == goal_id) {
                    *out_bfs_reachable = true;
                    break;
                }
                if (adj_targets) {
                    const int32_t eb = adj_offsets[u];
                    const int32_t ee = adj_offsets[u + 1];
                    for (int32_t e = eb; e < ee; ++e) {
                        const int32_t v = adj_targets[e];
                        if (v >= 0 && v < num_stars && passable[v] != 0u && vis[static_cast<size_t>(v)] == 0u) {
                            vis[static_cast<size_t>(v)] = 1u;
                            q.push_back(v);
                        }
                    }
                }
                for (int32_t h : star_hubs[static_cast<size_t>(u)]) {
                    const auto& hb = hubs[h];
                    for (int32_t m = 0; m < hb.member_count; ++m) {
                        if (hb.member_usable && hb.member_usable[m] == 0u) continue;
                        const int32_t v = hb.members[m];
                        if (v >= 0 && v < num_stars && v != u && passable[v] != 0u && vis[static_cast<size_t>(v)] == 0u) {
                            vis[static_cast<size_t>(v)] = 1u;
                            q.push_back(v);
                        }
                    }
                }
            }
        }
    }

    if (passable[goal_id] == 0u) return false;

    const int32_t total_nodes = num_stars + num_hubs;
    std::vector<uint16_t> comp(static_cast<size_t>(total_nodes));
    for (int32_t i = 0; i < total_nodes; ++i) {
        comp[static_cast<size_t>(i)] = static_cast<uint16_t>(i);
    }

    auto uf_find = [&](int32_t x) -> int32_t {
        int32_t r = x;
        while (static_cast<int32_t>(comp[static_cast<size_t>(r)]) != r) {
            r = static_cast<int32_t>(comp[static_cast<size_t>(r)]);
        }
        while (static_cast<int32_t>(comp[static_cast<size_t>(x)]) != r) {
            const int32_t next = static_cast<int32_t>(comp[static_cast<size_t>(x)]);
            comp[static_cast<size_t>(x)] = static_cast<uint16_t>(r);
            x = next;
        }
        return r;
    };
    auto uf_union = [&](int32_t a, int32_t b) {
        const int32_t ra = uf_find(a);
        const int32_t rb = uf_find(b);
        if (ra != rb) {
            if (ra < rb) comp[static_cast<size_t>(rb)] = static_cast<uint16_t>(ra);
            else         comp[static_cast<size_t>(ra)] = static_cast<uint16_t>(rb);
        }
    };

    if (adj_targets) {
        for (int32_t u = 0; u < num_stars; ++u) {
            if (passable[u] == 0u) continue;
            const int32_t eb = adj_offsets[u];
            const int32_t ee = adj_offsets[u + 1];
            for (int32_t e = eb; e < ee; ++e) {
                const int32_t v = adj_targets[e];
                if (v >= 0 && v < num_stars && passable[v] != 0u) {
                    uf_union(u, v);
                }
            }
        }
    }
    for (int32_t h = 0; h < num_hubs; ++h) {
        if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
        for (int32_t m = 0; m < hubs[h].member_count; ++m) {
            if (hubs[h].member_usable && hubs[h].member_usable[m] == 0u) continue;
            const int32_t u = hubs[h].members[m];
            if (u >= 0 && u < num_stars && passable[u] != 0u) {
                uf_union(u, num_stars + h);
            }
        }
    }
    for (int32_t i = 0; i < total_nodes; ++i) {
        comp[static_cast<size_t>(i)] = static_cast<uint16_t>(uf_find(i));
    }

    const uint16_t goal_comp = comp[static_cast<size_t>(goal_id)];
    if (passable[start_id] != 0u) {
        return comp[static_cast<size_t>(start_id)] == goal_comp;
    }

    // Trapped start_id (!passable[start_id]): check direct hyperlane + hub escape
    if (adj_targets) {
        const int32_t eb = adj_offsets[start_id];
        const int32_t ee = adj_offsets[start_id + 1];
        for (int32_t e = eb; e < ee; ++e) {
            const int32_t v = adj_targets[e];
            if (v >= 0 && v < num_stars && passable[v] != 0u && comp[static_cast<size_t>(v)] == goal_comp) {
                return true;
            }
        }
    }
    for (int32_t h = 0; h < num_hubs; ++h) {
        if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
        for (int32_t m = 0; m < hubs[h].member_count; ++m) {
            if (hubs[h].member_usable && hubs[h].member_usable[m] == 0u) continue;
            if (hubs[h].members[m] == start_id) {
                if (comp[static_cast<size_t>(num_stars + h)] == goal_comp) return true;
                break;
            }
        }
    }
    return false;
}

bool StarGraphBctFastRejectForTest(int32_t num_stars,
                                   int32_t start_id,
                                   int32_t goal_id,
                                   const int32_t* hl_offsets,
                                   const int32_t* hl_targets,
                                   const StarGraphTestHub* hubs,
                                   int32_t num_hubs,
                                   const StarGraphTestBypass* dir_bypasses,
                                   int32_t num_dir_bypasses,
                                   const uint8_t* passable,
                                   StarGraphBctTestResult* out_result) noexcept {
    StarGraphBctTestResult res{};
    if (out_result) *out_result = res;
    if (num_stars <= 0 || num_stars > kSgMaxTopoStars ||
        start_id < 0 || start_id >= num_stars ||
        goal_id < 0 || goal_id >= num_stars ||
        !hl_offsets || !passable || num_hubs < 0 || num_hubs > kSgMaxHubs ||
        num_dir_bypasses < 0) {
        return false;
    }

    StarGraphTopoSnap snap;
    snap.num_stars   = num_stars;
    snap.num_hubs    = num_hubs;
    snap.total_nodes = num_stars + num_hubs;
    snap.hl_off.assign(static_cast<size_t>(num_stars) + 1u, 0);
    snap.hl_dst.reserve(static_cast<size_t>(hl_offsets[num_stars] > 0 ? hl_offsets[num_stars] : 0));
    for (int32_t u = 0; u < num_stars; ++u) {
        snap.hl_off[static_cast<size_t>(u)] = static_cast<int32_t>(snap.hl_dst.size());
        if (hl_targets) {
            const int32_t eb = hl_offsets[u];
            const int32_t ee = hl_offsets[u + 1];
            for (int32_t e = eb; e < ee; ++e) {
                const int32_t v = hl_targets[e];
                if (v >= 0 && v < num_stars && v != u) {
                    snap.hl_dst.push_back(static_cast<int16_t>(v));
                }
            }
        }
    }
    snap.hl_off[static_cast<size_t>(num_stars)] = static_cast<int32_t>(snap.hl_dst.size());

    for (int32_t h = 0; h < num_hubs; ++h) {
        if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
        for (int32_t m = 0; m < hubs[h].member_count; ++m) {
            const int32_t sid = hubs[h].members[m];
            if (sid >= 0 && sid < num_stars) {
                snap.hub_members[h].push_back(StarGraphHubMember{ nullptr, nullptr, static_cast<int16_t>(sid), 0 });
            }
        }
    }

    std::vector<std::vector<int32_t>> dir_adj(static_cast<size_t>(num_stars));
    if (dir_bypasses && num_dir_bypasses > 0) {
        for (int32_t i = 0; i < num_dir_bypasses; ++i) {
            const int32_t u = dir_bypasses[i].src;
            const int32_t v = dir_bypasses[i].dst;
            if (u >= 0 && u < num_stars && v >= 0 && v < num_stars && u != v) {
                dir_adj[static_cast<size_t>(u)].push_back(v);
            }
        }
    }
    snap.dir_bp_off.assign(static_cast<size_t>(num_stars) + 1u, 0);
    for (int32_t u = 0; u < num_stars; ++u) {
        snap.dir_bp_off[static_cast<size_t>(u)] = static_cast<int32_t>(snap.dir_bypasses.size());
        for (int32_t v : dir_adj[static_cast<size_t>(u)]) {
            snap.dir_bypasses.push_back(StarGraphTopoSnap::DirectBypassEdge{
                nullptr, nullptr, nullptr, static_cast<int16_t>(v), 0, 100000LL
            });
        }
    }
    snap.dir_bp_off[static_cast<size_t>(num_stars)] = static_cast<int32_t>(snap.dir_bypasses.size());

    if (num_stars <= algo_core::SupernodeBitsetConnectivity::kMaxNodes) {
        snap.bitset_conn.BuildFromCsr(num_stars, snap.hl_off.data(), snap.hl_dst.data());
    }
    snap.BuildBctFromTopology();
    res.num_arts      = snap.bct.NumArticulations();
    res.num_safe_arts = static_cast<int32_t>(snap.safe_art_vertices.size());
    res.overflow_arts = snap.bct.HasOverflowArtPoints();

    if (start_id == goal_id) {
        res.bfs_reachable = true;
    } else if (passable[goal_id] != 0u) {
        std::vector<std::vector<int32_t>> star_hubs(static_cast<size_t>(num_stars));
        for (int32_t h = 0; h < num_hubs; ++h) {
            if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
            for (int32_t m = 0; m < hubs[h].member_count; ++m) {
                const int32_t sid = hubs[h].members[m];
                if (sid >= 0 && sid < num_stars && (!hubs[h].member_usable || hubs[h].member_usable[m] != 0u)) {
                    star_hubs[static_cast<size_t>(sid)].push_back(h);
                }
            }
        }
        std::vector<uint8_t> vis(static_cast<size_t>(num_stars), 0u);
        std::vector<int32_t> q;
        q.reserve(static_cast<size_t>(num_stars));
        vis[static_cast<size_t>(start_id)] = 1u;
        q.push_back(start_id);
        size_t head = 0u;
        while (head < q.size()) {
            const int32_t u = q[head++];
            if (u == goal_id) {
                res.bfs_reachable = true;
                break;
            }
            const int32_t eb = snap.hl_off[static_cast<size_t>(u)];
            const int32_t ee = snap.hl_off[static_cast<size_t>(u) + 1u];
            for (int32_t e = eb; e < ee; ++e) {
                const int32_t v = static_cast<int32_t>(snap.hl_dst[static_cast<size_t>(e)]);
                if (passable[v] != 0u && vis[static_cast<size_t>(v)] == 0u) {
                    vis[static_cast<size_t>(v)] = 1u;
                    q.push_back(v);
                }
            }
            for (int32_t h : star_hubs[static_cast<size_t>(u)]) {
                const auto& hb = hubs[h];
                for (int32_t m = 0; m < hb.member_count; ++m) {
                    if (hb.member_usable && hb.member_usable[m] == 0u) continue;
                    const int32_t v = hb.members[m];
                    if (v >= 0 && v < num_stars && v != u && passable[v] != 0u && vis[static_cast<size_t>(v)] == 0u) {
                        vis[static_cast<size_t>(v)] = 1u;
                        q.push_back(v);
                    }
                }
            }
            for (int32_t v : dir_adj[static_cast<size_t>(u)]) {
                if (passable[v] != 0u && vis[static_cast<size_t>(v)] == 0u) {
                    vis[static_cast<size_t>(v)] = 1u;
                    q.push_back(v);
                }
            }
        }
    }

    const auto blocked_art_mask = snap.BuildBlockedArtMaskFromPassable(passable);
    res.bct_rejected = snap.IsBctProvablyUnreachable(start_id, goal_id, blocked_art_mask);

    if (start_id == goal_id) {
        res.fast_reachable = true;
    } else if (passable[goal_id] == 0u || res.bct_rejected) {
        res.fast_reachable = false;
    } else {
        const int32_t tn = snap.total_nodes;
        std::vector<uint16_t> comp(static_cast<size_t>(tn));
        for (int32_t i = 0; i < tn; ++i) comp[static_cast<size_t>(i)] = static_cast<uint16_t>(i);

        auto uf_find = [&](int32_t x) noexcept -> int32_t {
            int32_t r = x;
            while (static_cast<int32_t>(comp[static_cast<size_t>(r)]) != r) {
                r = static_cast<int32_t>(comp[static_cast<size_t>(r)]);
            }
            while (static_cast<int32_t>(comp[static_cast<size_t>(x)]) != r) {
                const int32_t nxt = static_cast<int32_t>(comp[static_cast<size_t>(x)]);
                comp[static_cast<size_t>(x)] = static_cast<uint16_t>(r);
                x = nxt;
            }
            return r;
        };
        auto uf_union = [&](int32_t a, int32_t b) noexcept {
            const int32_t ra = uf_find(a);
            const int32_t rb = uf_find(b);
            if (ra != rb) {
                if (ra < rb) comp[static_cast<size_t>(rb)] = static_cast<uint16_t>(ra);
                else         comp[static_cast<size_t>(ra)] = static_cast<uint16_t>(rb);
            }
        };

        if (snap.bitset_conn.Ready() && num_stars <= algo_core::SupernodeBitsetConnectivity::kMaxNodes) {
            snap.bitset_conn.LabelComponents(
                num_stars, true, passable, comp.data(),
                [](int32_t, auto&&) noexcept {});
            for (int32_t i = num_stars; i < tn; ++i) comp[static_cast<size_t>(i)] = static_cast<uint16_t>(i);
        } else {
            for (int32_t u = 0; u < num_stars; ++u) {
                if (passable[u] == 0u) continue;
                const int32_t eb = snap.hl_off[static_cast<size_t>(u)];
                const int32_t ee = snap.hl_off[static_cast<size_t>(u) + 1u];
                for (int32_t e = eb; e < ee; ++e) {
                    const int32_t v = static_cast<int32_t>(snap.hl_dst[static_cast<size_t>(e)]);
                    if (passable[v] != 0u) uf_union(u, v);
                }
            }
        }
        for (int32_t h = 0; h < num_hubs; ++h) {
            if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
            for (int32_t m = 0; m < hubs[h].member_count; ++m) {
                if (hubs[h].member_usable && hubs[h].member_usable[m] == 0u) continue;
                const int32_t u = hubs[h].members[m];
                if (u >= 0 && u < num_stars && passable[u] != 0u) {
                    uf_union(u, num_stars + h);
                }
            }
        }
        for (int32_t u = 0; u < num_stars; ++u) {
            if (passable[u] == 0u) continue;
            for (int32_t v : dir_adj[static_cast<size_t>(u)]) {
                if (passable[v] != 0u) uf_union(u, v);
            }
        }
        for (int32_t i = 0; i < tn; ++i) comp[static_cast<size_t>(i)] = static_cast<uint16_t>(uf_find(i));

        const uint16_t goal_comp = comp[static_cast<size_t>(goal_id)];
        if (passable[start_id] != 0u) {
            res.fast_reachable = (comp[static_cast<size_t>(start_id)] == goal_comp);
        } else {
            bool escaped = false;
            const int32_t eb = snap.hl_off[static_cast<size_t>(start_id)];
            const int32_t ee = snap.hl_off[static_cast<size_t>(start_id) + 1u];
            for (int32_t e = eb; e < ee && !escaped; ++e) {
                const int32_t v = static_cast<int32_t>(snap.hl_dst[static_cast<size_t>(e)]);
                if (passable[v] != 0u && comp[static_cast<size_t>(v)] == goal_comp) escaped = true;
            }
            for (int32_t h = 0; h < num_hubs && !escaped; ++h) {
                if (!hubs || !hubs[h].members || hubs[h].member_count <= 0) continue;
                for (int32_t m = 0; m < hubs[h].member_count; ++m) {
                    if (hubs[h].member_usable && hubs[h].member_usable[m] == 0u) continue;
                    if (hubs[h].members[m] == start_id) {
                        if (comp[static_cast<size_t>(num_stars + h)] == goal_comp) escaped = true;
                        break;
                    }
                }
            }
            for (int32_t v : dir_adj[static_cast<size_t>(start_id)]) {
                if (passable[v] != 0u && comp[static_cast<size_t>(v)] == goal_comp) {
                    escaped = true;
                    break;
                }
            }
            res.fast_reachable = escaped;
        }
    }

    if (out_result) *out_result = res;
    if (res.bct_rejected && res.bfs_reachable) return false;
    if (res.bfs_reachable && !res.fast_reachable) return false;
    return true;
}

void EconTblResetForTest(EconResourceTableTest* tbl) noexcept {
    if (!tbl) return;
    EconTblResetCore(reinterpret_cast<uint8_t*>(tbl));
}

void EconTblAddForTest(EconResourceTableTest* dst, const EconResourceTableTest* src) noexcept {
    if (!dst || !src) return;
    EconTblAddCore(reinterpret_cast<uint8_t*>(dst), reinterpret_cast<const uint8_t*>(src));
}

void EconUnitNetForTest(EconUnitNetTest* unit) noexcept {
    if (!unit) return;
    EconUnitNetCore(reinterpret_cast<uint8_t*>(unit));
}

void BorderRasterRowMajorForTest(const uint32_t* grid,
                                 uint8_t* pixels,
                                 int32_t width,
                                 int32_t min_x,
                                 int32_t min_y,
                                 int32_t max_x,
                                 int32_t max_y,
                                 uint32_t target_id) noexcept {
    if (!grid || !pixels || width <= 0 || min_x > max_x || min_y > max_y) return;

    const __m128i v_target  = _mm_set1_epi32(static_cast<int32_t>(target_id));
    const int32_t x_vec_end = max_x - 3;

    for (int32_t y = min_y; y <= max_y; ++y) {
        const ptrdiff_t row_off = static_cast<ptrdiff_t>(y) * static_cast<ptrdiff_t>(width);
        const uint32_t* g_row   = grid + row_off;
        uint8_t*        p_row   = pixels + row_off;

        int32_t x = min_x;
        for (; x <= x_vec_end; x += 4) {
            const __m128i vg  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(g_row + x));
            const __m128i eq  = _mm_cmpeq_epi32(vg, v_target);
            const int     msk = _mm_movemask_ps(_mm_castsi128_ps(eq));
            if (msk != 0) {
                if (msk == 0xF) {
                    uint32_t cur4 = 0u;
                    std::memcpy(&cur4, p_row + x, 4u);
                    if (cur4 == 0u) {
                        const uint32_t ff4 = 0xFFFFFFFFu;
                        std::memcpy(p_row + x, &ff4, 4u);
                    } else {
                        if (p_row[x + 0] == 0u) p_row[x + 0] = 0xFFu;
                        if (p_row[x + 1] == 0u) p_row[x + 1] = 0xFFu;
                        if (p_row[x + 2] == 0u) p_row[x + 2] = 0xFFu;
                        if (p_row[x + 3] == 0u) p_row[x + 3] = 0xFFu;
                    }
                } else {
                    if ((msk & 1) != 0 && p_row[x + 0] == 0u) p_row[x + 0] = 0xFFu;
                    if ((msk & 2) != 0 && p_row[x + 1] == 0u) p_row[x + 1] = 0xFFu;
                    if ((msk & 4) != 0 && p_row[x + 2] == 0u) p_row[x + 2] = 0xFFu;
                    if ((msk & 8) != 0 && p_row[x + 3] == 0u) p_row[x + 3] = 0xFFu;
                }
            }
        }
        for (; x <= max_x; ++x) {
            if (g_row[x] == target_id && p_row[x] == 0u) {
                p_row[x] = 0xFFu;
            }
        }
    }
}

} // namespace stellaris_ultra

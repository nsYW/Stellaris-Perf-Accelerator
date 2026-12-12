#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <emmintrin.h>
#include "stellaris_deep_accel.h"
#include "stellaris_common.h"
#include "stellaris_sim_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_sigs.h"
#include "hook_util.h"
#include "pdx_crypto_fast.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <vector>

namespace stellaris_ultra {
uint32_t GetModNodeContentGen(uint32_t node_id) noexcept;
bool     IsModNodeGenTrackingReady() noexcept;
} // namespace stellaris_ultra

namespace stellaris_deep {

namespace {

uintptr_t             g_host_base          = 0u;
DWORD                 g_main_tid           = 0u;
uint32_t              g_country_hi_delta   = 0u;
const uint8_t* const* g_mod_def_db_slot    = nullptr;
const int32_t*        g_mod_def_cnt_slot   = nullptr;
const uint8_t* const* g_gamestate_slot     = nullptr;
const uint8_t* const* g_gamerules_slot     = nullptr;
const uint8_t* const* g_galactic_db_slot   = nullptr;
const uint8_t* const* g_invalid_gal_slot   = nullptr;
const uint8_t*        g_observer_flag_ptr  = nullptr;
const uint8_t* const* g_site_pool_slot     = nullptr;
const uint8_t* const* g_null_site_slot     = nullptr;
const uint8_t* const* g_fleet_pool_slot    = nullptr;
const uint8_t* const* g_null_fleet_slot    = nullptr;
const uint8_t* const* g_ship_pool_slot     = nullptr;
const uint8_t* const* g_null_ship_slot     = nullptr;
const uint8_t* const* g_tech_tier_db_slot  = nullptr;
const uint8_t* const* g_null_tier_slot     = nullptr;
const uint8_t* const* g_country_pool_slot  = nullptr;
const uint8_t* const* g_null_country_slot  = nullptr;
const uint8_t*        g_ai_par_active_flag = nullptr;

using FnRebuildDesigns   = void(__fastcall*)(void* country, uint32_t a2, uint8_t a3, uint32_t a4);
using FnAutoFillDesign   = void(__fastcall*)(void* designer, void* design, uint32_t a3, uint64_t a4);
using FnCreateMilDesign  = void*(__fastcall*)(void* a1, void* a2, uint8_t a3, uint32_t a4, uint32_t a5, uint64_t a6, uint32_t a7);
using FnInitShipDesign   = void(__fastcall*)(void* a1, void* a2, uint64_t a3, uint64_t a4);
using FnCompDbGetTmpl    = const void*(__fastcall*)(const uint8_t* db, const uint8_t* cstr);
using FnPickBestWep      = const void*(__fastcall*)(const uint8_t* db, const void* section, const void* scope,
                                                    const void* design, const uint8_t* country, const uint8_t* slot_tmpl,
                                                    const int64_t* power_avail, uint32_t prereq_flag,
                                                    const void* arg9, const void* role_str);
using FnPickBestUtil     = const void*(__fastcall*)(const uint8_t* db, const uint8_t* country, const void* scope,
                                                    const void* design, const void* role_str, uint32_t prereq_flag,
                                                    const uint8_t* slot, const int64_t* power_avail);
using FnShipSetDesign    = void(__fastcall*)(uint8_t* ship, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6);
using FnCompSetClear     = void(__fastcall*)(uint8_t* comp_set);
using FnTokGetOrCreate   = uint32_t(__fastcall*)(const uint8_t* cstr, uint8_t create_flag);
using FnCompEvalAiWeight = int64_t*(__fastcall*)(const void* comp, int64_t* out_val, const uint8_t* scope);
using FnCompHasPrereqs   = uint8_t(__fastcall*)(const void* comp, const void* country, uint32_t flag);
using FnCanForceSee      = uint8_t(__fastcall*)(const void* game_rules, const void* sys);
using FnForceVisInsert   = void*(__fastcall*)(void* hashset, void* out_pair, uint32_t hash, const uint32_t* key);
using FnCanSeeSys        = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* sys, uint8_t check_vis);
using FnGetSysIntel      = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* sys);
using FnShipWepHangar    = void(__fastcall*)(uint8_t* ship);
using FnStrikeCraftUpd   = void(__fastcall*)(uint8_t* comp, const void* ctx);
using FnCModCopyScaled   = void(__fastcall*)(uint8_t* dst, const uint8_t* src, int64_t scale);
using FnCModReserve      = void(__fastcall*)(void* arr, int32_t cap);
using FnGetOpinionOf     = int32_t(__fastcall*)(const void* country_a, const void* country_b, void* tooltip_or_null);
using FnFocusDailyUpd    = void(__fastcall*)(void* focus_mgr);
using FnAiStratWar       = uint64_t(__fastcall*)(void* a1, uint64_t a2, uint64_t a3, uint64_t a4);
using FnFocusCardMut     = uint64_t(__fastcall*)(void* a1, void* a2, uint64_t a3, uint64_t a4);
using FnMmh3OneShot      = uint32_t(__fastcall*)(uint32_t seed, const void* data, int32_t len);
using FnSinTaylor        = int64_t*(__fastcall*)(int64_t* out_val, const int64_t* in_val);
using FnFcUpdate         = void(__fastcall*)(uint8_t* fc);
using FnFcUpdateM8       = void(__fastcall*)(uint8_t* fc, void* arg2);
using FnFcCenter         = void(__fastcall*)(uint8_t* fc);
using FnVec2Div          = int64_t*(__fastcall*)(const int64_t* vec2, int64_t* out_vec2, const int64_t* denom);
using FnOrbitIsValid     = void(__fastcall*)(uint8_t* out_bool, const uint8_t* handle);
using FnArr2dCopy        = uint8_t*(__fastcall*)(const uint8_t* src_first, const uint8_t* src_last, uint8_t* dst_first);
using FnIsValidVfn       = uint8_t(__fastcall*)(const void* obj);
using FnGetCoordVfn      = const uint8_t*(__fastcall*)(const void* obj);
using FnTechHasTier      = uint8_t(__fastcall*)(const uint8_t* tech_mgr, const uint8_t* tier, uint8_t area);
using FnTechGetArea      = uint8_t(__fastcall*)(const uint8_t* tech, const uint8_t* country);
using FnCompDesignPot    = uint8_t(__fastcall*)(const uint8_t* comp_tmpl, const uint8_t* ship_design, const uint8_t* country);
using FnOrbitIsValidWrap = uint8_t(__fastcall*)(const uint8_t* orbit_obj);
using FnShipRepairUpd    = void(__fastcall*)(uint8_t* ship);

FnRebuildDesigns   g_orig_rebuild_designs   = nullptr;
FnAutoFillDesign   g_orig_autofill_design   = nullptr;
FnCreateMilDesign  g_orig_create_mil_design = nullptr;
FnInitShipDesign   g_orig_init_ship_design  = nullptr;
FnCompDbGetTmpl    g_orig_comp_db_get_tmpl  = nullptr;
FnMmh3OneShot      g_comp_db_hash_fn        = nullptr;
const void* const* g_comp_db_null_tmpl_slot = nullptr;
bool               g_comp_db_hash_is_mmh3   = false;
FnPickBestWep      g_orig_pick_best_wep     = nullptr;
FnPickBestUtil     g_orig_pick_best_util    = nullptr;
FnShipSetDesign    g_orig_ship_set_design   = nullptr;
FnCompSetClear     g_orig_compset_clear     = nullptr;
FnTokGetOrCreate   g_orig_tok_get_or_create = nullptr;
FnCompEvalAiWeight g_orig_comp_eval_weight  = nullptr;
FnCompHasPrereqs   g_orig_comp_has_prereqs  = nullptr;
FnCanForceSee      g_fn_can_force_see       = nullptr;
FnForceVisInsert   g_fn_force_vis_insert    = nullptr;
FnCanSeeSys        g_orig_cansee_sys        = nullptr;
FnGetSysIntel      g_orig_get_sys_intel     = nullptr;
FnShipWepHangar    g_orig_ship_wep_hangar   = nullptr;
FnStrikeCraftUpd   g_fn_strike_craft_upd    = nullptr;
FnCModCopyScaled   g_orig_cmod_copy_scaled  = nullptr;
FnCModReserve      g_fn_cmod_res_keys       = nullptr;
FnCModReserve      g_fn_cmod_res_vals       = nullptr;
FnGetOpinionOf     g_orig_get_opinion_of    = nullptr;
FnFocusDailyUpd    g_orig_focus_daily_upd   = nullptr;
FnAiStratWar       g_orig_ai_strat_war      = nullptr;
FnFocusCardMut     g_orig_focus_finish_card = nullptr;
FnFocusCardMut     g_orig_focus_refresh_cards = nullptr;
FnMmh3OneShot      g_orig_mmh3_oneshot      = nullptr;
FnSinTaylor        g_orig_sin_taylor        = nullptr;
FnFcUpdate         g_orig_fc_update         = nullptr;
FnFcUpdateM8       g_orig_fc_update_m8      = nullptr;
FnFcCenter         g_orig_fc_center         = nullptr;
FnVec2Div          g_fn_vec2_div            = nullptr;
FnOrbitIsValid     g_orig_orbit_is_valid    = nullptr;
FnArr2dCopy        g_orig_arr2d_copy        = nullptr;
FnTechHasTier      g_orig_tech_has_tier     = nullptr;
FnTechGetArea      g_fn_tech_get_area       = nullptr;
bool               g_tech_tier_ready        = false;
FnCompDesignPot    g_orig_comp_design_pot   = nullptr;
FnOrbitIsValidWrap g_orig_orbit_is_valid_wrap = nullptr;
FnShipRepairUpd    g_orig_ship_repair_upd   = nullptr;

uintptr_t          g_icf_ret_true_va        = 0u;

// Econ/hangar modifier IDs & clamp offsets resolved from stellaris_sigs
uint32_t g_hangar_mod_id_bf   = 0x1BFu;
uint32_t g_hangar_mod_id_a    = 0x1C1u;
uint32_t g_hangar_mod_id_b    = 0x1C0u;
uint32_t g_hangar_off_min     = 0x13550u;
uint32_t g_hangar_off_flag_a  = 0x13558u;
uint32_t g_hangar_off_flag_b  = 0x134A8u;

DeepAccelStats g_stats{};

alignas(64) std::atomic<uint32_t> g_deep_epoch{1u};
alignas(64) std::atomic<uint32_t> g_opinion_epoch{1u};
alignas(64) std::atomic<uint32_t> g_session_reset_gen{1u};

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

__forceinline uint32_t Fnv1a32U32(uint32_t k) noexcept {
    return stellaris_common::Fnv1a32U32(k);
}

__forceinline const uint8_t* ResolveObjByPool(const uint8_t* const* pool_slot,
                                              const uint8_t* const* null_slot,
                                              uint32_t handle_id,
                                              size_t id_off) noexcept {
    return stellaris_common::ResolvePoolObj(
        reinterpret_cast<uintptr_t>(pool_slot),
        handle_id,
        static_cast<uint32_t>(id_off),
        reinterpret_cast<uintptr_t>(null_slot));
}

// Auto Ship Designer: RebuildShipDesigns-scoped TLS memos + CanEquipComponent reorder (0x00E562EA).
struct DesignWeightSlot {
    const void* comp       = nullptr;
    uint64_t    scope_type = 0ULL;
    uint64_t    scope_ptr  = 0ULL;
    uint32_t    scope_id   = 0u;
    uint32_t    gen        = 0u;
    int64_t     weight     = 0LL;
};

struct DesignPrereqSlot {
    const void* comp    = nullptr;
    const void* country = nullptr;
    uint32_t    flag    = 0u;
    uint32_t    gen     = 0u;
    uint8_t     res     = 0u;
    uint8_t     pad[7]{};
};

struct DesignPotSlot {
    const void* comp        = nullptr;
    const void* ship_design = nullptr;
    const void* ship_size   = nullptr;
    const void* country     = nullptr;
    uint32_t    gen         = 0u;
    uint8_t     res         = 0u;
    uint8_t     pad[3]{};
};

struct ShipDesignTls {
    static constexpr uint32_t kSlots = 16384u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    uint32_t          depth    = 0u;
    uint32_t          gen      = 1u;
    DesignWeightSlot* w_slots  = nullptr;
    DesignPrereqSlot* p_slots  = nullptr;
    DesignPotSlot*    dp_slots = nullptr;

    ~ShipDesignTls() noexcept {
        delete[] w_slots;
        delete[] p_slots;
        delete[] dp_slots;
        w_slots  = nullptr;
        p_slots  = nullptr;
        dp_slots = nullptr;
    }

    __forceinline DesignWeightSlot* EnsureW() noexcept {
        if (!w_slots) w_slots = new (std::nothrow) DesignWeightSlot[kSlots]();
        return w_slots;
    }

    __forceinline DesignPrereqSlot* EnsureP() noexcept {
        if (!p_slots) p_slots = new (std::nothrow) DesignPrereqSlot[kSlots]();
        return p_slots;
    }

    __forceinline DesignPotSlot* EnsureDP() noexcept {
        if (!dp_slots) dp_slots = new (std::nothrow) DesignPotSlot[kSlots]();
        return dp_slots;
    }
};
thread_local ShipDesignTls t_ship_design;

struct ShipDesignScopeGuard {
    ShipDesignScopeGuard() noexcept {
        if (t_ship_design.depth == 0u) {
            if (++t_ship_design.gen == 0u) {
                if (t_ship_design.w_slots) {
                    std::memset(t_ship_design.w_slots, 0, sizeof(DesignWeightSlot) * ShipDesignTls::kSlots);
                }
                if (t_ship_design.p_slots) {
                    std::memset(t_ship_design.p_slots, 0, sizeof(DesignPrereqSlot) * ShipDesignTls::kSlots);
                }
                if (t_ship_design.dp_slots) {
                    std::memset(t_ship_design.dp_slots, 0, sizeof(DesignPotSlot) * ShipDesignTls::kSlots);
                }
                t_ship_design.gen = 1u;
            }
        }
        ++t_ship_design.depth;
    }
    ~ShipDesignScopeGuard() noexcept {
        --t_ship_design.depth;
    }
};

void __fastcall DetourRebuildDesigns(void* country, uint32_t a2, uint8_t a3, uint32_t a4) {
    ShipDesignScopeGuard guard;
    g_orig_rebuild_designs(country, a2, a3, a4);
}

void __fastcall DetourAutoFillDesign(void* designer, void* design, uint32_t a3, uint64_t a4) {
    ShipDesignScopeGuard guard;
    g_orig_autofill_design(designer, design, a3, a4);
}

void* __fastcall DetourCreateMilDesign(void* a1, void* a2, uint8_t a3, uint32_t a4,
                                       uint32_t a5, uint64_t a6, uint32_t a7) {
    ShipDesignScopeGuard guard;
    return g_orig_create_mil_design(a1, a2, a3, a4, a5, a6, a7);
}

void __fastcall DetourInitShipDesign(void* a1, void* a2, uint64_t a3, uint64_t a4) {
    ShipDesignScopeGuard guard;
    g_orig_init_ship_design(a1, a2, a3, a4);
}

// CComponentTemplateDatabase::GetTemplate (0x00E534A0): preserves list0 -> list1 -> list2 precedence.
struct CompDbHashSlot {
    const void* val  = nullptr;
    uint32_t    hash = 0u;
    uint32_t    pad  = 0u;
};

struct CompDbHashSig {
    const uint8_t*        db   = nullptr;
    const uint8_t* const* arr0 = nullptr;
    const uint8_t* const* arr1 = nullptr;
    const uint8_t* const* arr2 = nullptr;
    int32_t               cnt0 = 0;
    int32_t               cnt1 = 0;
    int32_t               cnt2 = 0;
    uint32_t              pad  = 0u;

    __forceinline bool operator==(const CompDbHashSig& o) const noexcept {
        return db == o.db && arr0 == o.arr0 && arr1 == o.arr1 && arr2 == o.arr2 &&
               cnt0 == o.cnt0 && cnt1 == o.cnt1 && cnt2 == o.cnt2;
    }
};

struct CompDbHashSnap {
    CompDbHashSig                   sig{};
    uint32_t                        mask = 0u;
    uint32_t                        pad  = 0u;
    std::unique_ptr<CompDbHashSlot[]> slots;
};

alignas(64) std::atomic<uint32_t>              g_comp_db_hash_lock{0u};
alignas(64) std::atomic<const CompDbHashSnap*> g_comp_db_hash_snap{nullptr};
std::vector<std::unique_ptr<CompDbHashSnap>>   g_comp_db_hash_retired;
CompDbHashSig                                  g_comp_db_pending_sig{};
uint32_t                                       g_comp_db_pending_hits = 0u;

bool DecodeCompDbGetTmplHelpers(uintptr_t fn_addr, uint32_t mmh3_rva) noexcept {
    uint8_t buf[0xE0u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    uintptr_t hash_va = 0u;
    uintptr_t null_slot_va = 0u;
    for (size_t i = 0u; i + 7u <= sizeof(buf); ++i) {
        // `xor ecx, ecx; call rel32` -> 0x01CFDAB0 (MurmurHash3_x86_32)
        if (!hash_va && buf[i] == 0x33u && buf[i + 1u] == 0xC9u && buf[i + 2u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 3u, 4u);
            hash_va = fn_addr + i + 7u + static_cast<intptr_t>(rel);
        }
        // `mov rax, [rip+disp32]; add rsp, 0x20; pop rbx; ret` -> miss sentinel slot
        if (i + 13u <= sizeof(buf) &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x05u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x83u && buf[i + 9u] == 0xC4u &&
            buf[i + 10u] == 0x20u && buf[i + 11u] == 0x5Bu && buf[i + 12u] == 0xC3u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 3u, 4u);
            null_slot_va = fn_addr + i + 7u + static_cast<intptr_t>(rel);
        }
    }
    if (!hash_va || !null_slot_va) return false;
    g_comp_db_hash_fn        = reinterpret_cast<FnMmh3OneShot>(hash_va);
    g_comp_db_null_tmpl_slot = reinterpret_cast<const void* const*>(null_slot_va);
    g_comp_db_hash_is_mmh3   = (mmh3_rva != 0u && hash_va == (g_host_base + mmh3_rva));
    return true;
}

const CompDbHashSnap* TryGetOrBuildCompDbHashSnap(const uint8_t* db) noexcept {
    CompDbHashSig cur_sig{};
    cur_sig.db   = db;
    cur_sig.arr0 = *reinterpret_cast<const uint8_t* const* const*>(db + 0x50u);
    cur_sig.cnt0 = *reinterpret_cast<const int32_t*>(db + 0x5Cu);
    cur_sig.arr1 = *reinterpret_cast<const uint8_t* const* const*>(db + 0x68u);
    cur_sig.cnt1 = *reinterpret_cast<const int32_t*>(db + 0x74u);
    cur_sig.arr2 = *reinterpret_cast<const uint8_t* const* const*>(db + 0x80u);
    cur_sig.cnt2 = *reinterpret_cast<const int32_t*>(db + 0x8Cu);

    const CompDbHashSnap* snap = g_comp_db_hash_snap.load(std::memory_order_acquire);
    if (snap && snap->sig == cur_sig) return snap;

    const int64_t total =
        static_cast<int64_t>(cur_sig.cnt0 > 0 ? cur_sig.cnt0 : 0) +
        static_cast<int64_t>(cur_sig.cnt1 > 0 ? cur_sig.cnt1 : 0) +
        static_cast<int64_t>(cur_sig.cnt2 > 0 ? cur_sig.cnt2 : 0);
    if (total < 16LL || total > 500000LL) return nullptr;

    if (g_comp_db_hash_lock.exchange(1u, std::memory_order_acquire) != 0u) {
        return nullptr; // Another thread is rebuilding; fall back cleanly to orig
    }

    const CompDbHashSnap* ret = g_comp_db_hash_snap.load(std::memory_order_relaxed);
    if (ret && ret->sig == cur_sig) {
        g_comp_db_hash_lock.store(0u, std::memory_order_release);
        return ret;
    }

    // Require 4 consecutive identical signatures before building (prevents startup O(N^2) churn!)
    if (g_comp_db_pending_sig == cur_sig) {
        ++g_comp_db_pending_hits;
    } else {
        g_comp_db_pending_sig  = cur_sig;
        g_comp_db_pending_hits = 1u;
    }
    if (g_comp_db_pending_hits < 4u) {
        g_comp_db_hash_lock.store(0u, std::memory_order_release);
        return nullptr;
    }

    uint32_t cap = 256u;
    const uint64_t need = static_cast<uint64_t>(total) * 2u + 16u;
    while (cap < need && cap < (1u << 21u)) cap <<= 1u;
    const uint32_t mask = cap - 1u;

    auto new_snap = std::make_unique<CompDbHashSnap>();
    new_snap->sig   = cur_sig;
    new_snap->mask  = mask;
    new_snap->slots = std::make_unique<CompDbHashSlot[]>(cap);
    CompDbHashSlot* slots = new_snap->slots.get();

    bool ok = true;
    auto insert_list = [&](const uint8_t* const* arr, int32_t cnt) noexcept {
        if (!ok || cnt <= 0) return;
        if (!arr) { ok = false; return; }
        for (int32_t i = 0; i < cnt; ++i) {
            const uint8_t* elem = arr[i];
            if (!elem) { ok = false; return; }
            const uint32_t h = *reinterpret_cast<const uint32_t*>(elem + 0x218u);
            uint32_t pos = (h ^ (h >> 16u)) & mask;
            for (;;) {
                if (slots[pos].val == nullptr) {
                    slots[pos].val  = elem;
                    slots[pos].hash = h;
                    break;
                }
                if (slots[pos].hash == h) {
                    break; // Preserve exact first-match-wins (list0 -> list1 -> list2)
                }
                pos = (pos + 1u) & mask;
            }
        }
    };
    insert_list(cur_sig.arr0, cur_sig.cnt0);
    insert_list(cur_sig.arr1, cur_sig.cnt1);
    insert_list(cur_sig.arr2, cur_sig.cnt2);

    const CompDbHashSnap* pub = nullptr;
    if (ok) {
        pub = new_snap.get();
        g_comp_db_hash_retired.push_back(std::move(new_snap));
        g_comp_db_hash_snap.store(pub, std::memory_order_release);
    }
    g_comp_db_hash_lock.store(0u, std::memory_order_release);
    return pub;
}

const void* __fastcall DetourCompDbGetTmpl(const uint8_t* db, const uint8_t* cstr) {
    if (!db || !cstr || !g_comp_db_hash_fn || !g_comp_db_null_tmpl_slot) {
        return g_orig_comp_db_get_tmpl(db, cstr);
    }
    const CompDbHashSnap* snap = TryGetOrBuildCompDbHashSnap(db);
    if (!snap) {
        return g_orig_comp_db_get_tmpl(db, cstr);
    }

    // Verified 0x00E534A6..0x00E534CE: CString wraps MSVC std::string at +0x10; length scanned via NUL
    const uint8_t* s   = cstr + 0x10u;
    const uint64_t cap = *reinterpret_cast<const uint64_t*>(s + 0x18u);
    const char*    ptr = (cap >= 0x10ULL)
        ? *reinterpret_cast<const char* const*>(s)
        : reinterpret_cast<const char*>(s);
    const int32_t len = static_cast<int32_t>(std::strlen(ptr));
    const uint32_t h  = g_comp_db_hash_is_mmh3
        ? MurmurHash3OneShotFast(0u, ptr, len)
        : g_comp_db_hash_fn(0u, ptr, len);

    const uint32_t mask = snap->mask;
    const CompDbHashSlot* slots = snap->slots.get();
    uint32_t pos = (h ^ (h >> 16u)) & mask;
    for (;;) {
        const void* v = slots[pos].val;
        if (!v) return *g_comp_db_null_tmpl_slot;
        if (slots[pos].hash == h) return v;
        pos = (pos + 1u) & mask;
    }
}

// FakeDb pre-filter for PickBestWeapon/Utility: preserves `(orig_idx & 1)` equal-score
// tiebreak parity at 0x00E56776 using a rejected dummy component.
struct WepBucketElem {
    const uint8_t* comp        = nullptr;
    uint8_t        orig_parity = 0u;
    uint8_t        pad[7]{};
};

struct CompDbBucketSig {
    const uint8_t*        db       = nullptr;
    const uint8_t* const* wep_arr  = nullptr;
    const uint8_t* const* util_arr = nullptr;
    int32_t               wep_cnt  = 0;
    int32_t               util_cnt = 0;

    __forceinline bool operator==(const CompDbBucketSig& o) const noexcept {
        return db == o.db && wep_arr == o.wep_arr && util_arr == o.util_arr &&
               wep_cnt == o.wep_cnt && util_cnt == o.util_cnt;
    }
};

struct CompDbBucketSnap {
    CompDbBucketSig                 sig{};
    const uint8_t*                  dummy_hidden_wep = nullptr;
    const uint8_t*                  dummy_size_wep[256]{};
    std::vector<WepBucketElem>      wep_buckets[256];
    std::vector<WepBucketElem>      wep_all_nonhidden;
    std::vector<const uint8_t*>     util_buckets[256];
    std::vector<const uint8_t*>     util_all_nonhidden;
};

alignas(64) std::atomic<uint32_t>                g_comp_db_bkt_lock{0u};
alignas(64) std::atomic<const CompDbBucketSnap*> g_comp_db_bkt_snap{nullptr};
std::vector<std::unique_ptr<CompDbBucketSnap>>   g_comp_db_bkt_retired;
CompDbBucketSig                                  g_comp_db_bkt_pending_sig{};
uint32_t                                         g_comp_db_bkt_pending_hits = 0u;

const CompDbBucketSnap* TryGetOrBuildCompDbBucketSnap(const uint8_t* db) noexcept {
    if (!db) return nullptr;
    CompDbBucketSig cur_sig{};
    cur_sig.db       = db;
    cur_sig.wep_arr  = *reinterpret_cast<const uint8_t* const* const*>(db + 0x50u);
    cur_sig.wep_cnt  = *reinterpret_cast<const int32_t*>(db + 0x5Cu);
    cur_sig.util_arr = *reinterpret_cast<const uint8_t* const* const*>(db + 0x68u);
    cur_sig.util_cnt = *reinterpret_cast<const int32_t*>(db + 0x74u);

    const CompDbBucketSnap* snap = g_comp_db_bkt_snap.load(std::memory_order_acquire);
    if (snap && snap->sig == cur_sig) return snap;

    if (cur_sig.wep_cnt < 0 || cur_sig.util_cnt < 0 ||
        cur_sig.wep_cnt > 200000 || cur_sig.util_cnt > 200000) {
        return nullptr;
    }

    if (g_comp_db_bkt_lock.exchange(1u, std::memory_order_acquire) != 0u) {
        return nullptr;
    }

    const CompDbBucketSnap* ret = g_comp_db_bkt_snap.load(std::memory_order_relaxed);
    if (ret && ret->sig == cur_sig) {
        g_comp_db_bkt_lock.store(0u, std::memory_order_release);
        return ret;
    }

    if (g_comp_db_bkt_pending_sig == cur_sig) {
        ++g_comp_db_bkt_pending_hits;
    } else {
        g_comp_db_bkt_pending_sig  = cur_sig;
        g_comp_db_bkt_pending_hits = 1u;
    }
    if (g_comp_db_bkt_pending_hits < 2u) {
        g_comp_db_bkt_lock.store(0u, std::memory_order_release);
        return nullptr;
    }

    auto ns = std::make_unique<CompDbBucketSnap>();
    ns->sig = cur_sig;

    bool ok = true;
    int32_t best_dummy_tags = INT32_MAX;
    if (cur_sig.wep_cnt > 0) {
        if (!cur_sig.wep_arr) {
            ok = false;
        } else {
            ns->wep_all_nonhidden.reserve(static_cast<size_t>(cur_sig.wep_cnt));
            for (int32_t i = 0; i < cur_sig.wep_cnt; ++i) {
                const uint8_t* comp = cur_sig.wep_arr[i];
                if (!comp) { ok = false; break; }
                const uint8_t* f7f0 = *reinterpret_cast<const uint8_t* const*>(comp + 0x7F0u);
                if (!f7f0) { ok = false; break; }
                const uint8_t hidden = f7f0[0xECu];
                const uint8_t sz     = comp[0x228u];
                if (hidden != 0u) {
                    const int32_t tags = *reinterpret_cast<const int32_t*>(comp + 0x85Cu);
                    if (tags < best_dummy_tags) {
                        best_dummy_tags      = tags;
                        ns->dummy_hidden_wep = comp;
                    }
                    continue;
                }
                if (!ns->dummy_size_wep[sz]) ns->dummy_size_wep[sz] = comp;
                WepBucketElem el{};
                el.comp        = comp;
                el.orig_parity = static_cast<uint8_t>(static_cast<uint32_t>(i) & 1u);
                ns->wep_buckets[sz].push_back(el);
                ns->wep_all_nonhidden.push_back(el);
            }
        }
    }

    if (ok && cur_sig.util_cnt > 0) {
        if (!cur_sig.util_arr) {
            ok = false;
        } else {
            ns->util_all_nonhidden.reserve(static_cast<size_t>(cur_sig.util_cnt));
            for (int32_t i = 0; i < cur_sig.util_cnt; ++i) {
                const uint8_t* comp = cur_sig.util_arr[i];
                if (!comp) { ok = false; break; }
                const uint8_t* f7f0 = *reinterpret_cast<const uint8_t* const*>(comp + 0x7F0u);
                if (!f7f0) { ok = false; break; }
                if (f7f0[0xECu] != 0u) continue;
                const uint8_t sz = comp[0x228u];
                ns->util_buckets[sz].push_back(comp);
                ns->util_all_nonhidden.push_back(comp);
            }
        }
    }

    const CompDbBucketSnap* pub = nullptr;
    if (ok) {
        pub = ns.get();
        g_comp_db_bkt_retired.push_back(std::move(ns));
        g_comp_db_bkt_snap.store(pub, std::memory_order_release);
    }
    g_comp_db_bkt_lock.store(0u, std::memory_order_release);
    return pub;
}

__forceinline bool IsPrereqKnownFalseInScope(const void* comp,
                                             const void* country,
                                             uint32_t flag) noexcept {
    if (t_ship_design.depth == 0u || !t_ship_design.p_slots || !country) return false;
    const uint32_t g = t_ship_design.gen;
    const uint32_t h = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(comp) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
        ((reinterpret_cast<uintptr_t>(country) >> 5u) * 0xBF58476D1CE4E5B9ULL) ^ flag);
    const auto& s0 = t_ship_design.p_slots[h & ShipDesignTls::kMask];
    if (s0.gen == g && s0.comp == comp && s0.country == country && s0.flag == flag) {
        return s0.res == 0u;
    }
    const auto& s1 = t_ship_design.p_slots[(h + 1u) & ShipDesignTls::kMask];
    if (s1.gen == g && s1.comp == comp && s1.country == country && s1.flag == flag) {
        return s1.res == 0u;
    }
    return false;
}

__forceinline bool IsCountryValidFastDeep(const uint8_t* country) noexcept {
    if (!country) return false;
    if (stellaris_sigs::g_sigs.rva_null_country_ptr && g_host_base) {
        const uint8_t* null_c = *reinterpret_cast<const uint8_t* const*>(
            g_host_base + stellaris_sigs::g_sigs.rva_null_country_ptr);
        if (country == null_c) return false;
    }
    const uint8_t* iface = country + 0x18u;
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(iface);
    const uintptr_t v1   = *reinterpret_cast<const uintptr_t*>(vt + 8u);
    if (g_icf_ret_true_va && v1 == g_icf_ret_true_va) return true;
    return reinterpret_cast<FnIsValidVfn>(v1)(iface) != 0u;
}

const void* __fastcall DetourPickBestWeapon(const uint8_t* db,
                                            const void* section,
                                            const void* scope,
                                            const void* design,
                                            const uint8_t* country,
                                            const uint8_t* slot_tmpl,
                                            const int64_t* power_avail,
                                            uint32_t prereq_flag,
                                            const void* arg9,
                                            const void* role_str) {
    if (!db || !slot_tmpl) {
        return g_orig_pick_best_wep(db, section, scope, design, country, slot_tmpl, power_avail, prereq_flag, arg9, role_str);
    }
    const CompDbBucketSnap* snap = TryGetOrBuildCompDbBucketSnap(db);
    if (!snap) {
        return g_orig_pick_best_wep(db, section, scope, design, country, slot_tmpl, power_avail, prereq_flag, arg9, role_str);
    }

    const uint8_t slot_size = slot_tmpl[0x90u];
    const auto& src_vec     = (slot_size == 0x0Bu) ? snap->wep_all_nonhidden : snap->wep_buckets[slot_size];

    alignas(8) uint8_t fake_db[0x98]{};
    if (src_vec.empty()) {
        return g_orig_pick_best_wep(fake_db, section, scope, design, country, slot_tmpl, power_avail, prereq_flag, arg9, role_str);
    }

    // Choose a verified-rejected dummy weapon to preserve exact `(index & 1)` parity tiebreak
    const uint8_t* dummy = snap->dummy_hidden_wep;
    if (!dummy && slot_size != 0x0Bu) {
        for (uint32_t s = 0u; s < 256u; ++s) {
            if (s != slot_size && snap->dummy_size_wep[s]) {
                dummy = snap->dummy_size_wep[s];
                break;
            }
        }
    }

    const bool can_skip_prereq = (t_ship_design.depth > 0u) && (t_ship_design.p_slots != nullptr) &&
                                 IsCountryValidFastDeep(country);

    const uint8_t* stack_buf[512];
    std::vector<const uint8_t*> heap_buf;
    const uint8_t** out_ptr = stack_buf;
    size_t out_cnt = 0u;
    bool using_heap = false;

    auto push_ptr = [&](const uint8_t* p) noexcept -> bool {
        if (!using_heap) {
            if (out_cnt < 512u) {
                stack_buf[out_cnt++] = p;
                return true;
            }
            heap_buf.reserve(src_vec.size() * 2u);
            heap_buf.assign(stack_buf, stack_buf + out_cnt);
            using_heap = true;
        }
        heap_buf.push_back(p);
        out_cnt = heap_buf.size();
        out_ptr = heap_buf.data();
        return true;
    };

    for (const WepBucketElem& el : src_vec) {
        if (can_skip_prereq && IsPrereqKnownFalseInScope(el.comp, country, prereq_flag)) {
            continue;
        }
        if ((out_cnt & 1u) != el.orig_parity) {
            if (!dummy) {
                // Rare: cannot preserve exact tiebreak parity -> fall back to original db
                return g_orig_pick_best_wep(db, section, scope, design, country, slot_tmpl, power_avail, prereq_flag, arg9, role_str);
            }
            push_ptr(dummy);
        }
        push_ptr(el.comp);
    }

    *reinterpret_cast<const uint8_t* const**>(fake_db + 0x50u) = (out_cnt > 0u) ? out_ptr : nullptr;
    *reinterpret_cast<int32_t*>(fake_db + 0x5Cu)               = static_cast<int32_t>(out_cnt);
    return g_orig_pick_best_wep(fake_db, section, scope, design, country, slot_tmpl, power_avail, prereq_flag, arg9, role_str);
}

const void* __fastcall DetourPickBestUtility(const uint8_t* db,
                                             const uint8_t* country,
                                             const void* scope,
                                             const void* design,
                                             const void* role_str,
                                             uint32_t prereq_flag,
                                             const uint8_t* slot,
                                             const int64_t* power_avail) {
    if (!db || !slot) {
        return g_orig_pick_best_util(db, country, scope, design, role_str, prereq_flag, slot, power_avail);
    }
    const CompDbBucketSnap* snap = TryGetOrBuildCompDbBucketSnap(db);
    if (!snap) {
        return g_orig_pick_best_util(db, country, scope, design, role_str, prereq_flag, slot, power_avail);
    }

    const uint8_t* slot_tmpl = *reinterpret_cast<const uint8_t* const*>(slot + 0x38u);
    bool slot_tmpl_valid = false;
    if (slot_tmpl) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(slot_tmpl);
        const uintptr_t v1 = *reinterpret_cast<const uintptr_t*>(vt + 8u);
        slot_tmpl_valid = (g_icf_ret_true_va && v1 == g_icf_ret_true_va)
            ? true
            : (reinterpret_cast<FnIsValidVfn>(v1)(slot_tmpl) != 0u);
    }
    const uint8_t slot_size = slot_tmpl_valid ? slot_tmpl[0x90u] : slot[0x94u];
    const auto& src_vec     = (slot_size == 0x0Bu) ? snap->util_all_nonhidden : snap->util_buckets[slot_size];

    alignas(8) uint8_t fake_db[0x98]{};
    if (src_vec.empty()) {
        return g_orig_pick_best_util(fake_db, country, scope, design, role_str, prereq_flag, slot, power_avail);
    }

    const bool can_skip_prereq = (t_ship_design.depth > 0u) && (t_ship_design.p_slots != nullptr) &&
                                 IsCountryValidFastDeep(country);
    if (!can_skip_prereq) {
        // Zero-copy direct pointer into pre-filtered bucket!
        *reinterpret_cast<const uint8_t* const**>(fake_db + 0x68u) = src_vec.data();
        *reinterpret_cast<int32_t*>(fake_db + 0x74u)               = static_cast<int32_t>(src_vec.size());
        return g_orig_pick_best_util(fake_db, country, scope, design, role_str, prereq_flag, slot, power_avail);
    }

    const uint8_t* stack_buf[512];
    std::vector<const uint8_t*> heap_buf;
    const uint8_t** out_ptr = stack_buf;
    size_t out_cnt = 0u;
    bool using_heap = false;
    for (const uint8_t* comp : src_vec) {
        if (IsPrereqKnownFalseInScope(comp, country, prereq_flag)) continue;
        if (!using_heap) {
            if (out_cnt < 512u) {
                stack_buf[out_cnt++] = comp;
                continue;
            }
            heap_buf.reserve(src_vec.size());
            heap_buf.assign(stack_buf, stack_buf + out_cnt);
            using_heap = true;
        }
        heap_buf.push_back(comp);
        out_cnt = heap_buf.size();
        out_ptr = heap_buf.data();
    }

    *reinterpret_cast<const uint8_t* const**>(fake_db + 0x68u) = (out_cnt > 0u) ? out_ptr : nullptr;
    *reinterpret_cast<int32_t*>(fake_db + 0x74u)               = static_cast<int32_t>(out_cnt);
    return g_orig_pick_best_util(fake_db, country, scope, design, role_str, prereq_flag, slot, power_avail);
}

// CTokenDatabase::GetOrCreateToken (0x01D72090) 64-entry TLS hash cache
struct TokCreateSlot {
    uint64_t hash   = 0ULL;
    uint32_t gen    = 0u;
    uint32_t tok_id = 0u;
    uint8_t  len    = 0u;
    char     buf[64]{};
};
struct TokCreateTls {
    static constexpr uint32_t kSlots = 64u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    TokCreateSlot slots[kSlots]{};
};
thread_local TokCreateTls t_tok_create;

uint32_t __fastcall DetourTokGetOrCreate(const uint8_t* cstr, uint8_t create_flag) {
    if (!cstr) return g_orig_tok_get_or_create(cstr, create_flag);
    // Verified 0x01D720BF: CString wraps MSVC std::string at cstr + 0x10
    const uint8_t* s   = cstr + 0x10u;
    const uint64_t len = *reinterpret_cast<const uint64_t*>(s + 0x10u);
    if (len == 0ULL || len > 64ULL) {
        return g_orig_tok_get_or_create(cstr, create_flag);
    }
    const uint64_t cap   = *reinterpret_cast<const uint64_t*>(s + 0x18u);
    const char*    bytes = (cap >= 0x10ULL)
        ? *reinterpret_cast<const char* const*>(s)
        : reinterpret_cast<const char*>(s);
    if (!bytes) return g_orig_tok_get_or_create(cstr, create_flag);
    // Verified 0x01D720D3..0x01D720F1: leading '-' or '0'..'9' takes error/numeric path
    const uint8_t c0 = static_cast<uint8_t>(bytes[0]);
    if (c0 == static_cast<uint8_t>('-') || (c0 >= static_cast<uint8_t>('0') && c0 <= static_cast<uint8_t>('9'))) {
        return g_orig_tok_get_or_create(cstr, create_flag);
    }

    uint64_t h = 0xCBF29CE484222325ULL;
    for (uint64_t i = 0ULL; i < len; ++i) {
        h ^= static_cast<uint8_t>(bytes[i]);
        h *= 0x100000001B3ULL;
    }

    const uint32_t cur_gen = g_session_reset_gen.load(std::memory_order_acquire);
    const uint32_t idx = static_cast<uint32_t>(h ^ (h >> 32u)) & TokCreateTls::kMask;
    TokCreateSlot& sl = t_tok_create.slots[idx];
    if (sl.gen == cur_gen && sl.hash == h && sl.len == static_cast<uint8_t>(len) &&
        std::memcmp(sl.buf, bytes, static_cast<size_t>(len)) == 0) {
        return sl.tok_id;
    }

    const uint32_t res = g_orig_tok_get_or_create(cstr, create_flag);
    if (res != 0u) {
        sl.hash   = h;
        sl.tok_id = res;
        sl.len    = static_cast<uint8_t>(len);
        std::memcpy(sl.buf, bytes, static_cast<size_t>(len));
        sl.gen    = cur_gen;
    }
    return res;
}

int64_t* __fastcall DetourCompEvalAiWeight(const void* comp, int64_t* out_val, const uint8_t* scope) {
    if (t_ship_design.depth == 0u || !comp || !out_val || !scope) {
        return g_orig_comp_eval_weight(comp, out_val, scope);
    }
    DesignWeightSlot* wtbl = t_ship_design.EnsureW();
    if (!wtbl) return g_orig_comp_eval_weight(comp, out_val, scope);
    // Check if scope has non-null root/from/prev overrides (only cache simple single-country scopes!)
    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    const uint32_t sid   = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
    const uint64_t sptr  = *reinterpret_cast<const uint64_t*>(scope + 0x1Cu);
    const uint32_t g     = t_ship_design.gen;

    const uint32_t h = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(comp) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
        (static_cast<uint64_t>(sid) * 0xBF58476D1CE4E5B9ULL) ^ (stype << 7u));
    auto& s0 = wtbl[h & ShipDesignTls::kMask];
    if (s0.gen == g && s0.comp == comp && s0.scope_type == stype && s0.scope_id == sid && s0.scope_ptr == sptr) {
        *out_val = s0.weight;
        return out_val;
    }
    auto& s1 = wtbl[(h + 1u) & ShipDesignTls::kMask];
    if (s1.gen == g && s1.comp == comp && s1.scope_type == stype && s1.scope_id == sid && s1.scope_ptr == sptr) {
        *out_val = s1.weight;
        return out_val;
    }

    int64_t* ret = g_orig_comp_eval_weight(comp, out_val, scope);
    auto& dst = (s0.gen != g) ? s0 : s1;
    dst.comp       = comp;
    dst.scope_type = stype;
    dst.scope_ptr  = sptr;
    dst.scope_id   = sid;
    dst.weight     = *out_val;
    dst.gen        = g;
    return ret;
}

uint8_t __fastcall DetourCompHasPrereqs(const void* comp, const void* country, uint32_t flag) {
    if (t_ship_design.depth == 0u || !comp || !country) {
        return g_orig_comp_has_prereqs(comp, country, flag);
    }
    DesignPrereqSlot* ptbl = t_ship_design.EnsureP();
    if (!ptbl) return g_orig_comp_has_prereqs(comp, country, flag);
    const uint32_t g = t_ship_design.gen;
    const uint32_t h = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(comp) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
        ((reinterpret_cast<uintptr_t>(country) >> 5u) * 0xBF58476D1CE4E5B9ULL) ^ flag);
    auto& s0 = ptbl[h & ShipDesignTls::kMask];
    if (s0.gen == g && s0.comp == comp && s0.country == country && s0.flag == flag) {
        return s0.res;
    }
    auto& s1 = ptbl[(h + 1u) & ShipDesignTls::kMask];
    if (s1.gen == g && s1.comp == comp && s1.country == country && s1.flag == flag) {
        return s1.res;
    }
    const uint8_t r = g_orig_comp_has_prereqs(comp, country, flag);
    auto& dst = (s0.gen != g) ? s0 : s1;
    dst.comp    = comp;
    dst.country = country;
    dst.flag    = flag;
    dst.res     = r;
    dst.gen     = g;
    return r;
}

uint8_t __fastcall DetourCompDesignPot(const uint8_t* comp_tmpl,
                                       const uint8_t* ship_design,
                                       const uint8_t* country) {
    if (!comp_tmpl || !ship_design) {
        return g_orig_comp_design_pot(comp_tmpl, ship_design, country);
    }
    if (comp_tmpl[0x71u] != 0u) return 0u;

    const uint8_t* ship_size = *reinterpret_cast<const uint8_t* const*>(ship_design + 0x08u);
    const uint8_t* f7f0      = *reinterpret_cast<const uint8_t* const*>(comp_tmpl + 0x7F0u);
    if (!ship_size || !f7f0) {
        return g_orig_comp_design_pot(comp_tmpl, ship_design, country);
    }

    // Exact inline fast checks (0x00721573..0x00721635): skips 0x300B stack frame & trigger checks on fast reject/accept
    const uint8_t bit14 = static_cast<uint8_t>((*reinterpret_cast<const uint32_t*>(ship_size + 0x100u) >> 14u) & 1u);
    if (f7f0[0xEEu] != bit14) return 0u;

    const int32_t n7bc = *reinterpret_cast<const int32_t*>(comp_tmpl + 0x7BCu);
    if (n7bc > 0) {
        const uint8_t  tag = ship_size[0x9F8u];
        const uint8_t* arr = *reinterpret_cast<const uint8_t* const*>(comp_tmpl + 0x7B0u);
        if (!arr) return 0u;
        bool hit = false;
        for (int32_t i = 0; i < n7bc; ++i) {
            if (arr[i] == tag) { hit = true; break; }
        }
        if (!hit) return 0u;
    }

    const int32_t n7d4 = *reinterpret_cast<const int32_t*>(comp_tmpl + 0x7D4u);
    if (n7d4 > 0) {
        const uint8_t* const* arr = *reinterpret_cast<const uint8_t* const* const*>(comp_tmpl + 0x7C8u);
        if (!arr) return 0u;
        bool hit = false;
        for (int32_t i = 0; i < n7d4; ++i) {
            if (arr[i] == ship_size) { hit = true; break; }
        }
        if (!hit) return 0u;
    }

    if (*reinterpret_cast<const int32_t*>(comp_tmpl + 0x684u) == 0) {
        return 1u;
    }

    if (t_ship_design.depth == 0u || !country) {
        return g_orig_comp_design_pot(comp_tmpl, ship_design, country);
    }
    DesignPotSlot* dptbl = t_ship_design.EnsureDP();
    if (!dptbl) return g_orig_comp_design_pot(comp_tmpl, ship_design, country);

    const uint32_t g = t_ship_design.gen;
    const uint32_t h = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(comp_tmpl) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
        ((reinterpret_cast<uintptr_t>(ship_design) >> 4u) * 0xBF58476D1CE4E5B9ULL) ^
        ((reinterpret_cast<uintptr_t>(country) >> 5u) * 0x94D049BB133111EBULL));
    auto& s0 = dptbl[h & ShipDesignTls::kMask];
    if (s0.gen == g && s0.comp == comp_tmpl && s0.ship_design == ship_design &&
        s0.ship_size == ship_size && s0.country == country) {
        return s0.res;
    }
    auto& s1 = dptbl[(h + 1u) & ShipDesignTls::kMask];
    if (s1.gen == g && s1.comp == comp_tmpl && s1.ship_design == ship_design &&
        s1.ship_size == ship_size && s1.country == country) {
        return s1.res;
    }

    const uint8_t r = g_orig_comp_design_pot(comp_tmpl, ship_design, country);
    auto& dst = (s0.gen != g) ? s0 : s1;
    dst.comp        = comp_tmpl;
    dst.ship_design = ship_design;
    dst.ship_size   = ship_size;
    dst.country     = country;
    dst.res         = r;
    dst.gen         = g;
    return r;
}

bool InstallPickBestWeaponReorderStub(uintptr_t site_addr,
                                      uintptr_t skip_tgt,
                                      uintptr_t eval_fn_addr,
                                      uintptr_t equip_fn_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;
    // Patch covers 0x00E562EA..0x00E56326 (60 bytes); verify exact leading call + cmp
    uint8_t orig[16]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0xE8u || orig[5] != 0x48u || orig[6] != 0x83u || orig[7] != 0x7Du || orig[8] != 0x20u ||
        orig[10] != 0x0Fu || orig[11] != 0x8Eu) {
        return false;
    }

    uint8_t* p = stub;
    // STEP 1 (FIRST!): Call CanEquipComponent(r12, rbx, r13, [rbp+0xC8], [rbp+0xD8], 0)
    *p++ = 0x8Bu; *p++ = 0x85u; *p++ = 0xD8u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; // mov eax, [rbp+0xD8]
    *p++ = 0x4Du; *p++ = 0x8Bu; *p++ = 0xC5u;                                           // mov r8, r13
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0x8Du; *p++ = 0xC8u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; // mov r9, [rbp+0xC8]
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xD3u;                                           // mov rdx, rbx
    *p++ = 0xC6u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x28u; *p++ = 0x00u;               // mov byte ptr [rsp+0x28], 0
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0xCCu;                                           // mov rcx, r12
    *p++ = 0x89u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x20u;                             // mov [rsp+0x20], eax
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn_eq = static_cast<uint64_t>(equip_fn_addr);
    std::memcpy(p, &fn_eq, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                                                         // call rax
    *p++ = 0x84u; *p++ = 0xC0u;                                                         // test al, al
    if (!EmitRel32Jcc(p, 0x84u, skip_tgt)) return false;                                // jz skip_tgt

    // STEP 2 (ONLY IF EQUIPABLE!): Call EvaluateAiWeight(r12, rbp+0x20, rsi) -> hits memo!
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0xC6u;                                           // mov r8, rsi
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x55u; *p++ = 0x20u;                             // lea rdx, [rbp+0x20]
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0xCCu;                                           // mov rcx, r12
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn_ev = static_cast<uint64_t>(eval_fn_addr);
    std::memcpy(p, &fn_ev, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                                                         // call rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0x7Du; *p++ = 0x20u; *p++ = 0x00u;               // cmp qword ptr [rbp+0x20], 0
    if (!EmitRel32Jcc(p, 0x8Eu, skip_tgt)) return false;                                // jle skip_tgt

    // Resume right after original CanEquipComponent check (0x00E56326 = site + 60)
    if (!EmitRel32Jmp(p, site_addr + 60u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_PickWep_Reorder", site_addr, orig, 5u, stub);
}

// Sensor / Visibility 4-in-1 Turbo
alignas(64) std::atomic<uint32_t> g_storm_lock{0u};
alignas(64) std::atomic<uint32_t> g_storm_built_epoch{0u};
std::vector<uint32_t> g_storm_sys_ids;

void __fastcall HelperPopulateForceVisibleStorms(uint8_t* country) noexcept {
    if (!g_gamestate_slot || !g_gamerules_slot || !g_fn_can_force_see || !g_fn_force_vis_insert) return;
    const uint32_t ep = g_deep_epoch.load(std::memory_order_acquire);

    constexpr size_t kInlineMax = 128u;
    uint32_t              local_buf[kInlineMax];
    std::vector<uint32_t> overflow_buf;
    const uint32_t*       snap_ptr = local_buf;
    size_t                snap_cnt = 0u;

    auto lock_storm = [&]() noexcept {
        while (g_storm_lock.exchange(1u, std::memory_order_acquire) != 0u) {
            _mm_pause();
        }
    };
    auto snapshot_locked = [&]() {
        snap_cnt = g_storm_sys_ids.size();
        if (snap_cnt == 0u) return;
        if (snap_cnt <= kInlineMax) {
            std::memcpy(local_buf, g_storm_sys_ids.data(), snap_cnt * sizeof(uint32_t));
            snap_ptr = local_buf;
        } else {
            overflow_buf = g_storm_sys_ids;
            snap_ptr     = overflow_buf.data();
        }
    };

    // Double-checked once-per-epoch evaluation of country-invariant 0x00641650 (solar_storm rule).
    // Always snapshot g_storm_sys_ids while holding g_storm_lock so concurrent rebuilds never UAF!
    if (g_storm_built_epoch.load(std::memory_order_acquire) != ep) {
        lock_storm();
        if (g_storm_built_epoch.load(std::memory_order_relaxed) != ep) {
            g_storm_sys_ids.clear();
            const uint8_t* gs = *g_gamestate_slot;
            const void* gr = *g_gamerules_slot;
            if (gs && gr) {
                const uint32_t* sids = *reinterpret_cast<const uint32_t* const*>(gs + 0x380u);
                const int32_t scnt   = *reinterpret_cast<const int32_t*>(gs + 0x38Cu);
                if (sids && scnt > 0) {
                    for (int32_t i = 0; i < scnt; ++i) {
                        const uint32_t sid = sids[i];
                        const uint8_t* sys = ResolveObjByPool(g_galactic_db_slot, g_invalid_gal_slot, sid, 0x08u);
                        if (sys && g_fn_can_force_see(gr, sys) != 0u) {
                            g_storm_sys_ids.push_back(sid);
                        }
                    }
                }
            }
            g_storm_built_epoch.store(ep, std::memory_order_release);
        }
        if (country) {
            snapshot_locked();
        }
        g_storm_lock.store(0u, std::memory_order_release);
    } else if (country) {
        lock_storm();
        snapshot_locked();
        g_storm_lock.store(0u, std::memory_order_release);
    }

    if (!country || snap_cnt == 0u) return; // 99% of ticks: ZERO work!

    uint8_t* set_ptr = country + 0x1F50u;
    for (size_t i = 0u; i < snap_cnt; ++i) {
        const uint32_t sid = snap_ptr[i];
        uint8_t out_pair[16]{};
        g_fn_force_vis_insert(set_ptr, out_pair, Fnv1a32U32(sid), &sid);
    }
}

bool InstallVisFleetsStormHoistStub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x4Cu || orig[1] != 0x8Bu || orig[2] != 0x3Du) return false;

    uint8_t* p = stub;
    // Save volatile regs + rbx for stack align; call HelperPopulateForceVisibleStorms(rsi)
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF1u; // mov rcx, rsi
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperPopulateForceVisibleStorms);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    // Reload r15 = *g_gamestate_slot (expected at done_tgt = 0x007E32BE!)
    *p++ = 0x49u; *p++ = 0xBFu; // mov r15, g_gamestate_slot
    const uint64_t gs_addr = reinterpret_cast<uint64_t>(g_gamestate_slot);
    std::memcpy(p, &gs_addr, 8u); p += 8u;
    *p++ = 0x4Du; *p++ = 0x8Bu; *p++ = 0x3Fu; // mov r15, [r15]
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_VisFleets_StormHoist", site_addr, orig, sizeof(orig), stub);
}

bool InstallCanSeeForceVisEmptyGuard(uintptr_t site_addr, uintptr_t skip_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[13] = {
        0x8Bu, 0x8Fu, 0xA8u, 0x05u, 0x00u, 0x00u,
        0x4Cu, 0x8Bu, 0x8Eu, 0x58u, 0x1Fu, 0x00u, 0x00u
    };
    uint8_t orig[13]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x83u; *p++ = 0xBEu; *p++ = 0x60u; *p++ = 0x1Fu; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
    if (!EmitRel32Jcc(p, 0x8Eu, skip_tgt)) return false;
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CanSee_ForceVisEmpty", site_addr, orig, sizeof(orig), stub);
}

uint8_t __fastcall DetourCanSeeSystem(const uint8_t* country, const uint8_t* sys, uint8_t check_vis) {
    if (!country || !sys || !g_observer_flag_ptr) {
        return g_orig_cansee_sys(country, sys, check_vis);
    }
    // Note: site scan only upgrades 0->1 (< 3), and bit21==0 clamps to 2 (< 3). So level >= 3 NEVER needs site scan!
    const uint8_t* const invalid_gal = g_invalid_gal_slot ? *g_invalid_gal_slot : nullptr;
    const uint8_t* const invalid_cty = (stellaris_sigs::g_sigs.rva_null_country_ptr && g_host_base)
        ? *reinterpret_cast<const uint8_t* const*>(g_host_base + stellaris_sigs::g_sigs.rva_null_country_ptr)
        : nullptr;

    auto is_sys_valid = [&](const uint8_t* s_ptr) noexcept -> bool {
        if (invalid_gal) return s_ptr != invalid_gal;
        const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(s_ptr);
        return (*reinterpret_cast<const FnIsValidVfn*>(svt + 8u))(s_ptr) != 0u;
    };
    auto is_cty_valid = [&](const uint8_t* c_ptr) noexcept -> bool {
        if (invalid_cty) return c_ptr != invalid_cty;
        const uint8_t* c_iface = c_ptr + 0x18u;
        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c_iface);
        return (*reinterpret_cast<const FnIsValidVfn*>(cvt + 8u))(c_iface) != 0u;
    };

    bool level_ge_3 = false;
    if (*g_observer_flag_ptr != 0u) {
        level_ge_3 = true;
    } else if (!is_cty_valid(country)) {
        level_ge_3 = true;
    } else {
        const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
        if (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) >> 22u) & 1u) != 0u) {
            level_ge_3 = true;
        } else {
            if (!is_sys_valid(sys)) return 0u;
            const uint32_t sidx = *reinterpret_cast<const uint32_t*>(sys + 0x08u) & 0xFFFFFFu;
            const int32_t cap   = *reinterpret_cast<const int32_t*>(country + 0x6Cu);
            if (static_cast<int32_t>(sidx) < cap) {
                const uint8_t* arr = *reinterpret_cast<const uint8_t* const*>(country + 0x60u);
                if (arr && arr[sidx] >= 3u) level_ge_3 = true;
            }
            if (!level_ge_3) return 0u;
            if (check_vis != 0u) {
                const uint8_t* vis_arr = *reinterpret_cast<const uint8_t* const*>(country + 0x1708u);
                return (vis_arr && (vis_arr[sidx] & 2u) != 0u) ? 1u : 0u;
            }
            return 1u;
        }
    }
    if (!level_ge_3) return 0u;
    if (!is_sys_valid(sys)) return 0u;
    if (check_vis != 0u) {
        const uint32_t sidx = *reinterpret_cast<const uint32_t*>(sys + 0x08u) & 0xFFFFFFu;
        const uint8_t* vis_arr = *reinterpret_cast<const uint8_t* const*>(country + 0x1708u);
        return (vis_arr && (vis_arr[sidx] & 2u) != 0u) ? 1u : 0u;
    }
    return 1u;
}

uint8_t __fastcall DetourGetSystemIntelLevel(const uint8_t* country, const uint8_t* sys) {
    if (!country || !sys || !g_observer_flag_ptr || !g_site_pool_slot || !g_null_site_slot || !g_invalid_gal_slot) {
        return g_orig_get_sys_intel(country, sys);
    }
    uint8_t lvl = 0u;
    bool sys_valid_checked = false;
    bool sys_is_valid = false;
    if (*g_observer_flag_ptr != 0u) {
        lvl = 4u;
    } else {
        const uint8_t* c_iface = country + 0x18u;
        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(c_iface);
        if ((*reinterpret_cast<const FnIsValidVfn*>(cvt + 8u))(c_iface) == 0u) {
            lvl = 4u;
        } else {
            const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
            if (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) >> 22u) & 1u) != 0u) {
                lvl = 4u;
            } else {
                const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(sys);
                sys_valid_checked = true;
                sys_is_valid = ((*reinterpret_cast<const FnIsValidVfn*>(svt + 8u))(sys) != 0u);
                if (sys_is_valid) {
                    const uint32_t sidx = *reinterpret_cast<const uint32_t*>(sys + 0x08u) & 0xFFFFFFu;
                    if (static_cast<int32_t>(sidx) < *reinterpret_cast<const int32_t*>(country + 0x6Cu)) {
                        const uint8_t* arr = *reinterpret_cast<const uint8_t* const*>(country + 0x60u);
                        if (arr) lvl = arr[sidx];
                    }
                }
            }
        }
    }

    const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
    if (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) >> 21u) & 1u) == 0u) {
        return (lvl < 2u) ? 2u : lvl;
    }
    if (lvl != 0u) return lvl;

    // Fast site scan: skip 2nd global manager lookup (g_GalacticObjectDB) by directly comparing 32-bit sys_id!
    const int32_t n_sites = *reinterpret_cast<const int32_t*>(country + 0x3A34u + g_country_hi_delta);
    if (n_sites <= 0) return 0u;
    const uint8_t* inv_sys = *g_invalid_gal_slot;
    if (sys == inv_sys || (sys_valid_checked && !sys_is_valid)) {
        return g_orig_get_sys_intel(country, sys); // rare invalid-system sentinel fallback
    }
    const uint32_t target_sys_id = *reinterpret_cast<const uint32_t*>(sys + 0x08u);
    const uint32_t* site_ids = *reinterpret_cast<const uint32_t* const*>(country + 0x3A28u + g_country_hi_delta);
    const uint8_t* spool = *g_site_pool_slot;
    const uint8_t* null_site = *g_null_site_slot;
    const uint32_t scap = spool ? *reinterpret_cast<const uint32_t*>(spool + 0x20u) : 0u;
    const uint8_t* sarr = spool ? *reinterpret_cast<const uint8_t* const*>(spool + 0x18u) : nullptr;
    for (int32_t i = 0; i < n_sites; ++i) {
        const uint32_t sid = site_ids[i];
        const uint32_t idx = sid & 0xFFFFFFu;
        const uint8_t* site = null_site;
        if (sarr && idx < scap) {
            const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(sarr + static_cast<size_t>(idx) * 16u + 8u);
            if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == sid) {
                site = cand;
            }
        }
        if (site && *reinterpret_cast<const uint32_t*>(site + 0x28u) == target_sys_id) {
            return 1u;
        }
    }
    return 0u;
}

bool InstallSysAccDoubleIntelPatch(uintptr_t jb_site) {
    // 0x0082025C: 0F 82 C3 01 00 00 (`jb 0x0820425`) -> 0F 82 CE 01 00 00 (`jb 0x0820430`)
    uint8_t orig[6]{};
    if (!perf_hook::SafeReadBytes(jb_site, orig, sizeof(orig))) return false;
    if (orig[0] != 0x0Fu || orig[1] != 0x82u) return false;
    int32_t old_rel = 0;
    std::memcpy(&old_rel, orig + 2u, 4u);
    const int32_t new_rel = old_rel + 11; // skip `mov rdx,r12; mov rcx,r13; call 0x7e42e0` (3+3+5 = 11 bytes)
    uint8_t patch[6]{0x0Fu, 0x82u, 0u, 0u, 0u, 0u};
    std::memcpy(patch + 2u, &new_rel, 4u);
    return eng::patch::InstallCodeBytesPatch("STELLARIS_SysAcc_NoDblIntel", jb_site, orig, patch, sizeof(patch));
}

// CEconomicCategory::TryGetTriggeredModifier (J-ZMC Bloom + SSE2)
int32_t __fastcall HelperFindEconTrigKey(const uint8_t* mod, int32_t target_id) noexcept {
    if (!mod) return -1;
    const int32_t count = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    if (count <= 0) return -1;
    const auto* keys = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
    if (!keys) return -1;
    if (count >= 96 && !stellaris_sim::JzmcMayContainKey(mod, keys, count, target_id)) {
        return -1; // 98%+ of 99.99% misses rejected in ~3 ns (zero thrash on <96-key tables)!
    }
    return stellaris_sim::FindInt32KeySimd(keys, count, target_id);
}

bool InstallEconTrigScanStub(uintptr_t site_addr, uintptr_t hit_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[8] = {0x8Bu, 0xC3u, 0x41u, 0x8Bu, 0x48u, 0x1Cu, 0x85u, 0xC9u};
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Live: r8 = CModifier*, edi = target_id, r11 = cat_idx (preserved across stub!), r13/r14/r15/rsi/rbx/rbp/rdi non-volatile!
    *p++ = 0x41u; *p++ = 0x53u; // push r11 (r11 used later at 0x0464522 if profiler enabled!)
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xC1u; // mov rcx, r8 (mod)
    *p++ = 0x89u; *p++ = 0xFAu;               // mov edx, edi (target_id)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperFindEconTrigKey);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;               // call rax -> eax = idx or -1
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x85u; *p++ = 0xC0u;               // test eax, eax
    if (!EmitRel32Jcc(p, 0x88u, miss_tgt)) return false; // js miss_tgt
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0xD0u; // movsxd rdx, eax (expected by 0x004644C5!)
    if (!EmitRel32Jmp(p, hit_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconTrig_BloomSimd", site_addr, orig, sizeof(orig), stub);
}

bool InstallEconCaller2ScanStub(uintptr_t site_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[10] = {0x48u, 0x63u, 0x47u, 0x1Cu, 0x33u, 0xC9u, 0x85u, 0xC0u, 0x7Eu, 0x1Du};
    uint8_t orig[10]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    const uintptr_t miss_tgt = site_addr + 0x27u; // `xor ecx, ecx`
    const uintptr_t hit_tgt  = site_addr + 0x6Bu; // `mov rax, [rdi+0x38]; add rcx, rcx; ...`

    uint8_t* p = stub;
    // Live: rdi = CModifier*, r11 = target_id (must preserve r11!)
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u;
    *p++ = 0x44u; *p++ = 0x89u; *p++ = 0xDAu; // mov edx, r11d
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperFindEconTrigKey);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;               // call rax -> eax = idx or -1
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x85u; *p++ = 0xC0u;               // test eax, eax
    if (!EmitRel32Jcc(p, 0x88u, miss_tgt)) return false; // js miss_tgt
    *p++ = 0x48u; *p++ = 0x63u; *p++ = 0xC8u; // movsxd rcx, eax
    if (!EmitRel32Jmp(p, hit_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_EconCaller2_Simd", site_addr, orig, sizeof(orig), stub);
}

// Out-of-Combat Ship Hangar Fast Path + Loop 4 Fusion/Prefetch + Leaf Clear
struct ShipHangarModValSlot {
    const int32_t* mod_keys_ptr = nullptr;
    const int64_t* mod_vals_ptr = nullptr;
    uint32_t       ship_id      = 0xFFFFFFFFu;
    uint32_t       mod_count    = 0u;
    uint32_t       node_gen     = 0u;
    uint32_t       cmod_mut_gen = 0u;
    int64_t        val_bf       = 0LL;
    int64_t        mult_a       = 100000LL;
    int64_t        val_b        = 0LL;
};

struct ShipWepFlatTls {
    static constexpr uint32_t kValSlots = 2048u;
    static constexpr uint32_t kValMask  = kValSlots - 1u;

    uint32_t              last_fleet_ep    = 0u;
    uint32_t              last_fleet_id    = 0xFFFFFFFFu;
    const uint8_t*        last_fleet_ptr   = nullptr;
    uint8_t               last_fleet_valid = 0u;
    uint8_t               last_in_combat   = 0u;
    uint8_t               pad[6]{};
    ShipHangarModValSlot* val_cache        = nullptr;

    ~ShipWepFlatTls() noexcept {
        delete[] val_cache;
        val_cache = nullptr;
    }

    __forceinline ShipHangarModValSlot* EnsureValCache() noexcept {
        if (!val_cache) {
            val_cache = new (std::nothrow) ShipHangarModValSlot[kValSlots]();
        }
        return val_cache;
    }
};
thread_local ShipWepFlatTls t_ship_wep_tls;

struct ShipHangarMods {
    int64_t val_bf = 0LL;
    int64_t mult_a = 100000LL;
    int64_t val_b  = 0LL;
};

struct StrikeCraftUpdateCtx {
    uint8_t*       ship;
    const uint8_t* fleet;
    uint8_t        in_combat;
    uint8_t        pad[7];
};

__forceinline int64_t ClampMod1e5Local(int64_t val, const uint8_t* db, int32_t mod_id) noexcept {
    const uint32_t fl = *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(mod_id) * 0xB0u + 0xA8u);
    if ((fl >> 5u) & 1u) {
        if (val < 0LL) return 0LL;
        if (val > 100000LL) return 100000LL;
    }
    return val;
}

__forceinline void LoadShipHangarModsFast(uint8_t* ship,
                                          uint32_t ship_id,
                                          const uint8_t* db,
                                          const uint8_t* null_sh,
                                          ShipWepFlatTls& wtls,
                                          ShipHangarMods& out) noexcept {
    out.val_bf = 0LL;
    out.mult_a = 100000LL;
    out.val_b  = 0LL;
    if (!db) return;

    const uint8_t* mod = nullptr;
    if (ship != null_sh) {
        mod = ship + 0xB88u;
    } else {
        const uint8_t* iface = ship + 0x40u;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(iface);
        using FnGetMod = const uint8_t*(__fastcall*)(const uint8_t*);
        mod = (*reinterpret_cast<const FnGetMod*>(vt + 0x90u))(iface);
    }

    const int32_t count = mod ? *reinterpret_cast<const int32_t*>(mod + 0x1Cu) : 0;
    if (count <= 0) {
        const int64_t min_clamp = *reinterpret_cast<const int64_t*>(db + g_hangar_off_min);
        out.mult_a = (min_clamp > 100000LL) ? min_clamp : 100000LL;
        return;
    }

    const auto* keys = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
    if (!keys || !vals) {
        const int64_t min_clamp = *reinterpret_cast<const int64_t*>(db + g_hangar_off_min);
        out.mult_a = (min_clamp > 100000LL) ? min_clamp : 100000LL;
        return;
    }

    // Compact L2-resident TLS hangar-mod value cache (completely bypasses 4MB global J-ZMC!)
    ShipHangarModValSlot* slot = nullptr;
    uint32_t cur_node_gen = 0u;
    uint32_t cur_cmod_gen = 0u;
    bool     can_cache    = false;
    if (ship != null_sh && stellaris_ultra::IsModNodeGenTrackingReady()) {
        // CShip::m_ModifierNode is at ship + 0xB38 (+0x08 = node_id, +0x108 = dirty)
        const int32_t node_id = *reinterpret_cast<const int32_t*>(ship + 0xB40u);
        if (node_id >= 0 && ship[0xC40u] == 0u) {
            cur_node_gen = stellaris_ultra::GetModNodeContentGen(static_cast<uint32_t>(node_id));
            cur_cmod_gen = stellaris_lategame::GetCModMutGen(mod);
            can_cache    = true;
            if (ShipHangarModValSlot* tbl = wtls.EnsureValCache()) {
                slot = &tbl[ship_id & ShipWepFlatTls::kValMask];
                if (slot->ship_id == ship_id &&
                    slot->mod_count == static_cast<uint32_t>(count) &&
                    slot->mod_keys_ptr == keys &&
                    slot->mod_vals_ptr == vals &&
                    slot->node_gen == cur_node_gen &&
                    slot->cmod_mut_gen == cur_cmod_gen) {
                    out.val_bf = slot->val_bf;
                    out.mult_a = slot->mult_a;
                    out.val_b  = slot->val_b;
                    return;
                }
            }
        }
    }

    const int32_t k_bf = static_cast<int32_t>(g_hangar_mod_id_bf);
    const int32_t k_a  = static_cast<int32_t>(g_hangar_mod_id_a);
    const int32_t k_b  = static_cast<int32_t>(g_hangar_mod_id_b);
    int32_t idx_bf = -1, idx_a = -1, idx_b = -1;

    const __m128i vbf = _mm_set1_epi32(k_bf);
    const __m128i va  = _mm_set1_epi32(k_a);
    const __m128i vb  = _mm_set1_epi32(k_b);
    int32_t k = 0;
    // 2x unrolled baseline-SSE2 scan (8 int32 keys per iteration)
    for (; k + 8 <= count; k += 8) {
        const __m128i v0   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + k));
        const __m128i v1   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + k + 4));
        const __m128i mbf0 = _mm_cmpeq_epi32(v0, vbf);
        const __m128i ma0  = _mm_cmpeq_epi32(v0, va);
        const __m128i mb0  = _mm_cmpeq_epi32(v0, vb);
        const __m128i mbf1 = _mm_cmpeq_epi32(v1, vbf);
        const __m128i ma1  = _mm_cmpeq_epi32(v1, va);
        const __m128i mb1  = _mm_cmpeq_epi32(v1, vb);
        const __m128i any  = _mm_or_si128(
            _mm_or_si128(_mm_or_si128(mbf0, ma0), mb0),
            _mm_or_si128(_mm_or_si128(mbf1, ma1), mb1));
        if (_mm_movemask_epi8(any) != 0) [[unlikely]] {
            if (idx_bf < 0) {
                int m = _mm_movemask_ps(_mm_castsi128_ps(mbf0));
                if (m) {
                    unsigned long b = 0;
                    _BitScanForward(&b, static_cast<unsigned long>(m));
                    idx_bf = k + static_cast<int32_t>(b);
                } else {
                    m = _mm_movemask_ps(_mm_castsi128_ps(mbf1));
                    if (m) {
                        unsigned long b = 0;
                        _BitScanForward(&b, static_cast<unsigned long>(m));
                        idx_bf = k + 4 + static_cast<int32_t>(b);
                    }
                }
            }
            if (idx_a < 0) {
                int m = _mm_movemask_ps(_mm_castsi128_ps(ma0));
                if (m) {
                    unsigned long b = 0;
                    _BitScanForward(&b, static_cast<unsigned long>(m));
                    idx_a = k + static_cast<int32_t>(b);
                } else {
                    m = _mm_movemask_ps(_mm_castsi128_ps(ma1));
                    if (m) {
                        unsigned long b = 0;
                        _BitScanForward(&b, static_cast<unsigned long>(m));
                        idx_a = k + 4 + static_cast<int32_t>(b);
                    }
                }
            }
            if (idx_b < 0) {
                int m = _mm_movemask_ps(_mm_castsi128_ps(mb0));
                if (m) {
                    unsigned long b = 0;
                    _BitScanForward(&b, static_cast<unsigned long>(m));
                    idx_b = k + static_cast<int32_t>(b);
                } else {
                    m = _mm_movemask_ps(_mm_castsi128_ps(mb1));
                    if (m) {
                        unsigned long b = 0;
                        _BitScanForward(&b, static_cast<unsigned long>(m));
                        idx_b = k + 4 + static_cast<int32_t>(b);
                    }
                }
            }
            if ((idx_bf | idx_a | idx_b) >= 0) break;
        }
    }
    for (; k + 4 <= count && (idx_bf | idx_a | idx_b) < 0; k += 4) {
        const __m128i v   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + k));
        const __m128i mbf = _mm_cmpeq_epi32(v, vbf);
        const __m128i ma  = _mm_cmpeq_epi32(v, va);
        const __m128i mb  = _mm_cmpeq_epi32(v, vb);
        if (_mm_movemask_epi8(_mm_or_si128(_mm_or_si128(mbf, ma), mb)) != 0) [[unlikely]] {
            if (idx_bf < 0) {
                const int m = _mm_movemask_ps(_mm_castsi128_ps(mbf));
                if (m) { unsigned long b = 0; _BitScanForward(&b, static_cast<unsigned long>(m)); idx_bf = k + static_cast<int32_t>(b); }
            }
            if (idx_a < 0) {
                const int m = _mm_movemask_ps(_mm_castsi128_ps(ma));
                if (m) { unsigned long b = 0; _BitScanForward(&b, static_cast<unsigned long>(m)); idx_a = k + static_cast<int32_t>(b); }
            }
            if (idx_b < 0) {
                const int m = _mm_movemask_ps(_mm_castsi128_ps(mb));
                if (m) { unsigned long b = 0; _BitScanForward(&b, static_cast<unsigned long>(m)); idx_b = k + static_cast<int32_t>(b); }
            }
        }
    }
    for (; k < count && (idx_bf | idx_a | idx_b) < 0; ++k) {
        const int32_t kv = keys[k];
        if (idx_bf < 0 && kv == k_bf) idx_bf = k;
        if (idx_a  < 0 && kv == k_a)  idx_a  = k;
        if (idx_b  < 0 && kv == k_b)  idx_b  = k;
    }

    if (idx_bf >= 0) {
        out.val_bf = ClampMod1e5Local(vals[static_cast<size_t>(idx_bf) * 2u], db, k_bf);
    }

    const int64_t  min_clamp = *reinterpret_cast<const int64_t*>(db + g_hangar_off_min);
    const uint32_t fl_a      = *reinterpret_cast<const uint32_t*>(db + g_hangar_off_flag_a);
    const uint32_t fl_b      = *reinterpret_cast<const uint32_t*>(db + g_hangar_off_flag_b);

    int64_t val_a = 0LL;
    if (idx_a >= 0) {
        val_a = vals[static_cast<size_t>(idx_a) * 2u];
        if ((fl_a >> 5u) & 1u) { if (val_a < 0LL) val_a = 0LL; else if (val_a > 100000LL) val_a = 100000LL; }
    }
    int64_t mult_a = val_a + 100000LL;
    if (min_clamp > mult_a) mult_a = min_clamp;
    out.mult_a = mult_a;

    if (idx_b >= 0) {
        int64_t vb_v = vals[static_cast<size_t>(idx_b) * 2u];
        if ((fl_b >> 5u) & 1u) { if (vb_v < 0LL) vb_v = 0LL; else if (vb_v > 100000LL) vb_v = 100000LL; }
        out.val_b = vb_v;
    }

    if (can_cache && slot) {
        slot->ship_id      = ship_id;
        slot->mod_count    = static_cast<uint32_t>(count);
        slot->mod_keys_ptr = keys;
        slot->mod_vals_ptr = vals;
        slot->node_gen     = cur_node_gen;
        slot->cmod_mut_gen = cur_cmod_gen;
        slot->val_bf       = out.val_bf;
        slot->mult_a       = out.mult_a;
        slot->val_b        = out.val_b;
    }
}

__forceinline void UpdateSingleHangarFast(uint8_t* comp,
                                          uint32_t ship_id,
                                          const ShipHangarMods& mods,
                                          StrikeCraftUpdateCtx& ctx) noexcept {
    const uint8_t* ship_wrap = *reinterpret_cast<const uint8_t* const*>(comp + 0x18u);
    if (!ship_wrap || *reinterpret_cast<const uint32_t*>(ship_wrap + 0x80u) != ship_id) [[unlikely]] {
        g_fn_strike_craft_upd(comp, &ctx);
        return;
    }

    const uint8_t* tmpl    = *reinterpret_cast<const uint8_t* const*>(comp + 0x08u);
    const int32_t base_cnt = *reinterpret_cast<const int32_t*>(tmpl + 0x1170u);

    // Zero-modifier fast path (~95% of carriers/starbases): zero Mul1e5Exact & zero idiv 100000!
    int64_t max_fp = 0LL;
    if (mods.mult_a == 100000LL && mods.val_b == 0LL) [[likely]] {
        max_fp = static_cast<int64_t>(base_cnt) * 100000LL;
    } else {
        const int64_t prod_cnt = stellaris_sim::Mul1e5Exact(static_cast<int64_t>(base_cnt) * 100000LL, mods.mult_a);
        const int64_t sum = prod_cnt + mods.val_b;
        int64_t q = sum / 100000LL;
        if (sum - q * 100000LL != 0LL && sum < 0LL) --q;
        max_fp = static_cast<int64_t>(static_cast<int32_t>(q)) * 100000LL;
    }

    const int64_t max_cd   = *reinterpret_cast<const int64_t*>(tmpl + 0x1180u);
    int64_t* comp_cnt      = reinterpret_cast<int64_t*>(comp + 0x20u);
    int64_t* comp_cd       = reinterpret_cast<int64_t*>(comp + 0x28u);
    const int64_t cur_cnt  = *comp_cnt;
    const int64_t cur_cd   = *comp_cd;
    const int64_t mult_bf  = mods.val_bf + 100000LL;
    const int64_t base_reg = *reinterpret_cast<const int64_t*>(tmpl + 0x1178u);

    // Hot saturation fast path: skip regen math & dirty cacheline stores when already full
    if (cur_cnt >= max_fp && cur_cd >= max_cd && base_reg >= 0LL && mult_bf >= 0LL) [[likely]] {
        if (cur_cnt != max_fp) *comp_cnt = max_fp;
        if (cur_cd  != max_cd) *comp_cd  = max_cd;
        return;
    }

    const int64_t prod = (mods.val_bf == 0LL) ? base_reg : stellaris_sim::Mul1e5Exact(base_reg, mult_bf);
    int64_t regen = 0LL;
    constexpr uint64_t kHalfDiv  = 0x53E2D6238DA3ULL;
    constexpr uint64_t kRangeDiv = 0xA7C5AC471B46ULL;
    if ((static_cast<uint64_t>(prod) + kHalfDiv) <= kRangeDiv) {
        regen = (prod * 100000LL) / 1000000LL;
    } else {
        const int64_t q1   = prod / 100000LL;
        const int64_t c1   = q1 * 100000LL;
        const int64_t rem1 = prod - c1;
        const int64_t q2   = c1 / 1000000LL;
        const int64_t rem2 = c1 - q2 * 1000000LL;
        regen = q2 * 100000LL + (rem1 * 100000LL) / 1000000LL + (rem2 * 100000LL) / 1000000LL;
    }

    const int64_t next_cnt  = cur_cnt + regen;
    const int64_t final_cnt = (next_cnt < max_fp) ? next_cnt : max_fp;
    if (final_cnt != cur_cnt) *comp_cnt = final_cnt;

    const int64_t next_cd  = cur_cd + 10000LL;
    const int64_t final_cd = (next_cd < max_cd) ? next_cd : max_cd;
    if (final_cd != cur_cd) *comp_cd = final_cd;
}

// Compact 64 KB L1/L2-resident 1-bit-per-ship zero-hangar bitset (524,288 ships)
constexpr uint32_t kZeroHangarWords    = 8192u;
constexpr uint32_t kZeroHangarMaxShips = kZeroHangarWords * 64u;
alignas(64) uint64_t            g_zero_hangar_bits[kZeroHangarWords]{};
alignas(64) std::atomic<bool>   g_zero_hangar_ready{false};

__forceinline void InvalidateZeroHangarShipId(uint32_t ship_id) noexcept {
    const uint32_t idx = ship_id & 0xFFFFFFu;
    if (idx < kZeroHangarMaxShips) {
        const uint32_t w    = idx >> 6u;
        const uint64_t mask = 1ULL << (idx & 63u);
        if ((g_zero_hangar_bits[w] & mask) != 0ULL) {
            _InterlockedAnd64(reinterpret_cast<volatile long long*>(&g_zero_hangar_bits[w]),
                              ~static_cast<long long>(mask));
        }
    }
}

void __fastcall DetourShipSetDesign(uint8_t* ship, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    if (ship) {
        InvalidateZeroHangarShipId(*reinterpret_cast<const uint32_t*>(ship + 0x18u));
    }
    g_orig_ship_set_design(ship, a2, a3, a4, a5, a6);
    if (ship) {
        InvalidateZeroHangarShipId(*reinterpret_cast<const uint32_t*>(ship + 0x18u));
    }
}

void __fastcall DetourCompSetClear(uint8_t* comp_set) {
    if (comp_set) {
        const uint32_t sid = *reinterpret_cast<const uint32_t*>(comp_set + 0x80u);
        if (sid != 0xFFFFFFFFu) {
            InvalidateZeroHangarShipId(sid);
        }
    }
    g_orig_compset_clear(comp_set);
}

using FnLoop4MidTickCheck = uint8_t(__fastcall*)(void* gamestate, uint8_t force);
using FnLoop4MidTickDo    = void(__fastcall*)();

FnLoop4MidTickCheck g_fn_loop4_midtick_check = nullptr;
FnLoop4MidTickDo    g_fn_loop4_midtick_do    = nullptr;

__declspec(noinline) void RunShipWepHangarSlow(uint8_t* ship,
                                               const uint8_t* fleet,
                                               bool in_combat,
                                               ShipWepFlatTls& wtls) noexcept {
    if (in_combat) {
        g_orig_ship_wep_hangar(ship);
        return;
    }

    const int32_t num_sets = *reinterpret_cast<const int32_t*>(ship + 0xA7Cu);
    if (num_sets <= 0) return;

    const uint32_t ship_id  = *reinterpret_cast<const uint32_t*>(ship + 0x18u);
    const uint32_t ship_idx = ship_id & 0xFFFFFFu;
    const bool     use_zh   = g_zero_hangar_ready.load(std::memory_order_relaxed) && (ship_idx < kZeroHangarMaxShips);
    if (use_zh && (g_zero_hangar_bits[ship_idx >> 6u] & (1ULL << (ship_idx & 63u))) != 0ULL) {
        return;
    }

    uint8_t* const* sets = *reinterpret_cast<uint8_t* const* const*>(ship + 0xA70u);
    if (!sets) return;

    StrikeCraftUpdateCtx ctx{ship, fleet, 0u, {}};
    const uint8_t* const db      = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    const uint8_t* const null_sh = g_null_ship_slot ? *g_null_ship_slot : nullptr;

    bool           mods_loaded = false;
    bool           any_hangar  = false;
    ShipHangarMods mods{};

    for (int32_t i = 0; i < num_sets; ++i) {
        if (i + 2 < num_sets && sets[i + 2]) {
            _mm_prefetch(reinterpret_cast<const char*>(sets[i + 2]) + 0x70, _MM_HINT_T0);
        }
        const uint8_t* set = sets[i];
        if (!set) continue;
        const int32_t nh = *reinterpret_cast<const int32_t*>(set + 0x7Cu);
        if (nh <= 0) continue;
        any_hangar = true;
        uint8_t* const* hangars = *reinterpret_cast<uint8_t* const* const*>(set + 0x70u);
        if (!hangars) continue;

        if (!db) [[unlikely]] {
            for (int32_t j = 0; j < nh; ++j) {
                if (hangars[j]) g_fn_strike_craft_upd(hangars[j], &ctx);
            }
            continue;
        }
        if (!mods_loaded) {
            mods_loaded = true;
            LoadShipHangarModsFast(ship, ship_id, db, null_sh, wtls, mods);
        }
        for (int32_t j = 0; j < nh; ++j) {
            uint8_t* comp = hangars[j];
            if (comp) {
                UpdateSingleHangarFast(comp, ship_id, mods, ctx);
            }
        }
    }

    if (!any_hangar && use_zh) {
        const uint64_t mask = 1ULL << (ship_idx & 63u);
        _InterlockedOr64(
            reinterpret_cast<volatile long long*>(&g_zero_hangar_bits[ship_idx >> 6u]),
            static_cast<long long>(mask));
    }
}

__forceinline void RunShipWepHangarWithFleet(uint8_t* ship,
                                             const uint8_t* fleet,
                                             bool in_combat,
                                             ShipWepFlatTls& wtls) noexcept {
    if (in_combat) [[unlikely]] {
        RunShipWepHangarSlow(ship, fleet, true, wtls);
        return;
    }
    // Check L1/L2 0-hangar bitset via ship+0x18 (shared cache line with ship+0x20!) BEFORE touching ship+0xA7C
    const uint32_t ship_idx = (*reinterpret_cast<const uint32_t*>(ship + 0x18u)) & 0xFFFFFFu;
    if (g_zero_hangar_ready.load(std::memory_order_relaxed) && ship_idx < kZeroHangarMaxShips &&
        (g_zero_hangar_bits[ship_idx >> 6u] & (1ULL << (ship_idx & 63u))) != 0ULL) [[likely]] {
        return;
    }
    if (*reinterpret_cast<const int32_t*>(ship + 0xA7Cu) > 0) {
        RunShipWepHangarSlow(ship, fleet, false, wtls);
    }
}

__declspec(noinline) bool ResolveShipFleetSlow(uint32_t fid,
                                               uint32_t dep_ep,
                                               ShipWepFlatTls& wtls,
                                               const uint8_t*& out_fleet,
                                               bool& out_valid,
                                               bool& out_in_combat) noexcept {
    const uint8_t* fleet = ResolveObjByPool(g_fleet_pool_slot, g_null_fleet_slot, fid, 0x30u);
    if (!fleet) return false;

    const uint8_t* f_iface = fleet + 0x18u;
    const uintptr_t f_vt   = *reinterpret_cast<const uintptr_t*>(f_iface);
    const uintptr_t f_v4   = *reinterpret_cast<const uintptr_t*>(f_vt + 0x20u);
    const bool valid = (g_icf_ret_true_va && f_v4 == g_icf_ret_true_va)
        ? true
        : (reinterpret_cast<FnIsValidVfn>(f_v4)(f_iface) != 0u);

    const uint8_t* f_810 = *reinterpret_cast<const uint8_t* const*>(fleet + 0x810u);
    const bool in_combat = (f_810 && *reinterpret_cast<const int32_t*>(f_810 + 0x32Cu) != 0 &&
                            *reinterpret_cast<const int32_t*>(fleet + 0x7B4u) != 0);

    wtls.last_fleet_ep    = dep_ep;
    wtls.last_fleet_id    = fid;
    wtls.last_fleet_ptr   = fleet;
    wtls.last_fleet_valid = valid ? 1u : 0u;
    wtls.last_in_combat   = in_combat ? 1u : 0u;
    out_fleet             = fleet;
    out_valid             = valid;
    out_in_combat         = in_combat;
    return true;
}

__forceinline const uint8_t* ValidateFleetInPool(uint32_t fid) noexcept {
    if (!g_fleet_pool_slot || !g_null_fleet_slot) return nullptr;
    const uint8_t* const pool       = *g_fleet_pool_slot;
    const uint8_t* const null_fleet = *g_null_fleet_slot;
    if (!pool) return nullptr;
    const uint32_t fidx = fid & 0x00FFFFFFu;
    const uint32_t cap  = *reinterpret_cast<const uint32_t*>(pool + 0x20u);
    if (fidx >= cap) return nullptr;
    const uint8_t* const* const fp_arr = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18u);
    if (!fp_arr) return nullptr;
    const uint8_t* const cand = fp_arr[static_cast<size_t>(fidx) * 2u + 1u];
    if (cand && cand != null_fleet && *reinterpret_cast<const uint32_t*>(cand + 0x30u) == fid) {
        return cand;
    }
    return nullptr;
}

__forceinline bool ResolveShipFleetCached(uint32_t fid,
                                          ShipWepFlatTls& wtls,
                                          const uint8_t*& out_fleet,
                                          bool& out_valid,
                                          bool& out_in_combat) noexcept {
    const uint32_t dep_ep = g_deep_epoch.load(std::memory_order_relaxed);
    const uint8_t* const cand = ValidateFleetInPool(fid);
    if (cand && wtls.last_fleet_ep == dep_ep && wtls.last_fleet_id == fid &&
        wtls.last_fleet_ptr == cand) [[likely]] {
        out_fleet     = cand;
        out_valid     = (wtls.last_fleet_valid != 0u);
        out_in_combat = (wtls.last_in_combat != 0u);
        return true;
    }
    return ResolveShipFleetSlow(fid, dep_ep, wtls, out_fleet, out_valid, out_in_combat);
}

void __fastcall DetourShipWepHangar(uint8_t* ship) {
    if (!ship || !g_fleet_pool_slot || !g_null_fleet_slot || !g_fn_strike_craft_upd) {
        g_orig_ship_wep_hangar(ship);
        return;
    }
    const uint32_t fid = *reinterpret_cast<const uint32_t*>(ship + 0xA58u);
    auto& wtls = t_ship_wep_tls;
    const uint8_t* fleet = nullptr;
    bool valid = false;
    bool in_combat = false;
    if (!ResolveShipFleetCached(fid, wtls, fleet, valid, in_combat)) {
        g_orig_ship_wep_hangar(ship);
        return;
    }
    RunShipWepHangarWithFleet(ship, fleet, in_combat, wtls);
}

// Fused 0x002EEA90 Loop 4 single-step fallback (tiny frame: 0 XMM saves, 0 /GS cookie)
void __fastcall HelperLoop4ShipStep(uint8_t* const* const* ships_arr_slot, int64_t idx, int64_t total) noexcept {
    if (!ships_arr_slot) return;
    uint8_t* const* ships = *ships_arr_slot;
    if (!ships || idx < 0 || idx >= total) return;

    if (idx + 4 < total) {
        uint8_t* ns = ships[idx + 4];
        if (ns) {
            _mm_prefetch(reinterpret_cast<const char*>(ns) + 0x20, _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(ns) + 0x510, _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(ns) + 0xA58, _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(ns) + 0xB1C, _MM_HINT_T0);
        }
    }

    uint8_t* ship = ships[idx];
    if (!ship) return;

    auto& wtls = t_ship_wep_tls;
    const uint32_t fid = *reinterpret_cast<const uint32_t*>(ship + 0xA58u);
    const uint8_t* fleet = nullptr;
    bool fleet_valid = false;
    bool in_combat = false;
    if (!ResolveShipFleetCached(fid, wtls, fleet, fleet_valid, in_combat) || !fleet_valid) {
        return;
    }

    // ship->IsAlive() at [ship + 0x20]->v[+0x70]
    const uint8_t* s_iface = ship + 0x20u;
    const uintptr_t s_vt   = *reinterpret_cast<const uintptr_t*>(s_iface);
    const uintptr_t s_v14  = *reinterpret_cast<const uintptr_t*>(s_vt + 0x70u);
    const bool alive = (g_icf_ret_true_va && s_v14 == g_icf_ret_true_va)
        ? true
        : (reinterpret_cast<FnIsValidVfn>(s_v14)(s_iface) != 0u);
    if (!alive) return;

    const uint32_t f510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
    if (((f510 >> 5u) & 1u) == 0u && ((f510 >> 8u) & 1u) == 0u) {
        RunShipWepHangarWithFleet(ship, fleet, in_combat, wtls);
    }

    const int32_t cd = *reinterpret_cast<const int32_t*>(ship + 0xB1Cu);
    if (cd > 0) {
        *reinterpret_cast<int32_t*>(ship + 0xB1Cu) = cd - 1;
    }

    const uint32_t cur_f510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
    if ((cur_f510 & 4u) != 0u) {
        *reinterpret_cast<uint32_t*>(ship + 0x510u) = cur_f510 & ~4u;
    }
}

// Full-Loop Fusion for 0x002EEA90 Loop 4 (single call per day, zero per-ship stub/TLS/XMM//GS overhead!)
void __fastcall HelperLoop4ShipAll(uint8_t* const* const* ships_arr_slot,
                                   int64_t total,
                                   void* gamestate_r13) noexcept {
    if (!ships_arr_slot || total <= 0) return;
    uint8_t* const* ships = *ships_arr_slot;
    if (!ships) return;

    auto& wtls = t_ship_wep_tls;
    const uint32_t dep_ep       = g_deep_epoch.load(std::memory_order_relaxed);
    const bool     use_zh       = g_zero_hangar_ready.load(std::memory_order_relaxed);
    const uintptr_t icf_true    = g_icf_ret_true_va;
    const uint64_t* const zh_bs = g_zero_hangar_bits;

    uint32_t       last_fid       = (wtls.last_fleet_ep == dep_ep) ? wtls.last_fleet_id : 0xFFFFFFFFu;
    const uint8_t* last_fleet     = (wtls.last_fleet_ep == dep_ep) ? wtls.last_fleet_ptr : nullptr;
    bool           last_valid     = (wtls.last_fleet_valid != 0u);
    bool           last_in_combat = (wtls.last_in_combat != 0u);

    int32_t render_countdown = 1; // Fires at idx = 0, 1000, 2000, ...
    int32_t combat_work_cnt  = 0;

    for (int64_t idx = 0; idx < total; ++idx) {
        if (idx + 4 < total) {
            const uint8_t* ns = ships[idx + 4];
            if (ns) {
                _mm_prefetch(reinterpret_cast<const char*>(ns) + 0x20, _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(ns) + 0x510, _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(ns) + 0xA58, _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(ns) + 0xB1C, _MM_HINT_T0);
            }
        }

        uint8_t* ship = ships[idx];
        if (ship) [[likely]] {
            const uint32_t fid = *reinterpret_cast<const uint32_t*>(ship + 0xA58u);
            const uint8_t* const cand = ValidateFleetInPool(fid);
            const uint8_t* fleet = cand;
            bool fleet_valid = last_valid;
            bool in_combat   = last_in_combat;
            bool resolved    = (cand != nullptr && fid == last_fid && cand == last_fleet);
            if (!resolved) [[unlikely]] {
                resolved = ResolveShipFleetSlow(fid, dep_ep, wtls, fleet, fleet_valid, in_combat);
                if (resolved) {
                    last_fid       = fid;
                    last_fleet     = fleet;
                    last_valid     = fleet_valid;
                    last_in_combat = in_combat;
                }
            }

            if (resolved && fleet_valid) [[likely]] {
                // ship->IsAlive() at [ship + 0x20]->v[+0x70]
                const uint8_t* s_iface = ship + 0x20u;
                const uintptr_t s_vt   = *reinterpret_cast<const uintptr_t*>(s_iface);
                const uintptr_t s_v14  = *reinterpret_cast<const uintptr_t*>(s_vt + 0x70u);
                const bool alive = (icf_true && s_v14 == icf_true)
                    ? true
                    : (reinterpret_cast<FnIsValidVfn>(s_v14)(s_iface) != 0u);
                if (alive) [[likely]] {
                    const uint32_t f510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
                    if (((f510 >> 5u) & 1u) == 0u && ((f510 >> 8u) & 1u) == 0u) {
                        if (in_combat) [[unlikely]] {
                            RunShipWepHangarSlow(ship, fleet, true, wtls);
                            ships = *ships_arr_slot;
                            if (!ships) return;
                            last_fid   = 0xFFFFFFFFu;
                            last_fleet = nullptr;
                            ++combat_work_cnt;
                        } else {
                            // Check 0-hangar bitset via ship+0x18 (same cache line as ship+0x20!) BEFORE ship+0xA7C
                            const uint32_t ship_idx = (*reinterpret_cast<const uint32_t*>(ship + 0x18u)) & 0xFFFFFFu;
                            if (!use_zh || ship_idx >= kZeroHangarMaxShips ||
                                (zh_bs[ship_idx >> 6u] & (1ULL << (ship_idx & 63u))) == 0ULL) [[unlikely]] {
                                if (*reinterpret_cast<const int32_t*>(ship + 0xA7Cu) > 0) {
                                    RunShipWepHangarSlow(ship, fleet, false, wtls);
                                }
                            }
                        }
                    }

                    const int32_t cd = *reinterpret_cast<const int32_t*>(ship + 0xB1Cu);
                    if (cd > 0) {
                        *reinterpret_cast<int32_t*>(ship + 0xB1Cu) = cd - 1;
                    }

                    const uint32_t cur_f510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
                    if ((cur_f510 & 4u) != 0u) {
                        *reinterpret_cast<uint32_t*>(ship + 0x510u) = cur_f510 & ~4u;
                    }
                }
            }
        }

        // Pump mid-tick render check on normal 1000-ship cadence and every 64 active combat ships
        if (--render_countdown <= 0 || combat_work_cnt >= 64) [[unlikely]] {
            if (render_countdown <= 0) render_countdown = 1000;
            combat_work_cnt = 0;
            if (g_fn_loop4_midtick_check && g_fn_loop4_midtick_check(gamestate_r13, 0u) != 0u) {
                if (g_fn_loop4_midtick_do) g_fn_loop4_midtick_do();
                ships = *ships_arr_slot;
                if (!ships) return;
                last_fid   = 0xFFFFFFFFu;
                last_fleet = nullptr;
            }
        }
    }
}

bool InstallLoop2ShipPrefetchStub(uintptr_t site_addr, uintptr_t ships_arr_va) {
    if (!site_addr || !ships_arr_va) return false;
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    // Verify exact 11B at 0x002EF420 / 0x002F00E0: `48 8B 05 <disp32> 48 8B 1C F8`
    if (orig[0] != 0x48u || orig[1] != 0x8Bu || orig[2] != 0x05u ||
        orig[7] != 0x48u || orig[8] != 0x8Bu || orig[9] != 0x1Cu || orig[10] != 0xF8u) {
        return false;
    }

    // Prefer full-loop fusion (single call for entire Loop 4 -> jump to loop exit at resume_va + 0x38)
    const uintptr_t resume_va = site_addr + 0x9Fu;
    uint8_t resume_tail[56]{};
    static constexpr uint8_t kResumePrefix[28] = {
        0xB8u, 0xD3u, 0x4Du, 0x62u, 0x10u,
        0x41u, 0xF7u, 0xE7u,
        0xC1u, 0xEAu, 0x06u,
        0x69u, 0xCAu, 0xE8u, 0x03u, 0x00u, 0x00u,
        0x44u, 0x3Bu, 0xF9u,
        0x75u, 0x13u,
        0x33u, 0xD2u,
        0x49u, 0x8Bu, 0xCDu,
        0xE8u
    };
    static constexpr uint8_t kResumeMid[5]   = { 0x84u, 0xC0u, 0x74u, 0x05u, 0xE8u };
    static constexpr uint8_t kResumeBack[11] = {
        0x41u, 0xFFu, 0xC7u,
        0x48u, 0xFFu, 0xC7u,
        0x49u, 0x3Bu, 0xFCu,
        0x0Fu, 0x8Cu
    };
    if (g_orig_ship_wep_hangar && g_fleet_pool_slot && g_null_fleet_slot && g_fn_strike_craft_upd &&
        perf_hook::SafeReadBytes(resume_va, resume_tail, sizeof(resume_tail))) {
        if (std::memcmp(resume_tail, kResumePrefix, sizeof(kResumePrefix)) == 0 &&
            std::memcmp(resume_tail + 32u, kResumeMid, sizeof(kResumeMid)) == 0 &&
            std::memcmp(resume_tail + 41u, kResumeBack, sizeof(kResumeBack)) == 0) {
            int32_t rel_chk = 0, rel_do = 0, rel_back = 0;
            std::memcpy(&rel_chk,  resume_tail + 28u, 4u);
            std::memcpy(&rel_do,   resume_tail + 37u, 4u);
            std::memcpy(&rel_back, resume_tail + 52u, 4u);
            const uintptr_t exit_va = resume_va + 56u;
            if (static_cast<uintptr_t>(static_cast<intptr_t>(exit_va) + rel_back) == site_addr) {
                g_fn_loop4_midtick_check = reinterpret_cast<FnLoop4MidTickCheck>(
                    static_cast<uintptr_t>(static_cast<intptr_t>(resume_va + 32u) + rel_chk));
                g_fn_loop4_midtick_do = reinterpret_cast<FnLoop4MidTickDo>(
                    static_cast<uintptr_t>(static_cast<intptr_t>(resume_va + 41u) + rel_do));

                bool is_near = false;
                uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 64u, &is_near));
                if (stub && is_near) {
                    uint8_t* p = stub;
                    *p++ = 0x53u;
                    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;               // mov rbx, rsp
                    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
                    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
                    *p++ = 0x48u; *p++ = 0xB9u;                             // movabs rcx, ships_arr_va
                    const uint64_t arr_va = static_cast<uint64_t>(ships_arr_va);
                    std::memcpy(p, &arr_va, 8u); p += 8u;
                    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE2u;               // mov rdx, r12 (total)
                    *p++ = 0x4Du; *p++ = 0x89u; *p++ = 0xE8u;               // mov r8, r13 (gamestate)
                    *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, HelperLoop4ShipAll
                    const uint64_t fn_va = reinterpret_cast<uint64_t>(&HelperLoop4ShipAll);
                    std::memcpy(p, &fn_va, 8u); p += 8u;
                    *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
                    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;               // mov rsp, rbx
                    *p++ = 0x5Bu;
                    if (EmitRel32Jmp(p, exit_va) &&
                        perf_hook::InstallRawNear5Jump("STELLARIS_Loop4_ShipFuseAll", site_addr, orig, sizeof(orig), stub)) {
                        return true;
                    }
                }
            }
        }

        // Per-ship Loop 4 fusion fallback (if loop tail differs)
        if (std::memcmp(resume_tail, kResumePrefix, 5u) == 0) {
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 64u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                *p++ = 0x53u;
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;               // mov rbx, rsp
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
                *p++ = 0x48u; *p++ = 0xB9u;                             // movabs rcx, ships_arr_va
                const uint64_t arr_va = static_cast<uint64_t>(ships_arr_va);
                std::memcpy(p, &arr_va, 8u); p += 8u;
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xFAu;               // mov rdx, rdi
                *p++ = 0x4Du; *p++ = 0x89u; *p++ = 0xE0u;               // mov r8, r12
                *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, HelperLoop4ShipStep
                const uint64_t fn_va = reinterpret_cast<uint64_t>(&HelperLoop4ShipStep);
                std::memcpy(p, &fn_va, 8u); p += 8u;
                *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;               // mov rsp, rbx
                *p++ = 0x5Bu;
                if (EmitRel32Jmp(p, resume_va) &&
                    perf_hook::InstallRawNear5Jump("STELLARIS_Loop4_ShipFuse", site_addr, orig, sizeof(orig), stub)) {
                    return true;
                }
            }
        }
    }

    // Fallback prefetch-only stub if hangar detour is disabled
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 160u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t arr_va = static_cast<uint64_t>(ships_arr_va);
    std::memcpy(p, &arr_va, 8u); p += 8u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x00u;                   // mov rax, [rax]
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x1Cu; *p++ = 0xF8u;     // mov rbx, [rax + rdi*8]

    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x57u; *p++ = 0x04u;     // lea rdx, [rdi + 4]
    *p++ = 0x4Cu; *p++ = 0x39u; *p++ = 0xE2u;                   // cmp rdx, r12
    uint8_t* jae_done = p;
    *p++ = 0x73u; *p++ = 0x00u;                                 // jae .done
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x0Cu; *p++ = 0xD0u;     // prefetcht0 [rax + rdx*8]
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x14u; *p++ = 0xD0u;     // mov rdx, [rax + rdx*8]
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xD2u;                   // test rdx, rdx
    uint8_t* jz_done = p;
    *p++ = 0x74u; *p++ = 0x00u;                                 // jz .done
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x4Au; *p++ = 0x20u;     // prefetcht0 [rdx + 0x20]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x8Au;
    *p++ = 0x10u; *p++ = 0x05u; *p++ = 0x00u; *p++ = 0x00u;     // prefetcht0 [rdx + 0x510]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x8Au;
    *p++ = 0x58u; *p++ = 0x0Au; *p++ = 0x00u; *p++ = 0x00u;     // prefetcht0 [rdx + 0xA58]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x8Au;
    *p++ = 0x70u; *p++ = 0x0Au; *p++ = 0x00u; *p++ = 0x00u;     // prefetcht0 [rdx + 0xA70]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x8Au;
    *p++ = 0x1Cu; *p++ = 0x0Bu; *p++ = 0x00u; *p++ = 0x00u;     // prefetcht0 [rdx + 0xB1C]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x8Au;
    *p++ = 0x88u; *p++ = 0x0Bu; *p++ = 0x00u; *p++ = 0x00u;     // prefetcht0 [rdx + 0xB88]

    jae_done[1] = static_cast<uint8_t>(p - (jae_done + 2));
    jz_done[1]  = static_cast<uint8_t>(p - (jz_done + 2));
    if (!EmitRel32Jmp(p, site_addr + 11u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_Loop2_ShipPrefetch", site_addr, orig, sizeof(orig), stub);
}

// Pure-asm W^X near stub for true LTCG pure leaf 0x001C6CE0 (ZERO register clobbers!)
// Skips stack frame setup & dirty `[rcx + 0x14] = 0` write when `[rcx + 0x14] == 0`.
bool InstallArrClearZeroLeafStub(uintptr_t fn_addr, uint8_t near_len) {
    if (!fn_addr || near_len < 5u || near_len > 16u) return false;
    uint8_t orig[16]{};
    if (!perf_hook::SafeReadBytes(fn_addr, orig, near_len)) return false;

    // Verify every instruction in [0..near_len) is position-independent (no RIP-rel, branch, or ENDBR64)
    size_t pos = 0u;
    while (pos < near_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(orig + pos, near_len - pos);
        if (ins.len == 0u || pos + ins.len > near_len ||
            ins.has_rip_rel || ins.is_branch_or_call || ins.is_endbr64) {
            return false;
        }
        pos += ins.len;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(fn_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x83u; *p++ = 0x79u; *p++ = 0x14u; *p++ = 0x00u;
    *p++ = 0x74u;
    *p++ = static_cast<uint8_t>(near_len + 5u);
    // Relocated prologue bytes of 0x001C6CE0 (zero register clobbers)
    std::memcpy(p, orig, near_len);
    p += near_len;
    if (!EmitRel32Jmp(p, fn_addr + near_len)) return false;
    *p++ = 0xC3u;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ArrClearZero_Leaf", fn_addr, orig, near_len, stub);
}

// CollectFleetAuraSources O(F*S^2) -> O(F*S) Dedup (0x00EADC96)
struct AuraDedupTls {
    static constexpr uint32_t kSlots = 2048u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    const void*     last_arr = nullptr;
    int32_t         last_cnt = 0;
    uint32_t        cur_gen  = 1u;
    uint32_t        gen[kSlots]{};
    uint32_t        keys[kSlots]{};
};
thread_local AuraDedupTls t_aura_dedup;

uint8_t __fastcall HelperAuraArray30Contains(const uint8_t* out_struct, uint32_t ship_id) noexcept {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(out_struct + 0x44u);
    if (cnt <= 0) return 0u;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(out_struct + 0x38u);
    if (!arr) return 0u;
    if (cnt <= 8) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (arr[i] == ship_id) return 1u;
        }
        return 0u;
    }
    if (cnt >= 1024) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (arr[i] == ship_id) return 1u;
        }
        return 0u;
    }
    auto& tls = t_aura_dedup;
    int32_t start = 0;
    if (arr != tls.last_arr || cnt < tls.last_cnt) {
        if (++tls.cur_gen == 0u) {
            std::memset(tls.gen, 0, sizeof(tls.gen));
            tls.cur_gen = 1u;
        }
        tls.last_arr = arr;
        tls.last_cnt = 0;
    } else {
        start = tls.last_cnt;
    }
    const uint32_t g = tls.cur_gen;
    for (int32_t i = start; i < cnt; ++i) {
        const uint32_t k = arr[i];
        uint32_t sl = (k * 0x9E3779B1u) & AuraDedupTls::kMask;
        while (tls.gen[sl] == g && tls.keys[sl] != k) {
            sl = (sl + 1u) & AuraDedupTls::kMask;
        }
        tls.gen[sl]  = g;
        tls.keys[sl] = k;
    }
    tls.last_cnt = cnt;

    uint32_t sl = (ship_id * 0x9E3779B1u) & AuraDedupTls::kMask;
    while (tls.gen[sl] == g) {
        if (tls.keys[sl] == ship_id) return 1u;
        sl = (sl + 1u) & AuraDedupTls::kMask;
    }
    return 0u;
}

bool InstallAuraDedupStub(uintptr_t site_addr, uintptr_t dup_tgt, uintptr_t new_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[10] = {0x33u, 0xC0u, 0x41u, 0x8Bu, 0x55u, 0x44u, 0x85u, 0xD2u, 0x7Eu, 0x1Du};
    uint8_t orig[10]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Live non-volatiles: r13 = out_struct, ebx = ship_id, r12 = ship, r14 = i, rbp
    *p++ = 0x56u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE6u; // mov rsi, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE9u; // mov rcx, r13
    *p++ = 0x89u; *p++ = 0xDAu;               // mov edx, ebx
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperAuraArray30Contains);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;               // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF4u; // mov rsp, rsi
    *p++ = 0x5Eu;
    *p++ = 0x84u; *p++ = 0xC0u;               // test al, al
    if (!EmitRel32Jcc(p, 0x85u, dup_tgt)) return false; // jnz dup_tgt
    if (!EmitRel32Jmp(p, new_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_AuraSources_DedupO1", site_addr, orig, sizeof(orig), stub);
}

// CModifier::CopyScaled (0x002D72A0) — Dynamic L1 field_9C Bitset + Bulk Memcpy
struct Mod9cBitsetSnap {
    const uint8_t* db   = nullptr;
    int32_t        cnt  = 0;
    uint64_t*      bits = nullptr;
};

alignas(64) std::atomic<uint32_t>               g_mod9c_lock{0u};
alignas(64) std::atomic<const Mod9cBitsetSnap*> g_mod9c_snap{nullptr};
std::vector<std::unique_ptr<uint64_t[]>>        g_mod9c_retired_bufs;
std::vector<std::unique_ptr<Mod9cBitsetSnap>>   g_mod9c_retired_snaps;

const Mod9cBitsetSnap* EnsureModField9CBitset(const uint8_t* db, int32_t db_cnt) noexcept {
    const Mod9cBitsetSnap* cur = g_mod9c_snap.load(std::memory_order_acquire);
    if (cur && cur->db == db && cur->cnt == db_cnt) return cur;

    while (g_mod9c_lock.exchange(1u, std::memory_order_acquire) != 0u) _mm_pause();
    cur = g_mod9c_snap.load(std::memory_order_relaxed);
    if (!cur || cur->db != db || cur->cnt != db_cnt) {
        const size_t words = (static_cast<size_t>(db_cnt) + 63u) >> 6u;
        auto buf  = std::make_unique<uint64_t[]>(words);
        auto snap = std::make_unique<Mod9cBitsetSnap>();
        for (int32_t i = 0; i < db_cnt; ++i) {
            if (*reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(i) * 0xB0u + 0x9Cu) != 0u) {
                buf[static_cast<uint32_t>(i) >> 6u] |= (1ULL << (static_cast<uint32_t>(i) & 63u));
            }
        }
        snap->db   = db;
        snap->cnt  = db_cnt;
        snap->bits = buf.get();
        const Mod9cBitsetSnap* pub = snap.get();
        g_mod9c_retired_bufs.push_back(std::move(buf));
        g_mod9c_retired_snaps.push_back(std::move(snap));
        g_mod9c_snap.store(pub, std::memory_order_release);
        cur = pub;
    }
    g_mod9c_lock.store(0u, std::memory_order_release);
    return cur;
}

void __fastcall DetourCModCopyScaled(uint8_t* dst, const uint8_t* src, int64_t scale) {
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    const int32_t db_cnt = g_mod_def_cnt_slot ? *g_mod_def_cnt_slot : 0;
    if (!dst || !src || !db || db_cnt <= 0 || !g_fn_cmod_res_keys || !g_fn_cmod_res_vals) {
        g_orig_cmod_copy_scaled(dst, src, scale);
        if (dst) stellaris_lategame::BumpCModMutGen(dst);
        return;
    }

    dst[0xB0u] = src[0xB0u];
    *reinterpret_cast<int32_t*>(dst + 0xA8u) = *reinterpret_cast<const int32_t*>(src + 0xA8u);
    void* src_a0 = *reinterpret_cast<void* const*>(src + 0xA0u);
    void* dst_a0 = *reinterpret_cast<void* const*>(dst + 0xA0u);
    if (src_a0 != dst_a0) {
        using FnAddRef = void*(__fastcall*)(void*);
        using FnRel    = void(__fastcall*)(void*);
        void* cloned = (*reinterpret_cast<const FnAddRef*>(*reinterpret_cast<const uintptr_t*>(src_a0) + 8u))(src_a0);
        (*reinterpret_cast<const FnRel*>(*reinterpret_cast<const uintptr_t*>(dst_a0)))(dst_a0);
        *reinterpret_cast<void**>(dst + 0xA0u) = cloned;
    }
    *reinterpret_cast<uint32_t*>(dst + 0xACu) = *reinterpret_cast<const uint32_t*>(src + 0xACu);

    const int32_t src_keys_cnt = *reinterpret_cast<const int32_t*>(src + 0x1Cu);
    const int32_t src_vals_cnt = *reinterpret_cast<const int32_t*>(src + 0x44u);
    const int32_t res_cnt      = (src_keys_cnt > src_vals_cnt) ? src_keys_cnt : src_vals_cnt;
    *reinterpret_cast<int32_t*>(dst + 0x1Cu) = 0;
    g_fn_cmod_res_keys(dst + 0x08u, res_cnt);
    *reinterpret_cast<int32_t*>(dst + 0x44u) = 0;
    g_fn_cmod_res_vals(dst + 0x30u, res_cnt);

    if (src_vals_cnt <= 0) {
        stellaris_sim::JzmcInvalidateOwner(dst);
        stellaris_lategame::BumpCModMutGen(dst);
        return;
    }

    // Safety guard: ensure reserved capacities actually cover src_vals_cnt
    if (*reinterpret_cast<const int32_t*>(dst + 0x18u) < src_vals_cnt ||
        *reinterpret_cast<const int32_t*>(dst + 0x40u) < src_vals_cnt) {
        g_orig_cmod_copy_scaled(dst, src, scale);
        stellaris_lategame::BumpCModMutGen(dst);
        return;
    }

    const Mod9cBitsetSnap* snap = EnsureModField9CBitset(db, db_cnt);
    const uint64_t* bits        = snap ? snap->bits : nullptr;
    const uint32_t  udb_cnt     = static_cast<uint32_t>(db_cnt);
    if (!bits) {
        g_orig_cmod_copy_scaled(dst, src, scale);
        stellaris_lategame::BumpCModMutGen(dst);
        return;
    }

    const int32_t* src_keys    = *reinterpret_cast<const int32_t* const*>(src + 0x10u);
    const uint8_t* src_entries = *reinterpret_cast<const uint8_t* const*>(src + 0x38u);
    int32_t* dst_keys          = *reinterpret_cast<int32_t**>(dst + 0x10u);
    uint8_t* dst_entries       = *reinterpret_cast<uint8_t**>(dst + 0x38u);

    auto key_passes = [&](uint32_t id) noexcept -> bool {
        return (id < udb_cnt)
            ? (((bits[id >> 6u] >> (id & 63u)) & 1ULL) != 0ULL)
            : (*reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(id) * 0xB0u + 0x9Cu) != 0u);
    };

    int32_t out_n = 0;
    if (scale == 100000LL) {
        // Bulk memcpy fast-path when ALL entries pass field_9C and src_keys aligns with src_entries
        bool all_pass = (src_keys != nullptr && src_keys_cnt == src_vals_cnt);
        if (all_pass) {
            int32_t i = 0;
            for (; i + 4 <= src_vals_cnt; i += 4) {
                const uint32_t id0 = *reinterpret_cast<const uint32_t*>(src_entries + static_cast<size_t>(i + 0) * 16u + 8u);
                const uint32_t id1 = *reinterpret_cast<const uint32_t*>(src_entries + static_cast<size_t>(i + 1) * 16u + 8u);
                const uint32_t id2 = *reinterpret_cast<const uint32_t*>(src_entries + static_cast<size_t>(i + 2) * 16u + 8u);
                const uint32_t id3 = *reinterpret_cast<const uint32_t*>(src_entries + static_cast<size_t>(i + 3) * 16u + 8u);
                if (id0 != static_cast<uint32_t>(src_keys[i + 0]) ||
                    id1 != static_cast<uint32_t>(src_keys[i + 1]) ||
                    id2 != static_cast<uint32_t>(src_keys[i + 2]) ||
                    id3 != static_cast<uint32_t>(src_keys[i + 3]) ||
                    !key_passes(id0) || !key_passes(id1) || !key_passes(id2) || !key_passes(id3)) {
                    all_pass = false;
                    break;
                }
            }
            for (; all_pass && i < src_vals_cnt; ++i) {
                const uint32_t id = *reinterpret_cast<const uint32_t*>(src_entries + static_cast<size_t>(i) * 16u + 8u);
                if (id != static_cast<uint32_t>(src_keys[i]) || !key_passes(id)) {
                    all_pass = false;
                }
            }
        }
        if (all_pass) {
            std::memcpy(dst_keys, src_keys, static_cast<size_t>(src_vals_cnt) * sizeof(int32_t));
            std::memcpy(dst_entries, src_entries, static_cast<size_t>(src_vals_cnt) * 16u);
            out_n = src_vals_cnt;
        } else {
            for (int32_t i = 0; i < src_vals_cnt; ++i) {
                const uint8_t* se = src_entries + static_cast<size_t>(i) * 16u;
                const uint32_t id = *reinterpret_cast<const uint32_t*>(se + 8u);
                if (key_passes(id)) {
                    dst_keys[out_n] = static_cast<int32_t>(id);
                    std::memcpy(dst_entries + static_cast<size_t>(out_n) * 16u, se, 16u);
                    ++out_n;
                }
            }
        }
    } else {
        for (int32_t i = 0; i < src_vals_cnt; ++i) {
            const uint8_t* se = src_entries + static_cast<size_t>(i) * 16u;
            const uint32_t id = *reinterpret_cast<const uint32_t*>(se + 8u);
            if (key_passes(id)) {
                const int64_t sv = *reinterpret_cast<const int64_t*>(se);
                const int64_t scaled_v = stellaris_sim::Mul1e5Exact(sv, scale);
                dst_keys[out_n] = static_cast<int32_t>(id);
                uint8_t* de = dst_entries + static_cast<size_t>(out_n) * 16u;
                *reinterpret_cast<int64_t*>(de) = scaled_v;
                *reinterpret_cast<uint64_t*>(de + 8u) = *reinterpret_cast<const uint64_t*>(se + 8u);
                ++out_n;
            }
        }
    }
    *reinterpret_cast<int32_t*>(dst + 0x1Cu) = out_n;
    *reinterpret_cast<int32_t*>(dst + 0x44u) = out_n;
    stellaris_sim::JzmcInvalidateOwner(dst);
    stellaris_lategame::BumpCModMutGen(dst);
}

// CCountry::GetOpinionOf (0x007D4400) — Worker-Phase TLS L1 + 256-Shard Seqlock L2
struct OpinionSlot {
    const void* a   = nullptr;
    const void* b   = nullptr;
    uint32_t    ep  = 0u;
    int32_t     val = 0;
};

struct OpinionTls {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    OpinionSlot slots[kSlots]{};
};
thread_local OpinionTls t_opinion_tls;
thread_local uint32_t   t_parfor_mt_depth = 0u;
thread_local uint32_t   t_opinion_main_ro_depth = 0u;
thread_local uint32_t   t_focus_mutated_cnt = 0u;

struct OpinionL2Entry {
    std::atomic<uint32_t> seq{0u};
    uint32_t              ep{0u};
    const void*           a{nullptr};
    const void*           b{nullptr};
    int32_t               val{0};
    uint32_t              pad{0u};
};

struct alignas(64) OpinionL2Shard {
    static constexpr uint32_t kSlots = 64u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    std::atomic<uint32_t> wr_lock{0u};
    OpinionL2Entry        entries[kSlots]{};
};

constexpr uint32_t kOpinionL2Shards = 256u;
OpinionL2Shard g_opinion_l2[kOpinionL2Shards]{};

__forceinline bool OpinionL2Lookup(uint32_t h, const void* a, const void* b, uint32_t ep, int32_t& out_val) noexcept {
    const auto& shard = g_opinion_l2[(h >> 6u) & (kOpinionL2Shards - 1u)];
    const uint32_t idx = h & OpinionL2Shard::kMask;
    for (uint32_t probe = 0u; probe < 2u; ++probe) {
        const auto& e = shard.entries[(idx + probe) & OpinionL2Shard::kMask];
        const uint32_t s1 = e.seq.load(std::memory_order_acquire);
        if ((s1 & 1u) != 0u) continue;
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t e_ep = e.ep;
        const void*    e_a  = e.a;
        const void*    e_b  = e.b;
        const int32_t  e_v  = e.val;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) == s1 && e_ep == ep && e_a == a && e_b == b) {
            out_val = e_v;
            return true;
        }
    }
    return false;
}

__forceinline void OpinionL2Store(uint32_t h, const void* a, const void* b, uint32_t ep, int32_t val) noexcept {
    auto& shard = g_opinion_l2[(h >> 6u) & (kOpinionL2Shards - 1u)];
    if (shard.wr_lock.exchange(1u, std::memory_order_acquire) != 0u) return; // non-blocking: skip on contention
    const uint32_t idx = h & OpinionL2Shard::kMask;
    auto& e0 = shard.entries[idx];
    auto& e1 = shard.entries[(idx + 1u) & OpinionL2Shard::kMask];
    auto& dst = (e0.ep != ep || (e0.a == a && e0.b == b)) ? e0 : e1;
    const uint32_t s = dst.seq.load(std::memory_order_relaxed);
    dst.seq.store(s + 1u, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_acq_rel);
    dst.ep  = ep;
    dst.a   = a;
    dst.b   = b;
    dst.val = val;
    dst.seq.store(s + 2u, std::memory_order_release);
    shard.wr_lock.store(0u, std::memory_order_release);
}

struct OpinionMainRoGuard {
    OpinionMainRoGuard() noexcept {
        g_opinion_epoch.fetch_add(1u, std::memory_order_release);
        ++t_opinion_main_ro_depth;
    }
    ~OpinionMainRoGuard() noexcept {
        --t_opinion_main_ro_depth;
        g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    }
};

void __fastcall DetourFocusDailyUpd(void* focus_mgr) {
    // Only invalidate the global opinion cache if FinishCard/RefreshCards actually fired!
    const uint32_t mut_before = t_focus_mutated_cnt;
    ++t_opinion_main_ro_depth;
    g_orig_focus_daily_upd(focus_mgr);
    --t_opinion_main_ro_depth;
    if (t_focus_mutated_cnt != mut_before) {
        g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    }
}

uint64_t __fastcall DetourAiStratWar(void* a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    OpinionMainRoGuard guard;
    return g_orig_ai_strat_war(a1, a2, a3, a4);
}

uint64_t __fastcall DetourFocusFinishCard(void* a1, void* a2, uint64_t a3, uint64_t a4) {
    ++t_focus_mutated_cnt;
    g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    const uint64_t r = g_orig_focus_finish_card(a1, a2, a3, a4);
    g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    return r;
}

uint64_t __fastcall DetourFocusRefreshCards(void* a1, void* a2, uint64_t a3, uint64_t a4) {
    ++t_focus_mutated_cnt;
    g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    const uint64_t r = g_orig_focus_refresh_cards(a1, a2, a3, a4);
    g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    return r;
}

int32_t __fastcall DetourGetOpinionOf(const void* a, const void* b, void* tooltip_or_null) {
    // Strictly read-only worker threads, ParallelFor MT batch, OR main-thread scoped read-only windows
    if (tooltip_or_null != nullptr || !a || !b ||
        (GetCurrentThreadId() == g_main_tid && t_parfor_mt_depth == 0u && t_opinion_main_ro_depth == 0u)) {
        return g_orig_get_opinion_of(a, b, tooltip_or_null);
    }
    const uint32_t ep = g_opinion_epoch.load(std::memory_order_acquire);
    const uint32_t h  = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(a) >> 5u) * 0x9E3779B97F4A7C15ULL) ^
        ((reinterpret_cast<uintptr_t>(b) >> 5u) * 0xBF58476D1CE4E5B9ULL));
    auto& s0 = t_opinion_tls.slots[h & OpinionTls::kMask];
    if (s0.ep == ep && s0.a == a && s0.b == b) return s0.val;
    auto& s1 = t_opinion_tls.slots[(h + 1u) & OpinionTls::kMask];
    if (s1.ep == ep && s1.a == a && s1.b == b) return s1.val;

    int32_t res = 0;
    if (!OpinionL2Lookup(h, a, b, ep, res)) {
        res = g_orig_get_opinion_of(a, b, nullptr);
        OpinionL2Store(h, a, b, ep, res);
    }
    auto& dst = (s0.ep != ep) ? s0 : s1;
    dst.a   = a;
    dst.b   = b;
    dst.val = res;
    dst.ep  = ep;
    return res;
}

// CCountry::UpdateCasusBelli (0x0076F440 + 0x0076F542)
struct CbPairKey {
    const void* cb;
    const void* target;
};

struct CbDedupTls {
    static constexpr uint32_t kSlots = 2048u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    const void* last_arr    = nullptr;
    int32_t     last_cnt    = 0;
    uint32_t    cur_gen     = 1u;
    uint64_t    loop2_gen   = 0ULL;
    uint64_t    built_loop2 = 0ULL;
    uint32_t    gen[kSlots]{};
    CbPairKey   keys[kSlots]{};
};
thread_local CbDedupTls t_cb_dedup;

uint8_t __fastcall HelperCbLoop2Enter(const uint8_t* country_a) noexcept {
    // Bump per-call dedup generation on every UpdateCasusBelli Loop-2 entry (prevents allocator ABA reuse).
    ++t_cb_dedup.loop2_gen;
    if (!country_a) return 0u;
    const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(country_a + 0x2EE8u + g_country_hi_delta);
    if (!ctype) return 0u;
    return ((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) & 0x08000000u) != 0u) ? 1u : 0u;
}

uint8_t __fastcall HelperExistingCbContains(const CbPairKey* arr, int32_t cnt, const void* cb, const void* target) noexcept {
    if (!arr || cnt <= 0) return 0u;
    if (cnt <= 8 || cnt >= 1024) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (arr[i].cb == cb && arr[i].target == target) return 1u;
        }
        return 0u;
    }
    auto& tls = t_cb_dedup;
    if (tls.built_loop2 != tls.loop2_gen || tls.loop2_gen == 0ULL || arr != tls.last_arr || cnt != tls.last_cnt) {
        if (++tls.cur_gen == 0u) {
            std::memset(tls.gen, 0, sizeof(tls.gen));
            tls.cur_gen = 1u;
        }
        const uint32_t g = tls.cur_gen;
        for (int32_t i = 0; i < cnt; ++i) {
            const auto& k = arr[i];
            uint32_t sl = static_cast<uint32_t>(
                ((reinterpret_cast<uintptr_t>(k.cb) >> 4u) * 0x9E3779B1u) ^
                ((reinterpret_cast<uintptr_t>(k.target) >> 5u) * 0x85EBCA77u)) & CbDedupTls::kMask;
            while (tls.gen[sl] == g && !(tls.keys[sl].cb == k.cb && tls.keys[sl].target == k.target)) {
                sl = (sl + 1u) & CbDedupTls::kMask;
            }
            tls.gen[sl]  = g;
            tls.keys[sl] = k;
        }
        tls.last_arr    = arr;
        tls.last_cnt    = cnt;
        tls.built_loop2 = tls.loop2_gen;
    }

    const uint32_t g = tls.cur_gen;
    uint32_t sl = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(cb) >> 4u) * 0x9E3779B1u) ^
        ((reinterpret_cast<uintptr_t>(target) >> 5u) * 0x85EBCA77u)) & CbDedupTls::kMask;
    while (tls.gen[sl] == g) {
        if (tls.keys[sl].cb == cb && tls.keys[sl].target == target) return 1u;
        sl = (sl + 1u) & CbDedupTls::kMask;
    }
    return 0u;
}

bool InstallCbLoopHoistStub(uintptr_t site_addr, uintptr_t exit_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[8] = {0x48u, 0x8Bu, 0x42u, 0x58u, 0x48u, 0x8Bu, 0x3Cu, 0x01u};
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // On r13d == 0 (first CB of each UpdateCasusBelli call), bump dedup gen & check war capability once.
    *p++ = 0x45u; *p++ = 0x85u; *p++ = 0xEDu; // test r13d, r13d
    *p++ = 0x75u; uint8_t* jnz_rel = p++;     // jnz .fast_orig
    *p++ = 0x51u;                             // push rcx
    *p++ = 0x52u;                             // push rdx
    *p++ = 0x41u; *p++ = 0x50u;               // push r8
    *p++ = 0x41u; *p++ = 0x51u;               // push r9
    *p++ = 0x41u; *p++ = 0x52u;               // push r10
    *p++ = 0x41u; *p++ = 0x53u;               // push r11
    *p++ = 0x56u;                             // push rsi
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE6u; // mov rsi, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE1u; // mov rcx, r12
    *p++ = 0x48u; *p++ = 0xB8u;               // mov rax, &HelperCbLoop2Enter
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperCbLoop2Enter);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;               // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF4u; // mov rsp, rsi
    *p++ = 0x5Eu;                             // pop rsi
    *p++ = 0x41u; *p++ = 0x5Bu;               // pop r11
    *p++ = 0x41u; *p++ = 0x5Au;               // pop r10
    *p++ = 0x41u; *p++ = 0x59u;               // pop r9
    *p++ = 0x41u; *p++ = 0x58u;               // pop r8
    *p++ = 0x5Au;                             // pop rdx
    *p++ = 0x59u;                             // pop rcx
    *p++ = 0x84u; *p++ = 0xC0u;               // test al, al
    if (!EmitRel32Jcc(p, 0x84u, exit_tgt)) return false; // jz exit_tgt
    *jnz_rel = static_cast<uint8_t>(p - (jnz_rel + 1));
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CasusBelli_Hoist", site_addr, orig, sizeof(orig), stub);
}

bool InstallCbDedupStub(uintptr_t site_addr, uintptr_t dup_tgt, uintptr_t new_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x33u, 0xC9u, 0x8Bu, 0x55u, 0x24u, 0x85u, 0xD2u, 0x7Eu, 0x21u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Live: [rbp+0x18] = arr, [rbp+0x24] = cnt, rdi = cb, rbx = target
    *p++ = 0x50u;
    *p++ = 0x56u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE6u; // mov rsi, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x4Du; *p++ = 0x18u; // mov rcx, [rbp+0x18]
    *p++ = 0x8Bu; *p++ = 0x55u; *p++ = 0x24u;               // mov edx, [rbp+0x24]
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xF8u;
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xD9u;               // mov r9, rbx
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperExistingCbContains);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF4u;               // mov rsp, rsi
    *p++ = 0x5Eu;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x08u; // add rsp, 8
    *p++ = 0x84u; *p++ = 0xC0u;                             // test al, al
    if (!EmitRel32Jcc(p, 0x85u, dup_tgt)) return false;     // jnz dup_tgt
    if (!EmitRel32Jmp(p, new_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CasusBelli_DedupO1", site_addr, orig, sizeof(orig), stub);
}

// MurmurHash3_x86_32 One-Shot (0x01CFDAB0) + Twin 16B Dirty-Hash Sites
uint32_t __fastcall DetourMmh3OneShot(uint32_t seed, const void* data, int32_t len) {
    return MurmurHash3OneShotFast(seed, data, len);
}

struct DirtyHashCacheSlot {
    const void* fleet_ptr    = nullptr;
    const void* entries_ptr  = nullptr;
    uint64_t    first_q0     = 0ULL;
    uint64_t    first_q1     = 0ULL;
    uint64_t    last_q0      = 0ULL;
    uint64_t    last_q1      = 0ULL;
    int32_t     node_id      = -1;
    int32_t     cnt          = -1;
    uint32_t    node_gen     = 0u;
    uint32_t    cmod_mut_gen = 0u;
    uint32_t    hash         = 0u;
    uint32_t    pad          = 0u;
};

struct DirtyHashTls {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    DirtyHashCacheSlot* slots = nullptr;

    ~DirtyHashTls() noexcept {
        delete[] slots;
        slots = nullptr;
    }

    __forceinline DirtyHashCacheSlot* Ensure() noexcept {
        if (!slots) slots = new (std::nothrow) DirtyHashCacheSlot[kSlots]();
        return slots;
    }
};
thread_local DirtyHashTls t_dirty_hash_tls;

void __fastcall HelperDirtyHash16B(uint8_t* obj) noexcept {
    const int32_t  cnt     = *reinterpret_cast<const int32_t*>(obj + 0x113Cu);
    const int32_t  old_cnt = *reinterpret_cast<const int32_t*>(obj + 0x29Cu);
    *reinterpret_cast<int32_t*>(obj + 0x29Cu) = cnt;
    const void*    ptr     = *reinterpret_cast<const void* const*>(obj + 0x1130u);
    const uint32_t old_h   = *reinterpret_cast<const uint32_t*>(obj + 0x298u);

    if (cnt <= 0 || !ptr) {
        *reinterpret_cast<uint32_t*>(obj + 0x298u) = 0u;
        if (old_cnt != cnt || old_h != 0u) {
            *reinterpret_cast<uint32_t*>(obj + 0x2A0u) |= 2u;
        }
        return;
    }

    // CFleet::m_ModifierNode is at obj + 0x10A8 (+0x08 = node_id at 0x10B0, +0x50 = CModifier at 0x10F8, +0x108 = dirty at 0x11B0)
    DirtyHashCacheSlot* slot = nullptr;
    uint32_t cur_node_gen = 0u;
    uint32_t cur_cmod_gen = 0u;
    int32_t  node_id      = -1;
    uint64_t fq0 = 0ULL, fq1 = 0ULL, lq0 = 0ULL, lq1 = 0ULL;
    bool     can_cache = false;

    if (stellaris_ultra::IsModNodeGenTrackingReady()) {
        node_id = *reinterpret_cast<const int32_t*>(obj + 0x10B0u);
        if (node_id >= 0 && obj[0x11B0u] == 0u) {
            cur_node_gen = stellaris_ultra::GetModNodeContentGen(static_cast<uint32_t>(node_id));
            cur_cmod_gen = stellaris_lategame::GetCModMutGen(obj + 0x10F8u);
            const auto* q = reinterpret_cast<const uint64_t*>(ptr);
            fq0 = q[0];
            fq1 = q[1];
            const size_t last_off = static_cast<size_t>(cnt - 1) * 2u;
            lq0 = q[last_off];
            lq1 = q[last_off + 1u];
            can_cache = true;

            if (DirtyHashCacheSlot* tbl = t_dirty_hash_tls.Ensure()) {
                const uint32_t fleet_id = *reinterpret_cast<const uint32_t*>(obj + 0x30u);
                slot = &tbl[fleet_id & DirtyHashTls::kMask];
                if (old_cnt == cnt &&
                    slot->fleet_ptr == obj &&
                    slot->entries_ptr == ptr &&
                    slot->node_id == node_id &&
                    slot->cnt == cnt &&
                    slot->node_gen == cur_node_gen &&
                    slot->cmod_mut_gen == cur_cmod_gen &&
                    slot->hash == old_h &&
                    slot->first_q0 == fq0 && slot->first_q1 == fq1 &&
                    slot->last_q0 == lq0 && slot->last_q1 == lq1) {
                    return; // Confirmed unmodified fleet modifier node -> skip MurmurHash3!
                }
            }
        }
    }

    const uint32_t new_h = MurmurHash3OneShotFast(0u, ptr, cnt * 16);
    *reinterpret_cast<uint32_t*>(obj + 0x298u) = new_h;
    if (old_cnt != cnt || old_h != new_h) {
        *reinterpret_cast<uint32_t*>(obj + 0x2A0u) |= 2u;
    }

    if (can_cache && slot) {
        slot->fleet_ptr    = obj;
        slot->entries_ptr  = ptr;
        slot->first_q0     = fq0;
        slot->first_q1     = fq1;
        slot->last_q0      = lq0;
        slot->last_q1      = lq1;
        slot->node_id      = node_id;
        slot->cnt          = cnt;
        slot->node_gen     = cur_node_gen;
        slot->cmod_mut_gen = cur_cmod_gen;
        slot->hash         = new_h;
    }
}

bool InstallDirtyHash16BStub(const char* name, uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 80u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[8] = {0x8Bu, 0x8Fu, 0x3Cu, 0x11u, 0x00u, 0x00u, 0x8Bu, 0xF1u};
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Note: original path leaves ebp = old_hash or 0, esi = len; at done_tgt (`mov rcx, rdi; call 0xd8ce80`) only rdi & non-volatiles matter.
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u;
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperDirtyHash16B);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    if (!EmitRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump(name, site_addr, orig, sizeof(orig), stub);
}

// CFixedPoint::SinTaylor (0x01D03EC0) — 12-Cycle Branchless Magic Math
int64_t* __fastcall DetourSinTaylor(int64_t* out_val, const int64_t* in_val) {
    if (!out_val || !in_val) return g_orig_sin_taylor(out_val, in_val);
    const int64_t x = *in_val;
    if (static_cast<uint64_t>(x) <= 160000ULL) {
        *out_val = SinTaylorFastExact(x);
        return out_val;
    }
    return g_orig_sin_taylor(out_val, in_val);
}

// CFleetCombat::Update (0x00E905C0) & UpdateCombatCenter (0x00E93D20)
void __fastcall DetourFcUpdate(uint8_t* fc) {
    if (!fc) return;
    // Mathematically exact peaceful-fleet fast-exit (verified: skips 0xD6FAD0 + 6 cold cache lines!)
    if (((*reinterpret_cast<const uint32_t*>(fc + 0x16Cu) |
          static_cast<uint32_t>(fc[0x170u]) |
          *reinterpret_cast<const uint32_t*>(fc + 0x1Cu)) == 0u) &&
        *reinterpret_cast<const int32_t*>(fc + 0x154u) <= 0) {
        return;
    }
    g_orig_fc_update(fc);
}

struct FcSysCacheSlot {
    uint32_t ep     = 0u;
    uint32_t handle = 0xFFFFFFFFu;
    uint32_t sys_id = 0xFFFFFFFFu;
};

struct FcSysDirectTls {
    static constexpr size_t kSize = 4096u;
    static constexpr uint32_t kMask = 0xFFFu;
    std::unique_ptr<FcSysCacheSlot[]> table;

    __forceinline FcSysCacheSlot* Ensure() noexcept {
        if (!table) [[unlikely]] {
            table.reset(new (std::nothrow) FcSysCacheSlot[kSize]{});
        }
        return table.get();
    }
};
thread_local FcSysDirectTls t_fc_sys_direct;

__forceinline uint32_t ResolveFcSystemIdDirect(const uint8_t* fc) noexcept {
    const uint8_t* my_fl  = *reinterpret_cast<const uint8_t* const*>(fc + 0x78u);
    const uint8_t* miface = my_fl + 0x38u;
    const uintptr_t mvt   = *reinterpret_cast<const uintptr_t*>(miface);
    const uint8_t* mcoord = (*reinterpret_cast<const FnGetCoordVfn*>(mvt + 8u))(miface);
    const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(mcoord + 0x20u);

    const uint32_t ep = g_deep_epoch.load(std::memory_order_relaxed);
    FcSysCacheSlot* tbl = t_fc_sys_direct.Ensure();
    if (tbl) {
        FcSysCacheSlot& sc = tbl[sys_handle & FcSysDirectTls::kMask];
        if (sc.ep == ep && sc.handle == sys_handle) {
            return sc.sys_id;
        }
        const uint8_t* sys = ResolveObjByPool(g_galactic_db_slot, g_invalid_gal_slot, sys_handle, 0x08u);
        const uint32_t sys_id = sys ? *reinterpret_cast<const uint32_t*>(sys + 0x08u) : 0xFFFFFFFFu;
        sc.ep     = ep;
        sc.handle = sys_handle;
        sc.sys_id = sys_id;
        return sys_id;
    }
    const uint8_t* sys = ResolveObjByPool(g_galactic_db_slot, g_invalid_gal_slot, sys_handle, 0x08u);
    return sys ? *reinterpret_cast<const uint32_t*>(sys + 0x08u) : 0xFFFFFFFFu;
}

// Bit-exact peaceful UpdateCombatCenter (n == 0 -> div_cnt == 1 -> sum_x/1 == sum_x for all int64_t!)
__forceinline void UpdateFcCenterPeaceful(uint8_t* fc) noexcept {
    const uint32_t sys_id = ResolveFcSystemIdDirect(fc);
    if (*reinterpret_cast<const uint32_t*>(fc + 0x68u) == sys_id &&
        *reinterpret_cast<const int64_t*>(fc + 0x60u)  == 0LL &&
        *reinterpret_cast<const uint16_t*>(fc + 0x6Cu) == 0u) {
        return; // Zero writes!
    }
    if (*reinterpret_cast<const int64_t*>(fc + 0x60u)  != 0LL)    *reinterpret_cast<int64_t*>(fc + 0x60u)  = 0LL;
    if (*reinterpret_cast<const uint32_t*>(fc + 0x68u) != sys_id) *reinterpret_cast<uint32_t*>(fc + 0x68u) = sys_id;
    if (*reinterpret_cast<const uint16_t*>(fc + 0x6Cu) != 0u)     *reinterpret_cast<uint16_t*>(fc + 0x6Cu) = 0u;
}

void __fastcall DetourFcCenter(uint8_t* fc) {
    if (!fc || !g_fleet_pool_slot || !g_null_fleet_slot || !g_ship_pool_slot || !g_null_ship_slot ||
        !g_galactic_db_slot || !g_invalid_gal_slot || !g_fn_vec2_div) {
        g_orig_fc_center(fc);
        return;
    }
    const int32_t n = *reinterpret_cast<const int32_t*>(fc + 0x1Cu);
    if (n == 0) {
        UpdateFcCenterPeaceful(fc);
        return;
    }

    constexpr uint64_t kHalfSafe  = 0x53E2D6238DA3ULL;
    constexpr uint64_t kRangeSafe = 0xA7C5AC471B46ULL;

    int64_t sum_x = *reinterpret_cast<const int64_t*>(fc + 0x50u);
    int64_t sum_y = *reinterpret_cast<const int64_t*>(fc + 0x58u);

    if (n > 0) {
        const uint8_t* my_fleet = *reinterpret_cast<const uint8_t* const*>(fc + 0x78u);
        const uint32_t my_fid   = my_fleet ? *reinterpret_cast<const uint32_t*>(my_fleet + 0x30u) : 0xFFFFFFFFu;
        const uint8_t* entries  = *reinterpret_cast<const uint8_t* const*>(fc + 0x10u);
        bool seen_flag2 = false;

        for (int32_t i = 0; i < n; ++i) {
            const uint32_t fid = *reinterpret_cast<const uint32_t*>(entries + static_cast<size_t>(i) * 16u + 8u);
            // Resolve enemy fleet ONCE per iteration (eliminates 4-5x redundant pool lookups!)
            const uint8_t* ef = ResolveObjByPool(g_fleet_pool_slot, g_null_fleet_slot, fid, 0x30u);
            if (!ef) continue;
            const uint32_t eflags = *reinterpret_cast<const uint32_t*>(ef + 0x1268u);
            const int32_t eships  = *reinterpret_cast<const int32_t*>(ef + 0x32Cu);
            if (((eflags >> 2u) & 1u) != 0u && eships != 0) {
                if (seen_flag2) continue;
                seen_flag2 = true;
            }
            bool use_ef_center = false;
            if (((eflags >> 1u) & 1u) == 0u && eships != 0) {
                const uint32_t first_sid = (*reinterpret_cast<const uint32_t* const*>(ef + 0x320u))[0];
                const uint8_t* esh = ResolveObjByPool(g_ship_pool_slot, g_null_ship_slot, first_sid, 0x18u);
                if (esh && *reinterpret_cast<const int64_t*>(esh + 0x608u) > 0LL) {
                    const uint8_t* earr = *reinterpret_cast<const uint8_t* const*>(ef + 0x7A8u);
                    const int32_t ecnt  = *reinterpret_cast<const int32_t*>(ef + 0x7B4u);
                    for (int32_t k = 0; k < ecnt; ++k) {
                        if (*reinterpret_cast<const uint32_t*>(earr + static_cast<size_t>(k) * 16u + 8u) == my_fid) {
                            use_ef_center = true;
                            break;
                        }
                    }
                }
            }
            if (use_ef_center) {
                sum_x += *reinterpret_cast<const int64_t*>(ef + 0x7E8u);
                sum_y += *reinterpret_cast<const int64_t*>(ef + 0x7F0u);
            } else {
                const uint8_t* iface = ef + 0x38u;
                const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(iface);
                const uint8_t* coord = (*reinterpret_cast<const FnGetCoordVfn*>(vt + 8u))(iface);
                sum_x += *reinterpret_cast<const int64_t*>(coord + 8u);
                sum_y += *reinterpret_cast<const int64_t*>(coord + 0x10u);
            }
        }
    }

    int64_t out_xy[2]{sum_x, sum_y};
    const int64_t div_cnt = static_cast<int64_t>(n) + 1LL;
    if (div_cnt > 1LL &&
        (static_cast<uint64_t>(sum_x) + kHalfSafe) <= kRangeSafe &&
        (static_cast<uint64_t>(sum_y) + kHalfSafe) <= kRangeSafe) {
        out_xy[0] = sum_x / div_cnt;
        out_xy[1] = sum_y / div_cnt;
    } else {
        const int64_t in_xy[2]{sum_x, sum_y};
        const int64_t denom = div_cnt * 100000LL;
        g_fn_vec2_div(in_xy, out_xy, &denom);
    }

    const uint32_t sys_id = ResolveFcSystemIdDirect(fc);

    // Write-elide identical fields to avoid dirtying fc cacheline
    if (*reinterpret_cast<const int64_t*>(fc + 0x50u)  != out_xy[0]) *reinterpret_cast<int64_t*>(fc + 0x50u)  = out_xy[0];
    if (*reinterpret_cast<const int64_t*>(fc + 0x58u)  != out_xy[1]) *reinterpret_cast<int64_t*>(fc + 0x58u)  = out_xy[1];
    if (*reinterpret_cast<const int64_t*>(fc + 0x60u)  != 0LL)       *reinterpret_cast<int64_t*>(fc + 0x60u)  = 0LL;
    if (*reinterpret_cast<const uint32_t*>(fc + 0x68u) != sys_id)    *reinterpret_cast<uint32_t*>(fc + 0x68u) = sys_id;
    if (*reinterpret_cast<const uint16_t*>(fc + 0x6Cu) != 0u)        *reinterpret_cast<uint16_t*>(fc + 0x6Cu) = 0u;
}

// Verified 0x00E8E080: when [fc + 0x1C] == 0, vanilla skips all loops and tail-calls UpdateCombatCenter(fc)!
void __fastcall DetourFcUpdateM8(uint8_t* fc, void* arg2) {
    if (fc && *reinterpret_cast<const int32_t*>(fc + 0x1Cu) == 0 &&
        g_galactic_db_slot && g_invalid_gal_slot) {
        UpdateFcCenterPeaceful(fc);
        return;
    }
    g_orig_fc_update_m8(fc, arg2);
}

// CommitShipMovement (0x00F5D65D) + UpdateMovementParallel Early-Out (0x00DB994F)
bool InstallCommitShipDirtyFirstStub(uintptr_t site_addr, uintptr_t skip_tgt, uintptr_t copy_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 64u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[11] = {
        0x48u, 0x8Bu, 0x47u, 0x20u, 0x48u, 0x8Du, 0x4Fu, 0x20u, 0xFFu, 0x50u, 0x70u
    };
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Check `cmp byte ptr [rdi + 0x1320], 0; je skip_tgt` FIRST (before virtual IsAlive!)
    *p++ = 0x80u; *p++ = 0xBFu; *p++ = 0x20u; *p++ = 0x13u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
    if (!EmitRel32Jcc(p, 0x84u, skip_tgt)) return false;
    // Replay `mov rax, [rdi+0x20]; lea rcx, [rdi+0x20]; call [rax+0x70]; test al, al; je skip_tgt`
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    *p++ = 0x84u; *p++ = 0xC0u;
    if (!EmitRel32Jcc(p, 0x84u, skip_tgt)) return false;
    if (!EmitRel32Jmp(p, copy_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CommitShip_DirtyFirst", site_addr, orig, sizeof(orig), stub);
}

bool InstallShipMovBit58EarlyOutStub(uintptr_t site_addr, uintptr_t ret_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 64u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[14] = {
        0x48u, 0x8Bu, 0x83u, 0xB0u, 0x0Au, 0x00u, 0x00u,
        0x48u, 0x89u, 0x83u, 0xD0u, 0x12u, 0x00u, 0x00u
    };
    uint8_t orig[14]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Check `test dword ptr [rbx + 0x510], 0x120; jnz ret_tgt` BEFORE 78B staging copy & [rbx+0x1320]=1!
    *p++ = 0xF7u; *p++ = 0x83u; *p++ = 0x10u; *p++ = 0x05u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x20u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u;
    if (!EmitRel32Jcc(p, 0x85u, ret_tgt)) return false;
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ShipMov_Bit58Early", site_addr, orig, sizeof(orig), stub);
}

// CFleetMovement::ApplyMovementSerial (0x00F51015) — Bit-9 Check Before 0x0D90AA0
bool InstallApplyMovFlagReorderStub(uintptr_t site_addr, uintptr_t skip_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x8Bu || orig[2] != 0x49u || orig[3] != 0x08u || orig[4] != 0xE8u) {
        return false;
    }
    int32_t call_rel = 0;
    std::memcpy(&call_rel, orig + 5u, 4u);
    const uintptr_t call_tgt = static_cast<uintptr_t>(static_cast<int64_t>(site_addr + 9u) + call_rel);

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x4Bu; *p++ = 0x08u;
    *p++ = 0xF7u; *p++ = 0x81u; *p++ = 0x68u; *p++ = 0x12u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x00u; *p++ = 0x02u; *p++ = 0x00u; *p++ = 0x00u;
    if (!EmitRel32Jcc(p, 0x84u, skip_tgt)) return false;
    // Rare interstellar fleet (bit 9 == 1): call 0x00D90AA0(rcx) and resume at site_addr + 9
    const int64_t rel_c = static_cast<int64_t>(call_tgt) - static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5);
    if (rel_c < INT32_MIN || rel_c > INT32_MAX) return false;
    *p++ = 0xE8u;
    const int32_t rc32 = static_cast<int32_t>(rel_c);
    std::memcpy(p, &rc32, 4u); p += 4u;
    if (!EmitRel32Jmp(p, site_addr + 9u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ApplyMov_FlagReorder", site_addr, orig, sizeof(orig), stub);
}

// CPlanetDecision::Potential (0x004E8865) — Country-Level CPrerequisites TLS Memo
struct DecPrereqSlot {
    const void* decision = nullptr;
    const void* country  = nullptr;
    uint32_t    ep       = 0u;
    uint8_t     pass     = 0u;
    uint8_t     pad[3]{};
};

struct DecPrereqTls {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    DecPrereqSlot slots[kSlots]{};
};
thread_local DecPrereqTls t_dec_prereq;

uint8_t __fastcall HelperDecisionCheckPrereqs(const uint8_t* decision, const void* country) noexcept {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(decision + 0xC1Cu);
    if (cnt <= 0) return 1u;

    const uint32_t ep = g_deep_epoch.load(std::memory_order_acquire);
    const uint32_t h  = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(decision) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
        ((reinterpret_cast<uintptr_t>(country) >> 5u) * 0xBF58476D1CE4E5B9ULL));
    auto& s0 = t_dec_prereq.slots[h & DecPrereqTls::kMask];
    if (s0.ep == ep && s0.decision == decision && s0.country == country) return s0.pass;
    auto& s1 = t_dec_prereq.slots[(h + 1u) & DecPrereqTls::kMask];
    if (s1.ep == ep && s1.decision == decision && s1.country == country) return s1.pass;

    using FnPrereq = uint8_t(__fastcall*)(const void* prereq, const void* country, void* out_str, uint8_t flag);
    const void* const* arr = *reinterpret_cast<const void* const* const*>(decision + 0xC10u);
    uint8_t ok = 1u;
    for (int32_t i = 0; i < cnt; ++i) {
        const void* pr = arr[i];
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(pr);
        if ((*reinterpret_cast<const FnPrereq*>(vt + 8u))(pr, country, nullptr, 1u) == 0u) {
            ok = 0u;
            break;
        }
    }

    auto& dst = (s0.ep != ep) ? s0 : s1;
    dst.decision = decision;
    dst.country  = country;
    dst.pass     = ok;
    dst.ep       = ep;
    return ok;
}

bool InstallDecPrereqMemoStub(uintptr_t site_addr, uintptr_t pass_tgt, uintptr_t fail_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[10] = {0x45u, 0x33u, 0xEDu, 0x44u, 0x39u, 0xAFu, 0x1Cu, 0x0Cu, 0x00u, 0x00u};
    uint8_t orig[10]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Maintain original `xor r13d, r13d`! Live: rdi = decision, rsi = country, r14/r12/rbp non-volatile.
    *p++ = 0x45u; *p++ = 0x33u; *p++ = 0xEDu;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u; // mov rcx, rdi (decision)
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF2u; // mov rdx, rsi (country)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperDecisionCheckPrereqs);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x84u; *p++ = 0xC0u; // test al, al
    if (!EmitRel32Jcc(p, 0x84u, fail_tgt)) return false; // jz fail_tgt
    if (!EmitRel32Jmp(p, pass_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_DecPrereq_Memo", site_addr, orig, sizeof(orig), stub);
}

// COrbitTarget::IsValid (0x00F59A60) & Wrapper (0x00A0F8C0) — 4-Pool Devirt + ParFor TLS
struct alignas(64) OrbitPoolDesc {
    const uint8_t* const*    pool_slot      = nullptr;
    const uint8_t* const*    null_slot      = nullptr;
    uint8_t                  gen_off        = 0u;
    uint8_t                  vfn_off        = 0u;
    bool                     valid          = false;
    std::atomic<uintptr_t>   vt_true{0u};
    std::atomic<int8_t>      null_const_res{-1}; // -1 = unknown, 0/1 = proven const, -2 = dynamic
};

alignas(64) OrbitPoolDesc g_orbit_pools[4]{};
bool                      g_orbit_pools_ready = false;

struct OrbitValidSlot {
    uint32_t id   = 0xFFFFFFFFu;
    uint32_t ep   = 0u;
    uint8_t  type = 0u;
    uint8_t  res  = 0u;
    uint8_t  pad[6]{};
};

struct OrbitValidTls {
    static constexpr uint32_t kSlots = 256u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    OrbitValidSlot slots[kSlots]{};
};
thread_local OrbitValidTls t_orbit_valid_tls;

bool DecodeOrbitPoolBlock(uintptr_t block_va, OrbitPoolDesc& out) noexcept {
    uint8_t b[0x50]{};
    if (!perf_hook::SafeReadBytes(block_va, b, sizeof(b))) return false;
    uintptr_t pool_va = 0u;
    uintptr_t null_va = 0u;
    uint8_t   gen_off = 0u;
    uint8_t   vfn_off = 0u;

    size_t i = 0u;
    while (i + 3u < sizeof(b)) {
        if (!pool_va && i + 7u <= sizeof(b) && b[i] == 0x48u && b[i + 1u] == 0x8Bu && b[i + 2u] == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, b + i + 3u, 4u);
            pool_va = block_va + i + 7u + static_cast<intptr_t>(disp);
            i += 7u;
            continue;
        }
        if (!gen_off && i + 4u <= sizeof(b) && b[i] == 0x44u && b[i + 1u] == 0x39u && b[i + 2u] == 0x41u) {
            gen_off = b[i + 3u];
            i += 4u;
            continue;
        }
        if (!null_va && i + 7u <= sizeof(b) && b[i] == 0x48u && b[i + 1u] == 0x8Bu && b[i + 2u] == 0x0Du) {
            int32_t disp = 0;
            std::memcpy(&disp, b + i + 3u, 4u);
            null_va = block_va + i + 7u + static_cast<intptr_t>(disp);
            i += 7u;
            continue;
        }
        if (!vfn_off && i + 3u <= sizeof(b) && b[i] == 0xFFu && b[i + 1u] == 0x50u) {
            vfn_off = b[i + 2u];
            break;
        }
        ++i;
    }

    if (!pool_va || !null_va || !gen_off || !vfn_off) return false;
    out.pool_slot = reinterpret_cast<const uint8_t* const*>(pool_va);
    out.null_slot = reinterpret_cast<const uint8_t* const*>(null_va);
    out.gen_off   = gen_off;
    out.vfn_off   = vfn_off;
    out.valid     = true;
    out.vt_true.store(0u, std::memory_order_relaxed);
    out.null_const_res.store(-1, std::memory_order_relaxed);
    return true;
}

bool DecodeOrbitPoolsFromFn(uintptr_t fn_addr) noexcept {
    uint8_t head[0x40]{};
    if (!perf_hook::SafeReadBytes(fn_addr, head, sizeof(head))) return false;

    uintptr_t case_va[4]{};
    uint32_t  found_sub = 0u;
    size_t    pos = 0u;
    while (pos + 6u <= sizeof(head) && found_sub < 3u) {
        if (head[pos] == 0x41u && head[pos + 1u] == 0x83u && head[pos + 2u] == 0xE8u && head[pos + 3u] == 0x01u) {
            const size_t j = pos + 4u;
            if (j + 6u <= sizeof(head) && head[j] == 0x0Fu && head[j + 1u] == 0x84u) {
                int32_t rel = 0;
                std::memcpy(&rel, head + j + 2u, 4u);
                case_va[found_sub++] = fn_addr + j + 6u + static_cast<intptr_t>(rel);
                pos = j + 6u;
                continue;
            }
            if (j + 2u <= sizeof(head) && head[j] == 0x74u) {
                const int8_t rel = static_cast<int8_t>(head[j + 1u]);
                case_va[found_sub++] = fn_addr + j + 2u + static_cast<intptr_t>(rel);
                pos = j + 2u;
                continue;
            }
        }
        ++pos;
    }
    if (found_sub != 3u) return false;

    // Locate `cmp r8d, 1; jne default` -> fallthrough is case 4
    while (pos + 6u <= sizeof(head)) {
        if (head[pos] == 0x41u && head[pos + 1u] == 0x83u && head[pos + 2u] == 0xF8u && head[pos + 3u] == 0x01u) {
            const size_t j = pos + 4u;
            if (j + 6u <= sizeof(head) && head[j] == 0x0Fu && head[j + 1u] == 0x85u) {
                case_va[3] = fn_addr + j + 6u;
                break;
            }
            if (j + 2u <= sizeof(head) && head[j] == 0x75u) {
                case_va[3] = fn_addr + j + 2u;
                break;
            }
        }
        ++pos;
    }
    if (!case_va[3]) return false;

    for (uint32_t k = 0u; k < 4u; ++k) {
        if (!DecodeOrbitPoolBlock(case_va[k], g_orbit_pools[k])) return false;
    }
    g_orbit_pools_ready = true;
    return true;
}

__forceinline uint8_t EvalOrbitIsValidFast(uint32_t id, uint8_t type) noexcept {
    // 256-slot (4 KB L1-resident) TLS cache ONLY inside read-only ParFor contexts
    const bool in_ro = IsInReadOnlyParForContext();
    uint32_t ep = 0u;
    OrbitValidSlot* cache_slot = nullptr;
    if (in_ro) {
        ep = g_deep_epoch.load(std::memory_order_relaxed);
        const uint32_t idx = ((id * 0x9E3779B1u) ^ (static_cast<uint32_t>(type) << 5u)) >> 24u;
        cache_slot = &t_orbit_valid_tls.slots[idx & OrbitValidTls::kMask];
        if (cache_slot->ep == ep && cache_slot->id == id && cache_slot->type == type) {
            return cache_slot->res;
        }
    }

    OrbitPoolDesc& d    = g_orbit_pools[type - 1u];
    const uint8_t* pool = *d.pool_slot;
    const uint8_t* obj  = nullptr;
    if (pool) {
        const uint32_t idx = id & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20u)) {
            const uint8_t* arr  = *reinterpret_cast<const uint8_t* const*>(pool + 0x18u);
            const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(arr + static_cast<size_t>(idx) * 16u + 8u);
            if (cand && *reinterpret_cast<const uint32_t*>(cand + d.gen_off) == id) {
                obj = cand;
            }
        }
    }

    uint8_t res = 0u;
    if (obj) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(obj);
        if (vt == d.vt_true.load(std::memory_order_relaxed)) {
            res = 1u;
        } else {
            const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + d.vfn_off);
            if (g_icf_ret_true_va && vfn == g_icf_ret_true_va) {
                d.vt_true.store(vt, std::memory_order_relaxed);
                res = 1u;
            } else {
                res = reinterpret_cast<FnIsValidVfn>(vfn)(obj);
            }
        }
    } else {
        const int8_t nv = d.null_const_res.load(std::memory_order_relaxed);
        if (nv >= 0) {
            res = static_cast<uint8_t>(nv);
        } else {
            const uint8_t* null_obj = *d.null_slot;
            const uintptr_t nvt     = *reinterpret_cast<const uintptr_t*>(null_obj);
            const uintptr_t nvfn    = *reinterpret_cast<const uintptr_t*>(nvt + d.vfn_off);
            if (nv == -1) {
                uint8_t code[4]{};
                if (g_icf_ret_true_va && nvfn == g_icf_ret_true_va) {
                    d.null_const_res.store(1, std::memory_order_relaxed);
                    res = 1u;
                } else if (perf_hook::SafeReadBytes(nvfn, code, 3u) &&
                           ((code[0] == 0x32u && code[1] == 0xC0u && code[2] == 0xC3u) ||
                            (code[0] == 0x33u && code[1] == 0xC0u && code[2] == 0xC3u) ||
                            (code[0] == 0xB0u && code[1] == 0x00u && code[2] == 0xC3u))) {
                    d.null_const_res.store(0, std::memory_order_relaxed);
                    res = 0u;
                } else {
                    d.null_const_res.store(-2, std::memory_order_relaxed);
                    res = reinterpret_cast<FnIsValidVfn>(nvfn)(null_obj);
                }
            } else {
                res = reinterpret_cast<FnIsValidVfn>(nvfn)(null_obj);
            }
        }
    }

    if (cache_slot) {
        cache_slot->id   = id;
        cache_slot->ep   = ep;
        cache_slot->type = type;
        cache_slot->res  = res;
    }
    return res;
}

void __fastcall DetourOrbitIsValid(uint8_t* out_bool, const uint8_t* handle) {
    if (!out_bool || !handle) return;
    const uint8_t type = handle[4];
    // Bit-exact match with 0x00F59A8C: unknown type leaves *out_bool untouched!
    if (type < 1u || type > 4u) return;
    if (!g_orbit_pools_ready) {
        g_orig_orbit_is_valid(out_bool, handle);
        return;
    }
    const uint32_t id = *reinterpret_cast<const uint32_t*>(handle);
    *out_bool = EvalOrbitIsValidFast(id, type);
}

uint8_t __fastcall DetourOrbitIsValidWrap(const uint8_t* orbit_obj) {
    if (!orbit_obj || !g_orbit_pools_ready) {
        return g_orig_orbit_is_valid_wrap(orbit_obj);
    }
    const uint8_t type = orbit_obj[0x0Cu];
    if (type < 1u || type > 4u) return 0u;
    const uint32_t id = *reinterpret_cast<const uint32_t*>(orbit_obj + 0x08u);
    return EvalOrbitIsValidFast(id, type);
}

// 2D CPdxArray<int64_t> Copy (0x00463E90) — Zero 0B memcpy + Baseline SSE2 Inline
uint8_t* __fastcall DetourArr2dCopy(const uint8_t* src_first, const uint8_t* src_last, uint8_t* dst_first) {
    using FnAlloc = void*(__fastcall*)(void* alloc, size_t bytes, size_t align);
    using FnFree  = void(__fastcall*)(void* alloc, void* ptr);

    const uint8_t* s = src_first;
    uint8_t* d = dst_first;
    while (s != src_last) {
        if (d != s) {
            const int32_t n = *reinterpret_cast<const int32_t*>(s + 0x14u);
            *reinterpret_cast<int32_t*>(d + 0x14u) = 0;
            if (n > 0) {
                const int32_t cap = *reinterpret_cast<const int32_t*>(d + 0x10u);
                if (n > cap) {
                    void* alloc = *reinterpret_cast<void* const*>(d + 0x18u);
                    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(alloc);
                    void* new_buf = (*reinterpret_cast<const FnAlloc*>(vt + 8u))(alloc, static_cast<size_t>(n) * 8u, 8u);
                    void* old_buf = *reinterpret_cast<void* const*>(d + 0x08u);
                    if (old_buf) {
                        (*reinterpret_cast<const FnFree*>(vt + 0x10u))(alloc, old_buf);
                    }
                    *reinterpret_cast<void**>(d + 0x08u)   = new_buf;
                    *reinterpret_cast<int32_t*>(d + 0x10u) = n;
                }
                *reinterpret_cast<int32_t*>(d + 0x14u) = n;
                if (s + 0x20u != src_last) {
                    const char* next_sp = *reinterpret_cast<const char* const*>(s + 0x28u);
                    const char* next_dp = *reinterpret_cast<const char* const*>(d + 0x28u);
                    if (next_sp) _mm_prefetch(next_sp, _MM_HINT_T0);
                    if (next_dp) _mm_prefetch(next_dp, _MM_HINT_T0);
                }
                const auto* src_p = *reinterpret_cast<const uint64_t* const*>(s + 0x08u);
                auto* dst_p       = *reinterpret_cast<uint64_t**>(d + 0x08u);
                if (n <= 48) {
                    int32_t i = 0;
                    for (; i + 8 <= n; i += 8) {
                        const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + i));
                        const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + i + 2));
                        const __m128i v2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + i + 4));
                        const __m128i v3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + i + 6));
                        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + i), v0);
                        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + i + 2), v1);
                        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + i + 4), v2);
                        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + i + 6), v3);
                    }
                    for (; i + 2 <= n; i += 2) {
                        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src_p + i));
                        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst_p + i), v);
                    }
                    if (i < n) dst_p[i] = src_p[i];
                } else {
                    std::memcpy(dst_p, src_p, static_cast<size_t>(n) * 8u);
                }
            }
        }
        s += 0x20u;
        d += 0x20u;
    }
    return d;
}

// 0x00E8ED70 Uncloaked Fleet Skip (0x00E8F0B5 -> 0x00E8F0FA)
bool InstallE8ed70UncloakedSkipStub(uintptr_t site_addr, uintptr_t skip_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[8] = {0x49u, 0x8Du, 0x8Cu, 0x24u, 0x68u, 0x17u, 0x00u, 0x00u};
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x41u; *p++ = 0xF7u; *p++ = 0x86u; *p++ = 0x68u; *p++ = 0x12u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x00u; *p++ = 0x20u; *p++ = 0x00u; *p++ = 0x00u;
    if (!EmitRel32Jcc(p, 0x84u, skip_tgt)) return false;
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_E8ED70_UncloakedSkip", site_addr, orig, sizeof(orig), stub);
}

// UpdateSystemVisibility Surveyed Scan O(N^2) -> O(1) (0x007BC2EA)
struct SurveyedTls {
    static constexpr uint32_t kSlots = 4096u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    const void* last_arr = nullptr;
    int32_t     last_cnt = 0;
    uint32_t    cur_gen  = 1u;
    uint32_t    gen[kSlots]{};
    uint32_t    keys[kSlots]{};
};
thread_local SurveyedTls t_surveyed_tls;

uint8_t __fastcall HelperSurveyedContains(const uint8_t* country, uint32_t sys_id) noexcept {
    if (!country) return 0u;
    const uint8_t* intel = *reinterpret_cast<const uint8_t* const*>(country + 0x2C88u + g_country_hi_delta);
    if (!intel) return 0u;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(intel + 0x5Cu);
    if (cnt <= 0) return 0u;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(intel + 0x50u);
    if (!arr) return 0u;
    if (cnt <= 8 || cnt >= 2048) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (arr[i] == sys_id) return 1u;
        }
        return 0u;
    }
    auto& tls = t_surveyed_tls;
    int32_t start = 0;
    if (arr != tls.last_arr || cnt < tls.last_cnt) {
        if (++tls.cur_gen == 0u) {
            std::memset(tls.gen, 0, sizeof(tls.gen));
            tls.cur_gen = 1u;
        }
        tls.last_arr = arr;
        tls.last_cnt = 0;
    } else {
        start = tls.last_cnt;
    }
    const uint32_t g = tls.cur_gen;
    for (int32_t i = start; i < cnt; ++i) {
        const uint32_t k = arr[i];
        uint32_t sl = (k * 0x9E3779B1u) & SurveyedTls::kMask;
        while (tls.gen[sl] == g && tls.keys[sl] != k) {
            sl = (sl + 1u) & SurveyedTls::kMask;
        }
        tls.gen[sl]  = g;
        tls.keys[sl] = k;
    }
    tls.last_cnt = cnt;

    uint32_t sl = (sys_id * 0x9E3779B1u) & SurveyedTls::kMask;
    while (tls.gen[sl] == g) {
        if (tls.keys[sl] == sys_id) return 1u;
        sl = (sl + 1u) & SurveyedTls::kMask;
    }
    return 0u;
}

bool InstallVisSysSurveyedStub(uintptr_t site_addr, uintptr_t hit_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[10] = {0x49u, 0x8Bu, 0x47u, 0x18u, 0x33u, 0xD2u, 0x44u, 0x8Bu, 0x4Bu, 0x08u};
    uint8_t orig[10]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Live: r11 = vis_arr (MUST preserve r11!), r15 = ctx, rbx = sys, rdi = sys_idx
    *p++ = 0x41u; *p++ = 0x53u;
    *p++ = 0x56u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE6u; // mov rsi, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x49u; *p++ = 0x8Bu; *p++ = 0x4Fu; *p++ = 0x18u; // mov rcx, [r15 + 0x18] (country)
    *p++ = 0x8Bu; *p++ = 0x53u; *p++ = 0x08u;               // mov edx, [rbx + 0x08] (sys_id)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperSurveyedContains);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF4u; // mov rsp, rsi
    *p++ = 0x5Eu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x84u; *p++ = 0xC0u; // test al, al
    if (!EmitRel32Jcc(p, 0x85u, hit_tgt)) return false;
    if (!EmitRel32Jmp(p, miss_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_VisSys_SurveyedO1", site_addr, orig, sizeof(orig), stub);
}

} // namespace

int64_t SinTaylorFastExact(int64_t x_in) noexcept {
    // Bit-exact with 0x01D03EC0 for 0 <= x <= 160000: x^k <= 2^21 so x^k * x < 2^38 (no overflow).
    const uint64_t x  = static_cast<uint64_t>(x_in);
    const uint64_t x2 = __umulh(x  * x, 0x29F16B11C6D1E109ULL) >> 14u;
    const uint64_t x3 = __umulh(x2 * x, 0x29F16B11C6D1E109ULL) >> 14u;
    const uint64_t x4 = __umulh(x3 * x, 0x29F16B11C6D1E109ULL) >> 14u;
    const uint64_t x5 = __umulh(x4 * x, 0x29F16B11C6D1E109ULL) >> 14u;
    const uint64_t t3 = (x3 * 0x2AAAAAABULL) >> 32u; // exact x3 / 6 for x3 < 2^28
    const uint64_t t5 = (x5 * 0x88888889ULL) >> 38u; // exact x5 / 120 for x5 < 2^28
    return static_cast<int64_t>(x - t3 + t5);
}

uint32_t MurmurHash3OneShotFast(uint32_t seed, const void* data, int32_t len) noexcept {
    const size_t n = (len > 0) ? static_cast<size_t>(len) : 0u;
    return ckit::crypto::MurmurHash3_32_Stream(static_cast<const uint8_t*>(data), n, seed);
}

// Zero-Allocation Fused CTechManager::HasEnoughTierTechs (0x008FD9F0)
bool DecodeTechHasEnoughTierHelpers(uintptr_t fn_va) noexcept {
    uint8_t buf[0x120u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    uintptr_t tier_db_va   = 0u;
    uintptr_t null_tier_va = 0u;
    uintptr_t get_techs_va = 0u;

    for (size_t i = 0u; i + 10u <= sizeof(buf); ++i) {
        // `mov rcx, [rip+disp32]; cmp eax, [rcx+0x64]` -> g_tech_tier_db
        if (!tier_db_va &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x0Du &&
            buf[i + 7u] == 0x3Bu && buf[i + 8u] == 0x41u && buf[i + 9u] == 0x64u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 3u, 4u);
            tier_db_va = fn_va + i + 7u + static_cast<intptr_t>(rel);
        }
        // `mov rbx, [rip+disp32]; test rbx, rbx` -> g_null_tier
        if (!null_tier_va &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x1Du &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x85u && buf[i + 9u] == 0xDBu) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 3u, 4u);
            null_tier_va = fn_va + i + 7u + static_cast<intptr_t>(rel);
        }
        // `mov rcx, rbx; call rel32` -> CTechTier::GetTechsForArea (0x009279D0)
        if (!get_techs_va &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xCBu &&
            buf[i + 3u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 4u, 4u);
            get_techs_va = fn_va + i + 8u + static_cast<intptr_t>(rel);
        }
    }
    if (!tier_db_va || !null_tier_va || !get_techs_va) return false;

    uint8_t buf2[0xA0u]{};
    if (!perf_hook::SafeReadBytes(get_techs_va, buf2, sizeof(buf2))) return false;

    bool has_c0 = false;
    uintptr_t get_area_va = 0u;
    for (size_t i = 0u; i + 14u <= sizeof(buf2); ++i) {
        // `mov rbx, [rcx + rdx*8 + 0xC0]`
        if (!has_c0 &&
            buf2[i] == 0x48u && buf2[i + 1u] == 0x8Bu && buf2[i + 2u] == 0x9Cu &&
            buf2[i + 3u] == 0xD1u && buf2[i + 4u] == 0xC0u && buf2[i + 5u] == 0x00u &&
            buf2[i + 6u] == 0x00u && buf2[i + 7u] == 0x00u) {
            has_c0 = true;
        }
        // `mov rdx, r14; mov rcx, [rbx]; call rel32; cmp al, bpl` -> CTech::GetAreaForCountry
        if (!get_area_va &&
            buf2[i] == 0x49u && buf2[i + 1u] == 0x8Bu && buf2[i + 2u] == 0xD6u &&
            buf2[i + 3u] == 0x48u && buf2[i + 4u] == 0x8Bu && buf2[i + 5u] == 0x0Bu &&
            buf2[i + 6u] == 0xE8u &&
            buf2[i + 11u] == 0x40u && buf2[i + 12u] == 0x3Au && buf2[i + 13u] == 0xC5u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf2 + i + 7u, 4u);
            get_area_va = get_techs_va + i + 11u + static_cast<intptr_t>(rel);
        }
    }
    if (!has_c0 || !get_area_va) return false;

    // Verify CTech::GetAreaForCountry fast-path flag (0xA60 bit 9) and static area byte (0x88)
    uint8_t buf3[0x400u]{};
    if (!perf_hook::SafeReadBytes(get_area_va, buf3, sizeof(buf3))) return false;
    bool has_a60 = false;
    bool has_88  = false;
    for (size_t i = 0u; i + 7u <= sizeof(buf3); ++i) {
        if (!has_a60 &&
            buf3[i] == 0x8Bu && buf3[i + 1u] == 0x81u &&
            buf3[i + 2u] == 0x60u && buf3[i + 3u] == 0x0Au &&
            buf3[i + 4u] == 0x00u && buf3[i + 5u] == 0x00u) {
            has_a60 = true;
        }
        if (!has_88 &&
            buf3[i] == 0x0Fu && buf3[i + 1u] == 0xB6u && buf3[i + 2u] == 0x86u &&
            buf3[i + 3u] == 0x88u && buf3[i + 4u] == 0x00u &&
            buf3[i + 5u] == 0x00u && buf3[i + 6u] == 0x00u) {
            has_88 = true;
        }
    }
    if (!has_a60 || !has_88) return false;

    g_tech_tier_db_slot = reinterpret_cast<const uint8_t* const*>(tier_db_va);
    g_null_tier_slot    = reinterpret_cast<const uint8_t* const*>(null_tier_va);
    g_fn_tech_get_area  = reinterpret_cast<FnTechGetArea>(get_area_va);
    g_tech_tier_ready   = true;
    return true;
}

uint8_t __fastcall DetourTechHasEnoughTier(const uint8_t* tech_mgr,
                                           const uint8_t* tier,
                                           uint8_t area) {
    if (!tech_mgr || !tier || !g_tech_tier_ready) {
        return g_orig_tech_has_tier(tech_mgr, tier, area);
    }

    const int32_t needed = *reinterpret_cast<const int32_t*>(tier + 0x100u);
    if (needed <= 0) return 1u;

    const int64_t tier_idx = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(tier + 0x08u));
    const int32_t prev_idx = static_cast<int32_t>(static_cast<uint32_t>(tier_idx) - 1u);
    if (prev_idx <= 0) return 1u;

    const uint8_t* prev_tier = nullptr;
    const uint8_t* const db  = *g_tech_tier_db_slot;
    if (db && prev_idx < *reinterpret_cast<const int32_t*>(db + 0x64u)) {
        const uint8_t* const* arr = *reinterpret_cast<const uint8_t* const* const*>(db + 0x58u);
        const uint8_t* cand = arr[tier_idx - 1];
        if (cand && cand[0x71u] == 0u) {
            prev_tier = cand;
        } else {
            prev_tier = *g_null_tier_slot;
        }
    } else {
        prev_tier = *g_null_tier_slot;
    }

    if (!prev_tier) return 1u;

    const uintptr_t vt    = *reinterpret_cast<const uintptr_t*>(prev_tier);
    const uintptr_t fn_iv = *reinterpret_cast<const uintptr_t*>(vt + 8u);
    if (fn_iv != g_icf_ret_true_va) {
        if (reinterpret_cast<FnIsValidVfn>(fn_iv)(prev_tier) == 0u) return 1u;
    }

    const int32_t map_len = *reinterpret_cast<const int32_t*>(tech_mgr + 0x44u);
    if (map_len <= 0) return 0u;

    const size_t bucket_off = 0xC0u + static_cast<size_t>(area) * 24u;
    const int32_t tech_cnt  = *reinterpret_cast<const int32_t*>(prev_tier + bucket_off + 0x0Cu);
    if (tech_cnt < needed) return 0u;

    const uint8_t* const* tech_arr = *reinterpret_cast<const uint8_t* const* const*>(prev_tier + bucket_off);
    const int32_t* const id_to_idx = *reinterpret_cast<const int32_t* const*>(tech_mgr + 0x38u);
    const uint8_t* const entries   = *reinterpret_cast<const uint8_t* const*>(tech_mgr + 0x20u);
    if (!tech_arr || !id_to_idx || !entries) return 0u;
    const uint8_t* const country   = *reinterpret_cast<const uint8_t* const*>(tech_mgr + 0x10u);
    const uint32_t umap_len        = static_cast<uint32_t>(map_len);

    int32_t found = 0;
    for (int32_t i = 0; i < tech_cnt; ++i) {
        if (found + (tech_cnt - i) < needed) return 0u;

        const uint8_t* const tech = tech_arr[i];
        const uint32_t flags      = *reinterpret_cast<const uint32_t*>(tech + 0xA60u);
        if ((flags & 4u) != 0u) continue;

        const int32_t tech_id = *reinterpret_cast<const int32_t*>(tech + 0x08u);
        if (static_cast<uint32_t>(tech_id) >= umap_len) continue;

        const int32_t idx = id_to_idx[tech_id];
        if (idx < 0) continue;

        if (*reinterpret_cast<const int32_t*>(entries + static_cast<size_t>(idx) * 40u + 8u) < 1) {
            continue;
        }

        const uint8_t tech_area = ((flags & 0x200u) == 0u)
            ? tech[0x88u]
            : g_fn_tech_get_area(tech, country);
        if (tech_area == area) {
            if (++found >= needed) return 1u;
        }
    }
    return 0u;
}

// CStrikeCraft::Update (0x00919ED0) Modifier Scan Cache + CStrikeCraftManager (0x0091D070) Prefetch
struct StrikeCraftModCacheSlot {
    const void* carrier_ship = nullptr;
    const void* tmpl_ptr     = nullptr;
    const void* mod_keys_ptr = nullptr;
    int32_t     mod_cnt      = -1;
    uint32_t    tick_ep      = 0u;
    int64_t     mult1        = 100000LL;
    int64_t     val_1be      = 0LL;
};

struct StrikeCraftModTls {
    static constexpr uint32_t kSlots = 256u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    StrikeCraftModCacheSlot slots[kSlots]{};
};
thread_local StrikeCraftModTls t_sc_mod_tls;

int64_t __fastcall HelperStrikeCraftMods(const uint8_t* carrier_ship,
                                         const uint8_t* tmpl,
                                         const uint8_t* mod,
                                         int64_t* out_mult1) noexcept {
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    const int32_t  mc = mod ? *reinterpret_cast<const int32_t*>(mod + 0x1Cu) : 0;
    const int32_t* mk = (mc > 0 && mod) ? *reinterpret_cast<const int32_t* const*>(mod + 0x10u) : nullptr;
    const uint32_t ep = g_deep_epoch.load(std::memory_order_relaxed);

    const uint32_t h = static_cast<uint32_t>(
        ((reinterpret_cast<uintptr_t>(carrier_ship) >> 4u) * 0x9E3779B97F4A7C15ULL) ^
        ((reinterpret_cast<uintptr_t>(tmpl) >> 4u) * 0xBF58476D1CE4E5B9ULL));
    StrikeCraftModCacheSlot& sl = t_sc_mod_tls.slots[h & StrikeCraftModTls::kMask];
    if (sl.tick_ep == ep && sl.carrier_ship == carrier_ship && sl.tmpl_ptr == tmpl &&
        sl.mod_keys_ptr == mk && sl.mod_cnt == mc) {
        *out_mult1 = sl.mult1;
        return sl.val_1be;
    }

    int64_t sum = 0LL;
    int64_t v1be = 0LL;
    if (mc > 0 && mk && db) {
        const auto* mv = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
        if (mv) {
            if (tmpl) {
                const int32_t n_tags = *reinterpret_cast<const int32_t*>(tmpl + 0x844u);
                if (n_tags > 0) {
                    const uint8_t* arr = *reinterpret_cast<const uint8_t* const*>(tmpl + 0x838u);
                    if (arr) {
                        for (int32_t i = 0; i < n_tags; ++i) {
                            const int32_t mid = *reinterpret_cast<const int32_t*>(arr + static_cast<size_t>(i) * 0x48u + 0x3Cu);
                            const int32_t pos = stellaris_sim::FindInt32KeySimd(mk, mc, mid);
                            if (pos >= 0) {
                                int64_t v = mv[static_cast<size_t>(pos) * 2u];
                                const uint32_t fl = *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(mid) * 0xB0u + 0xA8u);
                                if ((fl >> 5u) & 1u) {
                                    if (v < 0LL) v = 0LL;
                                    else if (v > 100000LL) v = 100000LL;
                                }
                                sum += v;
                            }
                        }
                    }
                }
            }
            const int32_t pos_1be = stellaris_sim::FindInt32KeySimd(mk, mc, 0x1BE);
            if (pos_1be >= 0) {
                int64_t v = mv[static_cast<size_t>(pos_1be) * 2u];
                const uint32_t fl = *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(0x1BEu) * 0xB0u + 0xA8u);
                if ((fl >> 5u) & 1u) {
                    if (v < 0LL) v = 0LL;
                    else if (v > 100000LL) v = 100000LL;
                }
                v1be = v;
            }
        }
    }

    int64_t mult1 = sum + 100000LL;
    if (mult1 < 5000LL) mult1 = 5000LL;

    sl.carrier_ship = carrier_ship;
    sl.tmpl_ptr     = tmpl;
    sl.mod_keys_ptr = mk;
    sl.mod_cnt      = mc;
    sl.tick_ep      = ep;
    sl.mult1        = mult1;
    sl.val_1be      = v1be;

    *out_mult1 = mult1;
    return v1be;
}

bool InstallStrikeCraftUpdModCacheStub(uintptr_t fn_addr) {
    if (!fn_addr || !g_mod_def_db_slot) return false;
    const uintptr_t site_addr   = fn_addr + 0xB0u;   // 0x00919F80
    const uintptr_t resume_addr = fn_addr + 0x1A9u;  // 0x0091A079

    static constexpr uint8_t kSiteHead[9]   = { 0x4Cu, 0x8Bu, 0xA6u, 0x30u, 0x01u, 0x00u, 0x00u, 0x33u, 0xC9u };
    static constexpr uint8_t kResumeHead[8] = { 0x49u, 0x8Bu, 0x94u, 0x24u, 0x90u, 0x11u, 0x00u, 0x00u };
    uint8_t orig[9]{};
    uint8_t res_b[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig)) ||
        !perf_hook::SafeReadBytes(resume_addr, res_b, sizeof(res_b)) ||
        std::memcmp(orig, kSiteHead, sizeof(kSiteHead)) != 0 ||
        std::memcmp(res_b, kResumeHead, sizeof(kResumeHead)) != 0) {
        return false;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 80u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0xA6u; *p++ = 0x30u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u; // mov r12, [rsi+0x130]
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;               // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x30u;
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xF9u;               // mov rcx, r15
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE2u;               // mov rdx, r12
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xC0u;               // mov r8, rax
    *p++ = 0x4Cu; *p++ = 0x8Du; *p++ = 0x4Cu; *p++ = 0x24u; *p++ = 0x20u; // lea r9, [rsp+0x20]
    *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, HelperStrikeCraftMods
    const uint64_t fn_va = reinterpret_cast<uint64_t>(&HelperStrikeCraftMods);
    std::memcpy(p, &fn_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x4Cu; *p++ = 0x24u; *p++ = 0x20u; // mov rcx, [rsp+0x20]
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;               // mov rsp, rbx
    *p++ = 0x5Bu;
    if (!EmitRel32Jmp(p, resume_addr)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_StrikeCraftUpd_ModCache", site_addr, orig, 7u, stub);
}

bool InstallStrikeCraftMgrPrefetchStub(uintptr_t fn_addr) {
    if (!fn_addr) return false;
    const uintptr_t site_addr = fn_addr + 0x75u; // 0x0091D0E5
    static constexpr uint8_t kExpected[8] = { 0x48u, 0x8Bu, 0x45u, 0x10u, 0x41u, 0x8Bu, 0x14u, 0x04u };
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig)) ||
        std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) {
        return false;
    }

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x45u; *p++ = 0x10u; // mov rax, [rbp+0x10]
    *p++ = 0x49u; *p++ = 0x83u; *p++ = 0xFCu; *p++ = 0x10u; // cmp r12, 16
    uint8_t* jb_done = p;
    *p++ = 0x72u; *p++ = 0x00u;                             // jb .done
    *p++ = 0x42u; *p++ = 0x8Bu; *p++ = 0x4Cu; *p++ = 0x20u; *p++ = 0xF0u; // mov ecx, [rax + r12 - 16]
    *p++ = 0x81u; *p++ = 0xE1u; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0x00u; // and ecx, 0xffffff
    *p++ = 0x3Bu; *p++ = 0x4Fu; *p++ = 0x20u;               // cmp ecx, [rdi+0x20]
    uint8_t* jae_done = p;
    *p++ = 0x73u; *p++ = 0x00u;                             // jae .done
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x57u; *p++ = 0x18u; // mov rdx, [rdi+0x18]
    *p++ = 0x48u; *p++ = 0xC1u; *p++ = 0xE1u; *p++ = 0x04u; // shl rcx, 4
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x4Cu; *p++ = 0x0Au; *p++ = 0x08u; // prefetcht0 [rdx + rcx + 8]
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x4Cu; *p++ = 0x0Au; *p++ = 0x08u; // mov rcx, [rdx + rcx + 8]
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC9u;               // test rcx, rcx
    uint8_t* jz_done = p;
    *p++ = 0x74u; *p++ = 0x00u;                             // jz .done
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x09u;               // prefetcht0 [rcx]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x89u; *p++ = 0xC0u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; // prefetcht0 [rcx+0xc0]
    *p++ = 0x0Fu; *p++ = 0x18u; *p++ = 0x89u; *p++ = 0x40u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u; // prefetcht0 [rcx+0x140]
    jb_done[1]  = static_cast<uint8_t>(p - (jb_done + 2));
    jae_done[1] = static_cast<uint8_t>(p - (jae_done + 2));
    jz_done[1]  = static_cast<uint8_t>(p - (jz_done + 2));
    *p++ = 0x41u; *p++ = 0x8Bu; *p++ = 0x14u; *p++ = 0x04u; // mov edx, [r12 + rax]
    if (!EmitRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_StrikeCraftMgr_Prefetch4", site_addr, orig, sizeof(orig), stub);
}

// StrikeCraft ParallelFor Chunk=1 -> 16 (0x009218DC) + ParFor Worker 0x0A7B8A0
bool InstallStrikeCraftChunk16Patch(uintptr_t site_addr) {
    if (!site_addr) return false;
    static constexpr uint8_t kExpected[6] = { 0x41u, 0xB9u, 0x01u, 0x00u, 0x00u, 0x00u }; // mov r9d, 1
    static constexpr uint8_t kPatch[6]    = { 0x41u, 0xB9u, 0x10u, 0x00u, 0x00u, 0x00u }; // mov r9d, 16
    uint8_t orig[6]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig)) ||
        std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) {
        return false;
    }
    return eng::patch::InstallCodeBytesPatch("STELLARIS_StrikeCraft_Chunk16", site_addr, orig, kPatch, sizeof(kPatch));
}

using FnParForWorkerA7B8A0 = void(__fastcall*)(uint8_t* ctx);
using FnA7B8A0TlsCtxGet    = uint8_t*(__fastcall*)(void* reg);
using FnA7B8A0ElemCall     = void(__fastcall*)(uint8_t* elem_plus8, uint8_t* arg2, const uint8_t* obj);

FnParForWorkerA7B8A0  g_orig_parfor_worker_a7b8a0 = nullptr;
const int32_t*        g_a7b8a0_init_guard_ptr     = nullptr;
uint32_t              g_a7b8a0_tls_epoch_off      = 0x14u;
void*                 g_a7b8a0_tls_reg            = nullptr;
FnA7B8A0TlsCtxGet     g_a7b8a0_fn_tls_ctx         = nullptr;
const uint8_t* const* g_a7b8a0_pool_slot          = nullptr;
const uint8_t* const* g_a7b8a0_null_slot          = nullptr;
FnA7B8A0ElemCall      g_a7b8a0_fn_elem            = nullptr;

bool DecodeParForWorkerA7B8A0(uintptr_t fn_addr) noexcept {
    if (!fn_addr) return false;
    uint8_t buf[0x110u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    // Verify stride 0x70 (`48 6B C8 70`) and decode TLS guard/reg/fn/pool + null/callee 0-RVA
    size_t pos_ctx = 0u, pos_tail = 0u;
    bool has_stride70 = false;
    for (size_t i = 0x50u; i + 34u <= sizeof(buf); ++i) {
        if (!pos_ctx &&
            buf[i] == 0x39u && buf[i + 1u] == 0x05u &&
            buf[i + 6u] == 0x0Fu && buf[i + 7u] == 0x8Fu &&
            buf[i + 12u] == 0x48u && buf[i + 13u] == 0x8Du && buf[i + 14u] == 0x0Du &&
            buf[i + 19u] == 0xE8u &&
            buf[i + 24u] == 0x4Cu && buf[i + 25u] == 0x8Bu && buf[i + 26u] == 0x05u &&
            buf[i + 31u] == 0x89u && buf[i + 32u] == 0x58u && buf[i + 33u] == 0x10u) {
            pos_ctx = i;
        }
        if (pos_ctx && !has_stride70 && i > pos_ctx && i + 4u <= sizeof(buf) &&
            buf[i] == 0x48u && buf[i + 1u] == 0x6Bu && buf[i + 2u] == 0xC8u && buf[i + 3u] == 0x70u) {
            has_stride70 = true;
        }
        if (has_stride70 && !pos_tail && i + 24u <= sizeof(buf) &&
            buf[i] == 0x4Cu && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x05u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0x57u && buf[i + 10u] == 0x30u &&
            buf[i + 11u] == 0x48u && buf[i + 12u] == 0x83u && buf[i + 13u] == 0xC1u && buf[i + 14u] == 0x08u &&
            buf[i + 15u] == 0x48u && buf[i + 16u] == 0x8Bu && buf[i + 17u] == 0x52u && buf[i + 18u] == 0x08u &&
            buf[i + 19u] == 0xE8u) {
            pos_tail = i;
            break;
        }
    }
    if (!pos_ctx || !has_stride70 || !pos_tail) return false;

    // Decode TLS epoch offset from `B9 <imm32>` (`mov ecx, 0x14`) preceding pos_ctx
    uint32_t tls_off = 0x14u;
    for (size_t i = 0x30u; i + 5u < pos_ctx; ++i) {
        if (buf[i] == 0xB9u) {
            uint32_t cand = 0u;
            std::memcpy(&cand, buf + i + 1u, 4u);
            if (cand >= 0x08u && cand <= 0x200u) {
                tls_off = cand;
            }
        }
    }

    auto dec_rel = [&](size_t ins_off, size_t ins_len, size_t disp_off) noexcept -> uintptr_t {
        int32_t rel = 0;
        std::memcpy(&rel, buf + ins_off + disp_off, 4u);
        return static_cast<uintptr_t>(static_cast<intptr_t>(fn_addr + ins_off + ins_len) + rel);
    };

    g_a7b8a0_tls_epoch_off  = tls_off;
    g_a7b8a0_init_guard_ptr = reinterpret_cast<const int32_t*>(dec_rel(pos_ctx, 6u, 2u));
    g_a7b8a0_tls_reg        = reinterpret_cast<void*>(dec_rel(pos_ctx + 12u, 7u, 3u));
    g_a7b8a0_fn_tls_ctx     = reinterpret_cast<FnA7B8A0TlsCtxGet>(dec_rel(pos_ctx + 19u, 5u, 1u));
    g_a7b8a0_pool_slot      = reinterpret_cast<const uint8_t* const*>(dec_rel(pos_ctx + 24u, 7u, 3u));
    g_a7b8a0_null_slot      = reinterpret_cast<const uint8_t* const*>(dec_rel(pos_tail, 7u, 3u));
    g_a7b8a0_fn_elem        = reinterpret_cast<FnA7B8A0ElemCall>(dec_rel(pos_tail + 19u, 5u, 1u));
    return true;
}

void __fastcall DetourParForWorkerA7B8A0(uint8_t* ctx) noexcept {
    if (!ctx || !g_a7b8a0_init_guard_ptr || !g_a7b8a0_tls_reg ||
        !g_a7b8a0_fn_tls_ctx || !g_a7b8a0_pool_slot || !g_a7b8a0_null_slot || !g_a7b8a0_fn_elem) {
        g_orig_parfor_worker_a7b8a0(ctx);
        return;
    }

    // Ensure MSVC magic-static init of g_a7b8a0_tls_reg has completed before hoisting
    const uint8_t* const* tls_arr = reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58u));
    const int32_t tls_epoch = *reinterpret_cast<const int32_t*>(tls_arr[0] + g_a7b8a0_tls_epoch_off);
    if (*g_a7b8a0_init_guard_ptr > tls_epoch) {
        g_orig_parfor_worker_a7b8a0(ctx);
        return;
    }

    const int32_t total = *reinterpret_cast<const int32_t*>(ctx + 0x18u);
    const int32_t chunk = *reinterpret_cast<const int32_t*>(ctx + 0x20u);
    int32_t idx = static_cast<int32_t>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(ctx), static_cast<long>(chunk)));
    if (idx >= total) return;

    // Hoist per-thread TLS ctx lookup, pool metadata, array base, and arg2 ONCE per worker call!
    uint8_t* const tls_ctx = g_a7b8a0_fn_tls_ctx(g_a7b8a0_tls_reg);
    const uint8_t* const arr_hdr = *reinterpret_cast<const uint8_t* const*>(ctx + 0x28u);
    uint8_t* const arr_base      = arr_hdr ? *reinterpret_cast<uint8_t* const*>(arr_hdr + 8u) : nullptr;
    const uint8_t* const arg2_h  = *reinterpret_cast<const uint8_t* const*>(ctx + 0x30u);
    uint8_t* const arg2          = arg2_h ? *reinterpret_cast<uint8_t* const*>(arg2_h + 8u) : nullptr;
    const uint8_t* const pool    = *g_a7b8a0_pool_slot;
    const uint32_t pool_cnt      = pool ? *reinterpret_cast<const uint32_t*>(pool + 0x20u) : 0u;
    const uint8_t* const pool_a  = pool ? *reinterpret_cast<const uint8_t* const*>(pool + 0x18u) : nullptr;
    const uint8_t* const null_o  = *g_a7b8a0_null_slot;

    for (;;) {
        const int32_t end = (idx + chunk < total) ? (idx + chunk) : total;
        for (; idx < end; ++idx) {
            if (tls_ctx) *reinterpret_cast<int32_t*>(tls_ctx + 0x10u) = idx;
            uint8_t* const elem = arr_base + static_cast<size_t>(idx) * 0x70u;

            // 2-ahead prefetch of next-next element (both cache lines) and its resolved pool object
            if (idx + 2 < end) {
                const uint8_t* const pf_elem = elem + 2u * 0x70u;
                _mm_prefetch(reinterpret_cast<const char*>(pf_elem), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf_elem) + 0x40, _MM_HINT_T0);
                if (pool_a) {
                    const uint32_t pf_i = (*reinterpret_cast<const uint32_t*>(pf_elem)) & 0xFFFFFFu;
                    if (pf_i < pool_cnt) {
                        const uint8_t* const pf_o = *reinterpret_cast<const uint8_t* const*>(
                            pool_a + static_cast<size_t>(pf_i) * 16u + 8u);
                        if (pf_o) _mm_prefetch(reinterpret_cast<const char*>(pf_o), _MM_HINT_T0);
                    }
                }
            }

            const uint8_t* obj = null_o;
            if (pool_a) {
                const uint32_t h  = *reinterpret_cast<const uint32_t*>(elem);
                const uint32_t pi = h & 0xFFFFFFu;
                if (pi < pool_cnt) {
                    const uint8_t* const cand = *reinterpret_cast<const uint8_t* const*>(
                        pool_a + static_cast<size_t>(pi) * 16u + 8u);
                    if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x20u) == h) {
                        obj = cand;
                    }
                }
            }
            g_a7b8a0_fn_elem(elem + 8u, arg2, obj);
        }

        if (end == total) break;
        idx = static_cast<int32_t>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(ctx), static_cast<long>(chunk)));
        if (idx >= total) break;
    }
}

// CShip::RepairUpdate (0x00DB36A0) Undamaged Non-Decaying Fast-Exit
struct ShipRepairFleetTls {
    uint32_t       ep        = 0u;
    uint32_t       fid       = 0xFFFFFFFFu;
    const uint8_t* fleet     = nullptr;
    uint8_t        is_decay  = 0u;
    uint8_t        pad[7]{};
};
thread_local ShipRepairFleetTls t_ship_repair_tls;

void __fastcall DetourShipRepairUpd(uint8_t* ship) {
    if (!ship || !g_fleet_pool_slot || !g_null_fleet_slot) {
        g_orig_ship_repair_upd(ship);
        return;
    }

    // Check docked/starbase repair timestamp first (0x00DB385C: [ship+0xD98] != 0)
    if (*reinterpret_cast<const int32_t*>(ship + 0xD98u) != 0) {
        g_orig_ship_repair_upd(ship);
        return;
    }

    // Check fleet decay state {5, 6, 9} with pool-validated TLS cache
    const uint32_t fid = *reinterpret_cast<const uint32_t*>(ship + 0xA58u);
    const uint32_t ep  = g_deep_epoch.load(std::memory_order_relaxed);
    auto& rt = t_ship_repair_tls;
    const uint8_t* const cand = ValidateFleetInPool(fid);
    bool is_decay = false;
    if (cand && rt.ep == ep && rt.fid == fid && rt.fleet == cand) {
        is_decay = (rt.is_decay != 0u);
    } else {
        const uint8_t* fleet = cand ? cand : *g_null_fleet_slot;
        if (!fleet) {
            g_orig_ship_repair_upd(ship);
            return;
        }
        const uint8_t st = fleet[0x1280u];
        is_decay = (st == 5u || st == 6u || st == 9u);
        rt.ep       = ep;
        rt.fid      = fid;
        rt.fleet    = fleet;
        rt.is_decay = is_decay ? 1u : 0u;
    }
    if (is_decay) {
        g_orig_ship_repair_upd(ship);
        return;
    }

    // Hull regen check (matches 0x00DB4004 -> 0x00DCC660)
    const int64_t hull_rate = *reinterpret_cast<const int64_t*>(ship + 0x1028u);
    if (hull_rate != 0LL) {
        const int64_t max_h = *reinterpret_cast<const int64_t*>(ship + 0xFB8u);
        if (max_h != 0LL) {
            const int64_t cur_h = *reinterpret_cast<const int64_t*>(ship + 0xB00u);
            const bool need_h = (hull_rate > 0LL) ? (cur_h < max_h) : (cur_h > 100000LL);
            if (need_h) {
                g_orig_ship_repair_upd(ship);
                return;
            }
        }
    }

    const uint32_t f510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
    const bool disabled_510 = (((f510 >> 5u) & 1u) != 0u) || (((f510 >> 8u) & 1u) != 0u);
    if (!disabled_510) {
        // Armor regen check (matches 0x00DB4148..0x00DB4186, max_armor = Mul1e5Exact(0xFC8, 0xFD8))
        const int64_t armor_rate = *reinterpret_cast<const int64_t*>(ship + 0x1030u);
        if (armor_rate != 0LL) {
            const int64_t max_a = stellaris_sim::Mul1e5Exact(
                *reinterpret_cast<const int64_t*>(ship + 0xFC8u),
                *reinterpret_cast<const int64_t*>(ship + 0xFD8u));
            if (max_a != 0LL) {
                const int64_t cur_a = *reinterpret_cast<const int64_t*>(ship + 0xB10u);
                const bool need_a = (armor_rate > 0LL) ? (cur_a < max_a) : (cur_a > 100000LL);
                if (need_a) {
                    g_orig_ship_repair_upd(ship);
                    return;
                }
            }
        }

        // Shield regen check (matches 0x00DB4209..0x00DB4225)
        if (*reinterpret_cast<const int64_t*>(ship + 0xB08u) < *reinterpret_cast<const int64_t*>(ship + 0xFC0u) &&
            *reinterpret_cast<const int32_t*>(ship + 0xB1Cu) <= 0) {
            g_orig_ship_repair_upd(ship);
            return;
        }
    }

    // Undamaged & non-decaying: exact match with 0x00DB442B (`sil == 0` -> clear bit 0 of [ship+0x510])
    if ((f510 & 1u) != 0u) {
        *reinterpret_cast<uint32_t*>(ship + 0x510u) = f510 & ~1u;
    }
}

// CPlanet::DailyUpdate (0x00F28FA0) — Single FleetPool Resolve + SSE2 u16 Flag Scan
uint8_t __fastcall HelperPlanetDailyFleetCheck(uint8_t* planet) noexcept {
    if (!planet || !g_fleet_pool_slot || !g_null_fleet_slot) return 0u;
    int32_t cnt = *reinterpret_cast<const int32_t*>(planet + 0x55Cu);
    if (cnt <= 0) return 0u;
    uint32_t* arr = *reinterpret_cast<uint32_t**>(planet + 0x550u);
    if (!arr) return 0u;

    const uint32_t planet_id = *reinterpret_cast<const uint32_t*>(planet + 0x18u);
    uint8_t dirty = 0u;
    for (int32_t i = cnt - 1; i >= 0; --i) {
        const uint32_t fid = arr[i];
        const uint8_t* fleet = ResolveObjByPool(g_fleet_pool_slot, g_null_fleet_slot, fid, 0x30u);
        if (!fleet) continue;
        const uint8_t* f_iface = fleet + 0x18u;
        const uintptr_t f_vt   = *reinterpret_cast<const uintptr_t*>(f_iface);
        const uintptr_t f_v4   = *reinterpret_cast<const uintptr_t*>(f_vt + 0x20u);
        const bool valid = (g_icf_ret_true_va && f_v4 == g_icf_ret_true_va)
            ? true
            : (reinterpret_cast<FnIsValidVfn>(f_v4)(f_iface) != 0u);
        if (!valid) continue;

        const uint32_t orbit_pid = (fleet[0x67Cu] == 1u)
            ? *reinterpret_cast<const uint32_t*>(fleet + 0x678u)
            : 0xFFFFFFFFu;
        if (orbit_pid != planet_id) {
            arr[i] = 0xFFFFFFFFu;
            dirty = 1u;
        }
    }
    return dirty;
}

uint32_t InstallPlanetDailyUpdPatches(uintptr_t fn_addr) {
    if (!fn_addr) return 0u;
    uint32_t patched = 0u;

    // Patch 1: Eliminate duplicate g_CFleetPool lookup at 0x00F28FD0..0x00F290BE
    if (g_fleet_pool_slot && g_null_fleet_slot) {
        const uintptr_t site1   = fn_addr + 0x30u;  // 0x00F28FD0
        const uintptr_t resume1 = fn_addr + 0x11Eu; // 0x00F290BE
        static constexpr uint8_t kExp1[9] = { 0x8Bu, 0xB3u, 0x5Cu, 0x05u, 0x00u, 0x00u, 0x83u, 0xEEu, 0x01u };
        static constexpr uint8_t kRes1[5] = { 0x45u, 0x84u, 0xF6u, 0x74u, 0x0Cu };
        uint8_t o1[9]{}, r1[5]{};
        if (perf_hook::SafeReadBytes(site1, o1, sizeof(o1)) &&
            perf_hook::SafeReadBytes(resume1, r1, sizeof(r1)) &&
            std::memcmp(o1, kExp1, sizeof(kExp1)) == 0 &&
            std::memcmp(r1, kRes1, sizeof(kRes1)) == 0) {
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site1, 64u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                *p++ = 0x56u;
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE6u;               // mov rsi, rsp
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xD9u;               // mov rcx, rbx
                *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, HelperPlanetDailyFleetCheck
                const uint64_t fn_va = reinterpret_cast<uint64_t>(&HelperPlanetDailyFleetCheck);
                std::memcpy(p, &fn_va, 8u); p += 8u;
                *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF4u;               // mov rsp, rsi
                *p++ = 0x5Eu;
                *p++ = 0x41u; *p++ = 0x88u; *p++ = 0xC6u;               // mov r14b, al
                if (EmitRel32Jmp(p, resume1) &&
                    perf_hook::InstallRawNear5Jump("STELLARIS_PlanetDaily_SingleFleetPool", site1, o1, 6u, stub)) {
                    ++patched;
                }
            }
        }
    }

    // Patch 2: Replace scalar u16 flag scan at 0x00F2911B with baseline SSE2 FindUint16KeySse2
    {
        const uintptr_t jle_addr = fn_addr + 0x175u; // 0x00F29115 (`0F 8E <rel32>`)
        const uintptr_t site2    = fn_addr + 0x17Bu; // 0x00F2911B (`4C 8B D1 41 8B D4 48 8B 8B 18 02 00 00`)
        const uintptr_t hit_tgt  = fn_addr + 0x1ABu; // 0x00F2914B (`44 3B 8B 40 05 00 00`)
        uint8_t jle_b[6]{}, o2[13]{}, h2[7]{};
        static constexpr uint8_t kExp2[13] = {
            0x4Cu, 0x8Bu, 0xD1u, 0x41u, 0x8Bu, 0xD4u,
            0x48u, 0x8Bu, 0x8Bu, 0x18u, 0x02u, 0x00u, 0x00u
        };
        static constexpr uint8_t kHit2[7] = { 0x44u, 0x3Bu, 0x8Bu, 0x40u, 0x05u, 0x00u, 0x00u };
        if (perf_hook::SafeReadBytes(jle_addr, jle_b, sizeof(jle_b)) &&
            perf_hook::SafeReadBytes(site2, o2, sizeof(o2)) &&
            perf_hook::SafeReadBytes(hit_tgt, h2, sizeof(h2)) &&
            jle_b[0] == 0x0Fu && jle_b[1] == 0x8Eu &&
            std::memcmp(o2, kExp2, sizeof(kExp2)) == 0 &&
            std::memcmp(h2, kHit2, sizeof(kHit2)) == 0) {
            int32_t jle_rel = 0;
            std::memcpy(&jle_rel, jle_b + 2u, 4u);
            const uintptr_t miss_tgt = jle_addr + 6u + static_cast<intptr_t>(jle_rel);
            bool is_near = false;
            uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site2, 80u, &is_near));
            if (stub && is_near) {
                uint8_t* p = stub;
                *p++ = 0x56u;
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE6u;               // mov rsi, rsp
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
                *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
                *p++ = 0x89u; *p++ = 0xCAu;                             // mov edx, ecx
                *p++ = 0x44u; *p++ = 0x0Fu; *p++ = 0xB7u; *p++ = 0xC0u; // movzx r8d, ax
                *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x8Bu;
                *p++ = 0x18u; *p++ = 0x02u; *p++ = 0x00u; *p++ = 0x00u; // mov rcx, [rbx+0x218]
                *p++ = 0x48u; *p++ = 0xB8u;                             // movabs rax, FindUint16KeySse2
                const uint64_t fn_va = reinterpret_cast<uint64_t>(&stellaris_sim::FindUint16KeySse2);
                std::memcpy(p, &fn_va, 8u); p += 8u;
                *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
                *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF4u;               // mov rsp, rsi
                *p++ = 0x5Eu;
                *p++ = 0x41u; *p++ = 0xB9u; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0xFFu; // mov r9d, -1
                *p++ = 0x84u; *p++ = 0xC0u;                             // test al, al
                if (EmitRel32Jcc(p, 0x84u, miss_tgt) &&
                    EmitRel32Jmp(p, hit_tgt) &&
                    perf_hook::InstallRawNear5Jump("STELLARIS_PlanetDaily_FlagSse2", site2, o2, 6u, stub)) {
                    ++patched;
                }
            }
        }
    }

    return patched;
}

bool InitDeepAccel(uintptr_t host_base, const DeepAccelConfig& cfg) {
    g_host_base = host_base;
    g_main_tid  = GetCurrentThreadId();
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;

    if (s.rva_mod_def_db_ptr)       g_mod_def_db_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_mod_def_db_ptr);
    if (s.rva_mod_def_db_cnt)       g_mod_def_cnt_slot  = reinterpret_cast<const int32_t*>(host_base + s.rva_mod_def_db_cnt);
    if (s.rva_gamestate_ptr)        g_gamestate_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_gamestate_ptr);
    if (s.rva_gamerules_ptr)        g_gamerules_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_gamerules_ptr);
    if (s.rva_galactic_obj_db)      g_galactic_db_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_galactic_obj_db);
    if (s.rva_invalid_galactic_obj) g_invalid_gal_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_invalid_galactic_obj);
    if (s.rva_observer_flag)        g_observer_flag_ptr = reinterpret_cast<const uint8_t*>(host_base + s.rva_observer_flag);
    if (s.rva_site_pool_ptr)        g_site_pool_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_site_pool_ptr);
    if (s.rva_null_site_ptr)        g_null_site_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_site_ptr);
    if (s.rva_fleet_pool_ptr)       g_fleet_pool_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_fleet_pool_ptr);
    if (s.rva_null_fleet_ptr)       g_null_fleet_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_fleet_ptr);
    if (s.rva_ship_pool_ptr)        g_ship_pool_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_ship_pool_ptr);
    if (s.rva_null_ship_ptr)        g_null_ship_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_ship_ptr);
    if (s.rva_country_pool_ptr)     g_country_pool_slot = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_country_pool_ptr);
    if (s.rva_null_country_ptr)     g_null_country_slot = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_country_ptr);

    // Decode read-only AI ParallelUpdate active flag (0-RVA from 0x00C93680: `C6 05 <disp32> 01`)
    if (s.rva_ai_par_update_fn) {
        const uintptr_t ai_va = host_base + s.rva_ai_par_update_fn;
        uint8_t ai_b[0x50u]{};
        if (perf_hook::SafeReadBytes(ai_va, ai_b, sizeof(ai_b))) {
            for (size_t i = 0x20u; i + 7u <= sizeof(ai_b); ++i) {
                if (ai_b[i] == 0xC6u && ai_b[i + 1u] == 0x05u && ai_b[i + 6u] == 0x01u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, ai_b + i + 2u, 4u);
                    g_ai_par_active_flag = reinterpret_cast<const uint8_t*>(ai_va + i + 7u + static_cast<intptr_t>(rel));
                    break;
                }
            }
        }
    }

    if (s.rva_can_force_see_fn)     g_fn_can_force_see    = reinterpret_cast<FnCanForceSee>(host_base + s.rva_can_force_see_fn);
    if (s.rva_force_vis_insert_fn)  g_fn_force_vis_insert = reinterpret_cast<FnForceVisInsert>(host_base + s.rva_force_vis_insert_fn);
    if (s.rva_econ_mod_twin)        g_fn_strike_craft_upd = reinterpret_cast<FnStrikeCraftUpd>(host_base + s.rva_econ_mod_twin);
    if (s.rva_cmod_res_keys_fn)     g_fn_cmod_res_keys    = reinterpret_cast<FnCModReserve>(host_base + s.rva_cmod_res_keys_fn);
    if (s.rva_cmod_res_vals_fn)     g_fn_cmod_res_vals    = reinterpret_cast<FnCModReserve>(host_base + s.rva_cmod_res_vals_fn);
    if (s.rva_vec2_div_fn)          g_fn_vec2_div         = reinterpret_cast<FnVec2Div>(host_base + s.rva_vec2_div_fn);
    if (s.rva_icf_ret_true_fn)      g_icf_ret_true_va     = host_base + s.rva_icf_ret_true_fn;

    if (s.econ_twin_mod_id)         g_hangar_mod_id_bf    = s.econ_twin_mod_id;
    if (s.econ_mod_id_a)            g_hangar_mod_id_a     = s.econ_mod_id_a;
    if (s.econ_mod_id_b)            g_hangar_mod_id_b     = s.econ_mod_id_b;
    if (s.off_econ_min_val)         g_hangar_off_min      = s.off_econ_min_val;
    if (s.off_econ_flag_a)          g_hangar_off_flag_a   = s.off_econ_flag_a;
    if (s.off_econ_flag_b)          g_hangar_off_flag_b   = s.off_econ_flag_b;

    bool any_ok = false;

    auto hook_fn = [&](const char* name, uint32_t rva, uint8_t near_len, void* detour, void** orig_out) -> bool {
        if (!rva || near_len < 5u) return false;
        const uintptr_t addr = host_base + rva;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        return eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, orig_out);
    };

    // Auto Ship Designer 7.8s Freeze Eliminator + AutoFillDesign worker-thread scope
    if (cfg.ship_design_turbo) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_Scope", s.rva_rebuild_designs, s.near_rebuild_designs,
                    reinterpret_cast<void*>(&DetourRebuildDesigns), &orig)) {
            g_orig_rebuild_designs = reinterpret_cast<FnRebuildDesigns>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_AutoFillScope", s.rva_ship_autofill_design_fn, s.near_ship_autofill_design_fn,
                    reinterpret_cast<void*>(&DetourAutoFillDesign), &orig)) {
            g_orig_autofill_design = reinterpret_cast<FnAutoFillDesign>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_CreateMilScope", s.rva_create_mil_design_fn, s.near_create_mil_design_fn,
                    reinterpret_cast<void*>(&DetourCreateMilDesign), &orig)) {
            g_orig_create_mil_design = reinterpret_cast<FnCreateMilDesign>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_InitScope", s.rva_init_ship_design_fn, s.near_init_ship_design_fn,
                    reinterpret_cast<void*>(&DetourInitShipDesign), &orig)) {
            g_orig_init_ship_design = reinterpret_cast<FnInitShipDesign>(orig);
            ++cnt;
        }
        if (s.rva_comp_db_get_tmpl_fn && s.near_comp_db_get_tmpl_fn >= 5u &&
            DecodeCompDbGetTmplHelpers(host_base + s.rva_comp_db_get_tmpl_fn, s.rva_mmh3_oneshot_fn)) {
            orig = nullptr;
            if (hook_fn("STELLARIS_CompDb_GetTemplateO1", s.rva_comp_db_get_tmpl_fn, s.near_comp_db_get_tmpl_fn,
                        reinterpret_cast<void*>(&DetourCompDbGetTmpl), &orig)) {
                g_orig_comp_db_get_tmpl = reinterpret_cast<FnCompDbGetTmpl>(orig);
                ++cnt;
            }
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_PickBestWepFakeDb", s.rva_pick_best_wep_fn, s.near_pick_best_wep_fn,
                    reinterpret_cast<void*>(&DetourPickBestWeapon), &orig)) {
            g_orig_pick_best_wep = reinterpret_cast<FnPickBestWep>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_PickBestUtilFakeDb", s.rva_ship_wep_ratios_fn, s.near_ship_wep_ratios_fn,
                    reinterpret_cast<void*>(&DetourPickBestUtility), &orig)) {
            g_orig_pick_best_util = reinterpret_cast<FnPickBestUtil>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_AiWeightMemo", s.rva_comp_eval_ai_weight, s.near_comp_eval_ai_weight,
                    reinterpret_cast<void*>(&DetourCompEvalAiWeight), &orig)) {
            g_orig_comp_eval_weight = reinterpret_cast<FnCompEvalAiWeight>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_PrereqMemo", s.rva_comp_has_prereqs, s.near_comp_has_prereqs,
                    reinterpret_cast<void*>(&DetourCompHasPrereqs), &orig)) {
            g_orig_comp_has_prereqs = reinterpret_cast<FnCompHasPrereqs>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (hook_fn("STELLARIS_ShipDesign_CompPotMemo", s.rva_comp_design_pot_fn, s.near_comp_design_pot_fn,
                    reinterpret_cast<void*>(&DetourCompDesignPot), &orig)) {
            g_orig_comp_design_pot = reinterpret_cast<FnCompDesignPot>(orig);
            ++cnt;
        }
        if (s.rva_pick_wep_site && s.rva_pick_wep_skip_tgt && s.rva_comp_eval_ai_weight && s.rva_comp_can_equip &&
            InstallPickBestWeaponReorderStub(host_base + s.rva_pick_wep_site,
                                             host_base + s.rva_pick_wep_skip_tgt,
                                             host_base + s.rva_comp_eval_ai_weight,
                                             host_base + s.rva_comp_can_equip)) {
            ++cnt;
        }
        g_stats.ship_design_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CTokenDatabase::GetOrCreateToken 64-entry TLS hash cache
    if (cfg.tok_get_or_create_cache && s.rva_tok_get_or_create_fn && s.near_tok_get_or_create_fn >= 5u) {
        void* orig = nullptr;
        if (hook_fn("STELLARIS_TokGetOrCreate_Tls", s.rva_tok_get_or_create_fn, s.near_tok_get_or_create_fn,
                    reinterpret_cast<void*>(&DetourTokGetOrCreate), &orig)) {
            g_orig_tok_get_or_create = reinterpret_cast<FnTokGetOrCreate>(orig);
            g_stats.tok_create_hooked = true;
            any_ok = true;
        }
    }

    // Sensor / Visibility 4-in-1 Turbo
    if (cfg.sensor_visibility_turbo) {
        uint32_t cnt = 0u;
        if (g_gamestate_slot && g_gamerules_slot && g_galactic_db_slot && g_invalid_gal_slot &&
            g_fn_can_force_see && g_fn_force_vis_insert &&
            s.rva_vis_fleets_storm_site && s.rva_vis_fleets_storm_done &&
            InstallVisFleetsStormHoistStub(host_base + s.rva_vis_fleets_storm_site,
                                           host_base + s.rva_vis_fleets_storm_done)) {
            ++cnt;
        }
        if (s.rva_cansee_forcevis_site && s.rva_cansee_forcevis_skip &&
            InstallCanSeeForceVisEmptyGuard(host_base + s.rva_cansee_forcevis_site,
                                            host_base + s.rva_cansee_forcevis_skip)) {
            ++cnt;
        }
        void* orig = nullptr;
        if (g_observer_flag_ptr &&
            hook_fn("STELLARIS_CanSeeSystem_Fast", s.rva_cansee_sys_fn, s.near_cansee_sys_fn,
                    reinterpret_cast<void*>(&DetourCanSeeSystem), &orig)) {
            g_orig_cansee_sys = reinterpret_cast<FnCanSeeSys>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (g_observer_flag_ptr && g_site_pool_slot && g_null_site_slot && g_invalid_gal_slot &&
            hook_fn("STELLARIS_GetSysIntel_Fast", s.rva_get_sys_intel_fn, s.near_get_sys_intel_fn,
                    reinterpret_cast<void*>(&DetourGetSystemIntelLevel), &orig)) {
            g_orig_get_sys_intel = reinterpret_cast<FnGetSysIntel>(orig);
            ++cnt;
        }
        if (s.rva_sysacc_dbl_intel_jb && InstallSysAccDoubleIntelPatch(host_base + s.rva_sysacc_dbl_intel_jb)) {
            ++cnt;
        }
        g_stats.sensor_vis_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CEconomicCategory::TryGetTriggeredModifier + 4 caller secondary linear scans
    if (cfg.econ_triggered_mod_simd) {
        uint32_t cnt = 0u;
        if (s.rva_econ_trig_scan_site && s.rva_econ_trig_hit_tgt && s.rva_econ_trig_miss_tgt &&
            InstallEconTrigScanStub(host_base + s.rva_econ_trig_scan_site,
                                    host_base + s.rva_econ_trig_hit_tgt,
                                    host_base + s.rva_econ_trig_miss_tgt)) {
            ++cnt;
        }
        for (uint32_t i = 0u; i < s.econ_caller2_count; ++i) {
            if (s.econ_caller2_sites[i] && InstallEconCaller2ScanStub(host_base + s.econ_caller2_sites[i])) {
                ++cnt;
            }
        }
        g_stats.econ_trig_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CShip::UpdateWeaponAndHangarComponents fast-path + 0-hangar table + Loop 2 ship update prefetch
    if (cfg.ship_wep_hangar_fast && g_fleet_pool_slot && g_null_fleet_slot && g_fn_strike_craft_upd) {
        void* orig = nullptr;
        if (hook_fn("STELLARIS_ShipWepHangar_Fast", s.rva_ship_wep_hangar_fn, s.near_ship_wep_hangar_fn,
                    reinterpret_cast<void*>(&DetourShipWepHangar), &orig)) {
            g_orig_ship_wep_hangar = reinterpret_cast<FnShipWepHangar>(orig);
            g_stats.ship_wep_hooked = true;
            any_ok = true;

            // Install 0-hangar invalidators FIRST before enabling 0-hangar fast-skip table
            if (s.rva_ship_set_design_fn && s.near_ship_set_design_fn >= 5u &&
                s.rva_compset_clear_fn && s.near_compset_clear_fn >= 5u) {
                void* orig_sd = nullptr;
                void* orig_cc = nullptr;
                const bool ok_sd = hook_fn("STELLARIS_ShipWepHangar_InvalSetDesign",
                                           s.rva_ship_set_design_fn, s.near_ship_set_design_fn,
                                           reinterpret_cast<void*>(&DetourShipSetDesign), &orig_sd);
                const bool ok_cc = hook_fn("STELLARIS_ShipWepHangar_InvalCompSetClear",
                                           s.rva_compset_clear_fn, s.near_compset_clear_fn,
                                           reinterpret_cast<void*>(&DetourCompSetClear), &orig_cc);
                if (ok_sd) g_orig_ship_set_design = reinterpret_cast<FnShipSetDesign>(orig_sd);
                if (ok_cc) g_orig_compset_clear   = reinterpret_cast<FnCompSetClear>(orig_cc);
                if (ok_sd && ok_cc) {
                    std::memset(g_zero_hangar_bits, 0, sizeof(g_zero_hangar_bits));
                    g_zero_hangar_ready.store(true, std::memory_order_release);
                }
            }
        }
    }
    if (cfg.loop2_ship_prefetch && s.rva_loop2_ship_upd_site && s.rva_loop2_ships_arr_ptr) {
        if (InstallLoop2ShipPrefetchStub(host_base + s.rva_loop2_ship_upd_site,
                                         host_base + s.rva_loop2_ships_arr_ptr)) {
            g_stats.loop2_prefetch_patched = true;
            any_ok = true;
        }
        if (s.rva_arr_clear_zero_fn && s.near_arr_clear_zero_fn >= 5u) {
            if (InstallArrClearZeroLeafStub(host_base + s.rva_arr_clear_zero_fn, s.near_arr_clear_zero_fn)) {
                any_ok = true;
            }
        }
    }

    // CollectFleetAuraSources O(F*S^2) -> O(F*S)
    if (cfg.aura_sources_dedup_o1 && s.rva_aura_arr30_scan_site && s.rva_aura_arr30_dup_tgt && s.rva_aura_arr30_new_tgt) {
        if (InstallAuraDedupStub(host_base + s.rva_aura_arr30_scan_site,
                                 host_base + s.rva_aura_arr30_dup_tgt,
                                 host_base + s.rva_aura_arr30_new_tgt)) {
            g_stats.aura_dedup_patched = true;
            any_ok = true;
        }
    }

    // CModifier::CopyScaled L1 bitset + branchless register copy
    if (cfg.cmod_copy_scaled_fast && g_mod_def_db_slot && g_mod_def_cnt_slot && g_fn_cmod_res_keys && g_fn_cmod_res_vals) {
        void* orig = nullptr;
        if (hook_fn("STELLARIS_CMod_CopyScaled_Fast", s.rva_cmod_copy_scaled_fn, s.near_cmod_copy_scaled_fn,
                    reinterpret_cast<void*>(&DetourCModCopyScaled), &orig)) {
            g_orig_cmod_copy_scaled = reinterpret_cast<FnCModCopyScaled>(orig);
            g_stats.cmod_copy_hooked = true;
            any_ok = true;
        }
    }

    // CCountry::GetOpinionOf read-only ParallelFor worker + main-thread scoped cache
    if (cfg.opinion_worker_cache) {
        void* orig = nullptr;
        if (hook_fn("STELLARIS_GetOpinionOf_Cache", s.rva_get_opinion_of_fn, s.near_get_opinion_of_fn,
                    reinterpret_cast<void*>(&DetourGetOpinionOf), &orig)) {
            g_orig_get_opinion_of = reinterpret_cast<FnGetOpinionOf>(orig);
            g_stats.opinion_hooked = true;
            any_ok = true;

            if (cfg.opinion_main_scoped) {
                uint32_t sc = 0u;
                // Hook mutator invalidators FIRST so FocusDailyUpdate never runs without instant invalidation
                bool mut_ok = true;
                if (s.rva_focus_finish_card_fn && s.near_focus_finish_card_fn >= 5u) {
                    orig = nullptr;
                    if (hook_fn("STELLARIS_Opinion_FocusFinishInval", s.rva_focus_finish_card_fn, s.near_focus_finish_card_fn,
                                reinterpret_cast<void*>(&DetourFocusFinishCard), &orig)) {
                        g_orig_focus_finish_card = reinterpret_cast<FnFocusCardMut>(orig);
                        ++sc;
                    } else {
                        mut_ok = false;
                    }
                } else {
                    mut_ok = false;
                }
                if (s.rva_focus_refresh_cards_fn && s.near_focus_refresh_cards_fn >= 5u) {
                    orig = nullptr;
                    if (hook_fn("STELLARIS_Opinion_FocusRefreshInval", s.rva_focus_refresh_cards_fn, s.near_focus_refresh_cards_fn,
                                reinterpret_cast<void*>(&DetourFocusRefreshCards), &orig)) {
                        g_orig_focus_refresh_cards = reinterpret_cast<FnFocusCardMut>(orig);
                        ++sc;
                    } else {
                        mut_ok = false;
                    }
                } else {
                    mut_ok = false;
                }
                if (mut_ok && s.rva_focus_daily_upd_fn && s.near_focus_daily_upd_fn >= 5u) {
                    orig = nullptr;
                    if (hook_fn("STELLARIS_Opinion_FocusDailyScope", s.rva_focus_daily_upd_fn, s.near_focus_daily_upd_fn,
                                reinterpret_cast<void*>(&DetourFocusDailyUpd), &orig)) {
                        g_orig_focus_daily_upd = reinterpret_cast<FnFocusDailyUpd>(orig);
                        ++sc;
                    }
                }
                if (s.rva_ai_strat_war_fn && s.near_ai_strat_war_fn >= 5u) {
                    orig = nullptr;
                    if (hook_fn("STELLARIS_Opinion_AiStratWarScope", s.rva_ai_strat_war_fn, s.near_ai_strat_war_fn,
                                reinterpret_cast<void*>(&DetourAiStratWar), &orig)) {
                        g_orig_ai_strat_war = reinterpret_cast<FnAiStratWar>(orig);
                        ++sc;
                    }
                }
                g_stats.opinion_scope_hooks = sc;
            }
        }
    }

    // CCountry::UpdateCasusBelli loop-invariant hoist + O(1) dedup
    if (cfg.casus_belli_fast) {
        uint32_t cnt = 0u;
        bool hoist_ok = false;
        if (s.rva_cb_loop_entry_site && s.rva_cb_loop_exit_tgt &&
            InstallCbLoopHoistStub(host_base + s.rva_cb_loop_entry_site, host_base + s.rva_cb_loop_exit_tgt)) {
            hoist_ok = true;
            ++cnt;
        }
        // Only install O(1) dedup when loop-entry generation bumper is active (guarantees 0 ABA staleness).
        if (hoist_ok && s.rva_cb_dedup_site && s.rva_cb_dedup_dup_tgt && s.rva_cb_dedup_new_tgt &&
            InstallCbDedupStub(host_base + s.rva_cb_dedup_site,
                               host_base + s.rva_cb_dedup_dup_tgt,
                               host_base + s.rva_cb_dedup_new_tgt)) {
            ++cnt;
        }
        g_stats.cb_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // MurmurHash3 one-shot + twin 16B dirty-hash sites
    if (cfg.murmur3_dirty_hash_fast) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (hook_fn("STELLARIS_Murmur3_OneShot", s.rva_mmh3_oneshot_fn, s.near_mmh3_oneshot_fn,
                    reinterpret_cast<void*>(&DetourMmh3OneShot), &orig)) {
            g_orig_mmh3_oneshot = reinterpret_cast<FnMmh3OneShot>(orig);
            ++cnt;
        }
        if (s.rva_dirty_hash_site_a && s.rva_dirty_hash_done_a &&
            InstallDirtyHash16BStub("STELLARIS_DirtyHash16B_A",
                                    host_base + s.rva_dirty_hash_site_a,
                                    host_base + s.rva_dirty_hash_done_a)) {
            ++cnt;
        }
        if (s.rva_dirty_hash_site_b && s.rva_dirty_hash_done_b &&
            InstallDirtyHash16BStub("STELLARIS_DirtyHash16B_B",
                                    host_base + s.rva_dirty_hash_site_b,
                                    host_base + s.rva_dirty_hash_done_b)) {
            ++cnt;
        }
        g_stats.murmur3_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CFixedPoint::SinTaylor 12-cycle branchless magic multiply
    if (cfg.sin_taylor_fast) {
        void* orig = nullptr;
        if (hook_fn("STELLARIS_SinTaylor_Fast", s.rva_sin_taylor_fn, s.near_sin_taylor_fn,
                    reinterpret_cast<void*>(&DetourSinTaylor), &orig)) {
            g_orig_sin_taylor = reinterpret_cast<FnSinTaylor>(orig);
            g_stats.sin_taylor_hooked = true;
            any_ok = true;
        }
    }

    // CFleetCombat::Update peaceful fast-exit + UpdateCombatCenter
    if (cfg.fleet_combat_main_fast) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (hook_fn("STELLARIS_FleetCombat_UpdateFast", s.rva_fc_update_fn, s.near_fc_update_fn,
                    reinterpret_cast<void*>(&DetourFcUpdate), &orig)) {
            g_orig_fc_update = reinterpret_cast<FnFcUpdate>(orig);
            ++cnt;
        }
        orig = nullptr;
        if (g_fleet_pool_slot && g_null_fleet_slot && g_ship_pool_slot && g_null_ship_slot &&
            g_galactic_db_slot && g_invalid_gal_slot && g_fn_vec2_div &&
            hook_fn("STELLARIS_FleetCombat_CenterFast", s.rva_fc_center_fn, s.near_fc_center_fn,
                    reinterpret_cast<void*>(&DetourFcCenter), &orig)) {
            g_orig_fc_center = reinterpret_cast<FnFcCenter>(orig);
            ++cnt;
            if (s.rva_fc_update_m8_fn && s.near_fc_update_m8_fn >= 5u) {
                orig = nullptr;
                if (hook_fn("STELLARIS_FleetCombat_UpdateM8Fuse", s.rva_fc_update_m8_fn, s.near_fc_update_m8_fn,
                            reinterpret_cast<void*>(&DetourFcUpdateM8), &orig)) {
                    g_orig_fc_update_m8 = reinterpret_cast<FnFcUpdateM8>(orig);
                    ++cnt;
                }
            }
        }
        g_stats.fleet_combat_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CommitShipMovement dirty-first + UpdateMovementParallel bit 5/8 early-out
    if (cfg.ship_movement_commit) {
        uint32_t cnt = 0u;
        if (s.rva_commit_ship_site && s.rva_commit_ship_skip && s.rva_commit_ship_copy &&
            InstallCommitShipDirtyFirstStub(host_base + s.rva_commit_ship_site,
                                            host_base + s.rva_commit_ship_skip,
                                            host_base + s.rva_commit_ship_copy)) {
            ++cnt;
        }
        if (!cfg.skip_ship_mov_early_patch &&
            s.rva_ship_mov_early_site && s.rva_ship_mov_ret_tgt &&
            InstallShipMovBit58EarlyOutStub(host_base + s.rva_ship_mov_early_site,
                                            host_base + s.rva_ship_mov_ret_tgt)) {
            ++cnt;
        }
        g_stats.ship_mov_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // ApplyMovementSerial flag reorder
    if (cfg.apply_mov_flag_reorder && s.rva_apply_mov_site && s.rva_apply_mov_skip) {
        if (InstallApplyMovFlagReorderStub(host_base + s.rva_apply_mov_site, host_base + s.rva_apply_mov_skip)) {
            g_stats.apply_mov_patched = true;
            any_ok = true;
        }
    }

    // CPlanetDecision::Potential prereq memo
    if (cfg.decision_prereq_memo && s.rva_dec_prereq_site && s.rva_dec_prereq_pass && s.rva_dec_prereq_fail) {
        if (InstallDecPrereqMemoStub(host_base + s.rva_dec_prereq_site,
                                     host_base + s.rva_dec_prereq_pass,
                                     host_base + s.rva_dec_prereq_fail)) {
            g_stats.dec_prereq_patched = true;
            any_ok = true;
        }
    }

    // COrbitTarget::IsValid (0x00F59A60) & Wrapper (0x00A0F8C0) 4-pool devirtualization + ParFor TLS
    if (cfg.orbit_target_valid_fast && s.rva_orbit_is_valid_fn && s.near_orbit_is_valid_fn >= 5u) {
        if (DecodeOrbitPoolsFromFn(host_base + s.rva_orbit_is_valid_fn)) {
            uint32_t ocnt = 0u;
            void* orig = nullptr;
            if (hook_fn("STELLARIS_OrbitTarget_Devirt4Pool", s.rva_orbit_is_valid_fn, s.near_orbit_is_valid_fn,
                        reinterpret_cast<void*>(&DetourOrbitIsValid), &orig)) {
                g_orig_orbit_is_valid = reinterpret_cast<FnOrbitIsValid>(orig);
                ++ocnt;
            }
            if (s.rva_orbit_is_valid_wrap_fn && s.near_orbit_is_valid_wrap_fn >= 5u) {
                orig = nullptr;
                if (hook_fn("STELLARIS_OrbitTarget_WrapFast", s.rva_orbit_is_valid_wrap_fn, s.near_orbit_is_valid_wrap_fn,
                            reinterpret_cast<void*>(&DetourOrbitIsValidWrap), &orig)) {
                    g_orig_orbit_is_valid_wrap = reinterpret_cast<FnOrbitIsValidWrap>(orig);
                    ++ocnt;
                }
            }
            g_stats.orbit_valid_hooks = ocnt;
            if (ocnt > 0u) any_ok = true;
        }
    }

    // 2D CPdxArray copy + 0xE8ED70 uncloaked skip + 0x7BC250 surveyed O(1)
    if (cfg.arr2d_and_vis_quad_fast) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (hook_fn("STELLARIS_Arr2D_CopyFast", s.rva_arr2d_copy_fn, s.near_arr2d_copy_fn,
                    reinterpret_cast<void*>(&DetourArr2dCopy), &orig)) {
            g_orig_arr2d_copy = reinterpret_cast<FnArr2dCopy>(orig);
            ++cnt;
        }
        if (s.rva_e8ed70_cloak_site && s.rva_e8ed70_cloak_skip &&
            InstallE8ed70UncloakedSkipStub(host_base + s.rva_e8ed70_cloak_site,
                                           host_base + s.rva_e8ed70_cloak_skip)) {
            ++cnt;
        }
        if (s.rva_vis_sys_scan_site && s.rva_vis_sys_scan_hit && s.rva_vis_sys_scan_miss &&
            InstallVisSysSurveyedStub(host_base + s.rva_vis_sys_scan_site,
                                      host_base + s.rva_vis_sys_scan_hit,
                                      host_base + s.rva_vis_sys_scan_miss)) {
            ++cnt;
        }
        g_stats.quad_patches = cnt;
        if (cnt > 0u) any_ok = true;
    }

    if (cfg.experimental_ship_planet) {
        // Zero-allocation fused CTechManager::HasEnoughTierTechs (0x008FD9F0)
        if (s.rva_tech_has_tier_fn && s.near_tech_has_tier_fn >= 5u) {
            if (DecodeTechHasEnoughTierHelpers(host_base + s.rva_tech_has_tier_fn)) {
                void* orig = nullptr;
                if (hook_fn("STELLARIS_Tech_HasEnoughTierFused", s.rva_tech_has_tier_fn, s.near_tech_has_tier_fn,
                            reinterpret_cast<void*>(&DetourTechHasEnoughTier), &orig)) {
                    g_orig_tech_has_tier = reinterpret_cast<FnTechHasTier>(orig);
                    any_ok = true;
                }
            }
        }

        // Strike craft update modifier scan cache (0x00919ED0) & manager 4-ahead prefetch (0x0091D070)
        if (s.rva_strike_craft_upd_fn && InstallStrikeCraftUpdModCacheStub(host_base + s.rva_strike_craft_upd_fn)) {
            any_ok = true;
        }
        if (s.rva_strike_craft_mgr_upd && InstallStrikeCraftMgrPrefetchStub(host_base + s.rva_strike_craft_mgr_upd)) {
            any_ok = true;
        }
        if (s.rva_strike_craft_par_chunk_site && InstallStrikeCraftChunk16Patch(host_base + s.rva_strike_craft_par_chunk_site)) {
            any_ok = true;
        }
        if (s.rva_parfor_worker_a7b8a0_fn && s.near_parfor_worker_a7b8a0_fn >= 5u &&
            DecodeParForWorkerA7B8A0(host_base + s.rva_parfor_worker_a7b8a0_fn)) {
            void* orig = nullptr;
            if (hook_fn("STELLARIS_ParForWorker_A7B8A0_HoistPrefetch",
                        s.rva_parfor_worker_a7b8a0_fn, s.near_parfor_worker_a7b8a0_fn,
                        reinterpret_cast<void*>(&DetourParForWorkerA7B8A0), &orig)) {
                g_orig_parfor_worker_a7b8a0 = reinterpret_cast<FnParForWorkerA7B8A0>(orig);
                any_ok = true;
            }
        }

        // CShip::RepairUpdate (0x00DB36A0) undamaged non-decaying fast-exit (composes with +0x5F hoist)
        if (s.rva_ship_repair_upd_fn && s.near_ship_repair_upd_fn >= 5u && g_fleet_pool_slot && g_null_fleet_slot) {
            void* orig = nullptr;
            if (hook_fn("STELLARIS_ShipRepair_UndamagedFast", s.rva_ship_repair_upd_fn, s.near_ship_repair_upd_fn,
                        reinterpret_cast<void*>(&DetourShipRepairUpd), &orig)) {
                g_orig_ship_repair_upd = reinterpret_cast<FnShipRepairUpd>(orig);
                any_ok = true;
            }
        }

        // CPlanet::DailyUpdate (0x00F28FA0) single fleet pool resolve + SSE2 u16 flag scan
        if (s.rva_planet_daily_upd_fn && InstallPlanetDailyUpdPatches(host_base + s.rva_planet_daily_upd_fn) > 0u) {
            any_ok = true;
        }
    }

    return any_ok;
}

void NotifyDailyTick() noexcept {
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    g_opinion_epoch.fetch_add(1u, std::memory_order_release);
}

void NotifyParForBarrierDone() noexcept {
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    // Preserve warm opinion L2 cache across inner sub-ParFors inside read-only AI/Focus windows
    if (t_opinion_main_ro_depth == 0u && (!g_ai_par_active_flag || *g_ai_par_active_flag == 0u)) {
        g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    }
}

void NotifySessionReset() noexcept {
    g_deep_epoch.fetch_add(1u, std::memory_order_release);
    g_opinion_epoch.fetch_add(1u, std::memory_order_release);
    g_session_reset_gen.fetch_add(1u, std::memory_order_release);
    std::memset(g_zero_hangar_bits, 0, sizeof(g_zero_hangar_bits));

    // Safely reclaim retired snapshot buffers at session teardown (main thread, zero active workers)
    while (g_mod9c_lock.exchange(1u, std::memory_order_acquire) != 0u) _mm_pause();
    g_mod9c_snap.store(nullptr, std::memory_order_release);
    g_mod9c_retired_snaps.clear();
    g_mod9c_retired_bufs.clear();
    g_mod9c_lock.store(0u, std::memory_order_release);

    while (g_comp_db_hash_lock.exchange(1u, std::memory_order_acquire) != 0u) _mm_pause();
    g_comp_db_hash_snap.store(nullptr, std::memory_order_release);
    g_comp_db_hash_retired.clear();
    g_comp_db_hash_lock.store(0u, std::memory_order_release);

    while (g_comp_db_bkt_lock.exchange(1u, std::memory_order_acquire) != 0u) _mm_pause();
    g_comp_db_bkt_snap.store(nullptr, std::memory_order_release);
    g_comp_db_bkt_retired.clear();
    g_comp_db_bkt_lock.store(0u, std::memory_order_release);
}

DeepAccelStats GetDeepAccelStats() noexcept {
    return g_stats;
}

uint32_t GetDeepEpoch() noexcept {
    return g_deep_epoch.load(std::memory_order_acquire);
}

uint32_t GetOpinionEpoch() noexcept {
    return g_opinion_epoch.load(std::memory_order_acquire);
}

uint32_t GetMainThreadId() noexcept {
    return static_cast<uint32_t>(g_main_tid);
}

void EnterMainParForScope() noexcept {
    ++t_parfor_mt_depth;
}

void LeaveMainParForScope() noexcept {
    if (t_parfor_mt_depth > 0u) --t_parfor_mt_depth;
}

bool IsInReadOnlyParForContext() noexcept {
    return (GetCurrentThreadId() != g_main_tid) || (t_parfor_mt_depth > 0u);
}

bool IsInOpinionReadOnlyContext() noexcept {
    return IsInReadOnlyParForContext() || (t_opinion_main_ro_depth > 0u);
}

int32_t __fastcall FindEconModKeyFast(const uint8_t* mod, int32_t target_id) noexcept {
    return HelperFindEconTrigKey(mod, target_id);
}

void PopulateForceVisibleStorms(uint8_t* country) noexcept {
    HelperPopulateForceVisibleStorms(country);
}

void GetStormForceVisIds(const uint32_t*& out_ptr, size_t& out_count) noexcept {
    HelperPopulateForceVisibleStorms(nullptr);
    out_ptr   = g_storm_sys_ids.empty() ? nullptr : g_storm_sys_ids.data();
    out_count = g_storm_sys_ids.size();
}

void NotifyCbLoop2EnterForTest() noexcept {
    ++t_cb_dedup.loop2_gen;
}

uint8_t ExistingCbContainsForTest(const CbPairKeyTest* arr, int32_t cnt, const void* cb, const void* target) noexcept {
    static_assert(sizeof(CbPairKeyTest) == sizeof(CbPairKey), "CbPairKey layout mismatch");
    return HelperExistingCbContains(reinterpret_cast<const CbPairKey*>(arr), cnt, cb, target);
}

} // namespace stellaris_deep

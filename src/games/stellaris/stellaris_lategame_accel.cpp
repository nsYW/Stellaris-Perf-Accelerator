#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <emmintrin.h>
#include "stellaris_lategame_accel.h"
#include "stellaris_common.h"
#include "stellaris_deep_accel.h"
#include "stellaris_sim_accel.h"
#include "stellaris_sigs.h"
#include "hook_util.h"
#include "pdx_crypto_fast.h"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <new>
#include <type_traits>
#include <vector>

namespace stellaris_lategame {

namespace {

DWORD                 g_main_tid               = 0u;
const uint8_t* const* g_mod_def_db_slot        = nullptr;
const int32_t*        g_mod_def_cnt_slot       = nullptr;
const uint8_t* const* g_ship_pool_slot         = nullptr;
const uint8_t* const* g_null_ship_slot         = nullptr;
const uint8_t* const* g_fleet_pool_slot        = nullptr;
const uint8_t* const* g_null_fleet_slot        = nullptr;
const uint8_t* const* g_country_pool_slot      = nullptr;
const uint8_t* const* g_null_country_slot      = nullptr;
const uint8_t* const* g_gal_pool_slot          = nullptr;
const uint8_t* const* g_null_gal_slot          = nullptr;
const uint8_t* const* g_planet_sys_pool_slot   = nullptr;
const uint8_t* const* g_null_planet_sys_slot   = nullptr;
const uint8_t* const* g_planet_pool_slot       = nullptr;
const uint8_t* const* g_null_planet_slot       = nullptr;
const uint8_t*        g_vis_global_flag_ptr    = nullptr;
uintptr_t             g_vis_entry_vtbl         = 0u;
const uint8_t*        g_fc_special_flag_ptr    = nullptr;
uintptr_t             g_addr_owner_a_fn        = 0u;
uintptr_t             g_addr_owner_b_fn        = 0u;
uintptr_t             g_icf_ret_true_va        = 0u;
uintptr_t             g_addr_tech_can_research = 0u;
uintptr_t             g_addr_tech_prereq_isful = 0u;
std::atomic<uintptr_t> g_addr_prereq_can_pot_fn{0u};
bool                  g_s1_inline_ready        = false;
bool                  g_sys_access_collapse_ok = false;
void*                 g_cmod_null_source_ptr   = nullptr;
const int64_t*        g_two_pi_slot            = nullptr;
const int64_t*        g_smooth_rot_thresh_slot = nullptr;
void* const*          g_country_rel_null_slot  = nullptr;
uint32_t              g_country_hi_delta       = 0u;
void*                 g_dirty_ships_vec        = nullptr;
const int64_t*        g_combat_regen_def_slot  = nullptr;

uint32_t g_econ_mod_id_a    = 0x1C1u;
uint32_t g_econ_mod_id_b    = 0x1C0u;
uint32_t g_econ_twin_mod_id = 0x1BFu;
uint32_t g_off_econ_min     = 0x13550u;
uint32_t g_off_econ_flag_a  = 0x13558u;
uint32_t g_off_econ_flag_b  = 0x134A8u;

using FnTechCanResearch   = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* tech);
using FnTechCheckPot      = uint8_t(__fastcall*)(const uint8_t* tech, const uint8_t* country);
using FnPrereqCanPot      = uint8_t(__fastcall*)(const uint8_t* elem, const uint8_t* country, void* tooltip);
using FnSysAccessUpdate   = void(__fastcall*)(void* country);
using FnSysAccessCheck    = uint8_t(__fastcall*)(void* country, int32_t access_type, void* owner, void* unused);
using FnFleetMutBoundary  = uint64_t(__fastcall*)(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
using FnSmoothRot         = int64_t*(__fastcall*)(int64_t* out_val, const int64_t* target, const int64_t* cur, const int64_t* max_turn);
using FnDirtyHashSetMerge = void(__fastcall*)(uint8_t* mgr, uint32_t bucket_idx);
using FnDirtyHashSetIns   = void*(__fastcall*)(void* hashset, void* out_pair, uint32_t hash, const uint32_t* key);
using FnCountryRelLookup  = void*(__fastcall*)(const uint8_t* self, const uint8_t* other_country);
using FnShipSizeGetModVal = int64_t*(__fastcall*)(const uint8_t* ship_size, int64_t* out_val, const uint8_t* mod, int32_t mod_id);
using FnShipSizeAlias     = int32_t(__fastcall*)(const uint8_t* ship_size, int32_t mod_id);
using FnCloakMapUpsert    = void*(__fastcall*)(void* map, void* out_pair, uint32_t hash, const uint32_t* key, const int32_t* val);
using FnCheckAuraChanges  = void(__fastcall*)(uint8_t* fleet, const uint8_t* snap, void* unused);
using FnDirtyShipsPush    = void(__fastcall*)(void* vec, const uint8_t* const* ship_ptr);
using FnCModAddModifier   = void(__fastcall*)(uint8_t* dst, const uint8_t* src, const void* arg3, int64_t scale, uint32_t allow_mask, uint32_t excl_mask, const void* arg7);
using FnCModAddSingle     = void(__fastcall*)(uint8_t* mod, const void* entry);
using FnCModAddScaled     = void(__fastcall*)(uint8_t* mod, const void* entry, int64_t scale);
using FnCModReserve       = void(__fastcall*)(void* arr, int32_t cap);
using FnCModBreakdownEmplace = void(__fastcall*)(void* list_ptr, uint32_t idx, const void* child_obj, const int64_t* scale_ptr, const uint32_t* mask_ptr, void** src_ptr, const uint8_t* has_custom_src);
using FnStrikeCraftUpd    = void(__fastcall*)(uint8_t* comp, const uint8_t* ctx);
using FnStrikeCraftLaunch = void(__fastcall*)(void* sc_mgr, void* ship, void* comp);
using FnGetCoord          = const uint8_t*(__fastcall*)(const uint8_t* ship_plus_20);
using FnCModIsEmpty       = uint8_t(__fastcall*)(const uint8_t* mod);
using FnCountryIsHostileAlt = uint8_t(__fastcall*)(const uint8_t* a, const uint8_t* b);
using FnFleetCombatCheck  = void(__fastcall*)(uint8_t* fc);
using FnUpdSysVis         = void(__fastcall*)(uint8_t* ctx, uint32_t sys_id);
using FnUpdSysVisHelper   = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* sys);
using FnHasValidStarbase  = uint8_t(__fastcall*)(const uint8_t* sys);
using FnHasKnownObj       = uint8_t(__fastcall*)(const uint8_t* country, const uint8_t* obj);
using FnPlanetIsCol       = uint8_t(__fastcall*)(const uint8_t* psys);
using FnKnownObjInsert    = void(__fastcall*)(void* arr, int32_t idx, const void* entry);

FnTechCanResearch   g_orig_tech_can_research  = nullptr;
FnTechCheckPot      g_fn_tech_check_pot       = nullptr;
FnSysAccessUpdate   g_orig_sys_access_update  = nullptr;
FnSysAccessCheck    g_fn_sys_access_check     = nullptr;
FnFleetMutBoundary  g_orig_fleet_mov_entry    = nullptr;
FnFleetMutBoundary  g_orig_ship_combat_par    = nullptr;
FnSmoothRot         g_orig_smooth_rot         = nullptr;
FnDirtyHashSetMerge g_orig_dirty_hashset      = nullptr;
FnDirtyHashSetIns   g_fn_dirty_hashset_ins    = nullptr;
FnCountryRelLookup  g_orig_country_rel_lookup = nullptr;
FnShipSizeGetModVal g_orig_shipsize_mod_val   = nullptr;
FnShipSizeAlias     g_fn_shipsize_alias       = nullptr;
FnCloakMapUpsert    g_fn_cloak_map_upsert     = nullptr;
FnCheckAuraChanges  g_orig_check_aura_changes = nullptr;
FnDirtyShipsPush    g_fn_dirty_ships_push     = nullptr;
FnCModAddModifier   g_orig_cmod_add_modifier  = nullptr;
FnCModAddSingle     g_fn_cmod_add_single      = nullptr;
FnCModAddScaled     g_fn_cmod_add_scaled      = nullptr;
FnCModReserve       g_fn_cmod_res_keys        = nullptr;
FnCModReserve       g_fn_cmod_res_vals        = nullptr;
FnCModBreakdownEmplace g_fn_cmod_breakdown_emplace = nullptr;
FnStrikeCraftUpd    g_orig_strike_craft_upd   = nullptr;
FnStrikeCraftLaunch g_fn_strike_craft_launch  = nullptr;
FnCountryIsHostileAlt g_fn_country_is_hostile_alt = nullptr;
FnFleetCombatCheck  g_orig_fleet_combat_check = nullptr;
FnUpdSysVis         g_orig_upd_sys_vis        = nullptr;
FnUpdSysVisHelper   g_fn_upd_sys_vis_helper   = nullptr;
FnHasValidStarbase  g_fn_has_valid_starbase   = nullptr;
FnHasKnownObj       g_fn_has_known_obj        = nullptr;
FnPlanetIsCol       g_fn_planet_is_col        = nullptr;
FnKnownObjInsert    g_fn_known_obj_insert     = nullptr;

LateGameAccelStats g_stats{};

alignas(64) std::atomic<uint32_t> g_tech_memo_epoch{1u};
alignas(64) std::atomic<uint32_t> g_shipsize_alias_epoch{1u};
alignas(64) std::atomic<uint32_t> g_sys_summary_epoch{1u};
alignas(64) std::atomic<uint32_t> g_lg_session_gen{1u};

using stellaris_common::ClampMod1e5;
using stellaris_common::Fnv1a32U32;

__forceinline bool AppendRel32Jmp(uint8_t*& p, uintptr_t dst) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, dst)) return false;
    p += 5u;
    return true;
}

__forceinline bool AppendRel32Jcc(uint8_t*& p, uint8_t op2, uintptr_t dst) noexcept {
    if (!perf_hook::EmitRel32Jcc(p, op2, dst)) return false;
    p += 6u;
    return true;
}

__forceinline const uint8_t* ResolveShipById(uint32_t ship_id) noexcept {
    return stellaris_common::ResolvePoolObj(reinterpret_cast<uintptr_t>(g_ship_pool_slot),
                                            ship_id,
                                            0x18u,
                                            reinterpret_cast<uintptr_t>(g_null_ship_slot));
}

__forceinline const uint8_t* ResolvePoolObj(const uint8_t* const* pool_slot,
                                            const uint8_t* const* null_slot,
                                            uint32_t handle_id,
                                            size_t id_off) noexcept {
    return stellaris_common::ResolvePoolObj(reinterpret_cast<uintptr_t>(pool_slot),
                                            handle_id,
                                            static_cast<uint32_t>(id_off),
                                            reinterpret_cast<uintptr_t>(null_slot));
}

__forceinline bool CallVtableBoolLg(const void* obj, size_t vtbl_off) noexcept {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(obj);
    using Fn = uint8_t(__fastcall*)(const void*);
    return (*reinterpret_cast<const Fn*>(vt + vtbl_off))(obj) != 0u;
}

// CCountry::CanPotentiallyResearchTech (0x008004B0): intra-call TLS DAG memo on main thread,
// per-country lock-free 2-bit atomic bitmap inside read-only ParFor.
constexpr uint32_t kTechBitmapCountries = 4096u;
constexpr uint32_t kTechBitmapTechs     = 8192u;
constexpr uint32_t kTechBitmapWords     = kTechBitmapTechs / 32u; // 256 uint64_t words (2 KB) per country

struct alignas(64) CountryTechBitmap {
    std::atomic<uint64_t> words[kTechBitmapWords]{};
};
static_assert(std::is_trivially_destructible_v<CountryTechBitmap>, "CountryTechBitmap must be trivially destructible");

struct LazyCountryTechBitmaps {
    alignas(64) std::atomic<CountryTechBitmap*> ptrs[kTechBitmapCountries]{};

    ~LazyCountryTechBitmaps() noexcept {
        for (uint32_t i = 0u; i < kTechBitmapCountries; ++i) {
            CountryTechBitmap* p = ptrs[i].exchange(nullptr, std::memory_order_acq_rel);
            if (p) {
                _aligned_free(p);
            }
        }
    }

    __forceinline CountryTechBitmap* GetOrAlloc(uint32_t cidx) noexcept {
        CountryTechBitmap* p = ptrs[cidx].load(std::memory_order_acquire);
        if (p) return p;
        void* mem = _aligned_malloc(sizeof(CountryTechBitmap), 64u);
        if (!mem) return nullptr;
        std::memset(mem, 0, sizeof(CountryTechBitmap));
        CountryTechBitmap* fresh = new (mem) CountryTechBitmap();
        CountryTechBitmap* expected = nullptr;
        if (ptrs[cidx].compare_exchange_strong(expected, fresh,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            return fresh;
        }
        _aligned_free(fresh);
        return expected;
    }
};

alignas(64) std::atomic<uint64_t> g_tech_country_epoch[kTechBitmapCountries]{};
std::atomic<const void*>          g_tech_country_ptr[kTechBitmapCountries]{};
LazyCountryTechBitmaps            g_tech_bitmaps;

struct TechMemoSlot {
    uint64_t  country = 0ULL;
    uint64_t  tech    = 0ULL;
    uint32_t  gen     = 0u;
    uint8_t   res     = 0u;
    uint8_t   pad[3]{};
};

struct TechMemoTls {
    static constexpr uint32_t kSlots = 2048u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    uint32_t     local_gen = 1u;
    uint32_t     depth     = 0u;
    TechMemoSlot slots[kSlots]{};
};

thread_local TechMemoTls t_tech_memo;

bool ExtractTechCanResearchInternals(uintptr_t fn_addr, uintptr_t fallback_check_pot) noexcept {
    uint8_t buf[0xB0u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;
    // Verify 0x008004B0 offsets: +0x71, +0x104, +0xF8->v[+0x10], country+0x2EE8.
    bool has_71 = false, has_104 = false, has_f8 = false, has_v10 = false, has_2ee8 = false;
    uintptr_t decoded_check_pot = 0u;
    for (size_t i = 0u; i + 8u <= sizeof(buf); ++i) {
        if (!has_71 && buf[i] == 0x80u && buf[i + 1u] == 0x7Au && buf[i + 2u] == 0x71u && buf[i + 3u] == 0x00u) {
            has_71 = true;
        }
        if (!has_104 && buf[i] == 0x83u && buf[i + 1u] == 0xBAu && buf[i + 2u] == 0x04u &&
            buf[i + 3u] == 0x01u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
            has_104 = true;
        }
        if (!has_f8 && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x82u &&
            buf[i + 3u] == 0xF8u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
            has_f8 = true;
        }
        if (!has_v10 && buf[i] == 0xFFu && buf[i + 1u] == 0x50u && buf[i + 2u] == 0x10u) {
            has_v10 = true;
        }
        if (!decoded_check_pot && has_v10 &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xD5u &&
            buf[i + 3u] == 0x48u && buf[i + 4u] == 0x8Bu && buf[i + 5u] == 0xCFu &&
            buf[i + 6u] == 0xE8u && i + 11u <= sizeof(buf)) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 7u, 4u);
            decoded_check_pot = fn_addr + i + 11u + static_cast<intptr_t>(rel);
        }
        if (!has_2ee8 && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x85u) {
            uint32_t disp = 0u;
            std::memcpy(&disp, buf + i + 3u, 4u);
            if (disp == 0x2EE8u + g_country_hi_delta) {
                has_2ee8 = true;
            }
        }
    }
    const uintptr_t cp_va = decoded_check_pot ? decoded_check_pot : fallback_check_pot;
    if (!has_71 || !has_104 || !has_f8 || !has_v10 || !has_2ee8 || !cp_va) {
        return false;
    }
    g_fn_tech_check_pot = reinterpret_cast<FnTechCheckPot>(cp_va);
    g_s1_inline_ready   = true;
    return true;
}

__forceinline bool IsTechPrereqCanPotFn(uintptr_t vt, uintptr_t vfn10) noexcept {
    if (!vfn10) return false;
    const uintptr_t cached = g_addr_prereq_can_pot_fn.load(std::memory_order_acquire);
    if (cached != 0u) return vfn10 == cached;
    if (g_addr_tech_prereq_isful == 0u || g_addr_tech_can_research == 0u) return false;
    if (*reinterpret_cast<const uintptr_t*>(vt + 0x08u) != g_addr_tech_prereq_isful) return false;
    uint8_t b[0x34u]{};
    if (!perf_hook::SafeReadBytes(vfn10, b, sizeof(b))) return false;
    bool has_load18 = false;
    bool calls_can_res = false;
    for (size_t i = 0u; i + 5u <= sizeof(b); ++i) {
        if (!has_load18 && b[i] == 0x48u && b[i + 1u] == 0x8Bu && b[i + 2u] == 0x51u && b[i + 3u] == 0x18u) {
            has_load18 = true;
        }
        if (has_load18 && !calls_can_res && b[i] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, b + i + 1u, 4u);
            if (vfn10 + i + 5u + static_cast<intptr_t>(rel) == g_addr_tech_can_research) {
                calls_can_res = true;
                break;
            }
        }
    }
    if (has_load18 && calls_can_res) {
        g_addr_prereq_can_pot_fn.store(vfn10, std::memory_order_release);
        return true;
    }
    return false;
}

uint8_t __fastcall DetourTechCanResearch(const uint8_t* country, const uint8_t* tech);

__forceinline uint8_t EvalTechCanResearchInline(const uint8_t* country,
                                                const uint8_t* tech,
                                                const CountryTechBitmap* bm_or_null) noexcept {
    if (!g_s1_inline_ready || !g_fn_tech_check_pot) {
        return g_orig_tech_can_research(country, tech);
    }
    if (tech[0x71u] != 0u) {
        return 0u;
    }
    const int32_t pcnt = *reinterpret_cast<const int32_t*>(tech + 0x104u);
    if (pcnt > 0) {
        const uint8_t* const* const parr = *reinterpret_cast<const uint8_t* const* const*>(tech + 0xF8u);
        for (int32_t i = 0; i < pcnt; ++i) {
            const uint8_t* const elem  = parr[i];
            const uintptr_t      vt    = *reinterpret_cast<const uintptr_t*>(elem);
            const uintptr_t      vfn10 = *reinterpret_cast<const uintptr_t*>(vt + 0x10u);
            if (IsTechPrereqCanPotFn(vt, vfn10)) {
                const uint8_t* const ptech = *reinterpret_cast<const uint8_t* const*>(elem + 0x18u);
                if (bm_or_null && ptech) {
                    const int32_t ptid = *reinterpret_cast<const int32_t*>(ptech + 0x08u);
                    if (static_cast<uint32_t>(ptid) < kTechBitmapTechs) {
                        const uint32_t pw = static_cast<uint32_t>(ptid) >> 5u;
                        const uint32_t ps = (static_cast<uint32_t>(ptid) & 31u) << 1u;
                        const uint64_t st = (bm_or_null->words[pw].load(std::memory_order_relaxed) >> ps) & 3ULL;
                        if (st != 0ULL) {
                            if (st == 1ULL) return 0u;
                            continue;
                        }
                    }
                }
                if (DetourTechCanResearch(country, ptech) == 0u) {
                    return 0u;
                }
            } else {
                if (reinterpret_cast<FnPrereqCanPot>(vfn10)(elem, country, nullptr) == 0u) {
                    return 0u;
                }
            }
        }
    }
    if (g_fn_tech_check_pot(tech, country) != 0u) {
        return 1u;
    }
    const uint8_t* const ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
    return (ctype && (((ctype[0x80u] >> 3u) & 1u) != 0u)) ? 1u : 0u;
}

uint8_t __fastcall DetourTechCanResearch(const uint8_t* country, const uint8_t* tech) {
    if (!country || !tech) {
        return g_orig_tech_can_research(country, tech);
    }
    const bool parfor_ro = stellaris_deep::IsInReadOnlyParForContext();
    const bool is_main   = !parfor_ro && (GetCurrentThreadId() == g_main_tid);

    if (parfor_ro) {
        // Verified: country + 0x20 is country_id, tech + 0x08 is tech_id
        const uint32_t cidx = *reinterpret_cast<const uint32_t*>(country + 0x20u) & 0xFFFFFFu;
        const int32_t  tid  = *reinterpret_cast<const int32_t*>(tech + 0x08u);
        if (cidx < kTechBitmapCountries && static_cast<uint32_t>(tid) < kTechBitmapTechs) {
            CountryTechBitmap* const bm = g_tech_bitmaps.GetOrAlloc(cidx);
            if (bm) {
                const uint64_t ep       = static_cast<uint64_t>(g_tech_memo_epoch.load(std::memory_order_acquire));
                const uint64_t ep_ready = (ep << 1u);
                const uint64_t ep_clear = ep_ready | 1ULL;
                uint64_t cur_ep = g_tech_country_epoch[cidx].load(std::memory_order_acquire);

                if (cur_ep != ep_ready) {
                    if ((cur_ep & 1ULL) != 0ULL) {
                        for (uint32_t spin = 0u; spin < 64u; ++spin) {
                            _mm_pause();
                            cur_ep = g_tech_country_epoch[cidx].load(std::memory_order_acquire);
                            if ((cur_ep & 1ULL) == 0ULL) break;
                        }
                    }
                    if (cur_ep != ep_ready && (cur_ep & 1ULL) == 0ULL) {
                        if (g_tech_country_epoch[cidx].compare_exchange_strong(
                                cur_ep, ep_clear,
                                std::memory_order_acq_rel,
                                std::memory_order_acquire)) {
                            for (uint32_t w = 0u; w < kTechBitmapWords; ++w) {
                                bm->words[w].store(0ULL, std::memory_order_relaxed);
                            }
                            g_tech_country_ptr[cidx].store(country, std::memory_order_relaxed);
                            g_tech_country_epoch[cidx].store(ep_ready, std::memory_order_release);
                            cur_ep = ep_ready;
                        } else if ((cur_ep & 1ULL) != 0ULL) {
                            for (uint32_t spin = 0u; spin < 64u; ++spin) {
                                _mm_pause();
                                cur_ep = g_tech_country_epoch[cidx].load(std::memory_order_acquire);
                                if ((cur_ep & 1ULL) == 0ULL) break;
                            }
                        }
                    }
                }

                if (cur_ep == ep_ready && g_tech_country_ptr[cidx].load(std::memory_order_acquire) == country) {
                    const uint32_t word_idx = static_cast<uint32_t>(tid) >> 5u;
                    const uint32_t bit_sh   = (static_cast<uint32_t>(tid) & 31u) << 1u;
                    const uint64_t state    = (bm->words[word_idx].load(std::memory_order_relaxed) >> bit_sh) & 3ULL;
                    if (state != 0ULL) {
                        return (state == 2ULL) ? 1u : 0u;
                    }
                    const uint8_t r = EvalTechCanResearchInline(country, tech, bm);
                    const uint64_t enc = (r != 0u) ? 2ULL : 1ULL;
                    if (g_tech_country_epoch[cidx].load(std::memory_order_acquire) == ep_ready) {
                        bm->words[word_idx].fetch_or(enc << bit_sh, std::memory_order_relaxed);
                    }
                    return r;
                }
            }
        }
    }

    uint32_t gen = 0u;
    if (is_main) {
        if (t_tech_memo.depth == 0u) {
            if (++t_tech_memo.local_gen == 0u) {
                std::memset(t_tech_memo.slots, 0, sizeof(t_tech_memo.slots));
                t_tech_memo.local_gen = 1u;
            }
        }
        gen = t_tech_memo.local_gen;
    } else {
        gen = g_tech_memo_epoch.load(std::memory_order_acquire);
    }

    const uint64_t cu = reinterpret_cast<uintptr_t>(country);
    const uint64_t tu = reinterpret_cast<uintptr_t>(tech);
    const uint32_t h  = static_cast<uint32_t>(((cu >> 5u) * 0x9E3779B97F4A7C15ULL) ^ ((tu >> 4u) * 0xBF58476D1CE4E5B9ULL));
    TechMemoSlot& s0  = t_tech_memo.slots[h & TechMemoTls::kMask];
    if (s0.gen == gen && s0.country == cu && s0.tech == tu) {
        return s0.res;
    }
    TechMemoSlot& s1  = t_tech_memo.slots[(h + 1u) & TechMemoTls::kMask];
    if (s1.gen == gen && s1.country == cu && s1.tech == tu) {
        return s1.res;
    }

    if (is_main) ++t_tech_memo.depth;
    const uint8_t r = EvalTechCanResearchInline(country, tech, nullptr);
    if (is_main) --t_tech_memo.depth;

    if (s0.gen != gen) {
        s0.country = cu; s0.tech = tu; s0.res = r; s0.gen = gen;
    } else {
        s1.country = cu; s1.tech = tu; s1.res = r; s1.gen = gen;
    }
    return r;
}

// 0x02EE140 & 0x02EEA90 Ternary 7x CArray Deep-Copy Eliminators
bool InstallShipUpdZeroCopyPatch(uintptr_t copy_site, uintptr_t call_tgt) {
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(copy_site, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x8Du || orig[2] != 0x05u) return false;
    uint8_t patch[11]{};
    uint8_t* p = patch;
    *p++ = 0x4Cu; *p++ = 0x8Du; *p++ = 0x43u; *p++ = 0x10u; // lea r8, [rbx + 0x10]
    *p++ = 0x33u; *p++ = 0xDBu;                             // xor ebx, ebx
    const int64_t rel = static_cast<int64_t>(call_tgt) - static_cast<int64_t>(copy_site + 11u);
    if (rel < INT32_MIN || rel > INT32_MAX) return false;
    *p++ = 0xE9u;
    const int32_t r32 = static_cast<int32_t>(rel);
    std::memcpy(p, &r32, 4u);
    return eng::patch::InstallCodeBytesPatch("STELLARIS_ShipUpd_ZeroCopy", copy_site, orig, patch, sizeof(patch));
}

bool InstallFleetMisZeroCopyPatch(uintptr_t copy_site, uintptr_t call_tgt) {
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(copy_site, orig, sizeof(orig))) return false;
    if (orig[0] != 0x4Cu || orig[1] != 0x89u || orig[2] != 0xADu) return false;
    uint8_t patch[7]{};
    const int64_t rel = static_cast<int64_t>(call_tgt) - static_cast<int64_t>(copy_site + 5u);
    if (rel < INT32_MIN || rel > INT32_MAX) return false;
    patch[0] = 0xE9u;
    const int32_t r32 = static_cast<int32_t>(rel);
    std::memcpy(patch + 1u, &r32, 4u);
    patch[5] = 0x90u;
    patch[6] = 0x90u;
    return eng::patch::InstallCodeBytesPatch("STELLARIS_FleetMis_ZeroCopy", copy_site, orig, patch, sizeof(patch));
}

bool InstallFleetMisEmptySkipStub(uintptr_t skip_site, uintptr_t sc_upd_fn, uintptr_t next_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(skip_site, 64u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {0x8Bu, 0x43u, 0x30u, 0x89u, 0x85u, 0xB8u, 0x02u, 0x00u, 0x00u};
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(skip_site, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x83u; *p++ = 0xBBu; *p++ = 0x2Cu; *p++ = 0x09u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x7Fu;
    uint8_t* jg_disp = p++;
    // Fast path (missile_count <= 0): lea rcx, [rbx + 0x930]; mov rax, sc_upd_fn; call rax; jmp next_tgt
    *p++ = 0x48u; *p++ = 0x8Du; *p++ = 0x8Bu; *p++ = 0x30u; *p++ = 0x09u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = static_cast<uint64_t>(sc_upd_fn);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    if (!AppendRel32Jmp(p, next_tgt)) return false;

    // Slow path (missile_count > 0): replay original 9B + jmp skip_site + 9
    *jg_disp = static_cast<uint8_t>(static_cast<int8_t>(p - (jg_disp + 1)));
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!AppendRel32Jmp(p, skip_site + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_FleetMis_EmptySkip", skip_site, orig, sizeof(orig), stub);
}

// CFleetCombat::FindTargetsInRange (0x00E8F591) — Hoisted Coords + AABB + 1D Sweep-Line
struct ShipCoord2D {
    int64_t x;
    int64_t y;
};

struct FleetCombatTls {
    std::vector<ShipCoord2D> f1;
    std::vector<ShipCoord2D> f2;
    std::vector<ShipCoord2D> c1;
    std::vector<ShipCoord2D> c2;
};
thread_local FleetCombatTls t_fc_tls;

bool FleetPairsInRangeSweepImpl(const ShipCoord2D* a, int32_t na,
                                const ShipCoord2D* b, int32_t nb,
                                int64_t max_dist_sq) noexcept {
    if (na <= 0 || nb <= 0 || max_dist_sq <= 0LL) return false;

    // Exact conservative integer radius R such that Mul1e5Exact(dx,dx) < max_dist_sq => |dx| <= R
    constexpr int64_t kMaxSafeMul = 0x53E2D6238DA3LL; // floor(INT64_MAX / 100000)
    const bool use_aabb = (max_dist_sq <= kMaxSafeMul);
    const int64_t R = use_aabb
        ? (stellaris_sim::FastIsqrt64Exact(max_dist_sq * 100000LL) + 2LL)
        : 0LL;

    if (!use_aabb || (static_cast<int64_t>(na) * static_cast<int64_t>(nb) <= 16LL)) {
        for (int32_t i = 0; i < na; ++i) {
            const int64_t x1 = a[i].x, y1 = a[i].y;
            for (int32_t j = 0; j < nb; ++j) {
                const int64_t dx = b[j].x - x1;
                const int64_t dy = b[j].y - y1;
                if (use_aabb && (dx > R || dx < -R || dy > R || dy < -R)) continue;
                const int64_t d2 = stellaris_sim::Mul1e5Exact(dx, dx) + stellaris_sim::Mul1e5Exact(dy, dy);
                if (d2 < max_dist_sq) return true;
            }
        }
        return false;
    }

    int64_t min_x1 = a[0].x, max_x1 = a[0].x, min_y1 = a[0].y, max_y1 = a[0].y;
    for (int32_t i = 1; i < na; ++i) {
        if (a[i].x < min_x1) min_x1 = a[i].x; else if (a[i].x > max_x1) max_x1 = a[i].x;
        if (a[i].y < min_y1) min_y1 = a[i].y; else if (a[i].y > max_y1) max_y1 = a[i].y;
    }
    int64_t min_x2 = b[0].x, max_x2 = b[0].x, min_y2 = b[0].y, max_y2 = b[0].y;
    for (int32_t j = 1; j < nb; ++j) {
        if (b[j].x < min_x2) min_x2 = b[j].x; else if (b[j].x > max_x2) max_x2 = b[j].x;
        if (b[j].y < min_y2) min_y2 = b[j].y; else if (b[j].y > max_y2) max_y2 = b[j].y;
    }

    // O(S1 + S2) exact AABB rejection
    if (max_x1 + R < min_x2 || max_x2 + R < min_x1 ||
        max_y1 + R < min_y2 || max_y2 + R < min_y1) {
        return false;
    }

    auto& c1 = t_fc_tls.c1;
    auto& c2 = t_fc_tls.c2;
    c1.clear();
    c2.clear();
    const int64_t lo_x1 = min_x2 - R, hi_x1 = max_x2 + R;
    const int64_t lo_y1 = min_y2 - R, hi_y1 = max_y2 + R;
    for (int32_t i = 0; i < na; ++i) {
        if (a[i].x >= lo_x1 && a[i].x <= hi_x1 && a[i].y >= lo_y1 && a[i].y <= hi_y1) {
            c1.push_back(a[i]);
        }
    }
    if (c1.empty()) return false;

    const int64_t lo_x2 = min_x1 - R, hi_x2 = max_x1 + R;
    const int64_t lo_y2 = min_y1 - R, hi_y2 = max_y1 + R;
    for (int32_t j = 0; j < nb; ++j) {
        if (b[j].x >= lo_x2 && b[j].x <= hi_x2 && b[j].y >= lo_y2 && b[j].y <= hi_y2) {
            c2.push_back(b[j]);
        }
    }
    if (c2.empty()) return false;

    if (c1.size() * c2.size() <= 64u) {
        for (const auto& p1 : c1) {
            for (const auto& p2 : c2) {
                const int64_t dx = p2.x - p1.x;
                if (dx > R || dx < -R) continue;
                const int64_t dy = p2.y - p1.y;
                if (dy > R || dy < -R) continue;
                if (stellaris_sim::Mul1e5Exact(dx, dx) + stellaris_sim::Mul1e5Exact(dy, dy) < max_dist_sq) {
                    return true;
                }
            }
        }
        return false;
    }

    std::sort(c1.begin(), c1.end(), [](const ShipCoord2D& u, const ShipCoord2D& v) { return u.x < v.x; });
    std::sort(c2.begin(), c2.end(), [](const ShipCoord2D& u, const ShipCoord2D& v) { return u.x < v.x; });

    size_t j_start = 0u;
    const size_t m = c2.size();
    for (const auto& p1 : c1) {
        const int64_t min_bx = p1.x - R;
        const int64_t max_bx = p1.x + R;
        while (j_start < m && c2[j_start].x < min_bx) ++j_start;
        for (size_t j = j_start; j < m && c2[j].x <= max_bx; ++j) {
            const int64_t dy = c2[j].y - p1.y;
            if (dy > R || dy < -R) continue;
            const int64_t dx = c2[j].x - p1.x;
            if (stellaris_sim::Mul1e5Exact(dx, dx) + stellaris_sim::Mul1e5Exact(dy, dy) < max_dist_sq) {
                return true;
            }
        }
    }
    return false;
}

uint8_t __fastcall HelperFleetPairInRange(const uint8_t* fleet1, const uint8_t* fleet2, int64_t max_dist_sq) noexcept {
    if (!fleet1 || !fleet2 || max_dist_sq <= 0LL) return 0u;
    const int32_t n1 = *reinterpret_cast<const int32_t*>(fleet1 + 0x32Cu);
    const int32_t n2 = *reinterpret_cast<const int32_t*>(fleet2 + 0x32Cu);
    if (n1 <= 0 || n2 <= 0) return 0u;
    const auto* ids1 = *reinterpret_cast<const uint32_t* const*>(fleet1 + 0x320u);
    const auto* ids2 = *reinterpret_cast<const uint32_t* const*>(fleet2 + 0x320u);
    if (!ids1 || !ids2) return 0u;

    auto& f1 = t_fc_tls.f1;
    auto& f2 = t_fc_tls.f2;
    f1.clear();
    f2.clear();
    f1.reserve(static_cast<size_t>(n1));
    f2.reserve(static_cast<size_t>(n2));

    for (int32_t i = 0; i < n1; ++i) {
        const uint8_t* sh = ResolveShipById(ids1[i]);
        if (!sh) continue;
        const uint8_t* iface = sh + 0x20u;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(iface);
        const uint8_t* coord = (*reinterpret_cast<const FnGetCoord*>(vt + 8u))(iface);
        f1.push_back({*reinterpret_cast<const int64_t*>(coord + 8u), *reinterpret_cast<const int64_t*>(coord + 0x10u)});
    }
    for (int32_t j = 0; j < n2; ++j) {
        const uint8_t* sh = ResolveShipById(ids2[j]);
        if (!sh) continue;
        const uint8_t* iface = sh + 0x20u;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(iface);
        const uint8_t* coord = (*reinterpret_cast<const FnGetCoord*>(vt + 8u))(iface);
        f2.push_back({*reinterpret_cast<const int64_t*>(coord + 8u), *reinterpret_cast<const int64_t*>(coord + 0x10u)});
    }
    return FleetPairsInRangeSweepImpl(f1.data(), static_cast<int32_t>(f1.size()),
                                      f2.data(), static_cast<int32_t>(f2.size()),
                                      max_dist_sq) ? 1u : 0u;
}

bool InstallFleetCombatPairStub(uintptr_t site_addr, uintptr_t hit_tgt, uintptr_t miss_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[10] = {0x45u, 0x33u, 0xE4u, 0x48u, 0x63u, 0x81u, 0x2Cu, 0x03u, 0x00u, 0x00u};
    uint8_t orig[10]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Save volatile regs + rbx for stack alignment (rcx=fleet1, r14=fleet2, r13=max_dist_sq)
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
    // rcx is already fleet1; mov rdx, r14; mov r8, r13
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xF2u;
    *p++ = 0x4Du; *p++ = 0x89u; *p++ = 0xE8u;
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperFleetPairInRange);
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
    *p++ = 0x84u; *p++ = 0xC0u; // test al, al
    if (!AppendRel32Jcc(p, 0x85u, hit_tgt)) return false;  // jnz hit_tgt
    if (!AppendRel32Jmp(p, miss_tgt)) return false;        // jmp miss_tgt

    return perf_hook::InstallRawNear5Jump("STELLARIS_FleetCombat_AABB", site_addr, orig, sizeof(orig), stub);
}

// g_ModDefDB MESI Guard + CModifier::AddModifier O(N+M) + CopyScaled Dead Rotate NOP
bool InstallModDefOr20mGuardStub(uintptr_t site_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kOr20m[11] = {
        0x81u, 0x8Cu, 0x01u, 0xA8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u
    };
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kOr20m, sizeof(kOr20m)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0xF7u; *p++ = 0x84u; *p++ = 0x01u;
    *p++ = 0xA8u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x20u;
    *p++ = 0x75u; *p++ = 0x0Bu; // jnz +11 (skip `or` if bit already set -> zero MESI RFO!)
    std::memcpy(p, kOr20m, sizeof(kOr20m)); p += sizeof(kOr20m);
    if (!AppendRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_ModDef_MesiGuard", site_addr, orig, sizeof(orig), stub);
}

struct CModSparseTls {
    static constexpr uint32_t kMaxDynamicIds = 262144u;
    uint32_t              cur_gen = 1u;
    std::vector<uint32_t> gen;
    std::vector<int32_t>  pos;

    void EnsureCap(uint32_t need_id) {
        if (need_id < gen.size() || need_id >= kMaxDynamicIds) return;
        size_t nsz = std::max<size_t>(static_cast<size_t>(need_id) + 1024u, gen.size() * 2u);
        if (nsz > kMaxDynamicIds) nsz = kMaxDynamicIds;
        gen.resize(nsz, 0u);
        pos.resize(nsz, 0);
    }
};
thread_local CModSparseTls t_cmod_sparse;

// Per-CModifier striped mutation generation counter (4096 x 4B = 16 KB, alignas(64))
constexpr size_t kCModMutGenSlots = 4096u;
constexpr size_t kCModMutGenMask  = kCModMutGenSlots - 1u;
alignas(64) std::atomic<uint32_t> g_cmod_mut_gen[kCModMutGenSlots]{};

__forceinline size_t CModMutGenIdx(const void* cmod_ptr) noexcept {
    return (reinterpret_cast<uintptr_t>(cmod_ptr) >> 4u) & kCModMutGenMask;
}

// Lazily-grown L1-resident 4B-per-ID cat_mask LUT (copied from g_ModDefDB[uid * 0xB0 + 0x9C])
// Lock-free acquire-load on hot path; tiny spinlock + atomic pointer swap on rare growth (zero UAF).
struct ModCatLutSnap {
    const uint8_t* db_base = nullptr;
    uint32_t       cap     = 0u;
    uint32_t*      data    = nullptr;
};

alignas(64) std::atomic<const ModCatLutSnap*> g_mod_cat_snap{nullptr};
alignas(64) std::atomic_flag                  g_mod_cat_lock = ATOMIC_FLAG_INIT;
std::vector<const ModCatLutSnap*>             g_mod_cat_retired;

__declspec(noinline) const ModCatLutSnap* EnsureModCatLutSlow(const uint8_t* db, uint32_t need_uid) noexcept {
    constexpr uint32_t kMaxModCatLut = 262144u;
    if (!db || need_uid >= kMaxModCatLut) return nullptr;

    while (g_mod_cat_lock.test_and_set(std::memory_order_acquire)) {
        _mm_pause();
    }

    const ModCatLutSnap* cur = g_mod_cat_snap.load(std::memory_order_relaxed);
    if (cur && cur->db_base == db && need_uid < cur->cap) {
        g_mod_cat_lock.clear(std::memory_order_release);
        return cur;
    }

    uint32_t fill_cnt = need_uid + 1u;
    if (g_mod_def_cnt_slot) {
        const int32_t db_cnt = *g_mod_def_cnt_slot;
        if (db_cnt > 0) {
            const uint32_t ucnt = static_cast<uint32_t>(db_cnt);
            if (need_uid >= ucnt) {
                g_mod_cat_lock.clear(std::memory_order_release);
                return nullptr;
            }
            if (ucnt > fill_cnt) fill_cnt = ucnt;
        }
    }
    if (fill_cnt > kMaxModCatLut) {
        g_mod_cat_lock.clear(std::memory_order_release);
        return nullptr;
    }

    auto* next = new ModCatLutSnap();
    next->db_base = db;
    next->cap     = fill_cnt;
    next->data    = new uint32_t[fill_cnt];
    for (uint32_t k = 0u; k < fill_cnt; ++k) {
        next->data[k] = *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(k) * 0xB0u + 0x9Cu);
    }

    g_mod_cat_snap.store(next, std::memory_order_release);
    if (cur) {
        g_mod_cat_retired.push_back(cur);
    }
    g_mod_cat_lock.clear(std::memory_order_release);
    return next;
}

// 4 KB L1-resident bitmap tracking g_ModDefDB[uid * 0xB0 + 0xA8] |= 0x20000000
// Once bit is verified set, subsequent merges skip touching the cold 176B-strided cacheline!
constexpr uint32_t kModFlag29Cap   = 32768u;
constexpr uint32_t kModFlag29Words = kModFlag29Cap / 64u;
alignas(64) std::atomic<uint64_t> g_mod_flag29_bits[kModFlag29Words]{};

static __forceinline void MarkModFlag29Fast(const uint8_t* db, uint32_t uid) noexcept {
    if (uid < kModFlag29Cap) [[likely]] {
        const uint32_t w   = uid >> 6u;
        const uint64_t bit = 1ULL << (uid & 63u);
        if ((g_mod_flag29_bits[w].load(std::memory_order_relaxed) & bit) != 0ULL) [[likely]] {
            return;
        }
        uint32_t* mfl = reinterpret_cast<uint32_t*>(const_cast<uint8_t*>(db) + static_cast<size_t>(uid) * 0xB0u + 0xA8u);
        if ((*mfl & 0x20000000u) == 0u) *mfl |= 0x20000000u;
        g_mod_flag29_bits[w].fetch_or(bit, std::memory_order_relaxed);
        return;
    }
    uint32_t* mfl = reinterpret_cast<uint32_t*>(const_cast<uint8_t*>(db) + static_cast<size_t>(uid) * 0xB0u + 0xA8u);
    if ((*mfl & 0x20000000u) == 0u) *mfl |= 0x20000000u;
}

__declspec(noinline) static void AppendNewCModEntrySlow(uint8_t* dst,
                                                        int64_t scale,
                                                        const uint8_t* se,
                                                        int32_t prev_cnt,
                                                        int32_t& out_pos) noexcept {
    if (scale == 100000LL) {
        g_fn_cmod_add_single(dst, se);
    } else {
        g_fn_cmod_add_scaled(dst, se, scale);
    }
    const int32_t new_cnt = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    out_pos = (new_cnt > prev_cnt) ? (new_cnt - 1) : -1;
}

__declspec(noinline) static void AppendNewCModEntryKVSlow(uint8_t* dst,
                                                          int64_t scale,
                                                          int32_t id,
                                                          int64_t raw_v,
                                                          int32_t prev_cnt,
                                                          int32_t& out_pos) noexcept {
    struct ModEntry16 {
        int64_t  val;
        int32_t  id;
        uint32_t pad;
    };
    const ModEntry16 se{ raw_v, id, 0u };
    if (scale == 100000LL) {
        g_fn_cmod_add_single(dst, &se);
    } else {
        g_fn_cmod_add_scaled(dst, &se, scale);
    }
    const int32_t new_cnt = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    out_pos = (new_cnt > prev_cnt) ? (new_cnt - 1) : -1;
}

static __forceinline void AppendNewCModEntry(uint8_t* dst,
                                             const uint8_t* db,
                                             int64_t scale,
                                             int32_t id,
                                             uint32_t uid,
                                             const uint8_t* se,
                                             int64_t add_v,
                                             int32_t& out_pos) noexcept {
    const int32_t kcnt = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    const int32_t kcap = *reinterpret_cast<const int32_t*>(dst + 0x18u);
    const int32_t vcnt = *reinterpret_cast<const int32_t*>(dst + 0x44u);
    const int32_t vcap = *reinterpret_cast<const int32_t*>(dst + 0x40u);
    int32_t* d_ids     = *reinterpret_cast<int32_t**>(dst + 0x10u);
    uint8_t* d_ents    = *reinterpret_cast<uint8_t**>(dst + 0x38u);

    if (d_ids && d_ents && kcnt == vcnt && kcnt < kcap && vcnt < vcap) [[likely]] {
        d_ids[kcnt] = id;
        *reinterpret_cast<int32_t*>(dst + 0x1Cu) = kcnt + 1;
        uint8_t* de = d_ents + static_cast<size_t>(vcnt) * 16u;
        *reinterpret_cast<int64_t*>(de)        = add_v;
        *reinterpret_cast<int32_t*>(de + 8u)   = id;
        *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
        *reinterpret_cast<int32_t*>(dst + 0x44u) = vcnt + 1;
        MarkModFlag29Fast(db, uid);
        out_pos = kcnt;
        return;
    }
    AppendNewCModEntrySlow(dst, scale, se, kcnt, out_pos);
}

static __forceinline void AppendNewCModEntryKV(uint8_t* dst,
                                               const uint8_t* db,
                                               int64_t scale,
                                               int32_t id,
                                               uint32_t uid,
                                               int64_t raw_v,
                                               int64_t add_v,
                                               int32_t& out_pos) noexcept {
    const int32_t kcnt = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    const int32_t kcap = *reinterpret_cast<const int32_t*>(dst + 0x18u);
    const int32_t vcnt = *reinterpret_cast<const int32_t*>(dst + 0x44u);
    const int32_t vcap = *reinterpret_cast<const int32_t*>(dst + 0x40u);
    int32_t* d_ids     = *reinterpret_cast<int32_t**>(dst + 0x10u);
    uint8_t* d_ents    = *reinterpret_cast<uint8_t**>(dst + 0x38u);

    if (d_ids && d_ents && kcnt == vcnt && kcnt < kcap && vcnt < vcap) [[likely]] {
        d_ids[kcnt] = id;
        *reinterpret_cast<int32_t*>(dst + 0x1Cu) = kcnt + 1;
        uint8_t* de = d_ents + static_cast<size_t>(vcnt) * 16u;
        *reinterpret_cast<int64_t*>(de)        = add_v;
        *reinterpret_cast<int32_t*>(de + 8u)   = id;
        *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
        *reinterpret_cast<int32_t*>(dst + 0x44u) = vcnt + 1;
        MarkModFlag29Fast(db, uid);
        out_pos = kcnt;
        return;
    }
    AppendNewCModEntryKVSlow(dst, scale, id, raw_v, kcnt, out_pos);
}

__declspec(noinline) static void CModifierBreakdownEpilogueCold(uint8_t* dst,
                                                                const uint8_t* src,
                                                                uintptr_t svt,
                                                                const void* arg3,
                                                                int64_t scale,
                                                                uint32_t eff_allow,
                                                                uint32_t excl_mask) noexcept {
    // Exact verified breakdown epilogue (0x002C950E..0x002C9588, arg7 == nullptr)
    const uint32_t masked_allow = eff_allow & (~excl_mask);
    void*          src_ptr      = g_cmod_null_source_ptr;
    uint8_t        has_custom   = 0u;
    int64_t        scale_local  = scale;
    using FnGetChild = const void*(__fastcall*)(const uint8_t*, const void*);
    const void* child_obj = (*reinterpret_cast<const FnGetChild*>(svt + 0x50u))(src, arg3);
    g_fn_cmod_breakdown_emplace(dst + 0x88u,
                                *reinterpret_cast<const uint32_t*>(dst + 0x9Cu),
                                child_obj,
                                &scale_local,
                                &masked_allow,
                                &src_ptr,
                                &has_custom);
    if (src_ptr != g_cmod_null_source_ptr) {
        using FnRel = void(__fastcall*)(void*);
        (*reinterpret_cast<const FnRel*>(*reinterpret_cast<const uintptr_t*>(src_ptr)))(src_ptr);
    }
}

static __forceinline void PrepCModSparseTable(const int32_t* dst_ids, int32_t dst_cnt, uint32_t& out_gen) noexcept {
    uint32_t max_id = 0u;
    for (int32_t i = 0; i < dst_cnt; ++i) {
        const uint32_t uid = static_cast<uint32_t>(dst_ids[i]);
        if (uid < CModSparseTls::kMaxDynamicIds && uid > max_id) max_id = uid;
    }
    t_cmod_sparse.EnsureCap(max_id);

    uint32_t g = ++t_cmod_sparse.cur_gen;
    if (g == 0u) {
        std::fill(t_cmod_sparse.gen.begin(), t_cmod_sparse.gen.end(), 0u);
        g = t_cmod_sparse.cur_gen = 1u;
    }
    const size_t sp_cap = t_cmod_sparse.gen.size();
    for (int32_t i = 0; i < dst_cnt; ++i) {
        const uint32_t id = static_cast<uint32_t>(dst_ids[i]);
        if (id < sp_cap) {
            t_cmod_sparse.gen[id] = g;
            t_cmod_sparse.pos[id] = i;
        }
    }
    out_gen = g;
}

__declspec(noinline) static bool CModifierMergeSparseMaskSlow(uint8_t* dst,
                                                              const uint8_t* db,
                                                              const uint8_t* src_entries,
                                                              uint32_t matched_mask,
                                                              int64_t scale,
                                                              int32_t dst_cnt) noexcept {
    const int32_t* dst_ids     = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
    uint8_t*       dst_entries = *reinterpret_cast<uint8_t**>(dst + 0x38u);
    if (dst_cnt > 0 && (!dst_ids || !dst_entries)) return false;

    uint32_t g = 0u;
    PrepCModSparseTable(dst_ids, dst_cnt, g);

    uint32_t bits = matched_mask;
    while (bits != 0u) {
        unsigned long bi = 0;
        _BitScanForward(&bi, bits);
        bits &= (bits - 1u);
        const uint8_t* se    = src_entries + static_cast<size_t>(bi) * 16u;
        const int32_t  id    = *reinterpret_cast<const int32_t*>(se + 8u);
        const uint32_t uid   = static_cast<uint32_t>(id);
        const int64_t  sv    = *reinterpret_cast<const int64_t*>(se);
        const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);

        if (uid < t_cmod_sparse.gen.size() && t_cmod_sparse.gen[uid] == g) {
            const int32_t p = t_cmod_sparse.pos[uid];
            *reinterpret_cast<int64_t*>(dst_entries + static_cast<size_t>(p) * 16u) += add_v;
        } else {
            int32_t existing_pos = -1;
            if (uid >= CModSparseTls::kMaxDynamicIds) {
                const int32_t  cur_n = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
                const int32_t* d_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
                if (d_ids && cur_n > 0) existing_pos = stellaris_sim::FindInt32KeySimd(d_ids, cur_n, id);
            }
            if (existing_pos >= 0) {
                *reinterpret_cast<int64_t*>(dst_entries + static_cast<size_t>(existing_pos) * 16u) += add_v;
            } else {
                int32_t new_pos = -1;
                AppendNewCModEntry(dst, db, scale, id, uid, se, add_v, new_pos);
                dst_entries = *reinterpret_cast<uint8_t**>(dst + 0x38u);
                if (new_pos >= 0 && uid < CModSparseTls::kMaxDynamicIds) {
                    if (uid >= t_cmod_sparse.gen.size()) t_cmod_sparse.EnsureCap(uid);
                    if (uid < t_cmod_sparse.gen.size()) {
                        t_cmod_sparse.gen[uid] = g;
                        t_cmod_sparse.pos[uid] = new_pos;
                    }
                }
            }
        }
    }
    return true;
}

template <typename IdxT>
__declspec(noinline) static bool CModifierMergeSparseArrSlow(uint8_t* dst,
                                                             const uint8_t* db,
                                                             const uint8_t* src_entries,
                                                             const IdxT* matched_idx,
                                                             int32_t matched_cnt,
                                                             int64_t scale,
                                                             int32_t dst_cnt) noexcept {
    const int32_t* dst_ids     = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
    uint8_t*       dst_entries = *reinterpret_cast<uint8_t**>(dst + 0x38u);
    if (dst_cnt > 0 && (!dst_ids || !dst_entries)) return false;

    uint32_t g = 0u;
    PrepCModSparseTable(dst_ids, dst_cnt, g);

    for (int32_t m = 0; m < matched_cnt; ++m) {
        const int32_t  i     = static_cast<int32_t>(matched_idx[m]);
        const uint8_t* se    = src_entries + static_cast<size_t>(i) * 16u;
        const int32_t  id    = *reinterpret_cast<const int32_t*>(se + 8u);
        const uint32_t uid   = static_cast<uint32_t>(id);
        const int64_t  sv    = *reinterpret_cast<const int64_t*>(se);
        const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);

        if (uid < t_cmod_sparse.gen.size() && t_cmod_sparse.gen[uid] == g) {
            const int32_t p = t_cmod_sparse.pos[uid];
            *reinterpret_cast<int64_t*>(dst_entries + static_cast<size_t>(p) * 16u) += add_v;
        } else {
            int32_t existing_pos = -1;
            if (uid >= CModSparseTls::kMaxDynamicIds) {
                const int32_t  cur_n = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
                const int32_t* d_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
                if (d_ids && cur_n > 0) existing_pos = stellaris_sim::FindInt32KeySimd(d_ids, cur_n, id);
            }
            if (existing_pos >= 0) {
                *reinterpret_cast<int64_t*>(dst_entries + static_cast<size_t>(existing_pos) * 16u) += add_v;
            } else {
                int32_t new_pos = -1;
                AppendNewCModEntry(dst, db, scale, id, uid, se, add_v, new_pos);
                dst_entries = *reinterpret_cast<uint8_t**>(dst + 0x38u);
                if (new_pos >= 0 && uid < CModSparseTls::kMaxDynamicIds) {
                    if (uid >= t_cmod_sparse.gen.size()) t_cmod_sparse.EnsureCap(uid);
                    if (uid < t_cmod_sparse.gen.size()) {
                        t_cmod_sparse.gen[uid] = g;
                        t_cmod_sparse.pos[uid] = new_pos;
                    }
                }
            }
        }
    }
    return true;
}

template <typename IdxT>
static __forceinline bool CModifierMergeMatchedArr(uint8_t* dst,
                                                   const uint8_t* src,
                                                   const uint8_t* db,
                                                   const uint8_t* src_entries,
                                                   int32_t src_cnt,
                                                   const IdxT* matched_idx,
                                                   int32_t matched_cnt,
                                                   int64_t scale) noexcept {
    const int32_t dst_cnt      = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    const int32_t dst_vals_cnt = *reinterpret_cast<const int32_t*>(dst + 0x44u);
    const int32_t src_keys_cnt = *reinterpret_cast<const int32_t*>(src + 0x1Cu);

    if (dst_cnt == 0 && dst_vals_cnt == 0 && dst != src && src_keys_cnt == src_cnt &&
        g_fn_cmod_res_keys && g_fn_cmod_res_vals) {
        if (*reinterpret_cast<const int32_t*>(dst + 0x18u) < matched_cnt) {
            g_fn_cmod_res_keys(dst + 0x08u, matched_cnt);
        }
        if (*reinterpret_cast<const int32_t*>(dst + 0x40u) < matched_cnt) {
            g_fn_cmod_res_vals(dst + 0x30u, matched_cnt);
        }
        int32_t* d_ids  = *reinterpret_cast<int32_t**>(dst + 0x10u);
        uint8_t* d_ents = *reinterpret_cast<uint8_t**>(dst + 0x38u);
        if (d_ids && d_ents &&
            *reinterpret_cast<const int32_t*>(dst + 0x18u) >= matched_cnt &&
            *reinterpret_cast<const int32_t*>(dst + 0x40u) >= matched_cnt) {
            if (scale == 100000LL) {
                for (int32_t m = 0; m < matched_cnt; ++m) {
                    const uint8_t* se  = src_entries + static_cast<size_t>(matched_idx[m]) * 16u;
                    const int32_t  id  = *reinterpret_cast<const int32_t*>(se + 8u);
                    const uint32_t uid = static_cast<uint32_t>(id);
                    d_ids[m] = id;
                    uint8_t* de = d_ents + static_cast<size_t>(m) * 16u;
                    *reinterpret_cast<int64_t*>(de)        = *reinterpret_cast<const int64_t*>(se);
                    *reinterpret_cast<int32_t*>(de + 8u)   = id;
                    *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
                    MarkModFlag29Fast(db, uid);
                }
            } else {
                for (int32_t m = 0; m < matched_cnt; ++m) {
                    const uint8_t* se    = src_entries + static_cast<size_t>(matched_idx[m]) * 16u;
                    const int32_t  id    = *reinterpret_cast<const int32_t*>(se + 8u);
                    const uint32_t uid   = static_cast<uint32_t>(id);
                    const int64_t  add_v = stellaris_sim::Mul1e5Exact(*reinterpret_cast<const int64_t*>(se), scale);
                    d_ids[m] = id;
                    uint8_t* de = d_ents + static_cast<size_t>(m) * 16u;
                    *reinterpret_cast<int64_t*>(de)        = add_v;
                    *reinterpret_cast<int32_t*>(de + 8u)   = id;
                    *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
                    MarkModFlag29Fast(db, uid);
                }
            }
            *reinterpret_cast<int32_t*>(dst + 0x1Cu) = matched_cnt;
            *reinterpret_cast<int32_t*>(dst + 0x44u) = matched_cnt;
            return true;
        }
    }

    if (matched_cnt < 4 || (dst_cnt < 12 && matched_cnt < 12)) {
        for (int32_t m = 0; m < matched_cnt; ++m) {
            const uint8_t* se    = src_entries + static_cast<size_t>(matched_idx[m]) * 16u;
            const int32_t  id    = *reinterpret_cast<const int32_t*>(se + 8u);
            const uint32_t uid   = static_cast<uint32_t>(id);
            const int64_t  sv    = *reinterpret_cast<const int64_t*>(se);
            const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);
            const int32_t  cur_n = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
            const int32_t* d_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
            const int32_t  p     = (d_ids && cur_n > 0) ? stellaris_sim::FindInt32KeySimd(d_ids, cur_n, id) : -1;
            if (p >= 0) {
                uint8_t* d_ents = *reinterpret_cast<uint8_t**>(dst + 0x38u);
                *reinterpret_cast<int64_t*>(d_ents + static_cast<size_t>(p) * 16u) += add_v;
            } else {
                int32_t dummy_pos = -1;
                AppendNewCModEntry(dst, db, scale, id, uid, se, add_v, dummy_pos);
            }
        }
        return true;
    }

    return CModifierMergeSparseArrSlow(dst, db, src_entries, matched_idx, matched_cnt, scale, dst_cnt);
}

// Out-of-line medium path (9 <= src_cnt <= 256): ZERO std::vector, ZERO C++ EH!
__declspec(noinline) static void CModifierAddModifierMedium(uint8_t* dst,
                                                            const uint8_t* src,
                                                            const void* arg3,
                                                            int64_t scale,
                                                            uint32_t allow_mask,
                                                            uint32_t excl_mask,
                                                            const void* arg7,
                                                            bool has_breakdown,
                                                            uintptr_t svt,
                                                            int32_t src_cnt,
                                                            uint32_t eff_allow,
                                                            const uint8_t* db,
                                                            const uint8_t* src_entries) noexcept {
    const ModCatLutSnap* cat_lut = g_mod_cat_snap.load(std::memory_order_acquire);
    uint16_t matched_stack[256];
    int32_t  matched_cnt = 0;

    for (int32_t i = 0; i < src_cnt; ++i) {
        const uint8_t* se  = src_entries + static_cast<size_t>(i) * 16u;
        const int32_t  id  = *reinterpret_cast<const int32_t*>(se + 8u);
        const uint32_t uid = static_cast<uint32_t>(id);
        uint32_t cat_mask  = 0u;
        if (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap) [[likely]] {
            cat_mask = cat_lut->data[uid];
        } else {
            cat_lut = EnsureModCatLutSlow(db, uid);
            cat_mask = (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap)
                           ? cat_lut->data[uid]
                           : *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(uid) * 0xB0u + 0x9Cu);
        }
        if ((cat_mask & eff_allow) == 0u || (cat_mask & excl_mask) != 0u) continue;
        matched_stack[matched_cnt++] = static_cast<uint16_t>(i);
    }

    if (matched_cnt == 0) return;

    if (!CModifierMergeMatchedArr(dst, src, db, src_entries, src_cnt, matched_stack, matched_cnt, scale)) {
        g_orig_cmod_add_modifier(dst, src, arg3, scale, allow_mask, excl_mask, arg7);
        BumpCModMutGen(dst);
        return;
    }

    if (has_breakdown) [[unlikely]] {
        CModifierBreakdownEpilogueCold(dst, src, svt, arg3, scale, eff_allow, excl_mask);
    }
    stellaris_sim::JzmcInvalidateOwner(dst);
    BumpCModMutGen(dst);
}

// Out-of-line large path (src_cnt > 256): isolates std::vector / C++ EH completely off hot entry!
__declspec(noinline) static void CModifierAddModifierLargeSlow(uint8_t* dst,
                                                               const uint8_t* src,
                                                               const void* arg3,
                                                               int64_t scale,
                                                               uint32_t allow_mask,
                                                               uint32_t excl_mask,
                                                               const void* arg7,
                                                               bool has_breakdown,
                                                               uintptr_t svt,
                                                               int32_t src_cnt,
                                                               uint32_t eff_allow,
                                                               const uint8_t* db,
                                                               const uint8_t* src_entries) {
    const ModCatLutSnap* cat_lut = g_mod_cat_snap.load(std::memory_order_acquire);
    std::vector<int32_t> matched_heap;
    matched_heap.reserve(static_cast<size_t>(src_cnt));

    for (int32_t i = 0; i < src_cnt; ++i) {
        const uint8_t* se  = src_entries + static_cast<size_t>(i) * 16u;
        const int32_t  id  = *reinterpret_cast<const int32_t*>(se + 8u);
        const uint32_t uid = static_cast<uint32_t>(id);
        uint32_t cat_mask  = 0u;
        if (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap) [[likely]] {
            cat_mask = cat_lut->data[uid];
        } else {
            cat_lut = EnsureModCatLutSlow(db, uid);
            cat_mask = (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap)
                           ? cat_lut->data[uid]
                           : *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(uid) * 0xB0u + 0x9Cu);
        }
        if ((cat_mask & eff_allow) == 0u || (cat_mask & excl_mask) != 0u) continue;
        matched_heap.push_back(i);
    }

    const int32_t matched_cnt = static_cast<int32_t>(matched_heap.size());
    if (matched_cnt == 0) return;

    if (!CModifierMergeMatchedArr(dst, src, db, src_entries, src_cnt, matched_heap.data(), matched_cnt, scale)) {
        g_orig_cmod_add_modifier(dst, src, arg3, scale, allow_mask, excl_mask, arg7);
        BumpCModMutGen(dst);
        return;
    }

    if (has_breakdown) [[unlikely]] {
        CModifierBreakdownEpilogueCold(dst, src, svt, arg3, scale, eff_allow, excl_mask);
    }
    stellaris_sim::JzmcInvalidateOwner(dst);
    BumpCModMutGen(dst);
}

void __fastcall DetourCModifierAddModifier(uint8_t* dst,
                                           const uint8_t* src,
                                           const void* arg3,
                                           int64_t scale,
                                           uint32_t allow_mask,
                                           uint32_t excl_mask,
                                           const void* arg7) {
    if (!dst || !src || !g_mod_def_db_slot || !*g_mod_def_db_slot ||
        !g_fn_cmod_add_single || !g_fn_cmod_add_scaled) [[unlikely]] {
        g_orig_cmod_add_modifier(dst, src, arg3, scale, allow_mask, excl_mask, arg7);
        if (dst) BumpCModMutGen(dst);
        return;
    }
    const bool has_breakdown = (*reinterpret_cast<const int32_t*>(dst + 0xA8u) > 0);
    if (has_breakdown && (arg7 != nullptr || !g_fn_cmod_breakdown_emplace || !g_cmod_null_source_ptr)) [[unlikely]] {
        g_orig_cmod_add_modifier(dst, src, arg3, scale, allow_mask, excl_mask, arg7);
        BumpCModMutGen(dst);
        return;
    }

    const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(src);
    if ((*reinterpret_cast<const FnCModIsEmpty*>(svt + 0x40u))(src) != 0u) {
        return;
    }

    const int32_t src_cnt = *reinterpret_cast<const int32_t*>(src + 0x44u);
    if (src_cnt <= 0) return;

    const uint32_t eff_allow   = (*reinterpret_cast<const uint32_t*>(dst + 0xACu)) & allow_mask;
    const uint8_t* db          = *g_mod_def_db_slot;
    const uint8_t* src_entries = *reinterpret_cast<const uint8_t* const*>(src + 0x38u);
    if (!src_entries) [[unlikely]] {
        g_orig_cmod_add_modifier(dst, src, arg3, scale, allow_mask, excl_mask, arg7);
        BumpCModMutGen(dst);
        return;
    }

    // Dispatch medium (9..256) and large (>256) out-of-line so hot src_cnt <= 8 has ZERO stack array & ZERO EH!
    if (src_cnt > 8) {
        if (src_cnt <= 256) {
            CModifierAddModifierMedium(dst, src, arg3, scale, allow_mask, excl_mask, arg7,
                                         has_breakdown, svt, src_cnt, eff_allow, db, src_entries);
        } else {
            CModifierAddModifierLargeSlow(dst, src, arg3, scale, allow_mask, excl_mask, arg7,
                                          has_breakdown, svt, src_cnt, eff_allow, db, src_entries);
        }
        return;
    }

    // Small-frame src_cnt <= 8 fast-path: bitmask in register, ZERO matched_stack[256], ZERO std::vector / EH!
    const ModCatLutSnap* cat_lut = g_mod_cat_snap.load(std::memory_order_acquire);
    uint32_t matched_mask = 0u;
    int32_t  matched_cnt  = 0;

    for (int32_t i = 0; i < src_cnt; ++i) {
        const uint8_t* se  = src_entries + static_cast<size_t>(i) * 16u;
        const int32_t  id  = *reinterpret_cast<const int32_t*>(se + 8u);
        const uint32_t uid = static_cast<uint32_t>(id);
        uint32_t cat_mask  = 0u;
        if (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap) [[likely]] {
            cat_mask = cat_lut->data[uid];
        } else {
            cat_lut = EnsureModCatLutSlow(db, uid);
            cat_mask = (cat_lut && cat_lut->db_base == db && uid < cat_lut->cap)
                           ? cat_lut->data[uid]
                           : *reinterpret_cast<const uint32_t*>(db + static_cast<size_t>(uid) * 0xB0u + 0x9Cu);
        }
        if ((cat_mask & eff_allow) == 0u || (cat_mask & excl_mask) != 0u) continue;
        matched_mask |= (1u << static_cast<uint32_t>(i));
        ++matched_cnt;
    }

    if (matched_cnt == 0) {
        return;
    }

    const int32_t dst_cnt      = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    const int32_t dst_vals_cnt = *reinterpret_cast<const int32_t*>(dst + 0x44u);
    const int32_t src_keys_cnt = *reinterpret_cast<const int32_t*>(src + 0x1Cu);

    bool handled_empty_bulk = false;
    if (dst_cnt == 0 && dst_vals_cnt == 0 && dst != src && src_keys_cnt == src_cnt &&
        g_fn_cmod_res_keys && g_fn_cmod_res_vals) {
        if (*reinterpret_cast<const int32_t*>(dst + 0x18u) < matched_cnt) {
            g_fn_cmod_res_keys(dst + 0x08u, matched_cnt);
        }
        if (*reinterpret_cast<const int32_t*>(dst + 0x40u) < matched_cnt) {
            g_fn_cmod_res_vals(dst + 0x30u, matched_cnt);
        }
        int32_t* d_ids  = *reinterpret_cast<int32_t**>(dst + 0x10u);
        uint8_t* d_ents = *reinterpret_cast<uint8_t**>(dst + 0x38u);
        if (d_ids && d_ents &&
            *reinterpret_cast<const int32_t*>(dst + 0x18u) >= matched_cnt &&
            *reinterpret_cast<const int32_t*>(dst + 0x40u) >= matched_cnt) {
            uint32_t bits = matched_mask;
            int32_t  m    = 0;
            while (bits != 0u) {
                unsigned long bi = 0;
                _BitScanForward(&bi, bits);
                bits &= (bits - 1u);
                const uint8_t* se    = src_entries + static_cast<size_t>(bi) * 16u;
                const int32_t  id    = *reinterpret_cast<const int32_t*>(se + 8u);
                const uint32_t uid   = static_cast<uint32_t>(id);
                const int64_t  sv    = *reinterpret_cast<const int64_t*>(se);
                const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);
                d_ids[m] = id;
                uint8_t* de = d_ents + static_cast<size_t>(m) * 16u;
                *reinterpret_cast<int64_t*>(de)        = add_v;
                *reinterpret_cast<int32_t*>(de + 8u)   = id;
                *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
                MarkModFlag29Fast(db, uid);
                ++m;
            }
            *reinterpret_cast<int32_t*>(dst + 0x1Cu) = matched_cnt;
            *reinterpret_cast<int32_t*>(dst + 0x44u) = matched_cnt;
            handled_empty_bulk = true;
        }
    }

    if (!handled_empty_bulk) {
        if (matched_cnt < 4 || dst_cnt < 12) {
            uint32_t bits = matched_mask;
            while (bits != 0u) {
                unsigned long bi = 0;
                _BitScanForward(&bi, bits);
                bits &= (bits - 1u);
                const uint8_t* se    = src_entries + static_cast<size_t>(bi) * 16u;
                const int32_t  id    = *reinterpret_cast<const int32_t*>(se + 8u);
                const uint32_t uid   = static_cast<uint32_t>(id);
                const int64_t  sv    = *reinterpret_cast<const int64_t*>(se);
                const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);
                const int32_t  cur_n = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
                const int32_t* d_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
                const int32_t  p     = (d_ids && cur_n > 0) ? stellaris_sim::FindInt32KeySimd(d_ids, cur_n, id) : -1;
                if (p >= 0) {
                    uint8_t* d_ents = *reinterpret_cast<uint8_t**>(dst + 0x38u);
                    *reinterpret_cast<int64_t*>(d_ents + static_cast<size_t>(p) * 16u) += add_v;
                } else {
                    int32_t dummy_pos = -1;
                    AppendNewCModEntry(dst, db, scale, id, uid, se, add_v, dummy_pos);
                }
            }
        } else {
            if (!CModifierMergeSparseMaskSlow(dst, db, src_entries, matched_mask, scale, dst_cnt)) {
                g_orig_cmod_add_modifier(dst, src, arg3, scale, allow_mask, excl_mask, arg7);
                BumpCModMutGen(dst);
                return;
            }
        }
    }

    if (has_breakdown) [[unlikely]] {
        CModifierBreakdownEpilogueCold(dst, src, svt, arg3, scale, eff_allow, excl_mask);
    }
    stellaris_sim::JzmcInvalidateOwner(dst);
    BumpCModMutGen(dst);
}

__declspec(noinline) static bool CModifierAddPreFilteredSparseSlow(uint8_t* dst,
                                                                   const uint8_t* db,
                                                                   const uint16_t* keys,
                                                                   const int64_t* vals,
                                                                   int32_t cnt,
                                                                   int64_t scale,
                                                                   int32_t dst_cnt) noexcept {
    const int32_t* dst_ids     = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
    uint8_t*       dst_entries = *reinterpret_cast<uint8_t**>(dst + 0x38u);
    if (dst_cnt > 0 && (!dst_ids || !dst_entries)) return false;

    uint32_t g = 0u;
    PrepCModSparseTable(dst_ids, dst_cnt, g);

    for (int32_t m = 0; m < cnt; ++m) {
        const uint32_t uid   = static_cast<uint32_t>(keys[m]);
        const int32_t  id    = static_cast<int32_t>(uid);
        const int64_t  sv    = vals[m];
        const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);

        if (uid < t_cmod_sparse.gen.size() && t_cmod_sparse.gen[uid] == g) {
            const int32_t p = t_cmod_sparse.pos[uid];
            *reinterpret_cast<int64_t*>(dst_entries + static_cast<size_t>(p) * 16u) += add_v;
        } else {
            int32_t new_pos = -1;
            AppendNewCModEntryKV(dst, db, scale, id, uid, sv, add_v, new_pos);
            dst_entries = *reinterpret_cast<uint8_t**>(dst + 0x38u);
            if (new_pos >= 0 && uid < CModSparseTls::kMaxDynamicIds) {
                if (uid >= t_cmod_sparse.gen.size()) t_cmod_sparse.EnsureCap(uid);
                if (uid < t_cmod_sparse.gen.size()) {
                    t_cmod_sparse.gen[uid] = g;
                    t_cmod_sparse.pos[uid] = new_pos;
                }
            }
        }
    }
    return true;
}

bool InstallCopyScaledDeadRotateNops(uintptr_t rot_a, uintptr_t rot_b) {
    uint8_t orig_a[21]{}, orig_b[23]{};
    if (!perf_hook::SafeReadBytes(rot_a, orig_a, sizeof(orig_a))) return false;
    if (!perf_hook::SafeReadBytes(rot_b, orig_b, sizeof(orig_b))) return false;
    if (orig_a[16] != 0xE8u || orig_b[18] != 0xE8u) return false;
    uint8_t nop_a[21]{}, nop_b[23]{};
    std::memset(nop_a, 0x90, sizeof(nop_a));
    std::memset(nop_b, 0x90, sizeof(nop_b));
    bool ok_a = eng::patch::InstallCodeBytesPatch("STELLARIS_CopyScaled_DeadRotA", rot_a, orig_a, nop_a, sizeof(nop_a));
    bool ok_b = eng::patch::InstallCodeBytesPatch("STELLARIS_CopyScaled_DeadRotB", rot_b, orig_b, nop_b, sizeof(nop_b));
    return ok_a && ok_b;
}

// CStrikeCraftComponent::Update (0x0072E280) — Full Detour Fusing {0x1BF,0x1C0,0x1C1}
void __fastcall DetourStrikeCraftCompUpdate(uint8_t* comp, const uint8_t* ctx) {
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!comp || !ctx || !db || !g_fn_strike_craft_launch || !g_combat_regen_def_slot) {
        g_orig_strike_craft_upd(comp, ctx);
        return;
    }

    // Fast ship lookup: skip CShipManager pool when owner matches ctx->ship
    const uint8_t* ship_wrap = *reinterpret_cast<const uint8_t* const*>(comp + 0x18u);
    const uint32_t ship_id = *reinterpret_cast<const uint32_t*>(ship_wrap + 0x80u);
    const uint8_t* ctx_ship = *reinterpret_cast<const uint8_t* const*>(ctx);
    const uint8_t* ship = (ctx_ship && *reinterpret_cast<const uint32_t*>(ctx_ship + 0x18u) == ship_id)
                              ? ctx_ship
                              : ResolveShipById(ship_id);
    if (!ship) {
        g_orig_strike_craft_upd(comp, ctx);
        return;
    }

    // Devirtualized [CShip+0x40]->vfn[+0x90] == ship + 0xB88 (verified on CShip; fallback on NullShip)
    const uint8_t* null_sh = g_null_ship_slot ? *g_null_ship_slot : nullptr;
    const uint8_t* mod = nullptr;
    if (ship != null_sh) {
        mod = ship + 0xB88u;
    } else {
        const uint8_t* iface = ship + 0x40u;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(iface);
        using FnGetMod = const uint8_t*(__fastcall*)(const uint8_t*);
        mod = (*reinterpret_cast<const FnGetMod*>(vt + 0x90u))(iface);
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    int32_t idx_bf = -1, idx_a = -1, idx_b = -1;
    if (count > 0) {
        const auto* keys = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
        const int32_t k_bf = static_cast<int32_t>(g_econ_twin_mod_id);
        const int32_t k_a  = static_cast<int32_t>(g_econ_mod_id_a);
        const int32_t k_b  = static_cast<int32_t>(g_econ_mod_id_b);

        // J-ZMC zero-miss rejection for large modifier tables (count >= 96; <96 goes straight to read-only SSE2)
        const bool any_may = (count < 96) ||
            stellaris_sim::JzmcMayContainKey(mod, keys, count, k_bf) ||
            stellaris_sim::JzmcMayContainKey(mod, keys, count, k_a)  ||
            stellaris_sim::JzmcMayContainKey(mod, keys, count, k_b);
        if (any_may) {
            // Single-pass baseline-SSE2 3-key scan!
            const __m128i vbf = _mm_set1_epi32(k_bf);
            const __m128i va  = _mm_set1_epi32(k_a);
            const __m128i vb  = _mm_set1_epi32(k_b);
            int32_t i = 0;
            for (; i + 4 <= count; i += 4) {
                const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys + i));
                if (idx_bf < 0) {
                    const int m = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, vbf)));
                    if (m) { unsigned long b = 0; _BitScanForward(&b, static_cast<unsigned long>(m)); idx_bf = i + static_cast<int32_t>(b); }
                }
                if (idx_a < 0) {
                    const int m = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, va)));
                    if (m) { unsigned long b = 0; _BitScanForward(&b, static_cast<unsigned long>(m)); idx_a = i + static_cast<int32_t>(b); }
                }
                if (idx_b < 0) {
                    const int m = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, vb)));
                    if (m) { unsigned long b = 0; _BitScanForward(&b, static_cast<unsigned long>(m)); idx_b = i + static_cast<int32_t>(b); }
                }
                if ((idx_bf | idx_a | idx_b) >= 0) break;
            }
            for (; i < count && (idx_bf | idx_a | idx_b) < 0; ++i) {
                const int32_t k = keys[i];
                if (idx_bf < 0 && k == k_bf) idx_bf = i;
                if (idx_a  < 0 && k == k_a)  idx_a  = i;
                if (idx_b  < 0 && k == k_b)  idx_b  = i;
            }
        }
    }

    const auto* vals = (count > 0) ? *reinterpret_cast<const int64_t* const*>(mod + 0x38u) : nullptr;
    int64_t val_bf = 0LL;
    if (idx_bf >= 0 && vals) {
        val_bf = ClampMod1e5(vals[static_cast<size_t>(idx_bf) * 2u], db, static_cast<int32_t>(g_econ_twin_mod_id));
    }

    const uint8_t* tmpl = *reinterpret_cast<const uint8_t* const*>(comp + 0x08u);
    const int64_t base_regen = *reinterpret_cast<const int64_t*>(tmpl + 0x1178u);
    const int64_t mult_bf = val_bf + 100000LL;
    const int64_t prod = stellaris_sim::Mul1e5Exact(base_regen, mult_bf);

    // Exact per-tick regen = (prod * 100000) / 1000000 == prod / 10 (truncated toward zero, with exact overflow split!)
    int64_t regen = 0LL;
    constexpr uint64_t kHalfDiv = 0x53E2D6238DA3ULL;
    constexpr uint64_t kRangeDiv = 0xA7C5AC471B46ULL;
    if ((static_cast<uint64_t>(prod) + kHalfDiv) <= kRangeDiv) {
        regen = (prod * 100000LL) / 1000000LL;
    } else {
        const int64_t q1 = prod / 100000LL;
        const int64_t c1 = q1 * 100000LL;
        const int64_t rem1 = prod - c1;
        const int64_t q2 = c1 / 1000000LL;
        const int64_t rem2 = c1 - q2 * 1000000LL;
        regen = q2 * 100000LL + (rem1 * 100000LL) / 1000000LL + (rem2 * 100000LL) / 1000000LL;
    }

    // Combat branch: launch strike craft & scale regen by combat-regen define
    if (ctx[0x10u] != 0u) {
        const int64_t launch_cd = *reinterpret_cast<const int64_t*>(tmpl + 0x1180u);
        if (*reinterpret_cast<const int64_t*>(comp + 0x20u) >= 100000LL &&
            *reinterpret_cast<const int64_t*>(comp + 0x28u) >= launch_cd) {
            uint8_t* sc_mgr = *reinterpret_cast<uint8_t* const*>(ctx + 0x08u) + 0x930u;
            g_fn_strike_craft_launch(sc_mgr, const_cast<uint8_t*>(ctx_ship), comp);
            *reinterpret_cast<int64_t*>(comp + 0x20u) -= 100000LL;
            const uint8_t* tmpl2 = *reinterpret_cast<const uint8_t* const*>(comp + 0x08u);
            *reinterpret_cast<int64_t*>(comp + 0x28u) -= *reinterpret_cast<const int64_t*>(tmpl2 + 0x1180u);
        }
        regen = stellaris_sim::Mul1e5Exact(regen, *g_combat_regen_def_slot);
    }

    // Inline 0x00BBDF40 (max_count) using already-scanned idx_a & idx_b!
    const uint8_t* tmpl_end = *reinterpret_cast<const uint8_t* const*>(comp + 0x08u);
    const int32_t base_cnt = *reinterpret_cast<const int32_t*>(tmpl_end + 0x1170u);
    const int64_t min_clamp = *reinterpret_cast<const int64_t*>(db + g_off_econ_min);
    const uint32_t fl_a = *reinterpret_cast<const uint32_t*>(db + g_off_econ_flag_a);
    const uint32_t fl_b = *reinterpret_cast<const uint32_t*>(db + g_off_econ_flag_b);

    int64_t val_a = 0LL;
    if (idx_a >= 0 && vals) {
        val_a = vals[static_cast<size_t>(idx_a) * 2u];
        if ((fl_a >> 5u) & 1u) { if (val_a < 0LL) val_a = 0LL; else if (val_a > 100000LL) val_a = 100000LL; }
    }
    int64_t mult_a = val_a + 100000LL;
    if (min_clamp > mult_a) mult_a = min_clamp;
    const int64_t prod_cnt = stellaris_sim::Mul1e5Exact(static_cast<int64_t>(base_cnt) * 100000LL, mult_a);

    int64_t val_b = 0LL;
    if (idx_b >= 0 && vals) {
        val_b = vals[static_cast<size_t>(idx_b) * 2u];
        if ((fl_b >> 5u) & 1u) { if (val_b < 0LL) val_b = 0LL; else if (val_b > 100000LL) val_b = 100000LL; }
    }
    const int64_t sum = prod_cnt + val_b;
    int64_t q = sum / 100000LL;
    if (sum - q * 100000LL != 0LL && sum < 0LL) --q;
    const int64_t max_fp = static_cast<int64_t>(static_cast<int32_t>(q)) * 100000LL;

    const int64_t next_cnt = *reinterpret_cast<const int64_t*>(comp + 0x20u) + regen;
    *reinterpret_cast<int64_t*>(comp + 0x20u) = (next_cnt < max_fp) ? next_cnt : max_fp;

    const int64_t max_cd = *reinterpret_cast<const int64_t*>(tmpl_end + 0x1180u);
    const int64_t next_cd = *reinterpret_cast<const int64_t*>(comp + 0x28u) + 10000LL;
    *reinterpret_cast<int64_t*>(comp + 0x28u) = (next_cd < max_cd) ? next_cd : max_cd;
}

// Shared per-system epoch fleet summaries (64B L2 seqlock + TLS L1);
// survives non-mutating ParFors, invalidated on daily tick/reset/movement/combat.
constexpr uint32_t kSysSummaryCap            = 8192u;
constexpr uint8_t  kSysSummaryMaxAccessOwners = 6u;

struct SysFleetSummaryPayload {
    const void* fleet_arr_ptr          = nullptr;
    uint32_t    epoch                  = 0u;
    uint32_t    sys_id                 = 0xFFFFFFFFu;
    int32_t     total_fleets           = 0;
    uint32_t    single_combat_fleet_id = 0xFFFFFFFFu;
    uint32_t    single_combat_owner    = 0xFFFFFFFFu;
    uint16_t    qual_combat_cnt        = 0u;
    uint16_t    qual_access_cnt        = 0u;
    uint8_t     combat_owner_cnt       = 0u; // 0, 1, or 2 = multi
    uint8_t     access_owner_cnt       = 0u; // 0..6, or 7 = overflow
    uint8_t     any_access_cloaked     = 0u;
    uint8_t     pad                    = 0u;
    uint32_t    access_owners[kSysSummaryMaxAccessOwners]{};
    uint32_t    pad2                   = 0u;
};
static_assert(sizeof(SysFleetSummaryPayload) == 64u, "SysFleetSummaryPayload must fit in 1 cache line");

struct alignas(64) SysFleetSummarySlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch                  = 0u;
    const void*           fleet_arr_ptr          = nullptr;
    uint32_t              sys_id                 = 0xFFFFFFFFu;
    int32_t               total_fleets           = 0;
    uint32_t              single_combat_fleet_id = 0xFFFFFFFFu;
    uint32_t              single_combat_owner    = 0xFFFFFFFFu;
    uint16_t              qual_combat_cnt        = 0u;
    uint16_t              qual_access_cnt        = 0u;
    uint8_t               combat_owner_cnt       = 0u;
    uint8_t               access_owner_cnt       = 0u;
    uint8_t               any_access_cloaked     = 0u;
    uint8_t               pad                    = 0u;
    uint32_t              access_owners[kSysSummaryMaxAccessOwners]{};
};
static_assert(sizeof(SysFleetSummarySlot) == 64u, "SysFleetSummarySlot must fit in 1 cache line");
alignas(64) SysFleetSummarySlot g_sys_fleet_summary[kSysSummaryCap]{};

struct SysFleetSummaryTlsL1 {
    static constexpr uint32_t kSlots = 1024u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    SysFleetSummaryPayload* slots = nullptr;

    SysFleetSummaryTlsL1() noexcept = default;
    ~SysFleetSummaryTlsL1() noexcept {
        if (slots) {
            std::free(slots);
            slots = nullptr;
        }
    }
    SysFleetSummaryTlsL1(const SysFleetSummaryTlsL1&) = delete;
    SysFleetSummaryTlsL1& operator=(const SysFleetSummaryTlsL1&) = delete;

    __forceinline SysFleetSummaryPayload* EnsureSlots() noexcept {
        if (!slots) [[unlikely]] {
            slots = static_cast<SysFleetSummaryPayload*>(
                std::calloc(kSlots, sizeof(SysFleetSummaryPayload)));
        }
        return slots;
    }
};
thread_local SysFleetSummaryTlsL1 t_sys_fleet_l1;

__forceinline void InvalidateSysFleetSummaries() noexcept {
    if (g_sys_summary_epoch.fetch_add(1u, std::memory_order_release) == 0xFFFFFFFFu) {
        g_sys_summary_epoch.fetch_add(1u, std::memory_order_release);
    }
}

uint64_t __fastcall DetourFleetMovEntry(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    const uint64_t r = g_orig_fleet_mov_entry(a1, a2, a3, a4);
    InvalidateSysFleetSummaries();
    return r;
}

uint64_t __fastcall DetourShipCombatPar(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    const uint64_t r = g_orig_ship_combat_par(a1, a2, a3, a4);
    InvalidateSysFleetSummaries();
    return r;
}

static inline void AddDistinctAccessOwner(uint32_t* arr, uint8_t& cnt, uint32_t oid) noexcept {
    if (cnt > kSysSummaryMaxAccessOwners) return;
    for (uint8_t i = 0u; i < cnt; ++i) {
        if (arr[i] == oid) return;
    }
    if (cnt < kSysSummaryMaxAccessOwners) {
        arr[cnt++] = oid;
    } else {
        cnt = static_cast<uint8_t>(kSysSummaryMaxAccessOwners + 1u);
    }
}

const SysFleetSummaryPayload* GetOrBuildSysFleetSummary(const uint8_t* sys, uint32_t sys_id) noexcept {
    if (!sys || !g_fleet_pool_slot || !g_null_fleet_slot) return nullptr;
    const uint32_t sidx = sys_id & 0xFFFFFFu;
    if (sidx >= kSysSummaryCap) return nullptr;

    SysFleetSummaryPayload* const l1_arr = t_sys_fleet_l1.EnsureSlots();
    if (!l1_arr) return nullptr;

    const uint32_t  ep        = g_sys_summary_epoch.load(std::memory_order_acquire);
    const uint32_t* fleet_ids = *reinterpret_cast<const uint32_t* const*>(sys + 0x1268u);
    const int32_t   fcnt      = *reinterpret_cast<const int32_t*>(sys + 0x1274u);

    // L1: 1024-slot direct-mapped TLS mirror (64 KB/thread, zero shared-line traffic, zero fences!)
    SysFleetSummaryPayload& l1 = l1_arr[sidx & SysFleetSummaryTlsL1::kMask];
    if (l1.epoch == ep && l1.sys_id == sys_id &&
        l1.fleet_arr_ptr == fleet_ids && l1.total_fleets == fcnt) {
        return &l1;
    }

    // L2: Single-cache-line shared seqlock with acquire fences on BOTH sides (reads directly into l1!)
    SysFleetSummarySlot& slot = g_sys_fleet_summary[sidx];
    auto try_read_l2_into = [&](SysFleetSummaryPayload& dst) noexcept -> bool {
        const uint32_t s1 = slot.seq.load(std::memory_order_relaxed);
        if ((s1 & 1u) != 0u || s1 == 0u) return false;
        std::atomic_thread_fence(std::memory_order_acquire);
        dst.epoch                  = slot.epoch;
        dst.fleet_arr_ptr          = slot.fleet_arr_ptr;
        dst.sys_id                 = slot.sys_id;
        dst.total_fleets           = slot.total_fleets;
        dst.single_combat_fleet_id = slot.single_combat_fleet_id;
        dst.single_combat_owner    = slot.single_combat_owner;
        dst.qual_combat_cnt        = slot.qual_combat_cnt;
        dst.qual_access_cnt        = slot.qual_access_cnt;
        dst.combat_owner_cnt       = slot.combat_owner_cnt;
        dst.access_owner_cnt       = slot.access_owner_cnt;
        dst.any_access_cloaked     = slot.any_access_cloaked;
        std::memcpy(dst.access_owners, slot.access_owners, sizeof(dst.access_owners));
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_relaxed) == s1 &&
            dst.epoch == ep && dst.sys_id == sys_id &&
            dst.fleet_arr_ptr == fleet_ids && dst.total_fleets == fcnt) {
            return true;
        }
        dst.epoch = 0u;
        return false;
    };

    if (try_read_l2_into(l1)) {
        return &l1;
    }

    // Claim slot BEFORE scanning sys->fleets to eliminate 16-way cold-start thundering herd
    // Bounded 512-pause spin ensures deadlock is mathematically impossible.
    bool     claimed     = false;
    uint32_t claimed_seq = 0u;
    for (uint32_t spin = 0u; spin < 512u; ++spin) {
        uint32_t cur = slot.seq.load(std::memory_order_acquire);
        if ((cur & 1u) == 0u) {
            if (spin > 0u && cur != 0u && try_read_l2_into(l1)) {
                return &l1;
            }
            if (slot.seq.compare_exchange_weak(cur, cur + 1u,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
                claimed     = true;
                claimed_seq = cur;
                break;
            }
        }
        _mm_pause();
    }
    if (!claimed && try_read_l2_into(l1)) {
        return &l1;
    }

    l1.epoch                  = ep;
    l1.sys_id                 = sys_id;
    l1.fleet_arr_ptr          = fleet_ids;
    l1.total_fleets           = fcnt;
    l1.single_combat_fleet_id = 0xFFFFFFFFu;
    l1.single_combat_owner    = 0xFFFFFFFFu;
    l1.qual_combat_cnt        = 0u;
    l1.qual_access_cnt        = 0u;
    l1.combat_owner_cnt       = 0u;
    l1.access_owner_cnt       = 0u;
    l1.any_access_cloaked     = 0u;
    l1.pad                    = 0u;
    l1.pad2                   = 0u;

    const uint8_t* const null_fl = *g_null_fleet_slot;
    const uint8_t* const fl_pool = *g_fleet_pool_slot;
    const uint32_t       fl_cap  = fl_pool ? *reinterpret_cast<const uint32_t*>(fl_pool + 0x20u) : 0u;
    const uint8_t* const fl_arr  = fl_pool ? *reinterpret_cast<const uint8_t* const*>(fl_pool + 0x18u) : nullptr;
    if (fleet_ids && fcnt > 0) {
        for (int32_t i = 0; i < fcnt; ++i) {
            if (i + 4 < fcnt) {
                _mm_prefetch(reinterpret_cast<const char*>(fleet_ids + i + 4), _MM_HINT_T0);
                if (fl_arr) {
                    const uint32_t pidx = fleet_ids[i + 4] & 0xFFFFFFu;
                    if (pidx < fl_cap) {
                        const uint8_t* pf = *reinterpret_cast<const uint8_t* const*>(fl_arr + static_cast<size_t>(pidx) * 16u + 8u);
                        if (pf) {
                            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x18u), _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x320u), _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x1268u), _MM_HINT_T0);
                        }
                    }
                }
            }
            const uint32_t fid = fleet_ids[i];
            const uint8_t* f   = null_fl;
            if (fl_arr) {
                const uint32_t fidx = fid & 0xFFFFFFu;
                if (fidx < fl_cap) {
                    const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(fl_arr + static_cast<size_t>(fidx) * 16u + 8u);
                    if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x30u) == fid) f = obj;
                }
            }
            if (!f || f == null_fl) continue;
            // Devirtualize [f+0x18]->vtable[+0x20]() against ICF ret-true stub
            const uint8_t* const f_iface = f + 0x18u;
            const uintptr_t f_vt  = *reinterpret_cast<const uintptr_t*>(f_iface);
            const uintptr_t f_vfn = *reinterpret_cast<const uintptr_t*>(f_vt + 0x20u);
            if (f_vfn != g_icf_ret_true_va) {
                using FnBoolV = uint8_t(__fastcall*)(const void*);
                if (reinterpret_cast<FnBoolV>(f_vfn)(f_iface) == 0u) continue;
            }

            const uint32_t flags  = *reinterpret_cast<const uint32_t*>(f + 0x1268u);
            const int32_t  nships = *reinterpret_cast<const int32_t*>(f + 0x32Cu);
            const int32_t  mia    = *reinterpret_cast<const int32_t*>(f + 0x1340u);
            const uint32_t oid    = *reinterpret_cast<const uint32_t*>(f + 0x448u);

            // Combat eligibility (exact 0x00E8EF8D..0x00E8F053)
            if (((flags >> 10u) & 1u) != 0u &&
                ((flags >> 21u) & 1u) == 0u &&
                nships > 0 && mia != nships) {
                if (l1.qual_combat_cnt < 0xFFFFu) ++l1.qual_combat_cnt;
                l1.single_combat_fleet_id = fid;
                if (l1.combat_owner_cnt == 0u) {
                    l1.single_combat_owner = oid;
                    l1.combat_owner_cnt    = 1u;
                } else if (l1.combat_owner_cnt == 1u && l1.single_combat_owner != oid) {
                    l1.combat_owner_cnt = 2u;
                }
            }

            // System-access hostility eligibility (exact 0x008202E2..0x00820396)
            bool qa = true;
            if (nships != 0) {
                const int32_t sub = *reinterpret_cast<const int32_t*>(f + 0x134Cu);
                if (sub > 0 && sub >= (nships - mia)) qa = false;
            }
            if (qa && ((flags & 0x28u) != 0u || mia >= nships)) qa = false;
            if (qa) {
                const uint8_t st = f[0x1280u];
                if (((flags >> 4u) & 1u) == 0u && st != 0u) {
                    qa = false;
                } else if (((flags >> 10u) & 1u) != 0u) {
                    if (((flags >> 1u) & 1u) != 0u) {
                        if (st != 0x0Au) {
                            if (st != 0u) qa = false;
                        } else if (((flags >> 9u) & 1u) == 0u) {
                            qa = false;
                        } else if (*reinterpret_cast<const int64_t*>(f + 0x308u) <= 0LL && st != 0u) {
                            qa = false;
                        }
                    } else {
                        if (st == 4u) qa = false;
                        else if (*reinterpret_cast<const int64_t*>(f + 0x308u) <= 0LL && st != 0u) qa = false;
                    }
                } else if (st != 0u) {
                    qa = false;
                }
            }
            if (qa) {
                if (l1.qual_access_cnt < 0xFFFFu) ++l1.qual_access_cnt;
                if (((flags >> 13u) & 1u) != 0u) l1.any_access_cloaked = 1u;
                AddDistinctAccessOwner(l1.access_owners, l1.access_owner_cnt, oid);
            }
        }
    }

    if (claimed) {
        std::atomic_thread_fence(std::memory_order_release);
        slot.epoch                  = l1.epoch;
        slot.fleet_arr_ptr          = l1.fleet_arr_ptr;
        slot.sys_id                 = l1.sys_id;
        slot.total_fleets           = l1.total_fleets;
        slot.single_combat_fleet_id = l1.single_combat_fleet_id;
        slot.single_combat_owner    = l1.single_combat_owner;
        slot.qual_combat_cnt        = l1.qual_combat_cnt;
        slot.qual_access_cnt        = l1.qual_access_cnt;
        slot.combat_owner_cnt       = l1.combat_owner_cnt;
        slot.access_owner_cnt       = l1.access_owner_cnt;
        slot.any_access_cloaked     = l1.any_access_cloaked;
        std::memcpy(slot.access_owners, l1.access_owners, sizeof(slot.access_owners));
        std::atomic_thread_fence(std::memory_order_release);
        slot.seq.store(claimed_seq + 2u, std::memory_order_release);
    }
    return &l1;
}

struct SysAccessSlot {
    void*    country = nullptr;
    void*    owner   = nullptr;
    uint32_t gen     = 0u;
    uint16_t bits    = 0u;
    uint16_t pad     = 0u;
};

struct SysAccessHostileSlot {
    const void* country     = nullptr;
    uint32_t    other_id    = 0xFFFFFFFFu;
    uint32_t    gen         = 0u;
    uint8_t     is_hostile  = 0u;
    uint8_t     pad[3]{};
};

struct SysAccessTls {
    static constexpr uint32_t kSlots        = 128u;
    static constexpr uint32_t kMask         = kSlots - 1u;
    static constexpr uint32_t kDenseOwners  = 1024u;
    static constexpr uint32_t kHostileSlots = 256u;
    static constexpr uint32_t kHostileMask  = kHostileSlots - 1u;
    static constexpr uint32_t kRestrSlots   = 2048u;
    static constexpr uint32_t kRestrMask    = kRestrSlots - 1u;

    uint32_t             gen = 1u;
    const void*          dense_country = nullptr;
    uint32_t             dense_gen[kDenseOwners]{};
    uint16_t             dense_bits[kDenseOwners]{};
    SysAccessSlot        slots[kSlots]{};
    SysAccessHostileSlot hostile_slots[kHostileSlots]{};

    const void*          restr_country = nullptr;
    int32_t              restr_cnt     = 0;
    uint32_t             restr_gen     = 1u;
    uint8_t              restr_hashed  = 0u;
    uint32_t             restr_slot_gen[kRestrSlots]{};
    uint32_t             restr_slot_key[kRestrSlots]{};
};
thread_local SysAccessTls t_sys_access;

struct CloakDetFlatTls {
    const void*            active_map = nullptr;
    uint32_t               cur_gen    = 1u;
    std::vector<uint32_t>  vals;
    std::vector<uint32_t>  keys;
    std::vector<uint32_t>  gen;
};
thread_local CloakDetFlatTls t_cloak_det_flat;

void __fastcall DetourSysAccessUpdate(void* country) {
    if (!stellaris_deep::IsInReadOnlyParForContext()) {
        InvalidateSysFleetSummaries();
    }

    const void* const prev_dense_country = t_sys_access.dense_country;
    if (++t_sys_access.gen == 0u) {
        std::memset(t_sys_access.dense_gen, 0, sizeof(t_sys_access.dense_gen));
        std::memset(t_sys_access.slots, 0, sizeof(t_sys_access.slots));
        std::memset(t_sys_access.hostile_slots, 0, sizeof(t_sys_access.hostile_slots));
        t_sys_access.gen = 1u;
    }
    t_sys_access.dense_country = country;

    // Build TLS hashset for country->0xE0 restricted systems when count >= 8
    t_sys_access.restr_country = country;
    t_sys_access.restr_cnt     = 0;
    t_sys_access.restr_hashed  = 0u;
    if (country) {
        const auto* c_bytes = static_cast<const uint8_t*>(country);
        const int32_t rcnt = *reinterpret_cast<const int32_t*>(c_bytes + 0xECu);
        const uint32_t* rarr = *reinterpret_cast<const uint32_t* const*>(c_bytes + 0xE0u);
        t_sys_access.restr_cnt = rcnt;
        if (rarr && rcnt >= 8 && rcnt < 1024) {
            if (++t_sys_access.restr_gen == 0u) {
                std::memset(t_sys_access.restr_slot_gen, 0, sizeof(t_sys_access.restr_slot_gen));
                t_sys_access.restr_gen = 1u;
            }
            const uint32_t rg = t_sys_access.restr_gen;
            for (int32_t i = 0; i < rcnt; ++i) {
                const uint32_t sid = rarr[i];
                uint32_t sl = (sid * 0x9E3779B1u) & SysAccessTls::kRestrMask;
                while (t_sys_access.restr_slot_gen[sl] == rg && t_sys_access.restr_slot_key[sl] != sid) {
                    sl = (sl + 1u) & SysAccessTls::kRestrMask;
                }
                t_sys_access.restr_slot_gen[sl] = rg;
                t_sys_access.restr_slot_key[sl] = sid;
            }
            t_sys_access.restr_hashed = 1u;
        }
    }

    // flatten country->0x1768 (CCloakingDetectionMap) into L1-resident TLS dense array
    // for the duration of 0x0820130 so every 0x0BFB320 lookup hits L1 instead of Robin-Hood L3!
    const uint8_t* const prev_map = static_cast<const uint8_t*>(t_cloak_det_flat.active_map);
    const uint8_t* const cmap = country ? (static_cast<const uint8_t*>(country) + 0x1768u) : nullptr;
    if (cmap) {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(cmap + 0x38u);
        if (cnt > 0) {
            const uint8_t* const buckets = *reinterpret_cast<const uint8_t* const*>(cmap + 0x30u);
            const int32_t mask = *reinterpret_cast<const int32_t*>(cmap + 0x3Cu);
            const uint8_t max_psl = *(cmap + 0x40u);
            if (buckets && mask > 0) {
                if (++t_cloak_det_flat.cur_gen == 0u) {
                    std::fill(t_cloak_det_flat.gen.begin(), t_cloak_det_flat.gen.end(), 0u);
                    t_cloak_det_flat.cur_gen = 1u;
                }
                const uint32_t g = t_cloak_det_flat.cur_gen;
                const int32_t total_slots = mask + static_cast<int32_t>(max_psl) + 1;
                bool ok = true;
                for (int32_t i = 0; i < total_slots; ++i) {
                    const uint8_t* b = buckets + static_cast<size_t>(i) * 12u;
                    const uint8_t psl = b[0];
                    if (psl == 0u || psl == 0xFFu) continue;
                    const uint32_t k = *reinterpret_cast<const uint32_t*>(b + 4u);
                    const uint32_t v = *reinterpret_cast<const uint32_t*>(b + 8u);
                    const uint32_t sidx = k & 0xFFFFFFu;
                    if (sidx >= 16384u) { ok = false; break; }
                    if (sidx >= t_cloak_det_flat.vals.size()) {
                        const size_t nsz = std::max<size_t>(sidx + 256u, t_cloak_det_flat.vals.size() * 2u);
                        t_cloak_det_flat.vals.resize(nsz, 0u);
                        t_cloak_det_flat.keys.resize(nsz, 0u);
                        t_cloak_det_flat.gen.resize(nsz, 0u);
                    }
                    if (t_cloak_det_flat.gen[sidx] == g && t_cloak_det_flat.keys[sidx] != k) {
                        ok = false;
                        break;
                    }
                    t_cloak_det_flat.vals[sidx] = v;
                    t_cloak_det_flat.keys[sidx] = k;
                    t_cloak_det_flat.gen[sidx]  = g;
                }
                if (ok) {
                    t_cloak_det_flat.active_map = cmap;
                }
            }
        }
    }

    g_orig_sys_access_update(country);
    t_cloak_det_flat.active_map = prev_map;
    t_sys_access.dense_country  = prev_dense_country;
    if (prev_dense_country != nullptr && prev_dense_country != country) {
        if (++t_sys_access.gen == 0u) {
            std::memset(t_sys_access.dense_gen, 0, sizeof(t_sys_access.dense_gen));
            std::memset(t_sys_access.slots, 0, sizeof(t_sys_access.slots));
            std::memset(t_sys_access.hostile_slots, 0, sizeof(t_sys_access.hostile_slots));
            t_sys_access.gen = 1u;
        }
    }
}

static inline uint8_t MemoizedIsHostileToCountry(const uint8_t* country, uint32_t other_id) noexcept {
    const uint32_t my_id = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    if (other_id == my_id) return 0u;
    const uint32_t g   = t_sys_access.gen;
    const uint32_t idx = (other_id * 0x9E3779B1u) & SysAccessTls::kHostileMask;
    auto& hs = t_sys_access.hostile_slots[idx];
    if (hs.gen == g && hs.country == country && hs.other_id == other_id) {
        return hs.is_hostile;
    }
    const uint8_t* other = ResolvePoolObj(g_country_pool_slot, g_null_country_slot, other_id, 0x20u);
    uint8_t res = 0u;
    if (other && other != country && g_fn_country_is_hostile_alt) {
        res = g_fn_country_is_hostile_alt(other, country) != 0u ? 1u : 0u;
    }
    hs.country    = country;
    hs.other_id   = other_id;
    hs.is_hostile = res;
    hs.gen        = g;
    return res;
}

// Returns: 0 = proven NO hostile fleet, 2 = proven uncloaked hostile fleet, 1 = fallback to original loop
uint8_t __fastcall HelperSysAccessHostileFast(const uint8_t* country, const uint8_t* sys) noexcept {
    if (!country || !sys || !g_fn_country_is_hostile_alt || !g_country_pool_slot || !g_null_country_slot) {
        return 1u;
    }
    const int32_t fcnt = *reinterpret_cast<const int32_t*>(sys + 0x1274u);
    if (fcnt <= 0) return 0u;
    if (!stellaris_deep::IsInReadOnlyParForContext()) return 1u;

    const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(sys + 0x08u);
    const SysFleetSummaryPayload* const sum = GetOrBuildSysFleetSummary(sys, sys_id);
    if (!sum) return 1u;

    if (sum->qual_access_cnt == 0u) return 0u;
    if (sum->access_owner_cnt == 0u) return 0u;

    const uint32_t my_id = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    if (sum->access_owner_cnt == 1u && sum->access_owners[0] == my_id) return 0u;
    if (sum->access_owner_cnt > kSysSummaryMaxAccessOwners) return 1u;

    bool any_hostile = false;
    for (uint8_t i = 0u; i < sum->access_owner_cnt; ++i) {
        if (MemoizedIsHostileToCountry(country, sum->access_owners[i]) != 0u) {
            any_hostile = true;
            break;
        }
    }
    if (!any_hostile) return 0u;
    if (sum->any_access_cloaked == 0u) return 2u;
    return 1u;
}

uint8_t __fastcall HelperSysAccessIsRestricted(const uint8_t* country, uint32_t sys_id) noexcept {
    if (!country) return 0u;
    if (t_sys_access.restr_country == country) {
        if (t_sys_access.restr_cnt <= 0) return 0u;
        if (t_sys_access.restr_hashed != 0u) {
            const uint32_t rg = t_sys_access.restr_gen;
            uint32_t sl = (sys_id * 0x9E3779B1u) & SysAccessTls::kRestrMask;
            while (t_sys_access.restr_slot_gen[sl] == rg) {
                if (t_sys_access.restr_slot_key[sl] == sys_id) return 1u;
                sl = (sl + 1u) & SysAccessTls::kRestrMask;
            }
            return 0u;
        }
    }
    const int32_t rcnt = *reinterpret_cast<const int32_t*>(country + 0xECu);
    if (rcnt <= 0) return 0u;
    const uint32_t* rarr = *reinterpret_cast<const uint32_t* const*>(country + 0xE0u);
    if (!rarr) return 0u;
    for (int32_t i = 0; i < rcnt; ++i) {
        if (rarr[i] == sys_id) return 1u;
    }
    return 0u;
}

bool InstallSysAccessHostileStub(const char* name,
                                 uintptr_t site_addr,
                                 uintptr_t post_hostile_tgt,
                                 const uint8_t* expected16,
                                 bool restore_r14) {
    uint8_t orig[16]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, expected16, 16u) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 128u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Preserve rbx, align stack, call HelperSysAccessHostileFast(r13, r12)
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;               // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE9u;               // mov rcx, r13 (country)
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE2u;               // mov rdx, r12 (sys)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperSysAccessHostileFast);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;               // mov rsp, rbx
    *p++ = 0x5Bu;

    // al == 1 -> fallback to original loop
    *p++ = 0x3Cu; *p++ = 0x01u;
    uint8_t* je_fb = p;
    *p++ = 0x74u; *p++ = 0x00u;                             // je .fallback

    if (restore_r14) {
        *p++ = 0x4Du; *p++ = 0x8Du; *p++ = 0xB5u;
        *p++ = 0xF8u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u;
    }
    // al == 2 -> or r15w, 2
    *p++ = 0x3Cu; *p++ = 0x02u;
    *p++ = 0x75u; *p++ = 0x05u;                             // jne +5
    *p++ = 0x66u; *p++ = 0x41u; *p++ = 0x83u; *p++ = 0xCFu; *p++ = 0x02u; // or r15w, 2
    if (!AppendRel32Jmp(p, post_hostile_tgt)) return false;

    // .fallback: replay original 16 bytes + jmp site_addr + 16
    je_fb[1] = static_cast<uint8_t>(p - (je_fb + 2));
    std::memcpy(p, orig, 16u); p += 16u;
    if (!AppendRel32Jmp(p, site_addr + 16u)) return false;

    return perf_hook::InstallRawNear5Jump(name, site_addr, orig, 16u, stub);
}

bool InstallSysAccessRestrictedStub(uintptr_t site_addr, uintptr_t done_tgt) {
    static constexpr uint8_t kExpected[11] = {
        0x45u, 0x8Bu, 0x4Cu, 0x24u, 0x08u, 0x33u, 0xF6u, 0x8Bu, 0xD6u, 0x8Bu, 0xCEu
    };
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u;               // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE9u;               // mov rcx, r13 (country)
    *p++ = 0x41u; *p++ = 0x8Bu; *p++ = 0x54u; *p++ = 0x24u; *p++ = 0x08u; // mov edx, [r12 + 8] (sys_id)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperSysAccessIsRestricted);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                             // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu;               // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x84u; *p++ = 0xC0u;                             // test al, al
    *p++ = 0x74u; *p++ = 0x05u;                             // jz +5
    *p++ = 0x66u; *p++ = 0x41u; *p++ = 0x83u; *p++ = 0xCFu; *p++ = 0x08u; // or r15w, 8
    *p++ = 0x33u; *p++ = 0xF6u;                             // xor esi, esi (live for 0x008206F6!)
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_SysAccess_RestrictedO1", site_addr, orig, sizeof(orig), stub);
}

// 0x00E8ED70: CFleetCombat::FindTargetsInRange fast-exit via shared SysFleetSummary
void __fastcall DetourFleetCombatCheck(uint8_t* fc) {
    if (!fc) return;
    uint8_t* my_fleet = *reinterpret_cast<uint8_t* const*>(fc + 0x78u);
    if (!my_fleet || !g_gal_pool_slot || !g_null_gal_slot || !g_fleet_pool_slot || !g_null_fleet_slot) {
        g_orig_fleet_combat_check(fc);
        return;
    }

    auto clear_and_ret = [&]() noexcept {
        *reinterpret_cast<int32_t*>(fc + 0x154u) = 0;
        *reinterpret_cast<int32_t*>(fc + 0x16Cu) = 0;
        fc[0x170u] = 0u;
    };

    // Exact entry eligibility checks (0x00E8EDB2..0x00E8EE24)
    const int32_t fstate = *reinterpret_cast<const int32_t*>(my_fleet + 0x690u);
    if (fstate == 0 || fstate == 1 || fstate == 4 || fstate == 5) {
        clear_and_ret();
        return;
    }
    const uint32_t fflags = *reinterpret_cast<const uint32_t*>(my_fleet + 0x1268u);
    if (((fflags >> 10u) & 1u) == 0u) {
        clear_and_ret();
        return;
    }
    const int32_t nships = *reinterpret_cast<const int32_t*>(my_fleet + 0x32Cu);
    if (nships != 0) {
        const int32_t sub = *reinterpret_cast<const int32_t*>(my_fleet + 0x134Cu);
        if (sub > 0 && sub >= (nships - *reinterpret_cast<const int32_t*>(my_fleet + 0x1340u))) {
            clear_and_ret();
            return;
        }
    }
    if (my_fleet[0x1280u] == 0x0Cu) {
        clear_and_ret();
        return;
    }

    // Resolve system via my_fleet->0x38->vfn[+0x08]() -> coord->+0x20
    const uint8_t* iface = my_fleet + 0x38u;
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(iface);
    const uint8_t* coord = (*reinterpret_cast<const FnGetCoord*>(vt + 8u))(iface);
    const uint32_t sys_id = coord ? *reinterpret_cast<const uint32_t*>(coord + 0x20u) : 0xFFFFFFFFu;
    const uint8_t* sys    = ResolvePoolObj(g_gal_pool_slot, g_null_gal_slot, sys_id, 0x08u);
    if (!sys) {
        g_orig_fleet_combat_check(fc);
        return;
    }

    const int32_t fcnt = *reinterpret_cast<const int32_t*>(sys + 0x1274u);
    if (fcnt <= 0) {
        clear_and_ret();
        return;
    }
    const uint32_t my_fid = *reinterpret_cast<const uint32_t*>(my_fleet + 0x30u);
    if (fcnt == 1) {
        const uint32_t* fids = *reinterpret_cast<const uint32_t* const*>(sys + 0x1268u);
        if (fids && fids[0] == my_fid) {
            clear_and_ret();
            return;
        }
    }

    // Shared per-system epoch summary O(1) peaceful fast-exit during read-only ParFor
    const bool special_self_hostile =
        (*reinterpret_cast<const int32_t*>(my_fleet + 0x1310u) == 2) ||
        (g_fc_special_flag_ptr == nullptr) ||
        (*g_fc_special_flag_ptr != 0u);

    if (stellaris_deep::IsInReadOnlyParForContext()) {
        const SysFleetSummaryPayload* const sum = GetOrBuildSysFleetSummary(sys, sys_id);
        if (sum) {
            if (sum->qual_combat_cnt == 0u ||
                (sum->qual_combat_cnt == 1u && sum->single_combat_fleet_id == my_fid)) {
                clear_and_ret();
                return;
            }
            if (!special_self_hostile && sum->combat_owner_cnt == 1u) {
                const uint32_t my_oid = *reinterpret_cast<const uint32_t*>(my_fleet + 0x448u);
                if (sum->single_combat_owner == my_oid) {
                    clear_and_ret();
                    return;
                }
            }
        }
    } else {
        InvalidateSysFleetSummaries();
    }

    g_orig_fleet_combat_check(fc);
}

// 0x007BC250: UpdateSystemVisibility — Shared epoch SysPlanetSummary + dense O(1) known-planet & surveyed bitsets
struct VisSurveyedTlsLg {
    static constexpr uint32_t kMaxSysIdx = 65536u;
    const void*           last_arr      = nullptr;
    int32_t               last_cnt      = 0;
    uint32_t              last_ep       = 0u;
    uint32_t              last_sess_gen = 0u;
    uint32_t              last_first    = 0xFFFFFFFFu;
    uint32_t              last_last     = 0xFFFFFFFFu;
    uint32_t              cap           = 0u;
    uint8_t               has_overflow  = 0u;
    std::vector<uint64_t> present;
    std::vector<uint64_t> collide;
    std::vector<uint8_t>  top_gen;

    void AddRange(const uint32_t* arr, int32_t start, int32_t cnt) noexcept {
        uint32_t max_i = (cap > 0u) ? (cap - 1u) : 0u;
        bool any_valid = (cap > 0u);
        for (int32_t i = start; i < cnt; ++i) {
            const uint32_t idx = arr[i] & 0xFFFFFFu;
            if (idx >= kMaxSysIdx) {
                has_overflow = 1u;
            } else {
                any_valid = true;
                if (idx > max_i) max_i = idx;
            }
        }
        if (!any_valid) return;
        const uint32_t need_cap = max_i + 1u;
        if (need_cap > cap) {
            const size_t need_words = (static_cast<size_t>(need_cap) + 63u) >> 6u;
            if (present.size() < need_words) {
                present.resize(need_words, 0ULL);
                collide.resize(need_words, 0ULL);
            }
            if (top_gen.size() < need_cap) {
                top_gen.resize(need_cap, 0u);
            }
            cap = need_cap;
        }
        for (int32_t i = start; i < cnt; ++i) {
            const uint32_t k   = arr[i];
            const uint32_t idx = k & 0xFFFFFFu;
            if (idx >= kMaxSysIdx) continue;
            const uint8_t  gen = static_cast<uint8_t>(k >> 24u);
            const size_t   w   = idx >> 6u;
            const uint64_t bit = 1ULL << (idx & 63u);
            if ((present[w] & bit) == 0ULL) {
                present[w]   |= bit;
                top_gen[idx]  = gen;
            } else if (top_gen[idx] != gen) {
                collide[w] |= bit;
            }
        }
    }
};
thread_local VisSurveyedTlsLg t_vis_surveyed_lg;

static inline bool IsSystemSurveyedFastLg(const uint8_t* country, uint32_t sys_id, bool in_parfor_ro, uint32_t ep) noexcept {
    if (!country) return false;
    const uint8_t* intel = *reinterpret_cast<const uint8_t* const*>(country + 0x2C88u + g_country_hi_delta);
    if (!intel) return false;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(intel + 0x5Cu);
    if (cnt <= 0) return false;
    const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(intel + 0x50u);
    if (!arr) return false;
    if (cnt <= 8 || !in_parfor_ro || ep == 0u) {
        int32_t i = 0;
        if (cnt >= 4) {
            const __m128i needle = _mm_set1_epi32(static_cast<int>(sys_id));
            for (; i + 4 <= cnt; i += 4) {
                const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
                if (_mm_movemask_epi8(_mm_cmpeq_epi32(v, needle)) != 0) return true;
            }
        }
        for (; i < cnt; ++i) {
            if (arr[i] == sys_id) return true;
        }
        return false;
    }

    auto& tls = t_vis_surveyed_lg;
    const uint32_t sess_gen = g_lg_session_gen.load(std::memory_order_acquire);
    const uint32_t first_v  = arr[0];
    const uint32_t last_v   = arr[cnt - 1];
    const bool same_base = (tls.last_sess_gen == sess_gen) &&
                           (tls.last_ep == ep) &&
                           (arr == tls.last_arr) &&
                           (cnt >= tls.last_cnt) &&
                           (tls.last_cnt > 0) &&
                           (first_v == tls.last_first);
    if (!same_base) {
        if (tls.cap > 0u) {
            const size_t used_words = (static_cast<size_t>(tls.cap) + 63u) >> 6u;
            if (used_words > 0u) {
                std::memset(tls.present.data(), 0, used_words * sizeof(uint64_t));
                std::memset(tls.collide.data(), 0, used_words * sizeof(uint64_t));
            }
        }
        tls.cap           = 0u;
        tls.has_overflow  = 0u;
        tls.last_arr      = arr;
        tls.last_cnt      = cnt;
        tls.last_ep       = ep;
        tls.last_sess_gen = sess_gen;
        tls.last_first    = first_v;
        tls.last_last     = last_v;
        tls.AddRange(arr, 0, cnt);
    } else if (cnt > tls.last_cnt) {
        tls.AddRange(arr, tls.last_cnt, cnt);
        tls.last_cnt  = cnt;
        tls.last_last = last_v;
    }

    const uint32_t sidx = sys_id & 0xFFFFFFu;
    if (sidx < tls.cap) {
        const size_t   w   = sidx >> 6u;
        const uint64_t bit = 1ULL << (sidx & 63u);
        if ((tls.present[w] & bit) == 0ULL) return false;
        if ((tls.collide[w] & bit) == 0ULL) {
            return tls.top_gen[sidx] == static_cast<uint8_t>(sys_id >> 24u);
        }
        for (int32_t i = 0; i < cnt; ++i) {
            if (arr[i] == sys_id) return true;
        }
        return false;
    }
    if (tls.has_overflow != 0u) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (arr[i] == sys_id) return true;
        }
    }
    return false;
}

// Per-country TLS bitset for known planets (type == 0 in country + 0x1E18 sorted 16B array)
struct VisKnownPlanetSlot {
    static constexpr uint32_t kMaxPlanetIdx = 0x100000u;
    const uint8_t*        country      = nullptr;
    const uint8_t*        data_ptr     = nullptr;
    int32_t               cnt          = 0;
    uint32_t              epoch        = 0u;
    uint32_t              cap          = 0u;
    uint8_t               has_overflow = 0u;
    std::vector<uint64_t> present;
    std::vector<uint64_t> collide;
    std::vector<uint8_t>  top_gen;
};

struct VisKnownPlanetTls {
    VisKnownPlanetSlot slots[2]{};
    uint8_t            victim = 0u;
};
thread_local VisKnownPlanetTls t_vis_known_planets;

static inline uint64_t PackKnownPlanetKeyLg(int32_t type, uint32_t id) noexcept {
    return (static_cast<uint64_t>(static_cast<uint32_t>(type) ^ 0x80000000u) << 32u) | static_cast<uint64_t>(id);
}

static inline bool BinarySearchKnownPlanetLg(const uint8_t* data, int32_t cnt, uint32_t qid) noexcept {
    if (!data || cnt <= 0) return false;
    const uint64_t target = PackKnownPlanetKeyLg(0, qid);
    int32_t lo  = 0;
    int32_t rem = cnt;
    while (rem > 1) {
        const int32_t  half = rem >> 1;
        const int32_t  mid  = lo + half;
        const int32_t  mt   = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(mid) * 16u + 8u);
        const uint32_t mi   = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(mid) * 16u + 12u);
        const uint64_t mk   = PackKnownPlanetKeyLg(mt, mi);
        lo  = (mk <= target) ? mid : lo;
        rem -= half;
    }
    const int32_t  ft = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(lo) * 16u + 8u);
    const uint32_t fi = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(lo) * 16u + 12u);
    return (ft == 0 && fi == qid);
}

static inline const VisKnownPlanetSlot& GetOrBuildVisKnownPlanets(const uint8_t* country, uint32_t ep) noexcept {
    const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(country + 0x1E18u);
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(country + 0x1E24u);

    auto& tls = t_vis_known_planets;
    for (int s = 0; s < 2; ++s) {
        const auto& sl = tls.slots[s];
        if (sl.epoch == ep && sl.country == country && sl.data_ptr == data && sl.cnt == cnt) {
            return sl;
        }
    }

    int target = (tls.slots[0].epoch != ep) ? 0 : ((tls.slots[1].epoch != ep) ? 1 : static_cast<int>(tls.victim & 1u));
    tls.victim = static_cast<uint8_t>(target ^ 1);
    auto& dst = tls.slots[target];

    if (dst.cap > 0u) {
        const size_t used_words = (static_cast<size_t>(dst.cap) + 63u) >> 6u;
        if (used_words > 0u) {
            std::memset(dst.present.data(), 0, used_words * sizeof(uint64_t));
            std::memset(dst.collide.data(), 0, used_words * sizeof(uint64_t));
        }
    }
    dst.country      = country;
    dst.data_ptr     = data;
    dst.cnt          = cnt;
    dst.epoch        = ep;
    dst.cap          = 0u;
    dst.has_overflow = 0u;

    if (data && cnt > 0) {
        uint32_t max_i = 0u;
        bool has_any   = false;
        int32_t end_t0 = 0;
        for (int32_t i = 0; i < cnt; ++i) {
            const int32_t ty = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * 16u + 8u);
            if (ty < 0) continue;
            if (ty > 0) break;
            end_t0 = i + 1;
            const uint32_t idx = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(i) * 16u + 12u) & 0xFFFFFFu;
            if (idx >= VisKnownPlanetSlot::kMaxPlanetIdx) {
                dst.has_overflow = 1u;
            } else {
                has_any = true;
                if (idx > max_i) max_i = idx;
            }
        }
        if (has_any) {
            const uint32_t n     = max_i + 1u;
            const size_t   words = (static_cast<size_t>(n) + 63u) >> 6u;
            dst.cap = n;
            if (dst.present.size() < words) {
                dst.present.resize(words, 0ULL);
                dst.collide.resize(words, 0ULL);
            }
            if (dst.top_gen.size() < n) {
                dst.top_gen.resize(n, 0u);
            }
            for (int32_t i = 0; i < end_t0; ++i) {
                const int32_t ty = *reinterpret_cast<const int32_t*>(data + static_cast<size_t>(i) * 16u + 8u);
                if (ty != 0) continue;
                const uint32_t id  = *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(i) * 16u + 12u);
                const uint32_t idx = id & 0xFFFFFFu;
                if (idx >= n) continue;
                const uint8_t  gen = static_cast<uint8_t>(id >> 24u);
                const size_t   w   = idx >> 6u;
                const uint64_t bit = 1ULL << (idx & 63u);
                if ((dst.present[w] & bit) == 0ULL) {
                    dst.present[w]   |= bit;
                    dst.top_gen[idx]  = gen;
                } else if (dst.top_gen[idx] != gen) {
                    dst.collide[w] |= bit;
                }
            }
        }
    }
    return dst;
}

static __forceinline bool HasKnownPlanetIdFast(const VisKnownPlanetSlot& sl, uint32_t pid) noexcept {
    const uint32_t idx = pid & 0xFFFFFFu;
    if (idx < sl.cap) {
        const size_t   w   = idx >> 6u;
        const uint64_t bit = 1ULL << (idx & 63u);
        if ((sl.present[w] & bit) == 0ULL) return false;
        if ((sl.collide[w] & bit) == 0ULL) {
            return sl.top_gen[idx] == static_cast<uint8_t>(pid >> 24u);
        }
        return BinarySearchKnownPlanetLg(sl.data_ptr, sl.cnt, pid);
    }
    if (sl.has_overflow != 0u) {
        return BinarySearchKnownPlanetLg(sl.data_ptr, sl.cnt, pid);
    }
    return false;
}

// Shared per-system epoch planet metadata summary (built ONCE per system per epoch across all countries!)
struct SysPlanetSummaryPayload {
    uint64_t col_mask   = 0ULL; // bit i = PlanetIsCol(planet[i])
    uint64_t owned_mask = 0ULL; // bit i = (o60 != 0xFFFFFFFF || o58 != 0xFFFFFFFF)
    uint8_t  special    = 0u;   // 1 if pcnt > 64 or any planet fails standard invariants
    uint8_t  pad[7]{};
};

struct alignas(64) SysPlanetSummarySlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              epoch      = 0u;
    const uint32_t*       pids_ptr   = nullptr;
    uint64_t              col_mask   = 0ULL;
    uint64_t              owned_mask = 0ULL;
    uint32_t              sys_id     = 0xFFFFFFFFu;
    int32_t               pcnt       = 0;
    uint8_t               special    = 0u;
    uint8_t               pad[23]{};
};
static_assert(sizeof(SysPlanetSummarySlot) == 64u, "SysPlanetSummarySlot must fit in 1 cache line");
alignas(64) SysPlanetSummarySlot g_sys_planet_summary[kSysSummaryCap]{};

bool GetOrBuildSysPlanetSummary(const uint8_t* sys,
                                uint32_t sys_id,
                                const uint32_t* pids,
                                int32_t pcnt,
                                uint32_t ep,
                                SysPlanetSummaryPayload& out) noexcept {
    const uint32_t sidx = sys_id & 0xFFFFFFu;
    if (sidx >= kSysSummaryCap || pcnt <= 0 || !pids) return false;

    SysPlanetSummarySlot& slot = g_sys_planet_summary[sidx];
    auto try_read = [&]() noexcept -> bool {
        const uint32_t s1 = slot.seq.load(std::memory_order_relaxed);
        if ((s1 & 1u) != 0u || s1 == 0u) return false;
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint32_t        lep  = slot.epoch;
        const uint32_t* const lptr = slot.pids_ptr;
        const uint32_t        lsid = slot.sys_id;
        const int32_t         lcnt = slot.pcnt;
        const uint64_t        lcm  = slot.col_mask;
        const uint64_t        lom  = slot.owned_mask;
        const uint8_t         lsp  = slot.special;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_relaxed) == s1 &&
            lep == ep && lsid == sys_id && lptr == pids && lcnt == pcnt) {
            out.col_mask   = lcm;
            out.owned_mask = lom;
            out.special    = lsp;
            return true;
        }
        return false;
    };

    if (try_read()) return true;

    bool     claimed     = false;
    uint32_t claimed_seq = 0u;
    for (uint32_t spin = 0u; spin < 64u; ++spin) {
        uint32_t cur = slot.seq.load(std::memory_order_acquire);
        if ((cur & 1u) == 0u) {
            if (spin > 0u && cur != 0u && try_read()) {
                return true;
            }
            if (slot.seq.compare_exchange_weak(cur, cur + 1u,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
                claimed     = true;
                claimed_seq = cur;
                break;
            }
        }
        _mm_pause();
    }
    if (!claimed && try_read()) return true;

    using FnGetOwnerId = uint32_t*(__fastcall*)(const uint8_t*, uint32_t*);
    using FnGetSysVfn  = const uint8_t*(__fastcall*)(const uint8_t*);
    using FnGetU32Vfn  = uint32_t(__fastcall*)(const uint8_t*);

    uint64_t col_mask   = 0ULL;
    uint64_t owned_mask = 0ULL;
    uint8_t  special    = (pcnt > 64) ? 1u : 0u;

    if (special == 0u) {
        const uint8_t* const ppool      = *g_planet_pool_slot;
        const uint8_t* const pnull      = *g_null_planet_slot;
        const uint32_t       pcap       = ppool ? *reinterpret_cast<const uint32_t*>(ppool + 0x20u) : 0u;
        const uint8_t* const pentries   = ppool ? *reinterpret_cast<const uint8_t* const*>(ppool + 0x18u) : nullptr;
        const uint8_t* const ps_pool    = *g_planet_sys_pool_slot;
        const uint8_t* const ps_null    = *g_null_planet_sys_slot;
        const uint32_t       ps_cap     = ps_pool ? *reinterpret_cast<const uint32_t*>(ps_pool + 0x20u) : 0u;
        const uint8_t* const ps_entries = ps_pool ? *reinterpret_cast<const uint8_t* const*>(ps_pool + 0x18u) : nullptr;

        for (int32_t i = 0; i < pcnt; ++i) {
            const uint32_t pid    = pids[i];
            const uint8_t* planet = pnull;
            if (pentries) {
                const uint32_t idx = pid & 0xFFFFFFu;
                if (idx < pcap) {
                    const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                        pentries + static_cast<size_t>(idx) * 16u + 8u);
                    if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x18u) == pid) {
                        planet = cand;
                    }
                }
            }
            if (!planet || planet == pnull) {
                special = 1u;
                break;
            }
            const uint8_t* const rsi = planet + 0x20u;
            const uintptr_t      pvt = *reinterpret_cast<const uintptr_t*>(rsi);

            const uintptr_t fn60 = *reinterpret_cast<const uintptr_t*>(pvt + 0x60u);
            uint32_t o60 = 0xFFFFFFFFu;
            if (fn60 == g_addr_owner_b_fn && g_addr_owner_b_fn != 0u) {
                o60 = *reinterpret_cast<const uint32_t*>(rsi + 0x520u);
            } else if (fn60 == g_addr_owner_a_fn && g_addr_owner_a_fn != 0u) {
                o60 = *reinterpret_cast<const uint32_t*>(rsi + 0xB0u);
            } else {
                uint32_t tmp60 = 0xFFFFFFFFu;
                o60 = *reinterpret_cast<FnGetOwnerId>(fn60)(rsi, &tmp60);
            }

            const uintptr_t fn58 = *reinterpret_cast<const uintptr_t*>(pvt + 0x58u);
            uint32_t o58 = 0xFFFFFFFFu;
            if (fn58 == g_addr_owner_a_fn && g_addr_owner_a_fn != 0u) {
                o58 = *reinterpret_cast<const uint32_t*>(rsi + 0xB0u);
            } else if (fn58 == g_addr_owner_b_fn && g_addr_owner_b_fn != 0u) {
                o58 = *reinterpret_cast<const uint32_t*>(rsi + 0x520u);
            } else {
                uint32_t tmp58 = 0xFFFFFFFFu;
                o58 = *reinterpret_cast<FnGetOwnerId>(fn58)(rsi, &tmp58);
            }

            if (o60 != 0xFFFFFFFFu || o58 != 0xFFFFFFFFu) {
                owned_mask |= (1ULL << static_cast<uint32_t>(i));
            }

            const uint32_t psys_id = *reinterpret_cast<const uint32_t*>(rsi + 0xC0u);
            if (psys_id != 0xFFFFFFFFu && ps_entries) {
                const uint32_t ps_idx = psys_id & 0xFFFFFFu;
                if (ps_idx < ps_cap) {
                    const uint8_t* const ps_cand = *reinterpret_cast<const uint8_t* const*>(
                        ps_entries + static_cast<size_t>(ps_idx) * 16u + 8u);
                    if (ps_cand && ps_cand != ps_null &&
                        *reinterpret_cast<const uint32_t*>(ps_cand + 0x10u) == psys_id &&
                        g_fn_planet_is_col(ps_cand) != 0u) {
                        col_mask |= (1ULL << static_cast<uint32_t>(i));
                    }
                }
            }

            const uint8_t* const planet_sys = (*reinterpret_cast<const FnGetSysVfn*>(pvt + 0x80u))(rsi);
            if (planet_sys != sys) {
                special = 1u;
                break;
            }
            const int32_t  ty     = *reinterpret_cast<const int32_t*>(rsi + 0xB4u);
            const uint32_t obj_id = *reinterpret_cast<const uint32_t*>(rsi - 0x08u);
            const uint32_t v100   = (*reinterpret_cast<const FnGetU32Vfn*>(pvt + 0x100u))(rsi);
            const uint32_t v128   = (*reinterpret_cast<const FnGetU32Vfn*>(pvt + 0x128u))(rsi);
            if (ty != 0 || obj_id != pid || v100 != 0u || v128 != pid) {
                special = 1u;
                break;
            }
        }
    }

    if (claimed) {
        std::atomic_thread_fence(std::memory_order_release);
        slot.epoch      = ep;
        slot.pids_ptr   = pids;
        slot.col_mask   = col_mask;
        slot.owned_mask = owned_mask;
        slot.sys_id     = sys_id;
        slot.pcnt       = pcnt;
        slot.special    = special;
        std::atomic_thread_fence(std::memory_order_release);
        slot.seq.store(claimed_seq + 2u, std::memory_order_release);
    }

    out.col_mask   = col_mask;
    out.owned_mask = owned_mask;
    out.special    = special;
    return true;
}

void __fastcall DetourUpdSysVis(uint8_t* ctx, uint32_t sys_id) {
    if (!ctx || !g_gal_pool_slot || !g_null_gal_slot || !g_planet_pool_slot || !g_null_planet_slot ||
        !g_planet_sys_pool_slot || !g_null_planet_sys_slot || !g_country_pool_slot || !g_null_country_slot ||
        !g_vis_global_flag_ptr || !g_vis_entry_vtbl || !g_fn_has_valid_starbase ||
        !g_fn_planet_is_col || !g_fn_has_known_obj || !g_fn_known_obj_insert) {
        g_orig_upd_sys_vis(ctx, sys_id);
        return;
    }

    const bool     in_parfor_ro = stellaris_deep::IsInReadOnlyParForContext();
    const uint32_t ep           = in_parfor_ro ? stellaris_deep::GetDeepEpoch() : 0u;

    const uint8_t* sys  = ResolvePoolObj(g_gal_pool_slot, g_null_gal_slot, sys_id, 0x08u);
    _mm_prefetch(reinterpret_cast<const char*>(sys + 0x558u), _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(sys + 0x630u), _MM_HINT_T0);

    const uint32_t sidx = sys_id & 0xFFFFFFu;
    uint8_t* const vis_arr = *reinterpret_cast<uint8_t* const*>(*reinterpret_cast<const uint8_t* const*>(ctx) + 0x08u);
    uint8_t cur_vis        = **reinterpret_cast<const uint8_t* const*>(ctx + 0x08u);

    // Verified in 0x009635A0: pure read-only, and *(uint32_t*)(*(sys+0x630)) == 0xFFFFFFFFu always returns 0.
    const uint8_t sb_v = **reinterpret_cast<const uint8_t* const*>(ctx + 0x10u);
    if (sb_v > cur_vis) {
        const uint32_t* const sbid_ptr = *reinterpret_cast<const uint32_t* const*>(sys + 0x630u);
        if ((!sbid_ptr || *sbid_ptr != 0xFFFFFFFFu) && g_fn_has_valid_starbase(sys) != 0u) {
            cur_vis = sb_v;
        }
    }

    if (cur_vis == 0u) {
        if (*g_vis_global_flag_ptr == 0u) {
            cur_vis = 1u;
        } else {
            const uint8_t* const country = *reinterpret_cast<const uint8_t* const*>(ctx + 0x18u);
            if (IsSystemSurveyedFastLg(country, *reinterpret_cast<const uint32_t*>(sys + 0x08u), in_parfor_ro, ep)) {
                cur_vis = 1u;
            }
        }
    }

    const uint8_t f20    = **reinterpret_cast<const uint8_t* const*>(ctx + 0x20u);
    const uint8_t f28    = **reinterpret_cast<const uint8_t* const*>(ctx + 0x28u);
    const int32_t sys57c = *reinterpret_cast<const int32_t*>(sys + 0x57Cu);
    if (f20 != 0u || sys57c != 0) {
        const uint8_t v30 = **reinterpret_cast<const uint8_t* const*>(ctx + 0x30u);
        if (v30 > cur_vis) cur_vis = v30;
    } else if (f28 == 0u) {
        vis_arr[sidx] = cur_vis;
        return;
    }
    vis_arr[sidx] = cur_vis;

    if (cur_vis == 0u && f28 == 0u) return;

    const int32_t pcnt = *reinterpret_cast<const int32_t*>(sys + 0x564u);
    if (pcnt <= 0) return;
    const uint32_t* pids = *reinterpret_cast<const uint32_t* const*>(sys + 0x558u);
    if (!pids) return;

    const uint32_t my_cid = **reinterpret_cast<const uint32_t* const*>(ctx + 0x38u);
    const uint8_t* const* branch_tbl = *reinterpret_cast<const uint8_t* const* const*>(ctx + 0x40u);

    // Hoist BOTH branches' country, mode_flg, and always1 (0x007E7800) ABOVE the planet loop!
    struct BranchHoist {
        uint8_t* country  = nullptr;
        uint32_t cid      = 0xFFFFFFFFu;
        uint8_t  mode_flg = 0u;
        bool     always1  = false;
    } bh[2]{};

    auto compute_always1 = [](const uint8_t* c) noexcept -> bool {
        if (!CallVtableBoolLg(c + 0x18u, 0x08u)) return true;
        const uint8_t* const ctype = *reinterpret_cast<const uint8_t* const*>(c + 0x2EE8u + g_country_hi_delta);
        return (!ctype || (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u) >> 21u) & 1u) == 0u));
    };

    const uint8_t* const e0 = branch_tbl[0];
    const uint8_t* const e1 = branch_tbl[1];
    bh[0].country  = *reinterpret_cast<uint8_t* const*>(e0);
    bh[0].cid      = *reinterpret_cast<const uint32_t*>(bh[0].country + 0x20u);
    bh[0].mode_flg = **reinterpret_cast<const uint8_t* const*>(e0 + 0x08u);
    bh[0].always1  = compute_always1(bh[0].country);
    bh[1].country  = *reinterpret_cast<uint8_t* const*>(e1);
    bh[1].cid      = (bh[1].country == bh[0].country) ? bh[0].cid : *reinterpret_cast<const uint32_t*>(bh[1].country + 0x20u);
    bh[1].mode_flg = **reinterpret_cast<const uint8_t* const*>(e1 + 0x08u);
    bh[1].always1  = (bh[1].country == bh[0].country) ? bh[0].always1 : compute_always1(bh[1].country);

    // When both branches have always1 && mode_flg != 0, every planet hits `if (known) continue;`
    // with zero side effects (vis_arr[sidx] was already written above).
    if (bh[0].always1 && bh[0].mode_flg != 0u && bh[1].always1 && bh[1].mode_flg != 0u) {
        return;
    }

    // When both branches share identical (country, mode_flg), PlanetIsCol (0x00EDCCC0) cannot
    // change the branch outcome and can be skipped completely!
    const bool same_branch = (bh[0].country == bh[1].country && bh[0].mode_flg == bh[1].mode_flg);

    bool           sys_owner_init = false;
    const uint8_t* sys_owner_ptr  = nullptr;

    auto eval_hoisted_7e7800 = [&](const BranchHoist& b, const uint8_t* planet_sys) noexcept -> bool {
        if (b.always1) return true;
        if (planet_sys == sys) {
            if (!sys_owner_init) {
                sys_owner_init = true;
                const uint32_t oid = *reinterpret_cast<const uint32_t*>(sys + 0x1598u);
                sys_owner_ptr = ResolvePoolObj(g_country_pool_slot, g_null_country_slot, oid, 0x20u);
            }
            return sys_owner_ptr == b.country;
        }
        const uint32_t oid = *reinterpret_cast<const uint32_t*>(planet_sys + 0x1598u);
        return ResolvePoolObj(g_country_pool_slot, g_null_country_slot, oid, 0x20u) == b.country;
    };

    using FnGetOwnerId = uint32_t*(__fastcall*)(const uint8_t*, uint32_t*);
    using FnGetSysVfn  = const uint8_t*(__fastcall*)(const uint8_t*);
    using FnGetU32Vfn  = uint32_t(__fastcall*)(const uint8_t*);

    struct KnownEntry16 {
        uintptr_t vtbl;
        uint32_t  id_100;
        uint32_t  id_128;
    };

    const uint8_t* const ppool      = *g_planet_pool_slot;
    const uint8_t* const pnull      = *g_null_planet_slot;
    const uint32_t       pcap       = ppool ? *reinterpret_cast<const uint32_t*>(ppool + 0x20u) : 0u;
    const uint8_t* const pentries   = ppool ? *reinterpret_cast<const uint8_t* const*>(ppool + 0x18u) : nullptr;

    auto process_single_planet_exact = [&](uint32_t pid,
                                           bool use_col_bit,
                                           bool col_bit,
                                           const uint8_t* ps_null_local,
                                           uint32_t ps_cap_local,
                                           const uint8_t* ps_entries_local) noexcept {
        const uint8_t* planet = pnull;
        if (pentries) {
            const uint32_t idx = pid & 0xFFFFFFu;
            if (idx < pcap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    pentries + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x18u) == pid) {
                    planet = cand;
                }
            }
        }
        const uint8_t* rsi    = planet + 0x20u;
        const uintptr_t pvt   = *reinterpret_cast<const uintptr_t*>(rsi);

        // Single devirtualized vfn[+0x60] (eliminates duplicate call at 0x007BC412 & 0x007BC428!)
        const uintptr_t fn60 = *reinterpret_cast<const uintptr_t*>(pvt + 0x60u);
        uint32_t o60 = 0xFFFFFFFFu;
        if (fn60 == g_addr_owner_b_fn && g_addr_owner_b_fn != 0u) {
            o60 = *reinterpret_cast<const uint32_t*>(rsi + 0x520u);
        } else if (fn60 == g_addr_owner_a_fn && g_addr_owner_a_fn != 0u) {
            o60 = *reinterpret_cast<const uint32_t*>(rsi + 0xB0u);
        } else {
            uint32_t tmp60 = 0xFFFFFFFFu;
            o60 = *reinterpret_cast<FnGetOwnerId>(fn60)(rsi, &tmp60);
        }
        if (o60 != 0xFFFFFFFFu && o60 != my_cid) return;

        int bi = 0;
        if (!same_branch) {
            if (use_col_bit) {
                bi = col_bit ? 0 : 1;
            } else {
                const uint32_t psys_id = *reinterpret_cast<const uint32_t*>(rsi + 0xC0u);
                bi = 1;
                if (psys_id != 0xFFFFFFFFu && ps_entries_local) {
                    const uint32_t ps_idx = psys_id & 0xFFFFFFu;
                    if (ps_idx < ps_cap_local) {
                        const uint8_t* const ps_cand = *reinterpret_cast<const uint8_t* const*>(
                            ps_entries_local + static_cast<size_t>(ps_idx) * 16u + 8u);
                        if (ps_cand && ps_cand != ps_null_local &&
                            *reinterpret_cast<const uint32_t*>(ps_cand + 0x10u) == psys_id) {
                            bi = (g_fn_planet_is_col(ps_cand) != 0u) ? 0 : 1;
                        }
                    }
                }
            }
        }

        const BranchHoist& b = bh[bi];
        if (b.always1 && b.mode_flg != 0u) return;

        bool known = true;
        if (!b.always1) {
            const uint8_t* planet_sys = (*reinterpret_cast<const FnGetSysVfn*>(pvt + 0x80u))(rsi);
            known = eval_hoisted_7e7800(b, planet_sys);
            if (!known) {
                known = (g_fn_has_known_obj(b.country, rsi) != 0u);
            }
        }

        if (b.mode_flg != 0u) {
            if (known) return;
            const uint32_t v128 = (*reinterpret_cast<const FnGetU32Vfn*>(pvt + 0x128u))(rsi);
            const uint32_t v100 = (*reinterpret_cast<const FnGetU32Vfn*>(pvt + 0x100u))(rsi);
            KnownEntry16 ke{g_vis_entry_vtbl, v100, v128};
            g_fn_known_obj_insert(b.country + 0x150u, *reinterpret_cast<const int32_t*>(b.country + 0x164u), &ke);
        } else {
            if (!known) return;
            const uintptr_t fn58 = *reinterpret_cast<const uintptr_t*>(pvt + 0x58u);
            uint32_t o58 = 0xFFFFFFFFu;
            if (fn58 == g_addr_owner_a_fn && g_addr_owner_a_fn != 0u) {
                o58 = *reinterpret_cast<const uint32_t*>(rsi + 0xB0u);
            } else if (fn58 == g_addr_owner_b_fn && g_addr_owner_b_fn != 0u) {
                o58 = *reinterpret_cast<const uint32_t*>(rsi + 0x520u);
            } else {
                uint32_t tmp58 = 0xFFFFFFFFu;
                o58 = *reinterpret_cast<FnGetOwnerId>(fn58)(rsi, &tmp58);
            }
            if (o58 != o60) return;
            const uint32_t v128 = (*reinterpret_cast<const FnGetU32Vfn*>(pvt + 0x128u))(rsi);
            const uint32_t v100 = (*reinterpret_cast<const FnGetU32Vfn*>(pvt + 0x100u))(rsi);
            KnownEntry16 ke{g_vis_entry_vtbl, v100, v128};
            g_fn_known_obj_insert(b.country + 0x168u, *reinterpret_cast<const int32_t*>(b.country + 0x17Cu), &ke);
        }
    };

    // Fast-path 1: Shared epoch SysPlanetSummary + O(1) per-country known-planet bitset
    // Eliminates ALL CPlanet / CPlanetSys / PlanetIsCol / vfn[+0x80] dereferences on unowned planets!
    if (in_parfor_ro) {
        SysPlanetSummaryPayload sum{};
        if (GetOrBuildSysPlanetSummary(sys, sys_id, pids, pcnt, ep, sum) && sum.special == 0u) {
            const bool e_sys[2] = {
                eval_hoisted_7e7800(bh[0], sys),
                (bh[1].country == bh[0].country) ? eval_hoisted_7e7800(bh[0], sys) : eval_hoisted_7e7800(bh[1], sys)
            };
            if (e_sys[0] && bh[0].mode_flg != 0u && e_sys[1] && bh[1].mode_flg != 0u) {
                return;
            }

            const VisKnownPlanetSlot* kp_slot[2]{nullptr, nullptr};
            auto get_kp_slot = [&](int bi) noexcept -> const VisKnownPlanetSlot& {
                if (!kp_slot[bi]) {
                    kp_slot[bi] = &GetOrBuildVisKnownPlanets(bh[bi].country, ep);
                    if (bh[0].country == bh[1].country) {
                        kp_slot[bi ^ 1] = kp_slot[bi];
                    }
                }
                return *kp_slot[bi];
            };

            for (int32_t i = 0; i < pcnt; ++i) {
                const uint64_t bit = 1ULL << static_cast<uint32_t>(i);
                const bool     col = ((sum.col_mask & bit) != 0ULL);
                if ((sum.owned_mask & bit) == 0ULL) {
                    const int bi = same_branch ? 0 : (col ? 0 : 1);
                    const BranchHoist& b = bh[bi];
                    const uint32_t pid   = pids[i];
                    if (b.mode_flg != 0u) {
                        if (e_sys[bi] || b.cid == 0xFFFFFFFFu) continue;
                        if (HasKnownPlanetIdFast(get_kp_slot(bi), pid)) continue;
                        KnownEntry16 ke{g_vis_entry_vtbl, 0u, pid};
                        g_fn_known_obj_insert(b.country + 0x150u, *reinterpret_cast<const int32_t*>(b.country + 0x164u), &ke);
                    } else {
                        const bool known = e_sys[bi] || (b.cid == 0xFFFFFFFFu) ||
                                           HasKnownPlanetIdFast(get_kp_slot(bi), pid);
                        if (!known) continue;
                        // Unowned planet: o58 == 0xFFFFFFFFu == o60 proven during summary build
                        KnownEntry16 ke{g_vis_entry_vtbl, 0u, pid};
                        g_fn_known_obj_insert(b.country + 0x168u, *reinterpret_cast<const int32_t*>(b.country + 0x17Cu), &ke);
                    }
                } else {
                    process_single_planet_exact(pids[i], true, col, nullptr, 0u, nullptr);
                }
            }
            return;
        }
    }

    const uint8_t* const ps_pool    = same_branch ? nullptr : *g_planet_sys_pool_slot;
    const uint8_t* const ps_null    = same_branch ? nullptr : *g_null_planet_sys_slot;
    const uint32_t       ps_cap     = ps_pool ? *reinterpret_cast<const uint32_t*>(ps_pool + 0x20u) : 0u;
    const uint8_t* const ps_entries = ps_pool ? *reinterpret_cast<const uint8_t* const*>(ps_pool + 0x18u) : nullptr;

    for (int32_t i = 0; i < pcnt; ++i) {
        if (i + 4 < pcnt && pentries) {
            const uint32_t pidx = pids[i + 4] & 0xFFFFFFu;
            if (pidx < pcap) {
                const uint8_t* const pp = *reinterpret_cast<const uint8_t* const*>(
                    pentries + static_cast<size_t>(pidx) * 16u + 8u);
                if (pp) {
                    _mm_prefetch(reinterpret_cast<const char*>(pp), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(pp + 0xC0u), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(pp + 0x540u), _MM_HINT_T0);
                }
            }
        }
        if (!same_branch && i + 2 < pcnt && pentries && ps_entries) {
            const uint32_t pidx2 = pids[i + 2] & 0xFFFFFFu;
            if (pidx2 < pcap) {
                const uint8_t* const pp2 = *reinterpret_cast<const uint8_t* const*>(
                    pentries + static_cast<size_t>(pidx2) * 16u + 8u);
                if (pp2) {
                    const uint32_t next_ps_id = *reinterpret_cast<const uint32_t*>(pp2 + 0xE0u);
                    if (next_ps_id != 0xFFFFFFFFu) {
                        const uint32_t ps_pidx = next_ps_id & 0xFFFFFFu;
                        if (ps_pidx < ps_cap) {
                            const uint8_t* const psp = *reinterpret_cast<const uint8_t* const*>(
                                ps_entries + static_cast<size_t>(ps_pidx) * 16u + 8u);
                            if (psp) {
                                _mm_prefetch(reinterpret_cast<const char*>(psp), _MM_HINT_T0);
                            }
                        }
                    }
                }
            }
        }
        process_single_planet_exact(pids[i], false, false, ps_null, ps_cap, ps_entries);
    }
}

// 0-RVA pattern extractor for UpdateSystemVisibility internal globals/callees
bool ExtractUpdSysVisInternals(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x450]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;

    const uint8_t* vis_flag = nullptr;
    uintptr_t      vtbl_r12 = 0u;
    const uint8_t* const* ppool = nullptr;
    const uint8_t* const* pnull = nullptr;
    FnPlanetIsCol  fn_iscol = nullptr;
    FnKnownObjInsert fn_ins = nullptr;

    for (size_t i = 0; i + 16u <= sizeof(buf); ++i) {
        // 0x007BC2E1: `80 3D <disp32> 00 74 40` (cmp byte [rip+disp32], 0; je ...)
        if (!vis_flag && buf[i] == 0x80u && buf[i + 1u] == 0x3Du && buf[i + 6u] == 0x00u && buf[i + 7u] == 0x74u &&
            i >= 0x70u && i <= 0xB0u) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 2u, 4u);
            vis_flag = reinterpret_cast<const uint8_t*>(fn_addr + i + 7u + static_cast<intptr_t>(disp));
        }
        // 0x007BC3BC: `4C 8D 25 <disp32> 48 8B 15 <disp32>` (lea r12, [vtbl]; mov rdx, [g_PlanetPool])
        if (!vtbl_r12 && buf[i] == 0x4Cu && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x25u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0x15u) {
            int32_t d1 = 0, d2 = 0;
            std::memcpy(&d1, buf + i + 3u, 4u);
            std::memcpy(&d2, buf + i + 10u, 4u);
            vtbl_r12 = fn_addr + i + 7u + static_cast<intptr_t>(d1);
            ppool    = reinterpret_cast<const uint8_t* const*>(fn_addr + i + 14u + static_cast<intptr_t>(d2));
        }
        // 0x007BC3F8: `48 8B 35 <disp32> 48 8B 46 20` (mov rsi, [g_NullPlanet]; mov rax, [rsi+0x20])
        if (!pnull && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x35u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0x46u && buf[i + 10u] == 0x20u) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 3u, 4u);
            pnull = reinterpret_cast<const uint8_t* const*>(fn_addr + i + 7u + static_cast<intptr_t>(disp));
        }
        // 0x007BC476: `48 8B 0D <disp32> E8 <rel32> 84 C0` (mov rcx, [g_NullPlanetSys]; call PlanetIsCol; test al, al)
        if (!fn_iscol && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x0Du &&
            buf[i + 7u] == 0xE8u && buf[i + 12u] == 0x84u && buf[i + 13u] == 0xC0u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 8u, 4u);
            fn_iscol = reinterpret_cast<FnPlanetIsCol>(fn_addr + i + 12u + static_cast<intptr_t>(rel));
        }
        // 0x007BC657: `48 8D 8F 68 01 00 00 E8 <rel32>` (lea rcx, [rdi+0x168]; call KnownObjInsert)
        if (!fn_ins && buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Fu &&
            buf[i + 3u] == 0x68u && buf[i + 4u] == 0x01u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 7u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 8u, 4u);
            fn_ins = reinterpret_cast<FnKnownObjInsert>(fn_addr + i + 12u + static_cast<intptr_t>(rel));
        }
    }

    if (!vis_flag || !vtbl_r12 || !ppool || !pnull || !fn_iscol || !fn_ins) return false;
    g_vis_global_flag_ptr = vis_flag;
    g_vis_entry_vtbl      = vtbl_r12;
    g_planet_pool_slot    = ppool;
    g_null_planet_slot    = pnull;
    g_fn_planet_is_col    = fn_iscol;
    g_fn_known_obj_insert = fn_ins;
    return true;
}

// 0-RVA extractor for the special self-hostile global byte at 0x00E8EF9F (`80 3D <disp32> 00`)
const uint8_t* ExtractFcSpecialFlagPtr(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x300]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return nullptr;
    for (size_t i = 0x180u; i + 10u <= sizeof(buf); ++i) {
        // Match `80 3D <disp32> 00 74 14` right after `shr eax, 0xa; test al, 1; je`
        if (buf[i] == 0x80u && buf[i + 1u] == 0x3Du && buf[i + 6u] == 0x00u &&
            buf[i + 7u] == 0x74u && buf[i + 8u] == 0x14u) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 2u, 4u);
            return reinterpret_cast<const uint8_t*>(fn_addr + i + 7u + static_cast<intptr_t>(disp));
        }
    }
    return nullptr;
}

// Verify 0x007EC0B0 (CCountry::CanAccessOwner) only distinguishes t==5 (0x007EC3D5) and t==4 (0x007EC792),
// proving f(0)==f(1)==f(2)==f(3) and monotonic f(4) <= f(0) <= f(5) when tooltip==nullptr.
bool VerifySysAccessCollapseSafe(uintptr_t fn_addr) noexcept {
    uint8_t buf[0x720u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;
    bool has_cmp5 = false;
    bool has_cmp4 = false;
    for (size_t i = 0x200u; i + 10u <= sizeof(buf); ++i) {
        // `cmp ebx, 5; je rel32` (83 FB 05 0F 84)
        if (!has_cmp5 && buf[i] == 0x83u && buf[i + 1u] == 0xFBu && buf[i + 2u] == 0x05u &&
            buf[i + 3u] == 0x0Fu && buf[i + 4u] == 0x84u) {
            has_cmp5 = true;
        }
        // `cmp dword ptr [rbp+0x148], 4; je rel32` (83 BD 48 01 00 00 04 0F 84)
        if (!has_cmp4 && buf[i] == 0x83u && buf[i + 1u] == 0xBDu && buf[i + 2u] == 0x48u &&
            buf[i + 3u] == 0x01u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0x04u && buf[i + 7u] == 0x0Fu && buf[i + 8u] == 0x84u) {
            has_cmp4 = true;
        }
    }
    return has_cmp5 && has_cmp4;
}

__forceinline uint16_t ComputeSysAccessMaskFast(void* country, void* owner) noexcept {
    if (!owner || owner == country ||
        (g_null_country_slot && owner == *g_null_country_slot)) {
        return 0x3F00u;
    }
    if (g_sys_access_collapse_ok) {
        // Monotonic collapse proven against 0x007EC0B0:
        // f(0)==f(1)==f(2)==f(3) and f(4) <= f(0) <= f(5) -> at most 2 calls!
        if (g_fn_sys_access_check(country, 0, owner, nullptr) != 0u) {
            // f(0..3) == 1 and f(5) == 1 guaranteed; only distinguish f(4).
            const bool r4 = (g_fn_sys_access_check(country, 4, owner, nullptr) != 0u);
            return r4 ? 0x3F00u : 0x2F00u;
        }
        // f(0..3) == 0 and f(4) == 0 guaranteed; only distinguish f(5).
        const bool r5 = (g_fn_sys_access_check(country, 5, owner, nullptr) != 0u);
        return r5 ? 0x2000u : 0x0000u;
    }
    uint16_t bits = 0u;
    for (int32_t t = 0; t < 6; ++t) {
        if (g_fn_sys_access_check(country, t, owner, nullptr) != 0u) {
            bits |= static_cast<uint16_t>(1u << (t + 8));
        }
    }
    return bits;
}

uint16_t __fastcall HelperGetSysAccessMask(void* country, void* owner) noexcept {
    if (!owner || owner == country ||
        (g_null_country_slot && owner == *g_null_country_slot)) {
        return 0x3F00u;
    }

    const uint32_t g = t_sys_access.gen;
    if (t_sys_access.dense_country == country) {
        const uint32_t oidx =
            (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(owner) + 0x20u)) & 0xFFFFFFu;
        if (oidx < SysAccessTls::kDenseOwners) {
            if (t_sys_access.dense_gen[oidx] == g) {
                return t_sys_access.dense_bits[oidx];
            }
            const uint16_t bits = ComputeSysAccessMaskFast(country, owner);
            t_sys_access.dense_bits[oidx] = bits;
            t_sys_access.dense_gen[oidx]  = g;
            return bits;
        }
    }

    const uintptr_t p = reinterpret_cast<uintptr_t>(owner);
    const uint32_t idx = static_cast<uint32_t>((p >> 5u) ^ (p >> 12u)) & SysAccessTls::kMask;
    auto& s = t_sys_access.slots[idx];
    if (s.gen == g && s.country == country && s.owner == owner) {
        return s.bits;
    }
    const uint16_t bits = ComputeSysAccessMaskFast(country, owner);
    s.country = country;
    s.owner   = owner;
    s.bits    = bits;
    s.gen     = g;
    return bits;
}

bool InstallSysAccessLoopStub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[5] = {0x48u, 0x8Bu, 0xF8u, 0x8Bu, 0xDEu};
    uint8_t orig[5]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // rax = owner, r13 = country, r15w = flags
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
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xC2u; // mov rdx, rax (owner)
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xE9u; // mov rcx, r13 (country)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperGetSysAccessMask);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax -> ax = bits << 8
    *p++ = 0x66u; *p++ = 0x41u; *p++ = 0x09u; *p++ = 0xC7u; // or r15w, ax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Bu;
    *p++ = 0x41u; *p++ = 0x5Au;
    *p++ = 0x41u; *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x58u;
    *p++ = 0x5Au;
    *p++ = 0x59u;
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_SysAccess_OwnerMemo", site_addr, orig, sizeof(orig), stub);
}

// CCountry::CanSeeFleet (0x007E4721) — Skip Cloak Probe on Uncloaked Fleets
bool InstallCanSeeFleetUncloakedStub(uintptr_t site_addr, uintptr_t ret1_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[8] = {0x48u, 0x8Bu, 0xD7u, 0x48u, 0x8Du, 0x4Cu, 0x24u, 0x40u};
    uint8_t orig[8]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0xF7u; *p++ = 0x87u; *p++ = 0x68u; *p++ = 0x12u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x00u; *p++ = 0x20u; *p++ = 0x00u; *p++ = 0x00u;
    if (!AppendRel32Jcc(p, 0x84u, ret1_tgt)) return false; // jz ret1_tgt
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!AppendRel32Jmp(p, site_addr + sizeof(orig))) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CanSeeFleet_Uncloaked", site_addr, orig, sizeof(orig), stub);
}

// CFleet::CheckAuraChangesAndQueueDirtyShips (0x00D9F450)
void __fastcall DetourCheckAuraChanges(uint8_t* fleet, const uint8_t* snap, void* /*unused*/) {
    if (!fleet || !snap || !g_dirty_ships_vec || !g_fn_dirty_ships_push) {
        g_orig_check_aura_changes(fleet, snap, nullptr);
        return;
    }

    const int32_t c0        = *reinterpret_cast<const int32_t*>(snap + 0x14u);
    const int32_t c1        = *reinterpret_cast<const int32_t*>(snap + 0x44u);
    const int32_t c2        = *reinterpret_cast<const int32_t*>(snap + 0x74u);
    const int32_t total_cnt = *reinterpret_cast<const int32_t*>(snap + 0x90u);

    // Zero-aura fast-skip: when all 3 aura lists + total are 0 and fleet's cached state
    // at [0x1318..0x1333] is already 0, return immediately with ZERO dirty RFO stores!
    if ((c0 | c1 | c2 | total_cnt) == 0) {
        const uint64_t q0 = *reinterpret_cast<const uint64_t*>(fleet + 0x1318u);
        const uint64_t q1 = *reinterpret_cast<const uint64_t*>(fleet + 0x1320u);
        const uint64_t q2 = *reinterpret_cast<const uint64_t*>(fleet + 0x1328u);
        const uint32_t d3 = *reinterpret_cast<const uint32_t*>(fleet + 0x1330u);
        if ((q0 | q1 | q2 | static_cast<uint64_t>(d3)) == 0ULL) {
            return;
        }
    }

    auto hash_and_diff = [](uint8_t* fl, size_t cnt_off, size_t hash_off,
                            const uint32_t* arr, int32_t cnt) noexcept -> bool {
        const int32_t  old_cnt = *reinterpret_cast<const int32_t*>(fl + cnt_off);
        const uint32_t old_h   = *reinterpret_cast<const uint32_t*>(fl + hash_off);
        if (cnt == 0 && old_cnt == 0 && old_h == 0u) {
            return false;
        }
        const uint32_t h = MurmurHash3U32ArrayExact(arr, cnt);
        if (old_cnt == cnt && old_h == h) {
            return false;
        }
        if (old_cnt != cnt) *reinterpret_cast<int32_t*>(fl + cnt_off) = cnt;
        if (old_h   != h)   *reinterpret_cast<uint32_t*>(fl + hash_off) = h;
        return true;
    };

    bool dirty = false;
    dirty |= hash_and_diff(fleet, 0x131Cu, 0x1318u,
                           *reinterpret_cast<const uint32_t* const*>(snap + 0x08u), c0);
    dirty |= hash_and_diff(fleet, 0x1324u, 0x1320u,
                           *reinterpret_cast<const uint32_t* const*>(snap + 0x38u), c1);
    dirty |= hash_and_diff(fleet, 0x132Cu, 0x1328u,
                           *reinterpret_cast<const uint32_t* const*>(snap + 0x68u), c2);

    const int32_t old_total = *reinterpret_cast<const int32_t*>(fleet + 0x1330u);
    if (!dirty && total_cnt == old_total) {
        return;
    }
    if (total_cnt != old_total) {
        *reinterpret_cast<int32_t*>(fleet + 0x1330u) = total_cnt;
    }

    const int32_t nships = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
    if (nships <= 0) return;
    const uint32_t* sids     = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320u);
    const uint8_t*  sh_pool  = g_ship_pool_slot ? *g_ship_pool_slot : nullptr;
    const uint8_t*  null_sh  = g_null_ship_slot ? *g_null_ship_slot : nullptr;
    const uint32_t  sh_cap   = sh_pool ? *reinterpret_cast<const uint32_t*>(sh_pool + 0x20u) : 0u;
    const uint8_t*  sh_arr   = sh_pool ? *reinterpret_cast<const uint8_t* const*>(sh_pool + 0x18u) : nullptr;
    for (int32_t i = 0; i < nships; ++i) {
        if (i + 4 < nships && sh_arr) {
            const uint32_t pidx = sids[i + 4] & 0xFFFFFFu;
            if (pidx < sh_cap) {
                const uint8_t* psh = *reinterpret_cast<const uint8_t* const*>(
                    sh_arr + static_cast<size_t>(pidx) * 16u + 8u);
                if (psh) {
                    _mm_prefetch(reinterpret_cast<const char*>(psh), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(psh + 0x510u), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(psh + 0xB00u), _MM_HINT_T0);
                }
            }
        }
        const uint32_t sid = sids[i];
        const uint8_t* sh  = null_sh;
        if (sh_arr) {
            const uint32_t idx = sid & 0xFFFFFFu;
            if (idx < sh_cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    sh_arr + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x18u) == sid) {
                    sh = cand;
                }
            }
        }
        if (!sh || sh == null_sh) continue;
        // Devirtualized IsValid (true for non-null CShip) + IsAlive + bit-5 check
        if (*reinterpret_cast<const int64_t*>(sh + 0xB00u) > 0LL &&
            (*reinterpret_cast<const uint32_t*>(sh + 0x510u) & 0x28u) == 0u) {
            g_fn_dirty_ships_push(g_dirty_ships_vec, &sh);
        }
    }
}

// CShipSize::GetModifierValue (0x00E427F0) — Alias Cache + Single-Pass SSE2
struct ShipSizeAliasSlot {
    const uint8_t* ship_size = nullptr;
    const void*    map_ptr   = nullptr;
    int32_t        map_mask  = 0;
    int32_t        mod_id    = -1;
    int32_t        alias_id  = -1;
    uint32_t       epoch     = 0u;
};

struct ShipSizeAliasTls {
    static constexpr uint32_t kSlots = 1024u;
    static constexpr uint32_t kMask  = kSlots - 1u;
    ShipSizeAliasSlot slots[kSlots]{};
};
thread_local ShipSizeAliasTls t_ss_alias;

int64_t* __fastcall DetourShipSizeGetModVal(const uint8_t* ship_size,
                                            int64_t* out_val,
                                            const uint8_t* mod,
                                            int32_t mod_id) {
    const uint8_t* db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!ship_size || !out_val || !mod || !db || !g_fn_shipsize_alias) {
        return g_orig_shipsize_mod_val(ship_size, out_val, mod, mod_id);
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
    if (count <= 0) {
        *out_val = 0LL;
        return out_val;
    }

    // Lookup alias_id via TLS direct-mapped cache validated against ship_size's Robin-Hood map ptr & mask
    const void* mptr  = *reinterpret_cast<const void* const*>(ship_size + 0xAA8u);
    const int32_t msk = *reinterpret_cast<const int32_t*>(ship_size + 0xAB4u);
    const uint32_t ep = g_shipsize_alias_epoch.load(std::memory_order_relaxed);
    const uint32_t h  = (static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ship_size) >> 5u) ^
                         (static_cast<uint32_t>(mod_id) * 0x9E3779B1u)) & ShipSizeAliasTls::kMask;
    auto& slot = t_ss_alias.slots[h];
    int32_t alias_id = 0;
    if (slot.epoch == ep && slot.ship_size == ship_size && slot.map_ptr == mptr &&
        slot.map_mask == msk && slot.mod_id == mod_id) {
        alias_id = slot.alias_id;
    } else {
        alias_id = g_fn_shipsize_alias(ship_size, mod_id);
        slot.ship_size = ship_size;
        slot.map_ptr   = mptr;
        slot.map_mask  = msk;
        slot.mod_id    = mod_id;
        slot.alias_id  = alias_id;
        slot.epoch     = ep;
    }

    const auto* keys = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
    if (!keys || !vals) {
        *out_val = 0LL;
        return out_val;
    }

    // J-ZMC zero-miss rejection for very large tables (count >= 96; <96 goes straight to read-only SSE2)
    if (count >= 96 &&
        !stellaris_sim::JzmcMayContainKey(mod, keys, count, mod_id) &&
        !stellaris_sim::JzmcMayContainKey(mod, keys, count, alias_id)) {
        *out_val = 0LL;
        return out_val;
    }

    // Fused single-pass baseline-SSE2 dual-key scan!
    int32_t idx1 = -1, idx2 = -1;
    stellaris_sim::FindDualInt32KeySimd(keys, count, mod_id, alias_id, idx1, idx2);

    int64_t v1 = (idx1 >= 0) ? ClampMod1e5(vals[static_cast<size_t>(idx1) * 2u], db, mod_id) : 0LL;
    int64_t v2 = (idx2 >= 0) ? ClampMod1e5(vals[static_cast<size_t>(idx2) * 2u], db, alias_id) : 0LL;
    *out_val = v1 + v2;
    return out_val;
}

// CCloakingDetectionManager::UpdateSharedDetection (0x00BFAAC5): epoch dense cache + SSE2 max.
constexpr uint32_t kCloakMaxCountries = 4096u;
constexpr uint32_t kCloakMaxSys       = 16384u;

struct alignas(64) CloakCountryDense {
    std::atomic<uint64_t> epoch_state{0ULL}; // (ep << 1) | 1 = building, (ep << 1) = ready
    const uint8_t*        country      = nullptr;
    const uint8_t*        own_buckets  = nullptr;
    int32_t*              vals         = nullptr;
    uint32_t*             keys         = nullptr;
    int32_t               own_size     = 0;
    int32_t               own_mask     = 0;
    uint32_t              len4         = 0u;
    uint32_t              cap4         = 0u;
    uint32_t              prev_len4    = 0u;
    uint8_t               valid_dense  = 0u;
    uint8_t               all_gen_zero = 0u;
    uint8_t               has_neg_val  = 0u;
    uint8_t               pad          = 0u;
};
static_assert(sizeof(CloakCountryDense) == 64u, "CloakCountryDense must fit in 1 cache line");
static_assert(std::is_trivially_destructible_v<CloakCountryDense>, "CloakCountryDense must be trivially destructible");

struct LazyCloakDenseTable {
    alignas(64) std::atomic<CloakCountryDense*> ptrs[kCloakMaxCountries]{};

    ~LazyCloakDenseTable() noexcept {
        for (uint32_t i = 0u; i < kCloakMaxCountries; ++i) {
            CloakCountryDense* p = ptrs[i].exchange(nullptr, std::memory_order_acq_rel);
            if (p) {
                if (p->vals) std::free(p->vals);
                if (p->keys) std::free(p->keys);
                _aligned_free(p);
            }
        }
    }

    __forceinline CloakCountryDense* GetOrAlloc(uint32_t cidx) noexcept {
        CloakCountryDense* p = ptrs[cidx].load(std::memory_order_acquire);
        if (p) return p;
        void* mem = _aligned_malloc(sizeof(CloakCountryDense), 64u);
        if (!mem) return nullptr;
        std::memset(mem, 0, sizeof(CloakCountryDense));
        CloakCountryDense* fresh = new (mem) CloakCountryDense();
        CloakCountryDense* expected = nullptr;
        if (ptrs[cidx].compare_exchange_strong(expected, fresh,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            return fresh;
        }
        _aligned_free(fresh);
        return expected;
    }

    void ResetEpochs() noexcept {
        for (uint32_t i = 0u; i < kCloakMaxCountries; ++i) {
            CloakCountryDense* p = ptrs[i].load(std::memory_order_acquire);
            if (p) {
                p->epoch_state.store(0ULL, std::memory_order_release);
            }
        }
    }
};
LazyCloakDenseTable g_cloak_dense_tbl;

struct CloakSharedTls {
    std::vector<int32_t> acc;
};
thread_local CloakSharedTls t_cloak_tls;

__forceinline int32_t ReadCloakSlotVal(const uint8_t* slot) noexcept {
    const int32_t idx = *reinterpret_cast<const int32_t*>(slot + 0xA8u);
    if (idx == -1) return 0;
    return *reinterpret_cast<const int32_t*>(slot + 8u + static_cast<size_t>(idx) * 8u);
}

const CloakCountryDense* GetOrBuildCloakCountryDense(const uint8_t* country, uint32_t ep) noexcept {
    if (!country || ep == 0u) return nullptr;
    const uint32_t cidx = *reinterpret_cast<const uint32_t*>(country + 0x20u) & 0xFFFFFFu;
    if (cidx >= kCloakMaxCountries) return nullptr;

    const int32_t  own_size    = *reinterpret_cast<const int32_t*>(country + 0x1780u);
    const int32_t  own_mask    = *reinterpret_cast<const int32_t*>(country + 0x1784u);
    const uint8_t* own_buckets = *reinterpret_cast<const uint8_t* const*>(country + 0x1778u);
    if (own_size <= 0 || !own_buckets) return nullptr;

    CloakCountryDense* const e = g_cloak_dense_tbl.GetOrAlloc(cidx);
    if (!e) return nullptr;

    const uint64_t ep_ready = static_cast<uint64_t>(ep) << 1u;
    const uint64_t ep_build = ep_ready | 1ULL;
    uint64_t st = e->epoch_state.load(std::memory_order_acquire);

    if (st != ep_ready) {
        if (st == ep_build) {
            for (uint32_t spin = 0u; spin < 64u; ++spin) {
                _mm_pause();
                st = e->epoch_state.load(std::memory_order_acquire);
                if (st != ep_build) break;
            }
        } else if (e->epoch_state.compare_exchange_strong(st, ep_build,
                                                          std::memory_order_acq_rel,
                                                          std::memory_order_acquire)) {
            if (e->prev_len4 > 0u && e->vals && e->keys) {
                std::memset(e->vals, 0, static_cast<size_t>(e->prev_len4) * sizeof(int32_t));
                std::memset(e->keys, 0xFF, static_cast<size_t>(e->prev_len4) * sizeof(uint32_t));
            }

            uint32_t max_sidx    = 0u;
            bool     has_any     = false;
            bool     ok_dense    = true;
            uint32_t gen_or_mask = 0u;
            int32_t  neg_or_mask = 0;

            int32_t seen = 0;
            for (const uint8_t* p = own_buckets; seen < own_size; p += 0xACu) {
                const uint8_t pst = p[0];
                if (pst == 0u) continue;
                if (pst == 0xFFu) break;
                const uint32_t key = *reinterpret_cast<const uint32_t*>(p + 4u);
                const int32_t  val = ReadCloakSlotVal(p);
                ++seen;

                if (key == 0xFFFFFFFFu) {
                    ok_dense = false;
                    break;
                }
                const uint32_t sidx = key & 0xFFFFFFu;
                if (sidx >= kCloakMaxSys) {
                    ok_dense = false;
                    break;
                }
                if (sidx >= e->cap4) {
                    uint32_t new_cap = (e->cap4 == 0u) ? 2048u : (e->cap4 * 2u);
                    while (new_cap <= sidx) new_cap *= 2u;
                    new_cap = (new_cap + 3u) & ~3u;
                    if (new_cap > kCloakMaxSys) new_cap = kCloakMaxSys;
                    auto* nv = static_cast<int32_t*>(std::malloc(static_cast<size_t>(new_cap) * sizeof(int32_t)));
                    auto* nk = static_cast<uint32_t*>(std::malloc(static_cast<size_t>(new_cap) * sizeof(uint32_t)));
                    if (!nv || !nk) {
                        if (nv) std::free(nv);
                        if (nk) std::free(nk);
                        ok_dense = false;
                        break;
                    }
                    if (e->cap4 > 0u && e->vals && e->keys) {
                        std::memcpy(nv, e->vals, static_cast<size_t>(e->cap4) * sizeof(int32_t));
                        std::memcpy(nk, e->keys, static_cast<size_t>(e->cap4) * sizeof(uint32_t));
                    }
                    std::memset(nv + e->cap4, 0, static_cast<size_t>(new_cap - e->cap4) * sizeof(int32_t));
                    std::memset(nk + e->cap4, 0xFF, static_cast<size_t>(new_cap - e->cap4) * sizeof(uint32_t));
                    if (e->vals) std::free(e->vals);
                    if (e->keys) std::free(e->keys);
                    e->vals = nv;
                    e->keys = nk;
                    e->cap4 = new_cap;
                }
                if (e->keys[sidx] != 0xFFFFFFFFu && e->keys[sidx] != key) {
                    ok_dense = false;
                    break;
                }
                e->keys[sidx] = key;
                e->vals[sidx] = val;
                has_any       = true;
                if (sidx > max_sidx) max_sidx = sidx;
                gen_or_mask |= (key >> 24u);
                neg_or_mask |= val;
            }

            const uint32_t used_len4 = has_any ? ((max_sidx + 1u + 3u) & ~3u) : 0u;
            e->country      = country;
            e->own_buckets  = own_buckets;
            e->own_size     = own_size;
            e->own_mask     = own_mask;
            e->len4         = (ok_dense && used_len4 <= e->cap4) ? used_len4 : 0u;
            e->prev_len4    = (used_len4 <= e->cap4) ? used_len4 : e->cap4;
            e->valid_dense  = (ok_dense && has_any && used_len4 <= e->cap4) ? 1u : 0u;
            e->all_gen_zero = (gen_or_mask == 0u) ? 1u : 0u;
            e->has_neg_val  = (neg_or_mask < 0) ? 1u : 0u;
            e->epoch_state.store(ep_ready, std::memory_order_release);
            st = ep_ready;
        } else if (st == ep_build) {
            for (uint32_t spin = 0u; spin < 64u; ++spin) {
                _mm_pause();
                st = e->epoch_state.load(std::memory_order_acquire);
                if (st != ep_build) break;
            }
        }
    }

    if (st == ep_ready && e->country == country && e->own_buckets == own_buckets &&
        e->own_size == own_size && e->own_mask == own_mask) {
        return e;
    }
    return nullptr;
}

void UpsertSharedDetFast(uint8_t* shared_map, uint32_t key, int32_t val) noexcept {
    const uint32_t h = Fnv1a32U32(key);
    uint8_t* buckets = *reinterpret_cast<uint8_t**>(shared_map + 0x08u);
    const int32_t mask = *reinterpret_cast<const int32_t*>(shared_map + 0x14u);
    if (buckets && mask > 0) {
        const uint32_t slot_i = h & static_cast<uint32_t>(mask);
        uint8_t* cur = buckets + static_cast<size_t>(slot_i) * 12u;
        uint8_t psl = 1u;
        while (cur[0] >= psl) {
            if (*reinterpret_cast<const uint32_t*>(cur + 4u) == key) {
                *reinterpret_cast<int32_t*>(cur + 8u) = val;
                return;
            }
            cur += 12u;
            ++psl;
        }
    }
    struct { uint8_t* it; uint8_t inserted; uint8_t pad[7]; } res{};
    g_fn_cloak_map_upsert(shared_map, &res, h, &key, &val);
    if (!res.inserted && res.it) {
        *reinterpret_cast<int32_t*>(res.it + 8u) = val;
    }
}

void __fastcall HelperUpdateSharedDetection(uint8_t* mgr, uint8_t* const* allies, int32_t ally_cnt) noexcept {
    if (!mgr || !g_fn_cloak_map_upsert) return;
    const int32_t own_size = *reinterpret_cast<const int32_t*>(mgr + 0x18u);
    if (own_size <= 0) return;
    const uint8_t* own_buckets = *reinterpret_cast<const uint8_t* const*>(mgr + 0x10u);
    if (!own_buckets) return;
    uint8_t* shared_map = mgr + 0x28u;

    // Immediate fast-path when ally_cnt <= 0: stream own entries straight into shared_map
    if (ally_cnt <= 0 || !allies) {
        int32_t seen = 0;
        for (const uint8_t* p = own_buckets; seen < own_size; p += 0xACu) {
            const uint8_t st = p[0];
            if (st == 0u) continue;
            if (st == 0xFFu) break;
            const uint32_t key = *reinterpret_cast<const uint32_t*>(p + 4u);
            const int32_t  val = ReadCloakSlotVal(p);
            UpsertSharedDetFast(shared_map, key, val);
            ++seen;
        }
        return;
    }

    const bool in_parfor_ro = stellaris_deep::IsInReadOnlyParForContext();
    if (in_parfor_ro) {
        const uint32_t ep = stellaris_deep::GetDeepEpoch();
        const uint8_t* const own_country = *reinterpret_cast<const uint8_t* const*>(mgr);
        const CloakCountryDense* const own_e =
            (own_country && (own_country + 0x1768u) == mgr)
                ? GetOrBuildCloakCountryDense(own_country, ep)
                : nullptr;

        if (own_e && own_e->valid_dense != 0u && own_e->len4 > 0u) {
            const uint32_t own_len4 = own_e->len4;
            if (t_cloak_tls.acc.size() < own_len4) {
                t_cloak_tls.acc.resize(own_len4, 0);
            }
            int32_t* const acc = t_cloak_tls.acc.data();
            std::memcpy(acc, own_e->vals, static_cast<size_t>(own_len4) * sizeof(int32_t));

            uint32_t min_ally_len4 = own_len4;
            const uint32_t* const own_keys = own_e->keys;
            const bool own_gen0 = (own_e->all_gen_zero != 0u);

            for (int32_t ai = 0; ai < ally_cnt; ++ai) {
                const uint8_t* const ally = allies[ai];
                if (!ally) continue;
                const int32_t ally_size = *reinterpret_cast<const int32_t*>(ally + 0x1780u);
                if (ally_size <= 0) {
                    min_ally_len4 = 0u;
                    continue;
                }
                const CloakCountryDense* const ae = GetOrBuildCloakCountryDense(ally, ep);
                if (ae && ae->valid_dense != 0u && ae->len4 > 0u) {
                    const uint32_t n4 = (ae->len4 < own_len4) ? ae->len4 : own_len4;
                    if (ae->len4 < min_ally_len4) min_ally_len4 = ae->len4;

                    const int32_t* const avals = ae->vals;
                    if (own_gen0 && ae->all_gen_zero != 0u) {
                        // Baseline SSE2 4-wide signed int32 max
                        for (uint32_t i = 0u; i < n4; i += 4u) {
                            __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(acc + i));
                            __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(avals + i));
                            __m128i m = _mm_cmpgt_epi32(b, a);
                            a = _mm_or_si128(_mm_and_si128(m, b), _mm_andnot_si128(m, a));
                            _mm_storeu_si128(reinterpret_cast<__m128i*>(acc + i), a);
                        }
                    } else {
                        // Baseline SSE2 4-wide exact key-checked signed int32 max
                        const uint32_t* const akeys = ae->keys;
                        for (uint32_t i = 0u; i < n4; i += 4u) {
                            __m128i ok  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(own_keys + i));
                            __m128i ak  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(akeys + i));
                            __m128i bv  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(avals + i));
                            __m128i eq  = _mm_cmpeq_epi32(ok, ak);
                            __m128i eff = _mm_and_si128(eq, bv);
                            __m128i a   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(acc + i));
                            __m128i m   = _mm_cmpgt_epi32(eff, a);
                            a = _mm_or_si128(_mm_and_si128(m, eff), _mm_andnot_si128(m, a));
                            _mm_storeu_si128(reinterpret_cast<__m128i*>(acc + i), a);
                        }
                    }
                } else {
                    min_ally_len4 = 0u;
                    const uint8_t* const ab = *reinterpret_cast<const uint8_t* const*>(ally + 0x1778u);
                    if (!ab) continue;
                    int32_t a_seen = 0;
                    for (const uint8_t* p = ab; a_seen < ally_size; p += 0xACu) {
                        const uint8_t st = p[0];
                        if (st == 0u) continue;
                        if (st == 0xFFu) break;
                        const uint32_t k   = *reinterpret_cast<const uint32_t*>(p + 4u);
                        const uint32_t idx = k & 0xFFFFFFu;
                        if (idx < own_len4 && own_keys[idx] == k) {
                            const int32_t av = ReadCloakSlotVal(p);
                            if (av > acc[idx]) acc[idx] = av;
                        }
                        ++a_seen;
                    }
                }
            }

            // If any own value was negative and any ally lacked entries beyond min_ally_len4, clamp >= 0
            if (own_e->has_neg_val != 0u && min_ally_len4 < own_len4) {
                const __m128i zero = _mm_setzero_si128();
                for (uint32_t i = min_ally_len4; i < own_len4; i += 4u) {
                    __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(acc + i));
                    __m128i m = _mm_cmpgt_epi32(a, zero);
                    a = _mm_and_si128(m, a);
                    _mm_storeu_si128(reinterpret_cast<__m128i*>(acc + i), a);
                }
            }

            // In-place linear update of shared_map when layout matches (ZERO FNV-1a hashing!)
            const int32_t  sh_size    = *reinterpret_cast<const int32_t*>(shared_map + 0x10u);
            const int32_t  sh_mask    = *reinterpret_cast<const int32_t*>(shared_map + 0x14u);
            const uint8_t  sh_max_psl = *(shared_map + 0x18u);
            uint8_t* const sh_buckets = *reinterpret_cast<uint8_t**>(shared_map + 0x08u);
            if (sh_size == own_size && sh_buckets && sh_mask > 0) {
                const int32_t total_slots = sh_mask + static_cast<int32_t>(sh_max_psl) + 1;
                int32_t matched = 0;
                bool layout_ok  = true;
                for (int32_t si = 0; si < total_slots; ++si) {
                    uint8_t* const b  = sh_buckets + static_cast<size_t>(si) * 12u;
                    const uint8_t psl = b[0];
                    if (psl == 0u) continue;
                    if (psl == 0xFFu) break;
                    const uint32_t k    = *reinterpret_cast<const uint32_t*>(b + 4u);
                    const uint32_t sidx = k & 0xFFFFFFu;
                    if (sidx >= own_len4 || own_keys[sidx] != k) {
                        layout_ok = false;
                        break;
                    }
                    *reinterpret_cast<int32_t*>(b + 8u) = acc[sidx];
                    ++matched;
                }
                if (layout_ok && matched == own_size) {
                    return;
                }
            }

            for (uint32_t sidx = 0u; sidx < own_len4; ++sidx) {
                const uint32_t k = own_keys[sidx];
                if (k != 0xFFFFFFFFu) {
                    UpsertSharedDetFast(shared_map, k, acc[sidx]);
                }
            }
            return;
        }
    }

    // Direct streaming fallback (ZERO own vector allocation!): hoist FNV-1a once per key
    int32_t own_seen = 0;
    for (const uint8_t* p = own_buckets; own_seen < own_size; p += 0xACu) {
        const uint8_t st = p[0];
        if (st == 0u) continue;
        if (st == 0xFFu) break;
        const uint32_t key = *reinterpret_cast<const uint32_t*>(p + 4u);
        int32_t        best = ReadCloakSlotVal(p);
        ++own_seen;

        if (key == 0xFFFFFFFFu) {
            if (0 > best) best = 0;
        } else {
            const uint32_t h = Fnv1a32U32(key);
            for (int32_t ai = 0; ai < ally_cnt; ++ai) {
                const uint8_t* const ally = allies[ai];
                if (!ally) continue;
                const int32_t ally_size = *reinterpret_cast<const int32_t*>(ally + 0x1780u);
                int32_t av = 0;
                if (ally_size > 0) {
                    const uint8_t* const ab = *reinterpret_cast<const uint8_t* const*>(ally + 0x1778u);
                    const int32_t        msk = *reinterpret_cast<const int32_t*>(ally + 0x1784u);
                    if (ab && msk > 0) {
                        const uint8_t* cur = ab + static_cast<size_t>(h & static_cast<uint32_t>(msk)) * 0xACu;
                        uint8_t psl = 1u;
                        while (cur[0] >= psl) {
                            if (*reinterpret_cast<const uint32_t*>(cur + 4u) == key) {
                                av = ReadCloakSlotVal(cur);
                                break;
                            }
                            cur += 0xACu;
                            ++psl;
                        }
                    }
                }
                if (av > best) best = av;
            }
        }
        UpsertSharedDetFast(shared_map, key, best);
    }
}

bool InstallCloakSharedInvertStub(uintptr_t site_addr, uintptr_t done_tgt) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[7] = {0x48u, 0x8Bu, 0x5Fu, 0x10u, 0x0Fu, 0xB6u, 0x03u};
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    // Preserve r12/rbp/rdi/rbx; align stack; call HelperUpdateSharedDetection(rdi, [rbp+0x18], [rbp+0x24])
    *p++ = 0x53u;
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xE3u; // mov rbx, rsp
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xE4u; *p++ = 0xF0u; // and rsp, -16
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xF9u; // mov rcx, rdi (mgr)
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x55u; *p++ = 0x18u; // mov rdx, [rbp + 0x18] (allies)
    *p++ = 0x44u; *p++ = 0x8Bu; *p++ = 0x45u; *p++ = 0x24u; // mov r8d, [rbp + 0x24] (ally_cnt)
    *p++ = 0x48u; *p++ = 0xB8u;
    const uint64_t fn = reinterpret_cast<uint64_t>(&HelperUpdateSharedDetection);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x48u; *p++ = 0x89u; *p++ = 0xDCu; // mov rsp, rbx
    *p++ = 0x5Bu;
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_CloakShared_Invert", site_addr, orig, sizeof(orig), stub);
}

// CalcSmoothShipRotation (0x00DB8F20) — Threshold Short-Circuit + Magic Div
struct FastU64DivMagic {
    uint64_t divisor = 0ULL;
    uint64_t mult    = 0ULL;
    uint8_t  shift   = 0u;
    bool     add     = false;
};

// Computes exact unsigned 64-bit magic for x / d (valid for all x < 2^62, our numerator <= 3.14e10!)
FastU64DivMagic ComputeU64DivMagic(uint64_t d) noexcept {
    FastU64DivMagic m{};
    m.divisor = d;
    if (d <= 1ULL) return m;
    unsigned long l = 0u;
    _BitScanReverse64(&l, d - 1ULL);
    const uint32_t sh = static_cast<uint32_t>(l) + 1u;
    // Compute ceil(2^(64 + sh) / d) via 128-bit long division (only runs ONCE per constant!)
    uint64_t rem = 1ULL;
    uint64_t q   = 0ULL;
    for (int bit = static_cast<int>(sh) - 1; bit >= 0; --bit) {
        rem <<= 1u;
        if (rem >= d) rem -= d;
    }
    for (int bit = 63; bit >= 0; --bit) {
        const bool carry = (rem >> 63u) != 0ULL;
        rem <<= 1u;
        q <<= 1u;
        if (carry || rem >= d) {
            rem -= d;
            q |= 1ULL;
        }
    }
    if (rem != 0ULL) ++q;
    // Because numerator <= 2^40, check if simple (mulh(x, q) >> sh) works (non-power-of-two overflow safe)
    if (sh < 64u && d == (1ULL << sh)) {
        m.mult  = 0ULL;
        m.shift = static_cast<uint8_t>(sh);
        m.add   = false;
    } else {
        m.mult  = q;
        m.shift = static_cast<uint8_t>(sh);
        m.add   = false;
    }
    return m;
}

thread_local FastU64DivMagic t_rot_div_magic{};

__forceinline uint64_t FastDivU64SmallNum(uint64_t num, uint64_t d) noexcept {
    if (d <= 1ULL) return num;
    if (t_rot_div_magic.divisor != d) {
        t_rot_div_magic = ComputeU64DivMagic(d);
    }
    if (t_rot_div_magic.mult == 0ULL) {
        return num >> t_rot_div_magic.shift;
    }
    // Exact Granlund-Montgomery unsigned division (valid for ALL uint64_t num, non-pow2 d >= 3)
    const uint64_t t = __umulh(num, t_rot_div_magic.mult);
    return (t + ((num - t) >> 1u)) >> (t_rot_div_magic.shift - 1u);
}

int64_t* __fastcall DetourCalcSmoothShipRotation(int64_t* out_val,
                                                 const int64_t* target,
                                                 const int64_t* cur,
                                                 const int64_t* max_turn) {
    if (!out_val || !target || !cur || !max_turn || !g_two_pi_slot || !g_smooth_rot_thresh_slot) {
        return g_orig_smooth_rot(out_val, target, cur, max_turn);
    }
    const int64_t two_pi = *g_two_pi_slot;
    const int64_t thresh = *g_smooth_rot_thresh_slot;
    if (two_pi <= 0LL || thresh <= 0LL) {
        return g_orig_smooth_rot(out_val, target, cur, max_turn);
    }
    *out_val = CalcSmoothShipRotationFast(*target, *cur, *max_turn, two_pi, thresh);
    return out_val;
}

// Per-Thread Dirty CHashSet Merge & Clear (0x00343600)
void __fastcall DetourDirtyHashSetMerge(uint8_t* mgr, uint32_t bucket_idx) {
    if (!mgr || !g_fn_dirty_hashset_ins) {
        g_orig_dirty_hashset(mgr, bucket_idx);
        return;
    }
    const uint8_t* p30 = *reinterpret_cast<const uint8_t* const*>(mgr + 0x30u);
    uint8_t* head_node = *reinterpret_cast<uint8_t* const*>(p30 + 0x40u);
    const size_t b_off = static_cast<size_t>(bucket_idx) * 0x28u;
    uint8_t* head_set  = head_node + b_off;

    // Merge all per-thread worker sets into head_set, skipping empty tables & fusing clear!
    for (uint8_t* w = *reinterpret_cast<uint8_t* const*>(head_node + 0x580u); w != nullptr;
         w = *reinterpret_cast<uint8_t* const*>(w + 0x580u)) {
        uint8_t* wset = w + b_off;
        int32_t rem = *reinterpret_cast<const int32_t*>(wset + 0x10u);
        if (rem <= 0) continue; // ZERO cache lines touched for empty worker tables!

        uint8_t* slots = *reinterpret_cast<uint8_t**>(wset + 0x08u);
        const int32_t mask = *reinterpret_cast<const int32_t*>(wset + 0x14u);
        const uint8_t max_d = wset[0x18u];
        uint8_t* end = slots + static_cast<size_t>(mask + 1 + static_cast<int32_t>(max_d)) * 8u;
        for (uint8_t* cur = slots; cur < end && rem > 0; cur += 8u) {
            if (cur[0] != 0u) {
                const uint32_t key = *reinterpret_cast<const uint32_t*>(cur + 4u);
                cur[0] = 0u; // Fused clear!
                --rem;
                uint8_t out_pair[16]{};
                g_fn_dirty_hashset_ins(head_set, out_pair, Fnv1a32U32(key), &key);
            }
        }
        *reinterpret_cast<int32_t*>(wset + 0x10u) = 0;
    }

    // Drain merged head_set in ascending slot order, fusing clear & early-stopping!
    int32_t rem = *reinterpret_cast<const int32_t*>(head_set + 0x10u);
    if (rem <= 0) return;

    uint8_t* slots = *reinterpret_cast<uint8_t**>(head_set + 0x08u);
    const int32_t mask = *reinterpret_cast<const int32_t*>(head_set + 0x14u);
    const uint8_t max_d = head_set[0x18u];
    uint8_t* end = slots + static_cast<size_t>(mask + 1 + static_cast<int32_t>(max_d)) * 8u;

    const uint32_t h_cap = *reinterpret_cast<const uint32_t*>(mgr + 0x14u);
    const uint8_t* h_arr = *reinterpret_cast<const uint8_t* const*>(mgr + 0x08u);
    uint8_t* out_vec = mgr + (static_cast<size_t>(bucket_idx) + 2u) * 0x40u;

    using FnAlloc = void*(__fastcall*)(void* alloc, size_t bytes, size_t align);
    using FnFree  = void(__fastcall*)(void* alloc, void* ptr);

    for (uint8_t* cur = slots; cur < end && rem > 0; cur += 8u) {
        if (cur[0] == 0u) continue;
        const uint32_t id = *reinterpret_cast<const uint32_t*>(cur + 4u);
        cur[0] = 0u; // Fused clear!
        --rem;

        const uint32_t idx = id & 0xFFFFFu;
        if (idx >= h_cap) continue;
        const uint8_t* entry = h_arr + static_cast<size_t>(idx) * 24u;
        if (*reinterpret_cast<const uint32_t*>(entry) != id) continue;
        uint8_t* obj = *reinterpret_cast<uint8_t* const*>(entry + 8u);
        if (!obj || obj[0x108u] == 0u) continue;

        int32_t sz  = *reinterpret_cast<const int32_t*>(out_vec + 0x0Cu);
        int32_t cap = *reinterpret_cast<const int32_t*>(out_vec + 0x08u);
        if (sz == cap) {
            const int32_t grown = static_cast<int32_t>(static_cast<float>(cap) * 1.5f);
            const int32_t new_cap = (sz + 1 > grown) ? (sz + 1) : grown;
            void* alloc = *reinterpret_cast<void* const*>(out_vec + 0x10u);
            const uintptr_t avt = *reinterpret_cast<const uintptr_t*>(alloc);
            auto* new_buf = reinterpret_cast<uint8_t**>(
                (*reinterpret_cast<const FnAlloc*>(avt + 8u))(alloc, static_cast<size_t>(new_cap) * 8u, 8u));
            uint8_t** old_buf = *reinterpret_cast<uint8_t***>(out_vec);
            new_buf[sz] = obj;
            if (sz > 0 && old_buf) {
                std::memcpy(new_buf, old_buf, static_cast<size_t>(sz) * 8u);
            }
            *reinterpret_cast<int32_t*>(out_vec + 0x0Cu) = 0;
            (*reinterpret_cast<const FnFree*>(avt + 0x10u))(alloc, old_buf);
            *reinterpret_cast<uint8_t***>(out_vec)       = new_buf;
            *reinterpret_cast<int32_t*>(out_vec + 0x08u) = new_cap;
            *reinterpret_cast<int32_t*>(out_vec + 0x0Cu) = sz + 1;
        } else {
            uint8_t** buf = *reinterpret_cast<uint8_t***>(out_vec);
            buf[sz] = obj;
            *reinterpret_cast<int32_t*>(out_vec + 0x0Cu) = sz + 1;
        }
    }
    *reinterpret_cast<int32_t*>(head_set + 0x10u) = 0;
}

// In-Place Leaf Overwrites: CShip::IsAlive & CArray::SwapInternal
bool InstallShipIsAliveLeafPatch(uintptr_t fn_addr) {
    uint8_t orig[24]{};
    if (!perf_hook::SafeReadBytes(fn_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x48u || orig[1] != 0x83u || orig[2] != 0xECu || orig[3] != 0x28u) return false;
    static constexpr uint8_t kLeaf[24] = {
        0x48u, 0x83u, 0xB9u, 0xE0u, 0x0Au, 0x00u, 0x00u, 0x00u,
        0x7Eu, 0x0Bu,
        0xF6u, 0x81u, 0xF0u, 0x04u, 0x00u, 0x00u, 0x08u,
        0x0Fu, 0x94u, 0xC0u,
        0xC3u,
        0x32u, 0xC0u,
        0xC3u
    };
    return eng::patch::InstallCodeBytesPatch("STELLARIS_CShip_IsAlive_Leaf", fn_addr, orig, kLeaf, sizeof(kLeaf));
}

bool InstallCArraySwapInternalLeafPatch(uintptr_t fn_addr) {
    static constexpr uint8_t kExpected[45] = {
        0x4Cu, 0x8Bu, 0x41u, 0x08u, 0x4Cu, 0x8Bu, 0xC9u, 0x48u, 0x8Bu, 0x02u, 0x48u, 0x89u,
        0x41u, 0x08u, 0x8Bu, 0x42u, 0x08u, 0x4Cu, 0x89u, 0x02u, 0x44u, 0x8Bu, 0x41u, 0x10u,
        0x89u, 0x41u, 0x10u, 0x8Bu, 0x42u, 0x0Cu, 0x44u, 0x89u, 0x42u, 0x08u, 0x8Bu, 0x49u,
        0x14u, 0x41u, 0x89u, 0x41u, 0x14u, 0x89u, 0x4Au, 0x0Cu, 0xC3u
    };
    uint8_t orig[45]{};
    if (!perf_hook::SafeReadBytes(fn_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    // Dual-8B GPR swap (33B + 12 NOPs): matches caller 8B store width to avoid STLF stalls.
    uint8_t patch[45]{};
    std::memset(patch, 0x90, sizeof(patch));
    static constexpr uint8_t kSwap[32] = {
        0x4Cu, 0x8Bu, 0x41u, 0x08u, // mov r8, [rcx + 8]
        0x4Cu, 0x8Bu, 0x49u, 0x10u, // mov r9, [rcx + 0x10]
        0x48u, 0x8Bu, 0x02u,        // mov rax, [rdx]
        0x4Cu, 0x8Bu, 0x52u, 0x08u, // mov r10, [rdx + 8]
        0x48u, 0x89u, 0x41u, 0x08u, // mov [rcx + 8], rax
        0x4Cu, 0x89u, 0x51u, 0x10u, // mov [rcx + 0x10], r10
        0x4Cu, 0x89u, 0x02u,        // mov [rdx], r8
        0x4Cu, 0x89u, 0x4Au, 0x08u, // mov [rdx + 8], r9
        0xC3u, 0x90u                // ret; nop
    };
    std::memcpy(patch, kSwap, sizeof(kSwap));
    return eng::patch::InstallCodeBytesPatch("STELLARIS_CArray_Swap_NoStlf", fn_addr, orig, patch, sizeof(patch));
}

// CCountry Relation Lookup (0x00BC22B0) — Speculative Direct Index
void* __fastcall DetourCountryRelLookup(const uint8_t* self, const uint8_t* other) {
    void* null_ret = g_country_rel_null_slot ? *g_country_rel_null_slot : nullptr;
    if (!self || !other || other == *reinterpret_cast<const uint8_t* const*>(self + 0x08u)) {
        return null_ret;
    }
    const int32_t len = *reinterpret_cast<const int32_t*>(self + 0x6Cu);
    if (len <= 0) return null_ret;
    const uint32_t* keys = *reinterpret_cast<const uint32_t* const*>(self + 0x60u);
    if (!keys) return null_ret;
    const uint32_t id = *reinterpret_cast<const uint32_t*>(other + 0x20u);
    const int32_t idx = CountryRelLookupFastForTest(keys, len, id);
    if (idx < 0) return null_ret;
    void* const* vals = *reinterpret_cast<void* const* const*>(self + 0x18u);
    return vals ? vals[static_cast<size_t>(idx)] : null_ret;
}

} // namespace

int64_t CalcSmoothShipRotationFast(int64_t target, int64_t cur, int64_t max_turn, int64_t two_pi, int64_t threshold) noexcept {
    int64_t diff = target - cur;
    constexpr int64_t kPi = 0x4CB58LL;
    while (diff >  kPi) diff -= two_pi;
    while (diff < -kPi) diff += two_pi;

    const int64_t abs_diff = (diff < 0LL) ? -diff : diff;
    int64_t scaled = 0LL;
    if (abs_diff >= threshold) {
        // scale == 100000 -> Mul1e5Exact(diff, 100000) == diff bit-for-bit!
        scaled = diff;
    } else {
        const uint64_t scale_u = FastDivU64SmallNum(static_cast<uint64_t>(abs_diff) * 100000ULL,
                                                    static_cast<uint64_t>(threshold));
        const int64_t scale = (scale_u > 100000ULL) ? 100000LL : static_cast<int64_t>(scale_u);
        scaled = stellaris_sim::Mul1e5Exact(diff, scale);
    }

    if (scaled < -max_turn) return -max_turn;
    if (scaled >  max_turn) return  max_turn;
    return scaled;
}

uint32_t MurmurHash3U32ArrayExact(const uint32_t* data, int32_t count) noexcept {
    if (!data || count <= 0) return 0u;
    return ckit::crypto::MurmurHash3_32_Stream(
        reinterpret_cast<const uint8_t*>(data),
        static_cast<size_t>(count) * sizeof(uint32_t),
        0u);
}

bool FleetPairsInRangeSweepForTest(const int64_t* x1, const int64_t* y1, int32_t n1,
                                   const int64_t* x2, const int64_t* y2, int32_t n2,
                                   int64_t max_dist_sq) noexcept {
    if (!x1 || !y1 || !x2 || !y2 || n1 <= 0 || n2 <= 0) return false;
    std::vector<ShipCoord2D> a(static_cast<size_t>(n1)), b(static_cast<size_t>(n2));
    for (int32_t i = 0; i < n1; ++i) a[static_cast<size_t>(i)] = {x1[i], y1[i]};
    for (int32_t j = 0; j < n2; ++j) b[static_cast<size_t>(j)] = {x2[j], y2[j]};
    return FleetPairsInRangeSweepImpl(a.data(), n1, b.data(), n2, max_dist_sq);
}

int32_t CountryRelLookupFastForTest(const uint32_t* keys, int32_t len, uint32_t target_id) noexcept {
    if (!keys || len <= 0) return -1;
    // Speculative O(1) direct-index hits for dense country IDs (0, 1, 2, ... minus self)
    if (target_id < static_cast<uint32_t>(len) && keys[target_id] == target_id) {
        return static_cast<int32_t>(target_id);
    }
    if (target_id > 0u && (target_id - 1u) < static_cast<uint32_t>(len) && keys[target_id - 1u] == target_id) {
        return static_cast<int32_t>(target_id - 1u);
    }
    // Exact branchless lower_bound fallback
    int32_t lo = 0;
    int32_t n  = len;
    while (n > 0) {
        const int32_t half = n >> 1;
        const int32_t mid  = lo + half;
        if (keys[mid] < target_id) {
            lo = mid + 1;
            n -= half + 1;
        } else {
            n = half;
        }
    }
    return (lo < len && keys[lo] == target_id) ? lo : -1;
}

bool InitLateGameAccel(uintptr_t host_base, const LateGameAccelConfig& cfg) {
    g_main_tid = GetCurrentThreadId();
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;

    if (s.rva_mod_def_db_ptr)       g_mod_def_db_slot        = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_mod_def_db_ptr);
    if (s.rva_mod_def_db_cnt)       g_mod_def_cnt_slot       = reinterpret_cast<const int32_t*>(host_base + s.rva_mod_def_db_cnt);
    if (s.rva_ship_pool_ptr)        g_ship_pool_slot         = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_ship_pool_ptr);
    if (s.rva_null_ship_ptr)        g_null_ship_slot         = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_ship_ptr);
    if (s.rva_fleet_pool_ptr)       g_fleet_pool_slot        = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_fleet_pool_ptr);
    if (s.rva_null_fleet_ptr)       g_null_fleet_slot        = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_fleet_ptr);
    if (s.rva_country_pool_ptr)     g_country_pool_slot      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_country_pool_ptr);
    if (s.rva_null_country_ptr)     g_null_country_slot      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_country_ptr);
    if (s.rva_galactic_obj_db)      g_gal_pool_slot          = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_galactic_obj_db);
    if (s.rva_invalid_galactic_obj) g_null_gal_slot          = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_invalid_galactic_obj);
    if (s.rva_planet_sys_pool_ptr)  g_planet_sys_pool_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_planet_sys_pool_ptr);
    if (s.rva_null_planet_sys_ptr)  g_null_planet_sys_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_planet_sys_ptr);
    if (s.rva_obj_get_owner_a_fn)   g_addr_owner_a_fn        = host_base + s.rva_obj_get_owner_a_fn;
    if (s.rva_obj_get_owner_b_fn)   g_addr_owner_b_fn        = host_base + s.rva_obj_get_owner_b_fn;
    if (s.rva_icf_ret_true_fn)      g_icf_ret_true_va        = host_base + s.rva_icf_ret_true_fn;
    if (s.rva_cmod_null_source_ptr) g_cmod_null_source_ptr   = reinterpret_cast<void*>(host_base + s.rva_cmod_null_source_ptr);
    if (s.rva_two_pi_fp)            g_two_pi_slot            = reinterpret_cast<const int64_t*>(host_base + s.rva_two_pi_fp);
    if (s.rva_smooth_rot_thresh)    g_smooth_rot_thresh_slot = reinterpret_cast<const int64_t*>(host_base + s.rva_smooth_rot_thresh);
    if (s.rva_country_rel_null)     g_country_rel_null_slot  = reinterpret_cast<void* const*>(host_base + s.rva_country_rel_null);
    if (s.rva_dirty_ships_vec)      g_dirty_ships_vec        = reinterpret_cast<void*>(host_base + s.rva_dirty_ships_vec);
    if (s.rva_combat_regen_def)     g_combat_regen_def_slot  = reinterpret_cast<const int64_t*>(host_base + s.rva_combat_regen_def);

    if (s.rva_sys_access_check_fn)  g_fn_sys_access_check    = reinterpret_cast<FnSysAccessCheck>(host_base + s.rva_sys_access_check_fn);
    if (s.rva_dirty_hashset_insert) g_fn_dirty_hashset_ins   = reinterpret_cast<FnDirtyHashSetIns>(host_base + s.rva_dirty_hashset_insert);
    if (s.rva_shipsize_alias_fn)    g_fn_shipsize_alias      = reinterpret_cast<FnShipSizeAlias>(host_base + s.rva_shipsize_alias_fn);
    if (s.rva_cloak_map_upsert)     g_fn_cloak_map_upsert    = reinterpret_cast<FnCloakMapUpsert>(host_base + s.rva_cloak_map_upsert);
    if (s.rva_dirty_ships_push)     g_fn_dirty_ships_push    = reinterpret_cast<FnDirtyShipsPush>(host_base + s.rva_dirty_ships_push);
    if (s.rva_cmod_add_single)      g_fn_cmod_add_single     = reinterpret_cast<FnCModAddSingle>(host_base + s.rva_cmod_add_single);
    if (s.rva_cmod_add_scaled)      g_fn_cmod_add_scaled     = reinterpret_cast<FnCModAddScaled>(host_base + s.rva_cmod_add_scaled);
    if (s.rva_cmod_res_keys_fn)     g_fn_cmod_res_keys       = reinterpret_cast<FnCModReserve>(host_base + s.rva_cmod_res_keys_fn);
    if (s.rva_cmod_res_vals_fn)     g_fn_cmod_res_vals       = reinterpret_cast<FnCModReserve>(host_base + s.rva_cmod_res_vals_fn);
    if (s.rva_cmod_breakdown_emplace_fn) g_fn_cmod_breakdown_emplace = reinterpret_cast<FnCModBreakdownEmplace>(host_base + s.rva_cmod_breakdown_emplace_fn);
    if (s.rva_strike_craft_launch)  g_fn_strike_craft_launch = reinterpret_cast<FnStrikeCraftLaunch>(host_base + s.rva_strike_craft_launch);
    if (s.rva_country_is_hostile_alt_fn) g_fn_country_is_hostile_alt = reinterpret_cast<FnCountryIsHostileAlt>(host_base + s.rva_country_is_hostile_alt_fn);
    if (s.rva_upd_sys_vis_helper_fn) g_fn_upd_sys_vis_helper = reinterpret_cast<FnUpdSysVisHelper>(host_base + s.rva_upd_sys_vis_helper_fn);
    if (s.rva_has_valid_starbase_fn) g_fn_has_valid_starbase = reinterpret_cast<FnHasValidStarbase>(host_base + s.rva_has_valid_starbase_fn);
    if (s.rva_has_known_obj_fn)      g_fn_has_known_obj      = reinterpret_cast<FnHasKnownObj>(host_base + s.rva_has_known_obj_fn);

    if (s.econ_mod_id_a)     g_econ_mod_id_a    = s.econ_mod_id_a;
    if (s.econ_mod_id_b)     g_econ_mod_id_b    = s.econ_mod_id_b;
    if (s.econ_twin_mod_id)  g_econ_twin_mod_id = s.econ_twin_mod_id;
    if (s.off_econ_min_val)  g_off_econ_min     = s.off_econ_min_val;
    if (s.off_econ_flag_a)   g_off_econ_flag_a  = s.off_econ_flag_a;
    if (s.off_econ_flag_b)   g_off_econ_flag_b  = s.off_econ_flag_b;

    bool any_ok = false;

    // Ternary 7x CArray deep-copy eliminators + empty-missile skip
    if (cfg.fleet_cache_zero_copy) {
        uint32_t fc = 0u;
        if (s.rva_ship_upd_copy_site && s.rva_ship_upd_call_tgt &&
            InstallShipUpdZeroCopyPatch(host_base + s.rva_ship_upd_copy_site, host_base + s.rva_ship_upd_call_tgt)) {
            ++fc;
        }
        if (s.rva_fleet_mis_copy_site && s.rva_fleet_mis_call_tgt &&
            InstallFleetMisZeroCopyPatch(host_base + s.rva_fleet_mis_copy_site, host_base + s.rva_fleet_mis_call_tgt)) {
            ++fc;
        }
        if (s.rva_fleet_mis_skip_site && s.rva_strike_craft_mgr_upd && s.rva_fleet_mis_next_tgt &&
            InstallFleetMisEmptySkipStub(host_base + s.rva_fleet_mis_skip_site,
                                         host_base + s.rva_strike_craft_mgr_upd,
                                         host_base + s.rva_fleet_mis_next_tgt)) {
            ++fc;
        }
        g_stats.fleet_copy_patches = fc;
        if (fc > 0u) any_ok = true;
    }

    // g_ModDefDB |= 0x20000000 MESI test-before-set guards
    if (cfg.moddef_mesi_guard && s.moddef_or20m_count > 0u) {
        uint32_t mc = 0u;
        for (uint32_t i = 0u; i < s.moddef_or20m_count; ++i) {
            if (s.moddef_or20m_sites[i] && InstallModDefOr20mGuardStub(host_base + s.moddef_or20m_sites[i])) {
                ++mc;
            }
        }
        g_stats.moddef_mesi_patched = mc;
        if (mc > 0u) any_ok = true;
    }

    // CModifier::AddModifier O(N+M) + CopyScaled dead std::rotate NOPs
    if (cfg.cmod_fast_merge) {
        uint32_t cc = 0u;
        if (s.rva_cmod_add_modifier && s.near_cmod_add_modifier >= 5u && g_fn_cmod_add_single && g_fn_cmod_add_scaled) {
            if (perf_hook::InstallNear5Detour("STELLARIS_CMod_AddMod_Fast",
                                              host_base + s.rva_cmod_add_modifier,
                                              s.near_cmod_add_modifier,
                                              &DetourCModifierAddModifier,
                                              &g_orig_cmod_add_modifier)) {
                ++cc;
            }
        }
        if (s.rva_copy_scaled_rot_a && s.rva_copy_scaled_rot_b &&
            InstallCopyScaledDeadRotateNops(host_base + s.rva_copy_scaled_rot_a,
                                            host_base + s.rva_copy_scaled_rot_b)) {
            ++cc;
        }
        g_stats.cmod_opt_count = cc;
        if (cc > 0u) any_ok = true;
    }

    // Tech prerequisite DAG 2-bit memoization + inline 0x00B1C3C0 prereq check (0x008004B0)
    if (cfg.tech_dag_memo && s.rva_tech_can_research && s.near_tech_can_research >= 5u) {
        const uintptr_t addr = host_base + s.rva_tech_can_research;
        g_addr_tech_can_research = addr;
        g_addr_tech_prereq_isful = s.rva_tech_prereq_isful_fn ? (host_base + s.rva_tech_prereq_isful_fn) : 0u;
        const uintptr_t cp_fallback = s.rva_tech_check_potential_fn
            ? (host_base + s.rva_tech_check_potential_fn)
            : (s.rva_tech_check_pot_fn ? (host_base + s.rva_tech_check_pot_fn) : 0u);
        ExtractTechCanResearchInternals(addr, cp_fallback);
        if (perf_hook::InstallNear5Detour("STELLARIS_TechDag_Memo",
                                          addr,
                                          s.near_tech_can_research,
                                          &DetourTechCanResearch,
                                          &g_orig_tech_can_research)) {
            g_stats.tech_dag_hooked  = true;
            any_ok = true;
        }
    }

    // UpdateSystemAccessAndStatusCache per-call owner memo (0x00820130 + 0x008206F3)
    if (cfg.sys_access_owner_memo && s.rva_sys_access_update && s.near_sys_access_update >= 5u &&
        s.rva_sys_access_loop_site && s.rva_sys_access_loop_done && g_fn_sys_access_check) {
        g_sys_access_collapse_ok = VerifySysAccessCollapseSafe(host_base + s.rva_sys_access_check_fn);
        const uintptr_t addr = host_base + s.rva_sys_access_update;
        if (perf_hook::InstallNear5Detour("STELLARIS_SysAccess_Entry",
                                          addr,
                                          s.near_sys_access_update,
                                          &DetourSysAccessUpdate,
                                          &g_orig_sys_access_update)) {
            if (InstallSysAccessLoopStub(host_base + s.rva_sys_access_loop_site,
                                         host_base + s.rva_sys_access_loop_done)) {
                g_stats.sys_access_patched = true;
                any_ok = true;
            }
            // Shared per-system epoch fleet summaries + restricted-system O(1) inside 0x00820130
            if (cfg.sys_fleet_summary_opt && g_fn_country_is_hostile_alt && g_fleet_pool_slot &&
                g_null_fleet_slot && g_country_pool_slot && g_null_country_slot) {
                uint8_t sbuf[0x5D0]{};
                if (perf_hook::SafeReadBytes(addr, sbuf, sizeof(sbuf))) {
                    static constexpr uint8_t kLoop1Pat[16] = {
                        0x49u, 0x8Bu, 0xB4u, 0x24u, 0x68u, 0x12u, 0x00u, 0x00u,
                        0x49u, 0x63u, 0x8Cu, 0x24u, 0x74u, 0x12u, 0x00u, 0x00u
                    };
                    static constexpr uint8_t kLoop2Pat[16] = {
                        0x49u, 0x8Bu, 0xBCu, 0x24u, 0x68u, 0x12u, 0x00u, 0x00u,
                        0x49u, 0x63u, 0x8Cu, 0x24u, 0x74u, 0x12u, 0x00u, 0x00u
                    };
                    static constexpr uint8_t kPostPat[7] = {
                        0x66u, 0x41u, 0x83u, 0xCFu, 0x02u, 0x83u, 0x3Du
                    };
                    static constexpr uint8_t kRestrPat[11] = {
                        0x45u, 0x8Bu, 0x4Cu, 0x24u, 0x08u, 0x33u, 0xF6u, 0x8Bu, 0xD6u, 0x8Bu, 0xCEu
                    };
                    static constexpr uint8_t kRestrDonePat[8] = {
                        0x66u, 0x41u, 0x83u, 0xCFu, 0x08u, 0x48u, 0x8Bu, 0x15u
                    };
                    uintptr_t loop1_site = 0u, loop2_site = 0u, post_hostile_tgt = 0u;
                    uintptr_t restr_site = 0u, restr_done_tgt = 0u;
                    for (size_t i = 0x100u; i + 16u <= sizeof(sbuf); ++i) {
                        if (!loop1_site && std::memcmp(sbuf + i, kLoop1Pat, 16u) == 0) loop1_site = addr + i;
                        if (!loop2_site && std::memcmp(sbuf + i, kLoop2Pat, 16u) == 0) loop2_site = addr + i;
                        if (!post_hostile_tgt && std::memcmp(sbuf + i, kPostPat, 7u) == 0) post_hostile_tgt = addr + i + 5u;
                        if (!restr_site && std::memcmp(sbuf + i, kRestrPat, 11u) == 0) restr_site = addr + i;
                        if (!restr_done_tgt && std::memcmp(sbuf + i, kRestrDonePat, 8u) == 0) restr_done_tgt = addr + i + 5u;
                    }
                    if (loop1_site && post_hostile_tgt &&
                        InstallSysAccessHostileStub("STELLARIS_SysAccess_HostileL1", loop1_site, post_hostile_tgt, kLoop1Pat, true)) {
                        ++g_stats.sys_summary_hooks;
                        any_ok = true;
                    }
                    if (loop2_site && post_hostile_tgt &&
                        InstallSysAccessHostileStub("STELLARIS_SysAccess_HostileL2", loop2_site, post_hostile_tgt, kLoop2Pat, false)) {
                        ++g_stats.sys_summary_hooks;
                        any_ok = true;
                    }
                    if (restr_site && restr_done_tgt &&
                        InstallSysAccessRestrictedStub(restr_site, restr_done_tgt)) {
                        ++g_stats.sys_summary_hooks;
                        any_ok = true;
                    }
                }
            }
        }
    }

    // Per-system epoch fleet summary fast-exit on 0x00E8ED70 (CFleetCombat::FindTargetsInRange)
    if (cfg.sys_fleet_summary_opt && g_fleet_pool_slot && g_null_fleet_slot &&
        g_gal_pool_slot && g_null_gal_slot &&
        s.rva_fleet_combat_check_fn && s.near_fleet_combat_check_fn >= 5u) {
        const uintptr_t addr = host_base + s.rva_fleet_combat_check_fn;
        g_fc_special_flag_ptr = ExtractFcSpecialFlagPtr(addr);
        if (perf_hook::InstallNear5Detour("STELLARIS_FleetCombatCheck_Summary",
                                          addr,
                                          s.near_fleet_combat_check_fn,
                                          &DetourFleetCombatCheck,
                                          &g_orig_fleet_combat_check)) {
            ++g_stats.sys_summary_hooks;
            any_ok = true;
        }
    }

    // Fleet/combat mutation boundary hooks so SysFleetSummary survives non-mutating ParFor barriers safely
    if (cfg.sys_fleet_summary_opt) {
        if (s.rva_fleet_mov_entry_fn && s.near_fleet_mov_entry_fn >= 5u) {
            if (perf_hook::InstallNear5Detour("STELLARIS_SysSummary_FleetMovInval",
                                              host_base + s.rva_fleet_mov_entry_fn,
                                              s.near_fleet_mov_entry_fn,
                                              &DetourFleetMovEntry,
                                              &g_orig_fleet_mov_entry)) {
                ++g_stats.sys_summary_hooks;
                any_ok = true;
            }
        }
        if (s.rva_ship_combat_par_fn && s.near_ship_combat_par_fn >= 5u) {
            if (perf_hook::InstallNear5Detour("STELLARIS_SysSummary_ShipCombatInval",
                                              host_base + s.rva_ship_combat_par_fn,
                                              s.near_ship_combat_par_fn,
                                              &DetourShipCombatPar,
                                              &g_orig_ship_combat_par)) {
                ++g_stats.sys_summary_hooks;
                any_ok = true;
            }
        }
    }

    // UpdateSystemVisibility (0x007BC250) duplicate vfn[+0x60] elim + hoisted bit21 + O(1) surveyed
    if (cfg.sys_fleet_summary_opt && g_gal_pool_slot && g_null_gal_slot &&
        g_planet_sys_pool_slot && g_null_planet_sys_slot &&
        g_country_pool_slot && g_null_country_slot &&
        g_fn_has_valid_starbase && g_fn_has_known_obj &&
        s.rva_upd_sys_vis_fn && s.near_upd_sys_vis_fn >= 5u) {
        const uintptr_t addr = host_base + s.rva_upd_sys_vis_fn;
        if (ExtractUpdSysVisInternals(addr)) {
            if (perf_hook::InstallNear5Detour("STELLARIS_UpdSysVis_Dedup",
                                              addr,
                                              s.near_upd_sys_vis_fn,
                                              &DetourUpdSysVis,
                                              &g_orig_upd_sys_vis)) {
                g_stats.upd_sys_vis_hooked = true;
                any_ok = true;
            }
        }
    }

    // CanSeeFleet uncloaked fast-path (0x007E4721)
    if (cfg.can_see_fleet_uncloaked && s.rva_can_see_fleet_cloak_site && s.rva_can_see_fleet_ret1_tgt) {
        if (InstallCanSeeFleetUncloakedStub(host_base + s.rva_can_see_fleet_cloak_site,
                                            host_base + s.rva_can_see_fleet_ret1_tgt)) {
            g_stats.can_see_fleet_patched = true;
            any_ok = true;
        }
    }

    // CFleetCombat::FindTargetsInRange AABB + 1D Sweep-Line (0x00E8F591)
    if (cfg.fleet_combat_aabb && g_ship_pool_slot && g_null_ship_slot &&
        s.rva_fleet_combat_pair_site && s.rva_fleet_combat_hit_tgt && s.rva_fleet_combat_miss_tgt) {
        if (InstallFleetCombatPairStub(host_base + s.rva_fleet_combat_pair_site,
                                       host_base + s.rva_fleet_combat_hit_tgt,
                                       host_base + s.rva_fleet_combat_miss_tgt)) {
            g_stats.fleet_combat_patched = true;
            any_ok = true;
        }
    }

    // CalcSmoothShipRotation threshold short-circuit + magic div (0x00DB8F20)
    if (cfg.smooth_rot_fast_div && g_two_pi_slot && g_smooth_rot_thresh_slot &&
        s.rva_smooth_rot_fn && s.near_smooth_rot >= 5u) {
        if (perf_hook::InstallNear5Detour("STELLARIS_SmoothRot_FastDiv",
                                          host_base + s.rva_smooth_rot_fn,
                                          s.near_smooth_rot,
                                          &DetourCalcSmoothShipRotation,
                                          &g_orig_smooth_rot)) {
            g_stats.smooth_rot_hooked = true;
            any_ok = true;
        }
    }

    // Per-thread dirty CHashSet merge & clear (0x00343600)
    if (cfg.dirty_hashset_fast && g_fn_dirty_hashset_ins &&
        s.rva_dirty_hashset_merge && s.near_dirty_hashset_merge >= 5u) {
        if (perf_hook::InstallNear5Detour("STELLARIS_DirtyHashSet_Fast",
                                          host_base + s.rva_dirty_hashset_merge,
                                          s.near_dirty_hashset_merge,
                                          &DetourDirtyHashSetMerge,
                                          &g_orig_dirty_hashset)) {
            g_stats.dirty_hashset_hooked = true;
            any_ok = true;
        }
    }

    // CShip::IsAlive & CArray::SwapInternal in-place leaf rewrites
    if (cfg.ship_alive_and_swap) {
        uint32_t lc = 0u;
        if (s.rva_ship_is_alive && InstallShipIsAliveLeafPatch(host_base + s.rva_ship_is_alive)) ++lc;
        if (s.rva_carray_swap_internal && InstallCArraySwapInternalLeafPatch(host_base + s.rva_carray_swap_internal)) ++lc;
        g_stats.leaf_patches_count = lc;
        if (lc > 0u) any_ok = true;
    }

    // CCountry relation speculative direct-index lookup (0x00BC22B0)
    if (cfg.country_rel_spec_idx && g_country_rel_null_slot &&
        s.rva_country_rel_lookup && s.near_country_rel_lookup >= 5u) {
        if (perf_hook::InstallNear5Detour("STELLARIS_CountryRel_SpecIdx",
                                          host_base + s.rva_country_rel_lookup,
                                          s.near_country_rel_lookup,
                                          &DetourCountryRelLookup,
                                          &g_orig_country_rel_lookup)) {
            g_stats.country_rel_hooked = true;
            any_ok = true;
        }
    }

    // CShipSize::GetModifierValue alias cache + single-pass SSE2 (0x00E427F0)
    if (cfg.shipsize_mod_simd && g_mod_def_db_slot && g_fn_shipsize_alias &&
        s.rva_shipsize_get_mod_val && s.near_shipsize_get_mod_val >= 5u) {
        if (perf_hook::InstallNear5Detour("STELLARIS_ShipSize_ModSimd",
                                          host_base + s.rva_shipsize_get_mod_val,
                                          s.near_shipsize_get_mod_val,
                                          &DetourShipSizeGetModVal,
                                          &g_orig_shipsize_mod_val)) {
            g_stats.shipsize_mod_hooked = true;
            any_ok = true;
        }
    }

    // CCloakingDetectionManager::UpdateSharedDetection loop inversion (0x00BFAAC5)
    if (cfg.cloak_shared_invert && g_fn_cloak_map_upsert &&
        s.rva_cloak_shared_site && s.rva_cloak_shared_done) {
        if (InstallCloakSharedInvertStub(host_base + s.rva_cloak_shared_site,
                                         host_base + s.rva_cloak_shared_done)) {
            g_stats.cloak_shared_patched = true;
            any_ok = true;
        }
    }

    // CFleet::CheckAuraChangesAndQueueDirtyShips (0x00D9F450)
    if (cfg.aura_check_fast_hash && g_ship_pool_slot && g_null_ship_slot &&
        g_dirty_ships_vec && g_fn_dirty_ships_push &&
        s.rva_check_aura_changes && s.near_check_aura_changes >= 5u) {
        if (perf_hook::InstallNear5Detour("STELLARIS_CheckAura_FastHash",
                                          host_base + s.rva_check_aura_changes,
                                          s.near_check_aura_changes,
                                          &DetourCheckAuraChanges,
                                          &g_orig_check_aura_changes)) {
            g_stats.aura_check_hooked  = true;
            any_ok = true;
        }
    }

    // CStrikeCraftComponent::Update full detour (0x0072E280)
    if (cfg.strike_craft_full_simd && g_mod_def_db_slot && g_fn_strike_craft_launch &&
        g_combat_regen_def_slot && s.rva_econ_mod_twin && s.near_econ_mod_twin >= 5u) {
        if (perf_hook::InstallNear5Detour("STELLARIS_StrikeCraft_FullSimd",
                                          host_base + s.rva_econ_mod_twin,
                                          s.near_econ_mod_twin,
                                          &DetourStrikeCraftCompUpdate,
                                          &g_orig_strike_craft_upd)) {
            g_stats.strike_craft_hooked = true;
            any_ok = true;
        }
    }

    return any_ok;
}

void NotifyDailyTick() noexcept {
    g_tech_memo_epoch.fetch_add(1u, std::memory_order_release);
    InvalidateSysFleetSummaries();
}

void NotifyParForBarrierDone() noexcept {
    g_tech_memo_epoch.fetch_add(1u, std::memory_order_release);
    // SysFleetSummary survives non-mutating ParFor barriers; invalidated on daily tick,
    // session reset, FleetMovement, ShipCombatPar, phase transitions, and serial calls.
}

void NotifySessionReset() noexcept {
    g_lg_session_gen.fetch_add(1u, std::memory_order_release);
    g_tech_memo_epoch.fetch_add(1u, std::memory_order_release);
    g_shipsize_alias_epoch.fetch_add(1u, std::memory_order_release);
    InvalidateSysFleetSummaries();
    g_cloak_dense_tbl.ResetEpochs();
    for (uint32_t i = 0u; i < kTechBitmapCountries; ++i) {
        g_tech_country_epoch[i].store(0ULL, std::memory_order_relaxed);
        g_tech_country_ptr[i].store(nullptr, std::memory_order_relaxed);
    }
    for (size_t i = 0u; i < kCModMutGenSlots; ++i) {
        g_cmod_mut_gen[i].fetch_add(1u, std::memory_order_release);
    }
    for (uint32_t i = 0u; i < kModFlag29Words; ++i) {
        g_mod_flag29_bits[i].store(0ULL, std::memory_order_relaxed);
    }
}

LateGameAccelStats GetLateGameAccelStats() noexcept {
    return g_stats;
}

int32_t LookupShipSizeModAliasFast(const uint8_t* ship_size, int32_t mod_id) noexcept {
    if (!ship_size || !g_fn_shipsize_alias) return -1;
    const void* mptr  = *reinterpret_cast<const void* const*>(ship_size + 0xAA8u);
    const int32_t msk = *reinterpret_cast<const int32_t*>(ship_size + 0xAB4u);
    const uint32_t ep = g_shipsize_alias_epoch.load(std::memory_order_relaxed);
    const uint32_t h  = (static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ship_size) >> 5u) ^
                         (static_cast<uint32_t>(mod_id) * 0x9E3779B1u)) & ShipSizeAliasTls::kMask;
    auto& slot = t_ss_alias.slots[h];
    if (slot.epoch == ep && slot.ship_size == ship_size && slot.map_ptr == mptr &&
        slot.map_mask == msk && slot.mod_id == mod_id) {
        return slot.alias_id;
    }
    const int32_t alias_id = g_fn_shipsize_alias(ship_size, mod_id);
    slot.ship_size = ship_size;
    slot.map_ptr   = mptr;
    slot.map_mask  = msk;
    slot.mod_id    = mod_id;
    slot.alias_id  = alias_id;
    slot.epoch     = ep;
    return alias_id;
}

int64_t ClampMod1e5Fast(int64_t val, const uint8_t* mod_def_db, int32_t mod_id) noexcept {
    return ClampMod1e5(val, mod_def_db, mod_id);
}

bool LookupCloakDetTls(const void* map_ptr, uint32_t sys_id, uint32_t& out_val) noexcept {
    if (!map_ptr || t_cloak_det_flat.active_map != map_ptr) return false;
    const uint32_t sidx = sys_id & 0xFFFFFFu;
    if (sidx < t_cloak_det_flat.gen.size() &&
        t_cloak_det_flat.gen[sidx] == t_cloak_det_flat.cur_gen &&
        t_cloak_det_flat.keys[sidx] == sys_id) {
        out_val = t_cloak_det_flat.vals[sidx];
    } else {
        out_val = 0u;
    }
    return true;
}

uint32_t GetCModMutGen(const void* cmod_ptr) noexcept {
    return g_cmod_mut_gen[CModMutGenIdx(cmod_ptr)].load(std::memory_order_acquire);
}

void BumpCModMutGen(const void* cmod_ptr) noexcept {
    g_cmod_mut_gen[CModMutGenIdx(cmod_ptr)].fetch_add(1u, std::memory_order_release);
}

bool CModifierAddPreFiltered(uint8_t* dst, const uint16_t* keys, const int64_t* vals, int32_t cnt, int64_t scale) noexcept {
    if (!dst || !g_mod_def_db_slot || !*g_mod_def_db_slot ||
        !g_fn_cmod_add_single || !g_fn_cmod_add_scaled) {
        return false;
    }
    // Non-empty breakdown requires breakdown emplace metadata -> caller safely falls back to g_orig
    if (*reinterpret_cast<const int32_t*>(dst + 0xA8u) > 0) {
        return false;
    }
    if (cnt <= 0) {
        return true;
    }
    if (!keys || !vals) {
        return false;
    }

    const int32_t dst_cnt      = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
    const int32_t dst_vals_cnt = *reinterpret_cast<const int32_t*>(dst + 0x44u);
    if (dst_cnt < 0 || dst_cnt != dst_vals_cnt) {
        return false;
    }
    const uint8_t* const db = *g_mod_def_db_slot;

    bool handled_empty_bulk = false;
    if (dst_cnt == 0 && g_fn_cmod_res_keys && g_fn_cmod_res_vals) {
        if (*reinterpret_cast<const int32_t*>(dst + 0x18u) < cnt) {
            g_fn_cmod_res_keys(dst + 0x08u, cnt);
        }
        if (*reinterpret_cast<const int32_t*>(dst + 0x40u) < cnt) {
            g_fn_cmod_res_vals(dst + 0x30u, cnt);
        }
        int32_t* d_ids  = *reinterpret_cast<int32_t**>(dst + 0x10u);
        uint8_t* d_ents = *reinterpret_cast<uint8_t**>(dst + 0x38u);
        if (d_ids && d_ents &&
            *reinterpret_cast<const int32_t*>(dst + 0x18u) >= cnt &&
            *reinterpret_cast<const int32_t*>(dst + 0x40u) >= cnt) {
            if (scale == 100000LL) {
                for (int32_t m = 0; m < cnt; ++m) {
                    const uint32_t uid = static_cast<uint32_t>(keys[m]);
                    const int32_t  id  = static_cast<int32_t>(uid);
                    d_ids[m] = id;
                    uint8_t* de = d_ents + static_cast<size_t>(m) * 16u;
                    *reinterpret_cast<int64_t*>(de)        = vals[m];
                    *reinterpret_cast<int32_t*>(de + 8u)   = id;
                    *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
                    MarkModFlag29Fast(db, uid);
                }
            } else {
                for (int32_t m = 0; m < cnt; ++m) {
                    const uint32_t uid   = static_cast<uint32_t>(keys[m]);
                    const int32_t  id    = static_cast<int32_t>(uid);
                    const int64_t  add_v = stellaris_sim::Mul1e5Exact(vals[m], scale);
                    d_ids[m] = id;
                    uint8_t* de = d_ents + static_cast<size_t>(m) * 16u;
                    *reinterpret_cast<int64_t*>(de)        = add_v;
                    *reinterpret_cast<int32_t*>(de + 8u)   = id;
                    *reinterpret_cast<uint32_t*>(de + 12u) = 0u;
                    MarkModFlag29Fast(db, uid);
                }
            }
            *reinterpret_cast<int32_t*>(dst + 0x1Cu) = cnt;
            *reinterpret_cast<int32_t*>(dst + 0x44u) = cnt;
            handled_empty_bulk = true;
        }
    }

    if (!handled_empty_bulk) {
        if (cnt < 4 || (dst_cnt < 12 && cnt < 12)) {
            for (int32_t m = 0; m < cnt; ++m) {
                const uint32_t uid   = static_cast<uint32_t>(keys[m]);
                const int32_t  id    = static_cast<int32_t>(uid);
                const int64_t  sv    = vals[m];
                const int64_t  add_v = (scale == 100000LL) ? sv : stellaris_sim::Mul1e5Exact(sv, scale);
                const int32_t  cur_n = *reinterpret_cast<const int32_t*>(dst + 0x1Cu);
                const int32_t* d_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
                const int32_t  p     = (d_ids && cur_n > 0) ? stellaris_sim::FindInt32KeySimd(d_ids, cur_n, id) : -1;
                if (p >= 0) {
                    uint8_t* d_ents = *reinterpret_cast<uint8_t**>(dst + 0x38u);
                    *reinterpret_cast<int64_t*>(d_ents + static_cast<size_t>(p) * 16u) += add_v;
                } else {
                    int32_t dummy_pos = -1;
                    AppendNewCModEntryKV(dst, db, scale, id, uid, sv, add_v, dummy_pos);
                }
            }
        } else {
            if (!CModifierAddPreFilteredSparseSlow(dst, db, keys, vals, cnt, scale, dst_cnt)) {
                return false;
            }
        }
    }

    stellaris_sim::JzmcInvalidateOwner(dst);
    BumpCModMutGen(dst);
    return true;
}

} // namespace stellaris_lategame

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "stellaris_lategame_ext_accel.h"
#include "stellaris_common.h"
#include "stellaris_deep_accel.h"
#include "stellaris_engine_accel.h"
#include "stellaris_sigs.h"
#include "stellaris_sim_accel.h"

#include "hook_util.h"
#include "kswi_bitset.h"
#include "seqlock_ring.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <malloc.h>
#include <new>
#include <type_traits>
#include <vector>

namespace stellaris_lgext {
namespace {

alignas(64) std::atomic<uint32_t> g_local_epoch{1u};
alignas(64) std::atomic<uint32_t> g_ship_daily_epoch{1u};
alignas(64) std::atomic<uint32_t> g_any_ship_cache_populated{0u};
alignas(64) std::atomic<uint32_t> g_hooks_installed{0u};

using stellaris_common::BumpStatCold4096;
using stellaris_common::ColdStatCounter;
using stellaris_common::Fnv1a32U64;
using stellaris_common::LightEventScope;
using stellaris_common::PopCount64Swar;
using stellaris_common::SplitMix64;

ColdStatCounter g_stat_r5{};
ColdStatCounter g_stat_r7b{};
ColdStatCounter g_stat_r8b{};
ColdStatCounter g_stat_r12{};
ColdStatCounter g_stat_r13{};
ColdStatCounter g_stat_r14{};
ColdStatCounter g_stat_r15{};
ColdStatCounter g_stat_r16{};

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

// Inside ParForMtActive key on (g_local_epoch, ParForMtEpoch) so nested ParFor barriers
// don't wipe tech caches; otherwise key on (g_local_epoch, DeepEpoch).
__forceinline uint64_t GetTechStableEpoch() noexcept {
    const uint64_t e1 = static_cast<uint64_t>(g_local_epoch.load(std::memory_order_acquire));
    if (stellaris_engine::IsParForMtActive()) {
        const uint64_t e3 = static_cast<uint64_t>(stellaris_engine::GetParForMtEpoch());
        return (1ULL << 61u) | ((e1 & 0x1FFFFFFFULL) << 32u) | e3;
    }
    const uint64_t e2 = static_cast<uint64_t>(stellaris_deep::GetDeepEpoch());
    const uint64_t ep = ((e1 & 0x1FFFFFFFULL) << 32u) | e2;
    return ep ? ep : 1ULL;
}

__forceinline uint64_t GetShipDailyEpoch() noexcept {
    const uint64_t e1 = static_cast<uint64_t>(g_local_epoch.load(std::memory_order_acquire));
    const uint64_t e2 = static_cast<uint64_t>(g_ship_daily_epoch.load(std::memory_order_acquire));
    return (1ULL << 62u) | ((e1 & 0x3FFFFFFFULL) << 32u) | e2;
}

uintptr_t g_host_base            = 0u;
uintptr_t g_country_pool_slot    = 0u;
uintptr_t g_null_country_slot    = 0u;
uintptr_t g_fleet_pool_slot      = 0u;
uintptr_t g_null_fleet_slot      = 0u;
uintptr_t g_planet_sys_pool_slot = 0u;
uintptr_t g_null_planet_sys_slot = 0u;
uintptr_t g_popgroup_pool_slot   = 0u;
uintptr_t g_null_popgroup_slot   = 0u;
uintptr_t g_pool0_slot           = 0u;
uintptr_t g_null0_slot           = 0u;
uintptr_t g_ship_pool_slot       = 0u;
uintptr_t g_null_ship_slot       = 0u;
uintptr_t g_gal_pool_slot        = 0u;
uintptr_t g_null_gal_slot        = 0u;
uintptr_t g_mod_def_db_slot      = 0u;
uintptr_t g_mod_def_cnt_slot     = 0u;
uintptr_t g_gamerules_slot       = 0u;
uintptr_t g_calc_speed_scale_va  = 0u;
uintptr_t g_addr_and_trig_eval   = 0u;
uintptr_t g_addr_trig_eval_prof  = 0u;
uintptr_t g_addr_has_mod_trig    = 0u;
uintptr_t g_addr_scope_vtbl_a       = 0u;
uintptr_t g_addr_scope_vtbl_b       = 0u;
uintptr_t g_addr_icf_ret_true       = 0u;
uintptr_t g_addr_ship_is_alive      = 0u;
uintptr_t g_galaxy_slot             = 0u;
uintptr_t g_addr_check_mod_val_trig = 0u;
uint32_t  g_country_hi_delta        = 0u;
uint32_t  g_ship_alive_vslot        = 0x318u;
std::atomic<uintptr_t> g_addr_cmp_trig_eval{0u};
std::atomic<uintptr_t> g_addr_and_thunk_vf8{0u};

using FnEventScopeDtor    = void(__fastcall*)(void* scope);
using FnEventScopeAssign  = void(__fastcall*)(void* dst, const void* src);
using FnEventScopeIsValid = uint8_t(__fastcall*)(const void* scope);
using FnCModKeysPush      = void(__fastcall*)(void* keys_arr, const int32_t* key_ptr);
using FnCModValsPush      = void(__fastcall*)(void* vals_arr, int32_t idx, const int32_t* key_ptr, const int64_t* val_ptr);

FnEventScopeDtor    g_fn_event_scope_dtor    = nullptr;
FnEventScopeAssign  g_fn_event_scope_assign  = nullptr;
FnEventScopeIsValid g_fn_event_scope_isvalid = nullptr;
FnCModKeysPush      g_fn_cmod_keys_push      = nullptr;
FnCModValsPush      g_fn_cmod_vals_push      = nullptr;

template <typename DetourFn, typename OrigFn>
__forceinline bool InstallExtDetour(const char* name, uintptr_t host_base, uint32_t rva, uint8_t near_len,
                                    DetourFn detour, OrigFn* orig_out) noexcept {
    if (!rva || near_len < 5u) return false;
    return perf_hook::InstallNear5Detour(name, host_base + rva, near_len, detour, orig_out);
}

__forceinline bool AppendRel32Jmp(uint8_t*& p, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, target)) return false;
    p += 5u;
    return true;
}

__forceinline const uint8_t* ResolvePoolObj(uintptr_t pool_slot_va,
                                            uintptr_t null_slot_va,
                                            uint32_t handle_id,
                                            size_t gen_off) noexcept {
    return stellaris_common::ResolvePoolObj(pool_slot_va, handle_id, static_cast<uint32_t>(gen_off), null_slot_va);
}

__forceinline void PrefetchPoolObj(const uint8_t* pool, uint32_t handle_id) noexcept {
    if (!pool) return;
    const uint32_t idx = handle_id & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + 0x20u);
    if (idx < cap) {
        const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(pool + 0x18u);
        const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(
            entries + static_cast<size_t>(idx) * 16u + 8u);
        if (obj) {
            _mm_prefetch(reinterpret_cast<const char*>(obj), _MM_HINT_T0);
        }
    }
}

__forceinline const uint8_t* ResolveCountryFromScope(const uint8_t* scope) noexcept {
    const uint8_t* cached = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const uint64_t stype  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    if (cached) {
        return (stype == 4ull)
            ? cached
            : *reinterpret_cast<const uint8_t* const*>(g_null_country_slot);
    }
    const uint32_t id = (stype == 4ull)
        ? *reinterpret_cast<const uint32_t*>(scope + 0x10u)
        : 0xFFFFFFFFu;
    return ResolvePoolObj(g_country_pool_slot, g_null_country_slot, id, 0x20u);
}

__forceinline const uint8_t* ResolvePopGroupFromScope(const uint8_t* scope) noexcept {
    const uint8_t* cached = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const uint64_t stype  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    if (cached) {
        return (stype == 0x20ull)
            ? cached
            : *reinterpret_cast<const uint8_t* const*>(g_null_popgroup_slot);
    }
    const uint32_t id = (stype == 0x20ull)
        ? *reinterpret_cast<const uint32_t*>(scope + 0x10u)
        : 0xFFFFFFFFu;
    return ResolvePoolObj(g_popgroup_pool_slot, g_null_popgroup_slot, id, 0x10u);
}

__forceinline const uint8_t* ResolveGalObjFromScope(const uint8_t* scope) noexcept {
    const uint8_t* cached = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const uint64_t stype  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    if (cached) {
        return (stype == 0x80ull)
            ? cached
            : *reinterpret_cast<const uint8_t* const*>(g_null_gal_slot);
    }
    const uint32_t id = (stype == 0x80ull)
        ? *reinterpret_cast<const uint32_t*>(scope + 0x10u)
        : 0xFFFFFFFFu;
    return ResolvePoolObj(g_gal_pool_slot, g_null_gal_slot, id, 0x08u);
}

__forceinline const uint8_t* ResolvePlanetSysFromScope(const uint8_t* scope) noexcept {
    const uint8_t* cached = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const uint64_t stype  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    if (cached) {
        return (stype == 0x10000000000ull)
            ? cached
            : *reinterpret_cast<const uint8_t* const*>(g_null_planet_sys_slot);
    }
    const uint32_t id = (stype == 0x10000000000ull)
        ? *reinterpret_cast<const uint32_t*>(scope + 0x10u)
        : 0xFFFFFFFFu;
    return ResolvePoolObj(g_planet_sys_pool_slot, g_null_planet_sys_slot, id, 0x10u);
}

__forceinline const uint8_t* ResolveFleetFromScope(const uint8_t* scope) noexcept {
    const uint8_t* cached = *reinterpret_cast<const uint8_t* const*>(scope + 0x1Cu);
    const uint64_t stype  = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    if (cached) {
        return (stype == 0x40ull)
            ? cached
            : *reinterpret_cast<const uint8_t* const*>(g_null_fleet_slot);
    }
    const uint32_t id = (stype == 0x40ull)
        ? *reinterpret_cast<const uint32_t*>(scope + 0x10u)
        : 0xFFFFFFFFu;
    return ResolvePoolObj(g_fleet_pool_slot, g_null_fleet_slot, id, 0x30u);
}

__forceinline bool CallVtableBoolFast(const void* obj, size_t vfn_off) noexcept {
    const uintptr_t vt  = *reinterpret_cast<const uintptr_t*>(obj);
    const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + vfn_off);
    if (g_addr_icf_ret_true != 0u && vfn == g_addr_icf_ret_true) {
        return true;
    }
    using FnBoolV = uint8_t(__fastcall*)(const void*);
    return reinterpret_cast<FnBoolV>(vfn)(obj) != 0u;
}

__forceinline bool IsAndTriggerFnAddr(uintptr_t fn_addr) noexcept {
    if (!fn_addr || !g_addr_and_trig_eval) return false;
    if (fn_addr == g_addr_and_trig_eval) return true;
    if (fn_addr == g_addr_and_thunk_vf8.load(std::memory_order_acquire)) return true;
    uint8_t b[5]{};
    if (perf_hook::SafeReadBytes(fn_addr, b, 5u) && b[0] == 0xE9u) {
        int32_t rel = 0;
        std::memcpy(&rel, b + 1u, 4u);
        if ((fn_addr + 5u + static_cast<intptr_t>(rel)) == g_addr_and_trig_eval) {
            g_addr_and_thunk_vf8.store(fn_addr, std::memory_order_release);
            return true;
        }
    }
    return false;
}

__forceinline int64_t ClampModBit5(const uint8_t* mod_def_db, int32_t mod_id, int64_t val) noexcept {
    return stellaris_common::ClampMod1e5(val, mod_def_db, mod_id);
}

__forceinline void InitLightScopeBase(LightEventScope& out, uint64_t scope_type, uint32_t obj_id) noexcept {
    stellaris_common::InitLightScopeBase(out.ptr(), g_addr_scope_vtbl_a, g_addr_scope_vtbl_b);
    *reinterpret_cast<uint64_t*>(out.ptr() + 0x08u) = scope_type;
    *reinterpret_cast<uint32_t*>(out.ptr() + 0x10u) = obj_id;
}

__forceinline void TeardownLightScope(LightEventScope& sc) noexcept {
    stellaris_common::TeardownLightScope(sc, g_fn_event_scope_dtor);
}

__forceinline bool ScopeHasNoExtraState(const uint8_t* scope) noexcept {
    return stellaris_common::IsSimpleEventScopeFast(scope);
}

__forceinline bool ScopeIsSimpleLeaf(const uint8_t* scope) noexcept {
    return ScopeHasNoExtraState(scope) &&
           (*reinterpret_cast<const uint64_t*>(scope + 0x14u) == 0ULL) &&
           (*reinterpret_cast<const int32_t*>(scope + 0x24u) == -1) &&
           (scope[0x168u] == 0u) &&
           (scope[0x169u] == 0u) &&
           (*reinterpret_cast<const uint32_t*>(scope + 0x68u) == 0xE5F10AFAu) &&
           (*reinterpret_cast<const uint32_t*>(scope + 0x6Cu) == 0u);
}

__forceinline uint64_t EncodeScopeObjKey(const uint8_t* scope) noexcept {
    const void* const cached = *reinterpret_cast<const void* const*>(scope + 0x1Cu);
    if (cached != nullptr) {
        return reinterpret_cast<uint64_t>(cached) | (1ULL << 63u);
    }
    return static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(scope + 0x10u));
}

__forceinline bool InitChildLightScopeFromParent(LightEventScope& out, const uint8_t* parent) noexcept {
    InitLightScopeBase(out, 0ULL, 0u);
    uint8_t* const p = out.ptr();
    if (ScopeHasNoExtraState(parent)) {
        *reinterpret_cast<uint32_t*>(p + 0x68u) = *reinterpret_cast<const uint32_t*>(parent + 0x68u);
        *reinterpret_cast<uint32_t*>(p + 0x6Cu) = *reinterpret_cast<const uint32_t*>(parent + 0x6Cu);
        p[0x168u] = parent[0x168u];
        p[0x169u] = parent[0x169u];
    } else {
        if (!g_fn_event_scope_assign) return false;
        g_fn_event_scope_assign(p, parent);
    }
    *reinterpret_cast<const void**>(p + 0x30u) = *reinterpret_cast<const void* const*>(parent + 0x30u);
    *reinterpret_cast<const void**>(p + 0x38u) = *reinterpret_cast<const void* const*>(parent + 0x38u);
    *reinterpret_cast<const void**>(p + 0x40u) = parent;
    return true;
}

// Reusable 2-Way TLS L1 + Sharded 4-Way L2 Seqlock Cache Templates + Flat POD TLS
// (Strict acquire fences on BOTH sides of payload read, release on write)
template <typename Key, typename Val, size_t kNumSets>
struct TlsTwoWayCache {
    static_assert((kNumSets & (kNumSets - 1u)) == 0u, "kNumSets must be power of two");
    static_assert(std::is_trivially_copyable_v<Key> && std::is_trivially_copyable_v<Val>);

    struct Slot {
        uint64_t epoch;
        Key      key;
        Val      val;
    };
    struct Set {
        Slot    ways[2];
        uint8_t victim;
    };

    Set sets[kNumSets];

    __forceinline bool Lookup(uint64_t hash, uint64_t cur_epoch, const Key& k, Val& out) const noexcept {
        const Set& s = sets[hash & (kNumSets - 1u)];
        if (s.ways[0].epoch == cur_epoch && s.ways[0].key == k) {
            out = s.ways[0].val;
            return true;
        }
        if (s.ways[1].epoch == cur_epoch && s.ways[1].key == k) {
            out = s.ways[1].val;
            return true;
        }
        return false;
    }

    __forceinline void Store(uint64_t hash, uint64_t cur_epoch, const Key& k, const Val& v) noexcept {
        Set& s = sets[hash & (kNumSets - 1u)];
        if (s.ways[0].epoch != cur_epoch || s.ways[0].key == k) {
            s.ways[0] = {cur_epoch, k, v};
            s.victim  = 1u;
            return;
        }
        if (s.ways[1].epoch != cur_epoch || s.ways[1].key == k) {
            s.ways[1] = {cur_epoch, k, v};
            s.victim  = 0u;
            return;
        }
        const uint8_t idx = s.victim & 1u;
        s.ways[idx] = {cur_epoch, k, v};
        s.victim    = idx ^ 1u;
    }
};

// Thin 64-bit-epoch adapter over algo_core::SeqlockRing (strictly C++20 atomic_ref race-free).
template <typename Key, typename Val, size_t kNumShards = 64u>
struct L2SeqlockCache {
    static_assert((kNumShards & (kNumShards - 1u)) == 0u, "kNumShards must be power of two");
    static_assert(std::is_trivially_copyable_v<Key> && std::is_trivially_copyable_v<Val>);

    struct EpochKey {
        uint64_t epoch;
        Key      key;
        bool operator==(const EpochKey& o) const noexcept {
            return epoch == o.epoch && key == o.key;
        }
    };

    eng::algo::SeqlockRing<EpochKey, Val, static_cast<uint32_t>(kNumShards * 4u), 64u> ring;

    bool TryLoad(uint64_t hash, uint64_t cur_epoch, const Key& k, Val& out) const noexcept {
        return ring.TryLookupIndexed(static_cast<uint32_t>(hash >> 8u), 1u, EpochKey{cur_epoch, k}, out);
    }

    void TryStore(uint64_t hash, uint64_t cur_epoch, const Key& k, const Val& v) noexcept {
        ring.StoreIndexed(static_cast<uint32_t>(hash >> 8u), 1u, EpochKey{cur_epoch, k}, v);
    }
};

// Shared cache key types and flat POD TLS caches (eliminates all thread_local std::unique_ptr!)
struct TechCountKey {
    const void* tech_mgr;
    const void* country_b;
    uint16_t    flags;
    uint16_t    pad[3];
    bool operator==(const TechCountKey& o) const noexcept {
        return tech_mgr == o.tech_mgr && country_b == o.country_b && flags == o.flags;
    }
};

struct RulesPtr2Key {
    const void* rules;
    const void* obj;
    bool operator==(const RulesPtr2Key& o) const noexcept {
        return rules == o.rules && obj == o.obj;
    }
};

struct RulesHabKey {
    const void* rules;
    uint32_t    species_id;
    uint32_t    planet_id;
    uint32_t    country_id;
    uint32_t    pad;
    bool operator==(const RulesHabKey& o) const noexcept {
        return rules == o.rules && species_id == o.species_id &&
               planet_id == o.planet_id && country_id == o.country_id;
    }
};

struct PrereqKey {
    const void* prereqs;
    const void* tech_mgr;
    bool operator==(const PrereqKey& o) const noexcept {
        return prereqs == o.prereqs && tech_mgr == o.tech_mgr;
    }
};

struct CivicKey {
    const void* country;
    const void* trig;
    bool operator==(const CivicKey& o) const noexcept {
        return country == o.country && trig == o.trig;
    }
};

struct TechPotKey {
    const void* tech;
    const void* country;
    bool operator==(const TechPotKey& o) const noexcept {
        return tech == o.tech && country == o.country;
    }
};

struct GameRuleKey {
    const void* rule;
    uint64_t    this_type;
    uint64_t    this_id;
    uint64_t    from_type;
    uint64_t    from_id;
    uint64_t    root_type;
    uint64_t    root_id;
    bool operator==(const GameRuleKey& o) const noexcept {
        return rule == o.rule &&
               this_type == o.this_type && this_id == o.this_id &&
               from_type == o.from_type && from_id == o.from_id &&
               root_type == o.root_type && root_id == o.root_id;
    }
};

struct AnyOwnedShipKey {
    const void* trig;
    const void* fents;
    uint32_t    country_id;
    int32_t     fcnt;
    bool operator==(const AnyOwnedShipKey& o) const noexcept {
        return trig == o.trig && fents == o.fents &&
               country_id == o.country_id && fcnt == o.fcnt;
    }
};

struct HostileFleetKey {
    uint32_t sys_id;
    uint32_t country_id;
    uint32_t packed_flags; // (rel_type & 3) | ((arg4!=0)<<2) | ((arg5!=0)<<3) | ((arg6!=0)<<4)
    int32_t  arg7;
    bool operator==(const HostileFleetKey& o) const noexcept {
        return sys_id == o.sys_id && country_id == o.country_id &&
               packed_flags == o.packed_flags && arg7 == o.arg7;
    }
};

__forceinline void Mod40BloomAdd(eng::algo::Bitset256& b, const void* p) noexcept {
    const uint64_t h = stellaris_common::MixHash64(reinterpret_cast<uintptr_t>(p));
    b.BloomInsert(h);
    b.SetBit(static_cast<uint32_t>((h >> 16u) & 255u));
}

__forceinline bool Mod40BloomMayContain(const eng::algo::Bitset256& b, const void* p) noexcept {
    const uint64_t h = stellaris_common::MixHash64(reinterpret_cast<uintptr_t>(p));
    return b.BloomMayContain(h) && b.TestBit(static_cast<uint32_t>((h >> 16u) & 255u));
}

// 4096-slot cache-line-aligned Bloom table for 40B modifier arrays (threshold cnt >= 16)
struct Mod40BloomCache {
    static constexpr size_t kSlots = 4096u;
    static constexpr size_t kMask  = kSlots - 1u;
    struct alignas(64) Slot {
        uint64_t             epoch;
        const uint8_t*       arr;
        int32_t              count;
        uint32_t             pad;
        eng::algo::Bitset256 bloom;
    };
    static_assert(sizeof(Slot) == 64u, "Mod40BloomCache::Slot must remain 64 bytes");
    Slot slots[kSlots];
};

// 512-entry direct-mapped POD TLS L1 cache for CHasValidCivicTrigger
struct CivicTlsL1 {
    static constexpr size_t kSlots = 512u;
    static constexpr size_t kMask  = kSlots - 1u;
    struct alignas(32) Slot {
        uint64_t    epoch;
        const void* country;
        const void* trig;
        uint8_t     val;
        uint8_t     pad[7];
    };
    Slot slots[kSlots];
};

// 4096-entry direct-mapped POD TLS L1 cache for CGalacticObject::HasHostileFleetFor
struct HostileTlsL1 {
    static constexpr size_t kSlots = 4096u;
    static constexpr size_t kMask  = kSlots - 1u;
    struct alignas(32) Slot {
        uint64_t    epoch;
        uint32_t    sys_id;
        uint32_t    country_id;
        uint32_t    packed_flags;
        int32_t     arg7;
        const void* res;
    };
    Slot slots[kSlots];
};

// Single flat POD per-thread state (initialized once per thread via raw pointer; ZERO __tls_guard!)
struct alignas(64) ExtTlsState {
    Mod40BloomCache                                 mod40_bloom;
    HostileTlsL1                                    hostile_l1;
    CivicTlsL1                                      civic_l1;
    TlsTwoWayCache<TechCountKey,    int32_t, 512u>  tech_count_l1;
    TlsTwoWayCache<RulesPtr2Key,    uint8_t, 1024u> has_borders_l1;
    TlsTwoWayCache<RulesHabKey,     uint8_t, 1024u> uncapped_hab_l1;
    TlsTwoWayCache<RulesPtr2Key,    uint8_t, 1024u> follow_ideo_l1;
    TlsTwoWayCache<GameRuleKey,     uint8_t, 2048u> gamerule_l1;
    TlsTwoWayCache<AnyOwnedShipKey, uint8_t, 512u>  any_ship_l1;
    TlsTwoWayCache<PrereqKey,       uint8_t, 512u>  prereq_l1;
    TlsTwoWayCache<TechPotKey,      uint8_t, 512u>  tech_pot_l1;
    uint32_t                                        acc_r5;
    uint32_t                                        acc_r7b;
    uint32_t                                        acc_r8b;
    uint32_t                                        acc_r14;
    uint32_t                                        acc_r16;
};
static_assert(std::is_trivially_copyable_v<ExtTlsState>, "ExtTlsState must be trivially copyable");
static_assert(std::is_trivially_destructible_v<ExtTlsState>, "ExtTlsState must be trivially destructible");

thread_local ExtTlsState* t_ext_tls = nullptr;

__declspec(noinline) ExtTlsState* InitExtTlsSlow() noexcept {
    void* mem = _aligned_malloc(sizeof(ExtTlsState), 64u);
    if (!mem) return nullptr;
    std::memset(mem, 0, sizeof(ExtTlsState));
    auto* st = static_cast<ExtTlsState*>(mem);
    t_ext_tls = st;
    return st;
}

__forceinline ExtTlsState* GetExtTls() noexcept {
    ExtTlsState* st = t_ext_tls;
    if (!st) [[unlikely]] st = InitExtTlsSlow();
    return st;
}

// CCountPopGroupTrigger::GetCount (0x019C4210) & CollectPopGroupsInScope (0x0199A960)
using FnCollectPopGroups = int32_t(__fastcall*)(const uint8_t* scope, uint32_t* out_buf);
using FnCountPopGroup    = int32_t(__fastcall*)(const uint8_t* self, const uint8_t* scope);
using FnScopeGetObj      = const uint8_t*(__fastcall*)(const uint8_t* scope);

FnCollectPopGroups g_orig_collect_pop_groups = nullptr;
FnCountPopGroup    g_orig_count_pop_group    = nullptr;
FnScopeGetObj      g_fn_scope_get_4000       = nullptr;
FnScopeGetObj      g_fn_scope_get_100000     = nullptr;

void DecodeCollectPopGroupHelpers(uintptr_t fn_va) noexcept {
    uint8_t buf[0x490u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return;

    // Locate `cmp rax, 0x4000` (48 3D 00 40 00 00) -> `je rel32` (0F 84) -> `call rel32` (E8)
    for (size_t i = 0u; i + 24u < sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x3Du &&
            buf[i + 2u] == 0x00u && buf[i + 3u] == 0x40u &&
            buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u) {
            for (size_t j = i + 6u; j < i + 20u && j + 6u < sizeof(buf); ++j) {
                if (buf[j] == 0x0Fu && buf[j + 1u] == 0x84u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, buf + j + 2u, 4u);
                    const int64_t tgt = static_cast<int64_t>(j + 6u) + rel;
                    if (tgt >= 0 && static_cast<size_t>(tgt + 5u) < sizeof(buf) && buf[tgt] == 0xE8u) {
                        int32_t crel = 0;
                        std::memcpy(&crel, buf + tgt + 1u, 4u);
                        g_fn_scope_get_4000 = reinterpret_cast<FnScopeGetObj>(
                            fn_va + static_cast<uintptr_t>(tgt + 5) + static_cast<intptr_t>(crel));
                    }
                    break;
                }
            }
            break;
        }
    }

    // Locate `cmp rax, 0x100000` (48 3D 00 00 10 00) -> `je rel32` (0F 84) -> `call rel32` (E8)
    for (size_t i = 0u; i + 24u < sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x3Du &&
            buf[i + 2u] == 0x00u && buf[i + 3u] == 0x00u &&
            buf[i + 4u] == 0x10u && buf[i + 5u] == 0x00u) {
            if (buf[i + 6u] == 0x0Fu && buf[i + 7u] == 0x84u) {
                int32_t rel = 0;
                std::memcpy(&rel, buf + i + 8u, 4u);
                const int64_t tgt = static_cast<int64_t>(i + 12u) + rel;
                if (tgt >= 0 && static_cast<size_t>(tgt + 5u) < sizeof(buf) && buf[tgt] == 0xE8u) {
                    int32_t crel = 0;
                    std::memcpy(&crel, buf + tgt + 1u, 4u);
                    g_fn_scope_get_100000 = reinterpret_cast<FnScopeGetObj>(
                        fn_va + static_cast<uintptr_t>(tgt + 5) + static_cast<intptr_t>(crel));
                }
            }
            break;
        }
    }
}

__forceinline int32_t CollectFromPlanetList(const uint32_t* planet_ids,
                                            int32_t planet_cnt,
                                            uint32_t* out_buf) noexcept {
    if (!planet_ids || planet_cnt <= 0) return 0;
    const uint8_t* ps_pool = g_planet_sys_pool_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_planet_sys_pool_slot)
        : nullptr;
    const uint8_t* ps_null = g_null_planet_sys_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_null_planet_sys_slot)
        : nullptr;
    const uint32_t cap     = ps_pool ? *reinterpret_cast<const uint32_t*>(ps_pool + 0x20u) : 0u;
    const uint8_t* entries = ps_pool ? *reinterpret_cast<const uint8_t* const*>(ps_pool + 0x18u) : nullptr;

    int32_t total = 0;
    for (int32_t i = 0; i < planet_cnt; ++i) {
        if (i + 4 < planet_cnt && ps_pool) {
            PrefetchPoolObj(ps_pool, planet_ids[i + 4]);
        }
        const uint32_t pid = planet_ids[i];
        const uint8_t* ps = ps_null;
        if (ps_pool) {
            const uint32_t idx = pid & 0x00FFFFFFu;
            if (idx < cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    entries + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x10u) == pid) {
                    ps = cand;
                }
            }
        }
        if (!ps) continue;
        const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
        if (cnt > 0) {
            if (out_buf) {
                const uint32_t* src = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
                std::memcpy(out_buf + total, src, static_cast<size_t>(cnt) * sizeof(uint32_t));
            }
            total += cnt;
        }
    }
    return total;
}

__forceinline int32_t SumPopGroupSizes(const uint32_t* pg_ids, int32_t count) noexcept {
    if (!pg_ids || count <= 0) return 0;
    const uint8_t* pg_pool = g_popgroup_pool_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_popgroup_pool_slot)
        : nullptr;
    const uint8_t* pg_null = g_null_popgroup_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_null_popgroup_slot)
        : nullptr;
    const uint32_t cap     = pg_pool ? *reinterpret_cast<const uint32_t*>(pg_pool + 0x20u) : 0u;
    const uint8_t* entries = pg_pool ? *reinterpret_cast<const uint8_t* const*>(pg_pool + 0x18u) : nullptr;

    int32_t sum = 0;
    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count && pg_pool) {
            PrefetchPoolObj(pg_pool, pg_ids[i + 4]);
        }
        const uint32_t id = pg_ids[i];
        const uint8_t* pg = pg_null;
        if (pg_pool) {
            const uint32_t idx = id & 0x00FFFFFFu;
            if (idx < cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    entries + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x10u) == id) {
                    pg = cand;
                }
            }
        }
        if (pg) {
            sum += *reinterpret_cast<const int32_t*>(pg + 0x3D0u);
        }
    }
    return sum;
}

__forceinline int32_t SumPopGroupSizesFromPlanetList(const uint32_t* planet_ids, int32_t planet_cnt) noexcept {
    if (!planet_ids || planet_cnt <= 0) return 0;
    const uint8_t* ps_pool = g_planet_sys_pool_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_planet_sys_pool_slot)
        : nullptr;
    const uint8_t* ps_null = g_null_planet_sys_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_null_planet_sys_slot)
        : nullptr;
    const uint32_t cap     = ps_pool ? *reinterpret_cast<const uint32_t*>(ps_pool + 0x20u) : 0u;
    const uint8_t* entries = ps_pool ? *reinterpret_cast<const uint8_t* const*>(ps_pool + 0x18u) : nullptr;

    int32_t sum = 0;
    for (int32_t i = 0; i < planet_cnt; ++i) {
        if (i + 4 < planet_cnt && ps_pool) {
            PrefetchPoolObj(ps_pool, planet_ids[i + 4]);
        }
        const uint32_t pid = planet_ids[i];
        const uint8_t* ps = ps_null;
        if (ps_pool) {
            const uint32_t idx = pid & 0x00FFFFFFu;
            if (idx < cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    entries + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x10u) == pid) {
                    ps = cand;
                }
            }
        }
        if (ps) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
            if (cnt > 0) {
                const uint32_t* pg_ids = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
                sum += SumPopGroupSizes(pg_ids, cnt);
            }
        }
    }
    return sum;
}

int32_t __fastcall DetourCollectPopGroupsInScope(const uint8_t* scope, uint32_t* out_buf) noexcept {
    if (!scope) return g_orig_collect_pop_groups(scope, out_buf);
    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);

    if (stype == 0x04ull) {
        const uint8_t* country = ResolveCountryFromScope(scope);
        const uint32_t* pids   = *reinterpret_cast<const uint32_t* const*>(country + 0x2B40u + g_country_hi_delta);
        const int32_t   pcnt   = *reinterpret_cast<const int32_t*>(country + 0x2B4Cu + g_country_hi_delta);
        return CollectFromPlanetList(pids, pcnt, out_buf);
    }
    if (stype == 0x02ull) { // Planet (resolved via pool0/null0 +0x20 -> +0xC0 planet_sys id)
        const uint32_t id   = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
        const uint8_t* slot = ResolvePoolObj(g_pool0_slot, g_null0_slot, id, 0x18u);
        if (!slot) return 0;
        const uint32_t ps_id = *reinterpret_cast<const uint32_t*>(slot + 0x20u + 0xC0u);
        const uint8_t* ps    = ResolvePoolObj(g_planet_sys_pool_slot, g_null_planet_sys_slot, ps_id, 0x10u);
        if (!ps) return 0;
        const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
        if (cnt > 0 && out_buf) {
            const uint32_t* src = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
            std::memcpy(out_buf, src, static_cast<size_t>(cnt) * sizeof(uint32_t));
        }
        return cnt > 0 ? cnt : 0;
    }
    if (stype == 0x10000000000ull) { // Colony / PlanetSys
        const uint8_t* ps = ResolvePlanetSysFromScope(scope);
        if (!ps) return 0;
        const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
        if (cnt > 0 && out_buf) {
            const uint32_t* src = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
            std::memcpy(out_buf, src, static_cast<size_t>(cnt) * sizeof(uint32_t));
        }
        return cnt > 0 ? cnt : 0;
    }
    if (stype == 0x4000ull && g_fn_scope_get_4000) {
        const uint8_t* obj = g_fn_scope_get_4000(scope);
        const int32_t  cnt = *reinterpret_cast<const int32_t*>(obj + 0xCCu);
        if (cnt > 0 && out_buf) {
            const uint32_t* src = *reinterpret_cast<const uint32_t* const*>(obj + 0xC0u);
            std::memcpy(out_buf, src, static_cast<size_t>(cnt) * sizeof(uint32_t));
        }
        return cnt > 0 ? cnt : 0;
    }
    if (stype == 0x100000ull && g_fn_scope_get_100000) {
        const uint8_t* obj  = g_fn_scope_get_100000(scope);
        const uint32_t* pids = *reinterpret_cast<const uint32_t* const*>(obj + 0x158u);
        const int32_t   pcnt = *reinterpret_cast<const int32_t*>(obj + 0x164u);
        return CollectFromPlanetList(pids, pcnt, out_buf);
    }
    return g_orig_collect_pop_groups(scope, out_buf);
}

int32_t __fastcall DetourCountPopGroupGetCount(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_count_pop_group(self, scope);
    }

    const uint8_t*  limit_trig = self + 0x80u;
    const uintptr_t limit_vtbl = *reinterpret_cast<const uintptr_t*>(limit_trig);
    const uintptr_t limit_v3   = *reinterpret_cast<const uintptr_t*>(limit_vtbl + 0x18u);
    if (limit_v3 != g_addr_and_trig_eval) {
        return g_orig_count_pop_group(self, scope);
    }

    const int32_t  limit_cnt = *reinterpret_cast<const int32_t*>(limit_trig + 0x8Cu);
    const uint64_t stype     = *reinterpret_cast<const uint64_t*>(scope + 0x08u);

    // Case A: Empty CAndTrigger limit -> ZERO TLS scratch, ZERO CEventScope!
    if (limit_cnt <= 0) {
        if (stype == 0x04ull) {
            const uint8_t*  country = ResolveCountryFromScope(scope);
            const uint32_t* pids    = *reinterpret_cast<const uint32_t* const*>(country + 0x2B40u + g_country_hi_delta);
            const int32_t   pcnt    = *reinterpret_cast<const int32_t*>(country + 0x2B4Cu + g_country_hi_delta);
            return SumPopGroupSizesFromPlanetList(pids, pcnt);
        }
        if (stype == 0x02ull) {
            const uint32_t id   = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
            const uint8_t* slot = ResolvePoolObj(g_pool0_slot, g_null0_slot, id, 0x18u);
            if (!slot) return 0;
            const uint32_t ps_id = *reinterpret_cast<const uint32_t*>(slot + 0x20u + 0xC0u);
            const uint8_t* ps    = ResolvePoolObj(g_planet_sys_pool_slot, g_null_planet_sys_slot, ps_id, 0x10u);
            if (!ps) return 0;
            const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
            return (cnt > 0) ? SumPopGroupSizes(*reinterpret_cast<const uint32_t* const*>(ps + 0x20u), cnt) : 0;
        }
        if (stype == 0x10000000000ull) {
            const uint8_t* ps = ResolvePlanetSysFromScope(scope);
            if (!ps) return 0;
            const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
            return (cnt > 0) ? SumPopGroupSizes(*reinterpret_cast<const uint32_t* const*>(ps + 0x20u), cnt) : 0;
        }
        if (stype == 0x4000ull && g_fn_scope_get_4000) {
            const uint8_t* obj = g_fn_scope_get_4000(scope);
            const int32_t  cnt = *reinterpret_cast<const int32_t*>(obj + 0xCCu);
            return (cnt > 0) ? SumPopGroupSizes(*reinterpret_cast<const uint32_t* const*>(obj + 0xC0u), cnt) : 0;
        }
        if (stype == 0x100000ull && g_fn_scope_get_100000) {
            const uint8_t*  obj  = g_fn_scope_get_100000(scope);
            const uint32_t* pids = *reinterpret_cast<const uint32_t* const*>(obj + 0x158u);
            const int32_t   pcnt = *reinterpret_cast<const int32_t*>(obj + 0x164u);
            return SumPopGroupSizesFromPlanetList(pids, pcnt);
        }
        // Rare scope types with empty limit: gather via orig then sum sizes
        thread_local std::vector<uint32_t> tls_rare_ids;
        const int32_t n = g_orig_collect_pop_groups(scope, nullptr);
        if (n <= 0) return 0;
        tls_rare_ids.resize(static_cast<size_t>(n));
        const int32_t filled = g_orig_collect_pop_groups(scope, tls_rare_ids.data());
        return SumPopGroupSizes(tls_rare_ids.data(), filled);
    }

    // Case B: Non-empty CAndTrigger on clean Country/Planet/PlanetSys scope ->
    // Single-pass evaluation with LightEventScope + FastEvalAndDirect (ZERO vector, ZERO double scan!)
    if (!ScopeHasNoExtraState(scope) ||
        (stype != 0x04ull && stype != 0x02ull && stype != 0x10000000000ull)) {
        return g_orig_count_pop_group(self, scope);
    }

    const uint32_t* single_pg_ids = nullptr;
    int32_t         single_pg_cnt = 0;
    const uint32_t* country_pids  = nullptr;
    int32_t         country_pcnt  = 0;

    if (stype == 0x04ull) {
        const uint8_t* country = ResolveCountryFromScope(scope);
        country_pids = *reinterpret_cast<const uint32_t* const*>(country + 0x2B40u + g_country_hi_delta);
        country_pcnt = *reinterpret_cast<const int32_t*>(country + 0x2B4Cu + g_country_hi_delta);
        if (!country_pids || country_pcnt <= 0) return 0;
    } else if (stype == 0x02ull) {
        const uint32_t id   = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
        const uint8_t* slot = ResolvePoolObj(g_pool0_slot, g_null0_slot, id, 0x18u);
        if (!slot) return 0;
        const uint32_t ps_id = *reinterpret_cast<const uint32_t*>(slot + 0x20u + 0xC0u);
        const uint8_t* ps    = ResolvePoolObj(g_planet_sys_pool_slot, g_null_planet_sys_slot, ps_id, 0x10u);
        if (!ps) return 0;
        single_pg_cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
        if (single_pg_cnt <= 0) return 0;
        single_pg_ids = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
        if (!single_pg_ids) return 0;
    } else { // 0x10000000000ull (PlanetSys)
        const uint8_t* ps = ResolvePlanetSysFromScope(scope);
        if (!ps) return 0;
        single_pg_cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
        if (single_pg_cnt <= 0) return 0;
        single_pg_ids = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
        if (!single_pg_ids) return 0;
    }

    LightEventScope local_scope;
    InitLightScopeBase(local_scope, 0x20ull, 0u);
    uint8_t* const local_sc_p = local_scope.ptr();
    *reinterpret_cast<const void**>(local_sc_p + 0x30u) = *reinterpret_cast<const void* const*>(scope + 0x30u);
    *reinterpret_cast<const void**>(local_sc_p + 0x38u) = *reinterpret_cast<const void* const*>(scope + 0x38u);
    *reinterpret_cast<const void**>(local_sc_p + 0x40u) = scope;

    const uint8_t* pg_pool = g_popgroup_pool_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_popgroup_pool_slot)
        : nullptr;
    const uint8_t* pg_null = g_null_popgroup_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_null_popgroup_slot)
        : nullptr;
    const uint32_t pg_cap     = pg_pool ? *reinterpret_cast<const uint32_t*>(pg_pool + 0x20u) : 0u;
    const uint8_t* pg_entries = pg_pool ? *reinterpret_cast<const uint8_t* const*>(pg_pool + 0x18u) : nullptr;

    int32_t  total     = 0;
    uint8_t* limit_mut = const_cast<uint8_t*>(limit_trig);

    auto eval_pg_array = [&](const uint32_t* pg_ids, int32_t cnt) noexcept {
        for (int32_t i = 0; i < cnt; ++i) {
            if (i + 4 < cnt && pg_pool) {
                PrefetchPoolObj(pg_pool, pg_ids[i + 4]);
            }
            const uint32_t pg_id = pg_ids[i];
            *reinterpret_cast<uint64_t*>(local_sc_p + 0x08u) = 0x20ull;
            *reinterpret_cast<uint32_t*>(local_sc_p + 0x10u) = pg_id;
            *reinterpret_cast<uint64_t*>(local_sc_p + 0x14u) = 0ull;
            *reinterpret_cast<uint64_t*>(local_sc_p + 0x1Cu) = 0ull;

            if (stellaris_sim::FastEvalAndDirect(limit_mut, local_sc_p) != 0u) {
                const uint32_t resolved_id =
                    (*reinterpret_cast<const uint64_t*>(local_sc_p + 0x08u) == 0x20ull)
                    ? *reinterpret_cast<const uint32_t*>(local_sc_p + 0x10u)
                    : 0xFFFFFFFFu;
                const uint8_t* pg = pg_null;
                if (pg_entries) {
                    const uint32_t idx = resolved_id & 0x00FFFFFFu;
                    if (idx < pg_cap) {
                        const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                            pg_entries + static_cast<size_t>(idx) * 16u + 8u);
                        if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x10u) == resolved_id) {
                            pg = cand;
                        }
                    }
                }
                if (pg) {
                    total += *reinterpret_cast<const int32_t*>(pg + 0x3D0u);
                }
            }
        }
    };

    if (stype == 0x04ull) {
        const uint8_t* ps_pool = g_planet_sys_pool_slot
            ? *reinterpret_cast<const uint8_t* const*>(g_planet_sys_pool_slot)
            : nullptr;
        const uint8_t* ps_null = g_null_planet_sys_slot
            ? *reinterpret_cast<const uint8_t* const*>(g_null_planet_sys_slot)
            : nullptr;
        const uint32_t ps_cap     = ps_pool ? *reinterpret_cast<const uint32_t*>(ps_pool + 0x20u) : 0u;
        const uint8_t* ps_entries = ps_pool ? *reinterpret_cast<const uint8_t* const*>(ps_pool + 0x18u) : nullptr;

        for (int32_t p = 0; p < country_pcnt; ++p) {
            if (p + 4 < country_pcnt && ps_pool) {
                PrefetchPoolObj(ps_pool, country_pids[p + 4]);
            }
            const uint32_t pid = country_pids[p];
            const uint8_t* ps  = ps_null;
            if (ps_entries) {
                const uint32_t idx = pid & 0x00FFFFFFu;
                if (idx < ps_cap) {
                    const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                        ps_entries + static_cast<size_t>(idx) * 16u + 8u);
                    if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x10u) == pid) {
                        ps = cand;
                    }
                }
            }
            if (!ps) continue;
            const int32_t cnt = *reinterpret_cast<const int32_t*>(ps + 0x2Cu);
            if (cnt > 0) {
                const uint32_t* pg_ids = *reinterpret_cast<const uint32_t* const*>(ps + 0x20u);
                if (pg_ids) eval_pg_array(pg_ids, cnt);
            }
        }
    } else {
        eval_pg_array(single_pg_ids, single_pg_cnt);
    }

    TeardownLightScope(local_scope);
    return total;
}

// GetNumResearchableTechs (0x008FE360), AnyGalaxyPlanet (0x01A78520),
// HasModifier (0x01B06B30), Pure-Asm LTCG-Safe ResolveScopeObject (0x00DE4470)
using FnNumResearchableTechs = int32_t(__fastcall*)(const void* tech_mgr, const void* country_b,
                                                    uint8_t weight_by_tier, uint8_t area_filter);
using FnTechCanResearchPot   = uint8_t(__fastcall*)(const uint8_t* country_b, const uint8_t* tech);
using FnTechCheckPotential   = uint8_t(__fastcall*)(const uint8_t* tech, const uint8_t* country);
using FnAnyGalaxyPlanet      = uint8_t(__fastcall*)(const uint8_t* self, void* scope);
using FnHasModifierTrig      = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* scope);

FnNumResearchableTechs g_orig_num_researchable_techs = nullptr;
FnTechCanResearchPot   g_fn_tech_can_research_pot    = nullptr;
FnTechCheckPotential   g_orig_tech_check_potential   = nullptr;
FnAnyGalaxyPlanet      g_orig_any_galaxy_planet      = nullptr;
FnHasModifierTrig      g_orig_has_modifier_trig      = nullptr;
bool                   g_tech_check_pot_fast_ok      = false;
bool                   g_tech_check_pot_trigger_ok   = false;

L2SeqlockCache<TechCountKey, int32_t, 256u> g_l2_tech_count;
L2SeqlockCache<TechPotKey,   uint8_t, 256u> g_l2_tech_pot;

// 2-generation double-buffered lock-free per-country 2-bit atomic bitmap for CTechnology::CheckPotential
// (4096 countries x 8192 techs = 2 KB per active country; 0% capacity misses vs 1024-slot L2!)
constexpr uint32_t kTechPotCountries = 4096u;
constexpr uint32_t kTechPotTechs     = 8192u;
constexpr uint32_t kTechPotWords     = kTechPotTechs / 32u; // 256 x 64b = 2 KB

struct alignas(64) CountryTechPotEntry {
    std::atomic<uint64_t>       epoch_state{0ULL}; // (ep63 << 1) | 1 = clearing, (ep63 << 1) = ready
    std::atomic<const uint8_t*> country_ptr{nullptr};
    uint64_t                    pad[6]{};
    std::atomic<uint64_t>       words[kTechPotWords]{};
};
static_assert(sizeof(CountryTechPotEntry) % 64u == 0u, "CountryTechPotEntry must be 64B-aligned");
static_assert(std::is_trivially_destructible_v<CountryTechPotEntry>, "CountryTechPotEntry must be trivially destructible");

struct CountryTechPotTable {
    std::atomic<CountryTechPotEntry*> entries[2u][kTechPotCountries]{};

    ~CountryTechPotTable() noexcept {
        for (uint32_t g = 0u; g < 2u; ++g) {
            for (uint32_t i = 0u; i < kTechPotCountries; ++i) {
                CountryTechPotEntry* p = entries[g][i].exchange(nullptr, std::memory_order_acq_rel);
                if (p) _aligned_free(p);
            }
        }
    }

    __forceinline CountryTechPotEntry* GetOrAlloc(uint32_t gen_idx, uint32_t cidx) noexcept {
        CountryTechPotEntry* p = entries[gen_idx][cidx].load(std::memory_order_acquire);
        if (p) return p;
        void* mem = _aligned_malloc(sizeof(CountryTechPotEntry), 64u);
        if (!mem) return nullptr;
        std::memset(mem, 0, sizeof(CountryTechPotEntry));
        CountryTechPotEntry* fresh    = new (mem) CountryTechPotEntry();
        CountryTechPotEntry* expected = nullptr;
        if (entries[gen_idx][cidx].compare_exchange_strong(expected, fresh,
                                                           std::memory_order_acq_rel,
                                                           std::memory_order_acquire)) {
            return fresh;
        }
        _aligned_free(fresh);
        return expected;
    }

    void ResetAll() noexcept {
        for (uint32_t g = 0u; g < 2u; ++g) {
            for (uint32_t i = 0u; i < kTechPotCountries; ++i) {
                CountryTechPotEntry* p = entries[g][i].load(std::memory_order_acquire);
                if (p) {
                    p->epoch_state.store(0ULL, std::memory_order_release);
                    p->country_ptr.store(nullptr, std::memory_order_release);
                }
            }
        }
    }
};
CountryTechPotTable g_country_tech_pot_tbl;

thread_local uint32_t t_tech_pot_main_ro_depth = 0u;
thread_local uint64_t t_tech_pot_main_ro_gen   = 1ULL;

struct TechPotMainRoGuard {
    TechPotMainRoGuard() noexcept {
        if (t_tech_pot_main_ro_depth == 0u) {
            ++t_tech_pot_main_ro_gen;
            if ((t_tech_pot_main_ro_gen & 0x3FFFFFFFFFFFFFFFULL) == 0ULL) {
                t_tech_pot_main_ro_gen = 1ULL;
            }
        }
        ++t_tech_pot_main_ro_depth;
    }
    ~TechPotMainRoGuard() noexcept {
        if (t_tech_pot_main_ro_depth > 0u) {
            --t_tech_pot_main_ro_depth;
        }
    }
};

bool VerifyTechCheckPotentialLayout(uintptr_t fn_va) noexcept {
    uint8_t buf[0x1E0u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;
    // Verify 0x00858752 offsets: +0x71, +0x18, +0xA60 bit 2, +0x344, +0x2B8->v[+8].
    bool has_71 = false, has_18 = false, has_a60 = false, has_344 = false;
    bool has_2b8_call = false;
    for (size_t i = 0u; i + 17u <= sizeof(buf); ++i) {
        if (!has_71 && i < 0x70u && buf[i] == 0x38u && buf[i + 1u] == 0x59u && buf[i + 2u] == 0x71u) {
            has_71 = true;
        }
        if (!has_18 && i < 0x70u && buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x72u && buf[i + 3u] == 0x18u) {
            has_18 = true;
        }
        if (!has_a60 && i < 0x70u && buf[i] == 0x8Bu && buf[i + 1u] == 0x87u && buf[i + 2u] == 0x60u &&
            buf[i + 3u] == 0x0Au && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0xC1u && buf[i + 7u] == 0xE8u && buf[i + 8u] == 0x02u &&
            buf[i + 9u] == 0xA8u && buf[i + 10u] == 0x01u) {
            has_a60 = true;
        }
        if (!has_344 && i < 0x70u && buf[i] == 0x39u && buf[i + 1u] == 0x9Fu && buf[i + 2u] == 0x44u &&
            buf[i + 3u] == 0x03u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u) {
            has_344 = true;
        }
        if (!has_2b8_call &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Fu &&
            buf[i + 3u] == 0xB8u && buf[i + 4u] == 0x02u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 14u] == 0xFFu && buf[i + 15u] == 0x50u && buf[i + 16u] == 0x08u) {
            has_2b8_call = true;
        }
    }
    g_tech_check_pot_trigger_ok = has_71 && has_18 && has_a60 && has_344 && has_2b8_call;
    return has_71 && has_18 && has_a60 && has_344;
}

__forceinline uint8_t EvalTechCheckPotentialFast(const uint8_t* tech, const uint8_t* country) noexcept {
    if (!g_tech_check_pot_trigger_ok || !g_addr_scope_vtbl_a || !g_addr_scope_vtbl_b) {
        return g_orig_tech_check_potential(tech, country);
    }
    LightEventScope sc;
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + 0x20u);
    InitLightScopeBase(sc, 4ULL, cid);
    uint8_t* const trig = const_cast<uint8_t*>(tech + 0x2B8u);
    const uint8_t res   = stellaris_sim::FastEvalChildDirect(trig, sc.ptr());
    TeardownLightScope(sc);
    return res;
}

uint8_t __fastcall DetourTechCheckPotential(const uint8_t* tech, const uint8_t* country) noexcept {
    if (!tech || !country) {
        return g_orig_tech_check_potential(tech, country);
    }

    if (g_tech_check_pot_fast_ok) {
        if (tech[0x71u] != 0u) return 0u;
        if (!CallVtableBoolFast(country + 0x18u, 0x08u)) return 0u;
        if (((*reinterpret_cast<const uint32_t*>(tech + 0xA60u) >> 2u) & 1u) != 0u) return 0u;
        if (*reinterpret_cast<const int32_t*>(tech + 0x344u) == 0) return 1u;
    }

    if (!stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_tech_check_potential(tech, country);
    }

    if (stellaris_deep::IsInReadOnlyParForContext()) {
        const uint64_t ep = GetTechStableEpoch();
        const uint32_t cidx = *reinterpret_cast<const uint32_t*>(country + 0x20u) & 0x00FFFFFFu;
        const int32_t  tid  = *reinterpret_cast<const int32_t*>(tech + 0x08u);

        // Primary lock-free per-country 2-bit atomic bitmap (0% capacity misses!)
        if (cidx < kTechPotCountries && static_cast<uint32_t>(tid) < kTechPotTechs) {
            uint64_t ep63 = ep & 0x7FFFFFFFFFFFFFFFULL;
            if (ep63 == 0ULL) ep63 = 1ULL;
            const uint64_t ep_ready = ep63 << 1u;
            const uint64_t ep_clear = ep_ready | 1ULL;

            CountryTechPotEntry* const ent =
                g_country_tech_pot_tbl.GetOrAlloc(static_cast<uint32_t>(ep63 & 1u), cidx);
            if (ent) {
                uint64_t st = ent->epoch_state.load(std::memory_order_acquire);
                if (st != ep_ready) {
                    if ((st & 1ULL) != 0ULL) {
                        for (uint32_t spin = 0u; spin < 64u; ++spin) {
                            _mm_pause();
                            st = ent->epoch_state.load(std::memory_order_acquire);
                            if ((st & 1ULL) == 0ULL) break;
                        }
                    }
                    if (st != ep_ready && (st & 1ULL) == 0ULL) {
                        if (ent->epoch_state.compare_exchange_strong(st, ep_clear,
                                                                     std::memory_order_acq_rel,
                                                                     std::memory_order_acquire)) {
                            for (uint32_t w = 0u; w < kTechPotWords; ++w) {
                                ent->words[w].store(0ULL, std::memory_order_relaxed);
                            }
                            ent->country_ptr.store(country, std::memory_order_relaxed);
                            ent->epoch_state.store(ep_ready, std::memory_order_release);
                            st = ep_ready;
                        } else if ((st & 1ULL) != 0ULL) {
                            for (uint32_t spin = 0u; spin < 64u; ++spin) {
                                _mm_pause();
                                st = ent->epoch_state.load(std::memory_order_acquire);
                                if ((st & 1ULL) == 0ULL) break;
                            }
                        }
                    }
                }
                if (st == ep_ready && ent->country_ptr.load(std::memory_order_acquire) == country) {
                    const uint32_t word_idx = static_cast<uint32_t>(tid) >> 5u;
                    const uint32_t bit_sh   = (static_cast<uint32_t>(tid) & 31u) << 1u;
                    const uint64_t state    = (ent->words[word_idx].load(std::memory_order_relaxed) >> bit_sh) & 3ULL;
                    if (state != 0ULL) {
                        return (state == 2ULL) ? 1u : 0u;
                    }
                    const uint8_t  res = EvalTechCheckPotentialFast(tech, country);
                    const uint64_t enc = (res != 0u) ? 2ULL : 1ULL;
                    if (ent->epoch_state.load(std::memory_order_acquire) == ep_ready) {
                        ent->words[word_idx].fetch_or(enc << bit_sh, std::memory_order_relaxed);
                    }
                    return res;
                }
            }
        }

        // Overflow ID fallback: TLS L1 + L2 seqlock
        const uint64_t raw_ep = ep & 0x3FFFFFFFFFFFFFFFULL;
        const uint64_t ep_ovf = raw_ep ? raw_ep : 1ULL;
        const TechPotKey key{tech, country};
        const uint64_t h = SplitMix64(reinterpret_cast<uintptr_t>(tech) ^
                                      (reinterpret_cast<uintptr_t>(country) * 0x9E3779B97F4A7C15ULL));
        ExtTlsState* tls = GetExtTls();
        uint8_t cached = 0u;
        if (tls && tls->tech_pot_l1.Lookup(h, ep_ovf, key, cached)) {
            BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
            return cached;
        }
        if (g_l2_tech_pot.TryLoad(h, ep_ovf, key, cached)) {
            if (tls) {
                tls->tech_pot_l1.Store(h, ep_ovf, key, cached);
                BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
            }
            return cached;
        }
        const uint8_t res = EvalTechCheckPotentialFast(tech, country);
        if (tls) tls->tech_pot_l1.Store(h, ep_ovf, key, res);
        g_l2_tech_pot.TryStore(h, ep_ovf, key, res);
        return res;
    }

    // Main-thread caching is valid only inside scoped RO windows (tech_pot_main_ro or Opinion RO).
    uint64_t main_ep = 0ULL;
    if (t_tech_pot_main_ro_depth > 0u) {
        main_ep = 0x4000000000000000ULL | (t_tech_pot_main_ro_gen & 0x3FFFFFFFFFFFFFFFULL);
    } else if (stellaris_deep::IsInOpinionReadOnlyContext()) {
        main_ep = 0x8000000000000000ULL | static_cast<uint64_t>(stellaris_deep::GetOpinionEpoch());
    }

    if (main_ep != 0ULL) {
        const TechPotKey key{tech, country};
        const uint64_t h = SplitMix64(reinterpret_cast<uintptr_t>(tech) ^
                                      (reinterpret_cast<uintptr_t>(country) * 0x9E3779B97F4A7C15ULL));
        ExtTlsState* tls = GetExtTls();
        uint8_t cached = 0u;
        if (tls && tls->tech_pot_l1.Lookup(h, main_ep, key, cached)) {
            BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
            return cached;
        }
        const uint8_t res = EvalTechCheckPotentialFast(tech, country);
        if (tls) tls->tech_pot_l1.Store(h, main_ep, key, res);
        return res;
    }

    TechPotMainRoGuard ro_guard;
    return EvalTechCheckPotentialFast(tech, country);
}

constexpr uint32_t kTechBitsetMaxCountries = 4096u;
constexpr uint32_t kTechBitsetMaxTechs     = 8192u;
constexpr uint32_t kTechBitsetWords        = kTechBitsetMaxTechs / 64u; // 128 x 64 = 8192 bits (1 KB)
constexpr uint32_t kTechBitsetFastTiers    = 16u;
constexpr uint32_t kTechBitsetMaxExtra     = 64u;

// Immutable per-tech_id pointer & tier tables populated lazily during tech_status_a bitset build
std::atomic<const uint8_t*> g_tech_ptr_by_id[kTechBitsetMaxTechs]{};
std::atomic<int32_t>        g_tech_tier_by_id[kTechBitsetMaxTechs]{};
std::atomic<uint64_t>       g_global_tier_bits[kTechBitsetFastTiers][kTechBitsetWords]{};
std::atomic<uint8_t>        g_has_tier_gt16{0u};

// 2-gen lock-free tri-state bitset: odd epoch_state = zeroing; writer publishes pass[w](release)
// BEFORE known[w](release), reader loads known[w](acquire) BEFORE pass[w](acquire).
struct alignas(64) CountryBTechEntry {
    std::atomic<uint64_t>       epoch_state{0ULL};
    std::atomic<const uint8_t*> country_ptr{nullptr};
    std::atomic<uint64_t>       known[kTechBitsetWords]{};
    std::atomic<uint64_t>       pass[kTechBitsetWords]{};
};
static_assert(std::is_trivially_destructible_v<CountryBTechEntry>, "CountryBTechEntry must be trivially destructible");

struct CountryBTechTable {
    std::atomic<CountryBTechEntry*> entries[2u][kTechBitsetMaxCountries]{};

    ~CountryBTechTable() noexcept {
        for (uint32_t g = 0u; g < 2u; ++g) {
            for (uint32_t i = 0u; i < kTechBitsetMaxCountries; ++i) {
                CountryBTechEntry* p = entries[g][i].exchange(nullptr, std::memory_order_acq_rel);
                if (p) {
                    _aligned_free(p);
                }
            }
        }
    }

    __forceinline CountryBTechEntry* GetOrAlloc(uint32_t gen_idx, uint32_t cidx) noexcept {
        CountryBTechEntry* p = entries[gen_idx][cidx].load(std::memory_order_acquire);
        if (p) return p;
        void* mem = _aligned_malloc(sizeof(CountryBTechEntry), 64u);
        if (!mem) return nullptr;
        std::memset(mem, 0, sizeof(CountryBTechEntry));
        CountryBTechEntry* fresh = new (mem) CountryBTechEntry();
        CountryBTechEntry* expected = nullptr;
        if (entries[gen_idx][cidx].compare_exchange_strong(expected, fresh,
                                                           std::memory_order_acq_rel,
                                                           std::memory_order_acquire)) {
            return fresh;
        }
        _aligned_free(fresh);
        return expected;
    }
};

CountryBTechTable g_country_b_tech_tbl;
bool              g_country_b_tech_ready = false;

// Per-thread TLS cache for tech_status_a researched tech bitsets (128 sets x 2 ways = 256 slots)
struct TechStatusABitsetSlot {
    uint64_t       epoch            = 0ULL;
    const uint8_t* tech_status_a    = nullptr;
    const uint8_t* entries_ptr      = nullptr;
    int32_t        entry_cnt        = 0;
    uint8_t        has_overflow     = 0u;
    uint8_t        max_tier_present = 0u;
    uint8_t        extra_cnt        = 0u;
    uint8_t        pad              = 0u;
    uint64_t       word_mask[2u]{};
    uint64_t       all_bits[kTechBitsetWords]{};
    const uint8_t* extra_techs[kTechBitsetMaxExtra]{};
};

struct TechStatusABitsetSet {
    TechStatusABitsetSlot ways[2]{};
    uint8_t               victim = 0u;
};

struct TechStatusATls {
    static constexpr size_t kNumSets = 128u;
    static constexpr size_t kMask    = kNumSets - 1u;
    TechStatusABitsetSet* sets = nullptr;

    TechStatusATls() noexcept = default;
    ~TechStatusATls() noexcept {
        if (sets) {
            _aligned_free(sets);
            sets = nullptr;
        }
    }
    TechStatusATls(const TechStatusATls&) = delete;
    TechStatusATls& operator=(const TechStatusATls&) = delete;

    __forceinline TechStatusABitsetSet* EnsureSets() noexcept {
        if (!sets) [[unlikely]] {
            void* p = _aligned_malloc(sizeof(TechStatusABitsetSet) * kNumSets, 64u);
            if (p) {
                std::memset(p, 0, sizeof(TechStatusABitsetSet) * kNumSets);
                sets = static_cast<TechStatusABitsetSet*>(p);
            }
        }
        return sets;
    }
};

thread_local TechStatusATls t_tech_status_a_tls;

bool DecodeNumResearchableTechsHelper(uintptr_t fn_va) noexcept {
    uint8_t buf[0x100u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    // Verify CountResearchableTechs offsets: tech+0x4A0, tech+0x6E0, status+0x1AE4.
    bool has_4a0 = false;
    bool has_6e0 = false;
    bool has_1ae4 = false;
    uintptr_t can_res_va = 0u;

    for (size_t i = 0u; i + 11u < sizeof(buf); ++i) {
        if (!has_4a0 &&
            buf[i] == 0x48u && buf[i + 1u] == 0x83u && buf[i + 2u] == 0xBBu &&
            buf[i + 3u] == 0xA0u && buf[i + 4u] == 0x04u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0x00u) {
            has_4a0 = true;
        }
        if (!has_6e0 &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x83u &&
            buf[i + 3u] == 0xE0u && buf[i + 4u] == 0x06u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0x00u) {
            has_6e0 = true;
        }
        if (!has_1ae4 &&
            buf[i] == 0x8Bu && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0xE4u &&
            buf[i + 3u] == 0x1Au && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u) {
            has_1ae4 = true;
        }
        if (!can_res_va &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xD3u &&
            buf[i + 3u] == 0x48u && buf[i + 4u] == 0x8Bu && buf[i + 5u] == 0xCDu &&
            buf[i + 6u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 7u, 4u);
            can_res_va = fn_va + i + 11u + static_cast<intptr_t>(rel);
        }
    }

    if (!has_4a0 || !has_6e0 || !has_1ae4 || !can_res_va) return false;
    g_fn_tech_can_research_pot = reinterpret_cast<FnTechCanResearchPot>(can_res_va);
    g_country_b_tech_ready     = true;
    return true;
}

__forceinline bool IsTechOwnedByCountryB(const uint8_t* country_b, int32_t tech_id) noexcept {
    const int32_t map_len = *reinterpret_cast<const int32_t*>(country_b + 0x1AE4u);
    if (map_len == 0 || tech_id < 0 || tech_id >= map_len) return false;
    const int32_t* map_arr = *reinterpret_cast<const int32_t* const*>(country_b + 0x1AD8u);
    if (!map_arr) return false;
    const int32_t slot = map_arr[tech_id];
    if (slot < 0) return false;
    const uint8_t* entries_b = *reinterpret_cast<const uint8_t* const*>(country_b + 0x1AC0u);
    if (!entries_b) return false;
    return (*reinterpret_cast<const int32_t*>(entries_b + static_cast<size_t>(slot) * 0x28u + 8u) >= 1);
}

const TechStatusABitsetSlot* GetOrBuildTechStatusABitset(const uint8_t* tech_status_a,
                                                         uint64_t ep) noexcept {
    TechStatusABitsetSet* sets = t_tech_status_a_tls.EnsureSets();
    if (!sets) return nullptr;

    const uint8_t* entries_a = *reinterpret_cast<const uint8_t* const*>(tech_status_a + 0x20u);
    const int32_t  count_a   = *reinterpret_cast<const int32_t*>(tech_status_a + 0x2Cu);

    const size_t set_idx = static_cast<size_t>(SplitMix64(reinterpret_cast<uintptr_t>(tech_status_a))) &
                           TechStatusATls::kMask;
    TechStatusABitsetSet& s = sets[set_idx];
    for (int w = 0; w < 2; ++w) {
        const TechStatusABitsetSlot& sl = s.ways[w];
        if (sl.epoch == ep && sl.tech_status_a == tech_status_a &&
            sl.entries_ptr == entries_a && sl.entry_cnt == count_a) {
            return &sl;
        }
    }

    int target = -1;
    if (s.ways[0].epoch != ep) {
        target = 0;
        s.victim = 1u;
    } else if (s.ways[1].epoch != ep) {
        target = 1;
        s.victim = 0u;
    } else {
        target = static_cast<int>(s.victim & 1u);
        s.victim = static_cast<uint8_t>(target ^ 1);
    }

    TechStatusABitsetSlot& dst = s.ways[target];
    dst.epoch            = ep;
    dst.tech_status_a    = tech_status_a;
    dst.entries_ptr      = entries_a;
    dst.entry_cnt        = count_a;
    dst.has_overflow     = 0u;
    dst.max_tier_present = 0u;
    dst.extra_cnt        = 0u;
    dst.word_mask[0]     = 0ULL;
    dst.word_mask[1]     = 0ULL;
    std::memset(dst.all_bits, 0, sizeof(dst.all_bits));

    if (count_a > 0 && entries_a) {
        for (int32_t i = 0; i < count_a; ++i) {
            const uint8_t* tech = *reinterpret_cast<const uint8_t* const*>(
                entries_a + static_cast<size_t>(i) * 0x28u + 0x10u);
            if (!tech) {
                dst.has_overflow = 1u;
                break;
            }
            if (*reinterpret_cast<const uint64_t*>(tech + 0x4A0u) == 0ULL) {
                continue;
            }
            const uint8_t* tier_obj = *reinterpret_cast<const uint8_t* const*>(tech + 0x6E0u);
            if (!tier_obj) {
                dst.has_overflow = 1u;
                break;
            }
            const int32_t tier = *reinterpret_cast<const int32_t*>(tier_obj + 8u);
            if (tier <= 0) {
                continue;
            }
            const int32_t tech_id = *reinterpret_cast<const int32_t*>(tech + 8u);
            if (tech_id < 0 || static_cast<uint32_t>(tech_id) >= kTechBitsetMaxTechs) {
                if (dst.extra_cnt >= kTechBitsetMaxExtra) {
                    dst.has_overflow = 1u;
                    break;
                }
                dst.extra_techs[dst.extra_cnt++] = tech;
                continue;
            }
            const uint32_t utid = static_cast<uint32_t>(tech_id);
            const uint32_t word = utid >> 6u;
            const uint64_t bit  = 1ULL << (utid & 63u);
            if ((dst.all_bits[word] & bit) != 0ULL) {
                if (dst.extra_cnt >= kTechBitsetMaxExtra) {
                    dst.has_overflow = 1u;
                    break;
                }
                dst.extra_techs[dst.extra_cnt++] = tech;
                continue;
            }
            dst.all_bits[word] |= bit;
            dst.word_mask[word >> 6u] |= (1ULL << (word & 63u));

            if (g_tech_ptr_by_id[utid].load(std::memory_order_relaxed) != tech) {
                g_tech_ptr_by_id[utid].store(tech, std::memory_order_release);
            }
            if (g_tech_tier_by_id[utid].load(std::memory_order_relaxed) != tier) {
                g_tech_tier_by_id[utid].store(tier, std::memory_order_release);
            }
            if (static_cast<uint32_t>(tier) <= kTechBitsetFastTiers) {
                const uint32_t tidx = static_cast<uint32_t>(tier) - 1u;
                if ((g_global_tier_bits[tidx][word].load(std::memory_order_relaxed) & bit) == 0ULL) {
                    g_global_tier_bits[tidx][word].fetch_or(bit, std::memory_order_release);
                }
                if (static_cast<uint8_t>(tier) > dst.max_tier_present) {
                    dst.max_tier_present = static_cast<uint8_t>(tier);
                }
            } else {
                if (g_has_tier_gt16.load(std::memory_order_relaxed) == 0u) {
                    g_has_tier_gt16.store(1u, std::memory_order_release);
                }
            }
        }
    }
    return &dst;
}

bool TryEvalNumResearchableTechsBitset(const uint8_t* tech_status_a,
                                       const uint8_t* country_b,
                                       uint8_t weight_by_tier,
                                       uint64_t ep,
                                       int32_t& out_res) noexcept {
    if (!tech_status_a || !country_b || !g_country_b_tech_ready || !g_fn_tech_can_research_pot) {
        return false;
    }

    const int32_t count_a = *reinterpret_cast<const int32_t*>(tech_status_a + 0x2Cu);
    if (count_a <= 0) {
        out_res = 0;
        return true;
    }

    const uint32_t cidx = *reinterpret_cast<const uint32_t*>(country_b + 0x20u) & 0x00FFFFFFu;
    if (cidx >= kTechBitsetMaxCountries) {
        return false;
    }

    const TechStatusABitsetSlot* a_slot = GetOrBuildTechStatusABitset(tech_status_a, ep);
    if (!a_slot || a_slot->has_overflow != 0u) {
        return false;
    }
    const bool has_bitset_words = (a_slot->word_mask[0] | a_slot->word_mask[1]) != 0ULL;
    if (!has_bitset_words && a_slot->extra_cnt == 0u) {
        out_res = 0;
        return true;
    }

    int32_t sum = 0;

    if (has_bitset_words) {
        uint64_t ep63 = ep & 0x7FFFFFFFFFFFFFFFULL;
        if (ep63 == 0ULL) ep63 = 1ULL;
        const uint64_t ep_ready = ep63 << 1u;
        const uint64_t ep_reset = ep_ready | 1ULL;

        CountryBTechEntry* const b_entry_ptr =
            g_country_b_tech_tbl.GetOrAlloc(static_cast<uint32_t>(ep63 & 1u), cidx);
        if (!b_entry_ptr) {
            return false;
        }
        CountryBTechEntry& b_entry = *b_entry_ptr;
        uint64_t st = b_entry.epoch_state.load(std::memory_order_acquire);
        if (st != ep_ready) {
            if ((st & 1ULL) != 0ULL) {
                for (uint32_t spin = 0u; spin < 64u; ++spin) {
                    _mm_pause();
                    st = b_entry.epoch_state.load(std::memory_order_acquire);
                    if ((st & 1ULL) == 0ULL) break;
                }
            }
            if (st != ep_ready && (st & 1ULL) == 0ULL) {
                if (b_entry.epoch_state.compare_exchange_strong(st, ep_reset,
                                                                std::memory_order_acq_rel,
                                                                std::memory_order_acquire)) {
                    for (uint32_t w = 0u; w < kTechBitsetWords; ++w) {
                        b_entry.known[w].store(0ULL, std::memory_order_relaxed);
                        b_entry.pass[w].store(0ULL, std::memory_order_relaxed);
                    }
                    b_entry.country_ptr.store(country_b, std::memory_order_relaxed);
                    b_entry.epoch_state.store(ep_ready, std::memory_order_release);
                    st = ep_ready;
                } else if ((st & 1ULL) != 0ULL) {
                    for (uint32_t spin = 0u; spin < 64u; ++spin) {
                        _mm_pause();
                        st = b_entry.epoch_state.load(std::memory_order_acquire);
                        if ((st & 1ULL) == 0ULL) break;
                    }
                }
            }
            if (st != ep_ready) {
                return false;
            }
        }

        if (b_entry.country_ptr.load(std::memory_order_acquire) != country_b) {
            return false;
        }

        const bool     use_tier_gt16 = (weight_by_tier != 0u) && (g_has_tier_gt16.load(std::memory_order_acquire) != 0u);
        const uint32_t max_tier      = a_slot->max_tier_present;

        for (uint32_t half = 0u; half < 2u; ++half) {
            uint64_t wmask = a_slot->word_mask[half];
            while (wmask != 0ULL) {
                unsigned long wbit = 0u;
                _BitScanForward64(&wbit, wmask);
                wmask &= (wmask - 1ULL);

                const uint32_t w     = (half << 6u) | static_cast<uint32_t>(wbit);
                const uint64_t a_all = a_slot->all_bits[w];

                const uint64_t k_word = b_entry.known[w].load(std::memory_order_acquire);
                uint64_t missing = a_all & ~k_word;
                if (missing != 0ULL) {
                    uint64_t to_pass  = 0ULL;
                    uint64_t to_known = 0ULL;
                    while (missing != 0ULL) {
                        unsigned long bit_idx = 0u;
                        _BitScanForward64(&bit_idx, missing);
                        const uint64_t bit = 1ULL << bit_idx;
                        missing &= (missing - 1ULL);

                        const uint32_t utid = (w << 6u) | static_cast<uint32_t>(bit_idx);
                        bool ok = false;
                        if (!IsTechOwnedByCountryB(country_b, static_cast<int32_t>(utid))) {
                            const uint8_t* tech_ptr = g_tech_ptr_by_id[utid].load(std::memory_order_acquire);
                            if (!tech_ptr) return false;
                            ok = (g_fn_tech_can_research_pot(country_b, tech_ptr) != 0u);
                        }
                        if (ok) to_pass |= bit;
                        to_known |= bit;
                    }
                    if (b_entry.epoch_state.load(std::memory_order_acquire) != ep_ready) {
                        return false;
                    }
                    // STRICT ORDERING: pass MUST be published BEFORE known!
                    if (to_pass != 0ULL) {
                        b_entry.pass[w].fetch_or(to_pass, std::memory_order_release);
                    }
                    b_entry.known[w].fetch_or(to_known, std::memory_order_release);
                }

                // Load pass AFTER observing known (acquire)
                const uint64_t p_word = b_entry.pass[w].load(std::memory_order_acquire);
                const uint64_t hit = a_all & p_word;
                if (hit != 0ULL) {
                    if (weight_by_tier == 0u) {
                        sum += static_cast<int32_t>(PopCount64Swar(hit));
                    } else if (!use_tier_gt16) {
                        for (uint32_t t = 1u; t <= max_tier; ++t) {
                            const uint64_t th = hit & g_global_tier_bits[t - 1u][w].load(std::memory_order_acquire);
                            if (th != 0ULL) {
                                sum += static_cast<int32_t>(t * PopCount64Swar(th));
                            }
                        }
                    } else {
                        uint64_t rem = hit;
                        while (rem != 0ULL) {
                            unsigned long bidx = 0u;
                            _BitScanForward64(&bidx, rem);
                            rem &= (rem - 1ULL);
                            const uint32_t utid = (w << 6u) | static_cast<uint32_t>(bidx);
                            sum += g_tech_tier_by_id[utid].load(std::memory_order_acquire);
                        }
                    }
                }
            }
        }

        std::atomic_thread_fence(std::memory_order_acquire);
        if (b_entry.epoch_state.load(std::memory_order_acquire) != ep_ready ||
            GetTechStableEpoch() != ep) {
            return false;
        }
    }

    for (uint32_t e = 0u; e < a_slot->extra_cnt; ++e) {
        const uint8_t* const tech = a_slot->extra_techs[e];
        const int32_t tid = *reinterpret_cast<const int32_t*>(tech + 8u);
        if (!IsTechOwnedByCountryB(country_b, tid) &&
            g_fn_tech_can_research_pot(country_b, tech) != 0u) {
            if (weight_by_tier == 0u) {
                sum += 1;
            } else {
                const uint8_t* const tier_obj = *reinterpret_cast<const uint8_t* const*>(tech + 0x6E0u);
                sum += *reinterpret_cast<const int32_t*>(tier_obj + 8u);
            }
        }
    }

    out_res = sum;
    return true;
}

int32_t __fastcall DetourGetNumResearchableTechs(const void* tech_mgr,
                                                 const void* country_b,
                                                 uint8_t weight_by_tier,
                                                 uint8_t area_filter) noexcept {
    if (!stellaris_deep::IsInReadOnlyParForContext()) {
        TechPotMainRoGuard ro_guard;
        return g_orig_num_researchable_techs(tech_mgr, country_b, weight_by_tier, area_filter);
    }

    ExtTlsState* tls = GetExtTls();
    const uint64_t ep = GetTechStableEpoch();
    const uint16_t fl = static_cast<uint16_t>((static_cast<uint16_t>(weight_by_tier != 0u) << 8u) | area_filter);
    const TechCountKey key{tech_mgr, country_b, fl, {}};
    const uint64_t h = SplitMix64(reinterpret_cast<uintptr_t>(tech_mgr) ^
                                  (reinterpret_cast<uintptr_t>(country_b) * 0x9E3779B97F4A7C15ULL) ^
                                  static_cast<uint64_t>(fl));

    int32_t cached = 0;
    if (tls && tls->tech_count_l1.Lookup(h, ep, key, cached)) {
        BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
        return cached;
    }
    if (g_l2_tech_count.TryLoad(h, ep, key, cached)) {
        if (tls) {
            tls->tech_count_l1.Store(h, ep, key, cached);
            BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
        }
        return cached;
    }

    int32_t res = 0;
    if (area_filter == 3u &&
        TryEvalNumResearchableTechsBitset(static_cast<const uint8_t*>(tech_mgr),
                                          static_cast<const uint8_t*>(country_b),
                                          weight_by_tier,
                                          ep,
                                          res)) {
        if (tls) {
            tls->tech_count_l1.Store(h, ep, key, res);
            BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
        }
        g_l2_tech_count.TryStore(h, ep, key, res);
        return res;
    }

    res = g_orig_num_researchable_techs(tech_mgr, country_b, weight_by_tier, area_filter);
    if (tls) tls->tech_count_l1.Store(h, ep, key, res);
    g_l2_tech_count.TryStore(h, ep, key, res);
    return res;
}

// CHasModifierTrigger (0x01B06B30): 4096-slot Bloom prefilter (cnt >= 16) + 4-way unrolled scan
__forceinline bool ScanMod40Unrolled(const uint8_t* entries40, int32_t count, const void* target) noexcept {
    const uint8_t* p = entries40 + 8u;
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        if (i + 8 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(p + 320u), _MM_HINT_T0);
        }
        const void* p0 = *reinterpret_cast<const void* const*>(p);
        const void* p1 = *reinterpret_cast<const void* const*>(p + 40u);
        const void* p2 = *reinterpret_cast<const void* const*>(p + 80u);
        const void* p3 = *reinterpret_cast<const void* const*>(p + 120u);
        if (p0 == target || p1 == target || p2 == target || p3 == target) return true;
        p += 160u;
    }
    for (; i < count; ++i) {
        if (*reinterpret_cast<const void* const*>(p) == target) return true;
        p += 40u;
    }
    return false;
}

// 1024-slot cache-line-isolated lock-free seqlock table for pure galaxy-planet-local CAnyGalaxyPlanetTrigger
struct alignas(64) AnyGalPlanetSlot {
    std::atomic<uint32_t> seq{0u};
    uint8_t               val = 0u;
    uint8_t               pad[3]{};
    uint64_t              epoch = 0u;
    const void*           trig = nullptr;
};
constexpr size_t kAnyGalSlots = 1024u;
AnyGalPlanetSlot g_any_gal_cache[kAnyGalSlots]{};

// Epoch-keyed lock-free seqlock modifier->planet_ids index for mixed CAnyGalaxyPlanetTrigger
struct alignas(64) ModPlanetIdxSlot {
    std::atomic<uint32_t> seq{0u};
    uint32_t              count = 0u;
    uint8_t               overflow = 0u;
    uint8_t               pad[7]{};
    uint64_t              epoch = 0ULL;
    const void*           mod_target = nullptr;
    uint32_t              planet_ids[64u]{};
};
constexpr size_t kModPlanetIdxSlots = 64u;
ModPlanetIdxSlot g_mod_planet_idx[kModPlanetIdxSlots]{};

void DecodeAnyGalaxyPlanetHelpers(uintptr_t fn_va) noexcept {
    uint8_t buf[0x1C0u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return;

    // 1. Decode g_Galaxy slot: `48 8B 05 <disp32> 8B B8 C4 03 00 00`
    for (size_t i = 0u; i + 13u <= sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x05u &&
            buf[i + 7u] == 0x8Bu && buf[i + 8u] == 0xB8u &&
            buf[i + 9u] == 0xC4u && buf[i + 10u] == 0x03u &&
            buf[i + 11u] == 0x00u && buf[i + 12u] == 0x00u) {
            int32_t disp = 0;
            std::memcpy(&disp, buf + i + 3u, 4u);
            g_galaxy_slot = fn_va + i + 7u + static_cast<intptr_t>(disp);
            break;
        }
    }

    // 2. Fallback decode of CEventScope::operator= (`48 8D 4C 24 20 E8 <rel32>` before `49 8B 47 30`)
    if (!g_fn_event_scope_assign) {
        for (size_t i = 0x100u; i + 15u <= sizeof(buf); ++i) {
            if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x4Cu &&
                buf[i + 3u] == 0x24u && buf[i + 4u] == 0x20u && buf[i + 5u] == 0xE8u &&
                buf[i + 11u] == 0x49u && buf[i + 12u] == 0x8Bu && buf[i + 13u] == 0x47u &&
                buf[i + 14u] == 0x30u) {
                int32_t rel = 0;
                std::memcpy(&rel, buf + i + 6u, 4u);
                g_fn_event_scope_assign = reinterpret_cast<FnEventScopeAssign>(
                    fn_va + i + 10u + static_cast<intptr_t>(rel));
                break;
            }
        }
    }

    // 3. Fallback decode of CEventScope::IsValid (`48 8D 4C 24 20 E8 <rel32> 84 C0 74`)
    if (!g_fn_event_scope_isvalid) {
        for (size_t i = 0x160u; i + 13u <= sizeof(buf); ++i) {
            if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x4Cu &&
                buf[i + 3u] == 0x24u && buf[i + 4u] == 0x20u && buf[i + 5u] == 0xE8u &&
                buf[i + 10u] == 0x84u && buf[i + 11u] == 0xC0u && buf[i + 12u] == 0x74u) {
                int32_t rel = 0;
                std::memcpy(&rel, buf + i + 6u, 4u);
                g_fn_event_scope_isvalid = reinterpret_cast<FnEventScopeIsValid>(
                    fn_va + i + 10u + static_cast<intptr_t>(rel));
                break;
            }
        }
    }
}

bool GetOrBuildModPlanetIndex(const void* mod_target,
                              uint64_t ep,
                              uint32_t out_ids[64u],
                              uint32_t& out_cnt,
                              uint8_t& out_ovf) noexcept {
    if (!g_galaxy_slot || !g_pool0_slot || !g_null0_slot) return false;

    const size_t idx = static_cast<size_t>(SplitMix64(reinterpret_cast<uintptr_t>(mod_target))) &
                       (kModPlanetIdxSlots - 1u);
    ModPlanetIdxSlot& sl = g_mod_planet_idx[idx];

    const uint32_t s1 = sl.seq.load(std::memory_order_relaxed);
    if ((s1 & 1u) == 0u && s1 != 0u) {
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t cep = sl.epoch;
        const void*    cmt = sl.mod_target;
        const uint32_t cnt = sl.count;
        const uint8_t  ovf = sl.overflow;
        if (cep == ep && cmt == mod_target && cnt <= 64u) {
            if (ovf == 0u && cnt > 0u) {
                std::memcpy(out_ids, sl.planet_ids, static_cast<size_t>(cnt) * sizeof(uint32_t));
            }
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t s2 = sl.seq.load(std::memory_order_relaxed);
            if (s1 == s2) {
                out_cnt = cnt;
                out_ovf = ovf;
                return true;
            }
        } else {
            std::atomic_thread_fence(std::memory_order_acquire);
        }
    }

    const uint8_t* const galaxy = *reinterpret_cast<const uint8_t* const*>(g_galaxy_slot);
    if (!galaxy) return false;
    const int32_t         pcnt = *reinterpret_cast<const int32_t*>(galaxy + 0x3C4u);
    const uint32_t* const pids = *reinterpret_cast<const uint32_t* const*>(galaxy + 0x3B8u);

    uint32_t cnt = 0u;
    uint8_t  ovf = 0u;

    if (pcnt > 0 && pids) {
        const uint8_t* const pool0    = *reinterpret_cast<const uint8_t* const*>(g_pool0_slot);
        const uint8_t* const null0    = *reinterpret_cast<const uint8_t* const*>(g_null0_slot);
        const uint32_t       p0_cap   = pool0 ? *reinterpret_cast<const uint32_t*>(pool0 + 0x20u) : 0u;
        const uint8_t* const p0_ents  = pool0 ? *reinterpret_cast<const uint8_t* const*>(pool0 + 0x18u) : nullptr;

        if (p0_ents) {
            for (int32_t i = 0; i < pcnt; ++i) {
                if (i + 4 < pcnt) {
                    const uint32_t pidx = pids[i + 4] & 0x00FFFFFFu;
                    if (pidx < p0_cap) {
                        const uint8_t* const pf = *reinterpret_cast<const uint8_t* const*>(
                            p0_ents + static_cast<size_t>(pidx) * 16u + 8u);
                        if (pf) {
                            _mm_prefetch(reinterpret_cast<const char*>(pf + 0x280u), _MM_HINT_T0);
                        }
                    }
                }
                const uint32_t pid  = pids[i];
                const uint32_t pidx = pid & 0x00FFFFFFu;
                if (pidx >= p0_cap) continue;
                const uint8_t* const slot = *reinterpret_cast<const uint8_t* const*>(
                    p0_ents + static_cast<size_t>(pidx) * 16u + 8u);
                if (!slot || slot == null0 || *reinterpret_cast<const uint32_t*>(slot + 0x18u) != pid) {
                    continue;
                }
                const uint8_t* const obj = slot + 0x20u;
                const int32_t        mc  = *reinterpret_cast<const int32_t*>(obj + 0x274u);
                if (mc <= 0) continue;
                const uint8_t* const marr = *reinterpret_cast<const uint8_t* const*>(obj + 0x268u);
                if (marr && ScanMod40Unrolled(marr, mc, mod_target)) {
                    if (cnt < 64u) {
                        out_ids[cnt++] = pid;
                    } else {
                        ovf = 1u;
                        break;
                    }
                }
            }
        }
    }

    uint32_t s = sl.seq.load(std::memory_order_relaxed);
    if ((s & 1u) == 0u &&
        sl.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
        std::atomic_thread_fence(std::memory_order_release);
        sl.epoch      = ep;
        sl.mod_target = mod_target;
        sl.count      = cnt;
        sl.overflow   = ovf;
        if (ovf == 0u && cnt > 0u) {
            std::memcpy(sl.planet_ids, out_ids, static_cast<size_t>(cnt) * sizeof(uint32_t));
        }
        std::atomic_thread_fence(std::memory_order_release);
        sl.seq.store(s + 2u, std::memory_order_release);
    }

    out_cnt = cnt;
    out_ovf = ovf;
    return true;
}

bool IsPureHasModifierAndChildren(const uint8_t* and_trig, int depth) noexcept {
    if (!and_trig || depth > 4) return false;
    const int32_t count = *reinterpret_cast<const int32_t*>(and_trig + 0x8Cu);
    if (count < 0 || count > 64) return false;
    if (count == 0) return true;
    const uint8_t* const* children = *reinterpret_cast<const uint8_t* const* const*>(and_trig + 0x80u);
    if (!children) return false;

    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* ch = children[i];
        if (!ch) return false;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
        const uintptr_t v2 = *reinterpret_cast<const uintptr_t*>(vt + 0x10u);
        const uintptr_t v3 = *reinterpret_cast<const uintptr_t*>(vt + 0x18u);
        if (v2 != g_addr_trig_eval_prof) return false;
        if (v3 == g_addr_has_mod_trig) {
            continue;
        }
        if (v3 == g_addr_and_trig_eval) {
            if (!IsPureHasModifierAndChildren(ch, depth + 1)) return false;
            continue;
        }
        return false;
    }
    return true;
}

uint8_t __fastcall DetourAnyGalaxyPlanetEval(const uint8_t* self, void* scope) noexcept {
    if (!self || !scope ||
        !stellaris_deep::IsInReadOnlyParForContext() ||
        !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_any_galaxy_planet(self, scope);
    }

    const uint64_t ep = GetHostileCacheEpoch();

    if (IsPureHasModifierAndChildren(self, 0)) {
        const size_t idx  = static_cast<size_t>(SplitMix64(reinterpret_cast<uintptr_t>(self))) & (kAnyGalSlots - 1u);
        AnyGalPlanetSlot& slot = g_any_gal_cache[idx];

        const uint32_t s1 = slot.seq.load(std::memory_order_relaxed);
        if ((s1 & 1u) == 0u && s1 != 0u) {
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint64_t    cep   = slot.epoch;
            const void*       ctrig = slot.trig;
            const uint8_t     cval  = slot.val;
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t s2 = slot.seq.load(std::memory_order_relaxed);
            if (s1 == s2 && cep == ep && ctrig == self) {
                if (ExtTlsState* tls = GetExtTls()) BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
                return cval;
            }
        }

        const uint8_t res = g_orig_any_galaxy_planet(self, scope);
        uint32_t s = slot.seq.load(std::memory_order_relaxed);
        if ((s & 1u) == 0u &&
            slot.seq.compare_exchange_strong(s, s + 1u, std::memory_order_acquire, std::memory_order_relaxed)) {
            std::atomic_thread_fence(std::memory_order_release);
            slot.epoch = ep;
            slot.trig  = self;
            slot.val   = res;
            std::atomic_thread_fence(std::memory_order_release);
            slot.seq.store(s + 2u, std::memory_order_release);
        }
        return res;
    }

    // Mixed trigger: filter via epoch-keyed modifier->planet_ids index if any direct AND child is CHasModifierTrigger
    if (g_galaxy_slot && g_pool0_slot && g_null0_slot &&
        g_addr_scope_vtbl_a && g_addr_scope_vtbl_b &&
        g_fn_event_scope_isvalid && g_fn_event_scope_dtor) {
        const uintptr_t self_vt  = *reinterpret_cast<const uintptr_t*>(self);
        const uintptr_t self_vf8 = *reinterpret_cast<const uintptr_t*>(self_vt + 0xF8u);
        if (IsAndTriggerFnAddr(self_vf8)) {
            const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x8Cu);
            const uint8_t* const* const children =
                (count > 0 && count <= 64)
                    ? *reinterpret_cast<const uint8_t* const* const*>(self + 0x80u)
                    : nullptr;
            if (children) {
                for (int32_t i = 0; i < count; ++i) {
                    const uint8_t* const ch = children[i];
                    if (!ch) continue;
                    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ch);
                    if (*reinterpret_cast<const uintptr_t*>(vt + 0x10u) != g_addr_trig_eval_prof ||
                        *reinterpret_cast<const uintptr_t*>(vt + 0x18u) != g_addr_has_mod_trig) {
                        continue;
                    }
                    const void* const mod_target = *reinterpret_cast<const void* const*>(ch + 0x78u);
                    uint32_t cand_ids[64u];
                    uint32_t cand_cnt = 0u;
                    uint8_t  cand_ovf = 0u;
                    if (!GetOrBuildModPlanetIndex(mod_target, ep, cand_ids, cand_cnt, cand_ovf)) {
                        break;
                    }
                    if (cand_ovf != 0u) {
                        continue; // Try another CHasModifierTrigger child if present
                    }
                    if (cand_cnt == 0u) {
                        if (ExtTlsState* tls = GetExtTls()) BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
                        return 0u;
                    }
                    LightEventScope child_scope;
                    if (!InitChildLightScopeFromParent(child_scope, static_cast<const uint8_t*>(scope))) {
                        break;
                    }
                    uint8_t* const child_sc_p = child_scope.ptr();
                    uint8_t matched = 0u;
                    uint8_t* const self_mut = const_cast<uint8_t*>(self);
                    for (uint32_t k = 0u; k < cand_cnt; ++k) {
                        *reinterpret_cast<uint64_t*>(child_sc_p + 0x08u) = 2ULL;
                        *reinterpret_cast<uint32_t*>(child_sc_p + 0x10u) = cand_ids[k];
                        *reinterpret_cast<uint64_t*>(child_sc_p + 0x14u) = 0ULL;
                        *reinterpret_cast<uint64_t*>(child_sc_p + 0x1Cu) = 0ULL;
                        if (g_fn_event_scope_isvalid(child_sc_p) != 0u) {
                            if (stellaris_sim::FastEvalAndDirect(self_mut, child_sc_p) != 0u) {
                                matched = 1u;
                                break;
                            }
                        }
                    }
                    TeardownLightScope(child_scope);
                    if (ExtTlsState* tls = GetExtTls()) BumpStatCold4096(g_stat_r7b, tls->acc_r7b);
                    return matched;
                }
            }
        }
    }

    return g_orig_any_galaxy_planet(self, scope);
}

// CAnyOwnedShipTrigger::Evaluate (0x01A8DC80): single-pass streaming + CShip devirt.
using FnAnyOwnedShip = uint8_t(__fastcall*)(const uint8_t* self, void* scope);
FnAnyOwnedShip g_orig_any_owned_ship = nullptr;
L2SeqlockCache<AnyOwnedShipKey, uint8_t, 128u> g_l2_any_owned_ship;

__forceinline bool IsSimpleCountryScope(const uint8_t* scope) noexcept {
    if (!ScopeIsSimpleLeaf(scope)) return false;
    const uint8_t* const root = *reinterpret_cast<const uint8_t* const*>(scope + 0x30u);
    const uint8_t* const from = *reinterpret_cast<const uint8_t* const*>(scope + 0x38u);
    const uint8_t* const prev = *reinterpret_cast<const uint8_t* const*>(scope + 0x40u);
    return (root == scope || root == nullptr) &&
           (from == scope || from == nullptr) &&
           (prev == scope || prev == nullptr);
}

// Lazily verified CShip vtable tuple (vt00+0x20, vt20+0x70, vt40+0x90/+0x120/+0x318, mod_vt+0x78).
struct CShipDevirtState {
    std::atomic<uint32_t> ready{0u}; // 0=init, 1=probing, 2=verified
    std::atomic<uint32_t> tries{0u};
    uintptr_t             vt00   = 0u;
    uintptr_t             vt20   = 0u;
    uintptr_t             vt40   = 0u;
    uintptr_t             mod_vt = 0u;
};
CShipDevirtState g_cship_devirt{};

__declspec(noinline) void TryVerifyCShipVtablesSlow(const uint8_t* ship) noexcept {
    if (!ship || !g_addr_ship_is_alive || !g_addr_icf_ret_true) return;
    if (g_cship_devirt.tries.fetch_add(1u, std::memory_order_relaxed) >= 16u) return;
    uint32_t expected = 0u;
    if (!g_cship_devirt.ready.compare_exchange_strong(expected, 1u,
                                                      std::memory_order_acq_rel,
                                                      std::memory_order_acquire)) {
        return;
    }

    const uintptr_t vt00   = *reinterpret_cast<const uintptr_t*>(ship);
    const uintptr_t vt20   = *reinterpret_cast<const uintptr_t*>(ship + 0x20u);
    const uintptr_t vt40   = *reinterpret_cast<const uintptr_t*>(ship + 0x40u);
    const uintptr_t mod_vt = *reinterpret_cast<const uintptr_t*>(ship + 0xB88u);

    bool ok = false;
    if (vt00 && vt20 && vt40 && mod_vt) {
        uintptr_t fn00_20 = 0u, fn20_70 = 0u, fn40_318 = 0u, fn40_120 = 0u, fn40_90 = 0u, fnm_78 = 0u;
        if (perf_hook::SafeReadBytes(vt00 + 0x20u, &fn00_20, 8u) &&
            perf_hook::SafeReadBytes(vt20 + 0x70u, &fn20_70, 8u) &&
            perf_hook::SafeReadBytes(vt40 + g_ship_alive_vslot, &fn40_318, 8u) &&
            perf_hook::SafeReadBytes(vt40 + 0x120u, &fn40_120, 8u) &&
            perf_hook::SafeReadBytes(vt40 + 0x90u, &fn40_90, 8u) &&
            perf_hook::SafeReadBytes(mod_vt + 0x78u, &fnm_78, 8u) &&
            fn00_20 == g_addr_icf_ret_true &&
            fn20_70 == g_addr_ship_is_alive &&
            fnm_78  == g_addr_icf_ret_true) {
            static constexpr uint8_t kExp318[29] = {
                0x8Bu, 0x81u, 0xD0u, 0x04u, 0x00u, 0x00u, 0xC1u, 0xE8u, 0x03u, 0xA8u, 0x01u, 0x75u, 0x0Du,
                0x48u, 0x83u, 0xB9u, 0xC0u, 0x0Au, 0x00u, 0x00u, 0x00u, 0x7Eu, 0x03u, 0x32u, 0xC0u, 0xC3u,
                0xB0u, 0x01u, 0xC3u
            };
            static constexpr uint8_t kExp120[13] = {
                0x8Bu, 0x41u, 0xD8u, 0x89u, 0x02u, 0x48u, 0x8Bu, 0xC2u, 0xC6u, 0x42u, 0x04u, 0x01u, 0xC3u
            };
            static constexpr uint8_t kExp090[8] = {
                0x48u, 0x8Du, 0x81u, 0x48u, 0x0Bu, 0x00u, 0x00u, 0xC3u
            };
            uint8_t b318[sizeof(kExp318)]{};
            uint8_t b120[sizeof(kExp120)]{};
            uint8_t b090[sizeof(kExp090)]{};
            if (perf_hook::SafeReadBytes(fn40_318, b318, sizeof(b318)) &&
                perf_hook::SafeReadBytes(fn40_120, b120, sizeof(b120)) &&
                perf_hook::SafeReadBytes(fn40_90, b090, sizeof(b090)) &&
                std::memcmp(b318, kExp318, sizeof(kExp318)) == 0 &&
                std::memcmp(b120, kExp120, sizeof(kExp120)) == 0 &&
                std::memcmp(b090, kExp090, sizeof(kExp090)) == 0) {
                g_cship_devirt.vt00   = vt00;
                g_cship_devirt.vt20   = vt20;
                g_cship_devirt.vt40   = vt40;
                g_cship_devirt.mod_vt = mod_vt;
                ok = true;
            }
        }
    }
    g_cship_devirt.ready.store(ok ? 2u : 0u, std::memory_order_release);
}

__forceinline bool VerifyCompareTrigEvalFn(uintptr_t v3) noexcept {
    if (!v3) return false;
    if (v3 == g_addr_cmp_trig_eval.load(std::memory_order_acquire)) return true;
    uint8_t b[0x50u]{};
    if (!perf_hook::SafeReadBytes(v3, b, sizeof(b))) return false;
    // Verify 0x01AF5600 structural bytes:
    // call [rax+0xF0] (FF 90 F0 00 00 00), lea rcx,[rbx+0x80] (48 8D 8B 80 00 00 00), mov ecx,[rbx+0x78] (8B 4B 78)
    bool has_call_f0 = false;
    bool has_lea_80  = false;
    bool has_op_78   = false;
    for (size_t i = 0u; i + 7u <= sizeof(b); ++i) {
        if (!has_call_f0 &&
            b[i] == 0xFFu && b[i + 1u] == 0x90u && b[i + 2u] == 0xF0u &&
            b[i + 3u] == 0x00u && b[i + 4u] == 0x00u && b[i + 5u] == 0x00u) {
            has_call_f0 = true;
        }
        if (!has_lea_80 &&
            b[i] == 0x48u && b[i + 1u] == 0x8Du && b[i + 2u] == 0x8Bu &&
            b[i + 3u] == 0x80u && b[i + 4u] == 0x00u && b[i + 5u] == 0x00u && b[i + 6u] == 0x00u) {
            has_lea_80 = true;
        }
        if (!has_op_78 && b[i] == 0x8Bu && b[i + 1u] == 0x4Bu && b[i + 2u] == 0x78u) {
            has_op_78 = true;
        }
    }
    if (has_call_f0 && has_lea_80 && has_op_78) {
        g_addr_cmp_trig_eval.store(v3, std::memory_order_release);
        return true;
    }
    return false;
}

__forceinline bool EvalCompareOp(int32_t op, int64_t lhs, int64_t rhs) noexcept {
    switch (op) {
    case 0x001: return lhs == rhs;
    case 0x1D3: return lhs > rhs;
    case 0x1D4: return lhs < rhs;
    case 0x3CB: return lhs >= rhs;
    case 0x3CC: return lhs <= rhs;
    case 0x427: return lhs != rhs;
    default:    return false;
    }
}

uint8_t __fastcall DetourAnyOwnedShipEval(const uint8_t* self, void* scope) noexcept {
    if (!self || !scope) {
        return g_orig_any_owned_ship(self, scope);
    }

    const uint8_t* const scope_b = static_cast<const uint8_t*>(scope);
    const uint64_t stype         = *reinterpret_cast<const uint64_t*>(scope_b + 0x08u);
    if (stype != 4ULL && stype != 0x40ULL) {
        return g_orig_any_owned_ship(self, scope);
    }

    const uint8_t* const ship_pool = *reinterpret_cast<const uint8_t* const*>(g_ship_pool_slot);
    const uint8_t* const null_ship = *reinterpret_cast<const uint8_t* const*>(g_null_ship_slot);
    if (!ship_pool || !null_ship) {
        return g_orig_any_owned_ship(self, scope);
    }
    const uint32_t       sp_cap  = *reinterpret_cast<const uint32_t*>(ship_pool + 0x20u);
    const uint8_t* const sp_ents = *reinterpret_cast<const uint8_t* const*>(ship_pool + 0x18u);

    const uintptr_t self_vt  = *reinterpret_cast<const uintptr_t*>(self);
    const uintptr_t self_vf8 = *reinterpret_cast<const uintptr_t*>(self_vt + 0xF8u);
    const bool      prof_off = stellaris_sim::IsScriptProfilerOffExport();
    const bool      is_and   = IsAndTriggerFnAddr(self_vf8);
    const int32_t   ch_cnt   = is_and ? *reinterpret_cast<const int32_t*>(self + 0x8Cu) : -1;

    // Detect single constant CCheckModifierValueTrigger child for zero-CEventScope inline eval
    bool    fast_const_mod_val      = false;
    bool    fast_mod_unused_matches = false;
    int32_t fast_cmp_op             = 0;
    int32_t fast_mod_id             = -1;
    int64_t fast_rhs_val            = 0LL;
    const uint8_t* mod_def_db       = nullptr;

    if (is_and && prof_off && ch_cnt == 1 && g_addr_check_mod_val_trig && g_mod_def_db_slot &&
        g_pool0_slot && g_null0_slot) {
        const uint8_t* const* const ch_arr = *reinterpret_cast<const uint8_t* const* const*>(self + 0x80u);
        const uint8_t* const ch = ch_arr ? ch_arr[0] : nullptr;
        if (ch) {
            const uintptr_t ch_vt = *reinterpret_cast<const uintptr_t*>(ch);
            if (*reinterpret_cast<const uintptr_t*>(ch_vt + 0x10u) == g_addr_trig_eval_prof &&
                *reinterpret_cast<const uintptr_t*>(ch_vt + 0xF0u) == g_addr_check_mod_val_trig &&
                VerifyCompareTrigEvalFn(*reinterpret_cast<const uintptr_t*>(ch_vt + 0x18u)) &&
                *reinterpret_cast<const uint64_t*>(ch + 0x80u + 0x3B8u) == 0ULL) {
                mod_def_db = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot);
                if (mod_def_db) {
                    fast_const_mod_val = true;
                    fast_cmp_op        = *reinterpret_cast<const int32_t*>(ch + 0x78u);
                    fast_mod_id        = *reinterpret_cast<const int32_t*>(ch + 0x450u);
                    fast_rhs_val       = *reinterpret_cast<const int64_t*>(ch + 0x80u + 0x3C8u);

                    // g_ModDefDB bit-29 (bModUsed) fast-exit: every CModifier key insertion sets bit 29.
                    // When bit 29 is 0, lhs is guaranteed 0LL for every ship in the game!
                    if (g_mod_def_cnt_slot && fast_mod_id >= 0) {
                        const int32_t mod_cnt = *reinterpret_cast<const int32_t*>(g_mod_def_cnt_slot);
                        if (fast_mod_id < mod_cnt) {
                            const uint32_t mflags = *reinterpret_cast<const uint32_t*>(
                                mod_def_db + static_cast<int64_t>(fast_mod_id) * 0xB0LL + 0xA8LL);
                            if ((mflags & 0x20000000u) == 0u) {
                                if (!EvalCompareOp(fast_cmp_op, 0LL, fast_rhs_val)) {
                                    return 0u;
                                }
                                fast_mod_unused_matches = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // Per-(country_id, trig_ptr, epoch) TLS L1 + sharded L2 seqlock memo on simple country scopes
    bool            use_ship_cache = false;
    uint64_t        ship_cache_ep  = 0ULL;
    uint64_t        ship_cache_h   = 0ULL;
    AnyOwnedShipKey ship_cache_key{};
    ExtTlsState*    ship_cache_tls = nullptr;
    const uint8_t*  resolved_country = nullptr;

    if (stype == 4ULL) {
        resolved_country = ResolveCountryFromScope(scope_b);
        if (prof_off && resolved_country && stellaris_deep::IsInReadOnlyParForContext() &&
            IsSimpleCountryScope(scope_b)) {
            const uint32_t cid = *reinterpret_cast<const uint32_t*>(resolved_country + 0x20u);
            if (cid != 0xFFFFFFFFu) {
                const int32_t     fcnt  = *reinterpret_cast<const int32_t*>(resolved_country + 0x3144u + g_country_hi_delta);
                const void* const fents = *reinterpret_cast<const void* const*>(resolved_country + 0x3138u + g_country_hi_delta);
                ship_cache_key = AnyOwnedShipKey{self, fents, cid, fcnt};
                ship_cache_ep  = fast_const_mod_val
                    ? GetShipDailyEpoch()
                    : (GetHostileCacheEpoch() & 0x3FFFFFFFFFFFFFFFULL);
                if (ship_cache_ep == 0ULL) ship_cache_ep = 1ULL;
                ship_cache_h = SplitMix64(
                    reinterpret_cast<uintptr_t>(self) ^
                    (static_cast<uint64_t>(cid) * 0x9E3779B97F4A7C15ULL) ^
                    (static_cast<uint64_t>(static_cast<uint32_t>(fcnt)) << 32u));
                ship_cache_tls = GetExtTls();
                uint8_t cached = 0u;
                if (ship_cache_tls &&
                    ship_cache_tls->any_ship_l1.Lookup(ship_cache_h, ship_cache_ep, ship_cache_key, cached)) {
                    return cached;
                }
                if (g_l2_any_owned_ship.TryLoad(ship_cache_h, ship_cache_ep, ship_cache_key, cached)) {
                    if (ship_cache_tls) {
                        ship_cache_tls->any_ship_l1.Store(ship_cache_h, ship_cache_ep, ship_cache_key, cached);
                    }
                    return cached;
                }
                use_ship_cache = true;
            }
        }
    }

    const bool      devirt_ready = (g_cship_devirt.ready.load(std::memory_order_acquire) == 2u);
    const uintptr_t std_vt00     = devirt_ready ? g_cship_devirt.vt00   : 0u;
    const uintptr_t std_vt20     = devirt_ready ? g_cship_devirt.vt20   : 0u;
    const uintptr_t std_vt40     = devirt_ready ? g_cship_devirt.vt40   : 0u;
    const uintptr_t std_mod_vt   = devirt_ready ? g_cship_devirt.mod_vt : 0u;

    LightEventScope child_scope;
    bool            child_scope_init = false;
    bool            fallback_orig    = false;

    using FnEvalSelfVf8 = uint8_t(__fastcall*)(const uint8_t*, void*);
    using FnGetScHandle = void(__fastcall*)(const void*, uint64_t*);
    using FnGetMod      = const uint8_t*(__fastcall*)(const void*);

    auto eval_fleet_ships = [&](const uint8_t* fleet) noexcept -> int {
        // Returns: 0 = no match, 1 = matched, -1 = fallback to orig
        if (!fleet) return 0;
        const int32_t scnt = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
        if (scnt <= 0) return 0;
        const uint32_t* const sids = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320u);
        if (!sids) return 0;

        for (int32_t j = 0; j < scnt; ++j) {
            if (j + 4 < scnt && sp_ents) {
                const uint32_t pidx = sids[j + 4] & 0x00FFFFFFu;
                if (pidx < sp_cap) {
                    const uint8_t* const pf = *reinterpret_cast<const uint8_t* const*>(
                        sp_ents + static_cast<size_t>(pidx) * 16u + 8u);
                    if (pf) {
                        _mm_prefetch(reinterpret_cast<const char*>(pf), _MM_HINT_T0);
                        _mm_prefetch(reinterpret_cast<const char*>(pf + 0x510u), _MM_HINT_T0);
                        _mm_prefetch(reinterpret_cast<const char*>(pf + 0xB00u), _MM_HINT_T0);
                        if (fast_const_mod_val && !fast_mod_unused_matches) {
                            _mm_prefetch(reinterpret_cast<const char*>(pf + 0xB88u), _MM_HINT_T0);
                        }
                    }
                }
            }

            const uint32_t sid = sids[j];
            const uint8_t* ship = null_ship;
            if (sp_ents) {
                const uint32_t sidx = sid & 0x00FFFFFFu;
                if (sidx < sp_cap) {
                    const uint8_t* const cand = *reinterpret_cast<const uint8_t* const*>(
                        sp_ents + static_cast<size_t>(sidx) * 16u + 8u);
                    if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x18u) == sid) {
                        ship = cand;
                    }
                }
            }

            if (!devirt_ready && ship != null_ship) [[unlikely]] {
                TryVerifyCShipVtablesSlow(ship);
            }

            const bool is_std_ship = devirt_ready &&
                (ship != null_ship) &&
                (*reinterpret_cast<const uintptr_t*>(ship) == std_vt00) &&
                (*reinterpret_cast<const uintptr_t*>(ship + 0x20u) == std_vt20) &&
                (*reinterpret_cast<const uintptr_t*>(ship + 0x40u) == std_vt40);

            uint32_t actual_sid = 0xFFFFFFFFu;
            if (is_std_ship) {
                // Devirtualized vcall #1 (0x00DC2550 + 0x00DCA5C0) & vcall #2 (ship->vfn[+0x20] == ret true):
                if (*reinterpret_cast<const int64_t*>(ship + 0xB00u) <= 0LL ||
                    (((*reinterpret_cast<const uint32_t*>(ship + 0x510u)) >> 3u) & 1u) != 0u) {
                    continue;
                }
                actual_sid = *reinterpret_cast<const uint32_t*>(ship + 0x18u);
                if (actual_sid == 0xFFFFFFFFu) continue;
            } else {
                // Verified in 0x0199B510: call vfn[+0x70](ship + 0x20) (v[14])
                if (!CallVtableBoolFast(ship + 0x20u, 0x70u)) continue;

                // Verified in 0x00428184 (CEventScope::IsValid for type == 8):
                actual_sid = *reinterpret_cast<const uint32_t*>(ship + 0x18u);
                if (actual_sid == 0xFFFFFFFFu) continue;
                if (!CallVtableBoolFast(ship, 0x20u)) continue;
            }

            if (is_and && ch_cnt == 0) {
                return 1;
            }

            if (fast_const_mod_val) {
                const uint8_t* mod = nullptr;
                bool mod_valid     = false;
                if (is_std_ship) {
                    // Devirtualized vcalls #3 (0x001CA280), #4 (0x001CA220), and #5 (mod->vfn[+0x78]):
                    mod = ship + 0xB88u;
                    mod_valid = (*reinterpret_cast<const uintptr_t*>(mod) == std_mod_vt) ||
                                CallVtableBoolFast(mod, 0x78u);
                } else {
                    const uint8_t* const ship40 = ship + 0x40u;
                    const uintptr_t      vt40   = *reinterpret_cast<const uintptr_t*>(ship40);
                    uint64_t sc_handle = 0ULL;
                    (*reinterpret_cast<const FnGetScHandle*>(vt40 + 0x120u))(ship40, &sc_handle);
                    const int8_t   htype = static_cast<int8_t>(sc_handle >> 32u);
                    const uint32_t hid   = static_cast<uint32_t>(sc_handle);
                    const uint8_t* holder = nullptr;
                    if (htype == 1 && hid == actual_sid) {
                        holder = ship40;
                    } else if (htype == 1) {
                        const uint8_t* const s2 = ResolvePoolObj(g_ship_pool_slot, g_null_ship_slot, hid, 0x18u);
                        holder = s2 ? (s2 + 0x40u) : nullptr;
                    } else if (htype == 0) {
                        const uint8_t* const p2 = ResolvePoolObj(g_pool0_slot, g_null0_slot, hid, 0x18u);
                        holder = p2 ? (p2 + 0x20u) : nullptr;
                    }
                    if (!holder) {
                        return -1;
                    }
                    mod = (*reinterpret_cast<const FnGetMod*>(
                        *reinterpret_cast<const uintptr_t*>(holder) + 0x90u))(holder);
                    mod_valid = (mod != nullptr) && CallVtableBoolFast(mod, 0x78u);
                }

                if (mod_valid) {
                    if (fast_mod_unused_matches) {
                        return 1;
                    }
                    int64_t lhs = 0LL;
                    const int32_t mcnt = *reinterpret_cast<const int32_t*>(mod + 0x1Cu);
                    if (mcnt > 0) {
                        const int32_t* const mkeys = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
                        int32_t found_idx = -1;
                        const __m128i v_key = _mm_set1_epi32(fast_mod_id);
                        int32_t mi = 0;
                        for (; mi + 4 <= mcnt; mi += 4) {
                            const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(mkeys + mi));
                            const int mask = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(v, v_key)));
                            if (mask != 0) {
                                unsigned long bit = 0u;
                                _BitScanForward(&bit, static_cast<unsigned long>(mask));
                                found_idx = mi + static_cast<int32_t>(bit);
                                break;
                            }
                        }
                        if (found_idx < 0) {
                            for (; mi < mcnt; ++mi) {
                                if (mkeys[mi] == fast_mod_id) {
                                    found_idx = mi;
                                    break;
                                }
                            }
                        }
                        if (found_idx >= 0) {
                            const int64_t* const mvals = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
                            lhs = ClampModBit5(mod_def_db, fast_mod_id, mvals[static_cast<size_t>(found_idx) * 2u]);
                        }
                    }
                    if (EvalCompareOp(fast_cmp_op, lhs, fast_rhs_val)) {
                        return 1;
                    }
                }
                continue;
            }

            if (!child_scope_init) {
                if (!InitChildLightScopeFromParent(child_scope, scope_b)) {
                    return -1;
                }
                child_scope_init = true;
            }
            uint8_t* const child_sc_p = child_scope.ptr();
            *reinterpret_cast<uint64_t*>(child_sc_p + 0x08u) = 8ULL;
            *reinterpret_cast<uint32_t*>(child_sc_p + 0x10u) = actual_sid;
            *reinterpret_cast<uint64_t*>(child_sc_p + 0x14u) = 0ULL;
            *reinterpret_cast<uint64_t*>(child_sc_p + 0x1Cu) = 0ULL;

            const uint8_t ok = (is_and && prof_off)
                ? stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(self), child_sc_p)
                : reinterpret_cast<FnEvalSelfVf8>(self_vf8)(self, child_sc_p);
            if (ok != 0u) {
                return 1;
            }
        }
        return 0;
    };

    int res = 0;
    if (stype == 4ULL) {
        const uint8_t* const country = resolved_country ? resolved_country : ResolveCountryFromScope(scope_b);
        const int32_t        fcnt    = *reinterpret_cast<const int32_t*>(country + 0x3144u + g_country_hi_delta);
        const uint8_t* const fents   = *reinterpret_cast<const uint8_t* const*>(country + 0x3138u + g_country_hi_delta);
        if (fcnt > 0 && fents) {
            const uint8_t* const fleet_pool = *reinterpret_cast<const uint8_t* const*>(g_fleet_pool_slot);
            const uint8_t* const null_fleet = *reinterpret_cast<const uint8_t* const*>(g_null_fleet_slot);
            const uint32_t       fp_cap     = fleet_pool ? *reinterpret_cast<const uint32_t*>(fleet_pool + 0x20u) : 0u;
            const uint8_t* const fp_ents    = fleet_pool ? *reinterpret_cast<const uint8_t* const*>(fleet_pool + 0x18u) : nullptr;

            for (int32_t f = 0; f < fcnt; ++f) {
                if (f + 4 < fcnt && fp_ents) {
                    const uint32_t pfid = *reinterpret_cast<const uint32_t*>(
                        fents + static_cast<size_t>(f + 4) * 0x20u + 8u);
                    const uint32_t pfidx = pfid & 0x00FFFFFFu;
                    if (pfidx < fp_cap) {
                        const uint8_t* const pflt = *reinterpret_cast<const uint8_t* const*>(
                            fp_ents + static_cast<size_t>(pfidx) * 16u + 8u);
                        if (pflt) {
                            _mm_prefetch(reinterpret_cast<const char*>(pflt + 0x320u), _MM_HINT_T0);
                        }
                    }
                }
                const uint32_t fid = *reinterpret_cast<const uint32_t*>(
                    fents + static_cast<size_t>(f) * 0x20u + 8u);
                const uint8_t* fleet = null_fleet;
                if (fp_ents) {
                    const uint32_t fidx = fid & 0x00FFFFFFu;
                    if (fidx < fp_cap) {
                        const uint8_t* const cand = *reinterpret_cast<const uint8_t* const*>(
                            fp_ents + static_cast<size_t>(fidx) * 16u + 8u);
                        if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x30u) == fid) {
                            fleet = cand;
                        }
                    }
                }
                res = eval_fleet_ships(fleet);
                if (res != 0) {
                    if (res < 0) fallback_orig = true;
                    break;
                }
            }
        }
    } else {
        const uint8_t* const fleet = ResolveFleetFromScope(scope_b);
        res = eval_fleet_ships(fleet);
        if (res < 0) fallback_orig = true;
    }

    if (child_scope_init) {
        TeardownLightScope(child_scope);
    }
    if (fallback_orig) {
        return g_orig_any_owned_ship(self, scope);
    }
    const uint8_t final_res = (res > 0) ? 1u : 0u;
    if (use_ship_cache) {
        if (ship_cache_tls) {
            ship_cache_tls->any_ship_l1.Store(ship_cache_h, ship_cache_ep, ship_cache_key, final_res);
        }
        g_l2_any_owned_ship.TryStore(ship_cache_h, ship_cache_ep, ship_cache_key, final_res);
        if (fast_const_mod_val && g_any_ship_cache_populated.load(std::memory_order_relaxed) == 0u) {
            g_any_ship_cache_populated.store(1u, std::memory_order_release);
        }
    }
    return final_res;
}

uint8_t __fastcall DetourHasModifierTrigEval(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope) return g_orig_has_modifier_trig(self, scope);

    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    const uint8_t* arr   = nullptr;
    int32_t        count = 0;

    if (stype == 0x02ull) { // Planet (inline pool0/null0 +0x20, array +0x268/+0x274)
        const uint32_t id   = *reinterpret_cast<const uint32_t*>(scope + 0x10u);
        const uint8_t* slot = ResolvePoolObj(g_pool0_slot, g_null0_slot, id, 0x18u);
        if (!slot) return 0u;
        const uint8_t* obj = slot + 0x20u;
        count = *reinterpret_cast<const int32_t*>(obj + 0x274u);
        if (count <= 0) return 0u;
        arr = *reinterpret_cast<const uint8_t* const*>(obj + 0x268u);
    } else if (stype == 0x04ull) { // Country (+0x1EB0/+0x1EBC)
        const uint8_t* obj = ResolveCountryFromScope(scope);
        count = *reinterpret_cast<const int32_t*>(obj + 0x1EBCu);
        if (count <= 0) return 0u;
        arr = *reinterpret_cast<const uint8_t* const*>(obj + 0x1EB0u);
    } else if (stype == 0x20ull) { // PopGroup (+0x428/+0x434)
        const uint8_t* obj = ResolvePopGroupFromScope(scope);
        count = *reinterpret_cast<const int32_t*>(obj + 0x434u);
        if (count <= 0) return 0u;
        arr = *reinterpret_cast<const uint8_t* const*>(obj + 0x428u);
    } else if (stype == 0x80ull) { // GalacticObject / System (+0x738/+0x744)
        const uint8_t* obj = ResolveGalObjFromScope(scope);
        count = *reinterpret_cast<const int32_t*>(obj + 0x744u);
        if (count <= 0) return 0u;
        arr = *reinterpret_cast<const uint8_t* const*>(obj + 0x738u);
    } else {
        return g_orig_has_modifier_trig(self, scope);
    }

    if (!arr) return 0u;
    const void* target = *reinterpret_cast<const void* const*>(self + 0x78u);

    if (count >= 16 && stellaris_deep::IsInReadOnlyParForContext()) {
        if (ExtTlsState* tls = GetExtTls()) {
            const uint64_t ep  = GetCacheEpoch();
            const size_t   idx = static_cast<size_t>(SplitMix64(reinterpret_cast<uintptr_t>(arr))) & Mod40BloomCache::kMask;
            Mod40BloomCache::Slot& sl = tls->mod40_bloom.slots[idx];

            if (sl.epoch != ep || sl.arr != arr || sl.count != count) {
                sl.epoch = ep;
                sl.arr   = arr;
                sl.count = count;
                sl.bloom.Clear();
                const uint8_t* p = arr + 8u;
                for (int32_t i = 0; i < count; ++i) {
                    Mod40BloomAdd(sl.bloom, *reinterpret_cast<const void* const*>(p));
                    p += 40u;
                }
            }
            if (!Mod40BloomMayContain(sl.bloom, target)) {
                return 0u;
            }
        }
    }

    return ScanMod40Unrolled(arr, count, target) ? 1u : 0u;
}

// Pure-Asm LTCG-Safe W^X Shrink-Wrapped Near Stub for 0x00DE4470 (ResolveScopeObject)
// Touches ONLY {rax, rdx}; ZERO stack ops on hot paths; cold type==-1 calls abort_va.
static inline void EmitLoadGlobalToRax(uint8_t*& p, uintptr_t slot_va) noexcept {
    const int64_t rel = static_cast<int64_t>(slot_va) - static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 7);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x05u;
        const int32_t r32 = static_cast<int32_t>(rel);
        std::memcpy(p, &r32, 4u);
        p += 4u;
    } else {
        *p++ = 0x48u; *p++ = 0xB8u;
        std::memcpy(p, &slot_va, 8u);
        p += 8u;
        *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x00u; // mov rax, [rax]
    }
}

static inline uint8_t* EmitJccRel32Placeholder(uint8_t*& p, uint8_t cc2) noexcept {
    *p++ = 0x0Fu;
    *p++ = cc2;
    uint8_t* disp_ptr = p;
    std::memset(p, 0, 4u);
    p += 4u;
    return disp_ptr;
}

static inline void PatchRel32Here(uint8_t* disp_ptr, const uint8_t* target) noexcept {
    const int32_t rel = static_cast<int32_t>(target - (disp_ptr + 4));
    std::memcpy(disp_ptr, &rel, 4u);
}

bool InstallResolveScObjAsmStub(uintptr_t fn_va,
                                uintptr_t pool0_slot,
                                uintptr_t null0_slot,
                                uintptr_t ship_pool_slot,
                                uintptr_t null_ship_slot,
                                uintptr_t abort_va) noexcept {
    if (!fn_va || !pool0_slot || !null0_slot || !ship_pool_slot || !null_ship_slot || !abort_va) {
        return false;
    }

    // Verify expected 7-byte prologue: `48 83 EC 28` (sub rsp, 0x28); `48 8B C1` (mov rax, rcx)
    static constexpr uint8_t kExp[7] = {0x48u, 0x83u, 0xECu, 0x28u, 0x48u, 0x8Bu, 0xC1u};
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(fn_va, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(fn_va, 256u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xC1u;
    *p++ = 0x48u; *p++ = 0xC1u; *p++ = 0xE8u; *p++ = 0x20u;
    *p++ = 0x84u; *p++ = 0xC0u;
    uint8_t* j_not_type0 = EmitJccRel32Placeholder(p, 0x85u);

    EmitLoadGlobalToRax(p, pool0_slot);
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* j_p0_null1 = EmitJccRel32Placeholder(p, 0x84u);
    *p++ = 0x8Bu; *p++ = 0xD1u;                                     // mov edx, ecx
    *p++ = 0x81u; *p++ = 0xE2u; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0x00u; // and edx, 0xFFFFFF
    *p++ = 0x3Bu; *p++ = 0x50u; *p++ = 0x20u;                       // cmp edx, [rax+0x20]
    uint8_t* j_p0_null2 = EmitJccRel32Placeholder(p, 0x83u);        // jae
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x40u; *p++ = 0x18u;         // mov rax, [rax+0x18]
    *p++ = 0x48u; *p++ = 0x03u; *p++ = 0xD2u;                       // add rdx, rdx
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x44u; *p++ = 0xD0u; *p++ = 0x08u; // mov rax, [rax+rdx*8+8]
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* j_p0_null3 = EmitJccRel32Placeholder(p, 0x84u);
    *p++ = 0x39u; *p++ = 0x48u; *p++ = 0x18u;                       // cmp [rax+0x18], ecx
    uint8_t* j_p0_ok = EmitJccRel32Placeholder(p, 0x84u);

    const uint8_t* lbl_p0_null = p;
    PatchRel32Here(j_p0_null1, lbl_p0_null);
    PatchRel32Here(j_p0_null2, lbl_p0_null);
    PatchRel32Here(j_p0_null3, lbl_p0_null);
    EmitLoadGlobalToRax(p, null0_slot);
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* j_ret_zero1 = EmitJccRel32Placeholder(p, 0x84u);

    const uint8_t* lbl_p0_ok = p;
    PatchRel32Here(j_p0_ok, lbl_p0_ok);
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC0u; *p++ = 0x20u;         // add rax, 0x20
    *p++ = 0xC3u;

    const uint8_t* lbl_not_type0 = p;
    PatchRel32Here(j_not_type0, lbl_not_type0);
    *p++ = 0x3Cu; *p++ = 0xFFu;                                     // cmp al, 0xFF
    uint8_t* j_abort = EmitJccRel32Placeholder(p, 0x84u);

    EmitLoadGlobalToRax(p, ship_pool_slot);
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* j_sh_null1 = EmitJccRel32Placeholder(p, 0x84u);
    *p++ = 0x8Bu; *p++ = 0xD1u;
    *p++ = 0x81u; *p++ = 0xE2u; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0xFFu; *p++ = 0x00u;
    *p++ = 0x3Bu; *p++ = 0x50u; *p++ = 0x20u;
    uint8_t* j_sh_null2 = EmitJccRel32Placeholder(p, 0x83u);
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x40u; *p++ = 0x18u;
    *p++ = 0x48u; *p++ = 0x03u; *p++ = 0xD2u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x44u; *p++ = 0xD0u; *p++ = 0x08u;
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* j_sh_null3 = EmitJccRel32Placeholder(p, 0x84u);
    *p++ = 0x39u; *p++ = 0x48u; *p++ = 0x18u;
    uint8_t* j_sh_ok = EmitJccRel32Placeholder(p, 0x84u);

    const uint8_t* lbl_sh_null = p;
    PatchRel32Here(j_sh_null1, lbl_sh_null);
    PatchRel32Here(j_sh_null2, lbl_sh_null);
    PatchRel32Here(j_sh_null3, lbl_sh_null);
    EmitLoadGlobalToRax(p, null_ship_slot);
    *p++ = 0x48u; *p++ = 0x85u; *p++ = 0xC0u;
    uint8_t* j_ret_zero2 = EmitJccRel32Placeholder(p, 0x84u);

    const uint8_t* lbl_sh_ok = p;
    PatchRel32Here(j_sh_ok, lbl_sh_ok);
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC0u; *p++ = 0x40u;         // add rax, 0x40
    *p++ = 0xC3u;

    const uint8_t* lbl_ret_zero = p;
    PatchRel32Here(j_ret_zero1, lbl_ret_zero);
    PatchRel32Here(j_ret_zero2, lbl_ret_zero);
    *p++ = 0x33u; *p++ = 0xC0u;
    *p++ = 0xC3u;

    const uint8_t* lbl_abort = p;
    PatchRel32Here(j_abort, lbl_abort);
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x28u;         // sub rsp, 0x28
    *p++ = 0x48u; *p++ = 0xB8u;                                     // mov rax, abort_va
    std::memcpy(p, &abort_va, 8u);
    p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                                     // call rax
    *p++ = 0xCCu;                                                   // int3

    return perf_hook::InstallRawNear5Jump("STELLARIS_R7b_ResolveScObj", fn_va, orig, sizeof(orig), stub);
}

// CGameRules Typed Wrapper ParFor Caches (0x0062BD90, 0x0062D9D0, 0x0062E5F0)
using FnRulesHasBorders  = uint8_t(__fastcall*)(void* rules, const void* country);
using FnRulesUncappedHab = uint8_t(__fastcall*)(void* rules, uint32_t species_id, uint32_t planet_id,
                                                uint32_t country_id, void* tooltip);
using FnRulesFollowIdeo  = uint8_t(__fastcall*)(void* rules, const void* pop_group);

FnRulesHasBorders  g_orig_rules_has_borders  = nullptr;
FnRulesUncappedHab g_orig_rules_uncapped_hab = nullptr;
FnRulesFollowIdeo  g_orig_rules_follow_ideo  = nullptr;

L2SeqlockCache<RulesPtr2Key, uint8_t, 256u> g_l2_has_borders;
L2SeqlockCache<RulesHabKey,  uint8_t, 256u> g_l2_uncapped_hab;
L2SeqlockCache<RulesPtr2Key, uint8_t, 256u> g_l2_follow_ideo;

uint8_t __fastcall DetourRulesHasBorders(void* rules, const void* country) noexcept {
    if (!stellaris_deep::IsInReadOnlyParForContext() || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_rules_has_borders(rules, country);
    }

    ExtTlsState* tls = GetExtTls();
    const uint64_t ep = GetHostileCacheEpoch();
    const RulesPtr2Key key{rules, country};
    const uint64_t h = SplitMix64(reinterpret_cast<uintptr_t>(rules) ^
                                  (reinterpret_cast<uintptr_t>(country) * 0x9E3779B97F4A7C15ULL));

    uint8_t cached = 0u;
    if (tls && tls->has_borders_l1.Lookup(h, ep, key, cached)) {
        BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        return cached;
    }
    if (g_l2_has_borders.TryLoad(h, ep, key, cached)) {
        if (tls) {
            tls->has_borders_l1.Store(h, ep, key, cached);
            BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        }
        return cached;
    }

    const uint8_t res = g_orig_rules_has_borders(rules, country);
    if (tls) tls->has_borders_l1.Store(h, ep, key, res);
    g_l2_has_borders.TryStore(h, ep, key, res);
    return res;
}

uint8_t __fastcall DetourRulesUncappedHab(void* rules,
                                          uint32_t species_id,
                                          uint32_t planet_id,
                                          uint32_t country_id,
                                          void* tooltip) noexcept {
    if (tooltip != nullptr ||
        !stellaris_deep::IsInReadOnlyParForContext() ||
        !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_rules_uncapped_hab(rules, species_id, planet_id, country_id, tooltip);
    }

    ExtTlsState* tls = GetExtTls();
    const uint64_t ep = GetHostileCacheEpoch();
    const RulesHabKey key{rules, species_id, planet_id, country_id, 0u};
    const uint64_t h = SplitMix64(
        reinterpret_cast<uintptr_t>(rules) ^
        (static_cast<uint64_t>(species_id) << 32u) ^
        (static_cast<uint64_t>(planet_id) * 0x9E3779B97F4A7C15ULL) ^
        static_cast<uint64_t>(country_id));

    uint8_t cached = 0u;
    if (tls && tls->uncapped_hab_l1.Lookup(h, ep, key, cached)) {
        BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        return cached;
    }
    if (g_l2_uncapped_hab.TryLoad(h, ep, key, cached)) {
        if (tls) {
            tls->uncapped_hab_l1.Store(h, ep, key, cached);
            BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        }
        return cached;
    }

    const uint8_t res = g_orig_rules_uncapped_hab(rules, species_id, planet_id, country_id, nullptr);
    if (tls) tls->uncapped_hab_l1.Store(h, ep, key, res);
    g_l2_uncapped_hab.TryStore(h, ep, key, res);
    return res;
}

uint8_t __fastcall DetourRulesFollowIdeo(void* rules, const void* pop_group) noexcept {
    if (!stellaris_deep::IsInReadOnlyParForContext() || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_rules_follow_ideo(rules, pop_group);
    }

    ExtTlsState* tls = GetExtTls();
    const uint64_t ep = GetHostileCacheEpoch();
    const RulesPtr2Key key{rules, pop_group};
    const uint64_t h = SplitMix64(reinterpret_cast<uintptr_t>(rules) ^
                                  (reinterpret_cast<uintptr_t>(pop_group) * 0x9E3779B97F4A7C15ULL));

    uint8_t cached = 0u;
    if (tls && tls->follow_ideo_l1.Lookup(h, ep, key, cached)) {
        BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        return cached;
    }
    if (g_l2_follow_ideo.TryLoad(h, ep, key, cached)) {
        if (tls) {
            tls->follow_ideo_l1.Store(h, ep, key, cached);
            BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        }
        return cached;
    }

    const uint8_t res = g_orig_rules_follow_ideo(rules, pop_group);
    if (tls) tls->follow_ideo_l1.Store(h, ep, key, res);
    g_l2_follow_ideo.TryStore(h, ep, key, res);
    return res;
}

// CGameRule::Evaluate (0x00627F70) 5-arg ABI: cached only when tooltip==null, mode==0,
// profiler off, read-only ParFor active, and scope is simple.
using FnGameRuleEval = uint8_t(__fastcall*)(const uint8_t* rule,
                                            void* scope,
                                            void* tooltip,
                                            uint8_t mode,
                                            uint8_t arg5);

FnGameRuleEval g_orig_gamerule_eval   = nullptr;
bool           g_gamerule_eval_fast_ok = false;

L2SeqlockCache<GameRuleKey, uint8_t, 256u> g_l2_gamerule;

bool VerifyGameRuleEvalLayout(uintptr_t fn_va) noexcept {
    uint8_t buf[0x220u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;
    // Verify 0x006280EC: mov rax, [r14+8]; mov rdx, r12; lea rcx, [r14+8]; call [rax+0x10]
    static constexpr uint8_t kPat[14] = {
        0x49u, 0x8Bu, 0x46u, 0x08u,
        0x49u, 0x8Bu, 0xD4u,
        0x49u, 0x8Du, 0x4Eu, 0x08u,
        0xFFu, 0x50u, 0x10u
    };
    for (size_t i = 0x80u; i + sizeof(kPat) <= sizeof(buf); ++i) {
        if (std::memcmp(buf + i, kPat, sizeof(kPat)) == 0) {
            return true;
        }
    }
    return false;
}

__forceinline bool TryExtractSimpleGameRuleKey(const uint8_t* rule,
                                               const uint8_t* scope,
                                               GameRuleKey& out) noexcept {
    if (!ScopeIsSimpleLeaf(scope)) return false;

    const uint8_t* const prev = *reinterpret_cast<const uint8_t* const*>(scope + 0x40u);
    if (prev != scope && prev != nullptr) return false;

    const uint64_t this_type = *reinterpret_cast<const uint64_t*>(scope + 0x08u);
    const uint64_t this_id   = EncodeScopeObjKey(scope);

    const uint8_t* const from = *reinterpret_cast<const uint8_t* const*>(scope + 0x38u);
    uint64_t from_type = ~0ULL;
    uint64_t from_id   = 0ULL;
    if (from == scope) {
        from_type = this_type;
        from_id   = this_id;
    } else if (from != nullptr) {
        if (!ScopeIsSimpleLeaf(from)) return false;
        const uint8_t* const fp = *reinterpret_cast<const uint8_t* const*>(from + 0x40u);
        const uint8_t* const ff = *reinterpret_cast<const uint8_t* const*>(from + 0x38u);
        if ((fp != from && fp != nullptr) || (ff != from && ff != nullptr)) return false;
        from_type = *reinterpret_cast<const uint64_t*>(from + 0x08u);
        from_id   = EncodeScopeObjKey(from);
    }

    const uint8_t* const root = *reinterpret_cast<const uint8_t* const*>(scope + 0x30u);
    uint64_t root_type = ~0ULL;
    uint64_t root_id   = 0ULL;
    if (root == scope) {
        root_type = this_type;
        root_id   = this_id;
    } else if (root == from) {
        root_type = from_type;
        root_id   = from_id;
    } else if (root != nullptr) {
        if (!ScopeIsSimpleLeaf(root)) return false;
        const uint8_t* const rp = *reinterpret_cast<const uint8_t* const*>(root + 0x40u);
        const uint8_t* const rf = *reinterpret_cast<const uint8_t* const*>(root + 0x38u);
        if ((rp != root && rp != nullptr) || (rf != root && rf != nullptr)) return false;
        root_type = *reinterpret_cast<const uint64_t*>(root + 0x08u);
        root_id   = EncodeScopeObjKey(root);
    }

    out.rule      = rule;
    out.this_type = this_type;
    out.this_id   = this_id;
    out.from_type = from_type;
    out.from_id   = from_id;
    out.root_type = root_type;
    out.root_id   = root_id;
    return true;
}

uint8_t __fastcall DetourGameRuleEval(const uint8_t* rule,
                                      void* scope,
                                      void* tooltip,
                                      uint8_t mode,
                                      uint8_t arg5) noexcept {
    if (!rule || !scope || tooltip != nullptr || mode != 0u ||
        !stellaris_sim::IsScriptProfilerOffExport() ||
        !stellaris_deep::IsInReadOnlyParForContext()) {
        return g_orig_gamerule_eval(rule, scope, tooltip, mode, arg5);
    }

    GameRuleKey key{};
    if (!TryExtractSimpleGameRuleKey(rule, static_cast<const uint8_t*>(scope), key)) {
        return g_orig_gamerule_eval(rule, scope, tooltip, mode, arg5);
    }

    const uint64_t ep = GetCacheEpoch();
    const uint64_t h  = SplitMix64(
        reinterpret_cast<uintptr_t>(rule) ^
        (key.this_id * 0x9E3779B97F4A7C15ULL) ^
        (key.from_id * 0xBF58476D1CE4E5B9ULL) ^
        (key.root_id * 0x94D049BB133111EBULL) ^
        (key.this_type << 1u) ^ (key.from_type << 7u) ^ (key.root_type << 13u));

    ExtTlsState* const tls = GetExtTls();
    uint8_t cached = 0u;
    if (tls && tls->gamerule_l1.Lookup(h, ep, key, cached)) {
        BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        return cached;
    }
    if (g_l2_gamerule.TryLoad(h, ep, key, cached)) {
        if (tls) {
            tls->gamerule_l1.Store(h, ep, key, cached);
            BumpStatCold4096(g_stat_r8b, tls->acc_r8b);
        }
        return cached;
    }

    uint8_t res = 0u;
    if (g_gamerule_eval_fast_ok) {
        uint8_t* const trig = const_cast<uint8_t*>(rule + 8u);
        const uintptr_t vt  = *reinterpret_cast<const uintptr_t*>(trig);
        const uintptr_t v2  = *reinterpret_cast<const uintptr_t*>(vt + 0x10u);
        const uintptr_t v3  = *reinterpret_cast<const uintptr_t*>(vt + 0x18u);
        if (v2 == g_addr_trig_eval_prof && v3 == g_addr_and_trig_eval) {
            res = stellaris_sim::FastEvalAndDirect(trig, scope);
        } else {
            res = stellaris_sim::FastEvalChildDirect(trig, scope);
        }
    } else {
        res = g_orig_gamerule_eval(rule, scope, nullptr, 0u, arg5);
    }

    if (tls) tls->gamerule_l1.Store(h, ep, key, res);
    g_l2_gamerule.TryStore(h, ep, key, res);
    return res;
}

// CPrerequisites::HasPrereqs (0x00B1CAF0) & CHasValidCivicTrigger (0x01B5C140)
using FnHasPrereqs    = uint8_t(__fastcall*)(const uint8_t* prereqs, const void* tech_mgr, void* tooltip, int32_t depth);
using FnPrereqElem    = uint8_t(__fastcall*)(const uint8_t* elem, const void* tech_mgr, void* tooltip, int32_t depth);
using FnHasValidCivic = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* scope);

FnHasPrereqs    g_orig_has_prereqs    = nullptr;
FnHasValidCivic g_orig_has_valid_civic = nullptr;

L2SeqlockCache<PrereqKey, uint8_t, 256u> g_l2_prereqs;
L2SeqlockCache<CivicKey,  uint8_t, 512u> g_l2_valid_civic;

uint8_t __fastcall DetourHasPrereqs(const uint8_t* prereqs,
                                    const void* tech_mgr,
                                    void* tooltip,
                                    int32_t depth) noexcept {
    if (!prereqs || tooltip != nullptr) {
        return g_orig_has_prereqs(prereqs, tech_mgr, tooltip, depth);
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(prereqs + 0x1Cu);
    if (count <= 0) {
        return 1u;
    }

    const bool in_parfor = stellaris_deep::IsInReadOnlyParForContext();
    uint64_t ep = 0u;
    uint64_t h  = 0u;
    const PrereqKey key{prereqs, tech_mgr};
    ExtTlsState* tls = nullptr;

    if (in_parfor) {
        tls = GetExtTls();
        ep  = GetHostileCacheEpoch();
        h   = SplitMix64(reinterpret_cast<uintptr_t>(prereqs) ^
                         (reinterpret_cast<uintptr_t>(tech_mgr) * 0x9E3779B97F4A7C15ULL));
        uint8_t cached = 0u;
        if (tls && tls->prereq_l1.Lookup(h, ep, key, cached)) {
            return cached;
        }
        if (g_l2_prereqs.TryLoad(h, ep, key, cached)) {
            if (tls) tls->prereq_l1.Store(h, ep, key, cached);
            return cached;
        }
    }

    // Tight inline prereq loop skipping the 544B stack frame and CString ctor/dtor
    const uint8_t* const* arr = *reinterpret_cast<const uint8_t* const* const*>(prereqs + 0x10u);
    uint8_t res = 1u;
    const int32_t next_depth = depth + 1;
    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* elem = arr[i];
        const auto vfn = *reinterpret_cast<FnPrereqElem const*>(
            *reinterpret_cast<const uintptr_t*>(elem) + 8u);
        if (vfn(elem, tech_mgr, nullptr, next_depth) == 0u) {
            res = 0u;
            break;
        }
    }

    if (in_parfor) {
        if (tls) tls->prereq_l1.Store(h, ep, key, res);
        g_l2_prereqs.TryStore(h, ep, key, res);
    }
    return res;
}

// Live read-only civic membership pre-check (0x01B5C140 & 0x00787EC0); safe on Main & Worker threads.
__forceinline bool CountryHasCivicInline(const uint8_t* self, const uint8_t* country) noexcept {
    const uint8_t* const civic = *reinterpret_cast<const uint8_t* const*>(self + 0x78u);
    if (!civic || !CallVtableBoolFast(civic, 0x08u)) return false;
    if (!country || !CallVtableBoolFast(country + 0x18u, 0x08u)) return false;
    const uint8_t* const ctype = *reinterpret_cast<const uint8_t* const*>(country + 0x2EE8u + g_country_hi_delta);
    if (!ctype || (((*reinterpret_cast<const uint64_t*>(ctype + 0x80u) >> 39u) & 1ULL) == 0ULL)) {
        return false;
    }
    const uint8_t* const gov = *reinterpret_cast<const uint8_t* const*>(country + 0x1DB0u);
    if (!gov || !CallVtableBoolFast(gov, 0x38u)) return false;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(gov + 0x34u);
    if (cnt <= 0) return false;
    const void* const* const arr = *reinterpret_cast<const void* const* const*>(gov + 0x28u);
    if (!arr) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        if (arr[i] == civic) return true;
    }
    return false;
}

uint8_t __fastcall DetourHasValidCivicEval(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope) {
        return g_orig_has_valid_civic(self, scope);
    }

    const uint8_t* const country = ResolveCountryFromScope(scope);
    // Fast live membership check above L1/L2 seqlock rejects countries lacking the civic.
    if (!CountryHasCivicInline(self, country)) {
        return 0u;
    }

    if (!stellaris_deep::IsInReadOnlyParForContext()) {
        return g_orig_has_valid_civic(self, scope);
    }

    const uint64_t ep = GetHostileCacheEpoch();
    const uint64_t h  = SplitMix64(reinterpret_cast<uintptr_t>(country) ^
                                   (reinterpret_cast<uintptr_t>(self) * 0x9E3779B97F4A7C15ULL));

    ExtTlsState* tls = GetExtTls();
    if (tls) {
        CivicTlsL1::Slot& sl = tls->civic_l1.slots[static_cast<size_t>(h) & CivicTlsL1::kMask];
        if (sl.epoch == ep && sl.country == country && sl.trig == self) {
            return sl.val;
        }
        const CivicKey key{country, self};
        uint8_t cached = 0u;
        if (g_l2_valid_civic.TryLoad(h, ep, key, cached)) {
            sl.epoch   = ep;
            sl.country = country;
            sl.trig    = self;
            sl.val     = cached;
            return cached;
        }
        const uint8_t res = g_orig_has_valid_civic(self, scope);
        sl.epoch   = ep;
        sl.country = country;
        sl.trig    = self;
        sl.val     = res;
        g_l2_valid_civic.TryStore(h, ep, key, res);
        return res;
    }

    const CivicKey key{country, self};
    uint8_t cached = 0u;
    if (g_l2_valid_civic.TryLoad(h, ep, key, cached)) {
        return cached;
    }
    const uint8_t res = g_orig_has_valid_civic(self, scope);
    g_l2_valid_civic.TryStore(h, ep, key, res);
    return res;
}

// Baseline-SSE2 2-Wide 64-Bit Pointer Scans (0x01AFCC00 & 0x01AFD960)
using FnHasTraitTrig  = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* scope);
using FnGetTraitList  = const uint8_t*(__fastcall*)(const uint8_t* self, const uint8_t* scope);

FnHasTraitTrig g_orig_has_trait_a = nullptr;
FnHasTraitTrig g_orig_has_trait_b = nullptr;

// Baseline SSE2 2-wide unaligned 64-bit pointer scan:
// compares two 64-bit pointers per XMM load via _mm_cmpeq_epi32 + movemask_ps pairs {0x03, 0x0C}.
__forceinline int32_t FindPtr64Sse2Impl(const uint64_t* arr, int32_t count, uint64_t target) noexcept {
    if (!arr || count <= 0) return -1;
    const uint32_t lo = static_cast<uint32_t>(target);
    const uint32_t hi = static_cast<uint32_t>(target >> 32u);
    const __m128i v_tgt = _mm_set_epi32(
        static_cast<int>(hi), static_cast<int>(lo),
        static_cast<int>(hi), static_cast<int>(lo));

    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m128i v0  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i v1  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 2));
        const __m128i eq0 = _mm_cmpeq_epi32(v0, v_tgt);
        const __m128i eq1 = _mm_cmpeq_epi32(v1, v_tgt);
        const int m0 = _mm_movemask_ps(_mm_castsi128_ps(eq0));
        const int m1 = _mm_movemask_ps(_mm_castsi128_ps(eq1));
        if ((m0 & 0x03) == 0x03) return i;
        if ((m0 & 0x0C) == 0x0C) return i + 1;
        if ((m1 & 0x03) == 0x03) return i + 2;
        if ((m1 & 0x0C) == 0x0C) return i + 3;
    }
    for (; i + 2 <= count; i += 2) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i eq = _mm_cmpeq_epi32(v, v_tgt);
        const int m = _mm_movemask_ps(_mm_castsi128_ps(eq));
        if ((m & 0x03) == 0x03) return i;
        if ((m & 0x0C) == 0x0C) return i + 1;
    }
    if (i < count && arr[i] == target) return i;
    return -1;
}

uint8_t __fastcall DetourHasTraitAEval(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope) return g_orig_has_trait_a(self, scope);

    const uint64_t stype = *reinterpret_cast<const uint64_t*>(scope + 0x08u);

    if (stype == 0x04ull) { // Country (+0x1A30 / +0x1A3C)
        const uint8_t*  country = ResolveCountryFromScope(scope);
        const int32_t   cnt     = *reinterpret_cast<const int32_t*>(country + 0x1A3Cu);
        if (cnt <= 0) return 0u;
        const uint64_t* arr     = *reinterpret_cast<const uint64_t* const*>(country + 0x1A30u);
        const uint64_t  target  = *reinterpret_cast<const uint64_t*>(self + 0x78u);
        return FindPtr64Sse2Impl(arr, cnt, target) >= 0 ? 1u : 0u;
    }
    if (stype == 0x8000000ull) { // Scope object at [scope+0x24]->[+0x18] (+0x4E0 / +0x4EC)
        const uint8_t* holder = *reinterpret_cast<const uint8_t* const*>(scope + 0x24u);
        const uint8_t* obj    = holder ? *reinterpret_cast<const uint8_t* const*>(holder + 0x18u) : nullptr;
        if (!obj) return 0u;
        const int32_t   cnt    = *reinterpret_cast<const int32_t*>(obj + 0x4ECu);
        if (cnt <= 0) return 0u;
        const uint64_t* arr    = *reinterpret_cast<const uint64_t* const*>(obj + 0x4E0u);
        const uint64_t  target = *reinterpret_cast<const uint64_t*>(self + 0x78u);
        return FindPtr64Sse2Impl(arr, cnt, target) >= 0 ? 1u : 0u;
    }
    return g_orig_has_trait_a(self, scope);
}

uint8_t __fastcall DetourHasTraitBEval(const uint8_t* self, const uint8_t* scope) noexcept {
    if (!self || !scope || *(self + 0x258u) != 0u) {
        return g_orig_has_trait_b(self, scope);
    }

    const auto vfn = *reinterpret_cast<FnGetTraitList const*>(
        *reinterpret_cast<const uintptr_t*>(self) + 0xF0u);
    const uint8_t* list = vfn(self, scope);
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(list + 0x14u);
    if (cnt <= 0) return 0u;
    const uint64_t* arr    = *reinterpret_cast<const uint64_t* const*>(list + 0x08u);
    const uint64_t  target = *reinterpret_cast<const uint64_t*>(self + 0x250u);
    return FindPtr64Sse2Impl(arr, cnt, target) >= 0 ? 1u : 0u;
}

struct RhInsertOut {
    uint8_t* bucket_ptr;
    uint8_t  inserted;
    uint8_t  pad[7];
};

using FnReconstructSubpaths = void*(__fastcall*)(void* out_ret, const uint8_t* end_node, void* arg3,
                                                 uint8_t* out_path, void* arg5,
                                                 uint8_t* cache_map, uint32_t* rw_lock);
using FnOpNewSized          = void*(__fastcall*)(size_t sz);
using FnRhCacheInsert       = RhInsertOut*(__fastcall*)(uint8_t* map, RhInsertOut* out, uint32_t hash,
                                                        const uint64_t* key, const void* val16);
using FnHasHostileFleet     = const void*(__fastcall*)(const void* sys, uint32_t rel_type,
                                                       const void* country, uint8_t arg4,
                                                       uint8_t arg5, uint8_t arg6, int32_t arg7);

FnReconstructSubpaths g_orig_reconstruct_subpaths = nullptr;
FnOpNewSized          g_fn_op_new                 = nullptr;
FnRhCacheInsert       g_fn_rh_cache_insert        = nullptr;
FnHasHostileFleet     g_orig_has_hostile_fleet    = nullptr;

bool DecodeReconstructSubpathsHelpers(uintptr_t fn_va) noexcept {
    uint8_t buf[0x670u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    // 1. Decode `mov ecx, 0x20; call operator_new` (B9 20 00 00 00 E8 <rel32>)
    for (size_t i = 0u; i + 10u < sizeof(buf); ++i) {
        if (buf[i] == 0xB9u && buf[i + 1u] == 0x20u && buf[i + 2u] == 0x00u &&
            buf[i + 3u] == 0x00u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 6u, 4u);
            g_fn_op_new = reinterpret_cast<FnOpNewSized>(
                fn_va + i + 10u + static_cast<intptr_t>(rel));
            break;
        }
    }

    // 2. Decode `lea rdx, [rbp+0x70]; mov rcx, r13; call rh_insert` (48 8D 55 70 49 8B CD E8 <rel32>)
    for (size_t i = 0u; i + 12u < sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x55u && buf[i + 3u] == 0x70u &&
            buf[i + 4u] == 0x49u && buf[i + 5u] == 0x8Bu && buf[i + 6u] == 0xCDu && buf[i + 7u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 8u, 4u);
            g_fn_rh_cache_insert = reinterpret_cast<FnRhCacheInsert>(
                fn_va + i + 12u + static_cast<intptr_t>(rel));
            break;
        }
    }
    return (g_fn_op_new != nullptr) && (g_fn_rh_cache_insert != nullptr);
}

__forceinline void AcquireRwSpinRead(uint32_t* lock) noexcept {
    volatile long* lp = reinterpret_cast<volatile long*>(lock);
    for (;;) {
        const long prev = _InterlockedExchangeAdd(lp, 2L);
        if ((prev & 1L) == 0L) return;
        _InterlockedExchangeAdd(lp, -2L);
        while ((*reinterpret_cast<const volatile uint32_t*>(lock) & 1u) != 0u) {
            _mm_pause();
        }
    }
}

__forceinline void ReleaseRwSpinRead(uint32_t* lock) noexcept {
    _InterlockedExchangeAdd(reinterpret_cast<volatile long*>(lock), -2L);
}

__forceinline void AcquireRwSpinWrite(uint32_t* lock) noexcept {
    volatile long* lp = reinterpret_cast<volatile long*>(lock);
    while (_interlockedbittestandset(lp, 0L) != 0) {
        _mm_pause();
    }
    while (*reinterpret_cast<const volatile uint32_t*>(lock) > 1u) {
        _mm_pause();
    }
}

__forceinline void ReleaseRwSpinWrite(uint32_t* lock) noexcept {
    _InterlockedAnd(reinterpret_cast<volatile long*>(lock), ~1L);
}

__forceinline bool RhMapContainsKey(const uint8_t* map, uint64_t key, uint32_t hash) noexcept {
    const uint32_t mask    = *reinterpret_cast<const uint32_t*>(map + 0x14u);
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(map + 0x08u);
    const uint8_t* b       = buckets + (static_cast<size_t>(hash & mask) << 5u);
    uint8_t dist = 1u;
    while (b[4] >= dist) {
        if (*reinterpret_cast<const uint64_t*>(b + 8u) == key) {
            return b[4] != 0xFFu;
        }
        ++dist;
        b += 0x20u;
    }
    return false;
}

struct SubpathCand {
    uint64_t key;
    int64_t  cost;
    uint32_t hash;
    uint16_t hops;
    uint16_t pad;
};

void* __fastcall DetourReconstructSubpaths(void* out_ret,
                                           const uint8_t* end_node,
                                           void* arg3,
                                           uint8_t* out_path,
                                           void* arg5,
                                           uint8_t* cache_map,
                                           uint32_t* rw_lock) noexcept {
    if (!out_ret || !end_node || !out_path || !cache_map || !rw_lock) {
        return g_orig_reconstruct_subpaths(out_ret, end_node, arg3, out_path, arg5, cache_map, rw_lock);
    }

    thread_local std::vector<const uint8_t*> tls_nodes;
    thread_local std::vector<SubpathCand>    tls_cands;
    thread_local std::vector<SubpathCand>    tls_missing;

    tls_nodes.clear();
    const uint8_t* cur = end_node;
    while (cur) {
        tls_nodes.push_back(cur);

        // Append 0x20-byte node to out_path doubly-linked list (bit-exact with 0x00849F91..0x0084A000)
        const uint8_t* obj       = *reinterpret_cast<const uint8_t* const*>(cur + 0x00u);
        const uint32_t obj_id    = obj ? *reinterpret_cast<const uint32_t*>(obj + 0x08u) : 0xFFFFFFFFu;
        const uint32_t edge_info = *reinterpret_cast<const uint32_t*>(cur + 0x18u);

        uint8_t* node      = static_cast<uint8_t*>(g_fn_op_new(0x20u));
        uint8_t* prev_tail = *reinterpret_cast<uint8_t**>(out_path + 0x08u);
        *reinterpret_cast<uint32_t*>(node + 0x00u) = obj_id;
        *reinterpret_cast<uint32_t*>(node + 0x04u) = edge_info;
        *reinterpret_cast<void**>(node + 0x08u)    = nullptr;
        *reinterpret_cast<uint8_t**>(node + 0x10u) = prev_tail;
        *(node + 0x18u)                            = 0u;

        *reinterpret_cast<uint8_t**>(out_path + 0x08u) = node;
        const int32_t old_cnt = *reinterpret_cast<const int32_t*>(out_path + 0x18u);
        *reinterpret_cast<int32_t*>(out_path + 0x18u) = old_cnt + 1;
        if (old_cnt != 0) {
            *reinterpret_cast<uint8_t**>(prev_tail + 0x08u) = node;
        } else {
            *reinterpret_cast<uint8_t**>(out_path + 0x10u) = node;
        }

        cur = *reinterpret_cast<const uint8_t* const*>(cur + 0x08u);
    }

    const int32_t count = static_cast<int32_t>(tls_nodes.size());
    if (count >= 2) {
        tls_cands.clear();
        tls_missing.clear();
        const size_t est_pairs = static_cast<size_t>(count) * static_cast<size_t>(count - 1) / 2u;
        if (tls_cands.capacity() < est_pairs) tls_cands.reserve(est_pairs);

        // Compute all (key, hash, cost, hops) outside the global RW spinlock
        for (int32_t i = count - 1; i >= 1; --i) {
            const uint8_t* ni   = tls_nodes[static_cast<size_t>(i)];
            const int64_t  di   = *reinterpret_cast<const int64_t*>(ni + 0x10u);
            const uint8_t* obji = *reinterpret_cast<const uint8_t* const*>(ni);
            if (!obji) continue;
            const uint32_t idi = *reinterpret_cast<const uint32_t*>(obji + 0x08u);

            for (int32_t j = i - 1; j >= 0; --j) {
                const uint8_t* nj   = tls_nodes[static_cast<size_t>(j)];
                const uint8_t* objj = *reinterpret_cast<const uint8_t* const*>(nj);
                if (!objj) continue;
                const uint32_t idj  = *reinterpret_cast<const uint32_t*>(objj + 0x08u);
                const uint32_t lo   = (idi < idj) ? idi : idj;
                const uint32_t hi   = (idi < idj) ? idj : idi;
                const uint64_t key  = (static_cast<uint64_t>(lo) << 32u) | static_cast<uint64_t>(hi);
                const int64_t  cost = *reinterpret_cast<const int64_t*>(nj + 0x10u) - di;
                const uint16_t hops = static_cast<uint16_t>(static_cast<uint16_t>(i) - static_cast<uint16_t>(j));
                tls_cands.push_back({key, cost, Fnv1a32U64(key), hops, 0u});
            }
        }

        // Hoist global RW spinlock to 1 READ lock + 0 or 1 WRITE lock
        AcquireRwSpinRead(rw_lock);
        for (const SubpathCand& c : tls_cands) {
            if (!RhMapContainsKey(cache_map, c.key, c.hash)) {
                tls_missing.push_back(c);
            }
        }
        ReleaseRwSpinRead(rw_lock);

        if (!tls_missing.empty()) {
            AcquireRwSpinWrite(rw_lock);
            for (const SubpathCand& m : tls_missing) {
                uint8_t val16[16]{};
                *reinterpret_cast<int64_t*>(val16)      = m.cost;
                *reinterpret_cast<uint16_t*>(val16 + 8) = m.hops;
                RhInsertOut out{};
                g_fn_rh_cache_insert(cache_map, &out, m.hash, &m.key, val16);
                if (out.inserted == 0u && out.bucket_ptr) {
                    std::memcpy(out.bucket_ptr + 0x10u, val16, 16u);
                }
            }
            ReleaseRwSpinWrite(rw_lock);
        }
    }

    if (ExtTlsState* tls = GetExtTls()) BumpStatCold4096(g_stat_r14, tls->acc_r14);
    *reinterpret_cast<int64_t*>(out_ret) = *reinterpret_cast<const int64_t*>(end_node + 0x10u);
    *reinterpret_cast<uint16_t*>(static_cast<uint8_t*>(out_ret) + 8u) = static_cast<uint16_t>(count - 1);
    return out_ret;
}

using FnHostileCloakDet   = int32_t(__fastcall*)(const uint8_t* cloak_map, uint32_t sys_id);
using FnHostileIsCloaked  = uint8_t(__fastcall*)(const uint8_t* fleet, const uint8_t* country);
using FnHostileGetIntel   = int32_t(__fastcall*)(const uint8_t* country, uint32_t sys_id, uint32_t owner_id);
using FnHostileIsHostile  = uint8_t(__fastcall*)(const uint8_t* owner, const uint8_t* country);
using FnHostileIsFriendly = uint8_t(__fastcall*)(const uint8_t* owner, const uint8_t* country);

FnHostileCloakDet   g_fn_hostile_cloak_det   = nullptr;
FnHostileIsCloaked  g_fn_hostile_is_cloaked  = nullptr;
FnHostileGetIntel   g_fn_hostile_get_intel   = nullptr;
FnHostileIsHostile  g_fn_hostile_is_hostile  = nullptr;
FnHostileIsFriendly g_fn_hostile_is_friendly = nullptr;
bool                g_has_hostile_fast_ready = false;

bool DecodeHasHostileFleetHelpers(uintptr_t fn_va) noexcept {
    uint8_t buf[0x270u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    // 1. CCloakingDetectionMap::Lookup: `lea rcx, [r8+0x1768]` (49 8D 88 68 17 00 00) -> `call rel32`
    if (!g_fn_hostile_cloak_det) {
        for (size_t i = 0u; i + 20u < sizeof(buf); ++i) {
            if (buf[i] == 0x49u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x88u &&
                buf[i + 3u] == 0x68u && buf[i + 4u] == 0x17u &&
                buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
                for (size_t j = i + 7u; j < i + 20u && j + 5u <= sizeof(buf); ++j) {
                    if (buf[j] == 0xE8u) {
                        int32_t rel = 0;
                        std::memcpy(&rel, buf + j + 1u, 4u);
                        g_fn_hostile_cloak_det = reinterpret_cast<FnHostileCloakDet>(
                            fn_va + j + 5u + static_cast<intptr_t>(rel));
                        break;
                    }
                }
                break;
            }
        }
    }

    // 2. CFleet::IsCloakedFor: `mov rdx, rbp; mov rcx, rbx; call rel32` (48 8B D5 48 8B CB E8)
    for (size_t i = 0u; i + 11u <= sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xD5u &&
            buf[i + 3u] == 0x48u && buf[i + 4u] == 0x8Bu && buf[i + 5u] == 0xCBu &&
            buf[i + 6u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 7u, 4u);
            g_fn_hostile_is_cloaked = reinterpret_cast<FnHostileIsCloaked>(
                fn_va + i + 11u + static_cast<intptr_t>(rel));
            break;
        }
    }

    // 3. CCountry::GetIntelLevel: `mov r8d,[rbx+0x448]; mov edx,[r13+8]; mov rcx,rbp; call rel32`
    for (size_t i = 0u; i + 19u <= sizeof(buf); ++i) {
        if (buf[i] == 0x44u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x83u &&
            buf[i + 3u] == 0x48u && buf[i + 4u] == 0x04u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u &&
            buf[i + 7u] == 0x41u && buf[i + 8u] == 0x8Bu && buf[i + 9u] == 0x55u && buf[i + 10u] == 0x08u &&
            buf[i + 11u] == 0x48u && buf[i + 12u] == 0x8Bu && buf[i + 13u] == 0xCDu &&
            buf[i + 14u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 15u, 4u);
            g_fn_hostile_get_intel = reinterpret_cast<FnHostileGetIntel>(
                fn_va + i + 19u + static_cast<intptr_t>(rel));
            break;
        }
    }

    // 4 & 5. IsHostileAlt & IsFriendlyAlt: `mov rdx, rbp; mov rcx, rdi; call rel32` (48 8B D5 48 8B CF E8)
    for (size_t i = 0u; i + 18u <= sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xD5u &&
            buf[i + 3u] == 0x48u && buf[i + 4u] == 0x8Bu && buf[i + 5u] == 0xCFu &&
            buf[i + 6u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 7u, 4u);
            const uintptr_t tgt = fn_va + i + 11u + static_cast<intptr_t>(rel);
            // Friendly call is immediately followed by `neg al; sbb eax, eax; add eax, 2` (F6 D8 1B C0 83 C0 02)
            if (buf[i + 11u] == 0xF6u && buf[i + 12u] == 0xD8u && buf[i + 13u] == 0x1Bu &&
                buf[i + 14u] == 0xC0u && buf[i + 15u] == 0x83u && buf[i + 16u] == 0xC0u &&
                buf[i + 17u] == 0x02u) {
                g_fn_hostile_is_friendly = reinterpret_cast<FnHostileIsFriendly>(tgt);
            } else if (!g_fn_hostile_is_hostile) {
                g_fn_hostile_is_hostile = reinterpret_cast<FnHostileIsHostile>(tgt);
            }
        }
    }

    g_has_hostile_fast_ready =
        (g_fn_hostile_cloak_det != nullptr) &&
        (g_fn_hostile_is_cloaked != nullptr) &&
        (g_fn_hostile_get_intel != nullptr) &&
        (g_fn_hostile_is_hostile != nullptr) &&
        (g_fn_hostile_is_friendly != nullptr) &&
        (g_fleet_pool_slot != 0u) && (g_null_fleet_slot != 0u) &&
        (g_country_pool_slot != 0u) && (g_null_country_slot != 0u);
    return g_has_hostile_fast_ready;
}

const void* EvalHasHostileFleetFast(const uint8_t* sys,
                                    uint32_t rel_type,
                                    const uint8_t* country,
                                    uint8_t arg4,
                                    uint8_t arg5,
                                    uint8_t arg6,
                                    int32_t arg7) noexcept {
    const uint8_t* null_fl = *reinterpret_cast<const uint8_t* const*>(g_null_fleet_slot);
    const int32_t  fcnt    = *reinterpret_cast<const int32_t*>(sys + 0x1274u);
    if (fcnt == 0 || rel_type > 3u) return null_fl;
    if (fcnt < 0) return g_orig_has_hostile_fleet(sys, rel_type, country, arg4, arg5, arg6, arg7);

    const uint32_t* fids = *reinterpret_cast<const uint32_t* const*>(sys + 0x1268u);
    if (!fids) return null_fl;

    const uint8_t* fl_pool = *reinterpret_cast<const uint8_t* const*>(g_fleet_pool_slot);
    const uint32_t fl_cap  = fl_pool ? *reinterpret_cast<const uint32_t*>(fl_pool + 0x20u) : 0u;
    const uint8_t* fl_ents = fl_pool ? *reinterpret_cast<const uint8_t* const*>(fl_pool + 0x18u) : nullptr;

    const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(sys + 0x08u);
    bool     cloak_det_loaded = false;
    int32_t  cloak_det_val    = 0;
    bool     has_prev_owner   = false;
    uint32_t prev_owner_id    = 0u;
    uint32_t prev_rel_code    = 0u;

    for (int32_t i = 0; i < fcnt; ++i) {
        if (i + 4 < fcnt && fl_pool) {
            PrefetchPoolObj(fl_pool, fids[i + 4]);
        }
        const uint32_t fid = fids[i];
        const uint8_t* f   = null_fl;
        if (fl_ents) {
            const uint32_t idx = fid & 0x00FFFFFFu;
            if (idx < fl_cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    fl_ents + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x30u) == fid) {
                    f = cand;
                }
            }
        }
        if (!f) continue;

        // 1. Cheap fleet-local active/ship-count filters (exact 0x009714C2..0x009714FA)
        const int32_t nships = *reinterpret_cast<const int32_t*>(f + 0x32Cu);
        const int32_t mia    = *reinterpret_cast<const int32_t*>(f + 0x1340u);
        if (nships != 0) {
            const int32_t sub = *reinterpret_cast<const int32_t*>(f + 0x134Cu);
            if (sub > 0 && sub >= (nships - mia)) continue;
        }
        const uint32_t fflags = *reinterpret_cast<const uint32_t*>(f + 0x1268u);
        if ((fflags & 0x28u) != 0u || mia >= nships) continue;

        // 2. Cheap stance/combat filter (arg4/arg5) BEFORE relation, cloak, and intel
        if (arg4 != 0u) {
            const uint8_t st = f[0x1280u];
            bool ok_stance = (st == 0u);
            if (!ok_stance && arg5 != 0u) {
                if (((fflags >> 4u) & 1u) != 0u && ((fflags >> 10u) & 1u) != 0u) {
                    bool pass = false;
                    if (((fflags >> 1u) & 1u) != 0u) {
                        pass = (st == 0x0Au) && (((fflags >> 9u) & 1u) != 0u);
                    } else {
                        pass = (st != 4u);
                    }
                    if (pass && *reinterpret_cast<const int64_t*>(f + 0x308u) > 0LL) {
                        ok_stance = true;
                    }
                }
            }
            if (!ok_stance) continue;
        }

        // 3. Cheap owner != country & relation check BEFORE expensive GetIntelLevel & cloak checks
        const uint32_t owner_id = *reinterpret_cast<const uint32_t*>(f + 0x448u);
        uint32_t rel_code = 0u;
        if (has_prev_owner && owner_id == prev_owner_id) {
            rel_code = prev_rel_code;
        } else {
            const uint8_t* owner = ResolvePoolObj(g_country_pool_slot, g_null_country_slot, owner_id, 0x20u);
            if (owner == country) {
                rel_code = 0u;
            } else if (rel_type == 0u) {
                rel_code = 2u;
            } else if (rel_type == 3u) {
                rel_code = (g_fn_hostile_is_hostile(owner, country) != 0u) ? 3u : 2u;
            } else {
                if (g_fn_hostile_is_hostile(owner, country) != 0u) {
                    rel_code = 3u;
                } else {
                    rel_code = (g_fn_hostile_is_friendly(owner, country) != 0u) ? 1u : 2u;
                }
            }
            has_prev_owner = true;
            prev_owner_id  = owner_id;
            prev_rel_code  = rel_code;
        }
        if (rel_code != rel_type) continue;

        // 4. Lazy CCloakingDetectionMap::Lookup (0x00BFB320): called ONLY on a cloaked matching fleet!
        if (arg6 == 0u && ((fflags >> 13u) & 1u) != 0u) {
            if (g_fn_hostile_is_cloaked(f, country) != 0u) {
                if (!cloak_det_loaded) {
                    cloak_det_val = g_fn_hostile_cloak_det(country + 0x1768u, sys_id);
                    cloak_det_loaded = true;
                }
                const uint8_t* cloak_obj = *reinterpret_cast<const uint8_t* const*>(f + 0x12B8u);
                if (cloak_det_val < *reinterpret_cast<const int32_t*>(cloak_obj + 8u)) {
                    continue;
                }
            }
        }

        // 5. Expensive CCountry::GetIntelLevel (0x00829A00) LAST
        if (arg7 > 0) {
            if (g_fn_hostile_get_intel(country, sys_id, owner_id) < arg7) {
                continue;
            }
        }

        return f;
    }

    return null_fl;
}

L2SeqlockCache<HostileFleetKey, const void*, 256u> g_l2_hostile_fleet;

const void* __fastcall DetourHasHostileFleetFor(const void* sys,
                                                uint32_t rel_type,
                                                const void* country,
                                                uint8_t arg4,
                                                uint8_t arg5,
                                                uint8_t arg6,
                                                int32_t arg7) noexcept {
    if (!sys || !country) {
        return g_orig_has_hostile_fleet(sys, rel_type, country, arg4, arg5, arg6, arg7);
    }

    const auto* sys_b     = static_cast<const uint8_t*>(sys);
    const auto* country_b = static_cast<const uint8_t*>(country);

    // Unconditional Main + Worker 2-insn early-out: 0 fleets in system always returns g_NullFleet!
    if (g_null_fleet_slot) {
        const int32_t fcnt = *reinterpret_cast<const int32_t*>(sys_b + 0x1274u);
        if (fcnt == 0 || rel_type > 3u) {
            return *reinterpret_cast<const void* const*>(g_null_fleet_slot);
        }
    }

    auto eval_miss = [&]() noexcept -> const void* {
        if (g_has_hostile_fast_ready) {
            return EvalHasHostileFleetFast(sys_b, rel_type, country_b, arg4, arg5, arg6, arg7);
        }
        return g_orig_has_hostile_fleet(sys, rel_type, country, arg4, arg5, arg6, arg7);
    };

    if (!stellaris_deep::IsInReadOnlyParForContext()) {
        return eval_miss();
    }

    const uint32_t sys_id     = *reinterpret_cast<const uint32_t*>(sys_b + 0x08u);
    const uint32_t country_id = *reinterpret_cast<const uint32_t*>(country_b + 0x20u);
    if (sys_id == 0xFFFFFFFFu || country_id == 0xFFFFFFFFu) {
        return eval_miss();
    }

    const uint64_t ep = GetHostileCacheEpoch();
    const uint32_t pf = (rel_type & 3u) |
                        ((arg4 != 0u) ? 4u : 0u) |
                        ((arg5 != 0u) ? 8u : 0u) |
                        ((arg6 != 0u) ? 16u : 0u);
    const uint64_t h  = SplitMix64(
        (static_cast<uint64_t>(sys_id) << 32u) ^
        (static_cast<uint64_t>(country_id) * 0x9E3779B97F4A7C15ULL) ^
        (static_cast<uint64_t>(static_cast<uint32_t>(arg7)) << 17u) ^
        static_cast<uint64_t>(pf));

    ExtTlsState* tls = GetExtTls();
    if (tls) {
        HostileTlsL1::Slot& sl = tls->hostile_l1.slots[static_cast<size_t>(h) & HostileTlsL1::kMask];
        if (sl.epoch == ep && sl.sys_id == sys_id && sl.country_id == country_id &&
            sl.packed_flags == pf && sl.arg7 == arg7) {
            return sl.res;
        }
        const HostileFleetKey key{sys_id, country_id, pf, arg7};
        const void* cached = nullptr;
        if (g_l2_hostile_fleet.TryLoad(h, ep, key, cached)) {
            sl.epoch        = ep;
            sl.sys_id       = sys_id;
            sl.country_id   = country_id;
            sl.packed_flags = pf;
            sl.arg7         = arg7;
            sl.res          = cached;
            return cached;
        }
        const void* res = eval_miss();
        sl.epoch        = ep;
        sl.sys_id       = sys_id;
        sl.country_id   = country_id;
        sl.packed_flags = pf;
        sl.arg7         = arg7;
        sl.res          = res;
        g_l2_hostile_fleet.TryStore(h, ep, key, res);
        return res;
    }

    const HostileFleetKey key{sys_id, country_id, pf, arg7};
    const void* cached = nullptr;
    if (g_l2_hostile_fleet.TryLoad(h, ep, key, cached)) {
        return cached;
    }
    const void* res = eval_miss();
    g_l2_hostile_fleet.TryStore(h, ep, key, res);
    return res;
}

// Main-thread micro-hotspots: NeedsHullRegen, AddModifierScaled2, CalcSpeed, FleetFlagScan/Inactive, MarkDirtyRec.
using FnNeedsHullRegen  = uint8_t(__fastcall*)(const uint8_t* ship);
using FnAddModScaled2   = void(__fastcall*)(uint8_t* dst_mod, const uint8_t* src_mod, int64_t scale);
using FnCalcSpeed       = int64_t*(__fastcall*)(const uint8_t* ship_size, int64_t* out_val, const uint8_t* mod);
using FnFleetFlagScan   = uint8_t(__fastcall*)(const uint8_t* fleet);
using FnFleetInactive   = uint8_t(__fastcall*)(const uint8_t* fleet);
using FnGetDesignTable  = const uint8_t*(__fastcall*)(const uint8_t* holder);
using FnObjIsValid      = uint8_t(__fastcall*)(const uint8_t* obj);

FnNeedsHullRegen g_orig_needs_hull_regen = nullptr;
FnAddModScaled2  g_orig_add_mod_scaled2  = nullptr;
FnCalcSpeed      g_orig_calc_speed       = nullptr;
FnFleetFlagScan  g_orig_fleet_flag_scan  = nullptr;
FnFleetInactive  g_orig_fleet_inactive   = nullptr;

uint8_t __fastcall DetourNeedsHullRegen(const uint8_t* ship) noexcept {
    if (!ship) return g_orig_needs_hull_regen(ship);

    // Entry 3-field hoist: original can ONLY return 1 if (regen != 0 && max_h != 0 &&
    // (regen > 0 ? cur_h < max_h : cur_h > 100000)). All earlier checks are read-only early-0 rejections.
    const int64_t regen = *reinterpret_cast<const int64_t*>(ship + 0x1028u);
    const int64_t max_h = *reinterpret_cast<const int64_t*>(ship + 0xFB8u);
    if (regen == 0LL || max_h == 0LL) {
        return 0u;
    }
    const int64_t cur_h = *reinterpret_cast<const int64_t*>(ship + 0xB00u);
    if (regen > 0LL) {
        if (cur_h >= max_h) {
            return 0u;
        }
    } else {
        if (cur_h <= 100000LL) {
            return 0u;
        }
    }
    return g_orig_needs_hull_regen(ship);
}

void __fastcall DetourAddModScaled2(uint8_t* dst_mod, const uint8_t* src_mod, int64_t scale) noexcept {
    if (!dst_mod || !src_mod || !g_mod_def_db_slot || !g_fn_cmod_keys_push || !g_fn_cmod_vals_push) {
        g_orig_add_mod_scaled2(dst_mod, src_mod, scale);
        return;
    }

    const int32_t src_cnt = *reinterpret_cast<const int32_t*>(src_mod + 0x44u);
    if (src_cnt <= 0) return;

    uint8_t* mod_def_db = *reinterpret_cast<uint8_t**>(g_mod_def_db_slot);
    if (!mod_def_db) {
        g_orig_add_mod_scaled2(dst_mod, src_mod, scale);
        return;
    }

    const uint8_t* src_entries = *reinterpret_cast<const uint8_t* const*>(src_mod + 0x38u);
    const uint32_t dst_mask    = *reinterpret_cast<const uint32_t*>(dst_mod + 0xACu);
    const bool     unit_scale  = (scale == 100000LL);

    for (int32_t i = 0; i < src_cnt; ++i) {
        const uint8_t* se     = src_entries + static_cast<size_t>(i) * 16u;
        const int32_t  mod_id = *reinterpret_cast<const int32_t*>(se + 8u);
        const uint32_t def_m  = *reinterpret_cast<const uint32_t*>(
            mod_def_db + static_cast<int64_t>(mod_id) * 0xB0LL + 0x9CLL);
        if ((dst_mask & def_m) == 0u) continue;

        const int64_t raw_val = *reinterpret_cast<const int64_t*>(se);
        const int64_t add_val = unit_scale ? raw_val : stellaris_sim::Mul1e5Exact(raw_val, scale);

        const int32_t  key_cnt = *reinterpret_cast<const int32_t*>(dst_mod + 0x1Cu);
        const int32_t* keys    = *reinterpret_cast<const int32_t* const*>(dst_mod + 0x10u);
        int32_t idx = -1;
        if (key_cnt > 0 && keys) {
            if (key_cnt < 96 || stellaris_sim::JzmcMayContainKey(dst_mod, keys, key_cnt, mod_id)) {
                idx = stellaris_sim::FindInt32KeySimd(keys, key_cnt, mod_id);
            }
        }

        if (idx >= 0) {
            uint8_t* vals = *reinterpret_cast<uint8_t**>(dst_mod + 0x38u);
            *reinterpret_cast<int64_t*>(vals + static_cast<size_t>(idx) * 16u) += add_val;
        } else {
            int32_t k_tmp = mod_id;
            int64_t v_tmp = add_val;
            g_fn_cmod_keys_push(dst_mod + 0x08u, &k_tmp);
            const int32_t val_cnt = *reinterpret_cast<const int32_t*>(dst_mod + 0x44u);
            g_fn_cmod_vals_push(dst_mod + 0x30u, val_cnt, &k_tmp, &v_tmp);
            stellaris_sim::JzmcInvalidateOwner(dst_mod);

            uint32_t* flags_ptr = reinterpret_cast<uint32_t*>(
                mod_def_db + static_cast<int64_t>(mod_id) * 0xB0LL + 0xA8LL);
            if ((*flags_ptr & 0x20000000u) == 0u) {
                *flags_ptr |= 0x20000000u;
            }
        }
    }
}

int64_t* __fastcall DetourCalcSpeed(const uint8_t* ship_size,
                                    int64_t* out_val,
                                    const uint8_t* modifier) noexcept {
    if (!ship_size || !out_val || !g_calc_speed_scale_va || !g_mod_def_db_slot) {
        return g_orig_calc_speed(ship_size, out_val, modifier);
    }

    const int64_t base        = *reinterpret_cast<const int64_t*>(ship_size + 0x350u);
    const int64_t scale       = *reinterpret_cast<const int64_t*>(g_calc_speed_scale_va);
    const int64_t scaled_base = stellaris_sim::Mul1e5Exact(base, scale);
    int64_t mult = 100000LL;

    if (modifier) {
        const int32_t count = *reinterpret_cast<const int32_t*>(modifier + 0x1Cu);
        if (count > 0) {
            const int32_t* keys = *reinterpret_cast<const int32_t* const*>(modifier + 0x10u);
            const int64_t* vals = *reinterpret_cast<const int64_t* const*>(modifier + 0x38u);
            const uint8_t* db   = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot);

            constexpr int32_t kIdA = 0x75;
            const int32_t id_b = (*(ship_size + 0x33Au) != 0u || *(ship_size + 0x339u) != 0u) ? 0x7B : 0x7D;

            const bool may_a = (count < 96) || stellaris_sim::JzmcMayContainKey(modifier, keys, count, kIdA);
            const bool may_b = (count < 96) || stellaris_sim::JzmcMayContainKey(modifier, keys, count, id_b);

            int32_t idx_a = -1;
            int32_t idx_b = -1;
            if (may_a && may_b) {
                stellaris_sim::FindDualInt32KeySimd(keys, count, kIdA, id_b, idx_a, idx_b);
            } else if (may_a) {
                idx_a = stellaris_sim::FindInt32KeySimd(keys, count, kIdA);
            } else if (may_b) {
                idx_b = stellaris_sim::FindInt32KeySimd(keys, count, id_b);
            }

            if (idx_a >= 0) {
                mult += ClampModBit5(db, kIdA, vals[static_cast<size_t>(idx_a) * 2u]);
            }
            if (idx_b >= 0) {
                mult += ClampModBit5(db, id_b, vals[static_cast<size_t>(idx_b) * 2u]);
            }
        }
    }

    int64_t res = stellaris_sim::Mul1e5Exact(scaled_base, mult);
    if (res < 0LL) res = 0LL;
    *out_val = res;
    return out_val;
}

uint8_t __fastcall DetourFleetFlagScan(const uint8_t* fleet) noexcept {
    if (!fleet) return g_orig_fleet_flag_scan(fleet);

    const int32_t count = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
    if (count <= 0) return 0u;
    const uint32_t* sids = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320u);
    if (!sids) return 0u;

    const uint8_t* ship_pool = g_ship_pool_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_ship_pool_slot)
        : nullptr;
    const uint8_t* null_ship = g_null_ship_slot
        ? *reinterpret_cast<const uint8_t* const*>(g_null_ship_slot)
        : nullptr;
    const uint32_t cap     = ship_pool ? *reinterpret_cast<const uint32_t*>(ship_pool + 0x20u) : 0u;
    const uint8_t* entries = ship_pool ? *reinterpret_cast<const uint8_t* const*>(ship_pool + 0x18u) : nullptr;

    const uint8_t* prev_tbl = nullptr;
    int32_t        prev_idx = INT32_MIN;

    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count && ship_pool) {
            PrefetchPoolObj(ship_pool, sids[i + 4]);
        }
        const uint32_t sid = sids[i];
        const uint8_t* ship = null_ship;
        if (ship_pool) {
            const uint32_t idx = sid & 0x00FFFFFFu;
            if (idx < cap) {
                const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(
                    entries + static_cast<size_t>(idx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x18u) == sid) {
                    ship = cand;
                }
            }
        }
        const uint8_t* holder = ship + 0x518u;
        const auto vfn = *reinterpret_cast<FnGetDesignTable const*>(
            *reinterpret_cast<const uintptr_t*>(holder) + 0x10u);
        const uint8_t* tbl = vfn(holder);
        const int32_t  didx = *reinterpret_cast<const int32_t*>(holder + 0x52Cu);

        // Deduplicate consecutive identical (design_table, design_idx) pairs (homogeneous fleets!)
        if (tbl == prev_tbl && didx == prev_idx) {
            continue;
        }
        prev_tbl = tbl;
        prev_idx = didx;

        const uint8_t* base = *reinterpret_cast<const uint8_t* const*>(tbl + 0x20u);
        const int32_t  tcnt = *reinterpret_cast<const int32_t*>(tbl + 0x2Cu);
        const uint8_t* elem = (didx >= 0 && didx < tcnt)
            ? (base + static_cast<int64_t>(didx) * 0x110LL)
            : base;
        const uint8_t* sz_obj = *reinterpret_cast<const uint8_t* const*>(elem + 0x08u);
        if (((*reinterpret_cast<const uint32_t*>(sz_obj + 0x100u) >> 0x14u) & 1u) != 0u) {
            return 1u;
        }
    }
    return 0u;
}

uint8_t __fastcall DetourFleetInactive(const uint8_t* fleet) noexcept {
    if (!fleet) return g_orig_fleet_inactive(fleet);

    if (((*reinterpret_cast<const uint32_t*>(fleet + 0x1268u) >> 0x15u) & 1u) != 0u) {
        return 1u;
    }
    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
    if (ship_cnt == 0 || *reinterpret_cast<const int32_t*>(fleet + 0x1340u) == ship_cnt) {
        return 1u;
    }
    const uint8_t st = *(fleet + 0x1280u);
    if (((static_cast<uint8_t>(st - 5u) & 0xFAu) == 0u) && st != 0x0Au) {
        return 0u;
    }

    const uint32_t cid = *reinterpret_cast<const uint32_t*>(fleet + 0x44Cu);
    const uint8_t* country = (cid == 0xFFFFFFFFu)
        ? *reinterpret_cast<const uint8_t* const*>(g_null_country_slot)
        : ResolvePoolObj(g_country_pool_slot, g_null_country_slot, cid, 0x20u);
    const uint8_t* sub  = country + 0x18u;
    const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(
        *reinterpret_cast<const uintptr_t*>(sub) + 8u);
    if (vfn == g_addr_icf_ret_true) {
        return 0u;
    }
    return reinterpret_cast<FnObjIsValid>(vfn)(sub) != 0u ? 0u : 1u;
}

bool InstallMarkDirtyXchgStub(uintptr_t site_va) noexcept {
    if (!site_va) return false;
    static constexpr uint8_t kExp[11] = {
        0xB8u, 0x01u, 0x00u, 0x00u, 0x00u,
        0x86u, 0x81u, 0x08u, 0x01u, 0x00u, 0x00u
    };
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_va, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_va, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    static constexpr uint8_t kBody[] = {
        0xB8u, 0x01u, 0x00u, 0x00u, 0x00u,             // mov eax, 1
        0x38u, 0x81u, 0x08u, 0x01u, 0x00u, 0x00u,      // cmp byte ptr [rcx+0x108], al
        0x74u, 0x06u,                                  // je skip_xchg
        0x86u, 0x81u, 0x08u, 0x01u, 0x00u, 0x00u       // xchg byte ptr [rcx+0x108], al
    };
    std::memcpy(p, kBody, sizeof(kBody));
    p += sizeof(kBody);
    if (!AppendRel32Jmp(p, site_va + 11u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_R15_MarkDirtyXchg", site_va, orig, sizeof(orig), stub);
}

// CArmyType::CanSpawnOnPlanet (0x00469310) & PopGroupModExtract (0x00743510)
using FnArmyCanSpawn    = uint8_t(__fastcall*)(const uint8_t* self, const uint8_t* planet_sys, const uint8_t* species);
using FnTrigEvalV3      = uint8_t(__fastcall*)(const uint8_t* trig, void* scope);
using FnPopModExtract   = int64_t*(__fastcall*)(const uint8_t* pop_group, int64_t* out_val, const uint8_t* modifier);
using FnPopModRuleCheck = uint8_t(__fastcall*)(void* gamerules, const uint8_t* obj);
using FnObjCheckV2      = uint8_t(__fastcall*)(const uint8_t* obj);

FnArmyCanSpawn    g_orig_army_can_spawn   = nullptr;
FnPopModExtract   g_orig_pop_mod_extract  = nullptr;
FnPopModRuleCheck g_fn_pop_mod_rule_check = nullptr;
uintptr_t         g_pop_mod_pool_slot     = 0u;
uintptr_t         g_pop_mod_null_slot     = 0u;

bool DecodePopModExtractHelpers(uintptr_t fn_va) noexcept {
    uint8_t buf[0x280u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    // Locate first `mov r8d, dword ptr [rbp+0x198]` (44 8B 85 98 01 00 00)
    size_t p_id1 = 0u;
    for (size_t i = 0u; i + 7u < sizeof(buf); ++i) {
        if (buf[i] == 0x44u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x85u &&
            buf[i + 3u] == 0x98u && buf[i + 4u] == 0x01u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
            p_id1 = i;
            break;
        }
    }
    if (!p_id1) return false;

    // Scan backwards from p_id1 for `mov rdx, [rip+rel32]` (48 8B 15) -> pool slot
    for (size_t i = p_id1; i >= 7u; --i) {
        const size_t k = i - 7u;
        if (buf[k] == 0x48u && buf[k + 1u] == 0x8Bu && buf[k + 2u] == 0x15u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + k + 3u, 4u);
            g_pop_mod_pool_slot = fn_va + k + 7u + static_cast<intptr_t>(rel);
            break;
        }
    }

    // Scan forward from p_id1 for `mov rcx, [rip+rel32]` (48 8B 0D) -> null slot
    for (size_t i = p_id1 + 7u; i + 7u < sizeof(buf); ++i) {
        if (buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x0Du) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + i + 3u, 4u);
            g_pop_mod_null_slot = fn_va + i + 7u + static_cast<intptr_t>(rel);
            break;
        }
    }

    // Locate second `mov r8d, dword ptr [rbp+0x198]` -> first `call rel32` (E8) -> rule check fn
    size_t p_id2 = 0u;
    for (size_t i = p_id1 + 7u; i + 7u < sizeof(buf); ++i) {
        if (buf[i] == 0x44u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x85u &&
            buf[i + 3u] == 0x98u && buf[i + 4u] == 0x01u && buf[i + 5u] == 0x00u && buf[i + 6u] == 0x00u) {
            p_id2 = i;
            break;
        }
    }
    if (p_id2) {
        for (size_t i = p_id2 + 7u; i + 5u < sizeof(buf); ++i) {
            if (buf[i] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, buf + i + 1u, 4u);
                g_fn_pop_mod_rule_check = reinterpret_cast<FnPopModRuleCheck>(
                    fn_va + i + 5u + static_cast<intptr_t>(rel));
                break;
            }
        }
    }

    return (g_pop_mod_pool_slot != 0u) && (g_pop_mod_null_slot != 0u) && (g_fn_pop_mod_rule_check != nullptr);
}

uint8_t __fastcall DetourArmyCanSpawn(const uint8_t* self,
                                      const uint8_t* planet_sys,
                                      const uint8_t* species) noexcept {
    if (!self) return g_orig_army_can_spawn(self, planet_sys, species);

    if (*reinterpret_cast<const int32_t*>(self + 0x5D4u) == 0) {
        return 1u;
    }

    if (!planet_sys || !species || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_army_can_spawn(self, planet_sys, species);
    }

    if (ExtTlsState* tls = GetExtTls()) BumpStatCold4096(g_stat_r16, tls->acc_r16);

    LightEventScope from_scope;
    InitLightScopeBase(from_scope, 0x800ull, *reinterpret_cast<const uint32_t*>(species + 0x10u));

    LightEventScope main_scope;
    InitLightScopeBase(main_scope, 0x10000000000ull, *reinterpret_cast<const uint32_t*>(planet_sys + 0x10u));
    *reinterpret_cast<void**>(main_scope.ptr() + 0x38u) = from_scope.ptr(); // from = &from_scope

    const uint8_t*  trig = self + 0x548u;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(trig);
    const uintptr_t v3   = *reinterpret_cast<const uintptr_t*>(vtbl + 0x18u);

    uint8_t res = 0u;
    if (v3 == g_addr_and_trig_eval) {
        res = stellaris_sim::FastEvalAndDirect(const_cast<uint8_t*>(trig), main_scope.ptr());
    } else {
        res = reinterpret_cast<FnTrigEvalV3>(v3)(trig, main_scope.ptr());
    }

    TeardownLightScope(from_scope);
    TeardownLightScope(main_scope);
    return res;
}

__forceinline void ExtractPopMod9Raw(const int32_t* keys,
                                     const int64_t* vals16_as_i64pair,
                                     int32_t count,
                                     int64_t out9[9]) noexcept {
    for (int i = 0; i < 9; ++i) out9[i] = 0LL;
    if (!keys || !vals16_as_i64pair || count <= 0) return;
    uint32_t found_mask = 0u;
    for (int32_t i = 0; i < count; ++i) {
        const uint32_t d = static_cast<uint32_t>(keys[i] - 6);
        if (d <= 8u) {
            const uint32_t bit = 1u << d;
            if ((found_mask & bit) == 0u) {
                found_mask |= bit;
                out9[d] = vals16_as_i64pair[static_cast<size_t>(i) * 2u];
                if (found_mask == 0x1FFu) break;
            }
        }
    }
}

int64_t* __fastcall DetourPopModExtract(const uint8_t* pop_group,
                                        int64_t* out_val,
                                        const uint8_t* modifier) noexcept {
    if (!pop_group || !out_val || !modifier || !g_mod_def_db_slot || !g_gamerules_slot) {
        return g_orig_pop_mod_extract(pop_group, out_val, modifier);
    }

    const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_slot);
    void* rules       = *reinterpret_cast<void* const*>(g_gamerules_slot);
    if (!db || !rules) {
        return g_orig_pop_mod_extract(pop_group, out_val, modifier);
    }

    // Single-pass extraction for modifier IDs {6, 7, 8, 9, 10, 11, 12, 13, 14}
    const int32_t  count = *reinterpret_cast<const int32_t*>(modifier + 0x1Cu);
    const int32_t* keys  = (count > 0) ? *reinterpret_cast<const int32_t* const*>(modifier + 0x10u) : nullptr;
    const int64_t* vals  = (count > 0) ? *reinterpret_cast<const int64_t* const*>(modifier + 0x38u) : nullptr;

    int64_t raw9[9];
    ExtractPopMod9Raw(keys, vals, count, raw9);

    const int64_t v6  = ClampModBit5(db,  6, raw9[0]);
    const int64_t v7  = ClampModBit5(db,  7, raw9[1]);
    const int64_t v8  = ClampModBit5(db,  8, raw9[2]);
    const int64_t v12 = ClampModBit5(db, 12, raw9[6]);
    const int64_t v13 = ClampModBit5(db, 13, raw9[7]);
    const int64_t v14 = ClampModBit5(db, 14, raw9[8]);

    const int64_t pop_size = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(pop_group + 0x3D0u));
    const int64_t base_sum = (v6 + v7 + v12 + v13) * pop_size;
    int64_t       mult     = 100000LL + v8 + v14;

    // Single pool lookup for [pop_group + 0x198] (replaces 2 separate lookups in vanilla)
    const uint32_t obj_id = *reinterpret_cast<const uint32_t*>(pop_group + 0x198u);
    const uint8_t* obj    = ResolvePoolObj(g_pop_mod_pool_slot, g_pop_mod_null_slot, obj_id, 0x10u);

    const uint8_t* sub = *reinterpret_cast<const uint8_t* const*>(obj + 0x18u);
    const auto vfn2    = *reinterpret_cast<FnObjCheckV2 const*>(
        *reinterpret_cast<const uintptr_t*>(sub) + 0x10u);
    if (vfn2(sub) != 0u) {
        mult += ClampModBit5(db, 10, raw9[4]);
    } else {
        mult += ClampModBit5(db, 9, raw9[3]);
    }

    if (g_fn_pop_mod_rule_check(rules, obj) != 0u) {
        mult += ClampModBit5(db, 11, raw9[5]);
    }

    const int64_t min_mult = *reinterpret_cast<const int64_t*>(db + 0x620u);
    if (mult < min_mult) mult = min_mult;

    int64_t res = stellaris_sim::Mul1e5Exact(base_sum, mult);
    if (res < 0LL) res = 0LL;
    *out_val = res;
    return out_val;
}

// CRandom::GenerateBulk (0x01C358B0), ShipCombatWorker (0x002EE140),
using FnRandGenBulk        = void(__fastcall*)(const char* file, int32_t line, uint32_t* out, uint32_t count);
using FnParForRangeWorker  = void(__fastcall*)(const uint8_t* ctx, const int32_t* range);
using FnGetThreadCtx       = void*(__fastcall*)();
using FnGetWorkerSlot      = uint8_t*(__fastcall*)(void* thread_ctx);
using FnShipUpdCombat      = void(__fastcall*)(uint8_t* ship, uint32_t rng_val, const uint8_t* targets_sobj);
using FnFcFindTargets      = void(__fastcall*)(uint8_t* fleet_combat);

FnRandGenBulk       g_orig_rand_gen_bulk        = nullptr;
FnParForRangeWorker g_orig_ship_combat_worker   = nullptr;
FnParForRangeWorker g_orig_fc_find_worker       = nullptr;

uint32_t            g_rand_tls_init_off         = 0u;
uint32_t            g_rand_tls_data_off         = 0u;
const uint8_t*      g_rand_thread_check_flag    = nullptr;
const uint8_t*      g_rand_allow_off_main_flag  = nullptr;
const uint8_t*      g_rand_forbidden_flag       = nullptr;
const uint8_t*      g_rand_log_flag             = nullptr;
const uint8_t*      g_rand_oos_flag             = nullptr;
uint32_t*           g_rand_counter_ptr          = nullptr;
const uint32_t*     g_rand_seed_ptr             = nullptr;
uint32_t*           g_rand_counter_copy_ptr     = nullptr;
bool                g_rand_bulk_ready           = false;

FnGetThreadCtx      g_sw_fn_get_thread_ctx      = nullptr;
FnGetWorkerSlot     g_sw_fn_get_worker_slot     = nullptr;
FnShipUpdCombat     g_sw_fn_ship_upd_combat     = nullptr;
alignas(64) uint8_t g_sw_static_empty_sobj[0xB0u]{};
bool                g_sw_ready                  = false;

FnGetThreadCtx      g_fw_fn_get_thread_ctx      = nullptr;
FnGetWorkerSlot     g_fw_fn_get_worker_slot     = nullptr;
FnFcFindTargets     g_fw_fn_fc_find_targets     = nullptr;
bool                g_fw_ready                  = false;

__forceinline uint32_t MixStellarisRandOne(uint32_t seed, uint32_t ctr) noexcept {
    const uint32_t c = seed - ctr * 0x4AD685B3u;
    const uint32_t d = (c ^ (c >> 8u)) + 0x68E31DA4u;
    const uint32_t a = d ^ (d << 8u);
    const uint32_t x = a * 0x1B56C4E9u;
    const uint32_t y = (x ^ (x >> 8u)) * 0x92D68CA2u;
    return (y ^ (y >> 8u)) & 0x7FFFFFFFu;
}

bool DecodeRandGenBulkGlobals(uintptr_t fn_va) noexcept {
    uint8_t buf[0x220u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    uint32_t  tls_data = 0u;
    uint32_t  tls_init = 0u;
    uintptr_t f_thr    = 0u;
    uintptr_t f_allow  = 0u;
    uintptr_t f_forb   = 0u;
    uintptr_t f_log    = 0u;
    uintptr_t f_oos    = 0u;
    uintptr_t p_ctr    = 0u;
    uintptr_t p_seed   = 0u;
    uintptr_t p_ctr2   = 0u;

    auto dec_rel32 = [](uintptr_t ins_end, const uint8_t* p) noexcept -> uintptr_t {
        int32_t rel = 0;
        std::memcpy(&rel, p, 4u);
        return ins_end + static_cast<intptr_t>(rel);
    };

    for (size_t i = 0u; i + 20u <= sizeof(buf); ++i) {
        if (!tls_data &&
            buf[i] == 0x41u && buf[i + 1u] == 0xBCu &&
            buf[i + 6u] == 0x41u && buf[i + 7u] == 0xBDu) {
            std::memcpy(&tls_data, buf + i + 2u, 4u);
            std::memcpy(&tls_init, buf + i + 8u, 4u);
        }
        if (!f_thr &&
            buf[i] == 0x0Fu && buf[i + 1u] == 0xB6u && buf[i + 2u] == 0x05u &&
            buf[i + 7u] == 0x89u && buf[i + 8u] == 0x6Cu && buf[i + 9u] == 0x24u &&
            buf[i + 10u] == 0x40u && buf[i + 11u] == 0x84u && buf[i + 12u] == 0xC0u) {
            f_thr = dec_rel32(fn_va + i + 7u, buf + i + 3u);
        }
        if (!f_allow &&
            buf[i] == 0x80u && buf[i + 1u] == 0x3Du &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0x75u && buf[i + 8u] == 0x11u) {
            f_allow = dec_rel32(fn_va + i + 7u, buf + i + 2u);
        }
        if (!f_forb &&
            buf[i] == 0x80u && buf[i + 1u] == 0x3Du &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0x74u && buf[i + 8u] == 0x11u) {
            f_forb = dec_rel32(fn_va + i + 7u, buf + i + 2u);
        }
        if (!p_ctr &&
            buf[i] == 0x44u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x05u &&
            buf[i + 7u] == 0x8Bu && buf[i + 8u] == 0x0Du &&
            buf[i + 13u] == 0x41u && buf[i + 14u] == 0x69u && buf[i + 15u] == 0xC0u &&
            buf[i + 16u] == 0xB3u && buf[i + 17u] == 0x85u && buf[i + 18u] == 0xD6u && buf[i + 19u] == 0x4Au) {
            p_ctr  = dec_rel32(fn_va + i + 7u, buf + i + 3u);
            p_seed = dec_rel32(fn_va + i + 13u, buf + i + 9u);
        }
        if (p_ctr && !p_ctr2 &&
            buf[i] == 0x44u && buf[i + 1u] == 0x89u && buf[i + 2u] == 0x05u) {
            const uintptr_t tgt = dec_rel32(fn_va + i + 7u, buf + i + 3u);
            if (tgt != p_ctr) {
                p_ctr2 = tgt;
            }
        }
        if (!f_log &&
            buf[i] == 0x0Fu && buf[i + 1u] == 0xBAu && buf[i + 2u] == 0xF7u && buf[i + 3u] == 0x1Fu &&
            buf[i + 4u] == 0x80u && buf[i + 5u] == 0x3Du &&
            buf[i + 10u] == 0x00u && buf[i + 11u] == 0x74u && buf[i + 12u] == 0x16u) {
            f_log = dec_rel32(fn_va + i + 11u, buf + i + 6u);
        }
        if (!f_oos &&
            buf[i] == 0x80u && buf[i + 1u] == 0x3Du &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0x74u && buf[i + 8u] == 0x39u) {
            f_oos = dec_rel32(fn_va + i + 7u, buf + i + 2u);
        }
    }

    if (!tls_data || !tls_init || !f_thr || !f_allow || !f_forb || !f_log || !f_oos ||
        !p_ctr || !p_seed || !p_ctr2) {
        return false;
    }

    g_rand_tls_init_off        = tls_init;
    g_rand_tls_data_off        = tls_data;
    g_rand_thread_check_flag   = reinterpret_cast<const uint8_t*>(f_thr);
    g_rand_allow_off_main_flag = reinterpret_cast<const uint8_t*>(f_allow);
    g_rand_forbidden_flag      = reinterpret_cast<const uint8_t*>(f_forb);
    g_rand_log_flag            = reinterpret_cast<const uint8_t*>(f_log);
    g_rand_oos_flag            = reinterpret_cast<const uint8_t*>(f_oos);
    g_rand_counter_ptr         = reinterpret_cast<uint32_t*>(p_ctr);
    g_rand_seed_ptr            = reinterpret_cast<const uint32_t*>(p_seed);
    g_rand_counter_copy_ptr    = reinterpret_cast<uint32_t*>(p_ctr2);
    g_rand_bulk_ready          = true;
    return true;
}

void __fastcall DetourRandGenBulk(const char* file, int32_t line, uint32_t* out, uint32_t count) {
    if (count == 0u) return;
    if (!out || !g_rand_bulk_ready) {
        g_orig_rand_gen_bulk(file, line, out, count);
        return;
    }

    if ((*g_rand_forbidden_flag | *g_rand_log_flag | *g_rand_oos_flag) != 0u) {
        g_orig_rand_gen_bulk(file, line, out, count);
        return;
    }

    bool thread_ok = (*g_rand_allow_off_main_flag != 0u);
    if (!thread_ok && *g_rand_thread_check_flag != 0u) {
        const uintptr_t tls_arr = __readgsqword(0x58u);
        const uint8_t* const tls_blk = tls_arr ? *reinterpret_cast<const uint8_t* const*>(tls_arr) : nullptr;
        if (tls_blk &&
            ((*reinterpret_cast<const uint32_t*>(tls_blk + g_rand_tls_init_off) & 1u) != 0u) &&
            tls_blk[g_rand_tls_data_off + 0x10u] != 0u) {
            thread_ok = true;
        }
    }
    if (!thread_ok) {
        g_orig_rand_gen_bulk(file, line, out, count);
        return;
    }

    const uint32_t seed     = *g_rand_seed_ptr;
    const uint32_t base_ctr = *g_rand_counter_ptr;
    const uint32_t next_ctr = base_ctr + count;
    *g_rand_counter_ptr      = next_ctr;
    *g_rand_counter_copy_ptr = next_ctr;

    uint32_t i = 0u;
    for (; i + 4u <= count; i += 4u) {
        const uint32_t r0 = MixStellarisRandOne(seed, base_ctr + i);
        const uint32_t r1 = MixStellarisRandOne(seed, base_ctr + i + 1u);
        const uint32_t r2 = MixStellarisRandOne(seed, base_ctr + i + 2u);
        const uint32_t r3 = MixStellarisRandOne(seed, base_ctr + i + 3u);
        out[i]      = r0;
        out[i + 1u] = r1;
        out[i + 2u] = r2;
        out[i + 3u] = r3;
    }
    for (; i < count; ++i) {
        out[i] = MixStellarisRandOne(seed, base_ctr + i);
    }
}

bool DecodeShipCombatWorkerHelpers(uintptr_t worker_va, uintptr_t upd_combat_va) noexcept {
    if (!worker_va || !upd_combat_va || !g_fleet_pool_slot || !g_null_fleet_slot) return false;
    uint8_t buf[0x540u]{};
    if (!perf_hook::SafeReadBytes(worker_va, buf, sizeof(buf))) return false;

    auto dec_rel32 = [](uintptr_t ins_end, const uint8_t* p) noexcept -> uintptr_t {
        int32_t rel = 0;
        std::memcpy(&rel, p, 4u);
        return ins_end + static_cast<intptr_t>(rel);
    };

    uintptr_t fn_tctx  = 0u;
    uintptr_t fn_wslot = 0u;
    uintptr_t vt0      = 0u;
    uintptr_t vt1      = 0u;
    uintptr_t vt2      = 0u;

    for (size_t i = 0u; i + 16u <= sizeof(buf); ++i) {
        if (!fn_tctx &&
            buf[i] == 0xE8u &&
            buf[i + 5u] == 0x48u && buf[i + 6u] == 0x8Bu && buf[i + 7u] == 0xC8u &&
            buf[i + 8u] == 0xE8u &&
            buf[i + 13u] == 0x89u && buf[i + 14u] == 0x78u && buf[i + 15u] == 0x10u) {
            fn_tctx  = dec_rel32(worker_va + i + 5u, buf + i + 1u);
            fn_wslot = dec_rel32(worker_va + i + 13u, buf + i + 9u);
        }
        // Decode all 3 SObj0xAA vtables from the untouched epilogue destructor
        if (!vt0 &&
            buf[i] == 0x4Cu && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x3Du &&
            buf[i + 7u] == 0x4Cu && buf[i + 8u] == 0x8Du && buf[i + 9u] == 0x25u) {
            vt0 = dec_rel32(worker_va + i + 7u, buf + i + 3u);
            vt1 = dec_rel32(worker_va + i + 14u, buf + i + 10u);
        }
        if (vt0 && !vt2 &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x05u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x89u && buf[i + 9u] == 0x45u && buf[i + 10u] == 0x60u) {
            vt2 = dec_rel32(worker_va + i + 7u, buf + i + 3u);
        }
    }
    if (!fn_tctx || !fn_wslot || !vt0 || !vt1 || !vt2) return false;

    std::memset(g_sw_static_empty_sobj, 0, sizeof(g_sw_static_empty_sobj));
    static constexpr size_t kVt0Offs[5] = {0x00u, 0x18u, 0x30u, 0x48u, 0x60u};
    for (size_t off : kVt0Offs) {
        *reinterpret_cast<uintptr_t*>(g_sw_static_empty_sobj + off) = vt0;
    }
    *reinterpret_cast<uintptr_t*>(g_sw_static_empty_sobj + 0x78u) = vt1;
    *reinterpret_cast<uintptr_t*>(g_sw_static_empty_sobj + 0x90u) = vt2;

    g_sw_fn_get_thread_ctx  = reinterpret_cast<FnGetThreadCtx>(fn_tctx);
    g_sw_fn_get_worker_slot = reinterpret_cast<FnGetWorkerSlot>(fn_wslot);
    g_sw_fn_ship_upd_combat = reinterpret_cast<FnShipUpdCombat>(upd_combat_va);
    g_sw_ready              = true;
    return true;
}

void __fastcall DetourShipCombatWorker(const uint8_t* ctx, const int32_t* range) {
    if (!ctx || !range || !g_sw_ready) {
        g_orig_ship_combat_worker(ctx, range);
        return;
    }
    const int32_t begin = range[0];
    const int32_t end   = range[1];
    if (begin == end) return;
    if (g_any_ship_cache_populated.load(std::memory_order_relaxed) != 0u) {
        g_any_ship_cache_populated.store(0u, std::memory_order_relaxed);
        g_ship_daily_epoch.fetch_add(1u, std::memory_order_release);
    }

    const uint8_t* const ships_wrap = *reinterpret_cast<const uint8_t* const*>(ctx + 0x00u);
    const uint8_t* const rng_wrap   = *reinterpret_cast<const uint8_t* const*>(ctx + 0x08u);
    const uint8_t* const tgt_cache  = *reinterpret_cast<const uint8_t* const*>(ctx + 0x10u);
    if (!ships_wrap || !rng_wrap || !tgt_cache) {
        g_orig_ship_combat_worker(ctx, range);
        return;
    }

    uint8_t* const* const ships_arr = *reinterpret_cast<uint8_t* const* const*>(ships_wrap + 0x08u);
    const uint32_t* const rng_arr   = *reinterpret_cast<const uint32_t* const*>(rng_wrap + 0x08u);
    const uint8_t* const  rh_data   = *reinterpret_cast<const uint8_t* const*>(tgt_cache + 0x08u);
    if (!ships_arr || !rng_arr) {
        g_orig_ship_combat_worker(ctx, range);
        return;
    }

    // Hoist TLS worker progress slot lookup ONCE outside the ship loop
    uint8_t* const worker_slot  = g_sw_fn_get_worker_slot(g_sw_fn_get_thread_ctx());
    int32_t* const slot_idx_ptr = worker_slot ? reinterpret_cast<int32_t*>(worker_slot + 0x10u) : nullptr;

    const uint8_t* const fleet_pool = *reinterpret_cast<const uint8_t* const*>(g_fleet_pool_slot);
    const uint8_t* const null_fleet = *reinterpret_cast<const uint8_t* const*>(g_null_fleet_slot);
    const uint8_t* const* const fp_arr = fleet_pool ? *reinterpret_cast<const uint8_t* const* const*>(fleet_pool + 0x18u) : nullptr;
    const uint32_t fp_cap = fleet_pool ? *reinterpret_cast<const uint32_t*>(fleet_pool + 0x20u) : 0u;

    const uint32_t rh_mask  = *reinterpret_cast<const uint32_t*>(tgt_cache + 0x14u);

    // Register-cache last fleet resolution & target bucket across clustered ships
    uint32_t       last_fid     = 0xFFFFFFFFu;
    bool           last_valid   = false;
    bool           last_combat  = false;
    const uint8_t* last_targets = nullptr;

    for (int32_t i = begin; i != end; ++i) {
        if (slot_idx_ptr) *slot_idx_ptr = i;

        if (i + 4 < end) {
            const uint8_t* const psh = ships_arr[i + 4];
            if (psh) _mm_prefetch(reinterpret_cast<const char*>(psh + 0xA58u), _MM_HINT_T0);
        }

        uint8_t* const ship = ships_arr[i];
        if (!ship) continue;
        const uint32_t fid  = *reinterpret_cast<const uint32_t*>(ship + 0xA58u);

        if (!last_valid || fid != last_fid) {
            const uint8_t* fleet = null_fleet;
            if (fp_arr) {
                const uint32_t fidx = fid & 0xFFFFFFu;
                if (fidx < fp_cap) {
                    const uint8_t* const cand = fp_arr[static_cast<size_t>(fidx) * 2u + 1u];
                    if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x30u) == fid) {
                        fleet = cand;
                    }
                }
            }
            const uint8_t* const f_810 = fleet ? *reinterpret_cast<const uint8_t* const*>(fleet + 0x810u) : nullptr;
            const bool in_combat = (f_810 != nullptr &&
                                    *reinterpret_cast<const int32_t*>(f_810 + 0x32Cu) != 0 &&
                                    *reinterpret_cast<const int32_t*>(fleet + 0x7B4u) != 0);
            last_fid    = fid;
            last_valid  = true;
            last_combat = in_combat;

            if (!in_combat) {
                last_targets = nullptr;
                continue;
            }

            const uint8_t* found_bucket = nullptr;
            if (rh_data != nullptr && rh_mask > 0u) {
                const uint32_t key = *reinterpret_cast<const uint32_t*>(fleet + 0x30u);
                uint32_t h = (0x811C9DC5u ^ (key & 0xFFu)) * 0x01000193u;
                h = (h ^ ((key >> 8u) & 0xFFu)) * 0x01000193u;
                h = (h ^ ((key >> 16u) & 0xFFu)) * 0x01000193u;
                h = (h ^ (key >> 24u)) * 0x01000193u;
                const uint32_t start_slot = h & rh_mask;
                const uint8_t* b = rh_data + static_cast<size_t>(start_slot) * 0xC0u;

                uint8_t dist = 1u;
                while (b[4u] != 0u && b[4u] != 0xFFu &&
                       static_cast<int8_t>(b[4u]) >= static_cast<int8_t>(dist)) {
                    if (*reinterpret_cast<const uint32_t*>(b + 8u) == key) {
                        found_bucket = b;
                        break;
                    }
                    ++dist;
                    b += 0xC0u;
                }
            }
            last_targets = (found_bucket != nullptr) ? (found_bucket + 0x10u) : g_sw_static_empty_sobj;
        } else if (!last_combat) {
            continue;
        }

        g_sw_fn_ship_upd_combat(ship, rng_arr[i], last_targets);
    }
}

bool DecodeFcFindTargetsWorkerHelpers(uintptr_t worker_va) noexcept {
    if (!worker_va || !g_fleet_pool_slot || !g_null_fleet_slot) return false;
    uint8_t buf[0xA8u]{};
    if (!perf_hook::SafeReadBytes(worker_va, buf, sizeof(buf))) return false;

    auto dec_rel32 = [](uintptr_t ins_end, const uint8_t* p) noexcept -> uintptr_t {
        int32_t rel = 0;
        std::memcpy(&rel, p, 4u);
        return ins_end + static_cast<intptr_t>(rel);
    };

    uintptr_t fn_tctx  = 0u;
    uintptr_t fn_wslot = 0u;
    uintptr_t fn_find  = 0u;

    for (size_t i = 0u; i + 14u <= sizeof(buf); ++i) {
        if (!fn_tctx &&
            buf[i] == 0xE8u &&
            buf[i + 5u] == 0x48u && buf[i + 6u] == 0x8Bu && buf[i + 7u] == 0xC8u &&
            buf[i + 8u] == 0xE8u) {
            fn_tctx  = dec_rel32(worker_va + i + 5u, buf + i + 1u);
            fn_wslot = dec_rel32(worker_va + i + 13u, buf + i + 9u);
        }
        if (!fn_find &&
            buf[i] == 0x48u && buf[i + 1u] == 0x81u && buf[i + 2u] == 0xC1u &&
            buf[i + 3u] == 0x98u && buf[i + 4u] == 0x07u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0xE8u) {
            fn_find = dec_rel32(worker_va + i + 12u, buf + i + 8u);
        }
    }
    if (!fn_tctx || !fn_wslot || !fn_find) return false;

    g_fw_fn_get_thread_ctx  = reinterpret_cast<FnGetThreadCtx>(fn_tctx);
    g_fw_fn_get_worker_slot = reinterpret_cast<FnGetWorkerSlot>(fn_wslot);
    g_fw_fn_fc_find_targets = reinterpret_cast<FnFcFindTargets>(fn_find);
    g_fw_ready              = true;
    return true;
}

void __fastcall DetourFcFindTargetsWorker(const uint8_t* ctx, const int32_t* range) {
    if (!ctx || !range || !g_fw_ready) {
        g_orig_fc_find_worker(ctx, range);
        return;
    }
    const int32_t begin = range[0];
    const int32_t end   = range[1];
    if (begin == end) return;

    const uint8_t* const arr_wrap = *reinterpret_cast<const uint8_t* const*>(ctx);
    const uint32_t* const fids    = arr_wrap ? *reinterpret_cast<const uint32_t* const*>(arr_wrap + 0x08u) : nullptr;
    if (!fids) {
        g_orig_fc_find_worker(ctx, range);
        return;
    }

    // Hoist TLS worker progress slot lookup ONCE outside the fleet loop
    uint8_t* const worker_slot  = g_fw_fn_get_worker_slot(g_fw_fn_get_thread_ctx());
    int32_t* const slot_idx_ptr = worker_slot ? reinterpret_cast<int32_t*>(worker_slot + 0x10u) : nullptr;

    const uint8_t* const fleet_pool = *reinterpret_cast<const uint8_t* const*>(g_fleet_pool_slot);
    uint8_t* const null_fleet       = *reinterpret_cast<uint8_t* const*>(g_null_fleet_slot);
    uint8_t* const* const fp_arr    = fleet_pool ? *reinterpret_cast<uint8_t* const* const*>(fleet_pool + 0x18u) : nullptr;
    const uint32_t fp_cap           = fleet_pool ? *reinterpret_cast<const uint32_t*>(fleet_pool + 0x20u) : 0u;

    for (int32_t i = begin; i != end; ++i) {
        if (slot_idx_ptr) *slot_idx_ptr = i;

        if (i + 4 < end && fp_arr) {
            const uint32_t pidx = fids[i + 4] & 0xFFFFFFu;
            if (pidx < fp_cap) {
                const uint8_t* const pf = fp_arr[static_cast<size_t>(pidx) * 2u + 1u];
                if (pf) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf + 0x30u), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(pf + 0x1268u), _MM_HINT_T0);
                }
            }
        }

        const uint32_t fid = fids[i];
        uint8_t* fleet = null_fleet;
        if (fp_arr) {
            const uint32_t fidx = fid & 0xFFFFFFu;
            if (fidx < fp_cap) {
                uint8_t* const cand = fp_arr[static_cast<size_t>(fidx) * 2u + 1u];
                if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x30u) == fid) {
                    fleet = cand;
                }
            }
        }

        if (fleet && (((*reinterpret_cast<const uint32_t*>(fleet + 0x1268u)) >> 21u) & 1u) == 0u) {
            g_fw_fn_fc_find_targets(fleet + 0x798u);
        }
    }
}

// FindSystemFleetAction (find_closest_system + find_random_system):
// preserves bit-exact (dist, orig_idx) tie-breaking, fixed-point distance math, and PRNG sequence.
using FnFindSysFleetAct = void(__fastcall*)(uint8_t* action, const uint8_t* fleet);
using FnFsfaPrng        = int32_t(__fastcall*)(const char* file, int32_t line);
using FnFsfaDist        = int64_t*(__fastcall*)(const int64_t* vec2, int64_t* out_dist);
using FnFsfaTrigEvalV2  = uint8_t(__fastcall*)(const void* trig, const void* scope);

FnFindSysFleetAct g_orig_find_sys_fleet_act = nullptr;
FnFsfaPrng        g_fsfa_fn_prng            = nullptr;
FnFsfaDist        g_fsfa_fn_dist            = nullptr;
FnEventScopeDtor  g_fsfa_fn_scope_dtor      = nullptr;

uintptr_t         g_fsfa_gal_pool_slot      = 0u;
uintptr_t         g_fsfa_null_gal_slot      = 0u;
uintptr_t         g_fsfa_gamestate_slot     = 0u;
const uint8_t*    g_fsfa_script_prof_flag   = nullptr;
const char*       g_fsfa_prng_file_str      = nullptr;
int32_t           g_fsfa_prng_line          = 0;

uintptr_t         g_fsfa_scope_vtbl_a       = 0u;
uintptr_t         g_fsfa_scope_vtbl_b       = 0u;
uint32_t          g_fsfa_scope_seed_a       = 0u;

uint32_t          g_fsfa_off_fleet_sys_id   = 0x5A8u;
uint32_t          g_fsfa_off_act_def        = 0x10u;
uint32_t          g_fsfa_off_def_mode       = 0x79u;
uint32_t          g_fsfa_off_def_trig       = 0x70u;
uint32_t          g_fsfa_off_stars_ptr      = 0x380u;
uint32_t          g_fsfa_off_stars_cnt      = 0x38Cu;
uint32_t          g_fsfa_off_act_root       = 0x48u;
uint32_t          g_fsfa_off_act_from       = 0x50u;
uint32_t          g_fsfa_off_act_prev       = 0x18u;
uint32_t          g_fsfa_off_out_status     = 0x198u;
uint32_t          g_fsfa_off_out_sys_id     = 0x19Cu;

bool              g_fsfa_dist_inline_ok     = false;
bool              g_fsfa_ready              = false;

// Lazily cached inline coordinate offset for CGalacticObject+0x28->vt[+8]()
std::atomic<uintptr_t> g_fsfa_coord_vtbl{0u};
std::atomic<int32_t>   g_fsfa_coord_off{0};

struct FsfaDistEntry {
    int64_t  dist;
    uint32_t idx_valid; // (original_idx << 1) | (sys_valid ? 1u : 0u)
    uint32_t sys_id;
};
static_assert(sizeof(FsfaDistEntry) == 16u, "FsfaDistEntry must be 16 bytes");

__forceinline bool FsfaEntryLess(const FsfaDistEntry& a, const FsfaDistEntry& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.idx_valid < b.idx_valid);
}

__forceinline void FsfaSiftDown4(FsfaDistEntry* heap, size_t n, size_t pos) noexcept {
    const FsfaDistEntry val = heap[pos];
    for (;;) {
        const size_t first = (pos << 2u) + 1u;
        if (first >= n) break;
        size_t best = first;
        if (first + 1u < n && FsfaEntryLess(heap[first + 1u], heap[best])) best = first + 1u;
        if (first + 2u < n && FsfaEntryLess(heap[first + 2u], heap[best])) best = first + 2u;
        if (first + 3u < n && FsfaEntryLess(heap[first + 3u], heap[best])) best = first + 3u;
        if (!FsfaEntryLess(heap[best], val)) break;
        heap[pos] = heap[best];
        pos = best;
    }
    heap[pos] = val;
}

__forceinline void FsfaBuildMinHeap4(FsfaDistEntry* heap, size_t n) noexcept {
    if (n <= 1u) return;
    for (size_t i = ((n - 2u) >> 2u) + 1u; i-- > 0u;) {
        FsfaSiftDown4(heap, n, i);
    }
}

__forceinline int64_t FsfaFixedSq1e5Exact(int64_t v) noexcept {
    // Bit-exact match of CFixedPoint squared term (FixedMul(v, v) at 1e5 scale).
    // Fast path when |v| <= 0xB504F333 (3037000499): v * v fits in signed int64 without overflow.
    if (static_cast<uint64_t>(v) + 0xB504F333ULL <= 0x16A09E666ULL) [[likely]] {
        return (v * v) / 100000LL;
    }
    const int64_t q  = v / 100000LL;
    const int64_t r  = v - q * 100000LL;
    const int64_t t1 = static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(v));
    const int64_t t2 = static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(v)) / 100000LL;
    return static_cast<int64_t>(static_cast<uint64_t>(t1) + static_cast<uint64_t>(t2));
}

__forceinline int64_t FsfaCalcSqDist(int64_t dx, int64_t dy) noexcept {
    if (g_fsfa_dist_inline_ok) [[likely]] {
        return static_cast<int64_t>(
            static_cast<uint64_t>(FsfaFixedSq1e5Exact(dx)) +
            static_cast<uint64_t>(FsfaFixedSq1e5Exact(dy)));
    }
    const int64_t vec[2] = {dx, dy};
    int64_t out = 0LL;
    g_fsfa_fn_dist(vec, &out);
    return out;
}

__forceinline const uint8_t* FsfaGetGalObjCoordSlow(const uint8_t* sys) noexcept {
    const uint8_t* const sub = sys + 0x28u;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(sub);
    const uintptr_t cached_vt = g_fsfa_coord_vtbl.load(std::memory_order_acquire);
    if (vt == cached_vt && cached_vt != 0u) [[likely]] {
        return sub + g_fsfa_coord_off.load(std::memory_order_relaxed);
    }
    const uintptr_t vfn = *reinterpret_cast<const uintptr_t*>(vt + 0x08u);
    if (cached_vt == 0u && vfn > 0x10000u) {
        uint8_t b[8]{};
        if (perf_hook::SafeReadBytes(vfn, b, sizeof(b))) {
            // `lea rax, [rcx + disp32]; ret` (48 8D 81 <disp32> C3)
            if (b[0] == 0x48u && b[1] == 0x8Du && b[2] == 0x81u && b[7] == 0xC3u) {
                int32_t disp = 0;
                std::memcpy(&disp, b + 3u, 4u);
                g_fsfa_coord_off.store(disp, std::memory_order_relaxed);
                g_fsfa_coord_vtbl.store(vt, std::memory_order_release);
                return sub + disp;
            }
            // `lea rax, [rcx + disp8]; ret` (48 8D 41 <disp8> C3)
            if (b[0] == 0x48u && b[1] == 0x8Du && b[2] == 0x41u && b[4] == 0xC3u) {
                const int32_t disp = static_cast<int32_t>(static_cast<int8_t>(b[3]));
                g_fsfa_coord_off.store(disp, std::memory_order_relaxed);
                g_fsfa_coord_vtbl.store(vt, std::memory_order_release);
                return sub + disp;
            }
        }
    }
    using FnGetCoord = const uint8_t*(__fastcall*)(const uint8_t*);
    return reinterpret_cast<FnGetCoord>(vfn)(sub);
}

__forceinline bool FsfaResolveGalObjFast(const uint8_t* entries,
                                         uint32_t cap,
                                         const uint8_t* null_gal,
                                         uint32_t handle,
                                         const uint8_t*& out_obj) noexcept {
    if (entries) [[likely]] {
        const uint32_t idx = handle & 0x00FFFFFFu;
        if (idx < cap) [[likely]] {
            const uint8_t* const cand = *reinterpret_cast<const uint8_t* const*>(
                entries + static_cast<size_t>(idx) * 16u + 8u);
            if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == handle) [[likely]] {
                out_obj = cand;
                return true;
            }
        }
    }
    out_obj = null_gal;
    return false;
}

__forceinline bool FsfaResolveGalObjIdFast(const uint8_t* entries,
                                           uint32_t cap,
                                           uint32_t null_gal_id,
                                           uint32_t handle,
                                           uint32_t& out_id) noexcept {
    if (entries) [[likely]] {
        const uint32_t idx = handle & 0x00FFFFFFu;
        if (idx < cap) [[likely]] {
            const uint8_t* const cand = *reinterpret_cast<const uint8_t* const*>(
                entries + static_cast<size_t>(idx) * 16u + 8u);
            if (cand && *reinterpret_cast<const uint32_t*>(cand + 0x08u) == handle) [[likely]] {
                out_id = handle;
                return true;
            }
        }
    }
    out_id = null_gal_id;
    return false;
}

bool DecodeFindSystemFleetActionHelpers(uintptr_t fn_va) noexcept {
    if (!fn_va) return false;
    uint8_t buf[0x9B0u]{};
    if (!perf_hook::SafeReadBytes(fn_va, buf, sizeof(buf))) return false;

    auto dec_rel32 = [](uintptr_t ins_end, const uint8_t* p) noexcept -> uintptr_t {
        int32_t rel = 0;
        std::memcpy(&rel, p, 4u);
        return ins_end + static_cast<intptr_t>(rel);
    };

    uintptr_t gal_pool_slot   = 0u;
    uintptr_t null_gal_slot   = 0u;
    uintptr_t gamestate_slot  = 0u;
    uintptr_t script_prof_va  = 0u;
    uintptr_t fn_scope_ctor   = 0u;
    uintptr_t fn_scope_dtor   = 0u;
    uintptr_t fn_prng         = 0u;
    uintptr_t prng_file_va    = 0u;
    uintptr_t fn_dist         = 0u;
    uintptr_t sort_small_va   = 0u;

    uint32_t off_fleet_sys_id = 0u;
    uint32_t off_act_def      = 0u;
    uint32_t off_def_mode     = 0u;
    uint32_t off_def_trig     = 0u;
    uint32_t off_stars_cnt    = 0u;
    uint32_t off_stars_ptr    = 0u;
    uint32_t off_act_root     = 0u;
    uint32_t off_act_from     = 0u;
    uint32_t off_act_prev     = 0u;
    uint32_t off_out_status   = 0u;
    uint32_t off_out_sys_id   = 0u;
    int32_t  prng_line        = 0;

    // 1. Prologue: gal_pool, off_fleet_sys_id, null_gal, gamestate
    for (size_t i = 0u; i + 14u <= 0xD0u; ++i) {
        if (!gal_pool_slot && buf[i] == 0x4Cu && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x05u) {
            gal_pool_slot = dec_rel32(fn_va + i + 7u, buf + i + 3u);
        }
        if (!off_fleet_sys_id && buf[i] == 0x8Bu && buf[i + 1u] == 0x92u) {
            std::memcpy(&off_fleet_sys_id, buf + i + 2u, 4u);
        }
        if (!null_gal_slot && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x1Du) {
            null_gal_slot = dec_rel32(fn_va + i + 7u, buf + i + 3u);
        }
        if (!gamestate_slot &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x35u &&
            buf[i + 7u] == 0x48u && buf[i + 8u] == 0x8Du && buf[i + 9u] == 0x4Bu &&
            buf[i + 10u] == 0x28u && buf[i + 11u] == 0x48u && buf[i + 12u] == 0x8Bu &&
            buf[i + 13u] == 0x01u) {
            gamestate_slot = dec_rel32(fn_va + i + 7u, buf + i + 3u);
        }
    }

    // 2. Action def / mode / trigger dispatch offsets
    for (size_t i = 0x80u; i + 12u <= 0x110u; ++i) {
        if (buf[i] == 0x49u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x45u &&
            buf[i + 4u] == 0x0Fu && buf[i + 5u] == 0xB6u && buf[i + 6u] == 0x48u &&
            buf[i + 8u] == 0x48u && buf[i + 9u] == 0x39u && buf[i + 10u] == 0x78u) {
            off_act_def  = buf[i + 3u];
            off_def_mode = buf[i + 7u];
            off_def_trig = buf[i + 11u];
            break;
        }
    }

    // 3. Mode 1 stars array offsets, CEventScope ctor, and root/from/prev offsets
    for (size_t i = 0xC0u; i + 12u <= 0x1A0u; ++i) {
        if (!off_stars_cnt && buf[i] == 0x4Cu && buf[i + 1u] == 0x63u && buf[i + 2u] == 0xB6u) {
            std::memcpy(&off_stars_cnt, buf + i + 3u, 4u);
        }
        if (!off_stars_ptr && buf[i] == 0x48u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x96u) {
            std::memcpy(&off_stars_ptr, buf + i + 3u, 4u);
        }
        if (!fn_scope_ctor &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Du &&
            buf[i + 3u] == 0xA0u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0xE8u) {
            fn_scope_ctor = dec_rel32(fn_va + i + 12u, buf + i + 8u);
        }
        if (!off_act_from &&
            buf[i] == 0x49u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x45u &&
            buf[i + 4u] == 0x48u && buf[i + 5u] == 0x89u && buf[i + 6u] == 0x85u &&
            buf[i + 7u] == 0xD8u && buf[i + 8u] == 0x00u && buf[i + 9u] == 0x00u &&
            buf[i + 10u] == 0x00u) {
            off_act_from = buf[i + 3u];
        }
        if (!off_act_root &&
            buf[i] == 0x49u && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0x45u &&
            buf[i + 4u] == 0x48u && buf[i + 5u] == 0x89u && buf[i + 6u] == 0x85u &&
            buf[i + 7u] == 0xD0u && buf[i + 8u] == 0x00u && buf[i + 9u] == 0x00u &&
            buf[i + 10u] == 0x00u) {
            off_act_root = buf[i + 3u];
        }
        if (!off_act_prev &&
            buf[i] == 0x49u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x45u &&
            buf[i + 4u] == 0x48u && buf[i + 5u] == 0x89u && buf[i + 6u] == 0x85u &&
            buf[i + 7u] == 0xE0u && buf[i + 8u] == 0x00u && buf[i + 9u] == 0x00u &&
            buf[i + 10u] == 0x00u) {
            off_act_prev = buf[i + 3u];
        }
    }

    // 4. Mode 1 PRNG call (`mov edx, line; lea rcx, [rip+file]; call prng; cdq; idiv r14d`)
    for (size_t i = 0x150u; i + 21u <= 0x260u; ++i) {
        if (buf[i] == 0xBAu &&
            buf[i + 5u] == 0x48u && buf[i + 6u] == 0x8Du && buf[i + 7u] == 0x0Du &&
            buf[i + 12u] == 0xE8u &&
            buf[i + 17u] == 0x99u && buf[i + 18u] == 0x41u && buf[i + 19u] == 0xF7u &&
            buf[i + 20u] == 0xFEu) {
            std::memcpy(&prng_line, buf + i + 1u, 4u);
            prng_file_va = dec_rel32(fn_va + i + 12u, buf + i + 8u);
            fn_prng      = dec_rel32(fn_va + i + 17u, buf + i + 13u);
            break;
        }
    }

    // 5. Script profiler flag, scope dtor, distance helper, stable_sort check, and epilogue
    for (size_t i = 0x1E0u; i + 27u <= sizeof(buf); ++i) {
        if (!script_prof_va &&
            buf[i] == 0x80u && buf[i + 1u] == 0x3Du &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0x0Fu && buf[i + 8u] == 0x84u) {
            script_prof_va = dec_rel32(fn_va + i + 7u, buf + i + 2u);
        }
        if (!fn_scope_dtor && i > 0x350u &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x8Du &&
            buf[i + 3u] == 0xA0u && buf[i + 4u] == 0x00u && buf[i + 5u] == 0x00u &&
            buf[i + 6u] == 0x00u && buf[i + 7u] == 0xE8u) {
            const uintptr_t cand = dec_rel32(fn_va + i + 12u, buf + i + 8u);
            if (cand != fn_scope_ctor) {
                fn_scope_dtor = cand;
            }
        }
        if (!fn_dist &&
            buf[i] == 0x48u && buf[i + 1u] == 0x8Du && buf[i + 2u] == 0x55u && buf[i + 3u] == 0x00u &&
            buf[i + 4u] == 0x48u && buf[i + 5u] == 0x8Du && buf[i + 6u] == 0x4Du && buf[i + 7u] == 0x48u &&
            buf[i + 8u] == 0xE8u) {
            fn_dist = dec_rel32(fn_va + i + 13u, buf + i + 9u);
        }
        if (!sort_small_va &&
            buf[i] == 0x49u && buf[i + 1u] == 0x83u && buf[i + 2u] == 0xFEu && buf[i + 3u] == 0x20u &&
            buf[i + 4u] == 0x7Fu && buf[i + 12u] == 0xE8u) {
            sort_small_va = dec_rel32(fn_va + i + 17u, buf + i + 13u);
        }
        if (!off_out_status &&
            buf[i] == 0x41u && buf[i + 1u] == 0xC7u && buf[i + 2u] == 0x85u &&
            buf[i + 7u] == 0x00u && buf[i + 8u] == 0x00u && buf[i + 9u] == 0x00u && buf[i + 10u] == 0x00u &&
            buf[i + 11u] == 0x4Du && buf[i + 12u] == 0x85u && buf[i + 13u] == 0xFFu &&
            buf[i + 14u] == 0x74u && buf[i + 15u] == 0x0Bu &&
            buf[i + 16u] == 0x41u && buf[i + 17u] == 0x8Bu && buf[i + 18u] == 0x47u && buf[i + 19u] == 0x08u &&
            buf[i + 20u] == 0x41u && buf[i + 21u] == 0x89u && buf[i + 22u] == 0x85u) {
            std::memcpy(&off_out_status, buf + i + 3u, 4u);
            std::memcpy(&off_out_sys_id, buf + i + 23u, 4u);
        }
    }

    if (!gal_pool_slot || !null_gal_slot || !gamestate_slot || !script_prof_va ||
        !fn_scope_ctor || !fn_scope_dtor || !fn_prng || !prng_file_va || !fn_dist || !sort_small_va ||
        !off_fleet_sys_id || !off_act_def || !off_def_mode || !off_def_trig ||
        !off_stars_ptr || !off_stars_cnt || (off_stars_cnt - off_stars_ptr != 0x0Cu) ||
        !off_act_root || !off_act_from || !off_act_prev ||
        !off_out_status || !off_out_sys_id) {
        return false;
    }

    // 6. Verify sort_small uses signed ascending int64 comparator (`cmp rcx, [rsi]; jge` & `cmp rcx, [rax]; jl`)
    uint8_t sort_buf[0xA0u]{};
    if (!perf_hook::SafeReadBytes(sort_small_va, sort_buf, sizeof(sort_buf))) return false;
    bool has_cmp_jge = false;
    bool has_cmp_jl  = false;
    for (size_t i = 0u; i + 4u <= sizeof(sort_buf); ++i) {
        if (sort_buf[i] == 0x48u && sort_buf[i + 1u] == 0x3Bu && sort_buf[i + 2u] == 0x0Eu && sort_buf[i + 3u] == 0x7Du) {
            has_cmp_jge = true;
        }
        if (sort_buf[i] == 0x48u && sort_buf[i + 1u] == 0x3Bu && sort_buf[i + 2u] == 0x08u && sort_buf[i + 3u] == 0x7Cu) {
            has_cmp_jl = true;
        }
    }
    if (!has_cmp_jge || !has_cmp_jl) return false;

    // 7. Decode CEventScope ctor vtables & SetSeed(0) hash constants (zero hardcoded magic)
    uint8_t ctor_buf[0x90u]{};
    if (!perf_hook::SafeReadBytes(fn_scope_ctor, ctor_buf, sizeof(ctor_buf))) return false;
    uintptr_t vtbl_a      = 0u;
    uintptr_t vtbl_b      = 0u;
    uintptr_t fn_set_seed = 0u;
    for (size_t i = 0u; i + 7u <= sizeof(ctor_buf); ++i) {
        if (ctor_buf[i] == 0x48u && ctor_buf[i + 1u] == 0x8Du && ctor_buf[i + 2u] == 0x05u) {
            const uintptr_t tgt = dec_rel32(fn_scope_ctor + i + 7u, ctor_buf + i + 3u);
            if (!vtbl_a) vtbl_a = tgt;
            else if (!vtbl_b) vtbl_b = tgt;
        }
        if (!fn_set_seed && ctor_buf[i] == 0xE8u && i > 0x50u) {
            fn_set_seed = dec_rel32(fn_scope_ctor + i + 5u, ctor_buf + i + 1u);
        }
    }
    if (!vtbl_a || !vtbl_b || !fn_set_seed) return false;

    uint8_t seed_buf[0x90u]{};
    if (!perf_hook::SafeReadBytes(fn_set_seed, seed_buf, sizeof(seed_buf))) return false;
    uint32_t c0 = 0u, c1 = 0u, c2 = 0u, c3 = 0u;
    for (size_t i = 6u; i + 6u <= sizeof(seed_buf); ++i) {
        if (!c0 && seed_buf[i] == 0xB9u && seed_buf[i - 6u] == 0x69u && seed_buf[i - 5u] == 0xC3u) {
            std::memcpy(&c0, seed_buf + i + 1u, 4u);
        }
        if (!c1 && seed_buf[i] == 0x81u && seed_buf[i + 1u] == 0xC2u) {
            std::memcpy(&c1, seed_buf + i + 2u, 4u);
        }
        if (seed_buf[i] == 0x69u && seed_buf[i + 1u] == 0xC8u) {
            if (!c2) std::memcpy(&c2, seed_buf + i + 2u, 4u);
            else if (!c3) std::memcpy(&c3, seed_buf + i + 2u, 4u);
        }
    }
    if (!c0 || !c1 || !c2 || !c3) return false;

    uint32_t sv = c0;
    sv = ((sv >> 8u) ^ sv) + c1;
    sv = (sv << 8u) ^ sv;
    sv = sv * c2;
    sv = (sv >> 8u) ^ sv;
    sv = sv * c3;
    sv = (sv >> 8u) ^ sv;

    // 8. Verify fn_dist fixed-point squared norm constants so inline math is 100% verified
    uint8_t dist_buf[0x40u]{};
    bool dist_ok = false;
    if (perf_hook::SafeReadBytes(fn_dist, dist_buf, sizeof(dist_buf))) {
        bool has_k1 = false, has_k2 = false, has_k3 = false;
        for (size_t i = 0u; i + 8u <= sizeof(dist_buf); ++i) {
            if (dist_buf[i] == 0xBEu && dist_buf[i + 1u] == 0x33u && dist_buf[i + 2u] == 0xF3u &&
                dist_buf[i + 3u] == 0x04u && dist_buf[i + 4u] == 0xB5u) {
                has_k1 = true;
            }
            if (dist_buf[i] == 0x66u && dist_buf[i + 1u] == 0xE6u && dist_buf[i + 2u] == 0x09u &&
                dist_buf[i + 3u] == 0x6Au && dist_buf[i + 4u] == 0x01u && dist_buf[i + 5u] == 0x00u &&
                dist_buf[i + 6u] == 0x00u && dist_buf[i + 7u] == 0x00u) {
                has_k2 = true;
            }
            if (dist_buf[i] == 0x09u && dist_buf[i + 1u] == 0xE1u && dist_buf[i + 2u] == 0xD1u &&
                dist_buf[i + 3u] == 0xC6u && dist_buf[i + 4u] == 0x11u && dist_buf[i + 5u] == 0x6Bu &&
                dist_buf[i + 6u] == 0xF1u && dist_buf[i + 7u] == 0x29u) {
                has_k3 = true;
            }
        }
        dist_ok = has_k1 && has_k2 && has_k3;
    }

    g_fsfa_gal_pool_slot    = gal_pool_slot;
    g_fsfa_null_gal_slot    = null_gal_slot;
    g_fsfa_gamestate_slot   = gamestate_slot;
    g_fsfa_script_prof_flag = reinterpret_cast<const uint8_t*>(script_prof_va);
    g_fsfa_prng_file_str    = reinterpret_cast<const char*>(prng_file_va);
    g_fsfa_prng_line        = prng_line;
    g_fsfa_fn_prng          = reinterpret_cast<FnFsfaPrng>(fn_prng);
    g_fsfa_fn_dist          = reinterpret_cast<FnFsfaDist>(fn_dist);
    g_fsfa_fn_scope_dtor    = reinterpret_cast<FnEventScopeDtor>(fn_scope_dtor);
    g_fsfa_scope_vtbl_a     = vtbl_a;
    g_fsfa_scope_vtbl_b     = vtbl_b;
    g_fsfa_scope_seed_a     = sv;
    g_fsfa_off_fleet_sys_id = off_fleet_sys_id;
    g_fsfa_off_act_def      = off_act_def;
    g_fsfa_off_def_mode     = off_def_mode;
    g_fsfa_off_def_trig     = off_def_trig;
    g_fsfa_off_stars_ptr    = off_stars_ptr;
    g_fsfa_off_stars_cnt    = off_stars_cnt;
    g_fsfa_off_act_root     = off_act_root;
    g_fsfa_off_act_from     = off_act_from;
    g_fsfa_off_act_prev     = off_act_prev;
    g_fsfa_off_out_status   = off_out_status;
    g_fsfa_off_out_sys_id   = off_out_sys_id;
    g_fsfa_dist_inline_ok   = dist_ok;
    g_fsfa_ready            = true;
    return true;
}

thread_local uint32_t t_fsfa_depth = 0u;

struct FsfaDepthGuard {
    FsfaDepthGuard() noexcept { ++t_fsfa_depth; }
    ~FsfaDepthGuard() noexcept { --t_fsfa_depth; }
};

void __fastcall DetourFindSystemFleetAction(uint8_t* action, const uint8_t* fleet) {
    if (!g_fsfa_ready || !action || !fleet || t_fsfa_depth != 0u ||
        *g_fsfa_script_prof_flag != 0u || !stellaris_sim::IsScriptProfilerOffExport()) {
        g_orig_find_sys_fleet_act(action, fleet);
        return;
    }

    const uint8_t* const action_def = *reinterpret_cast<const uint8_t* const*>(action + g_fsfa_off_act_def);
    if (!action_def) {
        g_orig_find_sys_fleet_act(action, fleet);
        return;
    }

    const uint8_t        mode    = action_def[g_fsfa_off_def_mode];
    const uint8_t* const trigger = *reinterpret_cast<const uint8_t* const*>(action_def + g_fsfa_off_def_trig);
    if (!trigger || mode > 1u) {
        g_orig_find_sys_fleet_act(action, fleet);
        return;
    }

    const uint8_t* const gamestate = *reinterpret_cast<const uint8_t* const*>(g_fsfa_gamestate_slot);
    const uint8_t* const null_gal  = *reinterpret_cast<const uint8_t* const*>(g_fsfa_null_gal_slot);
    if (!gamestate || !null_gal) {
        g_orig_find_sys_fleet_act(action, fleet);
        return;
    }

    const int32_t num_stars = *reinterpret_cast<const int32_t*>(gamestate + g_fsfa_off_stars_cnt);
    if (num_stars <= 0) {
        *reinterpret_cast<uint32_t*>(action + g_fsfa_off_out_status) = 0u;
        return;
    }

    const uint32_t* const stars_ptr = *reinterpret_cast<const uint32_t* const*>(gamestate + g_fsfa_off_stars_ptr);
    if (!stars_ptr) {
        g_orig_find_sys_fleet_act(action, fleet);
        return;
    }

    FsfaDepthGuard depth_guard;

    const uint8_t* const gal_pool    = *reinterpret_cast<const uint8_t* const*>(g_fsfa_gal_pool_slot);
    const uint8_t* const gal_entries = gal_pool ? *reinterpret_cast<const uint8_t* const*>(gal_pool + 0x18u) : nullptr;
    const uint32_t       gal_cap     = gal_pool ? *reinterpret_cast<const uint32_t*>(gal_pool + 0x20u) : 0u;
    const uint32_t       null_gal_id = *reinterpret_cast<const uint32_t*>(null_gal + 0x08u);

    // Build exact bit-identical LightEventScope matching 0x429770 + action root/from/prev
    LightEventScope sc;
    uint8_t* const sc_p = sc.ptr();
    stellaris_common::InitLightScopeBase(sc_p, g_fsfa_scope_vtbl_a, g_fsfa_scope_vtbl_b, g_fsfa_scope_seed_a);
    *reinterpret_cast<uint64_t*>(sc_p + 0x08u)  = 0x80ULL;
    *reinterpret_cast<uintptr_t*>(sc_p + 0x30u) = *reinterpret_cast<const uintptr_t*>(action + g_fsfa_off_act_root); // +0x30 root
    *reinterpret_cast<uintptr_t*>(sc_p + 0x38u) = *reinterpret_cast<const uintptr_t*>(action + g_fsfa_off_act_from); // +0x38 from
    *reinterpret_cast<uintptr_t*>(sc_p + 0x40u) = reinterpret_cast<uintptr_t>(action + g_fsfa_off_act_prev);         // +0x40 prev

    const uintptr_t trig_vt     = *reinterpret_cast<const uintptr_t*>(trigger);
    const uintptr_t trig_v2     = *reinterpret_cast<const uintptr_t*>(trig_vt + 0x10u);
    const uintptr_t trig_v3     = *reinterpret_cast<const uintptr_t*>(trig_vt + 0x18u);
    const bool      is_fast_and = (g_addr_trig_eval_prof != 0u &&
                                   trig_v2 == g_addr_trig_eval_prof &&
                                   IsAndTriggerFnAddr(trig_v3));
    const auto      fn_trig_v2  = reinterpret_cast<FnFsfaTrigEvalV2>(trig_v2);

    auto eval_sys = [&](uint32_t sys_id, bool sys_valid) noexcept -> bool {
        *reinterpret_cast<uint64_t*>(sc_p + 0x08u) = 0x80ULL;
        *reinterpret_cast<uint32_t*>(sc_p + 0x10u) = sys_id;
        *reinterpret_cast<uint64_t*>(sc_p + 0x14u) = 0ULL;
        *reinterpret_cast<uint64_t*>(sc_p + 0x1Cu) = 0ULL;
        if (is_fast_and && sys_valid) [[likely]] {
            return stellaris_sim::FastEvalAndDirectKnownValid(trigger, sc_p) != 0u;
        }
        return fn_trig_v2(trigger, sc_p) != 0u;
    };

    bool     found    = false;
    uint32_t found_id = 0u;

    if (mode == 0u) {
        // Mode 0 (find_closest_system): test sorted[0], then pop up to 64 via 4-ary min-heap
        // on (dist, orig_idx), then finish with a distance-pruned scan preserving stable_sort order.
        const uint32_t origin_handle = *reinterpret_cast<const uint32_t*>(fleet + g_fsfa_off_fleet_sys_id);
        const uint8_t* origin_sys    = null_gal;
        FsfaResolveGalObjFast(gal_entries, gal_cap, null_gal, origin_handle, origin_sys);

        const uint8_t* const origin_coord = FsfaGetGalObjCoordSlow(origin_sys);
        const int64_t        ox           = *reinterpret_cast<const int64_t*>(origin_coord + 0x08u);
        const int64_t        oy           = *reinterpret_cast<const int64_t*>(origin_coord + 0x10u);

        const uintptr_t cached_vt  = g_fsfa_coord_vtbl.load(std::memory_order_acquire);
        const int32_t   cached_off = g_fsfa_coord_off.load(std::memory_order_relaxed);

        thread_local std::vector<FsfaDistEntry> tls_dist_entries;
        const size_t n = static_cast<size_t>(num_stars);
        tls_dist_entries.resize(n);
        FsfaDistEntry* const entries = tls_dist_entries.data();

        size_t  min_pos  = 0u;
        int64_t min_dist = 0LL;

        for (size_t i = 0u; i < n; ++i) {
            if (i + 4u < n && gal_entries) {
                const uint32_t ph   = stars_ptr[i + 4u];
                const uint32_t pidx = ph & 0x00FFFFFFu;
                if (pidx < gal_cap) {
                    const uint8_t* const pobj = *reinterpret_cast<const uint8_t* const*>(
                        gal_entries + static_cast<size_t>(pidx) * 16u + 8u);
                    if (pobj) {
                        _mm_prefetch(reinterpret_cast<const char*>(pobj), _MM_HINT_T0);
                        if (cached_vt != 0u) {
                            _mm_prefetch(reinterpret_cast<const char*>(pobj + 0x28u + cached_off), _MM_HINT_T0);
                        }
                    }
                }
            }

            const uint8_t* sys = null_gal;
            const bool sys_valid = FsfaResolveGalObjFast(gal_entries, gal_cap, null_gal, stars_ptr[i], sys);
            const uint8_t* const coord = (cached_vt != 0u &&
                                          *reinterpret_cast<const uintptr_t*>(sys + 0x28u) == cached_vt)
                                             ? (sys + 0x28u + cached_off)
                                             : FsfaGetGalObjCoordSlow(sys);
            const int64_t dx   = ox - *reinterpret_cast<const int64_t*>(coord + 0x08u);
            const int64_t dy   = oy - *reinterpret_cast<const int64_t*>(coord + 0x10u);
            const int64_t dist = FsfaCalcSqDist(dx, dy);

            const uint32_t sid = sys_valid ? stars_ptr[i] : null_gal_id;
            entries[i] = {dist, (static_cast<uint32_t>(i) << 1u) | (sys_valid ? 1u : 0u), sid};
            if (i == 0u || dist < min_dist) {
                min_dist = dist;
                min_pos  = i;
            }
        }

        const FsfaDistEntry first_e = entries[min_pos];
        if (eval_sys(first_e.sys_id, (first_e.idx_valid & 1u) != 0u)) {
            found    = true;
            found_id = first_e.sys_id;
        } else if (n > 1u) {
            size_t rem = n - 1u;
            entries[min_pos] = entries[rem];
            FsfaBuildMinHeap4(entries, rem);

            constexpr size_t kHeapPopBudget = 64u;
            const size_t pop_limit = (rem < kHeapPopBudget) ? rem : kHeapPopBudget;
            for (size_t k = 0u; k < pop_limit; ++k) {
                const FsfaDistEntry top = entries[0];
                --rem;
                if (rem > 0u) {
                    entries[0] = entries[rem];
                    FsfaSiftDown4(entries, rem, 0u);
                }
                if (eval_sys(top.sys_id, (top.idx_valid & 1u) != 0u)) {
                    found    = true;
                    found_id = top.sys_id;
                    break;
                }
            }

            if (!found && rem > 0u) {
                bool          has_best = false;
                FsfaDistEntry best_e{};
                for (size_t i = 0u; i < rem; ++i) {
                    const FsfaDistEntry& e = entries[i];
                    if (has_best && !FsfaEntryLess(e, best_e)) {
                        continue;
                    }
                    if (eval_sys(e.sys_id, (e.idx_valid & 1u) != 0u)) {
                        has_best = true;
                        best_e   = e;
                    }
                }
                if (has_best) {
                    found    = true;
                    found_id = best_e.sys_id;
                }
            }
        }
    } else {
        // Mode 1 (find_random_system): exact Fisher-Yates PRNG sequence via lazy 16-probe sparse swaps.
        struct FsfaSwapPatch {
            int32_t  pos;
            uint32_t val;
        };
        constexpr int32_t kSparseLimit = 16;
        FsfaSwapPatch patches[kSparseLimit];
        int32_t patch_cnt = 0;

        auto read_sparse = [&](int32_t pos) noexcept -> uint32_t {
            for (int32_t p = patch_cnt - 1; p >= 0; --p) {
                if (patches[p].pos == pos) return patches[p].val;
            }
            return stars_ptr[pos];
        };

        auto write_sparse = [&](int32_t pos, uint32_t val) noexcept {
            for (int32_t p = patch_cnt - 1; p >= 0; --p) {
                if (patches[p].pos == pos) {
                    patches[p].val = val;
                    return;
                }
            }
            patches[patch_cnt++] = {pos, val};
        };

        int32_t rem = num_stars;
        const int32_t sparse_steps = (num_stars < kSparseLimit) ? num_stars : kSparseLimit;
        for (int32_t step = 0; step < sparse_steps; ++step) {
            const int32_t  r             = g_fsfa_fn_prng(g_fsfa_prng_file_str, g_fsfa_prng_line);
            const int32_t  pick          = r % rem;
            const uint32_t picked_handle = read_sparse(pick);
            const int32_t  last_pos      = rem - 1;
            if (pick != last_pos) {
                const uint32_t back_val = read_sparse(last_pos);
                write_sparse(pick, back_val);
            }
            --rem;

            uint32_t sys_id = 0u;
            const bool sys_valid = FsfaResolveGalObjIdFast(gal_entries, gal_cap, null_gal_id, picked_handle, sys_id);
            if (eval_sys(sys_id, sys_valid)) {
                found    = true;
                found_id = sys_id;
                break;
            }
        }

        if (!found && rem > 0) {
            thread_local std::vector<uint32_t> tls_rand_buf;
            tls_rand_buf.resize(static_cast<size_t>(rem));
            uint32_t* const buf = tls_rand_buf.data();
            std::memcpy(buf, stars_ptr, static_cast<size_t>(rem) * sizeof(uint32_t));
            for (int32_t p = 0; p < patch_cnt; ++p) {
                if (patches[p].pos < rem) {
                    buf[patches[p].pos] = patches[p].val;
                }
            }
            while (rem > 0) {
                const int32_t  r             = g_fsfa_fn_prng(g_fsfa_prng_file_str, g_fsfa_prng_line);
                const int32_t  pick          = r % rem;
                const uint32_t picked_handle = buf[pick];
                --rem;
                buf[pick] = buf[rem];

                uint32_t sys_id = 0u;
                const bool sys_valid = FsfaResolveGalObjIdFast(gal_entries, gal_cap, null_gal_id, picked_handle, sys_id);
                if (eval_sys(sys_id, sys_valid)) {
                    found    = true;
                    found_id = sys_id;
                    break;
                }
            }
        }
    }

    // Teardown LightEventScope only if trigger evaluation populated dynamic extra data
    stellaris_common::TeardownLightScope(sc, g_fsfa_fn_scope_dtor);

    *reinterpret_cast<uint32_t*>(action + g_fsfa_off_out_status) = 0u;
    if (found) {
        *reinterpret_cast<uint32_t*>(action + g_fsfa_off_out_sys_id) = found_id;
    }
}

} // namespace

void InstallLateGameExtAccel(uintptr_t host_base, const LateGameExtConfig& cfg) {
    if (!host_base) return;
    g_host_base = host_base;
    const auto& s = stellaris_sigs::g_sigs;
    g_country_hi_delta = s.off_country_hi_delta;
    g_ship_alive_vslot = s.off_ship_alive_vslot ? s.off_ship_alive_vslot : 0x318u;

    g_country_pool_slot    = s.rva_country_pool_ptr        ? (host_base + s.rva_country_pool_ptr)        : 0u;
    g_null_country_slot    = s.rva_null_country_ptr        ? (host_base + s.rva_null_country_ptr)        : 0u;
    g_fleet_pool_slot      = s.rva_fleet_pool_ptr          ? (host_base + s.rva_fleet_pool_ptr)          : 0u;
    g_null_fleet_slot      = s.rva_null_fleet_ptr          ? (host_base + s.rva_null_fleet_ptr)          : 0u;
    g_planet_sys_pool_slot = s.rva_planet_sys_pool_ptr     ? (host_base + s.rva_planet_sys_pool_ptr)     : 0u;
    g_null_planet_sys_slot = s.rva_null_planet_sys_ptr     ? (host_base + s.rva_null_planet_sys_ptr)     : 0u;
    g_popgroup_pool_slot   = s.rva_popgroup_pool_ptr       ? (host_base + s.rva_popgroup_pool_ptr)       : 0u;
    g_null_popgroup_slot   = s.rva_null_popgroup_ptr       ? (host_base + s.rva_null_popgroup_ptr)       : 0u;
    g_pool0_slot           = s.rva_resolve_scobj_pool0_ptr ? (host_base + s.rva_resolve_scobj_pool0_ptr) : 0u;
    g_null0_slot           = s.rva_resolve_scobj_null0_ptr ? (host_base + s.rva_resolve_scobj_null0_ptr) : 0u;
    g_ship_pool_slot       = s.rva_ship_pool_ptr           ? (host_base + s.rva_ship_pool_ptr)           : 0u;
    g_null_ship_slot       = s.rva_null_ship_ptr           ? (host_base + s.rva_null_ship_ptr)           : 0u;
    g_gal_pool_slot        = s.rva_galactic_obj_db         ? (host_base + s.rva_galactic_obj_db)         : 0u;
    g_null_gal_slot        = s.rva_invalid_galactic_obj    ? (host_base + s.rva_invalid_galactic_obj)    : 0u;
    g_mod_def_db_slot      = s.rva_pop_mod_global_ptr      ? (host_base + s.rva_pop_mod_global_ptr)
                           : (s.rva_mod_def_db_ptr         ? (host_base + s.rva_mod_def_db_ptr)          : 0u);
    g_mod_def_cnt_slot     = s.rva_mod_def_db_cnt          ? (host_base + s.rva_mod_def_db_cnt)          : 0u;
    g_gamerules_slot       = s.rva_gamerules_ptr           ? (host_base + s.rva_gamerules_ptr)           : 0u;
    g_calc_speed_scale_va  = s.rva_calc_speed_scale_ptr    ? (host_base + s.rva_calc_speed_scale_ptr)    : 0u;
    g_addr_and_trig_eval   = s.rva_and_trigger_eval        ? (host_base + s.rva_and_trigger_eval)        : 0u;
    g_addr_trig_eval_prof  = s.rva_trigger_eval_profiled   ? (host_base + s.rva_trigger_eval_profiled)   : 0u;
    g_addr_has_mod_trig    = s.rva_has_modifier_trig_fn    ? (host_base + s.rva_has_modifier_trig_fn)    : 0u;
    g_addr_scope_vtbl_a       = s.rva_event_scope_vtbl_a      ? (host_base + s.rva_event_scope_vtbl_a)      : 0u;
    g_addr_scope_vtbl_b       = s.rva_event_scope_vtbl_b      ? (host_base + s.rva_event_scope_vtbl_b)      : 0u;
    g_addr_icf_ret_true       = s.rva_icf_ret_true_fn         ? (host_base + s.rva_icf_ret_true_fn)         : 0u;
    g_addr_ship_is_alive      = s.rva_ship_is_alive           ? (host_base + s.rva_ship_is_alive)           : 0u;
    g_addr_check_mod_val_trig = s.rva_check_mod_val_trig_fn   ? (host_base + s.rva_check_mod_val_trig_fn)   : 0u;

    g_fn_event_scope_dtor = s.rva_event_scope_dtor_fn
        ? reinterpret_cast<FnEventScopeDtor>(host_base + s.rva_event_scope_dtor_fn)
        : nullptr;
    g_fn_event_scope_assign = s.rva_event_scope_assign_fn
        ? reinterpret_cast<FnEventScopeAssign>(host_base + s.rva_event_scope_assign_fn)
        : nullptr;
    g_fn_event_scope_isvalid = s.rva_event_scope_isvalid_fn
        ? reinterpret_cast<FnEventScopeIsValid>(host_base + s.rva_event_scope_isvalid_fn)
        : nullptr;
    g_fn_cmod_keys_push = s.rva_cmod_keys_push
        ? reinterpret_cast<FnCModKeysPush>(host_base + s.rva_cmod_keys_push)
        : nullptr;
    g_fn_cmod_vals_push = s.rva_cmod_vals_push_fn
        ? reinterpret_cast<FnCModValsPush>(host_base + s.rva_cmod_vals_push_fn)
        : nullptr;

    uint32_t installed = 0u;

    if (cfg.enable_pop_group_count &&
        g_country_pool_slot && g_null_country_slot &&
        g_planet_sys_pool_slot && g_null_planet_sys_slot &&
        g_popgroup_pool_slot && g_null_popgroup_slot &&
        g_pool0_slot && g_null0_slot) {
        if (s.rva_collect_pop_groups_fn) {
            DecodeCollectPopGroupHelpers(host_base + s.rva_collect_pop_groups_fn);
            if (InstallExtDetour("STELLARIS_R5_CollectPopGroups", host_base,
                                 s.rva_collect_pop_groups_fn, s.near_collect_pop_groups_fn,
                                 &DetourCollectPopGroupsInScope,
                                 &g_orig_collect_pop_groups)) {
                ++installed;
            }
        }
        if (s.rva_count_pop_group_fn && g_addr_and_trig_eval &&
            g_addr_scope_vtbl_a && g_addr_scope_vtbl_b && g_orig_collect_pop_groups) {
            if (InstallExtDetour("STELLARIS_R5_CountPopGroup", host_base,
                                 s.rva_count_pop_group_fn, s.near_count_pop_group_fn,
                                 &DetourCountPopGroupGetCount,
                                 &g_orig_count_pop_group)) {
                ++installed;
            }
        }
        if (s.rva_any_owned_pop_group_fn && s.near_any_owned_pop_group_fn >= 5u &&
            g_fleet_pool_slot && g_null_fleet_slot &&
            g_ship_pool_slot && g_null_ship_slot &&
            g_addr_scope_vtbl_a && g_addr_scope_vtbl_b &&
            g_fn_event_scope_assign && g_fn_event_scope_dtor) {
            if (InstallExtDetour("STELLARIS_R5_AnyOwnedShipStream", host_base,
                                 s.rva_any_owned_pop_group_fn, s.near_any_owned_pop_group_fn,
                                 &DetourAnyOwnedShipEval,
                                 &g_orig_any_owned_ship)) {
                ++installed;
            }
        }
    }

    // GetNumResearchableTechs + AnyGalaxyPlanet + HasModifier + Pure-Asm ResolveScopeObject
    if (cfg.enable_tech_and_mod_trig) {
        if (s.rva_num_researchable_techs_fn) {
            DecodeNumResearchableTechsHelper(host_base + s.rva_num_researchable_techs_fn);
        }
        if (InstallExtDetour("STELLARIS_R7b_NumResearchableTechs", host_base,
                             s.rva_num_researchable_techs_fn, s.near_num_researchable_techs_fn,
                             &DetourGetNumResearchableTechs,
                             &g_orig_num_researchable_techs)) {
            ++installed;
        }
        if (s.rva_tech_check_potential_fn && s.near_tech_check_potential_fn >= 5u) {
            g_tech_check_pot_fast_ok = VerifyTechCheckPotentialLayout(host_base + s.rva_tech_check_potential_fn);
            if (InstallExtDetour("STELLARIS_R7b_TechCheckPotential", host_base,
                                 s.rva_tech_check_potential_fn, s.near_tech_check_potential_fn,
                                 &DetourTechCheckPotential,
                                 &g_orig_tech_check_potential)) {
                ++installed;
            }
        }
        if (s.rva_any_galaxy_planet_fn) {
            DecodeAnyGalaxyPlanetHelpers(host_base + s.rva_any_galaxy_planet_fn);
        }
        if (g_addr_trig_eval_prof && g_addr_has_mod_trig && g_addr_and_trig_eval) {
            if (InstallExtDetour("STELLARIS_R7b_AnyGalaxyPlanet", host_base,
                                 s.rva_any_galaxy_planet_fn, s.near_any_galaxy_planet_fn,
                                 &DetourAnyGalaxyPlanetEval,
                                 &g_orig_any_galaxy_planet)) {
                ++installed;
            }
        }
        if (g_pool0_slot && g_null0_slot &&
            g_country_pool_slot && g_null_country_slot &&
            g_popgroup_pool_slot && g_null_popgroup_slot &&
            g_gal_pool_slot && g_null_gal_slot) {
            if (InstallExtDetour("STELLARIS_R7b_HasModifierTrig", host_base,
                                 s.rva_has_modifier_trig_fn, s.near_has_modifier_trig_fn,
                                 &DetourHasModifierTrigEval,
                                 &g_orig_has_modifier_trig)) {
                ++installed;
            }
        }
        if (s.rva_resolve_scobj_fn && s.rva_resolve_scobj_abort_fn) {
            if (InstallResolveScObjAsmStub(host_base + s.rva_resolve_scobj_fn,
                                           g_pool0_slot, g_null0_slot,
                                           g_ship_pool_slot, g_null_ship_slot,
                                           host_base + s.rva_resolve_scobj_abort_fn)) {
                ++installed;
            }
        }
    }

    if (cfg.enable_gamerules_cache) {
        if (InstallExtDetour("STELLARIS_R8b_RulesHasBorders", host_base,
                             s.rva_rules_has_borders_fn, s.near_rules_has_borders_fn,
                             &DetourRulesHasBorders,
                             &g_orig_rules_has_borders)) {
            ++installed;
        }
        if (InstallExtDetour("STELLARIS_R8b_RulesUncappedHab", host_base,
                             s.rva_rules_uncapped_hab_fn, s.near_rules_uncapped_hab_fn,
                             &DetourRulesUncappedHab,
                             &g_orig_rules_uncapped_hab)) {
            ++installed;
        }
        if (InstallExtDetour("STELLARIS_R8b_RulesFollowIdeo", host_base,
                             s.rva_rules_follow_ideo_fn, s.near_rules_follow_ideo_fn,
                             &DetourRulesFollowIdeo,
                             &g_orig_rules_follow_ideo)) {
            ++installed;
        }
        if (s.rva_gamerule_eval_fn && s.near_gamerule_eval_fn >= 5u) {
            g_gamerule_eval_fast_ok = VerifyGameRuleEvalLayout(host_base + s.rva_gamerule_eval_fn);
            if (InstallExtDetour("STELLARIS_Ext_GameRuleEval", host_base,
                                 s.rva_gamerule_eval_fn, s.near_gamerule_eval_fn,
                                 &DetourGameRuleEval,
                                 &g_orig_gamerule_eval)) {
                ++installed;
            }
        }
    }

    if (cfg.enable_prereqs_and_civic) {
        if (InstallExtDetour("STELLARIS_R12_HasPrereqs", host_base,
                             s.rva_tech_has_prereqs_fn, s.near_tech_has_prereqs_fn,
                             &DetourHasPrereqs,
                             &g_orig_has_prereqs)) {
            ++installed;
        }
        if (g_country_pool_slot && g_null_country_slot) {
            if (InstallExtDetour("STELLARIS_R12_HasValidCivic", host_base,
                                 s.rva_has_valid_civic_trig_fn, s.near_has_valid_civic_trig_fn,
                                 &DetourHasValidCivicEval,
                                 &g_orig_has_valid_civic)) {
                ++installed;
            }
        }
    }

    if (cfg.enable_trait_sse2) {
        if (g_country_pool_slot && g_null_country_slot) {
            if (InstallExtDetour("STELLARIS_R13_HasTraitA", host_base,
                                 s.rva_has_trait_a_trig_fn, s.near_has_trait_a_trig_fn,
                                 &DetourHasTraitAEval,
                                 &g_orig_has_trait_a)) {
                ++installed;
            }
        }
        if (InstallExtDetour("STELLARIS_R13_HasTraitB", host_base,
                             s.rva_has_trait_b_trig_fn, s.near_has_trait_b_trig_fn,
                             &DetourHasTraitBEval,
                             &g_orig_has_trait_b)) {
            ++installed;
        }
    }

    if (cfg.enable_path_and_hostile) {
        if (s.rva_reconstruct_subpaths_fn &&
            DecodeReconstructSubpathsHelpers(host_base + s.rva_reconstruct_subpaths_fn)) {
            if (InstallExtDetour("STELLARIS_R14_ReconstructSubpaths", host_base,
                                 s.rva_reconstruct_subpaths_fn, s.near_reconstruct_subpaths_fn,
                                 &DetourReconstructSubpaths,
                                 &g_orig_reconstruct_subpaths)) {
                ++installed;
            }
        }
        if (s.rva_cloak_det_lookup_fn) {
            g_fn_hostile_cloak_det = reinterpret_cast<FnHostileCloakDet>(host_base + s.rva_cloak_det_lookup_fn);
        }
        if (s.rva_country_is_hostile_alt_fn) {
            g_fn_hostile_is_hostile = reinterpret_cast<FnHostileIsHostile>(host_base + s.rva_country_is_hostile_alt_fn);
        }
        if (s.rva_has_hostile_fleet_fn) {
            DecodeHasHostileFleetHelpers(host_base + s.rva_has_hostile_fleet_fn);
            if (InstallExtDetour("STELLARIS_R14_HasHostileFleet", host_base,
                                 s.rva_has_hostile_fleet_fn, s.near_has_hostile_fleet_fn,
                                 &DetourHasHostileFleetFor,
                                 &g_orig_has_hostile_fleet)) {
                ++installed;
            }
        }
    }

    if (cfg.enable_main_micro_opts) {
        if (InstallExtDetour("STELLARIS_R15_NeedsHullRegen", host_base,
                             s.rva_needs_hull_regen_fn, s.near_needs_hull_regen_fn,
                             &DetourNeedsHullRegen,
                             &g_orig_needs_hull_regen)) {
            ++installed;
        }
        if (g_mod_def_db_slot && g_fn_cmod_keys_push && g_fn_cmod_vals_push) {
            if (InstallExtDetour("STELLARIS_R15_AddModScaled2", host_base,
                                 s.rva_add_mod_scaled2_fn, s.near_add_mod_scaled2_fn,
                                 &DetourAddModScaled2,
                                 &g_orig_add_mod_scaled2)) {
                ++installed;
            }
        }
        if (g_calc_speed_scale_va && g_mod_def_db_slot) {
            if (InstallExtDetour("STELLARIS_R15_CalcSpeed", host_base,
                                 s.rva_calc_speed_fn, s.near_calc_speed_fn,
                                 &DetourCalcSpeed,
                                 &g_orig_calc_speed)) {
                ++installed;
            }
        }
        if (g_ship_pool_slot && g_null_ship_slot) {
            if (InstallExtDetour("STELLARIS_R15_FleetFlagScan", host_base,
                                 s.rva_fleet_flag_scan_fn, s.near_fleet_flag_scan_fn,
                                 &DetourFleetFlagScan,
                                 &g_orig_fleet_flag_scan)) {
                ++installed;
            }
        }
        if (g_country_pool_slot && g_null_country_slot) {
            if (InstallExtDetour("STELLARIS_R15_FleetInactive", host_base,
                                 s.rva_fleet_inactive_fn, s.near_fleet_inactive_fn,
                                 &DetourFleetInactive,
                                 &g_orig_fleet_inactive)) {
                ++installed;
            }
        }
        if (s.rva_mark_dirty_xchg_site) {
            if (InstallMarkDirtyXchgStub(host_base + s.rva_mark_dirty_xchg_site)) {
                ++installed;
            }
        }
    }

    if (cfg.enable_army_and_pop_mod) {
        if (g_addr_scope_vtbl_a && g_addr_scope_vtbl_b) {
            if (InstallExtDetour("STELLARIS_R16_ArmyCanSpawn", host_base,
                                 s.rva_army_can_spawn_fn, s.near_army_can_spawn_fn,
                                 &DetourArmyCanSpawn,
                                 &g_orig_army_can_spawn)) {
                ++installed;
            }
        }
        if (s.rva_pop_mod_extract_fn && g_mod_def_db_slot && g_gamerules_slot &&
            DecodePopModExtractHelpers(host_base + s.rva_pop_mod_extract_fn)) {
            if (InstallExtDetour("STELLARIS_R16_PopModExtract", host_base,
                                 s.rva_pop_mod_extract_fn, s.near_pop_mod_extract_fn,
                                 &DetourPopModExtract,
                                 &g_orig_pop_mod_extract)) {
                ++installed;
            }
        }
    }

    // CRandom::GenerateBulk 4-way ILP CBRNG + ShipCombatWorker & FleetCombatFindTargetsWorker hoist/prefetch
    if (cfg.enable_main_micro_opts) {
        if (s.rva_rand_gen_bulk_fn && s.near_rand_gen_bulk_fn >= 5u &&
            DecodeRandGenBulkGlobals(host_base + s.rva_rand_gen_bulk_fn)) {
            if (InstallExtDetour("STELLARIS_Rand_GenBulk4x", host_base,
                                 s.rva_rand_gen_bulk_fn, s.near_rand_gen_bulk_fn,
                                 &DetourRandGenBulk,
                                 &g_orig_rand_gen_bulk)) {
                ++installed;
            }
        }
        if (s.rva_ship_combat_worker_fn && s.near_ship_combat_worker_fn >= 5u &&
            s.rva_ship_upd_combat_fn &&
            DecodeShipCombatWorkerHelpers(host_base + s.rva_ship_combat_worker_fn,
                                          host_base + s.rva_ship_upd_combat_fn)) {
            if (InstallExtDetour("STELLARIS_ShipCombat_WorkerFast", host_base,
                                 s.rva_ship_combat_worker_fn, s.near_ship_combat_worker_fn,
                                 &DetourShipCombatWorker,
                                 &g_orig_ship_combat_worker)) {
                ++installed;
            }
        }
        if (s.rva_fc_find_worker_fn && s.near_fc_find_worker_fn >= 5u &&
            DecodeFcFindTargetsWorkerHelpers(host_base + s.rva_fc_find_worker_fn)) {
            if (InstallExtDetour("STELLARIS_FcFindTargets_WorkerFast", host_base,
                                 s.rva_fc_find_worker_fn, s.near_fc_find_worker_fn,
                                 &DetourFcFindTargetsWorker,
                                 &g_orig_fc_find_worker)) {
                ++installed;
            }
        }
        if (s.rva_find_sys_fleet_act_fn && s.near_find_sys_fleet_act_fn >= 5u &&
            DecodeFindSystemFleetActionHelpers(host_base + s.rva_find_sys_fleet_act_fn)) {
            if (InstallExtDetour("STELLARIS_FindSystemFleetAction_Fast", host_base,
                                 s.rva_find_sys_fleet_act_fn, s.near_find_sys_fleet_act_fn,
                                 &DetourFindSystemFleetAction,
                                 &g_orig_find_sys_fleet_act)) {
                ++installed;
            }
        }
    }

    g_hooks_installed.store(installed, std::memory_order_release);
}

void NotifyDailyTick() {
    g_local_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ship_daily_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_any_ship_cache_populated.store(0u, std::memory_order_relaxed);
}

void NotifySessionReset() {
    g_local_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ship_daily_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_any_ship_cache_populated.store(0u, std::memory_order_relaxed);
    g_country_tech_pot_tbl.ResetAll();
    for (uint32_t i = 0u; i < kTechBitsetMaxTechs; ++i) {
        g_tech_ptr_by_id[i].store(nullptr, std::memory_order_release);
        g_tech_tier_by_id[i].store(0, std::memory_order_release);
    }
    for (uint32_t t = 0u; t < kTechBitsetFastTiers; ++t) {
        for (uint32_t w = 0u; w < kTechBitsetWords; ++w) {
            g_global_tier_bits[t][w].store(0ULL, std::memory_order_release);
        }
    }
    g_has_tier_gt16.store(0u, std::memory_order_release);
}

LateGameExtStats GetLateGameExtStats() {
    LateGameExtStats st{};
    st.hooks_installed  = g_hooks_installed.load(std::memory_order_acquire);
    st.r5_pop_fast_hits = g_stat_r5.val.load(std::memory_order_relaxed);
    st.r7b_hits         = g_stat_r7b.val.load(std::memory_order_relaxed);
    st.r8b_hits         = g_stat_r8b.val.load(std::memory_order_relaxed);
    st.r12_hits         = g_stat_r12.val.load(std::memory_order_relaxed);
    st.r13_hits         = g_stat_r13.val.load(std::memory_order_relaxed);
    st.r14_hits         = g_stat_r14.val.load(std::memory_order_relaxed);
    st.r15_hits         = g_stat_r15.val.load(std::memory_order_relaxed);
    st.r16_hits         = g_stat_r16.val.load(std::memory_order_relaxed);
    return st;
}

int32_t FindPtr64Sse2ForTest(const uint64_t* arr, int32_t count, uint64_t target) {
    return FindPtr64Sse2Impl(arr, count, target);
}

void ReverseU32InPlaceForTest(uint32_t* arr, int32_t count) {
    if (!arr || count <= 1) return;
    int32_t lo = 0;
    int32_t hi = count - 1;
    while (lo < hi) {
        const uint32_t tmp = arr[lo];
        arr[lo] = arr[hi];
        arr[hi] = tmp;
        ++lo;
        --hi;
    }
}

bool HasMod40BloomCheckForTest(const uint8_t* entries40, int32_t count, const void* target) {
    if (!entries40 || count <= 0) return false;
    if (count >= 16) {
        std::vector<eng::algo::Bitset256> bloom_storage(1u);
        eng::algo::Bitset256& bloom = bloom_storage[0];
        const uint8_t* p = entries40 + 8u;
        for (int32_t i = 0; i < count; ++i) {
            Mod40BloomAdd(bloom, *reinterpret_cast<const void* const*>(p));
            p += 40u;
        }
        if (!Mod40BloomMayContain(bloom, target)) return false;
    }
    return ScanMod40Unrolled(entries40, count, target);
}

void PopModExtract9ForTest(const int32_t* keys,
                           const int64_t* vals16_as_i64pair,
                           int32_t count,
                           int64_t out9[9]) {
    ExtractPopMod9Raw(keys, vals16_as_i64pair, count, out9);
}

int32_t CountResearchableTechsBitsetForTest(const int32_t* a_tech_ids,
                                            const int32_t* a_tech_tiers,
                                            int32_t a_count,
                                            const uint8_t* b_owned_flags,
                                            const uint8_t* b_can_research_flags,
                                            int32_t max_tech_id,
                                            uint8_t count_tiers) {
    if (!a_tech_ids || !a_tech_tiers || a_count <= 0) return 0;

    uint64_t word_mask[2u]{};
    uint64_t all_bits[kTechBitsetWords]{};
    std::vector<uint64_t> tier_bits(static_cast<size_t>(kTechBitsetFastTiers) * kTechBitsetWords, 0ULL);
    std::vector<int32_t>  tier_by_id(kTechBitsetMaxTechs, 0);
    int32_t  extra_idx[kTechBitsetMaxExtra]{};
    uint32_t extra_cnt        = 0u;
    uint32_t max_tier_present = 0u;
    bool     has_tier_gt16    = false;
    bool     has_overflow     = false;

    for (int32_t i = 0; i < a_count; ++i) {
        const int32_t tier = a_tech_tiers[i];
        if (tier <= 0) continue;
        const int32_t tid = a_tech_ids[i];
        if (tid < 0 || static_cast<uint32_t>(tid) >= kTechBitsetMaxTechs) {
            if (extra_cnt >= kTechBitsetMaxExtra) {
                has_overflow = true;
                break;
            }
            extra_idx[extra_cnt++] = i;
            continue;
        }
        const uint32_t utid = static_cast<uint32_t>(tid);
        const uint32_t word = utid >> 6u;
        const uint64_t bit  = 1ULL << (utid & 63u);
        if ((all_bits[word] & bit) != 0ULL) {
            if (extra_cnt >= kTechBitsetMaxExtra) {
                has_overflow = true;
                break;
            }
            extra_idx[extra_cnt++] = i;
            continue;
        }
        all_bits[word] |= bit;
        word_mask[word >> 6u] |= (1ULL << (word & 63u));
        tier_by_id[utid] = tier;
        if (static_cast<uint32_t>(tier) <= kTechBitsetFastTiers) {
            tier_bits[static_cast<size_t>(tier - 1) * kTechBitsetWords + word] |= bit;
            if (static_cast<uint32_t>(tier) > max_tier_present) {
                max_tier_present = static_cast<uint32_t>(tier);
            }
        } else {
            has_tier_gt16 = true;
        }
    }

    if (has_overflow) {
        int32_t sum = 0;
        for (int32_t i = 0; i < a_count; ++i) {
            const int32_t tier = a_tech_tiers[i];
            if (tier <= 0) continue;
            const int32_t tid = a_tech_ids[i];
            const bool owned = (b_owned_flags && tid >= 0 && tid < max_tech_id)
                                   ? (b_owned_flags[tid] != 0u)
                                   : false;
            if (owned) continue;
            const bool ok = (b_can_research_flags && tid >= 0 && tid < max_tech_id)
                                ? (b_can_research_flags[tid] != 0u)
                                : false;
            if (ok) {
                sum += (count_tiers != 0u) ? tier : 1;
            }
        }
        return sum;
    }

    uint64_t known[kTechBitsetWords]{};
    uint64_t pass[kTechBitsetWords]{};
    int32_t sum = 0;

    for (uint32_t half = 0u; half < 2u; ++half) {
        uint64_t wmask = word_mask[half];
        while (wmask != 0ULL) {
            unsigned long wbit = 0u;
            _BitScanForward64(&wbit, wmask);
            wmask &= (wmask - 1ULL);
            const uint32_t w     = (half << 6u) | static_cast<uint32_t>(wbit);
            const uint64_t a_all = all_bits[w];
            uint64_t missing = a_all & ~known[w];
            while (missing != 0ULL) {
                unsigned long bit_idx = 0u;
                _BitScanForward64(&bit_idx, missing);
                const uint64_t bit = 1ULL << bit_idx;
                missing &= (missing - 1ULL);
                const int32_t tid = static_cast<int32_t>((w << 6u) | static_cast<uint32_t>(bit_idx));
                const bool owned = (b_owned_flags && tid < max_tech_id)
                                       ? (b_owned_flags[tid] != 0u)
                                       : false;
                if (!owned && b_can_research_flags && tid < max_tech_id && b_can_research_flags[tid] != 0u) {
                    pass[w] |= bit;
                }
                known[w] |= bit;
            }
            const uint64_t hit = a_all & pass[w];
            if (hit != 0ULL) {
                if (count_tiers == 0u) {
                    sum += static_cast<int32_t>(PopCount64Swar(hit));
                } else if (!has_tier_gt16) {
                    for (uint32_t t = 1u; t <= max_tier_present; ++t) {
                        const uint64_t th = hit & tier_bits[static_cast<size_t>(t - 1u) * kTechBitsetWords + w];
                        if (th != 0ULL) {
                            sum += static_cast<int32_t>(t * PopCount64Swar(th));
                        }
                    }
                } else {
                    uint64_t rem = hit;
                    while (rem != 0ULL) {
                        unsigned long bidx = 0u;
                        _BitScanForward64(&bidx, rem);
                        rem &= (rem - 1ULL);
                        const uint32_t utid = (w << 6u) | static_cast<uint32_t>(bidx);
                        sum += tier_by_id[utid];
                    }
                }
            }
        }
    }

    for (uint32_t e = 0u; e < extra_cnt; ++e) {
        const int32_t idx  = extra_idx[e];
        const int32_t tid  = a_tech_ids[idx];
        const int32_t tier = a_tech_tiers[idx];
        const bool owned = (b_owned_flags && tid >= 0 && tid < max_tech_id)
                               ? (b_owned_flags[tid] != 0u)
                               : false;
        if (!owned && b_can_research_flags && tid >= 0 && tid < max_tech_id && b_can_research_flags[tid] != 0u) {
            sum += (count_tiers != 0u) ? tier : 1;
        }
    }
    return sum;
}

} // namespace stellaris_lgext

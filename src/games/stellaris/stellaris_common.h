#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "hook_util.h"

namespace stellaris_common {

// Cache-Line-Isolated Cold Telemetry Counter (GLOBAL-ONLY: never stack or TLS!)
struct alignas(64) ColdStatCounter {
    std::atomic<uint64_t> val{0u};
};

// Coarse 4096-call flush for non-leaf / cold hooks onto dedicated alignas(64) counters.
__forceinline void BumpStatCold4096(ColdStatCounter& dst, uint32_t& tls_acc) noexcept {
    const uint32_t n = ++tls_acc;
    if (n == 1u) {
        dst.val.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 4097u) {
        dst.val.fetch_add(4096u, std::memory_order_relaxed);
        tls_acc = 1u;
    }
}

// Baseline x86-64 Hash & Bitwise Primitives (Zero POPCNT / AVX instructions)
__forceinline uint64_t MixHash64(uint64_t x) noexcept {
    x ^= x >> 33u;
    x *= 0xFF51AFD7ED558CCDULL;
    x ^= x >> 33u;
    x *= 0xC4CEB9FE1A85EC53ULL;
    x ^= x >> 33u;
    return x;
}

__forceinline uint64_t SplitMix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

__forceinline uint32_t Fnv1a32U32(uint32_t h, uint32_t v) noexcept {
    h = (h ^ (v & 0xFFu)) * 0x01000193u;
    h = (h ^ ((v >> 8u) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((v >> 16u) & 0xFFu)) * 0x01000193u;
    h = (h ^ (v >> 24u)) * 0x01000193u;
    return h;
}

__forceinline uint32_t Fnv1a32U32(uint32_t v) noexcept {
    return Fnv1a32U32(0x811C9DC5u, v);
}

__forceinline uint32_t Fnv1a32U64(uint32_t h, uint64_t v) noexcept {
    h = (h ^ static_cast<uint32_t>(v & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 8u) & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 16u) & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 24u) & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 32u) & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 40u) & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 48u) & 0xFFu)) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>((v >> 56u) & 0xFFu)) * 0x01000193u;
    return h;
}

__forceinline uint32_t Fnv1a32U64(uint64_t v) noexcept {
    return Fnv1a32U64(0x811C9DC5u, v);
}

// Pure SWAR 64-bit popcount (baseline x86-64 SSE2 safe, zero hardware POPCNT).
__forceinline uint32_t PopCount64Swar(uint64_t x) noexcept {
    x -= (x >> 1u) & 0x5555555555555555ULL;
    x = (x & 0x3333333333333333ULL) + ((x >> 2u) & 0x3333333333333333ULL);
    x = (x + (x >> 4u)) & 0x0F0F0F0F0F0F0F0FULL;
    return static_cast<uint32_t>((x * 0x0101010101010101ULL) >> 56u);
}

// SEH-Safe POD Reader & Clausewitz Generational Object Pool Resolvers
template <typename T>
inline bool SafeReadPod(uintptr_t addr, T& out) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "SafeReadPod requires trivially copyable T");
    if (!addr) return false;
    return perf_hook::SafeReadBytes(addr, &out, sizeof(T));
}

__forceinline const uint8_t* ResolvePoolHitOnly(uintptr_t pool_slot,
                                                uint32_t handle_id,
                                                uint32_t obj_id_off) noexcept {
    if (!pool_slot) return nullptr;
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(pool_slot);
    if (!pool) return nullptr;
    const uint32_t idx = handle_id & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + 0x20u);
    if (idx >= cap) return nullptr;
    const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(pool + 0x18u);
    if (!entries) return nullptr;
    const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(
        entries + static_cast<size_t>(idx) * 16u + 8u);
    if (obj && *reinterpret_cast<const uint32_t*>(obj + obj_id_off) == handle_id) {
        return obj;
    }
    return nullptr;
}

__forceinline const uint8_t* ResolvePoolObj(uintptr_t pool_slot,
                                            uint32_t handle_id,
                                            uint32_t obj_id_off,
                                            uintptr_t null_slot) noexcept {
    const uint8_t* hit = ResolvePoolHitOnly(pool_slot, handle_id, obj_id_off);
    if (hit) return hit;
    return null_slot ? *reinterpret_cast<const uint8_t* const*>(null_slot) : nullptr;
}

// Lightweight Stack / TLS CEventScope Storage (Exact 0x170B POD, alignas(8))
struct alignas(8) LightEventScope {
    uint8_t raw[0x170u]{};

    __forceinline uint8_t*       bytes() noexcept       { return raw; }
    __forceinline const uint8_t* bytes() const noexcept { return raw; }
    __forceinline uint8_t*       ptr() noexcept         { return raw; }
    __forceinline const uint8_t* ptr() const noexcept   { return raw; }
};
static_assert(sizeof(LightEventScope) == 0x170u, "LightEventScope must match 0x170B CEventScope layout");
static_assert(alignof(LightEventScope) == 8u, "LightEventScope must remain 8-byte aligned");

__forceinline void InitLightScopeBase(uint8_t* buf,
                                      uintptr_t vtbl_a,
                                      uintptr_t vtbl_b,
                                      uint32_t seed_a = 0xE5F10AFAu) noexcept {
    if (!buf) return;
    const uintptr_t self_va    = reinterpret_cast<uintptr_t>(buf);
    const uint64_t  z          = 0ULL;
    const uint64_t  minus1_hi  = 0xFFFFFFFF00000000ULL;
    const uint64_t  seed_q     = static_cast<uint64_t>(seed_a);
    const uint64_t  inline_ptr = static_cast<uint64_t>(self_va + 0x88u);
    const uint64_t  cap4_cnt0  = 4ULL;

    std::memcpy(buf + 0x00u, &vtbl_a, 8u);
    std::memcpy(buf + 0x08u, &z, 8u);          // scope_type = 0
    std::memcpy(buf + 0x10u, &z, 8u);          // obj_id = 0, +0x14 = 0
    std::memcpy(buf + 0x18u, &z, 8u);          // +0x18..+0x1F
    std::memcpy(buf + 0x20u, &minus1_hi, 8u);  // +0x20 = 0, +0x24 = -1
    std::memcpy(buf + 0x28u, &z, 8u);
    std::memcpy(buf + 0x30u, &self_va, 8u);
    std::memcpy(buf + 0x38u, &self_va, 8u);
    std::memcpy(buf + 0x40u, &self_va, 8u);
    std::memcpy(buf + 0x48u, &z, 8u);
    std::memcpy(buf + 0x50u, &z, 8u);
    std::memcpy(buf + 0x58u, &z, 8u);
    std::memcpy(buf + 0x60u, &z, 8u);
    std::memcpy(buf + 0x68u, &seed_q, 8u);     // +0x68 seed_a, +0x6C seed_b = 0
    std::memcpy(buf + 0x70u, &vtbl_b, 8u);     // CSmallArray vtbl
    std::memcpy(buf + 0x78u, &inline_ptr, 8u); // inline data ptr
    std::memcpy(buf + 0x80u, &cap4_cnt0, 8u);  // cap = 4, cnt = 0
    std::memcpy(buf + 0x168u, &z, 8u);         // flags = 0
}

__forceinline bool IsSimpleEventScopeFast(const uint8_t* sc) noexcept {
    if (!sc) return false;
    uintptr_t p0 = 0u, p1 = 0u, p2 = 0u, p3 = 0u;
    int32_t arr_cnt = 0;
    std::memcpy(&p0, sc + 0x48u, sizeof(p0));
    std::memcpy(&p1, sc + 0x50u, sizeof(p1));
    std::memcpy(&p2, sc + 0x58u, sizeof(p2));
    std::memcpy(&p3, sc + 0x60u, sizeof(p3));
    std::memcpy(&arr_cnt, sc + 0x84u, sizeof(arr_cnt));
    return ((p0 | p1 | p2 | p3) == 0u) && (arr_cnt == 0);
}

__forceinline void TeardownLightScope(uint8_t* buf,
                                      void(__fastcall* dtor_fn)(void*)) noexcept {
    if (!buf || !dtor_fn) return;
    uintptr_t p0 = 0u, p1 = 0u, p2 = 0u, p3 = 0u;
    uintptr_t arr_ptr = 0u;
    int32_t arr_cnt = 0;
    std::memcpy(&p0, buf + 0x48u, sizeof(p0));
    std::memcpy(&p1, buf + 0x50u, sizeof(p1));
    std::memcpy(&p2, buf + 0x58u, sizeof(p2));
    std::memcpy(&p3, buf + 0x60u, sizeof(p3));
    std::memcpy(&arr_ptr, buf + 0x78u, sizeof(arr_ptr));
    std::memcpy(&arr_cnt, buf + 0x84u, sizeof(arr_cnt));
    const uintptr_t expected_inline = reinterpret_cast<uintptr_t>(buf + 0x88u);
    if (((p0 | p1 | p2 | p3) != 0u) || (arr_cnt != 0) || (arr_ptr != expected_inline)) {
        dtor_fn(buf);
    }
}

__forceinline void TeardownLightScope(LightEventScope& sc,
                                      void(__fastcall* dtor_fn)(void*)) noexcept {
    TeardownLightScope(sc.raw, dtor_fn);
}

// 1e5 Fixed-Point Modifier Definition Clamping (bit 5 -> [0, 100000])
__forceinline int64_t ClampMod1e5(int64_t val, const uint8_t* mod_def_db, int32_t mod_id) noexcept {
    if (!mod_def_db || mod_id < 0) return val;
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(
        mod_def_db + static_cast<size_t>(mod_id) * 0xB0u + 0xA8u);
    if ((flags >> 5u) & 1u) {
        if (val < 0LL) return 0LL;
        if (val > 100000LL) return 100000LL;
    }
    return val;
}

} // namespace stellaris_common

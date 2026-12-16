#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include "stellaris_threadpool.h"
#include "stellaris_sigs.h"
#include "stellaris_sim_accel.h"
#include "hook_util.h"
#include "os_tune.h"
#include "fpu_guard.h"
#include "threadpool_tamer.h"
#include "shadow_soa.h"
#include "waitpkg_wait.h"
#include "async_log.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

namespace stellaris_tp {

namespace {

ThreadPoolConfig g_cfg{};
uint32_t         g_log_ch = eng::log::kInvalidChannel;

uint32_t g_off_task_impl      = 0u;
uint32_t g_off_task_state     = 0u;
uint32_t g_off_worker_prio    = 0u;
uint32_t g_off_lane_scouting  = 0u;
uint32_t g_off_lane_global    = 0u;

using FnTaskWait         = void(__fastcall*)(const void* task);
using FnTaskGroupWaitAll = void(__fastcall*)(uint8_t* group);
using FnTaskTryRunInline = uint8_t(__fastcall*)(void* task);
using FnTaskPtrRelease   = void(__fastcall*)(void** task_slot);
using FnTaskExecV2       = void(__fastcall*)(void* fn_obj);
using FnWorkerEntry      = uint64_t(__fastcall*)(void* worker_ctx);
using FnWorkerTryPop     = uint8_t(__fastcall*)(void* worker_ctx, void** out_task);
using FnQueueTryPop      = uint8_t(__fastcall*)(void* queue_ptr, void** out_task);
using FnWorkerWake       = void(__fastcall*)(void* lane_ptr, int32_t wake_all);
using FnAddWorkers       = void(__fastcall*)(void* mgr, int32_t count, int32_t prio);

FnTaskWait         g_orig_task_wait         = nullptr;
FnTaskGroupWaitAll g_orig_task_group_wait   = nullptr;
FnTaskTryRunInline g_fn_task_try_run_inline = nullptr;
FnTaskPtrRelease   g_fn_task_ptr_release    = nullptr;
FnWorkerEntry      g_orig_worker_entry      = nullptr;
FnWorkerTryPop     g_orig_try_pop           = nullptr;
FnQueueTryPop      g_fn_localq_try_pop      = nullptr;
FnWorkerWake       g_fn_worker_wake         = nullptr;
FnWorkerWake       g_orig_worker_wake       = nullptr;
FnAddWorkers       g_orig_add_workers       = nullptr;

alignas(64) std::atomic<uint64_t> g_wait_calls{0};
alignas(64) std::atomic<uint64_t> g_wait_fast_hits{0};
alignas(64) std::atomic<uint64_t> g_wait_spin_hits{0};
alignas(64) std::atomic<uint64_t> g_wait_yield_loops{0};
alignas(64) std::atomic<uint64_t> g_fast_pop_hits{0};
alignas(64) std::atomic<uint64_t> g_waitpkg_spins{0};
alignas(64) std::atomic<uint32_t> g_in_daily_tick{0};
alignas(64) std::atomic<uint64_t> g_last_work_tsc{0};
constexpr int32_t kMaxLaneScouts = 1;

struct alignas(64) PaddedLaneHold {
    std::atomic<int32_t> count{0};
};

PaddedLaneHold                     g_lane_holding[3]{};
alignas(64) std::atomic<uintptr_t> g_lane_ptrs[3]{};

struct LaneHoldGuard {
    std::atomic<int32_t>* counter      = nullptr;
    volatile long*        scouting_ptr = nullptr;
    LaneHoldGuard() noexcept = default;
    bool TryAcquire(std::atomic<int32_t>& c, volatile long* lane_scouting, int32_t max_scouts) noexcept {
        int32_t cur = c.load(std::memory_order_relaxed);
        while (cur < max_scouts) {
            if (c.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                counter = &c;
                if (lane_scouting) {
                    _InterlockedIncrement(lane_scouting);
                    scouting_ptr = lane_scouting;
                }
                return true;
            }
        }
        return false;
    }
    ~LaneHoldGuard() noexcept {
        if (scouting_ptr) {
            _InterlockedDecrement(scouting_ptr);
        }
        if (counter) {
            counter->fetch_sub(1, std::memory_order_release);
        }
    }
    LaneHoldGuard(const LaneHoldGuard&) = delete;
    LaneHoldGuard& operator=(const LaneHoldGuard&) = delete;
};

uint64_t g_tsc_per_us                  = 3500ULL;
uint64_t g_spin_hold_perf_tsc          = 0ULL;
uint64_t g_recent_work_window_tsc      = 0ULL;
uint64_t g_last_work_update_stride_tsc = 0ULL;
bool     g_has_waitpkg                 = false;

thread_local bool     t_is_ecore_worker    = false;
thread_local uint64_t t_last_work_tsc      = 0ULL;
thread_local uint32_t t_wait_calls_acc     = 0u;
thread_local uint32_t t_wait_fast_hits_acc = 0u;
thread_local uint32_t t_fast_pop_hits_acc  = 0u;
thread_local uint32_t t_waitpkg_spins_acc  = 0u;

__forceinline void BatchIncCounter(uint32_t& acc, uint32_t delta, std::atomic<uint64_t>& global) noexcept {
    acc += delta;
    if (acc >= 64u) {
        global.fetch_add(acc, std::memory_order_relaxed);
        acc = 0u;
    }
}

std::atomic<uint32_t> g_pinned_perf{0};
std::atomic<uint32_t> g_pinned_eff{0};
std::atomic<uint32_t> g_normal_worker_seq{0};
std::atomic<uint32_t> g_high_worker_seq{0};
uint32_t              g_perf_normal_slots = 7u;
std::atomic<int32_t>  g_norm_orig{0};
std::atomic<int32_t>  g_norm_clamped{0};
std::atomic<int32_t>  g_low_orig{0};
std::atomic<int32_t>  g_low_clamped{0};

bool g_wait_hooked        = false;
bool g_scout_hooked       = false;
bool g_fast_pop_enabled   = false;
bool g_wake_fn_hooked     = false;
bool g_worker_hooked      = false;
bool g_add_workers_hooked = false;

uint64_t CalibrateTscPerUs() noexcept {
    LARGE_INTEGER freq{}, q0{}, q1{};
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) return 3500ULL;
    QueryPerformanceCounter(&q0);
    const uint64_t t0 = __rdtsc();
    const int64_t target_qpc = q0.QuadPart + (freq.QuadPart / 500LL);
    do {
        _mm_pause();
        QueryPerformanceCounter(&q1);
    } while (q1.QuadPart < target_qpc);
    const uint64_t t1 = __rdtsc();
    const double us = static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000000.0 /
                      static_cast<double>(freq.QuadPart);
    if (us <= 10.0 || t1 <= t0) return 3500ULL;
    const uint64_t per_us = static_cast<uint64_t>(static_cast<double>(t1 - t0) / us);
    return std::clamp<uint64_t>(per_us, 1000ULL, 10000ULL);
}

inline bool HasQueuedItems(const volatile int32_t* head, const volatile int32_t* tail) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(*head) - static_cast<uint32_t>(*tail)) > 0;
}

inline void RecordPoolWorkTimestamp(uint64_t now) noexcept {
    t_last_work_tsc = now;
    const uint64_t prev = g_last_work_tsc.load(std::memory_order_relaxed);
    if (now > prev && (now - prev) >= g_last_work_update_stride_tsc) {
        g_last_work_tsc.store(now, std::memory_order_relaxed);
    }
}

// Stellaris lane->slots (stride 0xA0, state byte at +0x98, 1 == SLEEPING)
inline bool HasSleepingWorker(const uint8_t* lane) noexcept {
    const int32_t count = *reinterpret_cast<const volatile int32_t*>(lane + 0x18);
    if (count <= 0 || count > 256) return false;
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(lane);
    if (!slots) return false;
    for (int32_t i = 0; i < count; ++i) {
        if (*reinterpret_cast<const volatile uint8_t*>(
                slots + static_cast<size_t>(i) * 0xA0u + 0x98u) == 1u) {
            return true;
        }
    }
    return false;
}

// WorkerWake (0x01CFD500): avoids N-mutex broadcast storm when all lane workers are active.
void __fastcall DetourWorkerWake(void* lane_ptr, int32_t wake_all) {
    if (wake_all != 0 || !lane_ptr) {
        g_orig_worker_wake(lane_ptr, wake_all);
        return;
    }
    std::atomic_thread_fence(std::memory_order_seq_cst);
    const auto* lane = reinterpret_cast<const uint8_t*>(lane_ptr);
    const int32_t count = *reinterpret_cast<const volatile int32_t*>(lane + 0x18u);
    if (count <= 0 || count > 256) {
        return;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(lane);
    if (!slots) return;

    for (int32_t i = 0; i < count; ++i) {
        if (*reinterpret_cast<const volatile uint8_t*>(
                slots + static_cast<size_t>(i) * 0xA0u + 0x98u) == 1u) {
            // At least one worker is genuinely sleeping: let original wake ONLY that 1 slot.
            g_orig_worker_wake(lane_ptr, 0);
            return;
        }
    }

    // Only skip broadcast when active >= count; when active < count preserve vanilla state=2
    // handoff so an in-transit sleeping worker can never miss a local-deque child task wake.
    const int32_t active = *reinterpret_cast<const volatile int32_t*>(lane + 0x80u);
    if (active >= count) {
        return;
    }
    g_orig_worker_wake(lane_ptr, 0);
}

// 1. Bounded Signal-Free CTask::Wait (Stellaris 0x0171BC0: impl=+0x10, state=+0x4C)
// NEVER uses infinite WaitOnAddress (workers write state=2/3 without signaling!).
void __fastcall DetourTaskWait(const void* task) {
    if (!task) return;
    const auto* impl = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task) + g_off_task_impl);
    if (!impl) return;

    BatchIncCounter(t_wait_calls_acc, 1u, g_wait_calls);
    const auto* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        BatchIncCounter(t_wait_fast_hits_acc, 1u, g_wait_fast_hits);
        return;
    }
    bool in_active_tick = (g_in_daily_tick.load(std::memory_order_relaxed) != 0u);
    if (!in_active_tick) {
        const uint64_t now_tsc = __rdtsc();
        const uint64_t last_w  = g_last_work_tsc.load(std::memory_order_relaxed);
        if (last_w != 0ULL && now_tsc >= last_w && (now_tsc - last_w) <= g_recent_work_window_tsc) {
            in_active_tick = true;
        }
    }
    eng::waitpkg::WaitByteRangeV2(
        state_ptr,
        2u,
        1u,
        g_tsc_per_us,
        in_active_tick,
        g_has_waitpkg,
        nullptr,
        nullptr,
        nullptr);
}

// CTaskGroup::WaitAll (0x1D08480): skips done tasks (state 2/3) and helps execute
// state == 0 DAG tasks inline via the 0x1D08510 claim-and-run sequence.
__forceinline bool TryClaimAndRunTaskInline(uint8_t* task) noexcept {
    if ((*reinterpret_cast<const uint8_t*>(task + 0x18u) & 1u) != 0u) {
        return false;
    }
    uint8_t* const impl = *reinterpret_cast<uint8_t* const*>(task + g_off_task_impl);
    if (!impl) return false;
    auto* const state_ptr = reinterpret_cast<volatile char*>(impl + g_off_task_state);
    if (*state_ptr != 0) return false;
    void* const fn_obj = *reinterpret_cast<void* const*>(impl + 0x38u);
    if (!fn_obj) return false;
    if (_InterlockedCompareExchange8(state_ptr, 1, 0) != 0) {
        return false;
    }
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(fn_obj);
    (*reinterpret_cast<const FnTaskExecV2*>(vt + 0x10u))(fn_obj);
    _InterlockedExchange8(state_ptr, 2);
    return true;
}

__forceinline void ReleaseCompletedGroupNode(uint8_t* group, uint8_t* node) noexcept {
    auto** const slot = reinterpret_cast<void**>(node + 0x70u);
    if (*slot != nullptr) {
        g_fn_task_ptr_release(slot);
        *slot = nullptr;
    }
    _InterlockedDecrement(reinterpret_cast<volatile LONG*>(group + 0x10u));
}

void __fastcall DetourTaskGroupWaitAll(uint8_t* group) {
    if (!group || !g_fn_task_ptr_release || !g_fn_task_try_run_inline) {
        g_orig_task_group_wait(group);
        return;
    }
    const uint8_t* const graph = *reinterpret_cast<const uint8_t* const*>(group + 8u);
    if (!graph) {
        g_orig_task_group_wait(group);
        return;
    }
    uint8_t* const* const nodes = *reinterpret_cast<uint8_t* const* const*>(graph + 0x70u);
    const int32_t         cnt   = *reinterpret_cast<const int32_t*>(graph + 0x7Cu);
    if (!nodes || cnt <= 0) {
        return;
    }

    for (int32_t i = 0; i < cnt; ++i) {
        uint8_t* const node = nodes[i];
        uint8_t* const task = *reinterpret_cast<uint8_t* const volatile*>(node + 0x70u);
        if (!task) continue;

        uint8_t* const impl = *reinterpret_cast<uint8_t* const*>(task + g_off_task_impl);
        if (impl) {
            BatchIncCounter(t_wait_calls_acc, 1u, g_wait_calls);
            const auto* const state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
            uint8_t st = *state_ptr;
            // Fast path: state == 2 (done) or 3 (destroyed) -> skip BOTH TryRunInline (0x171B60) and CTask::Wait!
            if (static_cast<uint8_t>(st - 2u) <= 1u) {
                BatchIncCounter(t_wait_fast_hits_acc, 1u, g_wait_fast_hits);
            } else {
                if (st == 0u) {
                    if (!TryClaimAndRunTaskInline(task)) {
                        if ((*reinterpret_cast<const uint8_t*>(task + 0x18u) & 1u) == 0u &&
                            *state_ptr == 0u) {
                            g_fn_task_try_run_inline(task);
                        }
                    }
                    st = *state_ptr;
                }

                // While waiting on a running (state == 1) task, scan ahead & wrap in [0..cnt)
                // to execute any remaining or newly-unlocked state == 0 DAG tasks in this group!
                if (static_cast<uint8_t>(st - 2u) > 1u) {
                    uint32_t empty_scans = 0u;
                    while (static_cast<uint8_t>(*state_ptr - 2u) > 1u) {
                        bool helped = false;
                        for (int32_t step = 1; step < cnt; ++step) {
                            const int32_t j = (i + step < cnt) ? (i + step) : (i + step - cnt);
                            uint8_t* const cand_node = nodes[j];
                            uint8_t* const cand_task = *reinterpret_cast<uint8_t* const volatile*>(cand_node + 0x70u);
                            if (!cand_task) continue;
                            if (TryClaimAndRunTaskInline(cand_task)) {
                                ReleaseCompletedGroupNode(group, cand_node);
                                helped = true;
                                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                                    break;
                                }
                            }
                        }
                        if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
                            break;
                        }
                        if (helped) {
                            empty_scans = 0u;
                            continue;
                        }
                        ++empty_scans;
                        const uint64_t slice_us = (empty_scans <= 1u) ? 25ULL
                                                : (empty_scans == 2u) ? 100ULL
                                                                      : 250ULL;
                        const uint64_t deadline = __rdtsc() + g_tsc_per_us * slice_us;
                        while (static_cast<uint8_t>(*state_ptr - 2u) > 1u && __rdtsc() < deadline) {
                            if (g_has_waitpkg) {
                                _umonitor(const_cast<uint8_t*>(state_ptr));
                                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
                                (void)_umwait(0u /* C0.2 */, deadline);
                            } else {
                                _mm_pause();
                            }
                        }
                        if (empty_scans >= 4u && static_cast<uint8_t>(*state_ptr - 2u) > 1u) {
                            SwitchToThread();
                        }
                    }
                }
            }
        } else {
            g_fn_task_try_run_inline(task);
            DetourTaskWait(task);
        }

        ReleaseCompletedGroupNode(group, node);
    }

    stellaris_sim::NotifyModifierBarrier();
}

bool DecodeTaskGroupWaitHelpers(uintptr_t fn_addr, uintptr_t expected_task_wait) noexcept {
    uint8_t b[0x70u]{};
    if (!perf_hook::SafeReadBytes(fn_addr, b, sizeof(b))) return false;
    if (b[0x42u] != 0xE8u || b[0x4Au] != 0xE8u || b[0x59u] != 0xE8u) return false;
    if (b[0x62u] != 0xF0u || b[0x63u] != 0x41u || b[0x64u] != 0xFFu ||
        b[0x65u] != 0x4Eu || b[0x66u] != 0x10u) {
        return false;
    }
    int32_t rel_try = 0, rel_wait = 0, rel_rel = 0;
    std::memcpy(&rel_try,  b + 0x43u, 4u);
    std::memcpy(&rel_wait, b + 0x4Bu, 4u);
    std::memcpy(&rel_rel,  b + 0x5Au, 4u);
    const uintptr_t va_try  = static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + 0x47u) + rel_try);
    const uintptr_t va_wait = static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + 0x4Fu) + rel_wait);
    const uintptr_t va_rel  = static_cast<uintptr_t>(static_cast<int64_t>(fn_addr + 0x5Eu) + rel_rel);
    if (expected_task_wait != 0u && va_wait != expected_task_wait) return false;
    g_fn_task_try_run_inline = reinterpret_cast<FnTaskTryRunInline>(va_try);
    g_fn_task_ptr_release    = reinterpret_cast<FnTaskPtrRelease>(va_rel);
    return true;
}

// TryPopOrSleep (0x1CFC500) + AtomicQueue::try_pop (0x016DC10); lane offsets:
// prio==2 -> +0x100, prio==1 -> +0x400, prio==0 -> +0x700 (stride 0x300).
__forceinline uint32_t SwizzleAtomicQueueIdx(uint32_t idx) noexcept {
    const uint32_t m = idx & 0x7FFFFu;
    const uint32_t d = ((m >> 3u) ^ m) & 7u;
    return m ^ d ^ (d << 3u);
}

__forceinline bool TryPopAtomicQueueBackoff(uint8_t* q, void** out_task) noexcept {
    auto* head_ptr = reinterpret_cast<const volatile int32_t*>(q);
    auto* tail_ptr = reinterpret_cast<volatile long*>(q + 0x40u);
    int32_t tail   = static_cast<int32_t>(*tail_ptr);
    uint32_t backoff = 1u;
    for (;;) {
        const int32_t head = *head_ptr;
        if (static_cast<int32_t>(head - tail) <= 0) {
            return false;
        }
        const long prev = _InterlockedCompareExchange(tail_ptr, static_cast<long>(tail + 1), static_cast<long>(tail));
        if (prev == static_cast<long>(tail)) {
            break;
        }
        for (uint32_t p = 0u; p < backoff; ++p) {
            _mm_pause();
        }
        if (backoff < 8u) backoff <<= 1u;
        tail = static_cast<int32_t>(*tail_ptr);
    }
    const uint32_t sw = SwizzleAtomicQueueIdx(static_cast<uint32_t>(tail));
    auto* slot = reinterpret_cast<volatile LONG64*>(q + 0x80u + static_cast<size_t>(sw) * 8u);
    LONG64 val = _InterlockedExchange64(slot, 0LL);
    while (val == 0LL) {
        _mm_pause();
        while (*slot == 0LL) {
            _mm_pause();
        }
        val = _InterlockedExchange64(slot, 0LL);
    }
    *out_task = reinterpret_cast<void*>(static_cast<uintptr_t>(val));
    return true;
}

__forceinline bool TryFastPopOnce(uint8_t* lane,
                                  uint8_t* local_q,
                                  uint8_t* global_q,
                                  const volatile int32_t* local_head,
                                  const volatile int32_t* local_tail,
                                  const volatile int32_t* glob_head,
                                  const volatile int32_t* glob_tail,
                                  void** out_task,
                                  bool in_hold) noexcept {
    if (!g_fast_pop_enabled || !global_q) return false;
    bool popped = false;
    if (HasQueuedItems(local_head, local_tail)) {
        *out_task = nullptr;
        popped = (g_fn_localq_try_pop(local_q, out_task) != 0u);
    }
    if (!popped && HasQueuedItems(glob_head, glob_tail)) {
        *out_task = nullptr;
        popped = TryPopAtomicQueueBackoff(global_q, out_task);
    }
    if (!popped) return false;

    if (g_spin_hold_perf_tsc > 0ULL) {
        RecordPoolWorkTimestamp(__rdtsc());
    }
    BatchIncCounter(t_fast_pop_hits_acc, 1u, g_fast_pop_hits);

    // Wake a sleeping peer if remaining queued tasks exceed other active scouts.
    // LaneHoldGuard accounts for itself in [lane + g_off_lane_scouting], so subtract 1 when in_hold.
    const int32_t rem = static_cast<int32_t>(static_cast<uint32_t>(*glob_head) - static_cast<uint32_t>(*glob_tail));
    if (rem > 0) {
        int32_t other_scouts = *reinterpret_cast<const volatile int32_t*>(lane + g_off_lane_scouting) - (in_hold ? 1 : 0);
        if (other_scouts < 0) other_scouts = 0;
        if (rem > other_scouts && HasSleepingWorker(lane)) {
            const int32_t wake_all = (rem >= 2 && other_scouts == 0) ? 1 : 0;
            g_fn_worker_wake(lane, wake_all);
        }
    }
    return true;
}

uint8_t __fastcall DetourWorkerTryPop(void* worker_ctx, void** out_task) {
    if (!worker_ctx || !out_task) {
        return g_orig_try_pop(worker_ctx, out_task);
    }

    auto* w   = reinterpret_cast<uint8_t*>(worker_ctx);
    auto* mgr = *reinterpret_cast<uint8_t**>(w);
    const int32_t prio = *reinterpret_cast<const int32_t*>(w + g_off_worker_prio);
    if (!mgr || prio < 0 || prio > 2) {
        return g_orig_try_pop(worker_ctx, out_task);
    }

    const uint32_t idx = (prio == 2) ? 0u : ((prio == 0) ? 2u : 1u);
    auto* lane       = mgr + 0x100u + static_cast<size_t>(idx) * 0x300u;
    if (g_lane_ptrs[idx].load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(lane)) {
        g_lane_ptrs[idx].store(reinterpret_cast<uintptr_t>(lane), std::memory_order_relaxed);
    }
    auto* local_q    = w + 0x100u;
    auto* global_hdr = *reinterpret_cast<uint8_t**>(lane + g_off_lane_global);
    auto* global_q   = global_hdr ? (global_hdr + 0x80u) : nullptr;

    const auto* stop_flag  = reinterpret_cast<const volatile uint8_t*>(w + 0x13u);
    const auto* local_head = reinterpret_cast<const volatile int32_t*>(local_q);
    const auto* local_tail = reinterpret_cast<const volatile int32_t*>(local_q + 0x40u);
    const auto* glob_head  = global_q ? reinterpret_cast<const volatile int32_t*>(global_q) : nullptr;
    const auto* glob_tail  = global_q ? reinterpret_cast<const volatile int32_t*>(global_q + 0x40u) : nullptr;

    // Fast path: zero `lock inc [lane + 0xC0]` when work is already visible in MESI-Shared state!
    if (g_fast_pop_enabled && global_q &&
        (HasQueuedItems(local_head, local_tail) || HasQueuedItems(glob_head, glob_tail)) &&
        TryFastPopOnce(lane, local_q, global_q, local_head, local_tail, glob_head, glob_tail, out_task, false)) {
        return 1u;
    }

    // On non-WAITPKG CPUs cap scouts to 1 to avoid PAUSE burn; on WAITPKG CPUs keep up to 4
    // (or min(norm_clamped, 10) on the normal lane during active ticks) warm in low-power C0.2.
    const auto* lane_active_ptr = reinterpret_cast<const volatile int32_t*>(lane + 0x80u);
    if (g_cfg.worker_spin_hold_us > 0u && global_q && *stop_flag != 2u) {
        const uint64_t enter_tsc = __rdtsc();
        auto is_hot = [&](uint64_t ts) noexcept -> bool {
            if (g_in_daily_tick.load(std::memory_order_relaxed) != 0u) return true;
            if (ts >= t_last_work_tsc && (ts - t_last_work_tsc) <= g_recent_work_window_tsc) return true;
            const uint64_t gw = g_last_work_tsc.load(std::memory_order_relaxed);
            return gw != 0ULL && ts >= gw && (ts - gw) <= g_recent_work_window_tsc;
        };
        int32_t lane_active = *lane_active_ptr;
        bool    hot         = is_hot(enter_tsc);
        int32_t max_scouts  = kMaxLaneScouts;
        if (g_has_waitpkg) {
            if (hot && idx == 1u) {
                const int32_t norm = g_norm_clamped.load(std::memory_order_relaxed);
                max_scouts = (norm > 0) ? std::min<int32_t>(norm, 10) : 4;
            } else {
                max_scouts = 4;
            }
        }
        if ((hot || lane_active > 0) &&
            g_lane_holding[idx].count.load(std::memory_order_relaxed) < max_scouts) {
            auto* lane_scouting = reinterpret_cast<volatile long*>(lane + g_off_lane_scouting);
            LaneHoldGuard guard;
            if (guard.TryAcquire(g_lane_holding[idx].count, lane_scouting, max_scouts)) {
                thread_local algo_core::AdaptiveSpinController t_spin_ctrl{};
                const uint64_t hard_cap_tsc    = (g_spin_hold_perf_tsc > 0ULL)
                                                     ? g_spin_hold_perf_tsc
                                                     : (350ULL * g_tsc_per_us);
                const uint64_t budget_tsc      = t_spin_ctrl.NextBudgetTsc(g_tsc_per_us, hard_cap_tsc, g_has_waitpkg);
                const uint64_t spin_deadline   = enter_tsc + budget_tsc;
                const uint64_t fast_phase_end  = enter_tsc + (200ULL * g_tsc_per_us);
                const uint64_t chunk25_tsc     = 25ULL * g_tsc_per_us;
                const uint64_t chunk100_tsc    = 100ULL * g_tsc_per_us;
                uint32_t       slow_rounds     = 0u;
                uint32_t       local_spins     = 0u;

                while (*stop_flag != 2u) {
                    if ((HasQueuedItems(local_head, local_tail) || HasQueuedItems(glob_head, glob_tail)) &&
                        TryFastPopOnce(lane, local_q, global_q, local_head, local_tail, glob_head, glob_tail, out_task, true)) {
                        const uint64_t hit_tsc = __rdtsc();
                        if (hit_tsc >= enter_tsc) {
                            t_spin_ctrl.RecordSuccess(hit_tsc - enter_tsc);
                        }
                        if (local_spins != 0u) {
                            BatchIncCounter(t_waitpkg_spins_acc, local_spins, g_waitpkg_spins);
                        }
                        return 1u;
                    }

                    const uint64_t now_tsc = __rdtsc();
                    lane_active = *lane_active_ptr;
                    hot         = is_hot(now_tsc);
                    if (!hot && lane_active <= 0) {
                        t_spin_ctrl.RecordTimeout();
                        break;
                    }
                    // Strictly enforce AdaptiveSpinController Ski-Rental horizon (capped by worker_spin_hold_us)
                    // on BOTH WAITPKG and non-WAITPKG CPUs so scouts never spin-burn through long serial phases.
                    if (static_cast<int64_t>(now_tsc - spin_deadline) >= 0) {
                        t_spin_ctrl.RecordTimeout();
                        break;
                    }

                    ++local_spins;
                    if (local_spins >= 64u) {
                        BatchIncCounter(t_waitpkg_spins_acc, local_spins, g_waitpkg_spins);
                        local_spins = 0u;
                    }

                    const bool in_fast_phase = static_cast<int64_t>(now_tsc - fast_phase_end) < 0;
                    if (in_fast_phase) {
                        // First 200 us: 25 us UMWAIT(C0.2) chunks (~50 ns wake on glob_head write)
                        if (g_has_waitpkg && glob_head) {
                            _umonitor(const_cast<int32_t*>(glob_head));
                            if (HasQueuedItems(local_head, local_tail) || HasQueuedItems(glob_head, glob_tail)) {
                                continue;
                            }
                            const uint64_t next_dl = now_tsc + chunk25_tsc;
                            uint64_t dl = (static_cast<int64_t>(next_dl - fast_phase_end) > 0)
                                              ? fast_phase_end
                                              : next_dl;
                            if (static_cast<int64_t>(dl - spin_deadline) > 0) {
                                dl = spin_deadline;
                            }
                            (void)_umwait(0u /* C0.2 */, dl);
                        } else {
                            for (int p = 0; p < 8; ++p) {
                                _mm_pause();
                            }
                        }
                    } else {
                        // Past 200 us with queues empty: 100 us UMWAIT(C0.2) + yield every 4 rounds
                        if (g_has_waitpkg && glob_head) {
                            _umonitor(const_cast<int32_t*>(glob_head));
                            if (HasQueuedItems(local_head, local_tail) || HasQueuedItems(glob_head, glob_tail)) {
                                continue;
                            }
                            const uint64_t next_dl = now_tsc + chunk100_tsc;
                            const uint64_t dl = (static_cast<int64_t>(next_dl - spin_deadline) > 0)
                                                    ? spin_deadline
                                                    : next_dl;
                            (void)_umwait(0u /* C0.2 */, dl);
                        } else {
                            for (int p = 0; p < 16; ++p) {
                                _mm_pause();
                            }
                        }
                        if ((++slow_rounds & 3u) == 0u) {
                            SwitchToThread();
                        }
                    }
                }
                if (local_spins != 0u) {
                    BatchIncCounter(t_waitpkg_spins_acc, local_spins, g_waitpkg_spins);
                }
            }
        }
    }

    const uint8_t keep = g_orig_try_pop(worker_ctx, out_task);
    if (keep && *out_task && g_spin_hold_perf_tsc > 0ULL) {
        RecordPoolWorkTimestamp(__rdtsc());
    }
    return keep;
}

// 3. WorkerEntry Hybrid P/E Core Soft Affinity (SetThreadSelectedCpuSets)
uint64_t __fastcall DetourWorkerEntry(void* worker_ctx) {
    eng::fpu::EnsureDeterministicMxcsr();
    if (g_cfg.pin_hybrid_cores && worker_ctx && eng::os::IsAsymmetricTopology()) {
        const int32_t prio = *reinterpret_cast<const int32_t*>(
            reinterpret_cast<const uint8_t*>(worker_ctx) + g_off_worker_prio);
        if (prio == 0) {
            t_is_ecore_worker = true;
            eng::os::SteerBackgroundThreadToEfficiencyCores();
            g_pinned_eff.fetch_add(1u, std::memory_order_relaxed);
        } else {
            // Separate prio == 2 (high) vs prio == 1 (normal) counters so high-priority
            // workers never consume normal simulation workers' P-core slots.
            const uint32_t seq = (prio == 2)
                                     ? g_high_worker_seq.fetch_add(1u, std::memory_order_relaxed)
                                     : g_normal_worker_seq.fetch_add(1u, std::memory_order_relaxed);
            if (seq < g_perf_normal_slots) {
                t_is_ecore_worker = false;
                eng::os::SteerSimThreadToPerfCores(false);
                g_pinned_perf.fetch_add(1u, std::memory_order_relaxed);
            } else {
                t_is_ecore_worker = true;
                eng::os::SteerBackgroundThreadToEfficiencyCores();
                g_pinned_eff.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    }
    return g_orig_worker_entry(worker_ctx);
}

// 4. AddWorkers Physical P-Core Cap (eliminates 49-thread oversubscription)
void __fastcall DetourAddWorkers(void* mgr, int32_t count, int32_t prio) {
    const auto& topo = eng::os::GetTopologyInfo();
    int32_t capped = count;

    if (prio == 0) {
        g_low_orig.store(count, std::memory_order_relaxed);
        if (g_cfg.low_worker_cap > 0) {
            capped = std::min(count, g_cfg.low_worker_cap);
        } else if (g_cfg.low_worker_cap == 0) {
            const int32_t auto_low = (topo.logical_cpus >= 12u) ? 4 : 2;
            capped = std::min(count, auto_low);
        }
        if (capped < 2 && count >= 2) capped = 2;
        g_low_clamped.store(capped, std::memory_order_relaxed);
    } else if (prio == 1) {
        g_norm_orig.store(count, std::memory_order_relaxed);
        if (g_cfg.normal_worker_cap > 0) {
            capped = std::min(count, g_cfg.normal_worker_cap);
        } else if (g_cfg.normal_worker_cap == 0) {
            uint32_t target = 6u;
            if (topo.is_hybrid_p_e && topo.perf_cpu_set_count >= 8u && topo.bg_cpu_set_count >= 8u) {
                // Large hybrid (e.g. 8P+16E): map (perf-1) P-cores + up to 4 E-cores (cap 12), leaving bulk E-cores free
                target = std::min<uint32_t>(
                    12u, (topo.perf_cpu_set_count - 1u) + std::min<uint32_t>(4u, topo.bg_cpu_set_count / 4u));
            } else if ((topo.is_hybrid_p_e || topo.is_asymmetric_l3) && topo.perf_cpu_set_count >= 4u) {
                // Reserve 1 P-Core for Main Thread so normal workers map 1:1 to P-Cores with zero E-Core stragglers
                target = std::clamp<uint32_t>(topo.perf_cpu_set_count - 1u, 3u, 12u);
            } else {
                const uint32_t phys = (topo.logical_cpus >= 8u) ? (topo.logical_cpus >> 1u) : topo.logical_cpus;
                target = std::clamp<uint32_t>(phys, 4u, 12u);
            }
            capped = std::min(count, static_cast<int32_t>(target));
        }
        const int32_t min_norm = ((topo.is_hybrid_p_e || topo.is_asymmetric_l3) && topo.perf_cpu_set_count == 4u) ? 3 : 4;
        if (capped < min_norm && count >= min_norm) capped = min_norm;
        g_norm_clamped.store(capped, std::memory_order_relaxed);
    }

    if (g_log_ch != eng::log::kInvalidChannel && capped != count) {
        char buf[160];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[TP  ] CTaskManager::AddWorkers(prio=%d): clamped %d -> %d workers",
                    prio, count, capped);
        eng::log::AppendLine(g_log_ch, buf);
    }
    g_orig_add_workers(mgr, capped, prio);
}

uint32_t g_parfor_grain_patched = 0u;

} // namespace

bool InitThreadPoolAccel(uintptr_t host_base, const ThreadPoolConfig& cfg, uint32_t log_ch) {
    g_cfg    = cfg;
    g_log_ch = log_ch;

    const auto& s = stellaris_sigs::g_sigs;
    g_off_task_impl     = s.off_task_impl;
    g_off_task_state    = s.off_task_state;
    g_off_worker_prio   = s.off_worker_prio;
    g_off_lane_scouting = s.off_lane_scouting;
    g_off_lane_global   = s.off_lane_global_hdr;

    g_wait_hooked        = false;
    g_scout_hooked       = false;
    g_fast_pop_enabled   = false;
    g_wake_fn_hooked     = false;
    g_worker_hooked      = false;
    g_add_workers_hooked = false;

    auto log_skip_offset = [&](const char* hook_name, const char* missing_desc) {
        if (g_log_ch != eng::log::kInvalidChannel) {
            char buf[224];
            _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                        "[THREADPOOL] skip %s: missing dynamic offset (%s)",
                        hook_name, missing_desc);
            eng::log::AppendLine(g_log_ch, buf);
        }
    };

    const auto& topo = eng::os::GetTopologyInfo();
    if (topo.perf_cpu_set_count >= 4u) {
        g_perf_normal_slots = topo.perf_cpu_set_count - 1u;
    }

    g_tsc_per_us                  = CalibrateTscPerUs();
    g_has_waitpkg                 = eng::waitpkg::HasWaitpkg();
    g_spin_hold_perf_tsc          = (cfg.worker_spin_hold_us > 0u)
                                        ? (static_cast<uint64_t>(cfg.worker_spin_hold_us) * g_tsc_per_us)
                                        : 0ULL;
    g_recent_work_window_tsc      = 5000ULL * g_tsc_per_us;
    g_last_work_update_stride_tsc = 250ULL * g_tsc_per_us;

    bool any_ok = false;

    if (cfg.task_wait_backoff && s.rva_task_wait && s.near_task_wait >= 5u) {
        if (g_off_task_impl == 0u || g_off_task_state == 0u) {
            log_skip_offset("CTask::Wait/CTaskGroup::WaitAll", "off_task_impl/off_task_state");
        } else {
            const uintptr_t addr = host_base + s.rva_task_wait;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_CTask_Wait",
                                              addr, s.near_task_wait, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourTaskWait), &orig)) {
                g_orig_task_wait = reinterpret_cast<FnTaskWait>(orig);
                g_wait_hooked = true;
                any_ok = true;
            }
            if (s.rva_task_group_wait_fn && s.near_task_group_wait_fn >= 5u) {
                const uintptr_t tg_addr = host_base + s.rva_task_group_wait_fn;
                if (DecodeTaskGroupWaitHelpers(tg_addr, addr)) {
                    const size_t tg_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(tg_addr), 24u, 14u);
                    void* tg_orig = nullptr;
                    if (eng::patch::InstallInlineAuto("STELLARIS_CTaskGroup_WaitAll",
                                                      tg_addr, s.near_task_group_wait_fn, tg_abs ? tg_abs : 14u,
                                                      reinterpret_cast<void*>(&DetourTaskGroupWaitAll), &tg_orig)) {
                        g_orig_task_group_wait   = reinterpret_cast<FnTaskGroupWaitAll>(tg_orig);
                        any_ok = true;
                    }
                }
            }
        }
    }

    if (cfg.worker_scout_yield && s.rva_worker_try_pop && s.near_worker_try_pop >= 5u) {
        if (g_off_worker_prio == 0u || g_off_lane_scouting == 0u || g_off_lane_global == 0u) {
            log_skip_offset("TryPopOrSleep", "off_worker_prio/off_lane_scouting/off_lane_global_hdr");
        } else {
            if (s.rva_localq_try_pop && s.rva_worker_wake) {
                g_fn_localq_try_pop  = reinterpret_cast<FnQueueTryPop>(host_base + s.rva_localq_try_pop);
                g_fn_worker_wake     = reinterpret_cast<FnWorkerWake>(host_base + s.rva_worker_wake);
                g_fast_pop_enabled   = true;
            }
            const uintptr_t addr = host_base + s.rva_worker_try_pop;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_TryPopOrSleep",
                                              addr, s.near_worker_try_pop, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourWorkerTryPop), &orig)) {
                g_orig_try_pop = reinterpret_cast<FnWorkerTryPop>(orig);
                g_scout_hooked = true;
                any_ok = true;
            }
        }
    }

    if (cfg.worker_wake_gate && s.rva_worker_wake && s.near_worker_wake >= 5u) {
        const uintptr_t addr = host_base + s.rva_worker_wake;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_WorkerWake_Gate",
                                          addr, s.near_worker_wake, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourWorkerWake), &orig)) {
            g_orig_worker_wake = reinterpret_cast<FnWorkerWake>(orig);
            g_wake_fn_hooked   = true;
            any_ok             = true;
        }
    }

    // Never suppress the 0->1 scout wake at rva_worker_loop_wake_site on empty global_q:
    // worker tasks push local-deque children without calling WorkerWake and rely on a peer scout.

    if (cfg.pin_hybrid_cores && s.rva_worker_entry && s.near_worker_entry >= 5u) {
        if (g_off_worker_prio == 0u) {
            log_skip_offset("WorkerEntry", "off_worker_prio");
        } else {
            const uintptr_t addr = host_base + s.rva_worker_entry;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_WorkerEntry",
                                              addr, s.near_worker_entry, abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourWorkerEntry), &orig)) {
                g_orig_worker_entry = reinterpret_cast<FnWorkerEntry>(orig);
                g_worker_hooked = true;
                any_ok = true;
            }
        }
    }

    if ((cfg.normal_worker_cap >= 0 || cfg.low_worker_cap >= 0) &&
        s.rva_task_add_workers && s.near_task_add_workers >= 5u) {
        const uintptr_t addr = host_base + s.rva_task_add_workers;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("STELLARIS_AddWorkers",
                                          addr, s.near_task_add_workers, abs_len ? abs_len : 14u,
                                          reinterpret_cast<void*>(&DetourAddWorkers), &orig)) {
            g_orig_add_workers = reinterpret_cast<FnAddWorkers>(orig);
            g_add_workers_hooked = true;
            any_ok = true;
        }
    }

    // 5. 3-Site Native CPdxParallelFor Grain Refinement (0-RVA, 0-LSB, zero index reordering)
    g_parfor_grain_patched = 0u;
    if (cfg.parfor_grain_refine) {
        uint32_t gcnt = 0u;
        // Site 1: UpdateShipParallel inlined (N/W)/3 -> (N/W)/7 (0x55555556 -> 0x24924925) & mode 1 -> 2
        if (s.rva_parfor_grain_ship_div3 && s.rva_parfor_grain_ship_mode) {
            const uintptr_t div3_addr = host_base + s.rva_parfor_grain_ship_div3;
            const uintptr_t mode_addr = host_base + s.rva_parfor_grain_ship_mode;
            const auto* p_div = reinterpret_cast<const uint8_t*>(div3_addr - 1u);
            const auto* p_mod = reinterpret_cast<const uint8_t*>(mode_addr - 3u);
            if (p_div[0] == 0xB8u && p_mod[0] == 0xC7u && p_mod[1] == 0x45u) {
                static constexpr uint8_t kOrigDiv3[4] = {0x56u, 0x55u, 0x55u, 0x55u};
                static constexpr uint8_t kNewDiv7[4]  = {0x25u, 0x49u, 0x92u, 0x24u};
                static constexpr uint8_t kOrigM1[4]   = {0x01u, 0x00u, 0x00u, 0x00u};
                static constexpr uint8_t kNewM2[4]    = {0x02u, 0x00u, 0x00u, 0x00u};
                if (std::memcmp(p_div + 1u, kOrigDiv3, 4u) == 0 &&
                    std::memcmp(p_mod + 3u, kOrigM1, 4u) == 0) {
                    const bool ok1 = eng::patch::InstallCodeBytesPatch(
                        "STELLARIS_ParForGrain_ShipDiv7", div3_addr, kOrigDiv3, kNewDiv7, 4u);
                    const bool ok2 = eng::patch::InstallCodeBytesPatch(
                        "STELLARIS_ParForGrain_ShipMode2", mode_addr, kOrigM1, kNewM2, 4u);
                    if (ok1 && ok2) ++gcnt;
                }
            }
        }
        // Site 2: PopFaction ParFor `mov r9d, 1` -> `mov r9d, 3` (grain=1)
        if (s.rva_parfor_grain_faction_mode) {
            const uintptr_t fac_addr = host_base + s.rva_parfor_grain_faction_mode;
            const auto* p_fac = reinterpret_cast<const uint8_t*>(fac_addr - 2u);
            static constexpr uint8_t kOrigM1[4] = {0x01u, 0x00u, 0x00u, 0x00u};
            static constexpr uint8_t kNewM3[4]  = {0x03u, 0x00u, 0x00u, 0x00u};
            if (p_fac[0] == 0x41u && p_fac[1] == 0xB9u && std::memcmp(p_fac + 2u, kOrigM1, 4u) == 0) {
                if (eng::patch::InstallCodeBytesPatch(
                        "STELLARIS_ParForGrain_FactionMode3", fac_addr, kOrigM1, kNewM3, 4u)) {
                    ++gcnt;
                }
            }
        }
        // Site 3: PlanetDaily caller `mov dword ptr [rbp+disp32], 1` -> `2` ((N/W)/7)
        if (s.rva_parfor_grain_planet_mode) {
            const uintptr_t pln_addr = host_base + s.rva_parfor_grain_planet_mode;
            const auto* p_pln = reinterpret_cast<const uint8_t*>(pln_addr - 6u);
            static constexpr uint8_t kOrigM1[4] = {0x01u, 0x00u, 0x00u, 0x00u};
            static constexpr uint8_t kNewM2[4]  = {0x02u, 0x00u, 0x00u, 0x00u};
            if (p_pln[0] == 0xC7u && p_pln[1] == 0x85u && std::memcmp(p_pln + 6u, kOrigM1, 4u) == 0) {
                if (eng::patch::InstallCodeBytesPatch(
                        "STELLARIS_ParForGrain_PlanetMode2", pln_addr, kOrigM1, kNewM2, 4u)) {
                    ++gcnt;
                }
            }
        }
        g_parfor_grain_patched = gcnt;
        if (gcnt > 0u) any_ok = true;
    }

    return any_ok;
}

void SetDailyTickActive(bool active) noexcept {
    g_in_daily_tick.store(active ? 1u : 0u, std::memory_order_release);
    if (!active) {
        g_last_work_tsc.store(__rdtsc(), std::memory_order_relaxed);
    }
}

bool IsCurrentThreadECoreWorker() noexcept {
    return t_is_ecore_worker;
}

ThreadPoolStats GetThreadPoolStats() noexcept {
    ThreadPoolStats st{};
    st.wait_hooked        = g_wait_hooked;
    st.scout_hooked       = g_scout_hooked;
    st.fast_pop_enabled   = g_fast_pop_enabled;
    st.wake_fn_hooked     = g_wake_fn_hooked;
    st.wake_gate_hooked   = false;
    st.worker_hooked      = g_worker_hooked;
    st.add_workers_hooked = g_add_workers_hooked;
    st.wait_calls         = g_wait_calls.load(std::memory_order_relaxed);
    st.wait_fast_hits     = g_wait_fast_hits.load(std::memory_order_relaxed);
    st.wait_spin_hits     = g_wait_spin_hits.load(std::memory_order_relaxed);
    st.wait_yield_loops   = g_wait_yield_loops.load(std::memory_order_relaxed);
    st.fast_pop_hits      = g_fast_pop_hits.load(std::memory_order_relaxed);
    st.waitpkg_spins      = g_waitpkg_spins.load(std::memory_order_relaxed);
    st.pinned_perf        = g_pinned_perf.load(std::memory_order_relaxed);
    st.pinned_eff         = g_pinned_eff.load(std::memory_order_relaxed);
    st.norm_orig          = g_norm_orig.load(std::memory_order_relaxed);
    st.norm_clamped       = g_norm_clamped.load(std::memory_order_relaxed);
    st.low_orig             = g_low_orig.load(std::memory_order_relaxed);
    st.low_clamped          = g_low_clamped.load(std::memory_order_relaxed);
    st.parfor_grain_patched = g_parfor_grain_patched;
    return st;
}

uint32_t AtomicQueueSwizzleIndex(uint32_t idx) noexcept {
    return SwizzleAtomicQueueIdx(idx);
}

} // namespace stellaris_tp

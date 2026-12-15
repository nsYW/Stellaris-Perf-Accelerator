#pragma once
#include <cstdint>

namespace stellaris_tp {

struct ThreadPoolConfig {
    bool     task_wait_backoff   = true;
    bool     worker_scout_yield  = true;
    bool     worker_wake_gate    = true;
    uint32_t worker_spin_hold_us = 120;
    int32_t  normal_worker_cap   = 0;  // 0 = auto, -1 = disable
    int32_t  low_worker_cap      = 0;  // 0 = auto, -1 = disable
    bool     pin_hybrid_cores    = true;
    bool     parfor_grain_refine = true;
};

struct ThreadPoolStats {
    bool     wait_hooked        = false;
    bool     scout_hooked       = false;
    bool     fast_pop_enabled   = false;
    bool     wake_fn_hooked     = false;
    bool     wake_gate_hooked   = false;
    bool     worker_hooked      = false;
    bool     add_workers_hooked = false;
    uint64_t wait_calls         = 0;
    uint64_t wait_fast_hits     = 0;
    uint64_t wait_spin_hits     = 0;
    uint64_t wait_yield_loops   = 0;
    uint64_t fast_pop_hits      = 0;
    uint64_t waitpkg_spins      = 0;
    uint32_t pinned_perf        = 0;
    uint32_t pinned_eff         = 0;
    int32_t  norm_orig          = 0;
    int32_t  norm_clamped       = 0;
    int32_t  low_orig             = 0;
    int32_t  low_clamped          = 0;
    uint32_t parfor_grain_patched = 0;
};

bool InitThreadPoolAccel(uintptr_t host_base, const ThreadPoolConfig& cfg, uint32_t log_ch);
void SetDailyTickActive(bool active) noexcept;
bool IsCurrentThreadECoreWorker() noexcept;
ThreadPoolStats GetThreadPoolStats() noexcept;

uint32_t AtomicQueueSwizzleIndex(uint32_t idx) noexcept;

} // namespace stellaris_tp

#pragma once
#include <cstdint>

namespace stellaris_bench {

struct BenchConfig {
    bool        log_bench          = true;
    bool        merkle_oos_locator = false;
    uint32_t    auto_exit_days     = 0;
    const char* dll_dir            = nullptr;
    void      (*on_first_tick)()   = nullptr;
};

bool InitDailyBench(uintptr_t host_base, const BenchConfig& cfg, double plugin_init_ms);
void WriteSummaryReport(const char* dll_dir, const char* pe_summary);

} // namespace stellaris_bench

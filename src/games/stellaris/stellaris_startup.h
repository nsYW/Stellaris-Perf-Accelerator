#pragma once
#include <cstdint>

namespace ckit::vfs { class PhysfsVfsCache; }

namespace stellaris_startup {

struct StartupAccelConfig {
    bool        shader_disk_cache      = true;
    bool        physfs_adaptive_buffer = true;
    bool        physfs_freeze_config   = true;
    bool        physfs_neg_vfs_cache   = true;
    bool        asset_spinlock_backoff = true;
    bool        loading_pump_throttle  = true;
    bool        startup_prefetch       = true;
    const char* dll_dir_a              = nullptr;
    const wchar_t* dll_dir_w           = nullptr;
    const char* host_exe_dir_a         = nullptr;
    const char* log_path_a             = nullptr;
    uint32_t    pe_timestamp           = 0;
    uint32_t    pe_size_of_image       = 0;
    const ckit::vfs::PhysfsVfsCache* vfs_cache = nullptr;
};

struct StartupAccelStats {
    bool     shader_cache_active    = false;
    uint64_t shader_hits            = 0;
    uint64_t shader_misses          = 0;
    bool     physfs_buf_hooked      = false;
    uint64_t physfs_clamped         = 0;
    uint64_t physfs_bytes_saved     = 0;
    bool     physfs_frozen          = false;
    bool     physfs_neg_open_hooked = false;
    bool     physfs_neg_stat_hooked = false;
    uint64_t physfs_neg_open_hits   = 0;
    uint64_t physfs_neg_stat_hits   = 0;
    bool     asset_spin_patched     = false;
    bool     loading_pump_throttled = false;
    uint64_t loading_pump_skipped   = 0;
    bool     prefetch_armed         = false;
    bool     prefetch_learning      = false;
    uint64_t prefetch_files         = 0;
    uint64_t prefetch_mb            = 0;
    uint32_t vfs_peak_dirs          = 0;
};

bool InitStartupAccel(uintptr_t host_base, const StartupAccelConfig& cfg);
void OnFirstGameplayTick();
void ShutdownStartupAccel(bool process_terminating);
StartupAccelStats GetStartupAccelStats() noexcept;

uint64_t ComputeAdaptivePhysfsBuffer(int64_t file_len, uint64_t requested_buf) noexcept;
bool IsStaticReadOnlyGamePath(const char* path, const char* game_dir_lower) noexcept;

} // namespace stellaris_startup

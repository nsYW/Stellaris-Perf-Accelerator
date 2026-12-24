#pragma once
#include <cstdint>

namespace stellaris_save {

struct SaveAccelConfig {
    bool   async_save_spool     = true;
    bool   skip_set_buffer_hook = false;
    bool (*is_mp_active_fn)() noexcept = nullptr;
};

struct SaveAccelStats {
    bool     active            = false;
    uint32_t hooks_installed   = 0;
    uint64_t spooled_saves     = 0;
    uint64_t spooled_bytes     = 0;
    uint64_t barrier_flushes   = 0;
    uint64_t sync_fallbacks    = 0;
};

bool InitSaveAccel(uintptr_t host_base, const SaveAccelConfig& cfg);
void FlushSaveBarrier();
void ShutdownSaveAccel(bool process_terminating);
SaveAccelStats GetSaveAccelStats() noexcept;

bool IsLocalSavPathAscii(const char* fname) noexcept;
bool IsSpoolHandle(const void* handle) noexcept;

}

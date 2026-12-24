#include "stellaris_save_accel.h"
#include "physfs_async_save_spool.h"
#include <cstring>

namespace stellaris_save {

namespace {

constexpr size_t kMaxSpoolSaveBytes   = 256u * 1024u * 1024u;
constexpr size_t kInitialReserveBytes = 4u * 1024u * 1024u;

ckit::save::PhysfsAsyncSaveSpool g_spool{8u};

inline char ToLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

}

bool IsLocalSavPathAscii(const char* fname) noexcept {
    if (!fname || !fname[0]) return false;
    const size_t len = std::strlen(fname);
    if (len < 5u) return false;
    if (ToLowerAscii(fname[len - 4u]) != '.' ||
        ToLowerAscii(fname[len - 3u]) != 's' ||
        ToLowerAscii(fname[len - 2u]) != 'a' ||
        ToLowerAscii(fname[len - 1u]) != 'v') {
        return false;
    }
    for (const char* p = fname; *p; ++p) {
        if (ToLowerAscii(p[0]) == 'm' && ToLowerAscii(p[1]) == 'p' && p[2] == '_') {
            return false;
        }
    }
    return ckit::save::PhysfsAsyncSaveSpool::ContainsSaveGamesAscii(fname);
}

bool InitSaveAccel(uintptr_t host_base, const SaveAccelConfig& cfg) {
    if (!cfg.async_save_spool || !host_base) return false;

    ckit::save::PhysfsAsyncSaveSpoolConfig scfg{};
    scfg.max_queue_depth              = 8u;
    scfg.max_spool_bytes              = kMaxSpoolSaveBytes;
    scfg.initial_reserve_bytes        = kInitialReserveBytes;
    scfg.hook_win32_file_barriers     = true;
    scfg.install_exit_process_barrier = true;
    scfg.register_vfs_save_barrier    = true;
    scfg.flush_before_open_write      = true;
    scfg.skip_set_buffer_hook         = cfg.skip_set_buffer_hook;
    scfg.should_spool_path            = &IsLocalSavPathAscii;
    scfg.is_bypass_active             = cfg.is_mp_active_fn;
    return g_spool.InstallHooks(host_base, scfg);
}

void FlushSaveBarrier() {
    if (g_spool.IsActive() && g_spool.HasPendingCommits()) {
        g_spool.FlushBarrier();
    }
}

void ShutdownSaveAccel(bool process_terminating) {
    g_spool.Shutdown(process_terminating);
}

bool IsSpoolHandle(const void* handle) noexcept {
    return g_spool.IsSpoolHandle(handle);
}

SaveAccelStats GetSaveAccelStats() noexcept {
    const auto s = g_spool.Stats();
    SaveAccelStats st{};
    st.active          = g_spool.IsActive();
    st.hooks_installed = s.hooks_installed;
    st.spooled_saves   = s.spooled_saves;
    st.spooled_bytes   = s.spooled_bytes;
    st.barrier_flushes = s.barrier_flushes;
    st.sync_fallbacks  = s.sync_fallbacks;
    return st;
}

}

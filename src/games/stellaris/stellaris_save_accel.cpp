#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "stellaris_save_accel.h"
#include "async_commit_spool.h"
#include "physfs_vfs_cache.h"
#include "sig_engine.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <atomic>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace stellaris_save {

namespace {

using FnPhysfsOpenWrite   = void*(__fastcall*)(const char* fname);
using FnPhysfsWriteBytes  = int64_t(__fastcall*)(void* file, const void* buf, uint64_t len);
using FnPhysfsFlush       = int(__fastcall*)(void* file);
using FnPhysfsTell        = int64_t(__fastcall*)(void* file);
using FnPhysfsSeek        = int(__fastcall*)(void* file, uint64_t pos);
using FnPhysfsFileLength  = int64_t(__fastcall*)(void* file);
using FnPhysfsClose       = int(__fastcall*)(void* file);
using FnPhysfsGetWriteDir = const char*(__fastcall*)();
using FnPhysfsOpenRead    = void*(__fastcall*)(const char* fname);
using FnPhysfsDelete      = int(__fastcall*)(const char* fname);
using FnPhysfsStat        = int(__fastcall*)(const char* fname, void* st);
using FnPhysfsExists      = int(__fastcall*)(const char* fname);
using FnPhysfsDeinit      = int(__fastcall*)();
using FnExitProcess       = void(WINAPI*)(UINT);

struct SpoolWriteHandle {
    std::wstring         target_path;
    std::vector<uint8_t> buf;
    uint64_t             pos        = 0u;
    bool                 overflowed = false;
};

constexpr size_t kMaxSpoolSaveBytes = 256u * 1024u * 1024u;

eng::save::AsyncCommitSpool g_spool{8u};
SRWLOCK                     g_handles_lock = SRWLOCK_INIT;
std::unordered_map<const void*, SpoolWriteHandle*> g_handles;
std::atomic<uint32_t>       g_active_handles{0u};
std::atomic<uint32_t>       g_pending_commits{0u};
std::atomic<uint64_t>       g_spooled_saves{0u};
std::atomic<uint64_t>       g_spooled_bytes{0u};
std::atomic<uint64_t>       g_barrier_flushes{0u};
std::atomic<uint64_t>       g_sync_fallbacks{0u};
std::atomic<bool>           g_active{false};
std::atomic<uint32_t>       g_hooks_installed{0u};

FnPhysfsOpenWrite   g_orig_open_write  = nullptr;
FnPhysfsWriteBytes  g_orig_write_bytes = nullptr;
FnPhysfsFlush       g_orig_flush       = nullptr;
FnPhysfsTell        g_orig_tell        = nullptr;
FnPhysfsSeek        g_orig_seek        = nullptr;
FnPhysfsFileLength  g_orig_file_length = nullptr;
FnPhysfsClose       g_orig_close       = nullptr;
FnPhysfsGetWriteDir g_get_write_dir    = nullptr;
FnPhysfsOpenRead    g_orig_open_read   = nullptr;
FnPhysfsDelete      g_orig_delete      = nullptr;
FnPhysfsStat        g_orig_stat        = nullptr;
FnPhysfsExists      g_orig_exists      = nullptr;
FnPhysfsDeinit      g_orig_deinit      = nullptr;
std::atomic<FnExitProcess> g_orig_exit_process{nullptr};

inline char ToLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool ContainsSaveGamesAscii(const char* s) noexcept {
    if (!s || !s[0]) return false;
    static constexpr char kNeedle[] = "save games";
    constexpr size_t kN = sizeof(kNeedle) - 1u;
    for (const char* p = s; *p; ++p) {
        size_t k = 0u;
        while (k < kN && p[k] && ToLowerAscii(p[k]) == kNeedle[k]) ++k;
        if (k == kN) return true;
    }
    return false;
}

bool Utf8ToWide(const char* src, std::wstring& out) {
    out.clear();
    if (!src || !src[0]) return false;
    const int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, nullptr, 0);
    if (n <= 1) return false;
    out.resize(static_cast<size_t>(n - 1));
    return MultiByteToWideChar(CP_UTF8, 0, src, -1, out.data(), n) == n;
}

bool BuildTargetPath(const char* fname, std::wstring& out_path) {
    if (!g_get_write_dir || !fname) return false;
    const char* wdir = g_get_write_dir();
    if (!wdir || !wdir[0]) return false;
    std::string combined(wdir);
    if (!combined.empty() && combined.back() != '\\' && combined.back() != '/') {
        combined.push_back('\\');
    }
    const char* p = fname;
    while (*p == '/' || *p == '\\') ++p;
    for (; *p; ++p) {
        combined.push_back((*p == '/') ? '\\' : *p);
    }
    return Utf8ToWide(combined.c_str(), out_path);
}

SpoolWriteHandle* LookupHandle(const void* file) noexcept {
    if (!file || g_active_handles.load(std::memory_order_acquire) == 0u) return nullptr;
    AcquireSRWLockShared(&g_handles_lock);
    auto it = g_handles.find(file);
    SpoolWriteHandle* h = (it != g_handles.end()) ? it->second : nullptr;
    ReleaseSRWLockShared(&g_handles_lock);
    return h;
}

void MaybeBarrierForPath(const char* fname) {
    if (g_pending_commits.load(std::memory_order_acquire) == 0u) return;
    if (ContainsSaveGamesAscii(fname) || IsLocalSavPathAscii(fname)) {
        g_spool.barrier_flush();
        g_barrier_flushes.fetch_add(1u, std::memory_order_relaxed);
    }
}

void* __fastcall DetourOpenWrite(const char* fname) {
    if (g_active.load(std::memory_order_acquire) && IsLocalSavPathAscii(fname)) {
        std::wstring full_path;
        if (BuildTargetPath(fname, full_path)) {
            if (g_pending_commits.load(std::memory_order_acquire) > 0u) {
                g_spool.barrier_flush();
                g_barrier_flushes.fetch_add(1u, std::memory_order_relaxed);
            }
            auto* h = new SpoolWriteHandle();
            h->target_path = std::move(full_path);
            h->buf.reserve(4u * 1024u * 1024u);
            AcquireSRWLockExclusive(&g_handles_lock);
            g_handles[h] = h;
            g_active_handles.fetch_add(1u, std::memory_order_release);
            ReleaseSRWLockExclusive(&g_handles_lock);
            return h;
        }
    }
    return g_orig_open_write(fname);
}

int64_t __fastcall DetourWriteBytes(void* file, const void* buf, uint64_t len) {
    if (SpoolWriteHandle* h = LookupHandle(file)) {
        if (!buf && len > 0u) return -1;
        if (len == 0u) return 0;
        const uint64_t end_pos = h->pos + len;
        if (end_pos < h->pos || end_pos > kMaxSpoolSaveBytes) {
            h->overflowed = true;
            return -1;
        }
        if (end_pos > h->buf.size()) {
            h->buf.resize(static_cast<size_t>(end_pos));
        }
        std::memcpy(h->buf.data() + h->pos, buf, static_cast<size_t>(len));
        h->pos = end_pos;
        return static_cast<int64_t>(len);
    }
    return g_orig_write_bytes(file, buf, len);
}

int __fastcall DetourFlush(void* file) {
    if (LookupHandle(file)) return 1;
    return g_orig_flush(file);
}

int64_t __fastcall DetourTell(void* file) {
    if (SpoolWriteHandle* h = LookupHandle(file)) {
        return static_cast<int64_t>(h->pos);
    }
    return g_orig_tell(file);
}

int __fastcall DetourSeek(void* file, uint64_t pos) {
    if (SpoolWriteHandle* h = LookupHandle(file)) {
        if (pos > kMaxSpoolSaveBytes) return 0;
        h->pos = pos;
        return 1;
    }
    return g_orig_seek(file, pos);
}

int64_t __fastcall DetourFileLength(void* file) {
    if (SpoolWriteHandle* h = LookupHandle(file)) {
        return static_cast<int64_t>(h->buf.size());
    }
    return g_orig_file_length(file);
}

int __fastcall DetourClose(void* file) {
    if (file && g_active_handles.load(std::memory_order_acquire) > 0u) {
        SpoolWriteHandle* h = nullptr;
        AcquireSRWLockExclusive(&g_handles_lock);
        auto it = g_handles.find(file);
        if (it != g_handles.end()) {
            h = it->second;
            g_handles.erase(it);
            g_active_handles.fetch_sub(1u, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&g_handles_lock);

        if (h) {
            const uint64_t bytes = h->buf.size();
            const bool overflowed = h->overflowed;
            bool ok = false;
            if (!overflowed) {
                g_pending_commits.fetch_add(1u, std::memory_order_acq_rel);
                eng::save::SaveCommitRequest req{};
                req.target_path = h->target_path;
                auto& shard = req.payload.shards.emplace_back();
                shard.bytes = std::move(h->buf);
                req.mode = eng::save::SaveCommitMode::AsyncBackground;
                req.on_complete = [](bool /*committed*/, uint64_t /*nbytes*/) {
                    g_pending_commits.fetch_sub(1u, std::memory_order_release);
                };
                ok = g_spool.submit(std::move(req));
                if (ok) {
                    g_spooled_saves.fetch_add(1u, std::memory_order_relaxed);
                    g_spooled_bytes.fetch_add(bytes, std::memory_order_relaxed);
                } else {
                    g_pending_commits.fetch_sub(1u, std::memory_order_release);
                    g_sync_fallbacks.fetch_add(1u, std::memory_order_relaxed);
                }
            }
            delete h;
            return ok ? 1 : 0;
        }
    }
    return g_orig_close(file);
}

void* __fastcall DetourOpenRead(const char* fname) {
    MaybeBarrierForPath(fname);
    return g_orig_open_read(fname);
}

int __fastcall DetourDelete(const char* fname) {
    MaybeBarrierForPath(fname);
    return g_orig_delete(fname);
}

int __fastcall DetourStat(const char* fname, void* st) {
    MaybeBarrierForPath(fname);
    return g_orig_stat(fname, st);
}

int __fastcall DetourExists(const char* fname) {
    MaybeBarrierForPath(fname);
    return g_orig_exists(fname);
}

int __fastcall DetourDeinit() {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u) {
        FlushSaveBarrier();
    }
    return g_orig_deinit ? g_orig_deinit() : 1;
}

void WINAPI DetourExitProcess(UINT uExitCode) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u) {
        FlushSaveBarrier();
    }
    const FnExitProcess orig = g_orig_exit_process.load(std::memory_order_acquire);
    if (orig) {
        orig(uExitCode);
    } else {
        ::ExitProcess(uExitCode);
    }
}

template <typename FnT>
bool HookExport(void* target, const char* name, void* detour, FnT& out_orig) {
    if (!target || !detour) return false;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    uint8_t bytes[24]{};
    if (!perf_hook::SafeReadBytes(addr, bytes, sizeof(bytes))) return false;

    const size_t near_len = sig_x64::AutoComputeNearLen(bytes, sizeof(bytes), 5u);
    if (near_len >= 5u && near_len <= 24u) {
        void* orig = nullptr;
        if (perf_hook::InstallNear5Detour(name, addr, static_cast<uint8_t>(near_len), detour, &orig)) {
            out_orig = reinterpret_cast<FnT>(orig);
            return true;
        }
        const size_t abs_len = sig_x64::AutoComputeNearLen(bytes, sizeof(bytes), 14u);
        if (abs_len >= 14u && perf_hook::InstallInlineAuto(name, addr, near_len, abs_len, detour, &orig)) {
            out_orig = reinterpret_cast<FnT>(orig);
            return true;
        }
        return false;
    }

    // Short tail-call thunks (PHYSFS_openWrite/exists) require relocatable prologue decoding.
    const size_t reloc_len = sig_x64::AutoComputeRelocatableLen(bytes, sizeof(bytes), 5u);
    if (reloc_len < 5u || reloc_len > 24u) return false;

    size_t off = 0u;
    sig_x64::InsnInfo last_ins{};
    while (off < reloc_len) {
        last_ins = sig_x64::DecodeInsn(bytes + off, reloc_len - off);
        if (last_ins.len == 0u || off + last_ins.len > reloc_len) return false;
        off += last_ins.len;
    }
    const size_t verified_fn_size = last_ins.is_direct_jmp_rel32 ? reloc_len : 0u;

    void* orig = nullptr;
    if (!perf_hook::InstallInlineVerified(name, addr, verified_fn_size, true, detour, &orig)) {
        return false;
    }
    out_orig = reinterpret_cast<FnT>(orig);
    return true;
}

} // namespace

bool IsLocalSavPathAscii(const char* fname) noexcept {
    if (!fname || !fname[0]) return false;
    const size_t len = std::strlen(fname);
    if (len < 5u) return false;
    // Must end with ".sav" (case-insensitive) and not be a temporary/mp transfer path
    if (ToLowerAscii(fname[len - 4u]) != '.' ||
        ToLowerAscii(fname[len - 3u]) != 's' ||
        ToLowerAscii(fname[len - 2u]) != 'a' ||
        ToLowerAscii(fname[len - 1u]) != 'v') {
        return false;
    }
    // Reject obvious MP temp names
    for (const char* p = fname; *p; ++p) {
        if (ToLowerAscii(p[0]) == 'm' && ToLowerAscii(p[1]) == 'p' && p[2] == '_') {
            return false;
        }
    }
    return ContainsSaveGamesAscii(fname);
}

bool InitSaveAccel(uintptr_t host_base, const SaveAccelConfig& cfg) {
    if (!cfg.async_save_spool || !host_base) return false;

    sig_engine::PeView pe{};
    if (!pe.InitFromMappedImage(host_base, true)) return false;

    auto resolve_exp = [&](const char* base_name) -> void* {
        uint32_t rva = 0u;
        if (sig_engine::ResolveExportPrefix(pe, base_name, rva) && rva != 0u) {
            return reinterpret_cast<void*>(host_base + rva);
        }
        return nullptr;
    };

    void* p_open_write  = resolve_exp("PHYSFS_openWrite");
    void* p_write_bytes = resolve_exp("PHYSFS_writeBytes");
    void* p_flush       = resolve_exp("PHYSFS_flush");
    void* p_tell        = resolve_exp("PHYSFS_tell");
    void* p_seek        = resolve_exp("PHYSFS_seek");
    void* p_file_length = resolve_exp("PHYSFS_fileLength");
    void* p_close       = resolve_exp("PHYSFS_close");
    void* p_get_wdir    = resolve_exp("PHYSFS_getWriteDir");
    void* p_open_read   = resolve_exp("PHYSFS_openRead");
    void* p_delete      = resolve_exp("PHYSFS_delete");
    void* p_stat        = resolve_exp("PHYSFS_stat");
    void* p_exists      = resolve_exp("PHYSFS_exists");
    void* p_deinit      = resolve_exp("PHYSFS_deinit");

    if (!p_open_write || !p_write_bytes || !p_close || !p_get_wdir ||
        !p_tell || !p_seek || !p_file_length || !p_flush) {
        return false;
    }
    g_get_write_dir = reinterpret_cast<FnPhysfsGetWriteDir>(p_get_wdir);

    uint32_t hooked = 0u;
    if (!HookExport(p_open_write,  "STELLARIS_PHYSFS_openWrite",  reinterpret_cast<void*>(&DetourOpenWrite),  g_orig_open_write))  return false;
    ++hooked;
    if (!HookExport(p_write_bytes, "STELLARIS_PHYSFS_writeBytes", reinterpret_cast<void*>(&DetourWriteBytes), g_orig_write_bytes)) return false;
    ++hooked;
    if (!HookExport(p_flush,       "STELLARIS_PHYSFS_flush",      reinterpret_cast<void*>(&DetourFlush),      g_orig_flush))       return false;
    ++hooked;
    if (!HookExport(p_tell,        "STELLARIS_PHYSFS_tell",       reinterpret_cast<void*>(&DetourTell),       g_orig_tell))        return false;
    ++hooked;
    if (!HookExport(p_seek,        "STELLARIS_PHYSFS_seek",       reinterpret_cast<void*>(&DetourSeek),       g_orig_seek))        return false;
    ++hooked;
    if (!HookExport(p_file_length, "STELLARIS_PHYSFS_fileLength", reinterpret_cast<void*>(&DetourFileLength), g_orig_file_length)) return false;
    ++hooked;
    if (!HookExport(p_close,       "STELLARIS_PHYSFS_close",      reinterpret_cast<void*>(&DetourClose),      g_orig_close))       return false;
    ++hooked;

    // Barrier hooks for read/stat/exists/delete so subsequent game queries see committed files
    if (HookExport(p_open_read, "STELLARIS_PHYSFS_openRead_bar", reinterpret_cast<void*>(&DetourOpenRead), g_orig_open_read)) ++hooked;
    if (HookExport(p_delete,    "STELLARIS_PHYSFS_delete_bar",   reinterpret_cast<void*>(&DetourDelete),   g_orig_delete))    ++hooked;
    if (HookExport(p_stat,      "STELLARIS_PHYSFS_stat_bar",     reinterpret_cast<void*>(&DetourStat),     g_orig_stat))      ++hooked;
    if (HookExport(p_exists,    "STELLARIS_PHYSFS_exists_bar",   reinterpret_cast<void*>(&DetourExists),   g_orig_exists))    ++hooked;
    if (HookExport(p_deinit,    "STELLARIS_PHYSFS_deinit_bar",   reinterpret_cast<void*>(&DetourDeinit),   g_orig_deinit))    ++hooked;

    // ExitProcess IAT barrier so quitting immediately after saving never drops queued commits
    {
        const uintptr_t slot = perf_hook::ResolveIatSlotSafe(host_base, "kernel32.dll", "ExitProcess");
        void* pre = nullptr;
        if (slot && perf_hook::SafeReadBytes(slot, &pre, sizeof(pre)) && pre) {
            g_orig_exit_process.store(reinterpret_cast<FnExitProcess>(pre), std::memory_order_release);
            void* iat_orig = pre;
            if (perf_hook::InstallIatHook("STELLARIS_IAT_ExitProcess_bar", host_base, "kernel32.dll", "ExitProcess",
                                          reinterpret_cast<void*>(&DetourExitProcess), &iat_orig, true)) {
                if (iat_orig) {
                    g_orig_exit_process.store(reinterpret_cast<FnExitProcess>(iat_orig), std::memory_order_release);
                }
                ++hooked;
            }
        }
    }

    ckit::vfs::SetSaveGamesBarrierCallback([]() noexcept { FlushSaveBarrier(); });
    g_hooks_installed.store(hooked, std::memory_order_release);
    g_active.store(true, std::memory_order_release);
    return true;
}

void FlushSaveBarrier() {
    if (g_active.load(std::memory_order_acquire) && g_pending_commits.load(std::memory_order_acquire) > 0u) {
        g_spool.barrier_flush();
        g_barrier_flushes.fetch_add(1u, std::memory_order_relaxed);
    }
}

void ShutdownSaveAccel(bool process_terminating) {
    if (!g_active.exchange(false, std::memory_order_acq_rel)) return;
    g_spool.shutdown(process_terminating);
}

SaveAccelStats GetSaveAccelStats() noexcept {
    SaveAccelStats st{};
    st.active          = g_active.load(std::memory_order_relaxed);
    st.hooks_installed = g_hooks_installed.load(std::memory_order_relaxed);
    st.spooled_saves   = g_spooled_saves.load(std::memory_order_relaxed);
    st.spooled_bytes   = g_spooled_bytes.load(std::memory_order_relaxed);
    st.barrier_flushes = g_barrier_flushes.load(std::memory_order_relaxed);
    st.sync_fallbacks  = g_sync_fallbacks.load(std::memory_order_relaxed);
    return st;
}

} // namespace stellaris_save

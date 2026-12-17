#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include "stellaris_startup.h"
#include "stellaris_save_accel.h"
#include "stellaris_sigs.h"
#include "physfs_async_save_spool.h"
#include "d3d_shader_cache.h"
#include "startup_prefetch.h"
#include "physfs_vfs_cache.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "sig_engine.h"
#include <atomic>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace stellaris_startup {

namespace {

using FnPhysfsSetBuffer    = int(__fastcall*)(void* file, uint64_t bufsize);
using FnPhysfsFileLength   = int64_t(__fastcall*)(void* file);
using FnPhysfsFreezeConfig = void(__fastcall*)(bool freeze);
using FnPhysfsOpenRead     = void*(__fastcall*)(const char* fname, int mode);
using FnPhysfsPlatformStat = int(__fastcall*)(const char* fname, void* out_stat, int follow);
using FnSdlPollEvent       = int(__fastcall*)(void* ev);

FnPhysfsSetBuffer    g_orig_physfs_set_buffer  = nullptr;
FnPhysfsFileLength   g_physfs_file_length      = nullptr;
FnPhysfsFreezeConfig g_physfs_freeze_config    = nullptr;
FnPhysfsOpenRead     g_orig_physfs_open_read   = nullptr;
FnPhysfsPlatformStat g_orig_physfs_stat        = nullptr;
FnSdlPollEvent       g_fn_sdl_poll_event       = nullptr;

uint32_t g_off_physfs_tls_err = 0u;
char     g_game_dir_lower[MAX_PATH]{};
size_t   g_game_dir_len       = 0u;
wchar_t  g_game_dir_lower_w[MAX_PATH]{};
size_t   g_game_dir_len_w     = 0u;

std::atomic<bool>     g_shader_active{false};
std::atomic<bool>     g_physfs_hooked{false};
std::atomic<bool>     g_physfs_frozen{false};
std::atomic<bool>     g_want_freeze_config{false};
std::atomic<uint64_t> g_physfs_clamped{0};
std::atomic<uint64_t> g_physfs_bytes_saved{0};

std::atomic<bool>     g_neg_open_hooked{false};
std::atomic<bool>     g_neg_stat_hooked{false};
std::atomic<bool>     g_asset_spin_patched{false};
std::atomic<bool>     g_loading_pump_patched{false};
alignas(64) std::atomic<uint64_t> g_neg_open_hits{0};
alignas(64) std::atomic<uint64_t> g_neg_stat_hits{0};
// Main-thread-only loading pump state (no atomic lock prefix needed)
uint64_t g_last_pump_ms         = 0ULL;
uint64_t g_loading_pump_skipped = 0ULL;

const ckit::vfs::PhysfsVfsCache* g_vfs_cache_ref = nullptr;
std::atomic<uint32_t> g_vfs_peak_dirs{0};

eng::io::StartupPrefetchEngine* g_prefetch_engine = nullptr;
std::wstring                    g_manifest_path;
std::vector<std::wstring>       g_pending_prefetch_paths;
uint64_t                        g_playset_hash    = 0ULL;
std::atomic<bool>               g_prefetch_armed{false};
std::atomic<bool>               g_prefetch_pending_launch{false};
std::atomic<bool>               g_prefetch_learning{false};
std::atomic<bool>               g_prefetch_saved{false};
std::atomic<bool>               g_prefetch_recording_fast{false};
std::atomic<bool>               g_prefetch_observer_seen{false};

alignas(64) constexpr char kToLowerSlash[256] = {
    '\x00','\x01','\x02','\x03','\x04','\x05','\x06','\x07','\x08','\x09','\x0A','\x0B','\x0C','\x0D','\x0E','\x0F',
    '\x10','\x11','\x12','\x13','\x14','\x15','\x16','\x17','\x18','\x19','\x1A','\x1B','\x1C','\x1D','\x1E','\x1F',
    ' ',   '!',   '"',   '#',   '$',   '%',   '&',   '\'',  '(',   ')',   '*',   '+',   ',',   '-',   '.',   '\\',
    '0',   '1',   '2',   '3',   '4',   '5',   '6',   '7',   '8',   '9',   ':',   ';',   '<',   '=',   '>',   '?',
    '@',   'a',   'b',   'c',   'd',   'e',   'f',   'g',   'h',   'i',   'j',   'k',   'l',   'm',   'n',   'o',
    'p',   'q',   'r',   's',   't',   'u',   'v',   'w',   'x',   'y',   'z',   '[',   '\\',  ']',   '^',   '_',
    '`',   'a',   'b',   'c',   'd',   'e',   'f',   'g',   'h',   'i',   'j',   'k',   'l',   'm',   'n',   'o',
    'p',   'q',   'r',   's',   't',   'u',   'v',   'w',   'x',   'y',   'z',   '{',   '|',   '}',   '~',   '\x7F',
    '\x80','\x81','\x82','\x83','\x84','\x85','\x86','\x87','\x88','\x89','\x8A','\x8B','\x8C','\x8D','\x8E','\x8F',
    '\x90','\x91','\x92','\x93','\x94','\x95','\x96','\x97','\x98','\x99','\x9A','\x9B','\x9C','\x9D','\x9E','\x9F',
    '\xA0','\xA1','\xA2','\xA3','\xA4','\xA5','\xA6','\xA7','\xA8','\xA9','\xAA','\xAB','\xAC','\xAD','\xAE','\xAF',
    '\xB0','\xB1','\xB2','\xB3','\xB4','\xB5','\xB6','\xB7','\xB8','\xB9','\xBA','\xBB','\xBC','\xBD','\xBE','\xBF',
    '\xC0','\xC1','\xC2','\xC3','\xC4','\xC5','\xC6','\xC7','\xC8','\xC9','\xCA','\xCB','\xCC','\xCD','\xCE','\xCF',
    '\xD0','\xD1','\xD2','\xD3','\xD4','\xD5','\xD6','\xD7','\xD8','\xD9','\xDA','\xDB','\xDC','\xDD','\xDE','\xDF',
    '\xE0','\xE1','\xE2','\xE3','\xE4','\xE5','\xE6','\xE7','\xE8','\xE9','\xEA','\xEB','\xEC','\xED','\xEE','\xEF',
    '\xF0','\xF1','\xF2','\xF3','\xF4','\xF5','\xF6','\xF7','\xF8','\xF9','\xFA','\xFB','\xFC','\xFD','\xFE','\xFF'
};

__forceinline char ToLowerSlash(char c) noexcept {
    return kToLowerSlash[static_cast<uint8_t>(c)];
}

__forceinline wchar_t ToLowerSlashW(wchar_t c) noexcept {
    if (c == L'/') return L'\\';
    if (c >= L'A' && c <= L'Z') return static_cast<wchar_t>(c + (L'a' - L'A'));
    return c;
}

// Single-pass allowlist + denylist over normalized backslash-lowercase path (zero repeated memchr scans!).
__forceinline bool CheckNormalizedStaticPath(const char* norm,
                                             size_t len,
                                             const char* game_dir_lower,
                                             size_t gd_len) noexcept {
    if (len < 6u) return false;

    // 1. O(1) suffix denylist on last 4..6 bytes
    const char* tail4 = norm + len - 4u;
    if (tail4[0] == '.') {
        uint32_t ext = 0u;
        std::memcpy(&ext, tail4, 4u);
        if (ext == 0x7661732Eu || // ".sav"
            ext == 0x676F6C2Eu || // ".log"
            ext == 0x706D742Eu || // ".tmp"
            ext == 0x6B61622Eu) { // ".bak"
            return false;
        }
    } else if (norm[len - 6u] == '.' && std::memcmp(norm + len - 6u, ".cache", 6u) == 0) {
        return false;
    }

    // 2. Fast O(1) game-directory prefix allowlist
    bool   allowed = false;
    size_t pos     = 0u;
    if (gd_len > 0u && len >= gd_len && std::memcmp(norm, game_dir_lower, gd_len) == 0) {
        allowed = true;
        pos     = gd_len;
    }

    // 3. Single-pass segment scan for workshop/mod allowlist + directory/file denylist
    while (pos < len) {
        while (pos < len && norm[pos] == '\\') ++pos;
        if (pos >= len) break;
        const size_t seg_start = pos;
        while (pos < len && norm[pos] != '\\') ++pos;
        const size_t seg_len   = pos - seg_start;
        const char*  seg       = norm + seg_start;
        const bool   has_slash = (pos < len); // followed by '\'
        const size_t rem       = len - seg_start;

        if (!allowed) {
            if (seg_len == 8u && seg[0] == 'w' && rem >= 24u &&
                std::memcmp(seg, "workshop\\content\\281990\\", 24u) == 0) {
                allowed = true;
                pos = seg_start + 24u;
                continue;
            }
            if (seg_len == 9u && seg[0] == 's' && rem >= 14u &&
                std::memcmp(seg, "stellaris\\mod\\", 14u) == 0) {
                allowed = true;
                pos = seg_start + 14u;
                continue;
            }
        }

        switch (seg[0]) {
            case 's':
                if ((seg_len >= 10u && std::memcmp(seg, "save games", 10u) == 0) ||
                    (seg_len >= 11u && std::memcmp(seg, "shadercache", 11u) == 0) ||
                    (seg_len >= 12u && std::memcmp(seg, "settings.txt", 12u) == 0) ||
                    (seg_len >= 11u && std::memcmp(seg, "screenshots", 11u) == 0)) {
                    return false;
                }
                break;
            case 'l':
                if (has_slash && seg_len == 4u && std::memcmp(seg, "logs", 4u) == 0) {
                    return false;
                }
                break;
            case 'c':
                if (has_slash && seg_len == 7u && std::memcmp(seg, "crashes", 7u) == 0) {
                    return false;
                }
                break;
            case 'd':
                if ((has_slash && seg_len == 5u && std::memcmp(seg, "dumps", 5u) == 0) ||
                    (seg_len >= 8u && std::memcmp(seg, "dlc_load", 8u) == 0)) {
                    return false;
                }
                break;
            case 'p':
                if ((seg_len >= 12u && std::memcmp(seg, "pdx_settings", 12u) == 0) ||
                    (seg_len >= 8u && std::memcmp(seg, "playlist", 8u) == 0)) {
                    return false;
                }
                break;
            case 'm':
                if (seg_len >= 13u && std::memcmp(seg, "mods_registry", 13u) == 0) {
                    return false;
                }
                break;
            case 'u':
                if (seg_len >= 11u && std::memcmp(seg, "user_empire", 11u) == 0) {
                    return false;
                }
                break;
            default:
                break;
        }
    }

    return allowed;
}

// Fast 64-bit word-at-a-time deterministic 128-bit hash (baseline x86-64 scalar, 16x fewer multiplies)
__forceinline void HashNormBytes128(const char* norm, size_t len, uint64_t& out_h1, uint64_t& out_h2) noexcept {
    uint64_t h1 = 0xCBF29CE484222325ULL ^ (static_cast<uint64_t>(len) * 0x9E3779B97F4A7C15ULL);
    uint64_t h2 = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(len) * 0xBF58476D1CE4E5B9ULL);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(norm);
    size_t rem = len;
    while (rem >= 8u) {
        uint64_t w = 0ULL;
        std::memcpy(&w, p, 8u);
        h1 = (h1 ^ w) * 0xBF58476D1CE4E5B9ULL;
        h2 = (h2 ^ ((w >> 32u) | (w << 32u))) * 0x94D049BB133111EBULL;
        p += 8u;
        rem -= 8u;
    }
    if (rem > 0u) {
        uint64_t tail = 0ULL;
        std::memcpy(&tail, p, rem);
        h1 = (h1 ^ tail) * 0xBF58476D1CE4E5B9ULL;
        h2 = (h2 ^ ((tail >> 32u) | (tail << 32u))) * 0x94D049BB133111EBULL;
    }
    h1 ^= h1 >> 30u; h1 *= 0xBF58476D1CE4E5B9ULL; h1 ^= h1 >> 27u; h1 *= 0x94D049BB133111EBULL; h1 ^= h1 >> 31u;
    h2 ^= h2 >> 30u; h2 *= 0x94D049BB133111EBULL; h2 ^= h2 >> 27u; h2 *= 0xBF58476D1CE4E5B9ULL; h2 ^= h2 >> 31u;
    if (h1 <= 1ULL) h1 = 0x57E11A2150000001ULL;
    if (h2 == 0ULL) h2 = 0x57E11A2150000002ULL;
    out_h1 = h1;
    out_h2 = h2;
}

bool NormalizeCheckAndHashStaticPath(const char* path, uint64_t& out_h1, uint64_t& out_h2) noexcept {
    if (!path || !path[0]) return false;
    char norm[MAX_PATH * 2];
    size_t len = 0u;
    for (; path[len]; ++len) {
        if (len + 1u >= sizeof(norm)) return false;
        norm[len] = kToLowerSlash[static_cast<uint8_t>(path[len])];
    }
    norm[len] = '\0';
    if (!CheckNormalizedStaticPath(norm, len, g_game_dir_lower, g_game_dir_len)) {
        return false;
    }
    HashNormBytes128(norm, len, out_h1, out_h2);
    return true;
}

// Fast wide-path allowlist filter for StartupPrefetchEngine recording (handles Unicode install/user paths)
bool IsPrefetchableStaticPathW(const wchar_t* raw_path) noexcept {
    if (!raw_path || !raw_path[0]) return false;
    wchar_t norm[MAX_PATH * 2];
    size_t len = 0u;
    for (; raw_path[len]; ++len) {
        if (len + 1u >= (MAX_PATH * 2)) return false;
        norm[len] = ToLowerSlashW(raw_path[len]);
    }
    if (len < 6u) return false;
    norm[len] = L'\0';

    // Strip Win32 extended-length prefix \\?\ for prefix matching
    const wchar_t* p = norm;
    size_t plen = len;
    if (plen >= 4u && p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\') {
        p += 4u;
        plen -= 4u;
    }
    if (plen < 6u) return false;

    // Fast suffix reject (never prefetch/trigger on executables, DLLs, saves, logs, or dumps)
    if (p[plen - 4u] == L'.') {
        const wchar_t* e = p + plen - 4u;
        if ((e[1] == L's' && e[2] == L'a' && e[3] == L'v') ||
            (e[1] == L'l' && e[2] == L'o' && e[3] == L'g') ||
            (e[1] == L't' && e[2] == L'm' && e[3] == L'p') ||
            (e[1] == L'b' && e[2] == L'a' && e[3] == L'k') ||
            (e[1] == L'd' && e[2] == L'm' && e[3] == L'p') ||
            (e[1] == L'd' && e[2] == L'l' && e[3] == L'l') ||
            (e[1] == L'e' && e[2] == L'x' && e[3] == L'e') ||
            (e[1] == L'i' && e[2] == L'n' && e[3] == L'i') ||
            (e[1] == L'b' && e[2] == L'i' && e[3] == L'n')) {
            return false;
        }
    }

    if (g_game_dir_len_w > 0u && plen >= g_game_dir_len_w &&
        std::wmemcmp(p, g_game_dir_lower_w, g_game_dir_len_w) == 0) {
        return true;
    }
    // Check workshop or user mod directory markers
    static constexpr wchar_t kWs[]  = L"\\workshop\\content\\281990\\";
    static constexpr wchar_t kMod[] = L"\\stellaris\\mod\\";
    const size_t ws_len  = (sizeof(kWs) / sizeof(kWs[0])) - 1u;
    const size_t mod_len = (sizeof(kMod) / sizeof(kMod[0])) - 1u;
    for (size_t i = 0u; i < plen; ++i) {
        if (p[i] == L'\\') {
            if (plen - i >= ws_len && std::wmemcmp(p + i, kWs, ws_len) == 0) return true;
            if (plen - i >= mod_len && std::wmemcmp(p + i, kMod, mod_len) == 0) return true;
        }
    }
    return false;
}

void TriggerDeferredPrefetchLaunch() noexcept {
    if (!g_prefetch_pending_launch.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    eng::io::StartupPrefetchEngine* eng_ptr = g_prefetch_engine;
    if (eng_ptr && !g_pending_prefetch_paths.empty()) {
        try {
            eng_ptr->launch_prefetch(
                std::move(g_pending_prefetch_paths), 8u, 512ULL * 1024ULL * 1024ULL, nullptr);
        } catch (...) {
        }
    }
}

void OnStartupFileReadW(const wchar_t* wpath) noexcept {
    if (!wpath || !wpath[0]) {
        return;
    }
    const bool pending_launch = g_prefetch_pending_launch.load(std::memory_order_acquire);
    const bool recording      = g_prefetch_recording_fast.load(std::memory_order_acquire);
    if (!pending_launch && !recording) {
        return;
    }
    if (!IsPrefetchableStaticPathW(wpath)) {
        return;
    }
    if (pending_launch) {
        // Safely inside main() on first real game/mod asset read (after /MT CRT _initterm_e completes).
        TriggerDeferredPrefetchLaunch();
        if (!recording) {
            ckit::vfs::SetStartupReadObserver(nullptr);
        }
        return;
    }
    g_prefetch_observer_seen.store(true, std::memory_order_relaxed);
    eng::io::StartupPrefetchEngine* eng_ptr = g_prefetch_engine;
    if (!eng_ptr) {
        return;
    }
    try {
        eng_ptr->record_access(wpath);
    } catch (...) {
    }
}

void RecordPrefetchFallbackUtf8(const char* fname) noexcept {
    if (!g_prefetch_recording_fast.load(std::memory_order_acquire) ||
        g_prefetch_observer_seen.load(std::memory_order_relaxed) ||
        !fname || !fname[0]) {
        return;
    }
    eng::io::StartupPrefetchEngine* eng_ptr = g_prefetch_engine;
    if (!eng_ptr) return;
    wchar_t wbuf[MAX_PATH * 2];
    const int n = MultiByteToWideChar(CP_UTF8, 0, fname, -1, wbuf, static_cast<int>(MAX_PATH * 2));
    if (n <= 1) return;
    try {
        eng_ptr->record_access(std::wstring_view(wbuf, static_cast<size_t>(n - 1)));
    } catch (...) {
    }
}

// Fixed-Footprint 64-Shard Lock-Striped Negative VFS Path Cache (~3 MB max)
// Caches ONLY missing static read-only game/mod paths (never saves/logs/settings).
struct NegVfsSlot {
    uint64_t h1  = 0ULL;
    uint64_t h2  = 0ULL;
    uint32_t err = 0u;
};

struct alignas(64) NegVfsShard {
    static constexpr uint32_t kCap  = 2048u;
    static constexpr uint32_t kMask = kCap - 1u;
    SRWLOCK    lock = SRWLOCK_INIT;
    NegVfsSlot slots[kCap]{};

    bool Lookup(uint64_t h1, uint64_t h2, uint32_t& out_err) noexcept {
        AcquireSRWLockShared(&lock);
        uint32_t idx = static_cast<uint32_t>(h1) & kMask;
        for (uint32_t probe = 0u; probe < 8u; ++probe) {
            const auto& sl = slots[(idx + probe) & kMask];
            if (sl.h1 == 0ULL) break;
            if (sl.h1 == h1 && sl.h2 == h2) {
                out_err = sl.err;
                ReleaseSRWLockShared(&lock);
                return true;
            }
        }
        ReleaseSRWLockShared(&lock);
        return false;
    }

    void Insert(uint64_t h1, uint64_t h2, uint32_t err) noexcept {
        AcquireSRWLockExclusive(&lock);
        uint32_t idx        = static_cast<uint32_t>(h1) & kMask;
        uint32_t first_tomb = kCap;
        for (uint32_t probe = 0u; probe < 8u; ++probe) {
            const uint32_t slot_idx = (idx + probe) & kMask;
            auto& sl = slots[slot_idx];
            if (sl.h1 == h1 && sl.h2 == h2) {
                sl.err = err;
                ReleaseSRWLockExclusive(&lock);
                return;
            }
            if (sl.h1 == 0ULL) {
                const uint32_t dst = (first_tomb < kCap) ? first_tomb : slot_idx;
                slots[dst].h1  = h1;
                slots[dst].h2  = h2;
                slots[dst].err = err;
                ReleaseSRWLockExclusive(&lock);
                return;
            }
            if (sl.h1 == 1ULL && first_tomb == kCap) {
                first_tomb = slot_idx;
            }
        }
        // Reuse first tombstone if encountered, else bounded-memory overwrite of probe head
        const uint32_t dst = (first_tomb < kCap) ? first_tomb : idx;
        slots[dst].h1  = h1;
        slots[dst].h2  = h2;
        slots[dst].err = err;
        ReleaseSRWLockExclusive(&lock);
    }

    void Erase(uint64_t h1, uint64_t h2) noexcept {
        AcquireSRWLockExclusive(&lock);
        uint32_t idx = static_cast<uint32_t>(h1) & kMask;
        for (uint32_t probe = 0u; probe < 8u; ++probe) {
            auto& sl = slots[(idx + probe) & kMask];
            if (sl.h1 == 0ULL) break;
            if (sl.h1 == h1 && sl.h2 == h2) {
                // Replace with sentinel (1, 0) to keep probe chain intact while never matching real hashes
                sl.h1  = 1ULL;
                sl.h2  = 0ULL;
                sl.err = 0u;
                break;
            }
        }
        ReleaseSRWLockExclusive(&lock);
    }
};

constexpr uint32_t kNegVfsShards = 64u;
std::atomic<NegVfsShard*> g_neg_vfs_shards{nullptr};
std::atomic<uint32_t>     g_neg_vfs_active{0u};

struct NegVfsUseGuard {
    NegVfsShard* shards = nullptr;
    NegVfsUseGuard() noexcept {
        g_neg_vfs_active.fetch_add(1u, std::memory_order_acq_rel);
        shards = g_neg_vfs_shards.load(std::memory_order_acquire);
    }
    ~NegVfsUseGuard() noexcept {
        g_neg_vfs_active.fetch_sub(1u, std::memory_order_release);
    }
    NegVfsUseGuard(const NegVfsUseGuard&) = delete;
    NegVfsUseGuard& operator=(const NegVfsUseGuard&) = delete;
};

bool HashNormPath128(const char* path, uint64_t& out_h1, uint64_t& out_h2) noexcept {
    if (!path || !path[0]) return false;
    char norm[MAX_PATH * 2];
    size_t len = 0u;
    for (; path[len]; ++len) {
        if (len + 1u >= sizeof(norm)) return false;
        norm[len] = kToLowerSlash[static_cast<uint8_t>(path[len])];
    }
    HashNormBytes128(norm, len, out_h1, out_h2);
    return true;
}

__forceinline uint32_t* GetPhysfsTlsErrorPtr() noexcept {
    if (!g_off_physfs_tls_err) return nullptr;
    auto* tls_arr = reinterpret_cast<uint8_t* const*>(__readgsqword(0x58u));
    if (!tls_arr || !tls_arr[0]) return nullptr;
    return reinterpret_cast<uint32_t*>(tls_arr[0] + g_off_physfs_tls_err);
}

void* __fastcall DetourPhysfsOpenRead(const char* fname, int mode) {
    if (g_prefetch_pending_launch.load(std::memory_order_acquire)) {
        TriggerDeferredPrefetchLaunch();
    }
    if (!fname) {
        return g_orig_physfs_open_read(fname, mode);
    }
    NegVfsUseGuard guard;
    if (!guard.shards) {
        return g_orig_physfs_open_read(fname, mode);
    }
    if (mode != 'r') {
        uint64_t h1 = 0ULL, h2 = 0ULL;
        if (HashNormPath128(fname, h1, h2)) {
            guard.shards[(h1 >> 32u) & (kNegVfsShards - 1u)].Erase(h1, h2);
        }
        return g_orig_physfs_open_read(fname, mode);
    }

    uint64_t h1 = 0ULL, h2 = 0ULL;
    if (!NormalizeCheckAndHashStaticPath(fname, h1, h2)) {
        return g_orig_physfs_open_read(fname, mode);
    }
    auto& shard = guard.shards[(h1 >> 32u) & (kNegVfsShards - 1u)];
    uint32_t cached_err = 0u;
    if (shard.Lookup(h1, h2, cached_err)) {
        if (uint32_t* tls_err = GetPhysfsTlsErrorPtr()) {
            *tls_err = cached_err;
        }
        SetLastError(ERROR_FILE_NOT_FOUND);
        g_neg_open_hits.fetch_add(1u, std::memory_order_relaxed);
        return nullptr;
    }

    void* handle = g_orig_physfs_open_read(fname, mode);
    if (!handle) {
        const DWORD gle = GetLastError();
        if (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_PATH_NOT_FOUND) {
            uint32_t tls_err = 5u; // PHYSFS_ERR_NOT_FOUND
            if (uint32_t* tp = GetPhysfsTlsErrorPtr()) {
                if (*tp != 0u) tls_err = *tp;
            }
            shard.Insert(h1, h2, tls_err);
        }
    } else if (g_prefetch_recording_fast.load(std::memory_order_relaxed) &&
               !g_prefetch_observer_seen.load(std::memory_order_relaxed)) {
        RecordPrefetchFallbackUtf8(fname);
    }
    return handle;
}

int __fastcall DetourPhysfsPlatformStat(const char* fname, void* out_stat, int follow) {
    if (g_prefetch_pending_launch.load(std::memory_order_acquire)) {
        TriggerDeferredPrefetchLaunch();
    }
    if (!fname) {
        return g_orig_physfs_stat(fname, out_stat, follow);
    }
    NegVfsUseGuard guard;
    uint64_t h1 = 0ULL, h2 = 0ULL;
    if (!guard.shards || !NormalizeCheckAndHashStaticPath(fname, h1, h2)) {
        return g_orig_physfs_stat(fname, out_stat, follow);
    }
    auto& shard = guard.shards[(h1 >> 32u) & (kNegVfsShards - 1u)];
    uint32_t cached_err = 0u;
    if (shard.Lookup(h1, h2, cached_err)) {
        if (uint32_t* tls_err = GetPhysfsTlsErrorPtr()) {
            *tls_err = cached_err;
        }
        SetLastError(ERROR_FILE_NOT_FOUND);
        g_neg_stat_hits.fetch_add(1u, std::memory_order_relaxed);
        return 0;
    }

    const int ok = g_orig_physfs_stat(fname, out_stat, follow);
    if (ok == 0) {
        const DWORD gle = GetLastError();
        if (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_PATH_NOT_FOUND) {
            uint32_t tls_err = 5u;
            if (uint32_t* tp = GetPhysfsTlsErrorPtr()) {
                if (*tp != 0u) tls_err = *tp;
            }
            shard.Insert(h1, h2, tls_err);
        }
    }
    return ok;
}

// Startup asset RW-spinlock backoff (0x1EA4A20 / 0x1EA4A90): returns final *lock_ptr
// in EAX to match original `mov eax, [lock_var]`.
uint32_t __fastcall HelperAssetRwWaitReader(const volatile uint32_t* lock_ptr) noexcept {
    uint32_t spin = 0u;
    uint32_t val = *lock_ptr;
    while ((val & 1u) != 0u) {
        if (spin < 32u) {
            _mm_pause();
        } else {
            SwitchToThread();
        }
        ++spin;
        val = *lock_ptr;
    }
    return val;
}

uint32_t __fastcall HelperAssetRwWaitWriter(const volatile uint32_t* lock_ptr) noexcept {
    uint32_t spin = 0u;
    uint32_t val = *lock_ptr;
    while (val > 1u) {
        if (spin < 32u) {
            _mm_pause();
        } else {
            SwitchToThread();
        }
        ++spin;
        val = *lock_ptr;
    }
    return val;
}

bool EmitAssetSpinStub(const char* name,
                       uintptr_t site_addr,
                       size_t site_len,
                       uintptr_t lock_var_addr,
                       void* helper_fn) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 192u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t orig[16]{};
    if (site_len < 5u || site_len > sizeof(orig) || !perf_hook::SafeReadBytes(site_addr, orig, site_len)) {
        return false;
    }

    // Save caller-saved GPRs + XMM0..5, align RSP via rbx, call helper(lock_var_addr)
    // (returns *lock_ptr in EAX), restore XMM5..0 + GPRs, and jmp resume.
    uint8_t* p = stub;
    static constexpr uint8_t kProlog[] = {
        0x51u,
        0x52u,
        0x41u, 0x50u,
        0x41u, 0x51u,
        0x41u, 0x52u,
        0x41u, 0x53u,
        0x53u,
        0x48u, 0x89u, 0xE3u,                             // mov rbx, rsp
        0x48u, 0x83u, 0xE4u, 0xF0u,                      // and rsp, -16
        0x48u, 0x81u, 0xECu, 0x80u, 0x00u, 0x00u, 0x00u, // sub rsp, 0x80 (32B shadow + 96B XMM0..5)
        0x0Fu, 0x11u, 0x44u, 0x24u, 0x20u,               // movups [rsp+0x20], xmm0
        0x0Fu, 0x11u, 0x4Cu, 0x24u, 0x30u,               // movups [rsp+0x30], xmm1
        0x0Fu, 0x11u, 0x54u, 0x24u, 0x40u,               // movups [rsp+0x40], xmm2
        0x0Fu, 0x11u, 0x5Cu, 0x24u, 0x50u,               // movups [rsp+0x50], xmm3
        0x0Fu, 0x11u, 0x64u, 0x24u, 0x60u,               // movups [rsp+0x60], xmm4
        0x0Fu, 0x11u, 0x6Cu, 0x24u, 0x70u                // movups [rsp+0x70], xmm5
    };
    std::memcpy(p, kProlog, sizeof(kProlog));
    p += sizeof(kProlog);

    *p++ = 0x48u; *p++ = 0xB9u; // mov rcx, imm64 (lock_var_addr)
    std::memcpy(p, &lock_var_addr, 8u); p += 8u;
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, imm64 (helper_fn)
    const uint64_t fn_addr = reinterpret_cast<uint64_t>(helper_fn);
    std::memcpy(p, &fn_addr, 8u); p += 8u;

    static constexpr uint8_t kEpilog[] = {
        0xFFu, 0xD0u,                                    // call rax (returns *lock_ptr in eax)
        0x0Fu, 0x10u, 0x6Cu, 0x24u, 0x70u,               // movups xmm5, [rsp+0x70]
        0x0Fu, 0x10u, 0x64u, 0x24u, 0x60u,               // movups xmm4, [rsp+0x60]
        0x0Fu, 0x10u, 0x5Cu, 0x24u, 0x50u,               // movups xmm3, [rsp+0x50]
        0x0Fu, 0x10u, 0x54u, 0x24u, 0x40u,               // movups xmm2, [rsp+0x40]
        0x0Fu, 0x10u, 0x4Cu, 0x24u, 0x30u,               // movups xmm1, [rsp+0x30]
        0x0Fu, 0x10u, 0x44u, 0x24u, 0x20u,               // movups xmm0, [rsp+0x20]
        0x48u, 0x89u, 0xDCu,                             // mov rsp, rbx
        0x5Bu,
        0x41u, 0x5Bu,
        0x41u, 0x5Au,
        0x41u, 0x59u,
        0x41u, 0x58u,
        0x5Au,
        0x59u
    };
    std::memcpy(p, kEpilog, sizeof(kEpilog));
    p += sizeof(kEpilog);

    if (!perf_hook::EmitRel32Jmp(p, site_addr + site_len)) return false;

    return perf_hook::InstallRawNear5Jump(name, site_addr, orig, site_len, stub);
}

// Loading-screen SDL_PollEvent throttle (0x01D64830): 16ms GetTickCount64() gate.
void __fastcall DetourLoadingPumpEvents() {
    const uint64_t now_ms = GetTickCount64();
    if (now_ms - g_last_pump_ms < 16ULL) {
        ++g_loading_pump_skipped;
        return;
    }
    g_last_pump_ms = now_ms;
    if (g_fn_sdl_poll_event) {
        uint64_t sdl_ev[16]{};
        while (g_fn_sdl_poll_event(sdl_ev) != 0) {}
    }
}

bool InstallLoadingPumpThrottleStub(uintptr_t site_addr) {
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 32u, &is_near));
    if (!stub || !is_near) return false;
    static constexpr uint8_t kExpected[9] = {
        0x48u, 0x83u, 0xECu, 0x68u, 0x48u, 0x8Du, 0x4Cu, 0x24u, 0x20u
    };
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExpected, sizeof(kExpected)) != 0) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0xB8u; // mov rax, &DetourLoadingPumpEvents
    const uint64_t fn = reinterpret_cast<uint64_t>(&DetourLoadingPumpEvents);
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xE0u; // jmp rax (tail-call, zero return to overwritten internal loop!)
    return perf_hook::InstallRawNear5Jump("STELLARIS_LoadingPumpThrottle", site_addr, orig, sizeof(orig), stub);
}

int __fastcall DetourPhysfsSetBuffer(void* file, uint64_t bufsize) {
    if (stellaris_save::IsSpoolHandle(file) || ckit::save::PhysfsAsyncSaveSpool::IsActiveSpoolHandle(file)) {
        return 1;
    }
    if (file && g_physfs_file_length && bufsize >= 65536u) {
        const uint8_t for_reading = *reinterpret_cast<const uint8_t*>(
            reinterpret_cast<const uint8_t*>(file) + 8u);
        if (for_reading != 0u) {
            const int64_t flen = g_physfs_file_length(file);
            const uint64_t clamped = ComputeAdaptivePhysfsBuffer(flen, bufsize);
            if (clamped < bufsize) {
                g_physfs_clamped.fetch_add(1u, std::memory_order_relaxed);
                g_physfs_bytes_saved.fetch_add(bufsize - clamped, std::memory_order_relaxed);
                bufsize = clamped;
            }
        }
    }
    return g_orig_physfs_set_buffer(file, bufsize);
}

} // namespace

uint64_t ComputeAdaptivePhysfsBuffer(int64_t file_len, uint64_t requested_buf) noexcept {
    if (file_len <= 0 || requested_buf <= 4096u) {
        return requested_buf;
    }
    const uint64_t ulen = static_cast<uint64_t>(file_len);
    if (ulen >= requested_buf) {
        return requested_buf;
    }
    uint64_t clamped = (ulen + 4095u) & ~4095ULL;
    if (clamped < 4096u) clamped = 4096u;
    return (clamped < requested_buf) ? clamped : requested_buf;
}

bool IsStaticReadOnlyGamePath(const char* path, const char* game_dir_lower) noexcept {
    if (!path || !path[0]) return false;
    char norm[MAX_PATH * 2];
    size_t len = 0u;
    for (; path[len] && len + 1u < sizeof(norm); ++len) {
        norm[len] = ToLowerSlash(path[len]);
    }
    norm[len] = '\0';
    const size_t gd_len = (game_dir_lower && game_dir_lower[0]) ? std::strlen(game_dir_lower) : 0u;
    return CheckNormalizedStaticPath(norm, len, game_dir_lower, gd_len);
}

bool InitStartupAccel(uintptr_t host_base, const StartupAccelConfig& cfg) {
    g_vfs_cache_ref = cfg.vfs_cache;
    g_want_freeze_config.store(cfg.physfs_freeze_config, std::memory_order_relaxed);
    bool any_ok = false;

    if (cfg.host_exe_dir_a && cfg.host_exe_dir_a[0]) {
        size_t i = 0u;
        for (; cfg.host_exe_dir_a[i] && i + 1u < sizeof(g_game_dir_lower); ++i) {
            g_game_dir_lower[i] = ToLowerSlash(cfg.host_exe_dir_a[i]);
        }
        g_game_dir_lower[i] = '\0';
        g_game_dir_len = i;
    }
    {
        wchar_t host_w[MAX_PATH]{};
        const DWORD nw = GetModuleFileNameW(nullptr, host_w, MAX_PATH);
        if (nw > 0u && nw < MAX_PATH) {
            size_t last_sl = 0u;
            for (size_t i = 0u; i < static_cast<size_t>(nw); ++i) {
                host_w[i] = ToLowerSlashW(host_w[i]);
                if (host_w[i] == L'\\') last_sl = i + 1u;
            }
            if (last_sl > 0u && last_sl < MAX_PATH) {
                std::wmemcpy(g_game_dir_lower_w, host_w, last_sl);
                g_game_dir_lower_w[last_sl] = L'\0';
                g_game_dir_len_w = last_sl;
            }
        }
    }

    // 1. Zero-signature DX11 D3DCOMPILER_47.dll!D3DCompile disk DXBC cache
    // (engine_core enforces mandatory pInclude != nullptr passthrough safety!)
    if (cfg.shader_disk_cache && cfg.dll_dir_w && cfg.dll_dir_w[0]) {
        std::wstring cache_dir(cfg.dll_dir_w);
        cache_dir += L"shader_cache";
        eng::gfx::ShaderCacheConfig sc{};
        sc.host_base        = host_base;
        sc.cache_dir        = cache_dir.c_str();
        sc.compiler_dll     = "D3DCOMPILER_47.dll";
        sc.log_path         = cfg.log_path_a;
        sc.pinned_permanent = true;
        if (eng::gfx::InitD3DShaderCache(sc)) {
            g_shader_active.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 2. Adaptive PHYSFS_setBuffer read-buffer clamp (handles MSVC C++ mangled exports)
    const auto& s = stellaris_sigs::g_sigs;
    if (s.rva_physfs_freeze_config) {
        g_physfs_freeze_config = reinterpret_cast<FnPhysfsFreezeConfig>(host_base + s.rva_physfs_freeze_config);
    }
    if (cfg.physfs_adaptive_buffer && s.rva_physfs_set_buffer && s.rva_physfs_file_length) {
        g_physfs_file_length = reinterpret_cast<FnPhysfsFileLength>(host_base + s.rva_physfs_file_length);
        const uintptr_t addr = host_base + s.rva_physfs_set_buffer;
        const size_t near_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 5u);
        const size_t abs_len  = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
        void* orig = nullptr;
        if (near_len >= 5u && eng::patch::InstallInlineAuto("STELLARIS_PHYSFS_setBuffer",
                                                            addr,
                                                            near_len,
                                                            abs_len ? abs_len : 14u,
                                                            reinterpret_cast<void*>(&DetourPhysfsSetBuffer),
                                                            &orig)) {
            g_orig_physfs_set_buffer = reinterpret_cast<FnPhysfsSetBuffer>(orig);
            g_physfs_hooked.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 3. PhysFS Read-Only Static Negative Open/Stat Cache (eliminates ~50-mod directory probing storm)
    if (cfg.physfs_neg_vfs_cache && s.off_physfs_tls_err != 0u &&
        (s.rva_physfs_open_read || s.rva_physfs_platform_stat)) {
        g_off_physfs_tls_err = s.off_physfs_tls_err;
        if (!g_neg_vfs_shards.load(std::memory_order_acquire)) {
            g_neg_vfs_shards.store(new NegVfsShard[kNegVfsShards](), std::memory_order_release);
        }
        if (s.rva_physfs_open_read && s.near_physfs_open_read >= 5u) {
            const uintptr_t addr = host_base + s.rva_physfs_open_read;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_PHYSFS_OpenReadNegCache",
                                              addr,
                                              s.near_physfs_open_read,
                                              abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourPhysfsOpenRead),
                                              &orig)) {
                g_orig_physfs_open_read = reinterpret_cast<FnPhysfsOpenRead>(orig);
                g_neg_open_hooked.store(true, std::memory_order_release);
                any_ok = true;
            }
        }
        if (s.rva_physfs_platform_stat && s.near_physfs_platform_stat >= 5u) {
            const uintptr_t addr = host_base + s.rva_physfs_platform_stat;
            const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
            void* orig = nullptr;
            if (eng::patch::InstallInlineAuto("STELLARIS_PHYSFS_PlatformStatNegCache",
                                              addr,
                                              s.near_physfs_platform_stat,
                                              abs_len ? abs_len : 14u,
                                              reinterpret_cast<void*>(&DetourPhysfsPlatformStat),
                                              &orig)) {
                g_orig_physfs_stat = reinterpret_cast<FnPhysfsPlatformStat>(orig);
                g_neg_stat_hooked.store(true, std::memory_order_release);
                any_ok = true;
            }
        }
    }

    // 4. Startup Shader/Asset Cache Global RW-Spinlock Backoff (0x1E9AD20)
    if (cfg.asset_spinlock_backoff && s.rva_asset_rwlock_var != 0u) {
        const uintptr_t lock_var = host_base + s.rva_asset_rwlock_var;
        bool ok_rd = false;
        bool ok_wr = false;
        if (s.rva_asset_rd_spin_site) {
            ok_rd = EmitAssetSpinStub("STELLARIS_AssetCache_RdSpin",
                                      host_base + s.rva_asset_rd_spin_site,
                                      14u,
                                      lock_var,
                                      reinterpret_cast<void*>(&HelperAssetRwWaitReader));
        }
        if (s.rva_asset_wr_spin_site) {
            ok_wr = EmitAssetSpinStub("STELLARIS_AssetCache_WrSpin",
                                      host_base + s.rva_asset_wr_spin_site,
                                      15u,
                                      lock_var,
                                      reinterpret_cast<void*>(&HelperAssetRwWaitWriter));
        }
        if (ok_rd || ok_wr) {
            g_asset_spin_patched.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 4b. Loading-Screen SDL_PollEvent Drainer 16ms Throttle (0x01D64830)
    if (cfg.loading_pump_throttle && s.rva_loading_pump_events && s.rva_sdl_poll_event) {
        g_fn_sdl_poll_event = reinterpret_cast<FnSdlPollEvent>(host_base + s.rva_sdl_poll_event);
        if (InstallLoadingPumpThrottleStub(host_base + s.rva_loading_pump_events)) {
            g_loading_pump_patched.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 5. Playset-keyed parallel OS page-cache prewarmer
    if (cfg.startup_prefetch && cfg.dll_dir_w && cfg.dll_dir_w[0]) {
        g_manifest_path = std::wstring(cfg.dll_dir_w) + L"stellaris_startup_prefetch.bin";
        uint64_t h = 14695981039346656037ULL;
        h = sig_engine::Fnv1a64(&cfg.pe_timestamp, sizeof(cfg.pe_timestamp), h);
        h = sig_engine::Fnv1a64(&cfg.pe_size_of_image, sizeof(cfg.pe_size_of_image), h);
        g_playset_hash = h ? h : 1ULL;

        g_prefetch_engine = new eng::io::StartupPrefetchEngine();
        std::vector<std::wstring> paths;
        if (eng::io::StartupPrefetchEngine::load_manifest(g_manifest_path, g_playset_hash, paths) && !paths.empty()) {
            // Defer spawning prefetch workers until first asset read in main(), strictly after
            // static /MT CRT _initterm_e initializes host TLS locks (prevents 0xC0000409 AV).
            g_pending_prefetch_paths = std::move(paths);
            g_prefetch_pending_launch.store(true, std::memory_order_release);
            g_prefetch_armed.store(true, std::memory_order_release);
            ckit::vfs::SetStartupReadObserver(&OnStartupFileReadW);
            any_ok = true;
        } else {
            g_prefetch_engine->reset_recording(true);
            g_prefetch_learning.store(true, std::memory_order_release);
            g_prefetch_observer_seen.store(false, std::memory_order_relaxed);
            g_prefetch_recording_fast.store(true, std::memory_order_release);
            ckit::vfs::SetStartupReadObserver(&OnStartupFileReadW);
            any_ok = true;
        }
    }

    return any_ok;
}

void OnFirstGameplayTick() {
    g_prefetch_pending_launch.store(false, std::memory_order_release);
    g_prefetch_recording_fast.store(false, std::memory_order_release);
    ckit::vfs::SetStartupReadObserver(nullptr);
    if (g_vfs_cache_ref) {
        g_vfs_peak_dirs.store(g_vfs_cache_ref->PeakCachedDirCount(), std::memory_order_relaxed);
    }
    if (g_prefetch_engine) {
        g_prefetch_engine->stop_recording();
        if (g_prefetch_learning.load(std::memory_order_relaxed) &&
            !g_prefetch_saved.exchange(true, std::memory_order_acq_rel) &&
            g_prefetch_engine->recorded_count() >= 32u &&
            !g_manifest_path.empty()) {
            g_prefetch_engine->save_manifest(g_manifest_path, g_playset_hash);
        }
    }
    if (g_want_freeze_config.load(std::memory_order_relaxed) &&
        g_physfs_freeze_config &&
        !g_physfs_frozen.exchange(true, std::memory_order_acq_rel)) {
        g_physfs_freeze_config(true);
    }
}

void ShutdownStartupAccel(bool process_terminating) {
    g_prefetch_pending_launch.store(false, std::memory_order_release);
    g_prefetch_recording_fast.store(false, std::memory_order_release);
    ckit::vfs::SetStartupReadObserver(nullptr);
    if (g_physfs_frozen.exchange(false, std::memory_order_acq_rel) && g_physfs_freeze_config && !process_terminating) {
        g_physfs_freeze_config(false);
    }
    if (g_shader_active.exchange(false, std::memory_order_acq_rel) && !process_terminating) {
        eng::gfx::ShutdownD3DShaderCache();
    }
    if (g_prefetch_engine) {
        if (process_terminating) {
            g_prefetch_engine->shutdown(true);
        } else {
            delete g_prefetch_engine;
            g_prefetch_engine = nullptr;
        }
    }
    if (!process_terminating) {
        NegVfsShard* shards = g_neg_vfs_shards.exchange(nullptr, std::memory_order_acq_rel);
        if (shards) {
            for (uint32_t spin = 0u; spin < 100000u && g_neg_vfs_active.load(std::memory_order_acquire) != 0u; ++spin) {
                _mm_pause();
            }
            if (g_neg_vfs_active.load(std::memory_order_acquire) == 0u) {
                delete[] shards;
            }
        }
    }
}

StartupAccelStats GetStartupAccelStats() noexcept {
    StartupAccelStats st{};
    const auto sc = eng::gfx::GetD3DShaderCacheStats();
    st.shader_cache_active    = sc.active || g_shader_active.load(std::memory_order_relaxed);
    st.shader_hits            = sc.cache_hits;
    st.shader_misses          = sc.cache_misses;
    st.physfs_buf_hooked      = g_physfs_hooked.load(std::memory_order_relaxed);
    st.physfs_clamped         = g_physfs_clamped.load(std::memory_order_relaxed);
    st.physfs_bytes_saved     = g_physfs_bytes_saved.load(std::memory_order_relaxed);
    st.physfs_frozen          = g_physfs_frozen.load(std::memory_order_relaxed);
    st.physfs_neg_open_hooked = g_neg_open_hooked.load(std::memory_order_relaxed);
    st.physfs_neg_stat_hooked = g_neg_stat_hooked.load(std::memory_order_relaxed);
    st.physfs_neg_open_hits   = g_neg_open_hits.load(std::memory_order_relaxed);
    st.physfs_neg_stat_hits   = g_neg_stat_hits.load(std::memory_order_relaxed);
    st.asset_spin_patched     = g_asset_spin_patched.load(std::memory_order_relaxed);
    st.loading_pump_throttled = g_loading_pump_patched.load(std::memory_order_relaxed);
    st.loading_pump_skipped   = g_loading_pump_skipped;
    st.prefetch_armed         = g_prefetch_armed.load(std::memory_order_relaxed);
    st.prefetch_learning      = g_prefetch_learning.load(std::memory_order_relaxed);
    if (g_prefetch_engine) {
        const auto ps = g_prefetch_engine->stats();
        st.prefetch_files = ps.files_prefetched;
        st.prefetch_mb    = ps.bytes_prefetched >> 20u;
    }
    st.vfs_peak_dirs = g_vfs_peak_dirs.load(std::memory_order_relaxed);
    if (st.vfs_peak_dirs == 0u && g_vfs_cache_ref) {
        st.vfs_peak_dirs = g_vfs_cache_ref->PeakCachedDirCount();
    }
    return st;
}

} // namespace stellaris_startup

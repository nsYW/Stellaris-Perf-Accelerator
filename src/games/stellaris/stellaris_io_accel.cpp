#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>
#include "stellaris_io_accel.h"
#include "stellaris_sigs.h"
#include "hook_util.h"
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace stellaris_io {

namespace {

IoAccelStats g_stats{};

using FnMemFileGetSize = int32_t(__fastcall*)(const uint8_t* stream);
using FnByteArrReserve = void(__fastcall*)(uint8_t* arr, int32_t cap);
using FnGetTokenTable  = uint8_t*(__fastcall*)();
using FnTokTableLookup = void*(__fastcall*)(const uint8_t* table, const char* str);
using FnLexerNextToken = int32_t(__fastcall*)(uint8_t* lexer);
using FnWriterIndent   = void(__fastcall*)(uint8_t* writer);
using FnWriterKwTok    = void(__fastcall*)(uint8_t* writer, int32_t tok_id);
using FnWriterInt32    = void(__fastcall*)(uint8_t* writer, int32_t val);
using FnWriterUInt32   = void(__fastcall*)(uint8_t* writer, uint32_t val);
using FnWriterInt64    = void(__fastcall*)(uint8_t* writer, int64_t val);
using FnWriterUInt64   = void(__fastcall*)(uint8_t* writer, uint64_t val);
using FnWriterFixedQ15 = void(__fastcall*)(uint8_t* writer, const int64_t* val);
using FnWriterBool     = void(__fastcall*)(uint8_t* writer, uint8_t val);
using FnTokFromFixed   = uint8_t*(__fastcall*)(uint8_t* dst_tok, const int64_t* val);
using FnWriterFixed1e5 = void(__fastcall*)(uint8_t* writer, int32_t tok_id, int64_t val);
using FnWriterKeyEq    = void(__fastcall*)(uint8_t* writer, int32_t tok_id);
using FnWriterString   = void(__fastcall*)(uint8_t* writer, const char* str, uint8_t no_nl, uint8_t no_quotes);
using FnTokGetFixed    = uint8_t(__fastcall*)(const uint8_t* tok, int64_t* out_val);
using FnTokGetBool     = uint8_t(__fastcall*)(const uint8_t* tok, uint8_t* out_val);
using FnReaderGetTok   = void*(__fastcall*)(const uint8_t* reader, void* out_tok, void* a3);
using FnCTokenCopyCtor = void*(__fastcall*)(void* dst, const void* src);
using FnStreamWriteB   = void(__fastcall*)(uint8_t* stream, const void* data, int32_t len);
using FnStreamWriteU8  = void(__fastcall*)(uint8_t* stream, uint8_t byte_val);
using FnStreamReadB    = uint8_t(__fastcall*)(uint8_t* stream, void* dst, int32_t len);
using FnStreamHasMore  = uint8_t(__fastcall*)(uint8_t* stream);
using FnWriterStrTok   = void(__fastcall*)(uint8_t* writer, const uint8_t* cstr);
using FnWriterOpenBlk  = void(__fastcall*)(uint8_t* writer);
using FnWriterCloseBlk = void(__fastcall*)(uint8_t* writer);
using FnWriterFixed    = void(__fastcall*)(uint8_t* writer, const int64_t* val);
using FnWriterFloat    = void(__fastcall*)(uint8_t* writer, float val);
using FnWriterToken    = void(__fastcall*)(uint8_t* writer, const uint8_t* tok);
using FnReaderGetInt   = void(__fastcall*)(uint8_t* reader, int32_t* out);
using FnReaderGetFloat = void(__fastcall*)(uint8_t* reader, float* out);
using FnReaderGetUInt  = void(__fastcall*)(uint8_t* reader, uint32_t* out);
using FnReaderGetFixed = void(__fastcall*)(uint8_t* reader, int64_t* out);
using FnReaderGetStr   = void(__fastcall*)(uint8_t* reader, uint8_t* out_cstr, uint8_t allow_nl);
using FnReaderMalformed = void(__fastcall*)(uint8_t* reader);
using FnReaderNextStmt = void(__fastcall*)(uint8_t* reader);
using FnReaderReadVar  = void(__fastcall*)(uint8_t* reader, void* var_map);
using FnCTokenAssign   = void(__fastcall*)(uint8_t* dst, const uint8_t* src);
using FnCTokenMoveAss  = void(__fastcall*)(uint8_t* dst, uint8_t* src);
using FnTokTableGetStr = const uint8_t*(__fastcall*)(int32_t tok_id);
using FnTokTableReb    = void(__fastcall*)(uint8_t* tt);
using FnCStringAssign  = void(__fastcall*)(uint8_t* cstr, const char* src, size_t len);
using FnCrtFreeIo      = void(__fastcall*)(void* ptr);
using FnReadFloatArr   = void(__fastcall*)(uint8_t* reader, float* out);
using FnReadIntArr     = void(__fastcall*)(uint8_t* reader, int32_t* out);
using FnReadUIntArr    = void(__fastcall*)(uint8_t* reader, uint32_t* out);
using FnFixedFromStr   = int64_t*(__fastcall*)(int64_t* out, const char* s);
using FnTokReserve     = char*(__fastcall*)(uint8_t* tok, int32_t cap);
using FnTokLookupCStr  = int32_t(__fastcall*)(const char* s);
using FnLexerIsBin     = uint8_t(__fastcall*)(uint8_t* lexer);
using FnBinLexerNext   = int32_t(__fastcall*)(uint8_t* lexer);

uintptr_t        g_memfile_getchar_va = 0u;
uintptr_t        g_memfile_getsize_va = 0u;
uintptr_t        g_ctoken_arr_vtbl    = 0u;
uint32_t         g_tok_int32          = 0u;
uint32_t         g_tok_float          = 0u;
uint32_t         g_tok_bool           = 0u;
uint32_t         g_tok_string         = 0u;
uint32_t         g_tok_uint32         = 0u;
uint32_t         g_tok_fixedq15       = 0u;
uint32_t         g_tok_uint64         = 0u;
uint32_t         g_tok_int64          = 0u;

__forceinline bool AllPayloadTokensResolved() noexcept {
    return g_tok_int32 != 0u && g_tok_float != 0u && g_tok_bool != 0u &&
           g_tok_string != 0u && g_tok_uint32 != 0u && g_tok_fixedq15 != 0u &&
           g_tok_uint64 != 0u && g_tok_int64 != 0u;
}
FnMemFileGetSize g_fn_memfile_getsize = nullptr;
FnByteArrReserve g_fn_bytearr_reserve = nullptr;
FnGetTokenTable  g_fn_get_toktable    = nullptr;
FnTokTableLookup g_orig_toktable_lkp  = nullptr;
FnLexerNextToken g_orig_lexer_next    = nullptr;
FnWriterIndent   g_orig_w_indent      = nullptr;
FnWriterKwTok    g_orig_w_kw_tok      = nullptr;
FnWriterInt32    g_orig_w_i32         = nullptr;
FnWriterUInt32   g_orig_w_u32         = nullptr;
FnWriterInt64    g_orig_w_i64         = nullptr;
FnWriterUInt64   g_orig_w_u64         = nullptr;
FnWriterFixedQ15 g_orig_w_fq15        = nullptr;
FnWriterBool     g_orig_w_bool        = nullptr;
FnTokFromFixed   g_orig_tok_from_fix  = nullptr;
FnWriterFixed1e5 g_orig_w_f1e5        = nullptr;
FnWriterKeyEq    g_fn_w_key_eq        = nullptr;
FnWriterString   g_orig_w_string      = nullptr;
FnTokGetFixed    g_orig_tok_get_fix   = nullptr;
FnTokGetBool     g_orig_tok_get_bool  = nullptr;
FnReaderGetTok   g_orig_reader_get    = nullptr;
FnCTokenCopyCtor g_fn_ctoken_copyctor = nullptr;

FnWriterKeyEq     g_orig_w_key_eq       = nullptr;
FnWriterStrTok    g_orig_w_str_tok      = nullptr;
FnWriterOpenBlk   g_orig_w_open_blk     = nullptr;
FnWriterCloseBlk  g_orig_w_close_blk    = nullptr;
FnWriterFixed     g_orig_w_fixed        = nullptr;
FnWriterFloat     g_orig_w_float        = nullptr;
FnWriterToken     g_orig_w_token        = nullptr;
FnReaderGetInt    g_orig_r_get_int      = nullptr;
FnReaderGetFloat  g_orig_r_get_float    = nullptr;
FnReaderGetUInt   g_orig_r_get_uint     = nullptr;
FnReaderGetFixed  g_orig_r_get_fixed    = nullptr;
FnReaderGetStr    g_orig_r_get_str      = nullptr;
FnReaderMalformed g_fn_r_malformed      = nullptr;
FnReaderNextStmt  g_orig_r_next_stmt    = nullptr;
FnReaderReadVar   g_fn_r_read_var       = nullptr;
FnCTokenAssign    g_fn_ctok_assign      = nullptr;
FnCTokenMoveAss   g_fn_ctok_move_assign = nullptr;
FnTokTableGetStr  g_fn_tt_getstr        = nullptr;
FnTokTableReb     g_fn_tt_rebuild       = nullptr;
FnCStringAssign   g_fn_cstr_assign      = nullptr;
FnCrtFreeIo       g_fn_crt_free_io      = nullptr;
FnReadFloatArr    g_orig_r_float_arr    = nullptr;
FnReadIntArr      g_orig_r_int_arr      = nullptr;
FnReadUIntArr     g_orig_r_uint_arr     = nullptr;
FnFixedFromStr    g_orig_fixed_from_str = nullptr;
FnTokReserve      g_fn_tok_reserve      = nullptr;
FnTokLookupCStr   g_fn_tok_lookup_cstr  = nullptr;
FnBinLexerNext    g_orig_bin_lexer_next = nullptr;

bool HookFn(const char* name, uintptr_t host_base, uint32_t rva, uint8_t near_len,
            void* detour, void** out_orig) noexcept {
    if (!rva || near_len < 5u) return false;
    return perf_hook::InstallNear5Detour(name, host_base + rva, near_len, detour, out_orig);
}

alignas(64) static constexpr char kDigitPairs[201] =
    "0001020304050607080910111213141516171819"
    "2021222324252627282930313233343536373839"
    "4041424344454647484950515253545556575859"
    "6061626364656667686970717273747576777879"
    "8081828384858687888990919293949596979899";

__forceinline size_t FormatU64Core(uint64_t v, char* dst) noexcept {
    char tmp[24];
    char* p = tmp + sizeof(tmp);
    while (v >= 100ULL) {
        const uint32_t rem = static_cast<uint32_t>(v % 100ULL);
        v /= 100ULL;
        p -= 2;
        p[0] = kDigitPairs[rem * 2u];
        p[1] = kDigitPairs[rem * 2u + 1u];
    }
    if (v >= 10ULL) {
        const uint32_t rem = static_cast<uint32_t>(v);
        p -= 2;
        p[0] = kDigitPairs[rem * 2u];
        p[1] = kDigitPairs[rem * 2u + 1u];
    } else {
        *--p = static_cast<char>('0' + v);
    }
    const size_t len = static_cast<size_t>((tmp + sizeof(tmp)) - p);
    std::memcpy(dst, p, len);
    dst[len] = '\0';
    return len;
}

__forceinline void StreamWriteBytes(uint8_t* stream, const void* data, int32_t len) {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(stream);
    (*reinterpret_cast<const FnStreamWriteB*>(vt + 0x48u))(stream, data, len);
}

// CTokenTable::Lookup (0x01D73920) — Flat Open-Addressed ASCII-Lowercase Hash
struct TokHashSlot {
    uint32_t    hash;
    uint32_t    len;
    const char* key_lc;
    void*       val;
};

struct TokHashSnapshot {
    const uint8_t* table;
    const void*    root;
    int32_t        tok_count;
    uint32_t       mask;
    TokHashSlot*   slots;
    char*          str_arena;
};

constexpr uint32_t kMaxRetiredSnaps = 256u;

struct alignas(64) TokTableSlot {
    std::atomic<const TokHashSnapshot*> snap{nullptr};
    std::atomic<const uint8_t*>         seen_root{nullptr};
    std::atomic<int32_t>                seen_cnt{0};
    std::atomic<uint32_t>               stable_hits{0u};
    std::atomic<uint32_t>               building{0u};
};

alignas(64) TokTableSlot                g_tok_singleton_slot{};
alignas(64) std::atomic<const uint8_t*> g_tok_singleton{nullptr};
alignas(64) std::atomic<uint32_t>       g_tok_retired_cnt{0u};
SRWLOCK                                 g_tok_retire_lock = SRWLOCK_INIT;
std::vector<const TokHashSnapshot*>     g_tok_retired_cur;
std::vector<const TokHashSnapshot*>     g_tok_retired_prev;

__forceinline uint8_t AsciiLower(uint8_t c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32u) : c;
}

void DestroyTokHashSnapshot(const TokHashSnapshot* snap) noexcept {
    if (!snap) return;
    delete[] snap->slots;
    delete[] snap->str_arena;
    delete snap;
}

void RetireTokHashSnapshot(const TokHashSnapshot* old_snap) noexcept {
    if (!old_snap) return;
    AcquireSRWLockExclusive(&g_tok_retire_lock);
    try {
        g_tok_retired_cur.push_back(old_snap);
    } catch (...) {
    }
    g_tok_retired_cnt.store(static_cast<uint32_t>(g_tok_retired_cur.size()), std::memory_order_release);
    ReleaseSRWLockExclusive(&g_tok_retire_lock);
}

void WalkTstCollect(const uint8_t* node, std::string& prefix,
                    std::vector<std::pair<std::string, void*>>& out) {
    if (!node) return;
    const uint8_t* left  = *reinterpret_cast<const uint8_t* const*>(node + 0x10u);
    const uint8_t* mid   = *reinterpret_cast<const uint8_t* const*>(node + 0x20u);
    const uint8_t* right = *reinterpret_cast<const uint8_t* const*>(node + 0x18u);
    void*          val   = *reinterpret_cast<void* const*>(node + 0x00u);
    const char     ch    = *reinterpret_cast<const char*>(node + 0x08u);

    if (left) WalkTstCollect(left, prefix, out);
    prefix.push_back(static_cast<char>(AsciiLower(static_cast<uint8_t>(ch))));
    if (val) out.emplace_back(prefix, val);
    if (mid) WalkTstCollect(mid, prefix, out);
    prefix.pop_back();
    if (right) WalkTstCollect(right, prefix, out);
}

const TokHashSnapshot* BuildTokHashSnapshot(const uint8_t* table, const uint8_t* root, int32_t tok_cnt) {
    std::vector<std::pair<std::string, void*>> entries;
    entries.reserve(static_cast<size_t>(tok_cnt > 0 ? tok_cnt : 1024));
    std::string prefix;
    prefix.reserve(64u);
    WalkTstCollect(root, prefix, entries);
    if (entries.empty() || entries.size() >= (1u << 20u)) return nullptr;

    uint32_t cap = 256u;
    const size_t min_cap = entries.size() * 2u + 64u;
    while (cap < min_cap && cap < (1u << 21u)) cap <<= 1u;
    if (min_cap > cap) return nullptr;

    size_t arena_bytes = 0u;
    for (const auto& kv : entries) arena_bytes += kv.first.size() + 1u;

    auto* snap      = new TokHashSnapshot{};
    snap->table     = table;
    snap->root      = root;
    snap->tok_count = tok_cnt;
    snap->mask      = cap - 1u;
    snap->slots     = new TokHashSlot[cap]{};
    snap->str_arena = new char[arena_bytes];

    char* ap = snap->str_arena;
    for (const auto& kv : entries) {
        const uint32_t len = static_cast<uint32_t>(kv.first.size());
        std::memcpy(ap, kv.first.data(), len + 1u);
        uint32_t h = 2166136261u;
        for (uint32_t i = 0u; i < len; ++i) {
            h ^= static_cast<uint8_t>(ap[i]);
            h *= 16777619u;
        }
        uint32_t sl = h & snap->mask;
        while (snap->slots[sl].val != nullptr) {
            sl = (sl + 1u) & snap->mask;
        }
        snap->slots[sl] = {h, len, ap, kv.second};
        ap += len + 1u;
    }
    return snap;
}

__forceinline void* ProbeTokHashSnapshot(const TokHashSnapshot* snap, const char* str) noexcept {
    uint32_t h = 2166136261u;
    const char* p = str;
    while (*p) {
        h ^= AsciiLower(static_cast<uint8_t>(*p++));
        h *= 16777619u;
    }
    const uint32_t len = static_cast<uint32_t>(p - str);
    if (len == 0u) return nullptr;

    uint32_t sl = h & snap->mask;
    for (;;) {
        const auto& e = snap->slots[sl];
        if (!e.val) return nullptr;
        if (e.hash == h && e.len == len) {
            bool eq = true;
            for (uint32_t i = 0u; i < len; ++i) {
                if (AsciiLower(static_cast<uint8_t>(str[i])) != static_cast<uint8_t>(e.key_lc[i])) {
                    eq = false;
                    break;
                }
            }
            if (eq) return e.val;
        }
        sl = (sl + 1u) & snap->mask;
    }
}

void* __fastcall DetourTokTableLookup(const uint8_t* table, const char* str) {
    if (!table || !str || !str[0]) {
        return (table && str) ? g_orig_toktable_lkp(table, str) : nullptr;
    }
    // CStringMap layout (sizeof == 0x48): +0x08 root, +0x10 is_building (0=TST, 1=unsorted list), +0x14 count
    if (*reinterpret_cast<const volatile uint8_t*>(table + 0x10u) != 0u) {
        return g_orig_toktable_lkp(table, str);
    }
    const uint8_t* root = *reinterpret_cast<const uint8_t* const volatile*>(table + 0x08u);
    if (!root) return nullptr;
    const int32_t cur_cnt = *reinterpret_cast<const volatile int32_t*>(table + 0x14u);

    // Restrict hash-snapshot caching strictly to the append-only global CTokenTable singleton;
    // non-singleton CStringMap instances (18+ in stellaris.exe) can be cleared/rebuilt in-place
    // and must never serve a cached snapshot (prevents ABA stale-pointer UAF).
    const uint8_t* singleton = g_tok_singleton.load(std::memory_order_acquire);
    if (!singleton && g_fn_get_toktable) {
        singleton = g_fn_get_toktable();
        if (singleton) {
            g_tok_singleton.store(singleton, std::memory_order_release);
        }
    }
    if (!singleton || table != singleton) {
        return g_orig_toktable_lkp(table, str);
    }

    TokTableSlot* slot = &g_tok_singleton_slot;
    const TokHashSnapshot* snap = slot->snap.load(std::memory_order_acquire);
    bool want_rebuild = false;
    if (snap && snap->table == table && snap->root == root) {
        if (snap->tok_count == cur_cnt) {
            return ProbeTokHashSnapshot(snap, str);
        }
        if (cur_cnt > snap->tok_count) {
            // Global CTokenTable is append-only: HIT in snapshot is immediately exact
            if (void* hit = ProbeTokHashSnapshot(snap, str)) {
                return hit;
            }
            // Geometric growth threshold (12.5%, min 512) prevents exhausting kMaxRetiredSnaps
            // on large 250k+ token modpacks while keeping miss rate tiny.
            const int32_t min_delta = (snap->tok_count >= 4096) ? (snap->tok_count >> 3) : 512;
            want_rebuild = (cur_cnt - snap->tok_count >= min_delta);
        } else {
            want_rebuild = true;
        }
    } else {
        want_rebuild = true;
    }

    // Wait for (root, count) to stabilize for 64 hits before building; cap total retired snapshots
    if (want_rebuild && cur_cnt >= 64) {
        const bool can_build = (snap == nullptr) ||
                               (g_tok_retired_cnt.load(std::memory_order_relaxed) < kMaxRetiredSnaps);
        if (can_build) {
            if (slot->seen_cnt.load(std::memory_order_relaxed) != cur_cnt ||
                slot->seen_root.load(std::memory_order_relaxed) != root) {
                slot->seen_cnt.store(cur_cnt, std::memory_order_relaxed);
                slot->seen_root.store(root, std::memory_order_relaxed);
                slot->stable_hits.store(0u, std::memory_order_relaxed);
            } else if (slot->stable_hits.fetch_add(1u, std::memory_order_relaxed) == 64u) {
                uint32_t expected = 0u;
                if (slot->building.compare_exchange_strong(expected, 1u, std::memory_order_acquire)) {
                    const TokHashSnapshot* old_snap = slot->snap.load(std::memory_order_relaxed);
                    if (old_snap == nullptr ||
                        g_tok_retired_cnt.load(std::memory_order_relaxed) < kMaxRetiredSnaps) {
                        if (*reinterpret_cast<const volatile uint8_t*>(table + 0x10u) == 0u &&
                            *reinterpret_cast<const volatile int32_t*>(table + 0x14u) == cur_cnt &&
                            *reinterpret_cast<const uint8_t* const volatile*>(table + 0x08u) == root) {
                            const TokHashSnapshot* built = BuildTokHashSnapshot(table, root, cur_cnt);
                            if (built) {
                                // Verify table did not mutate mid-walk before publishing
                                if (*reinterpret_cast<const volatile uint8_t*>(table + 0x10u) == 0u &&
                                    *reinterpret_cast<const volatile int32_t*>(table + 0x14u) == cur_cnt &&
                                    *reinterpret_cast<const uint8_t* const volatile*>(table + 0x08u) == root) {
                                    if (old_snap) {
                                        RetireTokHashSnapshot(old_snap);
                                    }
                                    slot->snap.store(built, std::memory_order_release);
                                } else {
                                    DestroyTokHashSnapshot(built);
                                }
                            }
                        }
                    }
                    slot->building.store(0u, std::memory_order_release);
                }
            }
        }
    }
    return g_orig_toktable_lkp(table, str);
}

// CLexer::NextToken (0x01D72B70) Direct RAM-Pointer Scan for CMemoryFile
// Bit 0 (0x01): C-locale isspace (0x09..0x0D, 0x20)
// Bit 1 (0x02): 12 single-char delimiter tokens (! " # ( ) , ; < = > { })
alignas(64) static constexpr uint8_t kLexClass[256] = {
    0,0,0,0,0,0,0,0, 0,1,1,1,1,1,0,0, // 0x00..0x0F (\t \n \v \f \r = 1)
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, // 0x10..0x1F
    1,2,2,2,0,0,0,0, 2,2,0,0,2,0,0,0, // 0x20..0x2F (' '=1, ! " # ( ) , =2)
    0,0,0,0,0,0,0,0, 0,0,0,2,2,2,2,0, // 0x30..0x3F (; < = > =2)
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, // 0x40..0x4F
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, // 0x50..0x5F
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, // 0x60..0x6F
    0,0,0,0,0,0,0,0, 0,0,0,2,0,2,0,0, // 0x70..0x7F ({ } =2)
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0
};

__forceinline int32_t SingleDelimTokId(uint8_t ch) noexcept {
    switch (ch) {
        case '=': return 1;
        case '"': return 2;
        case '{': return 3;
        case '}': return 4;
        case '(': return 5;
        case ')': return 6;
        case ',': return 8;
        case '#':
        case ';': return 9;
        case '>': return 0x1D3;
        case '<': return 0x1D4;
        case '!': return 0x426;
        default:  return 0;
    }
}

__forceinline void SetLexerTokenString(uint8_t* lexer, const char* src, int32_t len,
                                       int32_t tok_id, uint8_t is_quoted) {
    *reinterpret_cast<int32_t*>(lexer + 0x18u) = tok_id;
    *reinterpret_cast<uint8_t*>(lexer + 0x1Cu) = is_quoted;
    const int32_t need = len + 1;
    if (need > *reinterpret_cast<const int32_t*>(lexer + 0x30u)) {
        g_fn_bytearr_reserve(lexer + 0x20u, need);
    }
    char* dst = *reinterpret_cast<char**>(lexer + 0x28u);
    if (src && len > 0) std::memcpy(dst, src, static_cast<size_t>(len));
    dst[len] = '\0';
    *reinterpret_cast<int32_t*>(lexer + 0x34u) = need;
}

int32_t __fastcall DetourLexerNextToken(uint8_t* lexer) {
    if (*reinterpret_cast<const uint8_t*>(lexer + 0x13Cu) == 1u) {
        *reinterpret_cast<uint8_t*>(lexer + 0x13Cu) = 0u;
        return *reinterpret_cast<const int32_t*>(lexer + 0x10u);
    }

    uint8_t* stream = *reinterpret_cast<uint8_t**>(lexer + 0x08u);
    if (!stream) return g_orig_lexer_next(lexer);
    const uintptr_t svt = *reinterpret_cast<const uintptr_t*>(stream);
    if (*reinterpret_cast<const uintptr_t*>(svt + 0x08u) != g_memfile_getchar_va ||
        *reinterpret_cast<const uintptr_t*>(svt + 0x80u) != g_memfile_getsize_va ||
        *reinterpret_cast<const uint8_t*>(stream + 0x9Cu) != 0u) {
        return g_orig_lexer_next(lexer);
    }

    const int32_t fsize = g_fn_memfile_getsize(stream);
    if (fsize < 0) return g_orig_lexer_next(lexer);
    const uint8_t* owned = *reinterpret_cast<const uint8_t* const*>(stream + 0x80u);
    const uint8_t* fdata = owned
                               ? *reinterpret_cast<const uint8_t* const*>(owned + 8u)
                               : *reinterpret_cast<const uint8_t* const*>(stream + 0x88u);
    if (!fdata && fsize > 0) return g_orig_lexer_next(lexer);

    // Snapshot stream state for exact writeback (or rollback on malformed escape)
    const int32_t orig_pos   = *reinterpret_cast<const int32_t*>(stream + 0x94u);
    const int32_t orig_line  = *reinterpret_cast<const int32_t*>(stream + 0x08u);
    const uint8_t orig_lastc = *reinterpret_cast<const uint8_t*>(stream + 0x10u);
    const uint8_t orig_unget = *reinterpret_cast<const uint8_t*>(stream + 0x11u);

    int32_t pos   = orig_pos;
    int32_t line  = orig_line;
    uint8_t lastc = orig_lastc;
    uint8_t unget = orig_unget;

    auto getc_ram = [&]() noexcept -> uint8_t {
        if (lastc == '\n') ++line;
        if (unget) { unget = 0u; return lastc; }
        const uint8_t ch = (pos < fsize) ? fdata[pos] : 0xFFu;
        ++pos;
        lastc = ch;
        return ch;
    };
    auto flush_stream = [&]() noexcept {
        *reinterpret_cast<int32_t*>(stream + 0x94u) = pos;
        *reinterpret_cast<int32_t*>(stream + 0x08u) = line;
        *reinterpret_cast<uint8_t*>(stream + 0x10u) = lastc;
        *reinterpret_cast<uint8_t*>(stream + 0x11u) = unget;
    };

    for (;;) {
        uint8_t ch = getc_ram();
        while (pos <= fsize && (kLexClass[ch] & 1u)) {
            ch = getc_ram();
        }
        if (pos > fsize && ch == 0xFFu) {
            flush_stream();
            return 0;
        }

        const int32_t delim_id = SingleDelimTokId(ch);

        // Comment ('#' or ';'): set token type = 9 (matching vanilla 0x1D7BC3D), skip until '\n' or EOF, then loop
        if (delim_id == 9) {
            *reinterpret_cast<int32_t*>(lexer + 0x18u) = 9;
            if (unget == 0u && lastc != '\n') {
                // Fast memchr scan to '\n' directly in RAM!
                if (pos < fsize) {
                    const auto* nl = static_cast<const uint8_t*>(
                        std::memchr(fdata + pos, '\n', static_cast<size_t>(fsize - pos)));
                    if (nl) {
                        pos   = static_cast<int32_t>(nl - fdata) + 1;
                        lastc = '\n';
                    } else {
                        pos   = fsize + 1;
                        lastc = 0xFFu;
                    }
                } else {
                    ch = getc_ram();
                    (void)ch;
                }
            } else {
                do {
                    ch = getc_ram();
                } while (pos <= fsize && ch != '\n');
            }
            continue;
        }

        if (delim_id == 2) {
            // Fast scan ahead in RAM for closing '"' with zero backslashes
            if (unget == 0u && pos < fsize) {
                const int32_t start = pos;
                bool has_bs = false;
                int32_t scan = start;
                int32_t scan_line = line;
                while (scan < fsize) {
                    const uint8_t c = fdata[scan];
                    if (c == '"') break;
                    if (c == '\\') { has_bs = true; break; }
                    if (c == '\n') ++scan_line;
                    ++scan;
                }
                if (!has_bs && scan < fsize && fdata[scan] == '"') {
                    // Pure unescaped quoted string (99.8% of all quoted tokens!)
                    const int32_t slen = scan - start;
                    line  = scan_line;
                    if (lastc == '\n') ++line;
                    pos   = scan + 1;
                    lastc = '"';
                    SetLexerTokenString(lexer, reinterpret_cast<const char*>(fdata + start), slen, 0x0F, 1u);
                    flush_stream();
                    return 1;
                }
            }

            // General quoted string with escapes (rollback & delegate on malformed \x)
            char stack_tmp[512];
            std::vector<char> heap_tmp;
            int32_t out_len = 0;
            uint8_t prev = 0u;
            uint8_t c = getc_ram();
            while (pos <= fsize) {
                if (c == '"') {
                    if (prev != '\\') break;
                    --out_len;
                    prev = 0u;
                } else if (prev == '\\') {
                    if (c == '\\') {
                        --out_len;
                        prev = 0u;
                    } else {
                        // Malformed escape -> restore exact stream state & let engine log verbatim!
                        *reinterpret_cast<int32_t*>(stream + 0x94u) = orig_pos;
                        *reinterpret_cast<int32_t*>(stream + 0x08u) = orig_line;
                        *reinterpret_cast<uint8_t*>(stream + 0x10u) = orig_lastc;
                        *reinterpret_cast<uint8_t*>(stream + 0x11u) = orig_unget;
                        return g_orig_lexer_next(lexer);
                    }
                } else {
                    prev = c;
                }

                if (heap_tmp.empty() && out_len < static_cast<int32_t>(sizeof(stack_tmp))) {
                    stack_tmp[out_len++] = static_cast<char>(c);
                } else {
                    if (heap_tmp.empty()) {
                        heap_tmp.assign(stack_tmp, stack_tmp + out_len);
                    }
                    heap_tmp.resize(static_cast<size_t>(out_len));
                    heap_tmp.push_back(static_cast<char>(c));
                    ++out_len;
                }
                c = getc_ram();
            }
            const char* src_ptr = heap_tmp.empty() ? stack_tmp : heap_tmp.data();
            SetLexerTokenString(lexer, src_ptr, out_len, 0x0F, 1u);
            flush_stream();
            return 1;
        }

        // Two-char relational operators: >= (0x3CB), <= (0x3CC), != (0x427)
        if (delim_id == 0x1D3 || delim_id == 0x1D4 || delim_id == 0x426) {
            const uint8_t next = getc_ram();
            if (next == '=') {
                char two[2] = {static_cast<char>(ch), '='};
                const int32_t id2 = (delim_id == 0x1D3) ? 0x3CB : ((delim_id == 0x1D4) ? 0x3CC : 0x427);
                SetLexerTokenString(lexer, two, 2, id2, 0u);
                flush_stream();
                return 1;
            }
            unget = 1u;
            if (lastc == '\n') --line;
            char one[1] = {static_cast<char>(ch)};
            SetLexerTokenString(lexer, one, 1, delim_id, 0u);
            flush_stream();
            return 1;
        }

        if (delim_id != 0) {
            char one[1] = {static_cast<char>(ch)};
            SetLexerTokenString(lexer, one, 1, delim_id, 0u);
            flush_stream();
            return 1;
        }

        // Unquoted identifier / number token!
        // `ch` is the first byte; scan directly in RAM until whitespace or delimiter or EOF
        int32_t tok_len = 1;
        uint8_t stop_ch = 0u;
        const char* tok_src = nullptr;
        char small_tok[128];

        if (unget == 0u && pos <= fsize) {
            // Start byte is already at fdata[pos - 1] (when pos >= 1 and ch == fdata[pos - 1])
            const bool contiguous = (pos >= 1 && fdata[pos - 1] == ch);
            const int32_t start_idx = pos - 1;
            int32_t scan = pos;
            while (scan < fsize && kLexClass[fdata[scan]] == 0u) {
                ++scan;
            }
            tok_len = 1 + (scan - pos);
            if (scan < fsize) {
                stop_ch = fdata[scan];
                pos     = scan + 1;
                lastc   = stop_ch;
                if (kLexClass[stop_ch] & 2u) {
                    unget = 1u;
                }
            } else {
                stop_ch = 0xFFu;
                pos     = fsize + 1;
                lastc   = 0xFFu;
            }
            if (contiguous) {
                tok_src = reinterpret_cast<const char*>(fdata + start_idx);
            } else {
                // Rare: first char came from unget buffer -> copy ch + fdata[orig..scan]
                if (tok_len <= static_cast<int32_t>(sizeof(small_tok))) {
                    small_tok[0] = static_cast<char>(ch);
                    if (tok_len > 1) std::memcpy(small_tok + 1, fdata + (start_idx + 1), static_cast<size_t>(tok_len - 1));
                    tok_src = small_tok;
                } else {
                    SetLexerTokenString(lexer, nullptr, tok_len, 0, 0u);
                    char* dst = *reinterpret_cast<char**>(lexer + 0x28u);
                    dst[0] = static_cast<char>(ch);
                    std::memcpy(dst + 1, fdata + (start_idx + 1), static_cast<size_t>(tok_len - 1));
                    dst[tok_len] = '\0';
                    tok_src = nullptr; // already written
                }
            }
        } else {
            // Fallback character-by-character (only if pos > fsize on entry)
            small_tok[0] = static_cast<char>(ch);
            stop_ch = getc_ram();
            if (kLexClass[stop_ch] & 2u) {
                unget = 1u;
                if (lastc == '\n') --line;
            }
            tok_src = small_tok;
        }

        if (tok_src) {
            SetLexerTokenString(lexer, tok_src, tok_len, 0, 0u);
        }
        const char* tstr = *reinterpret_cast<const char* const*>(lexer + 0x28u);

        // Classify token ID (exact match of 0x1D73057..0x1D730C8):
        // Leading digit or '-' -> 0x0C (number)
        int32_t final_id = 0x0C;
        const uint8_t c0 = static_cast<uint8_t>(tstr[0]);
        if (!((c0 >= '0' && c0 <= '9') || c0 == '-')) {
            uint8_t* tt = g_fn_get_toktable();
            void* entry = nullptr;
            if (tt) {
                entry = DetourTokTableLookup(tt, tstr);
            }
            if (entry) {
                const int32_t eid = *reinterpret_cast<const int32_t*>(entry);
                if (eid != 0x0C) {
                    final_id = eid;
                } else {
                    // Check if all chars in [0-9\-.]
                    bool all_num = true;
                    for (int32_t k = 0; k < tok_len; ++k) {
                        const uint8_t ck = static_cast<uint8_t>(tstr[k]);
                        if (!((ck >= '0' && ck <= '9') || ck == '-' || ck == '.')) {
                            all_num = false;
                            break;
                        }
                    }
                    final_id = all_num ? 0x0C : 0x0F;
                }
            } else {
                bool all_num = true;
                for (int32_t k = 0; k < tok_len; ++k) {
                    const uint8_t ck = static_cast<uint8_t>(tstr[k]);
                    if (!((ck >= '0' && ck <= '9') || ck == '-' || ck == '.')) {
                        all_num = false;
                        break;
                    }
                }
                final_id = all_num ? 0x0C : 0x0F;
            }
        }
        *reinterpret_cast<int32_t*>(lexer + 0x18u) = final_id;
        flush_stream();
        return (stop_ch == 0xFFu) ? 0 : 1;
    }
}

// CWriter Save-Game Serialization Suite (11 Entry Points)
// Helper: fetch keyword token text from CTokenTable::entries[tok_id] (stride 0x30)
__forceinline bool GetKeywordTokenStr(int32_t tok_id, const char*& out_str, int32_t& out_len) noexcept {
    if (!g_fn_get_toktable || tok_id < 0) return false;
    const uint8_t* tt = g_fn_get_toktable();
    if (!tt) return false;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tt + 0x7Cu);
    if (tok_id >= cnt) return false;
    const uint8_t* entries = *reinterpret_cast<const uint8_t* const*>(tt + 0x70u);
    if (!entries) return false;
    const uint8_t* e = entries + static_cast<size_t>(tok_id) * 0x30u;
    out_len = *reinterpret_cast<const int32_t*>(e + 0x20u);
    const uint64_t cap = *reinterpret_cast<const uint64_t*>(e + 0x28u);
    out_str = (cap >= 0x10ULL) ? *reinterpret_cast<const char* const*>(e + 0x10u)
                               : reinterpret_cast<const char*>(e + 0x10u);
    return (out_str != nullptr && out_len >= 0);
}

int32_t g_save_indent_cap = 8; // -1 = unlimited vanilla, 0..64 = max emitted text-save tabs

__forceinline int32_t ClampSaveIndent(int32_t depth) noexcept {
    if (depth <= 0) return 0;
    const int32_t cap = g_save_indent_cap;
    return (cap >= 0 && depth > cap) ? cap : depth;
}

void __fastcall DetourWriteIndent(uint8_t* writer) {
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) return;
    const int32_t depth = ClampSaveIndent(*reinterpret_cast<const int32_t*>(writer + 8u));
    if (depth <= 0) return;

    const char* tab_s = nullptr;
    int32_t tab_len = 0;
    if (!GetKeywordTokenStr(0x11, tab_s, tab_len)) {
        g_orig_w_indent(writer);
        return;
    }
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (tab_len == 1 && depth <= 64) {
        char buf[64];
        std::memset(buf, tab_s[0], static_cast<size_t>(depth));
        StreamWriteBytes(stream, buf, depth);
        return;
    }
    for (int32_t i = 0; i < depth; ++i) {
        StreamWriteBytes(stream, tab_s, tab_len);
    }
}

void __fastcall DetourWriteKeywordTok(uint8_t* writer, int32_t tok_id) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        const char* s = nullptr;
        int32_t len = 0;
        if (GetKeywordTokenStr(tok_id, s, len)) {
            if (len > 0) StreamWriteBytes(stream, s, len);
            return;
        }
        g_orig_w_kw_tok(writer, tok_id);
        return;
    }
    if (tok_id >= 0x10 && tok_id <= 0x12) return;
    if (AllPayloadTokensResolved() && tok_id > 0 && tok_id <= 0xFFFF && g_fn_get_toktable) {
        const uint32_t uid = static_cast<uint32_t>(tok_id);
        const bool is_payload_tag =
            (uid == g_tok_int32 || uid == g_tok_float || uid == g_tok_bool ||
             uid == g_tok_string || uid == g_tok_uint32 || uid == g_tok_fixedq15 ||
             uid == g_tok_uint64 || uid == g_tok_int64);
        if (!is_payload_tag) {
            const uint8_t* tt = g_fn_get_toktable();
            if (tt) {
                const int32_t dyn_lo = *reinterpret_cast<const int32_t*>(tt + 0x84u);
                const int32_t dyn_hi = *reinterpret_cast<const int32_t*>(tt + 0x80u);
                if (!(tok_id > dyn_lo && tok_id < dyn_hi)) {
                    const uint16_t id16 = static_cast<uint16_t>(tok_id);
                    StreamWriteBytes(stream, &id16, 2);
                    return;
                }
            }
        }
    }
    g_orig_w_kw_tok(writer, tok_id);
}

void __fastcall DetourWriteInt32(uint8_t* writer, int32_t val) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_int32 == 0u) {
            g_orig_w_i32(writer, val);
            return;
        }
        uint8_t buf[6];
        const uint16_t tag = static_cast<uint16_t>(g_tok_int32);
        std::memcpy(buf, &tag, 2u);
        std::memcpy(buf + 2, &val, 4u);
        StreamWriteBytes(stream, buf, 6);
        return;
    }
    char buf[16];
    const size_t len = FormatInt32Fast(val, buf);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
}

void __fastcall DetourWriteUInt32(uint8_t* writer, uint32_t val) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_uint32 == 0u) {
            g_orig_w_u32(writer, val);
            return;
        }
        uint8_t buf[6];
        const uint16_t tag = static_cast<uint16_t>(g_tok_uint32);
        std::memcpy(buf, &tag, 2u);
        std::memcpy(buf + 2, &val, 4u);
        StreamWriteBytes(stream, buf, 6);
        return;
    }
    char buf[16];
    const size_t len = FormatUInt32Fast(val, buf);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
}

void __fastcall DetourWriteInt64(uint8_t* writer, int64_t val) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_int64 == 0u) {
            g_orig_w_i64(writer, val);
            return;
        }
        uint8_t buf[10];
        const uint16_t tag = static_cast<uint16_t>(g_tok_int64);
        std::memcpy(buf, &tag, 2u);
        std::memcpy(buf + 2, &val, 8u);
        StreamWriteBytes(stream, buf, 10);
        return;
    }
    char buf[24];
    const size_t len = FormatInt64Fast(val, buf);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
}

void __fastcall DetourWriteUInt64(uint8_t* writer, uint64_t val) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_uint64 == 0u) {
            g_orig_w_u64(writer, val);
            return;
        }
        uint8_t buf[10];
        const uint16_t tag = static_cast<uint16_t>(g_tok_uint64);
        std::memcpy(buf, &tag, 2u);
        std::memcpy(buf + 2, &val, 8u);
        StreamWriteBytes(stream, buf, 10);
        return;
    }
    char buf[24];
    const size_t len = FormatUInt64Fast(val, buf);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
}

void __fastcall DetourWriteFixedQ15(uint8_t* writer, const int64_t* vptr) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    const int64_t raw = *vptr;
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_fixedq15 == 0u) {
            g_orig_w_fq15(writer, vptr);
            return;
        }
        uint8_t buf[10];
        const uint16_t tag = static_cast<uint16_t>(g_tok_fixedq15);
        std::memcpy(buf, &tag, 2u);
        std::memcpy(buf + 2, &raw, 8u);
        StreamWriteBytes(stream, buf, 10);
        return;
    }
    char buf[32];
    const size_t len = FormatFixedQ15Fast(raw, buf);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
}

void __fastcall DetourWriteBool(uint8_t* writer, uint8_t val) {
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_bool == 0u) {
            g_orig_w_bool(writer, val);
            return;
        }
        uint8_t buf[3];
        const uint16_t tag = static_cast<uint16_t>(g_tok_bool);
        std::memcpy(buf, &tag, 2u);
        buf[2] = static_cast<uint8_t>(val ? 1u : 0u);
        StreamWriteBytes(stream, buf, 3);
        return;
    }
    if (val) {
        StreamWriteBytes(stream, "yes", 3);
    } else {
        StreamWriteBytes(stream, "no", 2);
    }
}

uint8_t* __fastcall DetourTokFromFixed(uint8_t* dst, const int64_t* vptr) {
    *reinterpret_cast<uint32_t*>(dst + 0x00u)  = g_tok_float;
    *reinterpret_cast<uint8_t*>(dst + 0x04u)   = 0u;
    *reinterpret_cast<uintptr_t*>(dst + 0x08u) = g_ctoken_arr_vtbl;
    char* inline_buf = reinterpret_cast<char*>(dst + 0x20u);
    *reinterpret_cast<char**>(dst + 0x10u)     = inline_buf;
    *reinterpret_cast<uint32_t*>(dst + 0x18u)  = 0x100u;
    *reinterpret_cast<uint32_t*>(dst + 0x1Cu)  = 0x100u;
    (void)FormatFixed1e5Fast(*vptr, inline_buf);
    return dst;
}

void __fastcall DetourWriteFixedPoint1e5(uint8_t* writer, int32_t tok_id, int64_t val) {
    const bool is_bin = (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u);
    if (is_bin && g_tok_int64 == 0u) {
        g_orig_w_f1e5(writer, tok_id, val);
        return;
    }
    g_fn_w_key_eq(writer, tok_id);
    if (is_bin) {
        DetourWriteInt64(writer, val);
    } else {
        uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
        char buf[32];
        const size_t len = FormatFixed1e5Fast(val, buf);
        StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
    }
    DetourWriteKeywordTok(writer, 0x10);
}

void __fastcall DetourWriteString(uint8_t* writer, const char* str, uint8_t no_nl, uint8_t no_quotes) {
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u || no_quotes != 0u || !str) {
        g_orig_w_string(writer, str, no_nl, no_quotes);
        return;
    }
    const size_t len = std::strlen(str);
    if (len > 1024u) {
        g_orig_w_string(writer, str, no_nl, no_quotes);
        return;
    }
    char buf[2052];
    size_t out = 0u;
    buf[out++] = '"';
    for (size_t i = 0u; i < len; ++i) {
        const char c = str[i];
        if (c == '\\' || c == '"') buf[out++] = '\\';
        buf[out++] = c;
    }
    buf[out++] = '"';
    uint8_t* stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(out));
    if (no_nl == 0u) {
        DetourWriteKeywordTok(writer, 0x10);
    }
}

// CReader Load-Time Suite (GetFixedPoint, GetBool, GetTokenCopy)
uint8_t __fastcall DetourTokGetFixedPoint(const uint8_t* tok, int64_t* out_val) {
    const char* s = tok ? *reinterpret_cast<const char* const*>(tok + 0x10u) : nullptr;
    if (!s) return g_orig_tok_get_fix(tok, out_val);
    const int rc = ParseFixed1e5Fast(s, out_val);
    if (rc >= 0) return static_cast<uint8_t>(rc);
    return g_orig_tok_get_fix(tok, out_val);
}

uint8_t __fastcall DetourTokGetBool(const uint8_t* tok, uint8_t* out_val) {
    const char* s = tok ? *reinterpret_cast<const char* const*>(tok + 0x10u) : nullptr;
    if (!s) return 0u;
    const uint8_t c0 = AsciiLower(static_cast<uint8_t>(s[0]));
    if (c0 == 'y' && AsciiLower(static_cast<uint8_t>(s[1])) == 'e' &&
        AsciiLower(static_cast<uint8_t>(s[2])) == 's' && s[3] == '\0') {
        *out_val = 1u;
        return 1u;
    }
    if (c0 == 'n' && AsciiLower(static_cast<uint8_t>(s[1])) == 'o' && s[2] == '\0') {
        *out_val = 0u;
        return 1u;
    }
    return 0u;
}

void* __fastcall DetourReaderGetTokenCopy(const uint8_t* reader, void* out_tok, void* a3) {
    const uint8_t* lexer = *reinterpret_cast<const uint8_t* const*>(reader + 0x30u);
    if (lexer) {
        const uint8_t is_quoted = *reinterpret_cast<const uint8_t*>(lexer + 0x1Cu);
        const int32_t sz        = *reinterpret_cast<const int32_t*>(lexer + 0x34u);
        const char*   data      = *reinterpret_cast<const char* const*>(lexer + 0x28u);
        if (is_quoted != 0u || sz <= 0 || !data || data[0] != '@') {
            g_fn_ctoken_copyctor(out_tok, lexer + 0x18u);
            return out_tok;
        }
    }
    return g_orig_reader_get(reader, out_tok, a3);
}

} // namespace

size_t FormatInt32Fast(int32_t v, char* dst) noexcept {
    if (v < 0) {
        *dst++ = '-';
        const uint64_t uv = static_cast<uint64_t>(-static_cast<int64_t>(v));
        return 1u + FormatU64Core(uv, dst);
    }
    return FormatU64Core(static_cast<uint64_t>(v), dst);
}

size_t FormatUInt32Fast(uint32_t v, char* dst) noexcept {
    return FormatU64Core(static_cast<uint64_t>(v), dst);
}

size_t FormatInt64Fast(int64_t v, char* dst) noexcept {
    if (v < 0) {
        *dst++ = '-';
        const uint64_t uv = 0ULL - static_cast<uint64_t>(v);
        return 1u + FormatU64Core(uv, dst);
    }
    return FormatU64Core(static_cast<uint64_t>(v), dst);
}

size_t FormatUInt64Fast(uint64_t v, char* dst) noexcept {
    return FormatU64Core(v, dst);
}

size_t FormatFixed1e5Fast(int64_t raw, char* dst) noexcept {
    // Bit-exact with CToken::FromFixedPoint (0x01D67420): "%s%lld" or "%s%lld.%s" (5-digit frac, trimmed).
    char* p = dst;
    const bool neg = (raw < 0);
    const uint64_t abs_raw = neg ? (0ULL - static_cast<uint64_t>(raw)) : static_cast<uint64_t>(raw);
    const uint64_t ip = abs_raw / 100000ULL;
    const uint32_t fr = static_cast<uint32_t>(abs_raw - ip * 100000ULL);
    if (neg) *p++ = '-';
    p += FormatU64Core(ip, p);
    if (fr != 0u) {
        *p++ = '.';
        uint32_t f = fr;
        char fbuf[5];
        fbuf[4] = static_cast<char>('0' + (f % 10u)); f /= 10u;
        fbuf[3] = static_cast<char>('0' + (f % 10u)); f /= 10u;
        fbuf[2] = static_cast<char>('0' + (f % 10u)); f /= 10u;
        fbuf[1] = static_cast<char>('0' + (f % 10u)); f /= 10u;
        fbuf[0] = static_cast<char>('0' + f);
        int flen = 5;
        while (flen > 1 && fbuf[flen - 1] == '0') --flen;
        std::memcpy(p, fbuf, static_cast<size_t>(flen));
        p += flen;
    }
    *p = '\0';
    return static_cast<size_t>(p - dst);
}

size_t FormatFixedQ15Fast(int64_t raw, char* dst) noexcept {
    // Bit-exact with CWriter::WriteToken (0x01D68916): Q15 fixed-point formatted as "%s%lld.%05d".
    char* p = dst;
    const bool neg = (raw < 0);
    const int64_t a = neg ? -raw : raw;
    const int64_t ip = a >> 15;
    const int64_t fr = a - (ip << 15);
    const uint32_t frac5 = static_cast<uint32_t>((static_cast<int64_t>(fr) * static_cast<int64_t>(0xC3500000ULL)) >> 30);
    if (neg) *p++ = '-';
    p += FormatInt64Fast(ip, p);
    *p++ = '.';
    uint32_t f = frac5;
    p[4] = static_cast<char>('0' + (f % 10u)); f /= 10u;
    p[3] = static_cast<char>('0' + (f % 10u)); f /= 10u;
    p[2] = static_cast<char>('0' + (f % 10u)); f /= 10u;
    p[1] = static_cast<char>('0' + (f % 10u)); f /= 10u;
    p[0] = static_cast<char>('0' + (f % 10u));
    p += 5;
    *p = '\0';
    return static_cast<size_t>(p - dst);
}

int ParseFixed1e5Fast(const char* s, int64_t* out_val) noexcept {
    // Exact match of CToken::GetFixedPoint (0x01D67A00) for standard decimal tokens;
    // returns -1 for rare/ambiguous inputs (leading whitespace, '+' sign, >13 int digits, non-digit after '.')
    if (!s || !s[0]) return 0;
    const char* p = s;
    bool neg = false;
    if (*p == '-') {
        neg = true;
        ++p;
    } else if (*p == '+' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        return -1;
    }
    if (*p < '0' || *p > '9') {
        // Could be ".5" or invalid text: sscanf("%lld") fails on ".5" too (returns 0)!
        return 0;
    }
    uint64_t ip = 0ULL;
    int digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 13) return -1; // avoid int64 overflow on ip * 100000
        ip = ip * 10ULL + static_cast<uint64_t>(*p - '0');
        ++p;
    }
    int64_t signed_ip = neg ? -static_cast<int64_t>(ip) : static_cast<int64_t>(ip);

    if (*p == '\0') {
        *out_val = signed_ip * 100000LL;
        return 1;
    }
    if (*p != '.') {
        // Non-dot trailing char (e.g. "123abc.45"): let original strchr('.') + sscanf handle exact behavior
        return -1;
    }
    ++p; // skip '.'
    int64_t frac = 0;
    static constexpr int64_t kPow10[5] = {10000LL, 1000LL, 100LL, 10LL, 1LL};
    for (int i = 0; i < 5 && *p != '\0'; ++i, ++p) {
        if (*p < '0' || *p > '9') return -1;
        frac += static_cast<int64_t>(*p - '0') * kPow10[i];
    }
    if (signed_ip < 0) frac = -frac;
    int64_t val = signed_ip * 100000LL + frac;
    if (neg && signed_ip == 0) val = -val;
    *out_val = val;
    return 1;
}

int ParseInt32Fast(const char* s, int32_t* out_val) noexcept {
    if (!s) return 0;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(s);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') ++p;
    bool neg = false;
    if (*p == '-') { neg = true; ++p; }
    else if (*p == '+') { ++p; }
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0') {
        const unsigned char n = p[1];
        if (n == 'x' || n == 'X' || (n >= '0' && n <= '7')) return -1; // hex/octal -> delegate to sscanf("%i")
        *out_val = 0;
        return 1;
    }
    int32_t acc = 0;
    int digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 9) return -1; // >=10 digits: let sscanf("%i") handle exact 32-bit clamping
        acc = acc * 10 + static_cast<int32_t>(*p - '0');
        ++p;
    }
    *out_val = neg ? -acc : acc;
    return 1;
}

int ParseUInt32Fast(const char* s, uint32_t* out_val) noexcept {
    if (!s) return 0;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(s);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') ++p;
    if (*p == '-') return -1; // signed negative wrap in %u -> delegate
    if (*p == '+') ++p;
    if (*p < '0' || *p > '9') return 0;
    uint32_t acc = 0u;
    int digits = 0;
    while (*p == '0') ++p;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 9) return -1;
        acc = acc * 10u + static_cast<uint32_t>(*p - '0');
        ++p;
    }
    *out_val = acc;
    return 1;
}

int ParseInt64Fast(const char* s, int64_t* out_val) noexcept {
    if (!s) return 0;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(s);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') ++p;
    bool neg = false;
    if (*p == '-') { neg = true; ++p; }
    else if (*p == '+') { ++p; }
    if (*p < '0' || *p > '9') return 0;
    uint64_t acc = 0ULL;
    int digits = 0;
    while (*p == '0') ++p;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 18) return -1; // >=19 digits -> delegate for exact int64 clamp
        acc = acc * 10ULL + static_cast<uint64_t>(*p - '0');
        ++p;
    }
    *out_val = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
    return 1;
}

int ParseFloatFast(const char* s, float* out_val) noexcept {
    if (!s) return 0;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(s);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') ++p;
    bool neg = false;
    if (*p == '-') { neg = true; ++p; }
    else if (*p == '+') { ++p; }
    if (*p == '0' && (p[1] == 'x' || p[1] == 'X')) return -1; // hex float -> delegate
    if ((*p < '0' || *p > '9') && *p != '.') {
        if (*p == 'i' || *p == 'I' || *p == 'n' || *p == 'N') return -1; // inf/nan -> delegate
        return 0;
    }

    uint64_t mant = 0ULL;
    int sig_digits = 0;
    int frac_digits = 0;
    bool any_digit = false;

    while (*p == '0') { any_digit = true; ++p; }
    while (*p >= '0' && *p <= '9') {
        any_digit = true;
        if (++sig_digits > 7) return -1;
        mant = mant * 10ULL + static_cast<uint64_t>(*p - '0');
        ++p;
    }
    if (*p == '.') {
        ++p;
        if (mant == 0ULL) {
            while (*p == '0') { any_digit = true; ++frac_digits; ++p; }
        }
        while (*p >= '0' && *p <= '9') {
            any_digit = true;
            if (++sig_digits > 7) return -1;
            mant = mant * 10ULL + static_cast<uint64_t>(*p - '0');
            ++frac_digits;
            ++p;
        }
    }
    if (!any_digit) return 0;
    if (*p == 'e' || *p == 'E') return -1; // scientific notation -> delegate
    if (frac_digits > 10) return -1;

    static constexpr double kPow10D[11] = {
        1.0, 10.0, 100.0, 1000.0, 10000.0, 100000.0,
        1000000.0, 10000000.0, 100000000.0, 1000000000.0, 10000000000.0
    };
    double d = (frac_digits == 0)
        ? static_cast<double>(mant)
        : (static_cast<double>(mant) / kPow10D[frac_digits]);
    if (neg) d = -d;
    *out_val = static_cast<float>(d);
    return 1;
}

size_t FormatFloat6Fast(float v, char* dst) noexcept {
    uint32_t bits = 0u;
    std::memcpy(&bits, &v, 4u);
    const uint32_t exp = (bits >> 23) & 0xFFu;
    if (exp == 0xFFu) return 0u; // NaN / Inf -> delegate
    const bool neg = (bits >> 31) != 0u;
    const double ad = std::fabs(static_cast<double>(v));
    if (ad >= 1.0e9) return 0u;

    // Exact IEEE-754 double scaling (float has 24b, 1e6 has 20b -> 44b <= 53b!) + round-half-to-even
    const double scaled = ad * 1000000.0;
    const int64_t q = _mm_cvtsd_si64(_mm_set_sd(scaled));
    const uint64_t uq = static_cast<uint64_t>(q);
    const uint64_t ip = uq / 1000000ULL;
    const uint32_t fp = static_cast<uint32_t>(uq % 1000000ULL);

    char* p = dst;
    if (neg) *p++ = '-';
    p += FormatU64Core(ip, p);
    *p++ = '.';
    const uint32_t hi2 = fp / 10000u;
    const uint32_t rem = fp % 10000u;
    const uint32_t md2 = rem / 100u;
    const uint32_t lo2 = rem % 100u;
    p[0] = kDigitPairs[hi2 * 2u]; p[1] = kDigitPairs[hi2 * 2u + 1u];
    p[2] = kDigitPairs[md2 * 2u]; p[3] = kDigitPairs[md2 * 2u + 1u];
    p[4] = kDigitPairs[lo2 * 2u]; p[5] = kDigitPairs[lo2 * 2u + 1u];
    p += 6;
    *p = '\0';
    return static_cast<size_t>(p - dst);
}

bool FromStringFixed1e5Fast(const char* s, int64_t* out_val) noexcept {
    if (!s || !s[0]) return false;
    const char* p = s;
    bool neg = false;
    if (*p == '-') { neg = true; ++p; }
    else if (*p == '+') { ++p; }
    else if (*p < '0' || *p > '9') { return false; }

    uint64_t ip = 0ULL;
    int idigits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++idigits > 13) return false;
        ip = ip * 10ULL + static_cast<uint64_t>(*p - '0');
        ++p;
    }
    int64_t sip = neg ? -static_cast<int64_t>(ip) : static_cast<int64_t>(ip);
    if (*p == '\0') {
        *out_val = sip * 100000LL;
        return true;
    }
    if (*p != '.') return false;
    ++p;
    int64_t frac = 0LL;
    int fdigits = 0;
    while (*p != '\0') {
        if (*p < '0' || *p > '9') return false;
        if (++fdigits > 5) return false; // >5 frac digits: let vanilla exact mul/div handle overflow/scale
        frac = frac * 10LL + static_cast<int64_t>(*p - '0');
        ++p;
    }
    static constexpr int64_t kScale[6] = {100000LL, 10000LL, 1000LL, 100LL, 10LL, 1LL};
    frac *= kScale[fdigits];
    if ((s[0] == '-' && sip == 0) || sip < 0) frac = -frac;
    *out_val = sip * 100000LL + frac;
    return true;
}

namespace {

// Extended CWriter Fused Serialization Suite
void __fastcall DetourWriteKeyAndEquals(uint8_t* writer, int32_t tok_id) {
    uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    uint8_t* const tt     = g_fn_get_toktable();
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        const int32_t raw_indent = *reinterpret_cast<const int32_t*>(writer + 8u);
        const int32_t indent     = ClampSaveIndent(raw_indent);
        const int32_t id_cnt     = *reinterpret_cast<const int32_t*>(tt + 0x7Cu);
        if (tok_id >= 0 && tok_id < id_cnt && raw_indent >= 0 && indent <= 64) {
            const uint8_t* const cstr = *reinterpret_cast<const uint8_t* const*>(tt + 0x70u) +
                                        static_cast<size_t>(tok_id) * 0x30u;
            const uint32_t slen = *reinterpret_cast<const uint32_t*>(cstr + 0x20u);
            if (static_cast<size_t>(indent) + slen + 1u <= 512u) {
                const char* const sptr = (*reinterpret_cast<const uint64_t*>(cstr + 0x28u) >= 16ULL)
                    ? *reinterpret_cast<const char* const*>(cstr + 0x10u)
                    : reinterpret_cast<const char*>(cstr + 0x10u);
                char buf[512];
                if (indent > 0) std::memset(buf, '\t', static_cast<size_t>(indent));
                if (slen > 0u) std::memcpy(buf + indent, sptr, slen);
                buf[indent + static_cast<int32_t>(slen)] = '=';
                StreamWriteBytes(stream, buf, indent + static_cast<int32_t>(slen) + 1);
                return;
            }
        }
    } else if (AllPayloadTokensResolved()) {
        const int32_t dyn_lo = *reinterpret_cast<const int32_t*>(tt + 0x84u);
        const int32_t dyn_hi = *reinterpret_cast<const int32_t*>(tt + 0x80u);
        const bool is_dyn = (tok_id > dyn_lo && tok_id < dyn_hi);
        const uint32_t uid = static_cast<uint32_t>(tok_id);
        const bool is_payload_tag =
            (uid == g_tok_int32 || uid == g_tok_float || uid == g_tok_bool ||
             uid == g_tok_string || uid == g_tok_uint32 || uid == g_tok_fixedq15 ||
             uid == g_tok_uint64 || uid == g_tok_int64);
        if (!is_dyn && !is_payload_tag && tok_id > 0x17 && tok_id <= 0xFFFF) {
            uint16_t pair[2] = {static_cast<uint16_t>(tok_id), 1u};
            StreamWriteBytes(stream, pair, 4);
            return;
        }
    }
    g_orig_w_key_eq(writer, tok_id);
}

void __fastcall DetourWriteStringToken(uint8_t* writer, const uint8_t* cstr) {
    uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    const uint32_t slen   = *reinterpret_cast<const uint32_t*>(cstr + 0x20u);
    const char* const sptr = (*reinterpret_cast<const uint64_t*>(cstr + 0x28u) >= 16ULL)
        ? *reinterpret_cast<const char* const*>(cstr + 0x10u)
        : reinterpret_cast<const char*>(cstr + 0x10u);

    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        if (slen > 0u) {
            StreamWriteBytes(stream, sptr, static_cast<int32_t>(slen));
        }
        return;
    }
    if (g_tok_string != 0u && slen <= 508u) {
        uint8_t buf[512];
        const uint16_t tag = static_cast<uint16_t>(g_tok_string);
        std::memcpy(buf, &tag, 2u);
        const uint16_t len16 = static_cast<uint16_t>(slen);
        std::memcpy(buf + 2, &len16, 2u);
        if (slen > 0u) std::memcpy(buf + 4, sptr, slen);
        StreamWriteBytes(stream, buf, static_cast<int32_t>(4u + slen));
        return;
    }
    g_orig_w_str_tok(writer, cstr);
}

void __fastcall DetourWriteOpenBlock(uint8_t* writer) {
    int32_t* const depth_ptr = reinterpret_cast<int32_t*>(writer + 8u);
    const int32_t depth = *depth_ptr;
    if (depth < 0) {
        *depth_ptr = depth + 1;
        return;
    }
    uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        const int32_t emit = ClampSaveIndent(depth);
        if (emit <= 120) {
            char buf[128];
            buf[0] = '\n';
            if (emit > 0) std::memset(buf + 1, '\t', static_cast<size_t>(emit));
            buf[emit + 1] = '{';
            buf[emit + 2] = '\n';
            StreamWriteBytes(stream, buf, emit + 3);
            *depth_ptr = depth + 1;
            return;
        }
    } else {
        const uint16_t tok = 3u;
        StreamWriteBytes(stream, &tok, 2);
        *depth_ptr = depth + 1;
        return;
    }
    g_orig_w_open_blk(writer);
}

void __fastcall DetourWriteCloseBlock(uint8_t* writer) {
    int32_t* const depth_ptr = reinterpret_cast<int32_t*>(writer + 8u);
    const int32_t depth = *depth_ptr - 1;
    *depth_ptr = depth;
    if (depth < 0) return;

    uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        const int32_t emit = ClampSaveIndent(depth);
        if (emit <= 120) {
            char buf[128];
            if (emit > 0) std::memset(buf, '\t', static_cast<size_t>(emit));
            buf[emit]     = '}';
            buf[emit + 1] = '\n';
            StreamWriteBytes(stream, buf, emit + 2);
            return;
        }
    } else {
        const uint16_t tok = 4u;
        StreamWriteBytes(stream, &tok, 2);
        return;
    }
    *depth_ptr = depth + 1;
    g_orig_w_close_blk(writer);
}

void __fastcall DetourWriteFixedPoint(uint8_t* writer, const int64_t* val) {
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) != 0u) {
        if (g_tok_int64 == 0u) {
            g_orig_w_fixed(writer, val);
            return;
        }
        DetourWriteInt64(writer, *val);
        return;
    }
    uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    char buf[32];
    const size_t len = FormatFixed1e5Fast(*val, buf);
    StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
}

void __fastcall DetourWriteFloat(uint8_t* writer, float val) {
    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        char buf[32];
        const size_t len = FormatFloat6Fast(val, buf);
        if (len > 0u) {
            uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
            StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
            return;
        }
    }
    g_orig_w_float(writer, val);
}

// Extended CReader Parsing & CPersistent::Read Error-Skip
void __fastcall DetourReaderGetInt(uint8_t* reader, int32_t* out) {
    const char* const s = *reinterpret_cast<const char* const*>(reader + 0x288u);
    const int rc = ParseInt32Fast(s, out);
    if (rc == 1) return;
    if (rc == 0) {
        g_fn_r_malformed(reader);
        return;
    }
    g_orig_r_get_int(reader, out);
}

void __fastcall DetourReaderGetFloat(uint8_t* reader, float* out) {
    const char* const s = *reinterpret_cast<const char* const*>(reader + 0x288u);
    const int rc = ParseFloatFast(s, out);
    if (rc == 1) return;
    if (rc == 0) {
        g_fn_r_malformed(reader);
        return;
    }
    g_orig_r_get_float(reader, out);
}

void __fastcall DetourReaderGetUInt(uint8_t* reader, uint32_t* out) {
    const char* const s = *reinterpret_cast<const char* const*>(reader + 0x288u);
    const int rc = ParseUInt32Fast(s, out);
    if (rc == 1) return;
    if (rc == 0) {
        g_fn_r_malformed(reader);
        return;
    }
    g_orig_r_get_uint(reader, out);
}

__forceinline int32_t LexerCallNextToken(uint8_t* lexer) {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(lexer);
    return (*reinterpret_cast<const FnLexerNextToken*>(vt + 8u))(lexer);
}

__forceinline void FastCopyCToken(uint8_t* dst, const uint8_t* src) {
    const int32_t slen = *reinterpret_cast<const int32_t*>(src + 0x1Cu);
    const int32_t dcap = *reinterpret_cast<const int32_t*>(dst + 0x18u);
    if (slen >= 0 && slen <= dcap) {
        *reinterpret_cast<uint32_t*>(dst + 0x00u) = *reinterpret_cast<const uint32_t*>(src + 0x00u);
        *(dst + 0x04u)                            = *(src + 0x04u);
        *reinterpret_cast<int32_t*>(dst + 0x1Cu)  = slen;
        if (slen > 0) {
            std::memcpy(*reinterpret_cast<char**>(dst + 0x10u),
                        *reinterpret_cast<const char* const*>(src + 0x10u),
                        static_cast<size_t>(slen));
        }
        return;
    }
    g_fn_ctok_assign(dst, src);
}

void __fastcall DetourReaderNextStatement(uint8_t* reader) {
    uint8_t* lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    if (*(lexer + 0x13Cu) == 0u) {
        const int32_t ok = LexerCallNextToken(lexer);
        *reinterpret_cast<int32_t*>(lexer + 0x10u) = ok;
        if (ok == 0) *reinterpret_cast<int32_t*>(lexer + 0x18u) = 0x13;
        *(lexer + 0x13Cu) = 1u;
        lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    }

    if (LexerCallNextToken(lexer) == 0) return;

    lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    while ((*reinterpret_cast<const char* const*>(lexer + 0x28u))[0] == '@') {
        g_fn_r_read_var(reader, reader + 0x3A8u);
        lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
        if (LexerCallNextToken(lexer) == 0) return;
        lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    }

    FastCopyCToken(reader + 0x38u, lexer + 0x18u);

    lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    if (LexerCallNextToken(lexer) == 0) return;

    lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    const uint32_t op = *reinterpret_cast<const uint32_t*>(lexer + 0x18u);
    if (op != 1u && (op - 0x3CBu) > 1u && (op - 0x1D3u) > 1u && op != 0x427u) {
        return;
    }

    FastCopyCToken(reader + 0x158u, lexer + 0x18u);

    // Peek value token WITHOUT constructing a 320B temporary stack CToken!
    lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    if (*(lexer + 0x13Cu) == 0u) {
        const int32_t ok = LexerCallNextToken(lexer);
        *reinterpret_cast<int32_t*>(lexer + 0x10u) = ok;
        if (ok == 0) *reinterpret_cast<int32_t*>(lexer + 0x18u) = 0x13;
        *(lexer + 0x13Cu) = 1u;
    }

    const uint32_t val_type = *reinterpret_cast<const uint32_t*>(lexer + 0x18u);
    if (val_type == 4u) {
        const uint8_t* const s4 = g_fn_tt_getstr(4);
        const uint32_t slen = *reinterpret_cast<const uint32_t*>(s4 + 0x20u);
        const char* const sptr = (*reinterpret_cast<const uint64_t*>(s4 + 0x28u) >= 16ULL)
            ? *reinterpret_cast<const char* const*>(s4 + 0x10u)
            : reinterpret_cast<const char*>(s4 + 0x10u);
        uint8_t* const dst = reader + 0x278u;
        const int32_t need = static_cast<int32_t>(slen + 1u);
        if (need > *reinterpret_cast<const int32_t*>(dst + 0x18u)) {
            g_fn_bytearr_reserve(dst + 0x08u, need);
        }
        *reinterpret_cast<uint32_t*>(dst + 0x00u) = 4u;
        *(dst + 0x04u)                            = 0u;
        *reinterpret_cast<int32_t*>(dst + 0x1Cu)  = need;
        char* const dbuf = *reinterpret_cast<char**>(dst + 0x10u);
        if (slen > 0u) std::memcpy(dbuf, sptr, slen);
        dbuf[slen] = '\0';
        return;
    }

    if ((*reinterpret_cast<const char* const*>(lexer + 0x28u))[0] == '@') {
        LexerCallNextToken(lexer);
        alignas(8) uint8_t tmp_tok[0x120];
        g_orig_reader_get(reader, tmp_tok, reader + 0x3A8u);
        g_fn_ctok_move_assign(reader + 0x278u, tmp_tok);
        *reinterpret_cast<uintptr_t*>(tmp_tok + 0x08u) = g_ctoken_arr_vtbl;
        *reinterpret_cast<int32_t*>(tmp_tok + 0x1Cu)   = 0;
        void* const tbuf = *reinterpret_cast<void**>(tmp_tok + 0x10u);
        if (tbuf && tbuf != (tmp_tok + 0x20u)) {
            g_fn_crt_free_io(tbuf);
        }
        return;
    }

    // 99% common fast path: consume value token and copy directly into reader+0x278
    LexerCallNextToken(lexer);
    lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    FastCopyCToken(reader + 0x278u, lexer + 0x18u);
}

void __fastcall DetourReaderGetString(uint8_t* reader, uint8_t* out_cstr, uint8_t allow_nl) {
    const char* const src = *reinterpret_cast<const char* const*>(reader + 0x288u);

    // Single-pass scan for both '\0' and '\n' (page-safe SSE2 16B chunks + scalar tail)
    const char* p = src;
    bool has_nl = false;
    const __m128i v_zero = _mm_setzero_si128();
    const __m128i v_nl   = _mm_set1_epi8('\n');

    for (;;) {
        if ((reinterpret_cast<uintptr_t>(p) & 0xFFFu) <= 0xFF0u) {
            const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
            const int mz     = _mm_movemask_epi8(_mm_cmpeq_epi8(v, v_zero));
            const int mnl    = _mm_movemask_epi8(_mm_cmpeq_epi8(v, v_nl));
            if (mz != 0) {
                unsigned long zpos = 0;
                _BitScanForward(&zpos, static_cast<unsigned long>(mz));
                if (mnl != 0) {
                    unsigned long npos = 0;
                    _BitScanForward(&npos, static_cast<unsigned long>(mnl));
                    if (npos < zpos) has_nl = true;
                }
                p += zpos;
                break;
            }
            if (mnl != 0) has_nl = true;
            p += 16;
        } else {
            const char c = *p;
            if (c == '\0') break;
            if (c == '\n') has_nl = true;
            ++p;
        }
    }

    if (has_nl && allow_nl == 0u) {
        g_orig_r_get_str(reader, out_cstr, allow_nl);
        return;
    }

    const size_t   len   = static_cast<size_t>(p - src);
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(out_cstr);
    const uint64_t cap   = *reinterpret_cast<const uint64_t*>(out_cstr + 0x28u);
    if (flags != 1u && len <= cap) {
        char* const dst = (cap >= 16ULL)
            ? *reinterpret_cast<char**>(out_cstr + 0x10u)
            : reinterpret_cast<char*>(out_cstr + 0x10u);
        std::memcpy(dst, src, len + 1u);
        *reinterpret_cast<uint64_t*>(out_cstr + 0x20u) = len;
        return;
    }
    g_fn_cstr_assign(out_cstr, src, len);
}

bool InstallPersistentReadErrSkip(uintptr_t site_addr, uintptr_t loop_tgt) {
    // 0x01D66F34: 48 8D 55 F0 (lea rdx,[rbp-0x10]) + 48 8B CE (mov rcx,rsi) = 7 bytes
    static constexpr uint8_t kExp[7] = {0x48u, 0x8Du, 0x55u, 0xF0u, 0x48u, 0x8Bu, 0xCEu};
    uint8_t orig[7]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0x7Eu; *p++ = 0x10u; *p++ = 0x00u;
    if (!perf_hook::EmitRel32Jcc(p, 0x84u, loop_tgt)) return false;
    p += 6u;
    // Original 7 bytes + jmp back to site_addr + 7
    std::memcpy(p, orig, sizeof(orig)); p += sizeof(orig);
    if (!perf_hook::EmitRel32Jmp(p, site_addr + 7u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_PersRead_ErrSkip", site_addr, orig, sizeof(orig), stub);
}

// Bulk Array Readers, CFixedPoint::FromString, Binary Ironman / MP Resync
template <typename ElemT, int Mode>
void ReadArrayFastCore(uint8_t* reader, ElemT* out) {
    uint8_t* lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    if (*reinterpret_cast<const uint32_t*>(lexer + 0x18u) != 3u) {
        if constexpr (Mode == 0) g_orig_r_float_arr(reader, reinterpret_cast<float*>(out));
        else if constexpr (Mode == 1) g_orig_r_int_arr(reader, reinterpret_cast<int32_t*>(out));
        else g_orig_r_uint_arr(reader, reinterpret_cast<uint32_t*>(out));
        return;
    }

    for (;;) {
        lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
        if (*(lexer + 0x13Cu) == 0u) {
            const int32_t ok = LexerCallNextToken(lexer);
            *reinterpret_cast<int32_t*>(lexer + 0x10u) = ok;
            if (ok == 0) *reinterpret_cast<int32_t*>(lexer + 0x18u) = 0x13;
            *(lexer + 0x13Cu) = 1u;
            lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
        }
        const uint32_t t = *reinterpret_cast<const uint32_t*>(lexer + 0x18u);
        if (t == 4u || t == 0x13u) {
            // Consume closing '}' and resolve @var if needed
            LexerCallNextToken(lexer);
            lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
            if ((*reinterpret_cast<const char* const*>(lexer + 0x28u))[0] == '@') {
                alignas(8) uint8_t tmp_tok[0x120];
                g_orig_reader_get(reader, tmp_tok, reader + 0x3A8u);
                g_fn_ctok_move_assign(lexer + 0x18u, tmp_tok);
                *reinterpret_cast<uintptr_t*>(tmp_tok + 0x08u) = g_ctoken_arr_vtbl;
                *reinterpret_cast<int32_t*>(tmp_tok + 0x1Cu)   = 0;
                void* const tbuf = *reinterpret_cast<void**>(tmp_tok + 0x10u);
                if (tbuf && tbuf != (tmp_tok + 0x20u)) g_fn_crt_free_io(tbuf);
            }
            return;
        }

        LexerCallNextToken(lexer);
        lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
        if ((*reinterpret_cast<const char* const*>(lexer + 0x28u))[0] == '@') {
            alignas(8) uint8_t tmp_tok[0x120];
            g_orig_reader_get(reader, tmp_tok, reader + 0x3A8u);
            g_fn_ctok_move_assign(lexer + 0x18u, tmp_tok);
            *reinterpret_cast<uintptr_t*>(tmp_tok + 0x08u) = g_ctoken_arr_vtbl;
            *reinterpret_cast<int32_t*>(tmp_tok + 0x1Cu)   = 0;
            void* const tbuf = *reinterpret_cast<void**>(tmp_tok + 0x10u);
            if (tbuf && tbuf != (tmp_tok + 0x20u)) g_fn_crt_free_io(tbuf);
            lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
        }

        FastCopyCToken(reader + 0x278u, lexer + 0x18u);
        const char* const s = *reinterpret_cast<const char* const*>(reader + 0x288u);

        ElemT val{};
        int rc = 0;
        if constexpr (Mode == 0) {
            rc = ParseFloatFast(s, reinterpret_cast<float*>(&val));
            if (rc < 0) { g_orig_r_get_float(reader, reinterpret_cast<float*>(&val)); rc = 1; }
        } else if constexpr (Mode == 1) {
            rc = ParseInt32Fast(s, reinterpret_cast<int32_t*>(&val));
            if (rc < 0) { g_orig_r_get_int(reader, reinterpret_cast<int32_t*>(&val)); rc = 1; }
        } else {
            rc = ParseUInt32Fast(s, reinterpret_cast<uint32_t*>(&val));
            if (rc < 0) { g_orig_r_get_uint(reader, reinterpret_cast<uint32_t*>(&val)); rc = 1; }
        }
        if (rc == 0) g_fn_r_malformed(reader);
        *out++ = val;
    }
}

void __fastcall DetourReadFloatArray(uint8_t* reader, float* out)   { ReadArrayFastCore<float, 0>(reader, out); }
void __fastcall DetourReadIntArray(uint8_t* reader, int32_t* out)   { ReadArrayFastCore<int32_t, 1>(reader, out); }
void __fastcall DetourReadUIntArray(uint8_t* reader, uint32_t* out) { ReadArrayFastCore<uint32_t, 2>(reader, out); }

int64_t* __fastcall DetourFixedFromString(int64_t* out, const char* s) {
    if (FromStringFixed1e5Fast(s, out)) return out;
    return g_orig_fixed_from_str(out, s);
}

void __fastcall DetourReaderGetFixed(uint8_t* reader, int64_t* out) {
    uint8_t* const lexer = *reinterpret_cast<uint8_t**>(reader + 0x30u);
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(lexer);
    if ((*reinterpret_cast<const FnLexerIsBin*>(vt + 0x18u))(lexer) != 0u) {
        const char* const s = *reinterpret_cast<const char* const*>(reader + 0x288u);
        int64_t v = 0LL;
        const int rc = ParseInt64Fast(s, &v);
        if (rc == 1) { *out = v; return; }
        if (rc == 0) { g_fn_r_malformed(reader); return; }
        g_orig_r_get_fixed(reader, out);
        return;
    }
    if (DetourTokGetFixedPoint(reader + 0x278u, out) == 0u) {
        g_fn_r_malformed(reader);
    }
}

__forceinline char* FastEnsureTokBuf(uint8_t* tok, int32_t need) {
    if (need <= *reinterpret_cast<const int32_t*>(tok + 0x18u)) {
        *reinterpret_cast<int32_t*>(tok + 0x1Cu) = need;
        return *reinterpret_cast<char**>(tok + 0x10u);
    }
    return g_fn_tok_reserve(tok, need);
}

int32_t __fastcall DetourBinLexerNextToken(uint8_t* lexer) {
    if (*(lexer + 0x13Cu) == 1u) {
        *(lexer + 0x13Cu) = 0u;
        return *reinterpret_cast<const int32_t*>(lexer + 0x10u);
    }
    uint8_t* const stream = *reinterpret_cast<uint8_t**>(lexer + 8u);
    const uintptr_t svt   = *reinterpret_cast<const uintptr_t*>(stream);
    if ((*reinterpret_cast<const FnStreamHasMore*>(svt + 0x50u))(stream) == 0u) {
        return 0;
    }
    uint16_t tag = 0u;
    if ((*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &tag, 2) == 0u) {
        return 0;
    }

    uint8_t* const tok = lexer + 0x18u;
    const uint32_t utag = static_cast<uint32_t>(tag);
    if (utag == g_tok_int32) {
        int32_t v = 0;
        *reinterpret_cast<uint32_t*>(tok) = g_tok_int32;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &v, 4);
        char* const buf = FastEnsureTokBuf(tok, 0x100);
        (void)FormatInt32Fast(v, buf);
        return 1;
    }
    if (utag == g_tok_uint32) {
        uint32_t v = 0u;
        *reinterpret_cast<uint32_t*>(tok) = g_tok_int32;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &v, 4);
        char* const buf = FastEnsureTokBuf(tok, 0x100);
        (void)FormatUInt32Fast(v, buf);
        return 1;
    }
    if (utag == g_tok_bool) {
        uint8_t b = 0u;
        *reinterpret_cast<uint32_t*>(tok) = g_tok_bool;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &b, 1);
        char* const buf = FastEnsureTokBuf(tok, 0x100);
        if (b) { buf[0] = 'y'; buf[1] = 'e'; buf[2] = 's'; buf[3] = '\0'; }
        else   { buf[0] = 'n'; buf[1] = 'o'; buf[2] = '\0'; }
        return 1;
    }
    if (utag == g_tok_string) {
        uint16_t slen = 0u;
        *reinterpret_cast<uint32_t*>(tok) = g_tok_string;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &slen, 2);
        char* const buf = FastEnsureTokBuf(tok, static_cast<int32_t>(slen) + 1);
        if (slen > 0u) (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, buf, slen);
        buf[slen] = '\0';
        return 1;
    }
    if (utag == 0x17u) {
        uint16_t slen = 0u;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &slen, 2);
        char* const buf = FastEnsureTokBuf(tok, static_cast<int32_t>(slen) + 1);
        if (slen > 0u) (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, buf, slen);
        buf[slen] = '\0';
        *reinterpret_cast<int32_t*>(tok) = g_fn_tok_lookup_cstr(*reinterpret_cast<const char* const*>(tok + 0x10u));
        return 1;
    }
    if (utag == g_tok_float) {
        float f = 0.0f;
        *reinterpret_cast<uint32_t*>(tok) = g_tok_float;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &f, 4);
        char* const buf = FastEnsureTokBuf(tok, 0x100);
        std::snprintf(buf, 0x100, "%.3f", static_cast<double>(f));
        return 1;
    }
    if (utag == g_tok_fixedq15 || utag == g_tok_int64) {
        int64_t v = 0LL;
        *reinterpret_cast<uint32_t*>(tok) = utag;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &v, 8);
        char* const buf = FastEnsureTokBuf(tok, 0x100);
        (void)FormatInt64Fast(v, buf);
        return 1;
    }
    if (utag == g_tok_uint64) {
        uint64_t v = 0ULL;
        *reinterpret_cast<uint32_t*>(tok) = g_tok_uint64;
        (*reinterpret_cast<const FnStreamReadB*>(svt + 0x20u))(stream, &v, 8);
        char* const buf = FastEnsureTokBuf(tok, 0x100);
        (void)FormatUInt64Fast(v, buf);
        return 1;
    }
    *reinterpret_cast<uint32_t*>(tok) = tag;
    uint8_t* const tt = g_fn_get_toktable();
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tt + 0x7Cu);
    if (tag > 0u && static_cast<int32_t>(tag) < cnt) {
        const uint8_t* const cstr = *reinterpret_cast<const uint8_t* const*>(tt + 0x70u) +
                                    static_cast<size_t>(tag) * 0x30u;
        const uint32_t slen = *reinterpret_cast<const uint32_t*>(cstr + 0x20u);
        const char* const sptr = (*reinterpret_cast<const uint64_t*>(cstr + 0x28u) >= 16ULL)
            ? *reinterpret_cast<const char* const*>(cstr + 0x10u)
            : reinterpret_cast<const char*>(cstr + 0x10u);
        char* const buf = FastEnsureTokBuf(tok, static_cast<int32_t>(slen) + 1);
        if (slen > 0u) std::memcpy(buf, sptr, slen);
        buf[slen] = '\0';
    } else {
        char* const buf = FastEnsureTokBuf(tok, 1);
        buf[0] = '\0';
    }
    return 1;
}

void __fastcall DetourWriteToken(uint8_t* writer, const uint8_t* tok) {
    uint8_t* const stream = *reinterpret_cast<uint8_t**>(writer + 0x10u);
    const uint32_t ttype  = *reinterpret_cast<const uint32_t*>(tok);
    const char* const s   = *reinterpret_cast<const char* const*>(tok + 0x10u);

    if (*reinterpret_cast<const uint8_t*>(writer + 0x18u) == 0u) {
        if (g_tok_fixedq15 != 0u && ttype == g_tok_fixedq15) {
            int64_t raw = 0LL;
            if (ParseInt64Fast(s, &raw) == 1) {
                char buf[32];
                const size_t len = FormatFixedQ15Fast(raw, buf);
                StreamWriteBytes(stream, buf, static_cast<int32_t>(len));
                return;
            }
            g_orig_w_token(writer, tok);
            return;
        }
        const size_t len = std::strlen(s);
        if (len > 0u) StreamWriteBytes(stream, s, static_cast<int32_t>(len));
        return;
    }

    uint8_t* const tt    = g_fn_get_toktable();
    const int32_t dyn_lo = *reinterpret_cast<const int32_t*>(tt + 0x84u);
    const int32_t dyn_hi = *reinterpret_cast<const int32_t*>(tt + 0x80u);
    if (static_cast<int32_t>(ttype) > dyn_lo && static_cast<int32_t>(ttype) < dyn_hi) {
        const size_t slen = std::strlen(s);
        if (slen <= 508u) {
            uint8_t buf[512];
            buf[0] = 0x17u; buf[1] = 0x00u;
            const uint16_t l16 = static_cast<uint16_t>(slen);
            std::memcpy(buf + 2, &l16, 2u);
            if (slen > 0u) std::memcpy(buf + 4, s, slen);
            StreamWriteBytes(stream, buf, static_cast<int32_t>(4u + slen));
            return;
        }
        g_orig_w_token(writer, tok);
        return;
    }

    if (ttype >= 0x10u && ttype <= 0x12u) return;

    if (!AllPayloadTokensResolved()) {
        g_orig_w_token(writer, tok);
        return;
    }

    if (ttype == g_tok_int32) {
        int32_t v = 0;
        if (ParseInt32Fast(s, &v) == 1) {
            uint8_t buf[6];
            const uint16_t t16 = static_cast<uint16_t>(g_tok_int32);
            std::memcpy(buf, &t16, 2u);
            std::memcpy(buf + 2, &v, 4u);
            StreamWriteBytes(stream, buf, 6);
            return;
        }
    } else if (ttype == g_tok_uint32) {
        uint32_t v = 0u;
        if (ParseUInt32Fast(s, &v) == 1) {
            uint8_t buf[6];
            const uint16_t t16 = static_cast<uint16_t>(g_tok_uint32);
            std::memcpy(buf, &t16, 2u);
            std::memcpy(buf + 2, &v, 4u);
            StreamWriteBytes(stream, buf, 6);
            return;
        }
    } else if (ttype == g_tok_int64 || ttype == g_tok_fixedq15) {
        int64_t v = 0LL;
        if (ParseInt64Fast(s, &v) == 1) {
            uint8_t buf[10];
            const uint16_t t16 = static_cast<uint16_t>(ttype);
            std::memcpy(buf, &t16, 2u);
            std::memcpy(buf + 2, &v, 8u);
            StreamWriteBytes(stream, buf, 10);
            return;
        }
    } else if (ttype == g_tok_bool) {
        if (s && s[0] == 'y' && s[1] == 'e' && s[2] == 's' && s[3] == '\0') {
            uint8_t buf[3];
            const uint16_t t16 = static_cast<uint16_t>(g_tok_bool);
            std::memcpy(buf, &t16, 2u);
            buf[2] = 1u;
            StreamWriteBytes(stream, buf, 3);
            return;
        }
        if (s && s[0] == 'n' && s[1] == 'o' && s[2] == '\0') {
            uint8_t buf[3];
            const uint16_t t16 = static_cast<uint16_t>(g_tok_bool);
            std::memcpy(buf, &t16, 2u);
            buf[2] = 0u;
            StreamWriteBytes(stream, buf, 3);
            return;
        }
    } else if (ttype == g_tok_string) {
        const size_t slen = std::strlen(s);
        if (slen <= 508u) {
            uint8_t buf[512];
            const uint16_t t16 = static_cast<uint16_t>(g_tok_string);
            std::memcpy(buf, &t16, 2u);
            const uint16_t l16 = static_cast<uint16_t>(slen);
            std::memcpy(buf + 2, &l16, 2u);
            if (slen > 0u) std::memcpy(buf + 4, s, slen);
            StreamWriteBytes(stream, buf, static_cast<int32_t>(4u + slen));
            return;
        }
    } else if (ttype != g_tok_uint64 && ttype != g_tok_float) {
        const uint16_t t16 = static_cast<uint16_t>(ttype);
        StreamWriteBytes(stream, &t16, 2);
        return;
    }

    g_orig_w_token(writer, tok);
}

} // namespace

bool InitIoAccel(uintptr_t host_base, const IoAccelConfig& cfg) {
    g_save_indent_cap = (cfg.save_indent_cap < 0)
        ? -1
        : (cfg.save_indent_cap > 64 ? 64 : cfg.save_indent_cap);
    const auto& s = stellaris_sigs::g_sigs;
    if (s.rva_memfile_getchar_fn) g_memfile_getchar_va = host_base + s.rva_memfile_getchar_fn;
    if (s.rva_memfile_getsize_fn) {
        g_memfile_getsize_va = host_base + s.rva_memfile_getsize_fn;
        g_fn_memfile_getsize = reinterpret_cast<FnMemFileGetSize>(g_memfile_getsize_va);
    }
    if (s.rva_bytearr_reserve_fn) g_fn_bytearr_reserve = reinterpret_cast<FnByteArrReserve>(host_base + s.rva_bytearr_reserve_fn);
    if (s.rva_get_token_table_fn) g_fn_get_toktable    = reinterpret_cast<FnGetTokenTable>(host_base + s.rva_get_token_table_fn);
    if (s.rva_ctoken_arr_vtbl)    g_ctoken_arr_vtbl    = host_base + s.rva_ctoken_arr_vtbl;
    g_tok_int32    = s.tok_writer_int32;
    g_tok_float    = s.tok_writer_float;
    g_tok_bool     = s.tok_writer_bool;
    g_tok_string   = s.tok_writer_string;
    g_tok_uint32   = s.tok_writer_uint32;
    g_tok_fixedq15 = s.tok_writer_fixedq15;
    g_tok_uint64   = s.tok_writer_uint64;
    g_tok_int64    = s.tok_writer_int64;

    bool any_ok = false;

    // CTokenTable::Lookup (install BEFORE P1 so P1 can call DetourTokTableLookup cleanly)
    if (cfg.toktable_hash && s.rva_toktable_lookup_fn) {
        void* orig = nullptr;
        if (HookFn("STELLARIS_TokTable_Lookup", host_base, s.rva_toktable_lookup_fn,
                   s.near_toktable_lookup_fn, reinterpret_cast<void*>(&DetourTokTableLookup), &orig)) {
            g_orig_toktable_lkp = reinterpret_cast<FnTokTableLookup>(orig);
            g_stats.p2_toktable_hooked = true;
            any_ok = true;
        }
    } else if (s.rva_toktable_lookup_fn) {
        g_orig_toktable_lkp = reinterpret_cast<FnTokTableLookup>(host_base + s.rva_toktable_lookup_fn);
    }

    if (cfg.lexer_fast_ram && s.rva_lexer_next_token_fn && g_memfile_getchar_va &&
        g_memfile_getsize_va && g_fn_bytearr_reserve && g_fn_get_toktable && g_orig_toktable_lkp) {
        void* orig = nullptr;
        if (HookFn("STELLARIS_CLexer_NextToken", host_base, s.rva_lexer_next_token_fn,
                   s.near_lexer_next_token_fn, reinterpret_cast<void*>(&DetourLexerNextToken), &orig)) {
            g_orig_lexer_next = reinterpret_cast<FnLexerNextToken>(orig);
            g_stats.p1_lexer_hooked = true;
            any_ok = true;
        }
    }

    // CWriter Save-Game Serialization Suite (11 functions)
    if (cfg.writer_fast_fmt && g_fn_get_toktable) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (HookFn("STELLARIS_CWriter_Indent", host_base, s.rva_writer_indent_fn,
                   s.near_writer_indent_fn, reinterpret_cast<void*>(&DetourWriteIndent), &orig)) {
            g_orig_w_indent = reinterpret_cast<FnWriterIndent>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_KwTok", host_base, s.rva_writer_kw_tok_fn,
                   s.near_writer_kw_tok_fn, reinterpret_cast<void*>(&DetourWriteKeywordTok), &orig)) {
            g_orig_w_kw_tok = reinterpret_cast<FnWriterKwTok>(orig); ++cnt;
        } else if (s.rva_writer_kw_tok_fn) {
            g_orig_w_kw_tok = reinterpret_cast<FnWriterKwTok>(host_base + s.rva_writer_kw_tok_fn);
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_Int32", host_base, s.rva_writer_int32_fn,
                   s.near_writer_int32_fn, reinterpret_cast<void*>(&DetourWriteInt32), &orig)) {
            g_orig_w_i32 = reinterpret_cast<FnWriterInt32>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_UInt32", host_base, s.rva_writer_uint32_fn,
                   s.near_writer_uint32_fn, reinterpret_cast<void*>(&DetourWriteUInt32), &orig)) {
            g_orig_w_u32 = reinterpret_cast<FnWriterUInt32>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_Int64", host_base, s.rva_writer_int64_fn,
                   s.near_writer_int64_fn, reinterpret_cast<void*>(&DetourWriteInt64), &orig)) {
            g_orig_w_i64 = reinterpret_cast<FnWriterInt64>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_UInt64", host_base, s.rva_writer_uint64_fn,
                   s.near_writer_uint64_fn, reinterpret_cast<void*>(&DetourWriteUInt64), &orig)) {
            g_orig_w_u64 = reinterpret_cast<FnWriterUInt64>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_FixedQ15", host_base, s.rva_writer_fixedq15_fn,
                   s.near_writer_fixedq15_fn, reinterpret_cast<void*>(&DetourWriteFixedQ15), &orig)) {
            g_orig_w_fq15 = reinterpret_cast<FnWriterFixedQ15>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CWriter_Bool", host_base, s.rva_writer_bool_fn,
                   s.near_writer_bool_fn, reinterpret_cast<void*>(&DetourWriteBool), &orig)) {
            g_orig_w_bool = reinterpret_cast<FnWriterBool>(orig); ++cnt;
        }
        if (g_ctoken_arr_vtbl && g_tok_float != 0u) {
            orig = nullptr;
            if (HookFn("STELLARIS_CToken_FromFixed", host_base, s.rva_tok_from_fixed_fn,
                       s.near_tok_from_fixed_fn, reinterpret_cast<void*>(&DetourTokFromFixed), &orig)) {
                g_orig_tok_from_fix = reinterpret_cast<FnTokFromFixed>(orig); ++cnt;
            }
        }
        if (s.rva_writer_key_eq_fn && g_orig_w_kw_tok) {
            g_fn_w_key_eq = reinterpret_cast<FnWriterKeyEq>(host_base + s.rva_writer_key_eq_fn);
            orig = nullptr;
            if (HookFn("STELLARIS_CWriter_Fixed1e5", host_base, s.rva_writer_fixed1e5_fn,
                       s.near_writer_fixed1e5_fn, reinterpret_cast<void*>(&DetourWriteFixedPoint1e5), &orig)) {
                g_orig_w_f1e5 = reinterpret_cast<FnWriterFixed1e5>(orig); ++cnt;
            }
        }
        if (g_orig_w_kw_tok) {
            orig = nullptr;
            if (HookFn("STELLARIS_CWriter_String", host_base, s.rva_writer_string_fn,
                       s.near_writer_string_fn, reinterpret_cast<void*>(&DetourWriteString), &orig)) {
                g_orig_w_string = reinterpret_cast<FnWriterString>(orig); ++cnt;
            }
        }
        g_stats.p3_writer_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CReader Load-Time Suite (3 functions)
    if (cfg.reader_fast_parse) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (HookFn("STELLARIS_CToken_GetFixed", host_base, s.rva_tok_get_fixed_fn,
                   s.near_tok_get_fixed_fn, reinterpret_cast<void*>(&DetourTokGetFixedPoint), &orig)) {
            g_orig_tok_get_fix = reinterpret_cast<FnTokGetFixed>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_CToken_GetBool", host_base, s.rva_tok_get_bool_fn,
                   s.near_tok_get_bool_fn, reinterpret_cast<void*>(&DetourTokGetBool), &orig)) {
            g_orig_tok_get_bool = reinterpret_cast<FnTokGetBool>(orig); ++cnt;
        }
        if (s.rva_ctoken_copyctor_fn) {
            g_fn_ctoken_copyctor = reinterpret_cast<FnCTokenCopyCtor>(host_base + s.rva_ctoken_copyctor_fn);
            orig = nullptr;
            if (HookFn("STELLARIS_CReader_GetTokenCopy", host_base, s.rva_reader_get_tok_fn,
                       s.near_reader_get_tok_fn, reinterpret_cast<void*>(&DetourReaderGetTokenCopy), &orig)) {
                g_orig_reader_get = reinterpret_cast<FnReaderGetTok>(orig); ++cnt;
            }
        }
        g_stats.p4_reader_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // Fused CWriter primitives
    if (cfg.writer_ext_fuse && g_fn_get_toktable) {
        uint32_t cnt = 0u;
        void* orig = nullptr;
        if (HookFn("STELLARIS_I1_WriteKeyEq", host_base, s.rva_writer_key_eq_fn,
                   s.near_writer_key_eq_fn, reinterpret_cast<void*>(&DetourWriteKeyAndEquals), &orig)) {
            g_orig_w_key_eq = reinterpret_cast<FnWriterKeyEq>(orig);
            g_fn_w_key_eq   = reinterpret_cast<FnWriterKeyEq>(host_base + s.rva_writer_key_eq_fn);
            ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_I2_WriteStrTok", host_base, s.rva_writer_str_tok_fn,
                   s.near_writer_str_tok_fn, reinterpret_cast<void*>(&DetourWriteStringToken), &orig)) {
            g_orig_w_str_tok = reinterpret_cast<FnWriterStrTok>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_I6_WriteOpenBlk", host_base, s.rva_writer_open_blk_fn,
                   s.near_writer_open_blk_fn, reinterpret_cast<void*>(&DetourWriteOpenBlock), &orig)) {
            g_orig_w_open_blk = reinterpret_cast<FnWriterOpenBlk>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_I6_WriteCloseBlk", host_base, s.rva_writer_close_blk_fn,
                   s.near_writer_close_blk_fn, reinterpret_cast<void*>(&DetourWriteCloseBlock), &orig)) {
            g_orig_w_close_blk = reinterpret_cast<FnWriterCloseBlk>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_I6_WriteFixed", host_base, s.rva_writer_fixed_fn,
                   s.near_writer_fixed_fn, reinterpret_cast<void*>(&DetourWriteFixedPoint), &orig)) {
            g_orig_w_fixed = reinterpret_cast<FnWriterFixed>(orig); ++cnt;
        }
        orig = nullptr;
        if (HookFn("STELLARIS_I6_WriteFloat", host_base, s.rva_writer_float_fn,
                   s.near_writer_float_fn, reinterpret_cast<void*>(&DetourWriteFloat), &orig)) {
            g_orig_w_float = reinterpret_cast<FnWriterFloat>(orig); ++cnt;
        }
        g_stats.i_writer_ext_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // CReader scalar/statement/string + CPersistent::Read err-skip
    if (cfg.reader_ext_parse) {
        uint32_t cnt = 0u;
        if (s.rva_reader_report_malformed_fn) {
            g_fn_r_malformed = reinterpret_cast<FnReaderMalformed>(host_base + s.rva_reader_report_malformed_fn);
            void* orig = nullptr;
            if (HookFn("STELLARIS_I3_GetInt", host_base, s.rva_reader_get_int_fn,
                       s.near_reader_get_int_fn, reinterpret_cast<void*>(&DetourReaderGetInt), &orig)) {
                g_orig_r_get_int = reinterpret_cast<FnReaderGetInt>(orig); ++cnt;
            }
            orig = nullptr;
            if (HookFn("STELLARIS_I3_GetFloat", host_base, s.rva_reader_get_float_fn,
                       s.near_reader_get_float_fn, reinterpret_cast<void*>(&DetourReaderGetFloat), &orig)) {
                g_orig_r_get_float = reinterpret_cast<FnReaderGetFloat>(orig); ++cnt;
            }
            orig = nullptr;
            if (HookFn("STELLARIS_I3_GetUInt", host_base, s.rva_reader_get_uint_fn,
                       s.near_reader_get_uint_fn, reinterpret_cast<void*>(&DetourReaderGetUInt), &orig)) {
                g_orig_r_get_uint = reinterpret_cast<FnReaderGetUInt>(orig); ++cnt;
            }
        }
        if (s.rva_reader_next_stmt_fn && s.rva_ctoken_assign_fn && s.rva_ctoken_move_assign_fn &&
            s.rva_reader_read_var_fn && s.rva_toktable_getstr_fn && s.rva_crt_free_fn &&
            g_fn_bytearr_reserve && g_ctoken_arr_vtbl && g_orig_reader_get) {
            g_fn_ctok_assign      = reinterpret_cast<FnCTokenAssign>(host_base + s.rva_ctoken_assign_fn);
            g_fn_ctok_move_assign = reinterpret_cast<FnCTokenMoveAss>(host_base + s.rva_ctoken_move_assign_fn);
            g_fn_r_read_var       = reinterpret_cast<FnReaderReadVar>(host_base + s.rva_reader_read_var_fn);
            g_fn_tt_getstr        = reinterpret_cast<FnTokTableGetStr>(host_base + s.rva_toktable_getstr_fn);
            g_fn_crt_free_io      = reinterpret_cast<FnCrtFreeIo>(host_base + s.rva_crt_free_fn);
            void* orig = nullptr;
            if (HookFn("STELLARIS_I4_ReadNextStmt", host_base, s.rva_reader_next_stmt_fn,
                       s.near_reader_next_stmt_fn, reinterpret_cast<void*>(&DetourReaderNextStatement), &orig)) {
                g_orig_r_next_stmt = reinterpret_cast<FnReaderNextStmt>(orig); ++cnt;
            }
        }
        if (s.rva_persistent_read_err_site && s.rva_persistent_read_loop_tgt) {
            if (InstallPersistentReadErrSkip(host_base + s.rva_persistent_read_err_site,
                                             host_base + s.rva_persistent_read_loop_tgt)) {
                ++cnt;
            }
        }
        if (s.rva_reader_get_string_fn && s.rva_cstring_assign_fn) {
            g_fn_cstr_assign = reinterpret_cast<FnCStringAssign>(host_base + s.rva_cstring_assign_fn);
            void* orig = nullptr;
            if (HookFn("STELLARIS_I5_GetString", host_base, s.rva_reader_get_string_fn,
                       s.near_reader_get_string_fn, reinterpret_cast<void*>(&DetourReaderGetString), &orig)) {
                g_orig_r_get_str = reinterpret_cast<FnReaderGetStr>(orig); ++cnt;
            }
        }
        g_stats.i_reader_ext_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    // Bulk array readers, CFixedPoint::FromString, Binary Ironman / MP Resync
    if (cfg.binary_array_io) {
        uint32_t cnt = 0u;
        if (g_fn_r_malformed && g_fn_ctok_assign && g_fn_ctok_move_assign &&
            g_fn_crt_free_io && g_ctoken_arr_vtbl && g_orig_reader_get) {
            void* orig = nullptr;
            if (g_orig_r_get_float && HookFn("STELLARIS_I7_ReadFloatArr", host_base, s.rva_reader_float_arr_fn,
                       s.near_reader_float_arr_fn, reinterpret_cast<void*>(&DetourReadFloatArray), &orig)) {
                g_orig_r_float_arr = reinterpret_cast<FnReadFloatArr>(orig); ++cnt;
            }
            orig = nullptr;
            if (g_orig_r_get_int && HookFn("STELLARIS_I7_ReadIntArr", host_base, s.rva_reader_int_arr_fn,
                       s.near_reader_int_arr_fn, reinterpret_cast<void*>(&DetourReadIntArray), &orig)) {
                g_orig_r_int_arr = reinterpret_cast<FnReadIntArr>(orig); ++cnt;
            }
            orig = nullptr;
            if (g_orig_r_get_uint && HookFn("STELLARIS_I7_ReadUIntArr", host_base, s.rva_reader_uint_arr_fn,
                       s.near_reader_uint_arr_fn, reinterpret_cast<void*>(&DetourReadUIntArray), &orig)) {
                g_orig_r_uint_arr = reinterpret_cast<FnReadUIntArr>(orig); ++cnt;
            }
        }
        void* orig = nullptr;
        if (HookFn("STELLARIS_I7_FixedFromStr", host_base, s.rva_fixed_from_str_fn,
                   s.near_fixed_from_str_fn, reinterpret_cast<void*>(&DetourFixedFromString), &orig)) {
            g_orig_fixed_from_str = reinterpret_cast<FnFixedFromStr>(orig); ++cnt;
        }
        orig = nullptr;
        if (g_fn_r_malformed && g_orig_tok_get_fix &&
            HookFn("STELLARIS_I7_GetFixed", host_base, s.rva_reader_get_fixed_fn,
                   s.near_reader_get_fixed_fn, reinterpret_cast<void*>(&DetourReaderGetFixed), &orig)) {
            g_orig_r_get_fixed = reinterpret_cast<FnReaderGetFixed>(orig); ++cnt;
        }
        if (AllPayloadTokensResolved() &&
            s.rva_bin_lexer_next_fn && s.rva_tok_reserve_fn && s.rva_tok_lookup_cstr_fn && g_fn_get_toktable) {
            g_fn_tok_reserve     = reinterpret_cast<FnTokReserve>(host_base + s.rva_tok_reserve_fn);
            g_fn_tok_lookup_cstr = reinterpret_cast<FnTokLookupCStr>(host_base + s.rva_tok_lookup_cstr_fn);
            orig = nullptr;
            if (HookFn("STELLARIS_I7_BinLexerNext", host_base, s.rva_bin_lexer_next_fn,
                       s.near_bin_lexer_next_fn, reinterpret_cast<void*>(&DetourBinLexerNextToken), &orig)) {
                g_orig_bin_lexer_next = reinterpret_cast<FnBinLexerNext>(orig); ++cnt;
            }
        }
        if (AllPayloadTokensResolved() && s.rva_writer_token_fn && g_fn_get_toktable) {
            orig = nullptr;
            if (HookFn("STELLARIS_I7_WriteToken", host_base, s.rva_writer_token_fn,
                       s.near_writer_token_fn, reinterpret_cast<void*>(&DetourWriteToken), &orig)) {
                g_orig_w_token = reinterpret_cast<FnWriterToken>(orig); ++cnt;
            }
        }
        g_stats.i_binary_array_hooks = cnt;
        if (cnt > 0u) any_ok = true;
    }

    return any_ok;
}

void NotifySessionReset() noexcept {
    AcquireSRWLockExclusive(&g_tok_retire_lock);
    // Destroy snapshots retired in the previous session (guaranteed no in-flight readers)
    for (const TokHashSnapshot* dead : g_tok_retired_prev) {
        DestroyTokHashSnapshot(dead);
    }
    g_tok_retired_prev.clear();
    g_tok_retired_prev.swap(g_tok_retired_cur);
    g_tok_retired_cnt.store(0u, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_tok_retire_lock);
}

IoAccelStats GetIoAccelStats() noexcept {
    return g_stats;
}

} // namespace stellaris_io

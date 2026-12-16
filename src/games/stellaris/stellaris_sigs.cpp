#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "stellaris_sigs.h"
#include "stellaris_body_contracts.h"
#include "sig_engine.h"
#include "body_contract.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace stellaris_sigs {

ResolvedSigs g_sigs{};

namespace {

constexpr uint32_t kCacheMagic   = 0x4C4C5453u; // 'STLL'
constexpr uint32_t kCacheVersion = 4u;

std::atomic<uint32_t>    g_standalone_aw_rescued{0u};
std::vector<std::string> g_force_disabled_subsystems;
std::vector<std::string> g_override_log_lines;

uint64_t ComputeSchemaHash() {
    static constexpr char kTag[] = "stellaris_perf_accel_v110_0rva_parfor_grain_20261215";
    return sig_engine::Fnv1a64(kTag, sizeof(kTag) - 1u);
}

void ApplyBodyContracts(const sig_engine::PeView& pe,
                        ResolvedSigs& out,
                        uint8_t mode_raw) noexcept {
    out.body_contracts_checked = 0u;
    out.body_contracts_slept   = 0u;
    out.body_contract_slept_names[0] = '\0';
    if (mode_raw == 0u) return;
    const auto mode = (mode_raw >= 2u) ? sig_engine::BodyContractMode::kStrictBody
                                       : sig_engine::BodyContractMode::kStructDispSafe;
    size_t name_pos = 0u;
    auto check_slot = [&](const char* name, uint32_t rva, uint8_t& near_len,
                          uint64_t dh1, uint64_t dh2, uint64_t bh1, uint64_t bh2) noexcept {
        if (!rva || near_len < 5u || (dh1 == 0ULL && bh1 == 0ULL)) return;
        ++out.body_contracts_checked;
        sig_engine::BodyContractEntry spec{name, 0u, dh1, dh2, bh1, bh2};
        if (!sig_engine::VerifyBodyContract(pe, rva, spec, mode)) {
            near_len = 0u; // Fail-closed auto-sleep: keep rva intact for helpers, skip detour!
            ++out.body_contracts_slept;
            if (name && name_pos + 2u < sizeof(out.body_contract_slept_names)) {
                if (name_pos > 0u) out.body_contract_slept_names[name_pos++] = ',';
                const size_t nlen = std::strlen(name);
                const size_t avail = sizeof(out.body_contract_slept_names) - 1u - name_pos;
                const size_t cp = (nlen < avail) ? nlen : avail;
                std::memcpy(out.body_contract_slept_names + name_pos, name, cp);
                name_pos += cp;
                out.body_contract_slept_names[name_pos] = '\0';
            }
        }
    };
#define STELLARIS_CHECK_CONTRACT(nm, rf, nf, dh1, dh2, bh1, bh2) \
    check_slot(nm, out.rf, out.nf, dh1, dh2, bh1, bh2);
    STELLARIS_BODY_CONTRACT_SLOTS(STELLARIS_CHECK_CONTRACT)
#undef STELLARIS_CHECK_CONTRACT
}

using sig_engine::ComputeSafeHookLen;
using sig_engine::DecodeRel32Target;
using sig_engine::ResolveExportPrefix;
using sig_engine::ResolveIatThunkCallers;
using sig_engine::ResolveRootFunctionRva;
using sig_engine::ResolveUniqueStringFn;
using sig_engine::ResolveVtableSibling;

bool IsDataVirtualRva(const sig_engine::PeView& pe, int64_t rva, uint32_t sz = 4u) {
    return rva >= static_cast<int64_t>(pe.data.va) &&
           rva + sz <= static_cast<int64_t>(pe.data.va) + static_cast<int64_t>(pe.data.vsize);
}

bool ContainsBytes(const uint8_t* hay, size_t hay_len, const uint8_t* needle, size_t needle_len) noexcept {
    if (!hay || !needle || needle_len == 0u || hay_len < needle_len) return false;
    const uint8_t* cur = hay;
    const uint8_t* const end = hay + (hay_len - needle_len) + 1u;
    const uint8_t first = needle[0];
    while (cur < end) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(cur, first, static_cast<size_t>(end - cur)));
        if (!hit) return false;
        if (needle_len == 1u || std::memcmp(hit, needle, needle_len) == 0) {
            return true;
        }
        cur = hit + 1u;
    }
    return false;
}

bool ContainsImm32(const uint8_t* hay, size_t hay_len, uint32_t imm) noexcept {
    uint8_t b[4];
    std::memcpy(b, &imm, 4);
    return ContainsBytes(hay, hay_len, b, 4);
}

bool ContainsImm64(const uint8_t* hay, size_t hay_len, uint64_t imm) noexcept {
    uint8_t b[8];
    std::memcpy(b, &imm, 8);
    return ContainsBytes(hay, hay_len, b, 8);
}

uint32_t PickByteRarityScore(uint8_t b) noexcept {
    switch (b) {
        case 0x00u: case 0xFFu: case 0xCCu: case 0x90u: return 1u;
        case 0x48u: case 0x8Bu: case 0x89u: case 0x24u:
        case 0x4Cu: case 0x41u: case 0xE8u: case 0x0Fu:
        case 0x83u: case 0x85u: case 0x44u: case 0x49u: return 3u;
        case 0x74u: case 0x75u: case 0x8Du: case 0xC3u:
        case 0x55u: case 0x57u: case 0x56u: case 0x53u:
        case 0xECu: case 0x01u: case 0x08u: case 0x10u: return 6u;
        default: return 12u;
    }
}

unsigned CalcScanWorkers(const sig_engine::PeView& pe, size_t work_items) noexcept {
    if (!pe.allow_parallel || work_items <= 1u) return 1u;
    unsigned hw = std::thread::hardware_concurrency();
    if (hw == 0u) hw = 4u;
    if (hw > 8u) hw = 8u;
    if (work_items < static_cast<size_t>(hw)) hw = static_cast<unsigned>(work_items);
    return (hw > 0u) ? hw : 1u;
}

// Compute and validate a direct rel32 branch/call target inside `.text`.
inline uint32_t ValidDirectBranchTarget(const sig_engine::PeView& pe,
                                        uint32_t insn_rva,
                                        const sig_x64::InsnInfo& info) noexcept {
    if (!info.is_direct_call_rel32 && !info.is_direct_jmp_rel32) return 0u;
    const int64_t tgt = static_cast<int64_t>(insn_rva) + info.len + info.rel32;
    if (tgt <= 0 || tgt > 0xFFFFFFFFLL) return 0u;
    const uint32_t rva = static_cast<uint32_t>(tgt);
    return pe.IsTextRva(rva) ? rva : 0u;
}

// Walk instruction boundaries forward from an aligned code RVA up to `limit` bytes.
// Stops immediately if decoding fails (`info.len == 0`) or `cb` returns false.
template <typename Fn>
void ForEachInsnFrom(const sig_engine::PeView& pe,
                     uint32_t base_rva,
                     uint32_t limit,
                     Fn&& cb) {
    if (!base_rva || limit == 0u) return;
    const uint8_t* p = pe.RvaToPtr(base_rva, limit);
    if (!p) return;
    uint32_t off = 0u;
    while (off < limit) {
        const sig_x64::InsnInfo info = sig_x64::DecodeInsn(p + off, limit - off);
        if (info.len == 0u || off + info.len > limit) break;
        if (!cb(off, p + off, info)) break;
        off += info.len;
    }
}

// Walk instruction boundaries forward from an aligned code RVA and invoke `cb(off, target_rva)`
// for every direct `call rel32` starting in `[min_off, max_off)` whose target lies inside `.text`.
template <typename Fn>
void ForEachCallInWindow(const sig_engine::PeView& pe,
                         uint32_t base_rva,
                         uint32_t min_off,
                         uint32_t max_off,
                         Fn&& cb) {
    if (!base_rva || max_off <= min_off) return;
    ForEachInsnFrom(pe, base_rva, max_off, [&](uint32_t off, const uint8_t*, const sig_x64::InsnInfo& info) -> bool {
        if (off >= min_off && off + 5u <= max_off && info.is_direct_call_rel32) {
            const uint32_t tgt = ValidDirectBranchTarget(pe, base_rva + off, info);
            if (tgt) {
                if (!cb(off, tgt)) return false;
            }
        }
        return true;
    });
}

template <typename Fn>
void ForEachCallTo(const sig_engine::PeView& pe, uint32_t target_rva, Fn&& cb) {
    if (!target_rva || !pe.text.ptr) return;
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindRipXrefs(target_rva);
        for (const auto* it = lo; it != hi; ++it) {
            if (it->kind == sig_engine::kRipXrefCall && pe.IsTextRva(it->insn_rva, 5u)) {
                if (!cb(it->insn_rva)) break;
            }
        }
        return;
    }
    for (const auto& fn : pe.pdata_fns) {
        if (fn.end_rva <= fn.begin_rva) continue;
        const uint32_t sz = fn.end_rva - fn.begin_rva;
        bool stop = false;
        ForEachInsnFrom(pe, fn.begin_rva, sz, [&](uint32_t off, const uint8_t*, const sig_x64::InsnInfo& info) -> bool {
            if (info.is_direct_call_rel32) {
                const uint32_t dst = ValidDirectBranchTarget(pe, fn.begin_rva + off, info);
                if (dst == target_rva) {
                    if (!cb(fn.begin_rva + off)) {
                        stop = true;
                        return false;
                    }
                }
            }
            return true;
        });
        if (stop) break;
    }
}

template <typename Fn>
void ForEachDataXrefTo(const sig_engine::PeView& pe, uint32_t target_rva, Fn&& cb) {
    if (!target_rva || !pe.text.ptr) return;
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindRipXrefs(target_rva);
        for (const auto* it = lo; it != hi; ++it) {
            if (it->kind == sig_engine::kRipXrefData && pe.IsTextRva(it->insn_rva, 6u)) {
                if (!cb(it->insn_rva, it->opcode)) break;
            }
        }
        return;
    }
    std::vector<std::vector<sig_engine::RipXrefHit>> hits;
    sig_engine::BatchFindRipXrefs(pe, &target_rva, 1u, hits);
    if (!hits.empty()) {
        for (const auto& h : hits[0]) {
            if (pe.IsTextRva(h.insn_rva, 6u)) {
                if (!cb(h.insn_rva, h.opcode)) break;
            }
        }
    }
}

template <typename Fn>
void ForEachImm32PrimaryFn(const sig_engine::PeView& pe, uint32_t imm32, Fn&& cb) {
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindImm32Refs(imm32);
        std::vector<uint32_t> fns;
        fns.reserve(static_cast<size_t>(hi - lo));
        for (const auto* it = lo; it != hi; ++it) {
            if (it->fn_rva != 0u) fns.push_back(it->fn_rva);
        }
        if (fns.size() > 1u) {
            std::sort(fns.begin(), fns.end());
            fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
        }
        for (uint32_t fn_rva : fns) {
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(fn_rva, b, e) && b == fn_rva) {
                if (!cb(b, e)) break;
            }
        }
        return;
    }
    for (const auto& fn : pe.pdata_fns) {
        if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
        if (!cb(fn.begin_rva, fn.end_rva)) break;
    }
}

uint32_t FastFindUniqueRaw(const sig_engine::PeView& pe,
                           const uint8_t* pat,
                           const uint8_t* mask,
                           size_t len,
                           bool allow_auto_wildcard = true) {
    if (!pe.text.ptr || !pat || len == 0u) return 0u;
    const uint8_t* const text = pe.text.ptr;
    const uint32_t tv = pe.text.va;
    const uint32_t ts = pe.text.SpanSize();
    if (len > ts) return 0u;

    size_t best_off = 0u;
    uint32_t best_score = 0u;
    bool has_anchor = false;
    for (size_t j = 0u; j < len; ++j) {
        if (mask && mask[j] == 0u) continue;
        const uint32_t sc = PickByteRarityScore(pat[j]);
        if (!has_anchor || sc > best_score) {
            best_score = sc;
            best_off = j;
            has_anchor = true;
        }
    }
    if (!has_anchor) return 0u;

    const uint8_t anchor = pat[best_off];
    const uint32_t max_start = ts - static_cast<uint32_t>(len);
    const size_t chunk_sz = 1024u * 1024u;
    const size_t num_chunks = (static_cast<size_t>(max_start) + chunk_sz) / chunk_sz;
    const unsigned nthreads = CalcScanWorkers(pe, num_chunks);

    auto scan_range = [&](uint32_t beg_start, uint32_t end_start_incl, uint32_t& out_first, uint32_t& out_cnt) {
        out_first = 0u;
        out_cnt = 0u;
        if (beg_start > end_start_incl) return;
        const uint8_t* cur = text + beg_start + best_off;
        const uint8_t* const end_ptr = text + end_start_incl + best_off + 1u;
        while (cur < end_ptr) {
            const auto* hit = static_cast<const uint8_t*>(
                std::memchr(cur, anchor, static_cast<size_t>(end_ptr - cur)));
            if (!hit) break;
            const uint32_t s = static_cast<uint32_t>((hit - text) - static_cast<ptrdiff_t>(best_off));
            bool ok = true;
            if (!mask) {
                ok = (std::memcmp(text + s, pat, len) == 0);
            } else {
                for (size_t j = 0u; j < len; ++j) {
                    if (mask[j] && text[s + j] != pat[j]) { ok = false; break; }
                }
            }
            if (ok) {
                if (out_cnt == 0u) out_first = tv + s;
                ++out_cnt;
                if (out_cnt > 1u) return;
            }
            cur = hit + 1u;
        }
    };

    if (nthreads <= 1u) {
        uint32_t first = 0u, cnt = 0u;
        scan_range(0u, max_start, first, cnt);
        if (cnt == 1u) return first;
        if (cnt == 0u && allow_auto_wildcard) {
            bool used_fb = false;
            const uint32_t rescued = sig_engine::FindUniqueAutoWildcard(
                pe, pat, len, mask, &used_fb, sig_engine::AutoWildcardScanMode::TextExactRva);
            if (rescued != 0u && used_fb) {
                g_standalone_aw_rescued.fetch_add(1u, std::memory_order_relaxed);
            }
            return rescued;
        }
        return 0u;
    }

    std::vector<uint32_t> firsts(nthreads, 0u);
    std::vector<uint32_t> cnts(nthreads, 0u);
    std::vector<std::thread> workers;
    workers.reserve(nthreads - 1u);
    for (unsigned t = 1u; t < nthreads; ++t) {
        const uint32_t b = static_cast<uint32_t>((static_cast<uint64_t>(max_start + 1u) * t) / nthreads);
        const uint32_t e = static_cast<uint32_t>((static_cast<uint64_t>(max_start + 1u) * (t + 1u)) / nthreads);
        workers.emplace_back([&, t, b, e]() {
            if (b < e) {
                scan_range(b, e - 1u, firsts[t], cnts[t]);
            }
        });
    }
    const uint32_t e0 = static_cast<uint32_t>((static_cast<uint64_t>(max_start + 1u)) / nthreads);
    if (e0 > 0u) {
        scan_range(0u, e0 - 1u, firsts[0], cnts[0]);
    }
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    uint32_t tot = 0u;
    uint32_t ans = 0u;
    for (unsigned t = 0u; t < nthreads; ++t) {
        tot += cnts[t];
        if (cnts[t] > 0u && ans == 0u) ans = firsts[t];
    }
    if (tot == 1u) return ans;
    if (tot == 0u && allow_auto_wildcard) {
        bool used_fb = false;
        const uint32_t rescued = sig_engine::FindUniqueAutoWildcard(
            pe, pat, len, mask, &used_fb, sig_engine::AutoWildcardScanMode::TextExactRva);
        if (rescued != 0u && used_fb) {
            g_standalone_aw_rescued.fetch_add(1u, std::memory_order_relaxed);
        }
        return rescued;
    }
    return 0u;
}

struct ParallelRawAobCache {
    static constexpr uint32_t kNil      = 0xFFFFFFFFu;
    static constexpr uint32_t kUnmasked = 0xFFFFFFFFu;

    uint32_t auto_wildcard_rescued = 0u;

    struct Entry {
        uint64_t hash_key    = 0u;
        uint32_t data_off    = 0u;
        uint32_t mask_off    = kUnmasked;
        uint16_t len         = 0u;
        uint16_t anchor_off  = 0u;
        uint32_t hit_count   = 0u;
        uint32_t first_rva   = 0u;
        bool     collect_all = false;
        std::vector<uint32_t> all_rvas;
    };

    std::vector<uint8_t> arena;
    std::vector<Entry>   entries;
    std::unordered_map<uint64_t, std::vector<uint32_t>> by_hash;

    static uint64_t ComputeHash(const uint8_t* pat, const uint8_t* mask, size_t len) noexcept {
        uint64_t h = 14695981039346656037ULL;
        const uint8_t mflag = mask ? 1u : 0u;
        h ^= static_cast<uint64_t>(len);
        h *= 1099511628211ULL;
        h ^= mflag;
        h *= 1099511628211ULL;
        for (size_t i = 0u; i < len; ++i) {
            const uint8_t mv = mask ? (mask[i] ? 1u : 0u) : 1u;
            const uint8_t bv = mv ? pat[i] : 0u;
            h ^= bv;
            h *= 1099511628211ULL;
            if (mask) {
                h ^= mv;
                h *= 1099511628211ULL;
            }
        }
        return h;
    }

    bool EntryMatches(const Entry& e, const uint8_t* pat, const uint8_t* mask, size_t len) const noexcept {
        if (e.len != len) return false;
        const bool e_masked = (e.mask_off != kUnmasked);
        if (e_masked != (mask != nullptr)) return false;
        const uint8_t* ep = arena.data() + e.data_off;
        if (!mask) {
            return std::memcmp(ep, pat, len) == 0;
        }
        const uint8_t* em = arena.data() + e.mask_off;
        for (size_t i = 0u; i < len; ++i) {
            const uint8_t mv = mask[i] ? 1u : 0u;
            if (em[i] != mv) return false;
            if (mv && ep[i] != pat[i]) return false;
        }
        return true;
    }

    void Add(const uint8_t* pat, const uint8_t* mask, size_t len, bool collect_all = false) {
        if (!pat || len == 0u || len > 0xFFFFu) return;
        const uint64_t h = ComputeHash(pat, mask, len);
        auto& bucket = by_hash[h];
        for (uint32_t idx : bucket) {
            if (EntryMatches(entries[idx], pat, mask, len)) {
                if (collect_all) entries[idx].collect_all = true;
                return;
            }
        }
        Entry e{};
        e.hash_key    = h;
        e.len         = static_cast<uint16_t>(len);
        e.data_off    = static_cast<uint32_t>(arena.size());
        e.collect_all = collect_all;
        arena.insert(arena.end(), pat, pat + len);
        if (mask) {
            e.mask_off = static_cast<uint32_t>(arena.size());
            arena.reserve(arena.size() + len);
            for (size_t i = 0u; i < len; ++i) {
                arena.push_back(mask[i] ? 1u : 0u);
            }
        }
        uint16_t best_off = 0u;
        uint32_t best_sc  = 0u;
        bool found_pair   = false;
        for (uint16_t i = 0u; i + 1u < e.len; ++i) {
            if (mask && (mask[i] == 0u || mask[i + 1u] == 0u)) continue;
            const uint32_t sc = PickByteRarityScore(pat[i]) + PickByteRarityScore(pat[i + 1u]) +
                                ((pat[i] != pat[i + 1u]) ? 2u : 0u);
            if (!found_pair || sc > best_sc) {
                best_sc = sc;
                best_off = i;
                found_pair = true;
            }
        }
        e.anchor_off = found_pair ? best_off : 0xFFFFu;
        const uint32_t idx = static_cast<uint32_t>(entries.size());
        entries.push_back(e);
        bucket.push_back(idx);
    }

    void ScanParallel(const sig_engine::PeView& pe) {
        if (!pe.text.ptr || entries.empty()) return;
        const uint8_t* const text = pe.text.ptr;
        const uint32_t tv = pe.text.va;
        const uint32_t ts = pe.text.SpanSize();
        if (ts < 2u) return;

        const size_t n = entries.size();
        std::vector<uint32_t> head(65536u, kNil);
        std::vector<uint32_t> next(n, kNil);
        std::vector<uint32_t> fallback;

        for (uint32_t i = 0u; i < static_cast<uint32_t>(n); ++i) {
            const Entry& e = entries[i];
            if (e.anchor_off != 0xFFFFu && e.len >= 2u) {
                const uint8_t* pb = arena.data() + e.data_off;
                const uint16_t key = static_cast<uint16_t>(pb[e.anchor_off]) |
                                     (static_cast<uint16_t>(pb[e.anchor_off + 1u]) << 8u);
                next[i] = head[key];
                head[key] = i;
            } else {
                fallback.push_back(i);
            }
        }

        static constexpr uint32_t kChunkBytes = 1024u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(ts - 1u) + kChunkBytes - 1u) / kChunkBytes;
        const unsigned nthreads = CalcScanWorkers(pe, num_chunks);

        struct Hit { uint32_t idx; uint32_t rva; };
        std::vector<std::vector<Hit>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0u};

        auto worker = [&]() {
            const uint8_t* const adata = arena.data();
            for (;;) {
                const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
                if (c >= num_chunks) break;
                const uint32_t c_beg = static_cast<uint32_t>(c * kChunkBytes);
                uint32_t c_end = c_beg + kChunkBytes;
                if (c_end > ts - 1u) c_end = ts - 1u;

                auto& out_h = chunk_hits[c];
                for (uint32_t pos = c_beg; pos < c_end; ++pos) {
                    const uint16_t key = static_cast<uint16_t>(text[pos]) |
                                         (static_cast<uint16_t>(text[pos + 1u]) << 8u);
                    uint32_t idx = head[key];
                    if (idx == kNil) continue;
                    for (; idx != kNil; idx = next[idx]) {
                        const Entry& e = entries[idx];
                        if (pos < e.anchor_off) continue;
                        const uint32_t start = pos - e.anchor_off;
                        if (start + e.len > ts) continue;
                        const uint8_t* pb = adata + e.data_off;
                        if (e.mask_off == kUnmasked) {
                            if (std::memcmp(text + start, pb, e.len) != 0) continue;
                        } else {
                            const uint8_t* pm = adata + e.mask_off;
                            bool ok = true;
                            for (uint16_t j = 0u; j < e.len; ++j) {
                                if (pm[j] && text[start + j] != pb[j]) { ok = false; break; }
                            }
                            if (!ok) continue;
                        }
                        out_h.push_back(Hit{idx, tv + start});
                    }
                }
            }
        };

        if (nthreads <= 1u) {
            worker();
        } else {
            std::vector<std::thread> threads;
            threads.reserve(nthreads - 1u);
            for (unsigned t = 1u; t < nthreads; ++t) {
                threads.emplace_back(worker);
            }
            worker();
            for (auto& th : threads) {
                if (th.joinable()) th.join();
            }
        }

        for (size_t c = 0u; c < num_chunks; ++c) {
            for (const Hit& h : chunk_hits[c]) {
                Entry& e = entries[h.idx];
                if (e.hit_count == 0u) e.first_rva = h.rva;
                ++e.hit_count;
                if (e.collect_all && e.all_rvas.size() < 4096u) {
                    e.all_rvas.push_back(h.rva);
                }
            }
        }
        for (uint32_t idx : fallback) {
            Entry& e = entries[idx];
            const uint8_t* pb = arena.data() + e.data_off;
            const uint8_t* pm = (e.mask_off == kUnmasked) ? nullptr : (arena.data() + e.mask_off);
            const uint32_t r = FastFindUniqueRaw(pe, pb, pm, e.len, false);
            if (r != 0u) {
                e.first_rva = r;
                e.hit_count = 1u;
            }
        }

        // Pass 2 (zero overhead on unchanged builds): ONLY if Pass 1 left any 0-hit unique
        // patterns, run sig_engine::BatchResolveAutoWildcardMisses and write rescued unique hits back.
        std::vector<size_t> miss_indices;
        std::vector<sig_engine::AutoWildcardBatchItem> miss_items;
        for (size_t i = 0u; i < entries.size(); ++i) {
            const Entry& e = entries[i];
            if (!e.collect_all && e.hit_count == 0u && e.len > 0u) {
                sig_engine::AutoWildcardBatchItem item{};
                item.pat           = arena.data() + e.data_off;
                item.existing_mask = (e.mask_off == kUnmasked) ? nullptr : (arena.data() + e.mask_off);
                item.len           = e.len;
                item.hit_rva       = 0u;
                item.hit_count     = 0u;
                item.used_fallback = false;
                miss_indices.push_back(i);
                miss_items.push_back(item);
            }
        }
        if (!miss_items.empty()) {
            const size_t rescued = sig_engine::BatchResolveAutoWildcardMisses(
                pe, miss_items.data(), miss_items.size(),
                sig_engine::AutoWildcardScanMode::TextExactRva);
            if (rescued > 0u) {
                for (size_t k = 0u; k < miss_items.size(); ++k) {
                    if (miss_items[k].hit_count == 1u && miss_items[k].hit_rva != 0u) {
                        Entry& e = entries[miss_indices[k]];
                        e.first_rva = miss_items[k].hit_rva;
                        e.hit_count = 1u;
                        ++auto_wildcard_rescued;
                    }
                }
            }
        }
    }

    bool LookupUnique(const uint8_t* pat, const uint8_t* mask, size_t len, uint32_t& out_rva) const {
        if (!pat || len == 0u || len > 0xFFFFu) return false;
        const uint64_t h = ComputeHash(pat, mask, len);
        const auto it = by_hash.find(h);
        if (it == by_hash.end()) return false;
        for (uint32_t idx : it->second) {
            if (EntryMatches(entries[idx], pat, mask, len)) {
                out_rva = (entries[idx].hit_count == 1u) ? entries[idx].first_rva : 0u;
                return true;
            }
        }
        return false;
    }

    const std::vector<uint32_t>* LookupAll(const uint8_t* pat, const uint8_t* mask, size_t len) const {
        if (!pat || len == 0u || len > 0xFFFFu) return nullptr;
        const uint64_t h = ComputeHash(pat, mask, len);
        const auto it = by_hash.find(h);
        if (it == by_hash.end()) return nullptr;
        for (uint32_t idx : it->second) {
            if (EntryMatches(entries[idx], pat, mask, len) && entries[idx].collect_all) {
                return &entries[idx].all_rvas;
            }
        }
        return nullptr;
    }
};

// 1. CTask::Wait (IAT!SwitchToThread thunk caller with PAUSE + 0x200)
uint32_t ResolveTaskWait(const sig_engine::PeView& pe,
                         uint32_t& out_off_impl,
                         uint32_t& out_off_state) {
    out_off_impl  = 0u;
    out_off_state = 0u;

    std::vector<sig_engine::IatCallerHit> callers;
    if (!ResolveIatThunkCallers(pe, "kernel32.dll", "SwitchToThread", callers, true)) {
        return 0u;
    }

    static constexpr uint8_t kPause[2] = {0xF3u, 0x90u};
    uint32_t matched = 0u;
    for (const auto& h : callers) {
        uint32_t b = 0u, e = 0u;
        if (!pe.LookupFunction(h.fn_begin, b, e)) continue;
        const uint32_t sz = e - b;
        if (sz < 40u || sz > 240u) continue;
        const uint8_t* p = pe.RvaToPtr(b, sz);
        if (!p) continue;
        if (!ContainsBytes(p, sz, kPause, 2u)) continue;
        if (!ContainsImm32(p, sz, 0x200u)) continue;
        if (matched != 0u && matched != b) return 0u;
        matched = b;

        // Extract off_task_impl from `mov rbx, [rcx + disp8]` (48 8B 59 XX)
        for (uint32_t i = 0u; i + 4u <= sz; ++i) {
            if (!out_off_impl && p[i] == 0x48u && p[i + 1u] == 0x8Bu && p[i + 2u] == 0x59u) {
                out_off_impl = p[i + 3u];
            }
            if (!out_off_state && p[i] == 0x0Fu && p[i + 1u] == 0xB6u && p[i + 2u] == 0x43u) {
                out_off_state = p[i + 3u];
            }
        }
    }
    return matched;
}

// 2. CTaskManager cluster (TryPopOrSleep -> WorkerLoop -> WorkerEntry -> AddWorker -> AddWorkers)
void ResolveThreadPoolCluster(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;

    // Find TryPopOrSleep: fn size [250, 520], has `lock inc dword ptr [rsi + disp]` (F0 FF 86),
    // has imm32 0x100, 0x400, 0x700 (3-lane stride 0x300), and `lock xadd` (F0 0F C1).
    static constexpr uint8_t kLockIncRsi[3] = {0xF0u, 0xFFu, 0x86u};
    static constexpr uint8_t kLockXadd[3]   = {0xF0u, 0x0Fu, 0xC1u};
    uint32_t try_pop_rva = 0u;
    uint32_t try_pop_end = 0u;

    for (const auto& fn : pe.pdata_fns) {
        if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
        const uint32_t sz = fn.end_rva - fn.begin_rva;
        if (sz < 240u || sz > 520u) continue;
        const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
        if (!p) continue;
        if (!ContainsBytes(p, sz, kLockIncRsi, 3u)) continue;
        if (!ContainsBytes(p, sz, kLockXadd, 3u)) continue;
        if (!ContainsImm32(p, sz, 0x100u) || !ContainsImm32(p, sz, 0x400u) || !ContainsImm32(p, sz, 0x700u)) continue;
        if (try_pop_rva != 0u && try_pop_rva != fn.begin_rva) {
            try_pop_rva = 0u;
            break;
        }
        try_pop_rva = fn.begin_rva;
        try_pop_end = fn.end_rva;
    }

    if (!try_pop_rva) return;
    out.rva_worker_try_pop = try_pop_rva;

    // Parse TryPopOrSleep body to extract offsets & helper callees
    const uint32_t sz = try_pop_end - try_pop_rva;
    const uint8_t* p  = pe.RvaToPtr(try_pop_rva, sz);
    if (p) {
        size_t pos = 0u;
        std::vector<uint32_t> calls;
        while (pos < sz) {
            auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
            if (info.len == 0u) break;
            const uint32_t cur = try_pop_rva + static_cast<uint32_t>(pos);
            // `mov ecx, dword ptr [rcx + disp8]` (8B 49 XX) -> off_worker_prio
            if (!out.off_worker_prio && info.len == 3u && p[pos] == 0x8Bu && p[pos + 1u] == 0x49u) {
                out.off_worker_prio = p[pos + 2u];
            }
            // `lock inc dword ptr [rsi + disp32]` (F0 FF 86 XX XX XX XX) -> off_lane_scouting
            if (!out.off_lane_scouting && info.len == 7u &&
                p[pos] == 0xF0u && p[pos + 1u] == 0xFFu && p[pos + 2u] == 0x86u) {
                uint32_t d = 0u;
                std::memcpy(&d, p + pos + 3u, 4u);
                out.off_lane_scouting = d;
            }
            // `mov rcx, qword ptr [rsi + disp32]` (48 8B 8E XX XX XX XX) -> off_lane_global_hdr
            if (!out.off_lane_global_hdr && info.len == 7u &&
                p[pos] == 0x48u && p[pos + 1u] == 0x8Bu && p[pos + 2u] == 0x8Eu) {
                uint32_t d = 0u;
                std::memcpy(&d, p + pos + 3u, 4u);
                out.off_lane_global_hdr = d;
            }
            if (info.is_direct_call_rel32) {
                const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(cur) + info.len + info.rel32);
                if (pe.IsTextRva(dst)) {
                    calls.push_back(dst);
                }
            }
            pos += info.len;
        }
        // First 3 calls in TryPopOrSleep are deterministically: LocalQ::TryPop, GlobalQ::TryPop, WorkerWake
        if (calls.size() >= 3u) {
            out.rva_localq_try_pop  = calls[0];
            out.rva_globalq_try_pop = calls[1];
            out.rva_worker_wake     = calls[2];
        }
    }

    // Indexed lookup for callers of TryPopOrSleep -> WorkerLoop
    uint32_t worker_loop = 0u;
    ForEachCallTo(pe, try_pop_rva, [&](uint32_t call_rva) -> bool {
        const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
        if (root && root != try_pop_rva) {
            if (worker_loop != 0u && worker_loop != root) { worker_loop = 0u; return false; }
            worker_loop = root;
        }
        return true;
    });
    if (!worker_loop) return;
    out.rva_worker_loop = worker_loop;

    // Caller of WorkerLoop -> WorkerEntry
    uint32_t worker_entry = 0u;
    ForEachCallTo(pe, worker_loop, [&](uint32_t call_rva) -> bool {
        const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
        if (root && root != worker_loop) {
            if (worker_entry != 0u && worker_entry != root) { worker_entry = 0u; return false; }
            worker_entry = root;
        }
        return true;
    });
    if (!worker_entry) return;
    out.rva_worker_entry = worker_entry;

    // Function taking LEA of WorkerEntry -> AddWorker
    uint32_t add_worker = 0u;
    ForEachDataXrefTo(pe, worker_entry, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
        if (opcode != 0x8Du) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, insn_rva);
        if (root && root != worker_entry) {
            if (add_worker != 0u && add_worker != root) { add_worker = 0u; return false; }
            add_worker = root;
        }
        return true;
    });
    if (!add_worker) return;
    out.rva_task_add_worker = add_worker;

    // Callers of AddWorker: the larger one (>400B) taking `(mgr, count, prio)` with `test edx, edx` is AddWorkers
    uint32_t add_workers = 0u;
    ForEachCallTo(pe, add_worker, [&](uint32_t call_rva) -> bool {
        const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
        uint32_t b = 0u, e = 0u;
        if (root && pe.LookupFunction(root, b, e) && (e - b) >= 400u && (e - b) <= 1024u) {
            const uint8_t* fn_p = pe.RvaToPtr(b, e - b);
            static constexpr uint8_t kTestEdx[2] = {0x85u, 0xD2u};
            if (fn_p && ContainsBytes(fn_p, e - b, kTestEdx, 2u)) {
                if (add_workers != 0u && add_workers != b) { add_workers = 0u; return false; }
                add_workers = b;
            }
        }
        return true;
    });
    out.rva_task_add_workers = add_workers;
}

// 3. CD3D11Device::Present (SwapChain->Present(bVSync ? 1 : 0, 0))
uint32_t ResolveSwapChainPresent(const sig_engine::PeView& pe, uint32_t& out_off_vsync) {
    out_off_vsync = 0u;
    if (!pe.text.ptr) return 0u;
    const uint8_t* text = pe.text.ptr;
    const uint32_t tv   = pe.text.va;
    const uint32_t ts   = pe.text.SpanSize();

    // Match IDXGISwapChain::Present(bVSync ? 1 : 0, 0): [rbx+off_sc]->v[+0x40] with [rbx+off_vsync].
    uint32_t matched = 0u;
    if (ts >= 26u) {
        const uint8_t* cur = text + 25u;
        const uint8_t* const end_p = text + ts - 24u;
        while (cur < end_p) {
            const auto* hit = static_cast<const uint8_t*>(
                std::memchr(cur, 0x50, static_cast<size_t>(end_p - cur)));
            if (!hit) break;
            const uint32_t i = static_cast<uint32_t>(hit - text) - 1u;
            if (text[i] == 0xFFu && text[i + 2u] == 0x40u &&
                text[i - 6u] == 0x48u && text[i - 5u] == 0x8Bu && text[i - 4u] == 0x01u &&
                text[i - 9u] == 0x45u && text[i - 8u] == 0x33u && text[i - 7u] == 0xC0u) {
                for (uint32_t back = 10u; back <= 24u && back <= i; ++back) {
                    const uint32_t k = i - back;
                    if (text[k] == 0x44u && text[k + 1u] == 0x38u && text[k + 2u] == 0x7Bu) {
                        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
                        if (root) {
                            if (matched != 0u && matched != root) return 0u;
                            matched       = root;
                            out_off_vsync = text[k + 3u];
                            break;
                        }
                    }
                }
            }
            cur = hit + 1u;
        }
    }
    return matched;
}

// Dead-store QPC scanner: accepts only `lea rcx, [rsp/rbp+disp]` slots never touched
// anywhere else in the function (replaced with `mov eax, 1; nop`).
struct StackSlotRef {
    bool    is_rbp  = false;
    int32_t disp    = 0;
    uint32_t call_rva = 0;
};

bool DecodeLeaRcxStackSlot(const uint8_t* p, size_t len, bool& out_is_rbp, int32_t& out_disp) noexcept {
    // 48 8D 4C 24 <disp8> -> lea rcx, [rsp + disp8]
    if (len == 5u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x4Cu && p[3] == 0x24u) {
        out_is_rbp = false;
        out_disp   = static_cast<int8_t>(p[4]);
        return true;
    }
    // 48 8D 8C 24 <disp32> -> lea rcx, [rsp + disp32]
    if (len == 8u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x8Cu && p[3] == 0x24u) {
        out_is_rbp = false;
        std::memcpy(&out_disp, p + 4u, 4u);
        return true;
    }
    // 48 8D 4D <disp8> -> lea rcx, [rbp + disp8]
    if (len == 4u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x4Du) {
        out_is_rbp = true;
        out_disp   = static_cast<int8_t>(p[3]);
        return true;
    }
    // 48 8D 8D <disp32> -> lea rcx, [rbp + disp32]
    if (len == 7u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x8Du) {
        out_is_rbp = true;
        std::memcpy(&out_disp, p + 3u, 4u);
        return true;
    }
    return false;
}

bool InsnTouchesStackSlot(const uint8_t* p, const sig_x64::InsnInfo& info, bool target_rbp, int32_t target_disp) noexcept {
    if (info.modrm_off == 0u || info.modrm_off >= info.len) return false;
    const uint8_t modrm = p[info.modrm_off];
    const uint8_t mod   = (modrm >> 6u) & 3u;
    const uint8_t rm    = modrm & 7u;
    if (mod == 3u) return false; // register-register

    // Check REX.B (if set, base is R12/R13, not RSP/RBP)
    bool rex_b  = false;
    bool rex_w  = false;
    bool has_66 = false;
    for (uint8_t k = 0u; k < info.opcode_off; ++k) {
        if ((p[k] & 0xF0u) == 0x40u) {
            rex_b = (p[k] & 1u) != 0u;
            rex_w = (p[k] & 8u) != 0u;
        } else if (p[k] == 0x66u) {
            has_66 = true;
        }
    }
    if (rex_b) return false;

    bool is_rbp = false;
    if (rm == 4u) {
        // SIB byte follows ModRM
        if (info.modrm_off + 1u >= info.len) return false;
        const uint8_t sib  = p[info.modrm_off + 1u];
        const uint8_t base = sib & 7u;
        if (base != 4u) return false; // only [rsp + disp]
        is_rbp = false;
    } else if (rm == 5u && (mod == 1u || mod == 2u)) {
        is_rbp = true; // [rbp + disp]
    } else {
        return false;
    }

    if (is_rbp != target_rbp) return false;
    int32_t disp = 0;
    if (info.disp_size == 1u && info.disp_off < info.len) {
        disp = static_cast<int8_t>(p[info.disp_off]);
    } else if (info.disp_size == 4u && info.disp_off + 4u <= info.len) {
        std::memcpy(&disp, p + info.disp_off, 4u);
    } else if (info.disp_size != 0u) {
        return false;
    }
    // Exact operand-width overlap test against the 8-byte LARGE_INTEGER slot [target_disp, target_disp+8)
    int32_t access_size = 8;
    const uint8_t op = p[info.opcode_off];
    if (op == 0x88u || op == 0x8Au) {
        access_size = 1;
    } else if (op == 0x89u || op == 0x8Bu) {
        access_size = rex_w ? 8 : (has_66 ? 2 : 4);
    }
    return (disp + access_size > target_disp && disp < target_disp + 8);
}

void ResolveDeadStoreQpcSites(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!out.iat_qpc || !pe.text.ptr) return;
    const uint8_t* text = pe.text.ptr;
    const uint32_t tv   = pe.text.va;
    const uint32_t ts   = pe.text.SpanSize();

    // Collect all chunks containing `FF 15 <disp32>` targeting iat_qpc
    struct QpcChunk { uint32_t b; uint32_t e; };
    std::vector<QpcChunk> chunks;
    ForEachDataXrefTo(pe, out.iat_qpc, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
        if (opcode != 0xFFu) return true;
        const uint32_t off = insn_rva - tv;
        if (off + 6u <= ts && text[off] == 0xFFu && text[off + 1u] == 0x15u) {
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(insn_rva, b, e) && (e - b) <= 2048u) {
                bool seen = false;
                for (const auto& c : chunks) {
                    if (c.b == b) { seen = true; break; }
                }
                if (!seen) chunks.push_back({b, e});
            }
        }
        return true;
    });

    out.dead_qpc_count = 0u;
    for (const auto& c : chunks) {
        const uint32_t sz = c.e - c.b;
        const uint8_t* p  = pe.RvaToPtr(c.b, sz);
        if (!p) continue;

        struct Decoded { uint32_t off; sig_x64::InsnInfo info; };
        std::vector<Decoded> insns;
        insns.reserve(sz / 3u);
        size_t pos = 0u;
        while (pos < sz) {
            auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
            if (info.len == 0u) break;
            insns.push_back({static_cast<uint32_t>(pos), info});
            pos += info.len;
        }
        if (pos != sz) continue; // Only trust 100% cleanly decoded chunks

        std::vector<StackSlotRef> refs;
        bool all_qpc_stack = true;
        uint32_t qpc_cnt = 0u;
        for (size_t idx = 0u; idx < insns.size(); ++idx) {
            const uint32_t o = insns[idx].off;
            if (insns[idx].info.len == 6u && p[o] == 0xFFu && p[o + 1u] == 0x15u) {
                int32_t disp = 0;
                std::memcpy(&disp, p + o + 2u, 4u);
                if (static_cast<int64_t>(c.b + o) + 6 + disp == static_cast<int64_t>(out.iat_qpc)) {
                    ++qpc_cnt;
                    bool is_rbp = false;
                    int32_t slot_disp = 0;
                    if (idx > 0u && DecodeLeaRcxStackSlot(p + insns[idx - 1u].off, insns[idx - 1u].info.len, is_rbp, slot_disp)) {
                        refs.push_back({is_rbp, slot_disp, c.b + o});
                    } else {
                        all_qpc_stack = false;
                        break;
                    }
                }
            }
        }
        // Require a clean pair (>=2 QPC calls in this chunk) AND every QPC stack slot never read/touched anywhere else!
        if (!all_qpc_stack || qpc_cnt < 2u || refs.size() != qpc_cnt) continue;

        bool any_slot_read = false;
        for (size_t idx = 0u; idx < insns.size(); ++idx) {
            const uint32_t o = insns[idx].off;
            // Skip the `lea rcx, [slot]` immediately before each QPC call
            bool is_our_lea = false;
            for (const auto& r : refs) {
                if (idx + 1u < insns.size() && (c.b + insns[idx + 1u].off) == r.call_rva) {
                    is_our_lea = true;
                    break;
                }
            }
            if (is_our_lea) continue;
            for (const auto& r : refs) {
                if (InsnTouchesStackSlot(p + o, insns[idx].info, r.is_rbp, r.disp)) {
                    any_slot_read = true;
                    break;
                }
            }
            if (any_slot_read) break;
        }
        if (any_slot_read) continue;

        // Also check no dynamic `sub rsp` inside the chunk (excluding prologue) that would invalidate stack offsets
        const uint32_t root = ResolveRootFunctionRva(pe, c.b);
        for (const auto& r : refs) {
            if (out.dead_qpc_count < kMaxDeadQpcSites) {
                out.dead_qpc_sites[out.dead_qpc_count++] = {root ? root : c.b, r.call_rva};
            }
        }
    }
}

// 5. Modifier, 1e5 Economy & RobinHood192 Cluster
void ResolveModifierAndEconCluster(const sig_engine::PeView& pe, ResolvedSigs& out) {
    // 5a. CModifier::GetValue (0x02D3F00): sz in [120, 220], `imul rdx, rcx, 0xB0` (48 69 D1 B0 00 00 00),
    // `mov edx, 0x186a0` (BA A0 86 01 00), and `cmp dword ptr [rbx + r10*4], r8d` (46 39 04 93)
    static constexpr uint8_t kImulB0[7]     = {0x48u, 0x69u, 0xD1u, 0xB0u, 0x00u, 0x00u, 0x00u};
    static constexpr uint8_t kCmpRbxR10[4]  = {0x46u, 0x39u, 0x04u, 0x93u};
    uint32_t mod_get_val = 0u;

    ForEachImm32PrimaryFn(pe, 0x186A0u, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
        const uint32_t sz = fn_e - fn_b;
        if (sz < 120u || sz > 220u) return true;
        const uint8_t* p = pe.RvaToPtr(fn_b, sz);
        if (!p) return true;
        if (!ContainsBytes(p, sz, kImulB0, sizeof(kImulB0))) return true;
        if (!ContainsBytes(p, sz, kCmpRbxR10, sizeof(kCmpRbxR10))) return true;
        if (!ContainsImm32(p, sz, 0x186A0u)) return true;
        if (mod_get_val != 0u && mod_get_val != fn_b) { mod_get_val = 0u; return false; }
        mod_get_val = fn_b;

        // Extract g_ModDefDB.data pointer from `mov rcx, [rip + disp32]` (48 8B 0D XX XX XX XX)
        for (uint32_t i = 0u; i + 7u <= sz; ++i) {
            if (p[i] == 0x48u && p[i + 1u] == 0x8Bu && p[i + 2u] == 0x0Du) {
                const uint32_t tgt = DecodeRel32Target(pe, fn_b + i, 3u, 7u, false);
                if (tgt && IsDataVirtualRva(pe, tgt, 8u)) {
                    out.rva_mod_def_db_ptr = tgt;
                    break;
                }
            }
        }
        return true;
    });
    out.rva_modifier_get_value = mod_get_val;

    // 1e5 Economic Modifier Calc (0x0BBDF40): pure leaf with 0x29f16b11c6d1e109 + 2 mod-ID scans.
    static constexpr uint8_t kImulR8[7]    = {0x4Cu, 0x69u, 0xC0u, 0xA0u, 0x86u, 0x01u, 0x00u};
    static constexpr uint8_t kCmpR9Rdx4[4] = {0x41u, 0x81u, 0x3Cu, 0x91u};
    uint32_t econ_fn = 0u;
    ForEachImm32PrimaryFn(pe, 0x186A0u, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
        const uint32_t sz = fn_e - fn_b;
        if (sz < 350u || sz > 600u) return true;
        const uint8_t* p = pe.RvaToPtr(fn_b, sz);
        if (!p) return true;
        if (!ContainsImm64(p, sz, 0x29F16B11C6D1E109ULL)) return true;
        if (!ContainsImm64(p, sz, 0x000000016A09E666ULL)) return true;
        if (!ContainsBytes(p, sz, kImulR8, sizeof(kImulR8))) return true;
        if (!ContainsBytes(p, sz, kCmpR9Rdx4, sizeof(kCmpR9Rdx4))) return true;
        if (econ_fn != 0u && econ_fn != fn_b) { econ_fn = 0u; return false; }
        econ_fn = fn_b;

        // Decode mod IDs (41 81 3C 91) and ModDefDB min/flag offsets (48 8B BE / 8B 96).
        uint32_t ids_found = 0u;
        uint32_t flags_found = 0u;
        size_t pos = 0u;
        while (pos < sz) {
            auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
            if (info.len == 0u) break;
            if (info.len == 8u && p[pos] == 0x41u && p[pos + 1u] == 0x81u &&
                p[pos + 2u] == 0x3Cu && p[pos + 3u] == 0x91u) {
                uint32_t id = 0u;
                std::memcpy(&id, p + pos + 4u, 4u);
                if (ids_found == 0u) out.econ_mod_id_a = id;
                else if (ids_found == 1u) out.econ_mod_id_b = id;
                ++ids_found;
            } else if (!out.off_econ_min_val && info.len == 7u &&
                       p[pos] == 0x48u && p[pos + 1u] == 0x8Bu && p[pos + 2u] == 0xBEu) {
                std::memcpy(&out.off_econ_min_val, p + pos + 3u, 4u);
            } else if (info.len == 6u && p[pos] == 0x8Bu && p[pos + 1u] == 0x96u) {
                uint32_t off = 0u;
                std::memcpy(&off, p + pos + 2u, 4u);
                if (flags_found == 0u) out.off_econ_flag_a = off;
                else if (flags_found == 1u) out.off_econ_flag_b = off;
                ++flags_found;
            }
            pos += info.len;
        }
        return true;
    });
    out.rva_econ_mod_1e5 = econ_fn;

    // pdxmodifier.inl CModifier::ReadMember (0x02D3CD0): unique suffix "\\pdxmodifier.inl"
    const uint32_t str_mod_inl = pe.FindUniqueStringSuffixRdata("\\pdxmodifier.inl", 16u);
    if (str_mod_inl) {
        std::vector<std::vector<sig_engine::RipXrefHit>> hits;
        sig_engine::BatchFindRipXrefs(pe, &str_mod_inl, 1u, hits);
        if (!hits.empty()) {
            uint32_t fn_rva = 0u;
            for (const auto& h : hits[0]) {
                const uint32_t root = ResolveRootFunctionRva(pe, h.insn_rva);
                if (root) {
                    if (fn_rva != 0u && fn_rva != root) { fn_rva = 0u; break; }
                    fn_rva = root;
                }
            }
            if (fn_rva) {
                out.rva_moddef_read_member = fn_rva;
                uint32_t b = 0u, e = 0u;
                if (pe.LookupFunction(fn_rva, b, e)) {
                    const uint32_t sz = e - b;
                    const uint8_t* p  = pe.RvaToPtr(b, sz);
                    if (p) {
                        size_t pos = 0u;
                        uint32_t skips_found = 0u;
                        while (pos < sz && pos < 128u) {
                            auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                            if (info.len == 0u) break;
                            // `cmp r8d, imm8` (41 83 F8 XX) or `cmp r8d, imm32` (41 81 F8 ...)
                            if (info.len == 4u && p[pos] == 0x41u && p[pos + 1u] == 0x83u && p[pos + 2u] == 0xF8u) {
                                uint32_t v = p[pos + 3u];
                                if (skips_found == 0u) out.moddef_skip_tok_a = v;
                                else if (skips_found == 1u) out.moddef_skip_tok_b = v;
                                ++skips_found;
                            } else if (info.len == 7u && p[pos] == 0x41u && p[pos + 1u] == 0x81u && p[pos + 2u] == 0xF8u) {
                                uint32_t v = 0u;
                                std::memcpy(&v, p + pos + 3u, 4u);
                                if (skips_found == 0u) out.moddef_skip_tok_a = v;
                                else if (skips_found == 1u) out.moddef_skip_tok_b = v;
                                ++skips_found;
                            }
                            // `movsxd r9, dword ptr [rip + disp32]` (4C 63 0D ...) -> g_ModDefDB.size + scan_site
                            if (!out.rva_mod_def_db_cnt && info.len == 7u &&
                                p[pos] == 0x4Cu && p[pos + 1u] == 0x63u && p[pos + 2u] == 0x0Du) {
                                const uint32_t cur = b + static_cast<uint32_t>(pos);
                                const uint32_t tgt = DecodeRel32Target(pe, cur, 3u, 7u, false);
                                if (tgt && IsDataVirtualRva(pe, tgt, 4u)) {
                                    out.rva_mod_def_db_cnt = tgt;
                                    // Expect `test r9, r9; jle rel8` (4D 85 C9 7E xx) immediately after
                                    if (pos + 12u <= sz &&
                                        p[pos + 7u] == 0x4Du && p[pos + 8u] == 0x85u &&
                                        p[pos + 9u] == 0xC9u && p[pos + 10u] == 0x7Eu) {
                                        out.rva_moddef_scan_site = cur;
                                        const int8_t rel8 = static_cast<int8_t>(p[pos + 11u]);
                                        out.rva_moddef_miss_tgt = static_cast<uint32_t>(
                                            static_cast<int64_t>(cur + 12u) + rel8);
                                    }
                                }
                            }
                            // `cmp dword ptr [rax], r8d; je rel8` (44 39 00 74 xx) -> found_tgt
                            if (out.rva_moddef_scan_site && !out.rva_moddef_found_tgt &&
                                pos + 5u <= sz &&
                                p[pos] == 0x44u && p[pos + 1u] == 0x39u && p[pos + 2u] == 0x00u &&
                                p[pos + 3u] == 0x74u) {
                                const int8_t rel8 = static_cast<int8_t>(p[pos + 4u]);
                                out.rva_moddef_found_tgt = static_cast<uint32_t>(
                                    static_cast<int64_t>(b + static_cast<uint32_t>(pos) + 5u) + rel8);
                            }
                            // `mov rax, qword ptr [rip + disp32]` (48 8B 05 ...) -> g_ModDefDB.data
                            if (!out.rva_mod_def_db_ptr && info.len == 7u &&
                                p[pos] == 0x48u && p[pos + 1u] == 0x8Bu && p[pos + 2u] == 0x05u) {
                                const uint32_t tgt = DecodeRel32Target(pe, b + static_cast<uint32_t>(pos), 3u, 7u, false);
                                if (tgt && IsDataVirtualRva(pe, tgt, 8u)) {
                                    out.rva_mod_def_db_ptr = tgt;
                                }
                            }
                            pos += info.len;
                        }
                    }
                }
            }
        }
    }

    // 5d. RobinHood192::Find (0x03516C0): sz in [140, 240], FNV-1a constants + `add rax, 0xC0` (48 05 C0 00 00 00)
    static constexpr uint8_t kAddRaxC0[6] = {0x48u, 0x05u, 0xC0u, 0x00u, 0x00u, 0x00u};
    static constexpr uint8_t kShlRax6[4]  = {0x48u, 0xC1u, 0xE0u, 0x06u};
    uint32_t rh192_fn = 0u;
    ForEachImm32PrimaryFn(pe, 0x811C9DC5u, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
        const uint32_t sz = fn_e - fn_b;
        if (sz < 140u || sz > 240u) return true;
        const uint8_t* p = pe.RvaToPtr(fn_b, sz);
        if (!p) return true;
        if (!ContainsImm32(p, sz, 0x811C9DC5u) || !ContainsImm32(p, sz, 0x01000193u)) return true;
        if (!ContainsBytes(p, sz, kAddRaxC0, sizeof(kAddRaxC0))) return true;
        if (!ContainsBytes(p, sz, kShlRax6, sizeof(kShlRax6))) return true;
        if (rh192_fn != 0u && rh192_fn != fn_b) { rh192_fn = 0u; return false; }
        rh192_fn = fn_b;
        return true;
    });
    out.rva_robin_hood_192_find = rh192_fn;
}

// 6. /GR- Trigger Cluster (.rdata VTable Sibling Method)
void ResolveTriggerCluster(const sig_engine::PeView& pe, ResolvedSigs& out) {
    static constexpr char kMtthStr[] = "script_value/weight field: lacking a custom description at %s, this will not display well";
    const uint32_t mtth_tooltip = ResolveUniqueStringFn(pe, kMtthStr, sizeof(kMtthStr) - 1u, true);
    if (!mtth_tooltip) return;

    // Sibling +5 of mtth_tooltip in .rdata vtable is CTrigger::EvaluateProfiled (v[2], 0x03DBBC0)
    uint32_t eval_prof = 0u;
    if (!ResolveVtableSibling(pe, mtth_tooltip, 0u, 5, eval_prof) || !eval_prof) return;
    out.rva_trigger_eval_profiled = eval_prof;

    // Extract g_script_profiler_flag from `cmp byte ptr [rip + disp32], reg` (40 38 2D ...) in EvaluateProfiled
    {
        uint32_t b = 0u, e = 0u;
        if (pe.LookupFunction(eval_prof, b, e)) {
            const uint32_t sz = e - b;
            const uint8_t* p  = pe.RvaToPtr(b, sz);
            if (p) {
                size_t pos = 0u;
                while (pos < sz && pos < 96u) {
                    auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                    if (info.len == 0u) break;
                    if (info.has_rip_rel && info.disp_size == 4u) {
                        const uint32_t tgt = DecodeRel32Target(pe, b + static_cast<uint32_t>(pos), info.disp_off, info.len, false);
                        if (tgt && IsDataVirtualRva(pe, tgt, 1u)) {
                            out.rva_script_profiler_flag = tgt;
                            break;
                        }
                    }
                    pos += info.len;
                }
            }
        }
    }

    // Sibling +1 of mtth_tooltip in same vtable (ref_wrapper = eval_prof) is CAndTrigger::Evaluate (0x03DDA40)
    uint32_t and_eval = 0u;
    if (ResolveVtableSibling(pe, mtth_tooltip, eval_prof, 1, and_eval)) {
        out.rva_and_trigger_eval = and_eval;
    }

    // CTrigger::CheckScope (v[23], 0x03DC300): sibling +21 from EvaluateProfiled (v[2]) in CAndTrigger vtable
    uint32_t chk_scope = 0u;
    if (ResolveVtableSibling(pe, mtth_tooltip, eval_prof, 21, chk_scope)) {
        out.rva_trigger_check_scope = chk_scope;
    }

    // COrTrigger: string "AND_TRIGGER_STARTS" inside fn >= 1000B -> vtable sibling +1
    const auto and_str_rvas = pe.FindAllStringsRdata("AND_TRIGGER_STARTS", 18u, true, false, 8u);
    if (!and_str_rvas.empty()) {
        std::vector<std::vector<sig_engine::RipXrefHit>> hits;
        sig_engine::BatchFindRipXrefs(pe, and_str_rvas.data(), and_str_rvas.size(), hits);
        uint32_t or_tooltip = 0u;
        for (const auto& hl : hits) {
            for (const auto& h : hl) {
                const uint32_t root = ResolveRootFunctionRva(pe, h.insn_rva);
                uint32_t b = 0u, e = 0u;
                if (root && pe.LookupFunction(root, b, e) && (e - b) >= 1000u) {
                    if (or_tooltip != 0u && or_tooltip != b) { or_tooltip = 0u; break; }
                    or_tooltip = b;
                }
            }
        }
        if (or_tooltip) {
            uint32_t or_eval = 0u;
            if (ResolveVtableSibling(pe, or_tooltip, eval_prof, 1, or_eval)) {
                out.rva_or_trigger_eval = or_eval;
            }
        }
    }

    // CNorTrigger: unique string "NOR_TRIGGER_STARTS" -> vtable sibling +1
    static constexpr char kNorStr[] = "NOR_TRIGGER_STARTS";
    const uint32_t nor_tooltip = ResolveUniqueStringFn(pe, kNorStr, sizeof(kNorStr) - 1u, true);
    if (nor_tooltip) {
        uint32_t nor_eval = 0u;
        if (ResolveVtableSibling(pe, nor_tooltip, eval_prof, 1, nor_eval)) {
            out.rva_nor_trigger_eval = nor_eval;
        }
    }
}

// 7. Legacy Scalar zlib 1.2.8 Cluster (100% 0-RVA semantic localization)
void ResolveZlibCluster(const sig_engine::PeView& pe, ResolvedSigs& out) {
    // 7a. inflate: full zlib 1.2.8 inflate (>= 4000B) referencing "incorrect header check"
    const auto hdr_rvas = pe.FindAllStringsRdata("incorrect header check", 22u, true, false, 8u);
    uint32_t inflate_rva = 0u;
    if (!hdr_rvas.empty()) {
        std::vector<std::vector<sig_engine::RipXrefHit>> hits;
        sig_engine::BatchFindRipXrefs(pe, hdr_rvas.data(), hdr_rvas.size(), hits);
        for (const auto& hl : hits) {
            for (const auto& h : hl) {
                const uint32_t root = ResolveRootFunctionRva(pe, h.insn_rva);
                uint32_t b = 0u, e = 0u;
                if (root && pe.LookupFunction(root, b, e) && (e - b) >= 4000u) {
                    if (inflate_rva != 0u && inflate_rva != b) { inflate_rva = 0u; break; }
                    inflate_rva = b;
                }
            }
        }
    }
    if (!inflate_rva) return;
    out.rva_zlib_inflate = inflate_rva;

    // Locate inflateEnd / inflateInit2_ / inflateInit_ / inflateReset / crc32_little right after inflate
    uint32_t inf_b = 0u, inf_e = 0u;
    if (!pe.LookupFunction(inflate_rva, inf_b, inf_e)) return;

    for (const auto& fn : pe.pdata_fns) {
        if (fn.begin_rva < inf_e || fn.begin_rva > inf_e + 0x2000u) continue;
        if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
        const uint32_t sz = fn.end_rva - fn.begin_rva;
        const uint8_t* p  = pe.RvaToPtr(fn.begin_rva, sz);
        if (!p) continue;

        // inflateEnd: frees [rdx+0x38] using [rcx+0x38], sz in [60, 140], right after inflate
        if (!out.rva_zlib_inflate_end && sz >= 60u && sz <= 140u) {
            static constexpr uint8_t kLoadZfree[4] = {0x48u, 0x8Bu, 0x41u, 0x38u};
            static constexpr uint8_t kLoadWin[4]   = {0x48u, 0x8Bu, 0x4Au, 0x38u};
            if (ContainsBytes(p, sz, kLoadZfree, 4u) && ContainsBytes(p, sz, kLoadWin, 4u)) {
                out.rva_zlib_inflate_end = fn.begin_rva;
                continue;
            }
        }
        // inflateInit2_: cmp byte ptr [r8], 0x31 ('1') + cmp r9d, 0x58
        if (!out.rva_zlib_inflate_init2 && sz >= 40u && sz <= 220u) {
            static constexpr uint8_t kCmpR8_31[4]  = {0x41u, 0x80u, 0x38u, 0x31u};
            static constexpr uint8_t kCmpR9d_58[4] = {0x41u, 0x83u, 0xF9u, 0x58u};
            if (ContainsBytes(p, sz, kCmpR8_31, 4u) && ContainsBytes(p, sz, kCmpR9d_58, 4u)) {
                out.rva_zlib_inflate_init2 = fn.begin_rva;
                continue;
            }
        }
        // inflateInit_: cmp byte ptr [rdx], 0x31 ('1') + cmp r8d, 0x58
        if (!out.rva_zlib_inflate_init && sz >= 28u && sz <= 180u) {
            static constexpr uint8_t kCmpRdx_31[3] = {0x80u, 0x3Au, 0x31u};
            static constexpr uint8_t kCmpR8d_58[4] = {0x41u, 0x83u, 0xF8u, 0x58u};
            if (ContainsBytes(p, sz, kCmpRdx_31, 3u) && ContainsBytes(p, sz, kCmpR8d_58, 4u)) {
                out.rva_zlib_inflate_init = fn.begin_rva;
                continue;
            }
        }
        // crc32_little: `not ecx` (F7 D1) + `shr ecx, 8` (C1 E9 08)
        if (!out.rva_zlib_crc32_little && sz >= 40u && sz <= 120u) {
            static constexpr uint8_t kNotEcx[2]  = {0xF7u, 0xD1u};
            static constexpr uint8_t kShrEcx8[3] = {0xC1u, 0xE9u, 0x08u};
            if (ContainsBytes(p, sz, kNotEcx, 2u) && ContainsBytes(p, sz, kShrEcx8, 3u)) {
                out.rva_zlib_crc32_little = fn.begin_rva;
                continue;
            }
        }
    }

    // inflateReset is a leaf function (no .pdata entry needed!) right between inflateInit_ and crc32_little:
    // search for `mov dword ptr [rcx + 0x14], 0x8000` (C7 41 14 00 80 00 00) and walk back to `48 8B C1 48 85 C9`
    if (out.rva_zlib_inflate_init && out.rva_zlib_crc32_little &&
        out.rva_zlib_crc32_little > out.rva_zlib_inflate_init) {
        const uint32_t span = out.rva_zlib_crc32_little - out.rva_zlib_inflate_init;
        const uint8_t* p    = pe.RvaToPtr(out.rva_zlib_inflate_init, span);
        if (p) {
            static constexpr uint8_t kMovWsize[7] = {0xC7u, 0x41u, 0x14u, 0x00u, 0x80u, 0x00u, 0x00u};
            static constexpr uint8_t kProlog[6]   = {0x48u, 0x8Bu, 0xC1u, 0x48u, 0x85u, 0xC9u};
            for (uint32_t i = 0u; i + sizeof(kMovWsize) <= span; ++i) {
                if (std::memcmp(p + i, kMovWsize, sizeof(kMovWsize)) == 0) {
                    // Walk back up to 0x80 bytes to find `mov rax, rcx; test rcx, rcx`
                    const uint32_t lo = (i > 0x80u) ? (i - 0x80u) : 0u;
                    for (uint32_t k = i; k >= lo + 6u; --k) {
                        if (std::memcmp(p + k - 6u, kProlog, 6u) == 0) {
                            out.rva_zlib_inflate_reset = out.rva_zlib_inflate_init + (k - 6u);
                            break;
                        }
                    }
                    break;
                }
            }
        }
    }

    // 7b. deflate cluster: anchor on deflateEnd (unique 64-bit state bitmask 0x2002000088000001 + FINISH_STATE 0x29A),
    // which is version-string independent across zlib 1.2.8 / 1.2.11 / 1.2.13 / 1.3.x!
    uint32_t def_end = 0u;
    ForEachImm32PrimaryFn(pe, 0x29Au, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
        const uint32_t sz = fn_e - fn_b;
        if (sz < 120u || sz > 512u) return true;
        const uint8_t* p = pe.RvaToPtr(fn_b, sz);
        if (!p) return true;
        if (ContainsImm64(p, sz, 0x2002000088000001ULL) && ContainsImm32(p, sz, 0x29Au)) {
            if (def_end != 0u && def_end != fn_b) { def_end = 0u; return false; }
            def_end = fn_b;
        }
        return true;
    });
    if (!def_end) {
        for (const auto& fn : pe.pdata_fns) {
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            if (sz < 120u || sz > 512u) continue;
            const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;
            if (ContainsImm64(p, sz, 0x2002000088000001ULL) && ContainsImm32(p, sz, 0x29Au)) {
                if (def_end != 0u && def_end != fn.begin_rva) { def_end = 0u; break; }
                def_end = fn.begin_rva;
            }
        }
    }
    if (def_end) {
        out.rva_zlib_deflate_end = def_end;
        const uint32_t lo = (def_end > 0x2000u) ? (def_end - 0x2000u) : 0u;
        const uint32_t hi = def_end + 0x1800u;
        for (const auto& fn : pe.pdata_fns) {
            if (fn.begin_rva < lo || fn.begin_rva > hi || fn.begin_rva == def_end) continue;
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            const uint8_t* p  = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;

            // deflate: right before deflateEnd (shrink-wrapped primary .pdata chunk ~97B),
            // checks `cmp edx, 5` (83 FA 05: flush > Z_BLOCK) and `cmp eax, 0x29A` (3D 9A 02 00 00: FINISH_STATE)
            if (!out.rva_zlib_deflate && fn.begin_rva < def_end && sz >= 40u) {
                static constexpr uint8_t kCmpFlush5[3] = {0x83u, 0xFAu, 0x05u};
                static constexpr uint8_t kCmpFinish[5] = {0x3Du, 0x9Au, 0x02u, 0x00u, 0x00u};
                if (ContainsBytes(p, sz, kCmpFlush5, sizeof(kCmpFlush5)) &&
                    ContainsBytes(p, sz, kCmpFinish, sizeof(kCmpFinish))) {
                    out.rva_zlib_deflate = fn.begin_rva;
                    continue;
                }
            }
            // deflateInit2_: right after deflateEnd (shrink-wrapped primary .pdata chunk ~73B), checks version byte '1' (80 38 31)
            if (!out.rva_zlib_deflate_init2 && fn.begin_rva > def_end && sz >= 40u && sz <= 1400u) {
                static constexpr uint8_t kCmpRax31[3] = {0x80u, 0x38u, 0x31u};
                if (ContainsBytes(p, sz, kCmpRax31, 3u)) {
                    bool has_58 = ContainsImm32(p, sz, 0x58u);
                    if (!has_58) {
                        for (uint32_t i = 0u; i + 8u <= sz; ++i) {
                            if (p[i] == 0x83u && p[i + 1u] == 0xBCu && p[i + 2u] == 0x24u && p[i + 7u] == 0x58u) {
                                has_58 = true;
                                break;
                            }
                        }
                    }
                    if (has_58) {
                        out.rva_zlib_deflate_init2 = fn.begin_rva;
                        continue;
                    }
                }
            }
            // deflateReset: right after deflateInit2_ (shrink-wrapped primary .pdata chunk ~64B), sets `strm->data_type = Z_UNKNOWN (2)`
            if (!out.rva_zlib_deflate_reset && fn.begin_rva > def_end && sz >= 40u && sz <= 512u) {
                static constexpr uint8_t kSetUnknown[7] = {0xC7u, 0x41u, 0x48u, 0x02u, 0x00u, 0x00u, 0x00u};
                if (ContainsBytes(p, sz, kSetUnknown, sizeof(kSetUnknown))) {
                    out.rva_zlib_deflate_reset = fn.begin_rva;
                    continue;
                }
            }
        }
    }
}

// 8. Extended Hotspots (PhysFS Neg-Cache, RegisterModDef, TwinEcon1e5,
// Zero-Skip Atomics, CLog::Write O(N) Newline, Startup Asset RW-Spinlock)
void ResolveExtendedHotspots(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;
    const uint8_t* text = pe.text.ptr;
    const uint32_t tv   = pe.text.va;
    const uint32_t ts   = pe.text.SpanSize();

    // PhysFS open_read (0x1D1D6D0) + TLS error offset (0x350)
    {
        static constexpr uint8_t kModeMask[8] = {0xB9u, 0x01u, 0x00u, 0x42u, 0x00u, 0x0Fu, 0xA3u, 0xC1u};
        const uint32_t hit_rva = FastFindUniqueRaw(pe, kModeMask, nullptr, sizeof(kModeMask));
        const uint32_t matched = hit_rva ? ResolveRootFunctionRva(pe, hit_rva) : 0u;
        if (matched) {
            out.rva_physfs_open_read = matched;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(matched, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    // `mov rax, gs:[0x58]` (65 48 8B 04 25 58 00 00 00) followed by `mov edx, <tls_off>` (BA <imm32>)
                    static constexpr uint8_t kGs58Rax[9] = {0x65u, 0x48u, 0x8Bu, 0x04u, 0x25u, 0x58u, 0x00u, 0x00u, 0x00u};
                    for (uint32_t i = 0u; i + sizeof(kGs58Rax) + 5u <= sz; ++i) {
                        if (std::memcmp(p + i, kGs58Rax, sizeof(kGs58Rax)) == 0 && p[i + 9u] == 0xBAu) {
                            uint32_t off = 0u;
                            std::memcpy(&off, p + i + 10u, 4u);
                            if (off > 0u && off < 0x10000u) {
                                out.off_physfs_tls_err = off;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    // __PHYSFS_platformStat (0x1D3FA50): calls IAT!GetFileAttributesExW AND checks IO_REPARSE_TAG_SYMLINK (0xA000000C)
    {
        const uint32_t iat_gfa = pe.ResolveIatSlot("kernel32.dll", "GetFileAttributesExW");
        if (iat_gfa) {
            uint32_t matched = 0u;
            ForEachDataXrefTo(pe, iat_gfa, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
                if (opcode != 0xFFu) return true;
                const uint32_t root = ResolveRootFunctionRva(pe, insn_rva);
                if (!root) return true;
                uint32_t b = 0u, e = 0u;
                if (!pe.LookupFunction(root, b, e) || b != root) return true;
                const uint32_t sz = e - b;
                if (sz < 250u || sz > 1200u) return true;
                const uint8_t* p = pe.RvaToPtr(b, sz);
                if (!p || !ContainsImm32(p, sz, 0xA000000Cu)) return true;
                if (matched != 0u && matched != b) { matched = 0u; return false; }
                matched = b;
                return true;
            });
            out.rva_physfs_platform_stat = matched;
        }
    }

    // RegisterModifierDefinition (0x0403370): imm32 "mod_" (0x5F646F6D) + `add r8, 0xB0` (49 81 C0 B0 00 00 00)
    if (out.rva_mod_def_db_cnt && out.rva_mod_def_db_ptr) {
        static constexpr uint8_t kAddR8B0[7] = {0x49u, 0x81u, 0xC0u, 0xB0u, 0x00u, 0x00u, 0x00u};
        uint32_t matched = 0u;
        ForEachImm32PrimaryFn(pe, 0x5F646F6Du, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
            const uint32_t sz = fn_e - fn_b;
            if (sz < 350u || sz > 900u) return true;
            const uint8_t* p = pe.RvaToPtr(fn_b, sz);
            if (!p) return true;
            if (!ContainsImm32(p, sz, 0x5F646F6Du)) return true;
            if (!ContainsBytes(p, sz, kAddR8B0, sizeof(kAddR8B0))) return true;
            if (matched != 0u && matched != fn_b) { matched = 0u; return false; }
            matched = fn_b;
            return true;
        });
        if (matched) {
            out.rva_register_mod_def = matched;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(matched, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    size_t pos = 0u;
                    while (pos < sz) {
                        auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                        if (info.len == 0u) break;
                        const uint32_t cur = b + static_cast<uint32_t>(pos);
                        // `movsxd rax, dword ptr [rip + disp32]` (48 63 05 ...) -> g_ModDefDB.size
                        if (!out.rva_reg_mod_scan_site && info.len == 7u &&
                            p[pos] == 0x48u && p[pos + 1u] == 0x63u && p[pos + 2u] == 0x05u) {
                            const uint32_t tgt = DecodeRel32Target(pe, cur, 3u, 7u, false);
                            if (tgt == out.rva_mod_def_db_cnt) {
                                out.rva_reg_mod_scan_site = cur;
                                // Expect `test eax, eax` (85 C0) + `jle rel8` (7E xx) immediately after
                                if (pos + 11u <= sz && p[pos + 7u] == 0x85u && p[pos + 8u] == 0xC0u && p[pos + 9u] == 0x7Eu) {
                                    const int8_t rel8 = static_cast<int8_t>(p[pos + 10u]);
                                    out.rva_reg_mod_miss_tgt = static_cast<uint32_t>(static_cast<int64_t>(cur + 11u) + rel8);
                                }
                            }
                        }
                        // `cmp dword ptr [r8 + 0x90], ebx` (41 39 98 90 00 00 00) followed by `je rel32` (0F 84 ...)
                        if (out.rva_reg_mod_scan_site && !out.rva_reg_mod_found_tgt &&
                            pos + 13u <= sz &&
                            p[pos] == 0x41u && p[pos + 1u] == 0x39u && p[pos + 2u] == 0x98u &&
                            p[pos + 3u] == 0x90u && p[pos + 4u] == 0x00u && p[pos + 5u] == 0x00u && p[pos + 6u] == 0x00u &&
                            p[pos + 7u] == 0x0Fu && p[pos + 8u] == 0x84u) {
                            int32_t rel32 = 0;
                            std::memcpy(&rel32, p + pos + 9u, 4u);
                            out.rva_reg_mod_found_tgt = static_cast<uint32_t>(static_cast<int64_t>(cur + 13u) + rel32);
                        }
                        pos += info.len;
                    }
                }
            }
        }
    }

    // Twin 1e5 Economic Modifier (0x072E280): 0x186A0 + 0x29F16B11C6D1E109 + 0x431BDE82D7B634DB + `cmp dword ptr [rdx], imm32` (81 3A ...)
    {
        static constexpr uint8_t kMovsxdRax1C[4] = {0x48u, 0x63u, 0x40u, 0x1Cu};
        uint32_t matched = 0u;
        ForEachImm32PrimaryFn(pe, 0x186A0u, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
            const uint32_t sz = fn_e - fn_b;
            if (sz < 600u || sz > 1400u) return true;
            const uint8_t* p = pe.RvaToPtr(fn_b, sz);
            if (!p) return true;
            if (!ContainsImm32(p, sz, 0x186A0u)) return true;
            if (!ContainsImm64(p, sz, 0x29F16B11C6D1E109ULL)) return true;
            if (!ContainsImm64(p, sz, 0x431BDE82D7B634DBULL)) return true;
            if (!ContainsBytes(p, sz, kMovsxdRax1C, sizeof(kMovsxdRax1C))) return true;
            if (matched != 0u && matched != fn_b) { matched = 0u; return false; }
            matched = fn_b;
            return true;
        });
        if (matched) {
            out.rva_econ_mod_twin = matched;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(matched, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    size_t pos = 0u;
                    while (pos < sz) {
                        auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                        if (info.len == 0u) break;
                        const uint32_t cur = b + static_cast<uint32_t>(pos);
                        if (!out.rva_econ_twin_scan_site && info.len == 4u &&
                            std::memcmp(p + pos, kMovsxdRax1C, 4u) == 0 &&
                            pos + 8u <= sz && p[pos + 4u] == 0x85u && p[pos + 5u] == 0xC0u && p[pos + 6u] == 0x7Eu) {
                            out.rva_econ_twin_scan_site = cur;
                            const int8_t rel8 = static_cast<int8_t>(p[pos + 7u]);
                            out.rva_econ_twin_miss_tgt = static_cast<uint32_t>(static_cast<int64_t>(cur + 8u) + rel8);
                        }
                        if (out.rva_econ_twin_scan_site && !out.rva_econ_twin_found_tgt &&
                            info.len == 6u && p[pos] == 0x81u && p[pos + 1u] == 0x3Au &&
                            pos + 8u <= sz && p[pos + 6u] == 0x74u) {
                            std::memcpy(&out.econ_twin_mod_id, p + pos + 2u, 4u);
                            const int8_t rel8 = static_cast<int8_t>(p[pos + 7u]);
                            out.rva_econ_twin_found_tgt = static_cast<uint32_t>(static_cast<int64_t>(cur + 8u) + rel8);
                            break;
                        }
                        pos += info.len;
                    }
                }
            }
        }
    }

    // Zero-skip atomic reduce sites (mov rcx,[r9+rax*8]; lock xadd [r8],rcx) & (lea r8,[rax+r9*8]; xor eax,eax; xchg [r8],rax)
    {
        static constexpr uint8_t kXadd[9] = {0x49u, 0x8Bu, 0x0Cu, 0xC1u, 0xF0u, 0x49u, 0x0Fu, 0xC1u, 0x08u};
        static constexpr uint8_t kXchg[9] = {0x4Eu, 0x8Du, 0x04u, 0xC8u, 0x33u, 0xC0u, 0x49u, 0x87u, 0x00u};
        uint32_t xadd_cnt = 0u;
        if (ts >= 9u) {
            const uint8_t* cur = text + 4u;
            const uint8_t* const end_p = text + ts - 4u;
            while (cur < end_p) {
                const auto* hit = static_cast<const uint8_t*>(
                    std::memchr(cur, 0xF0, static_cast<size_t>(end_p - cur)));
                if (!hit) break;
                const uint32_t i = static_cast<uint32_t>(hit - text) - 4u;
                if (std::memcmp(text + i, kXadd, 9u) == 0) {
                    if (xadd_cnt == 0u) out.rva_atomic_xadd_site_a = tv + i;
                    else if (xadd_cnt == 1u) out.rva_atomic_xadd_site_b = tv + i;
                    ++xadd_cnt;
                }
                cur = hit + 1u;
            }
        }
        if (xadd_cnt > 2u) {
            out.rva_atomic_xadd_site_a = 0u;
            out.rva_atomic_xadd_site_b = 0u;
        }
        out.rva_atomic_xchg_site = FastFindUniqueRaw(pe, kXchg, nullptr, sizeof(kXchg));
    }

    // CLog::Write O(N^2) '\n' -> "\r\n" replacement loop (0x1CFA690)
    {
        static constexpr char kLogTs[] = "[%02d:%02d:%02d]";
        const uint32_t fn_rva = ResolveUniqueStringFn(pe, kLogTs, sizeof(kLogTs) - 1u, true);
        if (fn_rva) {
            out.rva_clog_write = fn_rva;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(fn_rva, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    // Locate `lea rcx, [rsp+0x40]; call CString::Append; mov rbx, rdi; mov r13d, 1`
                    static constexpr uint8_t kPreLoop[5]  = {0x48u, 0x8Du, 0x4Cu, 0x24u, 0x40u};
                    static constexpr uint8_t kLoopInit[9] = {0x48u, 0x8Bu, 0xDFu, 0x41u, 0xBDu, 0x01u, 0x00u, 0x00u, 0x00u};
                    ForEachInsnFrom(pe, b, sz, [&](uint32_t i, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                        if (i + 20u <= sz && info.len == 5u && std::memcmp(ip, kPreLoop, 5u) == 0) {
                            const auto cinfo = sig_x64::DecodeInsn(ip + 5u, sz - (i + 5u));
                            if (cinfo.len == 5u && cinfo.is_direct_call_rel32 &&
                                std::memcmp(ip + 10u, kLoopInit, 9u) == 0) {
                                const uint32_t app_tgt = ValidDirectBranchTarget(pe, b + i + 5u, cinfo);
                                if (app_tgt) {
                                    out.rva_cstring_append    = app_tgt;
                                    out.rva_clog_nl_loop_site = b + i + 10u;
                                    // Scan forward up to 53 bytes on instruction boundaries for `cmp rcx, r13; jb rel8`
                                    const uint32_t scan_lim = (i + 72u < sz) ? (72u - 19u) : (sz - (i + 19u));
                                    ForEachInsnFrom(pe, b + i + 19u, scan_lim, [&](uint32_t j, const uint8_t* jp, const sig_x64::InsnInfo& jinfo) -> bool {
                                        if (jinfo.len == 3u && j + 5u <= scan_lim &&
                                            jp[0] == 0x49u && jp[1] == 0x3Bu && jp[2] == 0xCDu && jp[3] == 0x72u) {
                                            const int8_t rel8 = static_cast<int8_t>(jp[4]);
                                            const uint32_t done_rva = static_cast<uint32_t>(static_cast<int64_t>(b + i + 19u + j + 5u) + rel8);
                                            if (pe.IsTextRva(done_rva)) {
                                                out.rva_clog_nl_done_tgt = done_rva;
                                            }
                                            return false;
                                        }
                                        return true;
                                    });
                                }
                                return false;
                            }
                        }
                        return true;
                    });
                }
            }
        }
    }

    // Startup shader/asset cache global RW-spinlock (0x1E9AD20)
    {
        static constexpr uint8_t kBtsSpin[17] = {
            0xF0u, 0x41u, 0x0Fu, 0xBAu, 0x28u, 0x00u, 0x73u, 0x0Bu, 0xF3u, 0x90u,
            0xF0u, 0x41u, 0x0Fu, 0xBAu, 0x28u, 0x00u, 0x72u
        };
        const uint32_t hit_rva = FastFindUniqueRaw(pe, kBtsSpin, nullptr, sizeof(kBtsSpin));
        const uint32_t matched = hit_rva ? ResolveRootFunctionRva(pe, hit_rva) : 0u;
        if (matched) {
            out.rva_asset_cache_lookup = matched;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(matched, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    // Reader spin (14B): `8B 05 <disp32> A8 01 74 04 F3 90 EB F2`
                    static constexpr uint8_t kRdTail[8] = {0xA8u, 0x01u, 0x74u, 0x04u, 0xF3u, 0x90u, 0xEBu, 0xF2u};
                    // Writer spin (15B): `8B 05 <disp32> 83 F8 01 76 04 F3 90 EB F1`
                    static constexpr uint8_t kWrTail[9] = {0x83u, 0xF8u, 0x01u, 0x76u, 0x04u, 0xF3u, 0x90u, 0xEBu, 0xF1u};
                    for (uint32_t i = 0u; i + 15u <= sz; ++i) {
                        if (p[i] == 0x8Bu && p[i + 1u] == 0x05u) {
                            const uint32_t lock_var = DecodeRel32Target(pe, b + i, 2u, 6u, false);
                            if (lock_var && IsDataVirtualRva(pe, lock_var, 4u)) {
                                if (!out.rva_asset_rd_spin_site && std::memcmp(p + i + 6u, kRdTail, sizeof(kRdTail)) == 0) {
                                    out.rva_asset_rd_spin_site = b + i;
                                    out.rva_asset_rwlock_var   = lock_var;
                                } else if (!out.rva_asset_wr_spin_site && std::memcmp(p + i + 6u, kWrTail, sizeof(kWrTail)) == 0) {
                                    out.rva_asset_wr_spin_site = b + i;
                                    if (!out.rva_asset_rwlock_var) out.rva_asset_rwlock_var = lock_var;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // CMeanTimeToHappen::EvaluateModifierNode (0x03D6CF0) + callees (0x03E4E90, 0x03D5440)
    {
        static constexpr uint8_t kCmp4E4[7] = {0x80u, 0xB9u, 0xE4u, 0x04u, 0x00u, 0x00u, 0x02u};
        static constexpr uint8_t kAddRcx38[4] = {0x48u, 0x83u, 0xC1u, 0x38u};
        uint32_t matched = 0u;
        for (const auto& fn : pe.pdata_fns) {
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            if (sz < 80u || sz > 240u) continue;
            const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;
            if (!ContainsBytes(p, sz, kCmp4E4, sizeof(kCmp4E4))) continue;
            if (!ContainsBytes(p, sz, kAddRcx38, sizeof(kAddRcx38))) continue;
            if (matched != 0u && matched != fn.begin_rva) { matched = 0u; break; }
            matched = fn.begin_rva;
        }
        if (matched) {
            out.rva_mtth_eval = matched;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(matched, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    size_t pos = 0u;
                    uint32_t call_idx = 0u;
                    while (pos < sz) {
                        auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                        if (info.len == 0u) break;
                        if (info.is_direct_call_rel32) {
                            const uint32_t dst = static_cast<uint32_t>(
                                static_cast<int64_t>(b + static_cast<uint32_t>(pos)) + info.len + info.rel32);
                            if (pe.IsTextRva(dst)) {
                                if (call_idx == 0u) out.rva_mtth_eval_sv = dst;
                                else if (call_idx == 1u) out.rva_mtth_apply_op = dst;
                                ++call_idx;
                            }
                        }
                        pos += info.len;
                    }
                }
            }
        }
    }

    // J-ZMC CModifier mutators: AddSingle (0x02C8F30), AddScaled (0x02C9170), KeysPushBack (0x02D3BA0)
    {
        static constexpr uint8_t kOr20M[11] = {
            0x81u, 0x8Cu, 0x01u, 0xA8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u
        };
        static constexpr uint8_t kTestCatAC[3] = {0xACu, 0x00u, 0x00u};
        for (const auto& fn : pe.pdata_fns) {
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            if (sz < 150u || sz > 700u) continue;
            const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;
            if (!ContainsBytes(p, sz, kOr20M, sizeof(kOr20M))) continue;
            if (!ContainsBytes(p, sz, kTestCatAC, sizeof(kTestCatAC))) continue;
            if (ContainsImm64(p, sz, 0x29F16B11C6D1E109ULL)) {
                out.rva_cmod_add_scaled = fn.begin_rva;
            } else if (sz <= 300u) {
                out.rva_cmod_add_single = fn.begin_rva;
            }
        }
        // Extract CModifier::m_Keys.PushBack (0x02D3BA0) directly from AddSingle (`lea rcx, [rbx+8]; lea rdx, [rsp+0x30]; call`)
        if (out.rva_cmod_add_single) {
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(out.rva_cmod_add_single, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    size_t pos = 0u;
                    while (pos < sz) {
                        auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                        if (info.len == 0u) break;
                        if (info.is_direct_call_rel32) {
                            const uint32_t dst = static_cast<uint32_t>(
                                static_cast<int64_t>(b + static_cast<uint32_t>(pos)) + info.len + info.rel32);
                            if (pe.IsTextRva(dst)) {
                                out.rva_cmod_keys_push = dst; // first direct call in AddSingle is m_Keys.PushBack!
                                break;
                            }
                        }
                        pos += info.len;
                    }
                }
            }
        }
    }

    // CHasFlagBaseTrigger::Evaluate (0x1B08450): "has_star_flag trigger at %d has Invalid Scope" -> vtable sibling +4 from eval_prof
    {
        static constexpr char kStarFlagErr[] = "has_star_flag trigger at %d has Invalid Scope";
        const uint32_t get_flags_fn = ResolveUniqueStringFn(pe, kStarFlagErr, sizeof(kStarFlagErr) - 1u, true);
        if (get_flags_fn && out.rva_trigger_eval_profiled) {
            uint32_t flag_eval = 0u;
            if (ResolveVtableSibling(pe, get_flags_fn, out.rva_trigger_eval_profiled, 1, flag_eval) && flag_eval) {
                out.rva_has_flag_base_eval = flag_eval;
                // Scan shrink-wrapped CHasFlagBaseTrigger::Evaluate for scan site (48 63 48 1C 85 C9 7E) & epilogue.
                const uint8_t* p = pe.RvaToPtr(flag_eval, 0x100u);
                if (p) {
                    static constexpr uint8_t kScanPat[7] = {0x48u, 0x63u, 0x48u, 0x1Cu, 0x85u, 0xC9u, 0x7Eu};
                    static constexpr uint8_t kEpiPat[6]  = {0x48u, 0x83u, 0xC4u, 0x30u, 0x5Bu, 0xC3u};
                    for (uint32_t i = 0u; i + 7u <= 0xE0u; ++i) {
                        if (!out.rva_has_flag_scan_site && std::memcmp(p + i, kScanPat, sizeof(kScanPat)) == 0) {
                            out.rva_has_flag_scan_site = flag_eval + i;
                        }
                        if (out.rva_has_flag_scan_site && !out.rva_has_flag_done_tgt &&
                            std::memcmp(p + i, kEpiPat, sizeof(kEpiPat)) == 0) {
                            out.rva_has_flag_done_tgt = flag_eval + i;
                            break;
                        }
                    }
                }
            }
        }
    }

    // reader.cpp Scripted-Variable Lookup (0x1D6BE50): callee of "unknown variable [%s]. %s"
    // with 0x158 stride (`add rax, 0x158` + `imul rbx, rax, 0x158`)
    {
        static constexpr char kUnkVarStr[] = "unknown variable [%s]. %s";
        static constexpr uint8_t kAddRax158[6]  = {0x48u, 0x05u, 0x58u, 0x01u, 0x00u, 0x00u};
        static constexpr uint8_t kImulRbx158[7] = {0x48u, 0x69u, 0xD8u, 0x58u, 0x01u, 0x00u, 0x00u};
        const uint32_t caller_fn = ResolveUniqueStringFn(pe, kUnkVarStr, sizeof(kUnkVarStr) - 1u, true);
        uint32_t var_fn = 0u;
        if (caller_fn) {
            uint32_t cb = 0u, ce = 0u;
            if (pe.LookupFunction(caller_fn, cb, ce)) {
                const uint32_t csz = ce - cb;
                const uint8_t* cp  = pe.RvaToPtr(cb, csz);
                if (cp) {
                    size_t pos = 0u;
                    while (pos < csz) {
                        auto info = sig_x64::DecodeInsn(cp + pos, csz - pos);
                        if (info.len == 0u) break;
                        if (info.is_direct_call_rel32) {
                            const uint32_t dst = static_cast<uint32_t>(
                                static_cast<int64_t>(cb + static_cast<uint32_t>(pos)) + info.len + info.rel32);
                            uint32_t db = 0u, de = 0u;
                            if (pe.IsTextRva(dst) && pe.LookupFunction(dst, db, de) && db == dst) {
                                const uint32_t dsz = de - db;
                                if (dsz >= 120u && dsz <= 260u) {
                                    const uint8_t* dp = pe.RvaToPtr(db, dsz);
                                    if (dp && ContainsBytes(dp, dsz, kAddRax158, sizeof(kAddRax158)) &&
                                        ContainsBytes(dp, dsz, kImulRbx158, sizeof(kImulRbx158))) {
                                        if (var_fn != 0u && var_fn != db) { var_fn = 0u; break; }
                                        var_fn = db;
                                    }
                                }
                            }
                        }
                        pos += info.len;
                    }
                }
            }
        }
        if (var_fn) {
            out.rva_reader_var_lookup = var_fn;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(var_fn, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    // `test eax, eax; jle miss_tgt; mov r8, [rdx+8]; mov r10, rax` (85 C0 7E xx 4C 8B 42 08 4C 8B D0)
                    static constexpr uint8_t kScanInit[7] = {0x4Cu, 0x8Bu, 0x42u, 0x08u, 0x4Cu, 0x8Bu, 0xD0u};
                    for (uint32_t i = 0u; i + 11u <= sz; ++i) {
                        if (!out.rva_reader_var_scan_site &&
                            p[i] == 0x85u && p[i + 1u] == 0xC0u && p[i + 2u] == 0x7Eu &&
                            std::memcmp(p + i + 4u, kScanInit, sizeof(kScanInit)) == 0) {
                            const int8_t rel8 = static_cast<int8_t>(p[i + 3u]);
                            out.rva_reader_var_miss_tgt  = static_cast<uint32_t>(static_cast<int64_t>(b + i + 4u) + rel8);
                            out.rva_reader_var_scan_site = b + i + 4u;
                        }
                        // `cmp dword ptr [rax], ecx; je found_tgt` (39 08 74 xx)
                        if (out.rva_reader_var_scan_site && !out.rva_reader_var_found_tgt &&
                            p[i] == 0x39u && p[i + 1u] == 0x08u && p[i + 2u] == 0x74u) {
                            const int8_t rel8 = static_cast<int8_t>(p[i + 3u]);
                            out.rva_reader_var_found_tgt = static_cast<uint32_t>(static_cast<int64_t>(b + i + 4u) + rel8);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Deferred-Ref Reverse-Scan Cleanup (0x1D74400) & Sole Inserter (0x1D749F0)
    {
        static constexpr uint8_t kImulR15A8[7] = {0x4Cu, 0x69u, 0xF8u, 0xA8u, 0x00u, 0x00u, 0x00u};
        static constexpr uint8_t kCmpKey60[5]  = {0x4Au, 0x39u, 0x54u, 0x38u, 0x60u};
        static constexpr uint8_t kSubRbpA8[7]  = {0x48u, 0x81u, 0xEDu, 0xA8u, 0x00u, 0x00u, 0x00u};
        uint32_t rem_fn = 0u;
        for (const auto& fn : pe.pdata_fns) {
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            if (sz < 600u || sz > 1400u) continue;
            const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;
            if (!ContainsBytes(p, sz, kImulR15A8, sizeof(kImulR15A8))) continue;
            if (!ContainsBytes(p, sz, kCmpKey60,  sizeof(kCmpKey60)))  continue;
            if (!ContainsBytes(p, sz, kSubRbpA8,  sizeof(kSubRbpA8)))  continue;
            if (rem_fn != 0u && rem_fn != fn.begin_rva) { rem_fn = 0u; break; }
            rem_fn = fn.begin_rva;
        }
        if (rem_fn) {
            out.rva_deferred_ref_remove = rem_fn;
            // Extract Entry0xA8 copy/move ctor (`mov rdx, rdi; call rel32`: 48 8B D7 E8 ..) inside rem_fn
            uint32_t ctor_fn = 0u;
            uint32_t rb = 0u, re = 0u;
            if (pe.LookupFunction(rem_fn, rb, re)) {
                const uint32_t rsz = re - rb;
                ForEachInsnFrom(pe, rb, rsz, [&](uint32_t i, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (info.len == 3u && i + 8u <= rsz &&
                        ip[0] == 0x48u && ip[1] == 0x8Bu && ip[2] == 0xD7u) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 3u, rsz - (i + 3u));
                        if (cinfo.is_direct_call_rel32) {
                            const uint32_t dst = ValidDirectBranchTarget(pe, rb + i + 3u, cinfo);
                            if (dst) {
                                ctor_fn = dst;
                                return false;
                            }
                        }
                    }
                    return true;
                });
            }
            // Locate the sole sibling function calling ctor_fn -> InsertAt (0x1D749F0)
            if (ctor_fn) {
                uint32_t ins_fn = 0u;
                ForEachCallTo(pe, ctor_fn, [&](uint32_t call_rva) -> bool {
                    const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
                    if (root && root != rem_fn) {
                        if (ins_fn != 0u && ins_fn != root) { ins_fn = 0u; return false; }
                        ins_fn = root;
                    }
                    return true;
                });
                out.rva_deferred_ref_insert = ins_fn;
            }
        }
    }

    // CMeanTimeToHappen::Evaluate (0x003D7FC0): loops [rcx+0x20] count [rcx+0x2C] calling node->v[4] (`call [rax+0x20]`)
    {
        static constexpr uint8_t kLoadBase10[4] = {0x48u, 0x8Bu, 0x41u, 0x10u};
        static constexpr uint8_t kLoadArr20[4]  = {0x48u, 0x8Bu, 0x59u, 0x20u};
        static constexpr uint8_t kLoadCnt2C[4]  = {0x48u, 0x63u, 0x41u, 0x2Cu};
        static constexpr uint8_t kCallV4[3]     = {0xFFu, 0x50u, 0x20u};
        uint32_t found = 0u;
        for (const auto& fn : pe.pdata_fns) {
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            if (sz < 80u || sz > 160u) continue;
            const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;
            if (!ContainsBytes(p, sz, kLoadBase10, sizeof(kLoadBase10))) continue;
            if (!ContainsBytes(p, sz, kLoadArr20, sizeof(kLoadArr20))) continue;
            if (!ContainsBytes(p, sz, kLoadCnt2C, sizeof(kLoadCnt2C))) continue;
            if (!ContainsBytes(p, sz, kCallV4, sizeof(kCallV4))) continue;
            if (found != 0u && found != fn.begin_rva) { found = 0u; break; }
            found = fn.begin_rva;
        }
        out.rva_mtth_eval_list = found;
    }

    // FindModifierIdByToken (0x00402F30): leaf fn scanning g_ModDefDB (0xB0 stride) returning [rax+0x94] or 0x7FFFFFFF
    if (out.rva_mod_def_db_ptr && out.rva_mod_def_db_cnt) {
        static constexpr uint8_t kImulB0[7]    = {0x4Cu, 0x69u, 0xC2u, 0xB0u, 0x00u, 0x00u, 0x00u};
        static constexpr uint8_t kRet94[6]     = {0x8Bu, 0x80u, 0x94u, 0x00u, 0x00u, 0x00u};
        static constexpr uint8_t kRet7FFFFF[5] = {0xB8u, 0xFFu, 0xFFu, 0xFFu, 0x7Fu};
        uint32_t matched = 0u;
        ForEachDataXrefTo(pe, out.rva_mod_def_db_ptr, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
            if (opcode != 0x8Bu) return true;
            const uint32_t i = insn_rva - tv;
            if (i + 64u > ts) return true;
            if (text[i] == 0x48u && text[i + 1u] == 0x8Bu && text[i + 2u] == 0x05u &&
                text[i + 7u] == 0x48u && text[i + 8u] == 0x63u && text[i + 9u] == 0x15u) {
                const uint32_t tgt_cnt = DecodeRel32Target(pe, insn_rva + 7u, 3u, 7u, false);
                if (tgt_cnt == out.rva_mod_def_db_cnt &&
                    ContainsBytes(text + i, 64u, kImulB0, sizeof(kImulB0)) &&
                    ContainsBytes(text + i, 64u, kRet7FFFFF, sizeof(kRet7FFFFF)) &&
                    ContainsBytes(text + i, 64u, kRet94, sizeof(kRet94))) {
                    if (matched != 0u) { matched = 0u; return false; }
                    matched = insn_rva;
                }
            }
            return true;
        });
        out.rva_find_mod_id_by_tok = matched;
    }

    // Startup 100% StaticModifierDatabase O(N) Name Lookups:
    // ModContainsName (0x004070C0), FindByNameRef A/B (0x004E7750, 0x01BAC640), FindByName (0x00407DE0)
    {
        static constexpr char kModUnlocStr[] = "%s modifier is used but not localized!";
        static constexpr uint8_t kLeaSub58[4] = {0x49u, 0x8Du, 0x49u, 0xA8u};
        static constexpr uint8_t kLeaSub48[4] = {0x49u, 0x8Du, 0x41u, 0xB8u};
        const uint32_t caller_fn = ResolveUniqueStringFn(pe, kModUnlocStr, sizeof(kModUnlocStr) - 1u, true);
        if (caller_fn) {
            uint32_t cb = 0u, ce = 0u;
            if (pe.LookupFunction(caller_fn, cb, ce)) {
                const uint32_t csz = ce - cb;
                const uint8_t* cp  = pe.RvaToPtr(cb, csz);
                if (cp) {
                    uint32_t first_call_pos = 0u;
                    size_t pos = 0u;
                    while (pos < csz) {
                        auto info = sig_x64::DecodeInsn(cp + pos, csz - pos);
                        if (info.len == 0u) break;
                        if (info.is_direct_call_rel32) {
                            const uint32_t dst = static_cast<uint32_t>(
                                static_cast<int64_t>(cb + static_cast<uint32_t>(pos)) + info.len + info.rel32);
                            uint32_t db = 0u, de = 0u;
                            if (pe.IsTextRva(dst) && pe.LookupFunction(dst, db, de) && db == dst) {
                                const uint32_t dsz = de - db;
                                if (dsz >= 120u && dsz <= 240u) {
                                    const uint8_t* dp = pe.RvaToPtr(db, dsz);
                                    if (dp && ContainsBytes(dp, dsz, kLeaSub58, sizeof(kLeaSub58)) &&
                                        ContainsBytes(dp, dsz, kLeaSub48, sizeof(kLeaSub48))) {
                                        out.rva_mod_contains_name = db;
                                        if (first_call_pos == 0u) first_call_pos = static_cast<uint32_t>(pos);
                                    }
                                }
                            }
                        }
                        pos += info.len;
                    }
                    // Extract g_StaticModDB (0x0334A8F0) from the closest RIP-rel load preceding first ModContainsName call
                    if (first_call_pos > 16u) {
                        const uint32_t start = (first_call_pos > 96u) ? (first_call_pos - 96u) : 0u;
                        for (uint32_t i = first_call_pos - 7u; i >= start; --i) {
                            if ((cp[i] & 0xF0u) == 0x40u && cp[i + 1u] == 0x8Bu && (cp[i + 2u] & 0xC7u) == 0x05u) {
                                const uint32_t tgt = DecodeRel32Target(pe, cb + i, 3u, 7u, false);
                                if (tgt && IsDataVirtualRva(pe, tgt, 8u)) {
                                    out.rva_static_mod_db_ptr = tgt;
                                    break;
                                }
                            }
                            if (i == 0u) break;
                        }
                    }
                }
            }
        }

        if (out.rva_static_mod_db_ptr) {
            static constexpr uint8_t kCmp71[4]   = {0x80u, 0x7Fu, 0x71u, 0x00u};
            static constexpr uint8_t kJmpV1[3]   = {0xFFu, 0x60u, 0x08u};
            static constexpr uint8_t kMovEbp64[3] = {0x8Bu, 0x69u, 0x64u};

            // Pass 1: FindByNameRef A & B (load g_StaticModDB, cmp [rdi+0x71],0, tail jmp [rax+8])
            {
                std::vector<uint32_t> cand_fns;
                ForEachDataXrefTo(pe, out.rva_static_mod_db_ptr, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
                    if (opcode != 0x8Bu) return true;
                    const uint32_t root = ResolveRootFunctionRva(pe, insn_rva);
                    if (root) cand_fns.push_back(root);
                    return true;
                });
                std::sort(cand_fns.begin(), cand_fns.end());
                cand_fns.erase(std::unique(cand_fns.begin(), cand_fns.end()), cand_fns.end());
                for (uint32_t fn_rva : cand_fns) {
                    uint32_t b = 0u, e = 0u;
                    if (!pe.LookupFunction(fn_rva, b, e) || b != fn_rva) continue;
                    const uint32_t sz = e - b;
                    if (sz < 140u || sz > 230u) continue;
                    const uint8_t* p = pe.RvaToPtr(b, sz);
                    if (!p) continue;
                    if (!ContainsBytes(p, sz, kCmp71, sizeof(kCmp71))) continue;
                    if (!ContainsBytes(p, sz, kJmpV1, sizeof(kJmpV1))) continue;
                    bool loads_db = false;
                    uint32_t inv_ptr = 0u;
                    for (uint32_t i = 0u; i + 7u <= sz; ++i) {
                        if (p[i] == 0x48u && p[i + 1u] == 0x8Bu && p[i + 2u] == 0x05u) {
                            if (DecodeRel32Target(pe, b + i, 3u, 7u, false) == out.rva_static_mod_db_ptr) {
                                loads_db = true;
                            }
                        } else if (p[i] == 0x48u && p[i + 1u] == 0x8Bu && p[i + 2u] == 0x3Du) {
                            const uint32_t tgt = DecodeRel32Target(pe, b + i, 3u, 7u, false);
                            if (tgt && IsDataVirtualRva(pe, tgt, 8u)) inv_ptr = tgt;
                        }
                    }
                    if (loads_db && inv_ptr) {
                        if (!out.rva_static_mod_invalid_ptr) out.rva_static_mod_invalid_ptr = inv_ptr;
                        static constexpr uint8_t kStoreOff0[3]  = {0x48u, 0x89u, 0x38u};
                        static constexpr uint8_t kStoreOff78[4] = {0x48u, 0x89u, 0x78u, 0x78u};
                        if (!out.rva_static_mod_find_ref_a && ContainsBytes(p, sz, kStoreOff0, sizeof(kStoreOff0))) {
                            out.rva_static_mod_find_ref_a = b;
                        } else if (!out.rva_static_mod_find_ref_b && ContainsBytes(p, sz, kStoreOff78, sizeof(kStoreOff78))) {
                            out.rva_static_mod_find_ref_b = b;
                        }
                    }
                }
            }

            // Pass 2: FindByName (0x00407DE0): mov ebp,[rcx+0x64] + cmp [rdi+0x71],0 + load g_InvalidStaticMod
            if (out.rva_static_mod_invalid_ptr) {
                std::vector<uint32_t> cand_fns;
                ForEachDataXrefTo(pe, out.rva_static_mod_invalid_ptr, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
                    if (opcode != 0x8Bu) return true;
                    const uint32_t root = ResolveRootFunctionRva(pe, insn_rva);
                    if (root) cand_fns.push_back(root);
                    return true;
                });
                std::sort(cand_fns.begin(), cand_fns.end());
                cand_fns.erase(std::unique(cand_fns.begin(), cand_fns.end()), cand_fns.end());
                uint32_t found = 0u;
                for (uint32_t fn_rva : cand_fns) {
                    uint32_t b = 0u, e = 0u;
                    if (!pe.LookupFunction(fn_rva, b, e) || b != fn_rva) continue;
                    const uint32_t sz = e - b;
                    if (sz < 130u || sz > 220u) continue;
                    const uint8_t* p = pe.RvaToPtr(b, sz);
                    if (!p) continue;
                    if (!ContainsBytes(p, sz, kMovEbp64, sizeof(kMovEbp64))) continue;
                    if (!ContainsBytes(p, sz, kCmp71, sizeof(kCmp71))) continue;
                    bool loads_inv = false;
                    for (uint32_t i = 0u; i + 7u <= sz; ++i) {
                        if (p[i] == 0x48u && p[i + 1u] == 0x8Bu && p[i + 2u] == 0x05u) {
                            if (DecodeRel32Target(pe, b + i, 3u, 7u, false) == out.rva_static_mod_invalid_ptr) {
                                loads_inv = true;
                                break;
                            }
                        }
                    }
                    if (loads_inv) {
                        if (found != 0u && found != b) { found = 0u; break; }
                        found = b;
                    }
                }
                out.rva_static_mod_find_by_name = found;
            }
        }
    }

    // GlobalRegistry::Remove (0x0043C010): sibling callee of callers of rva_deferred_ref_remove with FNV64 prime
    if (out.rva_deferred_ref_remove) {
        uint32_t matched = 0u;
        ForEachCallTo(pe, out.rva_deferred_ref_remove, [&](uint32_t call_rva) -> bool {
            const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
            uint32_t cb = 0u, ce = 0u;
            if (caller && pe.LookupFunction(caller, cb, ce)) {
                const uint32_t csz = ce - cb;
                const uint8_t* cp  = pe.RvaToPtr(cb, csz);
                if (cp) {
                    size_t pos = 0u;
                    while (pos < csz) {
                        auto info = sig_x64::DecodeInsn(cp + pos, csz - pos);
                        if (info.len == 0u) break;
                        if (info.is_direct_call_rel32) {
                            const uint32_t cal = static_cast<uint32_t>(
                                static_cast<int64_t>(cb + static_cast<uint32_t>(pos)) + info.len + info.rel32);
                            uint32_t kb = 0u, ke = 0u;
                            if (pe.IsTextRva(cal) && pe.LookupFunction(cal, kb, ke) && kb == cal) {
                                const uint32_t ksz = ke - kb;
                                if (ksz >= 250u && ksz <= 500u) {
                                    const uint8_t* kp = pe.RvaToPtr(kb, ksz);
                                    if (kp && ContainsImm64(kp, ksz, 0x00000100000001B3ULL)) {
                                        if (matched != 0u && matched != kb) { matched = 0u; return false; }
                                        matched = kb;
                                    }
                                }
                            }
                        }
                        pos += info.len;
                    }
                }
            }
            return true;
        });
        if (matched) {
            out.rva_ptr_array_remove = matched;
            uint32_t b = 0u, e = 0u;
            if (pe.LookupFunction(matched, b, e)) {
                const uint32_t sz = e - b;
                const uint8_t* p  = pe.RvaToPtr(b, sz);
                if (p) {
                    // Locate `test edx, edx; jle done; mov rax, [rcx+8]` (85 D2 7E xx 48 8B 41 08)
                    for (uint32_t j = 0u; j + 8u <= sz && j < 48u; ++j) {
                        if (p[j] == 0x85u && p[j + 1u] == 0xD2u && p[j + 2u] == 0x7Eu &&
                            p[j + 4u] == 0x48u && p[j + 5u] == 0x8Bu && p[j + 6u] == 0x41u && p[j + 7u] == 0x08u) {
                            const int8_t rel8 = static_cast<int8_t>(p[j + 3u]);
                            out.rva_ptr_array_remove_site = b + j;
                            out.rva_ptr_array_remove_done = static_cast<uint32_t>(static_cast<int64_t>(b + j + 4u) + rel8);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Loading-screen SDL_PollEvent drainer (0x01D64830) + SDL_PollEvent dynapi thunk (0x01F5BF70)
    {
        uint32_t matched_fn = 0u;
        uint32_t matched_poll = 0u;
        for (const auto& fn : pe.pdata_fns) {
            if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
            const uint32_t sz = fn.end_rva - fn.begin_rva;
            if (sz < 20u || sz > 28u) continue;
            const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
            if (!p) continue;
            // `sub rsp, 0x68; lea rcx, [rsp+0x20]; call rel32; test eax, eax; jne -12`
            if (p[0] == 0x48u && p[1] == 0x83u && p[2] == 0xECu && p[3] == 0x68u &&
                p[4] == 0x48u && p[5] == 0x8Du && p[6] == 0x4Cu && p[7] == 0x24u && p[8] == 0x20u &&
                p[9] == 0xE8u && p[14] == 0x85u && p[15] == 0xC0u && p[16] == 0x75u && p[17] == 0xF2u) {
                const uint32_t poll_tgt = DecodeRel32Target(pe, fn.begin_rva + 9u, 1u, 5u, true);
                const uint8_t* tp = poll_tgt ? pe.RvaToPtr(poll_tgt, 7u) : nullptr;
                const bool is_jmp_ind = tp && ((tp[0] == 0xFFu && tp[1] == 0x25u) ||
                                               (tp[0] == 0x48u && tp[1] == 0xFFu && tp[2] == 0x25u));
                if (is_jmp_ind) {
                    if (matched_fn != 0u) { matched_fn = 0u; matched_poll = 0u; break; }
                    matched_fn   = fn.begin_rva;
                    matched_poll = poll_tgt;
                }
            }
        }
        out.rva_loading_pump_events = matched_fn;
        out.rva_sdl_poll_event      = matched_poll;
    }

    // All-pairs Hyperlane A* Pathfinder (0x00B4BDD0) + g_GalacticObjectDB + g_InvalidGalacticObject
    {
        static constexpr char kWrapStr[] = "Wrapping array growing, GetSize(): %d GetCapacity(): %d";
        static constexpr uint8_t kNeg1e5[4]    = {0x60u, 0x79u, 0xFEu, 0xFFu};
        static constexpr uint8_t kOff65C[4]    = {0x5Cu, 0x06u, 0x00u, 0x00u};
        static constexpr uint8_t kOff650[4]    = {0x50u, 0x06u, 0x00u, 0x00u};
        static constexpr uint8_t kOff38C[4]    = {0x8Cu, 0x03u, 0x00u, 0x00u};
        static constexpr uint8_t kSubAxBx[3]   = {0x66u, 0x2Bu, 0xC3u};

        const uint32_t str_rva = pe.FindUniqueStringRdata(kWrapStr, sizeof(kWrapStr));
        if (str_rva) {
            std::vector<uint32_t> uniq_fns;
            ForEachDataXrefTo(pe, str_rva, [&](uint32_t insn_rva, uint8_t opcode) -> bool {
                if (opcode != 0x8Du) return true;
                const uint32_t root = ResolveRootFunctionRva(pe, insn_rva);
                if (root) uniq_fns.push_back(root);
                return true;
            });
            std::sort(uniq_fns.begin(), uniq_fns.end());
            uniq_fns.erase(std::unique(uniq_fns.begin(), uniq_fns.end()), uniq_fns.end());

            uint32_t matched = 0u;
            for (uint32_t fn_rva : uniq_fns) {
                uint32_t b = 0u, e = 0u;
                if (!pe.LookupFunction(fn_rva, b, e)) continue;
                const uint32_t sz = e - b;
                if (sz < 1600u || sz > 3500u) continue;
                const uint8_t* p = pe.RvaToPtr(b, sz);
                if (!p) continue;
                if (!ContainsBytes(p, sz, kNeg1e5, sizeof(kNeg1e5))) continue;
                if (!ContainsBytes(p, sz, kOff65C, sizeof(kOff65C))) continue;
                if (!ContainsBytes(p, sz, kOff650, sizeof(kOff650))) continue;

                // Confirm unique pairwise matrix-cache callee (0x00B4CB40: sz in [600,1500], 0x38C, `sub ax, bx`)
                bool has_pairwise = false;
                size_t pos = 0u;
                while (pos < sz) {
                    auto info = sig_x64::DecodeInsn(p + pos, sz - pos);
                    if (info.len == 0u) break;
                    if (info.is_direct_call_rel32) {
                        const uint32_t dst = static_cast<uint32_t>(
                            static_cast<int64_t>(b + static_cast<uint32_t>(pos)) + info.len + info.rel32);
                        uint32_t cb = 0u, ce = 0u;
                        if (pe.IsTextRva(dst) && pe.LookupFunction(dst, cb, ce) && cb == dst) {
                            const uint32_t csz = ce - cb;
                            if (csz >= 600u && csz <= 1500u) {
                                const uint8_t* cp = pe.RvaToPtr(cb, csz);
                                if (cp && ContainsBytes(cp, csz, kOff38C, sizeof(kOff38C)) &&
                                    ContainsBytes(cp, csz, kSubAxBx, sizeof(kSubAxBx))) {
                                    has_pairwise = true;
                                    break;
                                }
                            }
                        }
                    }
                    pos += info.len;
                }
                if (has_pairwise) {
                    if (matched != 0u && matched != b) { matched = 0u; break; }
                    matched = b;
                }
            }

            if (matched) {
                out.rva_hyperlane_astar = matched;
                uint32_t b = 0u, e = 0u;
                if (pe.LookupFunction(matched, b, e)) {
                    const uint32_t sz = e - b;
                    const uint8_t* p  = pe.RvaToPtr(b, sz);
                    if (p) {
                        // Extract g_GalacticObjectDB from `mov rax, [rip+disp]; mov edx, [rax+0x24]`
                        for (uint32_t i = 0u; i + 10u <= sz && i < 128u; ++i) {
                            if (p[i] == 0x48u && p[i + 1u] == 0x8Bu && p[i + 2u] == 0x05u &&
                                p[i + 7u] == 0x8Bu && p[i + 8u] == 0x50u && p[i + 9u] == 0x24u) {
                                const uint32_t tgt = DecodeRel32Target(pe, b + i, 3u, 7u, false);
                                if (tgt && IsDataVirtualRva(pe, tgt, 8u)) {
                                    out.rva_galactic_obj_db = tgt;
                                    break;
                                }
                            }
                        }
                        // Extract g_InvalidGalacticObject from `cmp dword ptr [rcx+8], eax; ... mov rcx, [rip+disp]`
                        for (uint32_t i = 0u; i + 24u <= sz; ++i) {
                            if (p[i] == 0x39u && p[i + 1u] == 0x41u && p[i + 2u] == 0x08u) {
                                for (uint32_t j = i + 3u; j + 7u <= sz && j < i + 32u; ++j) {
                                    if (p[j] == 0x48u && p[j + 1u] == 0x8Bu && p[j + 2u] == 0x0Du) {
                                        const uint32_t tgt = DecodeRel32Target(pe, b + j, 3u, 7u, false);
                                        if (tgt && IsDataVirtualRva(pe, tgt, 8u)) {
                                            out.rva_invalid_galactic_obj = tgt;
                                            break;
                                        }
                                    }
                                }
                                if (out.rva_invalid_galactic_obj) break;
                            }
                        }
                    }
                }
            }
        }
    }

    // Startup Localization O(D*N) -> O(1) Duplicate/Override Indexes (0x01D559D8 & 0x01D561B4)
    {
        static constexpr uint8_t kLocAddPat[20] = {
            0x45u, 0x85u, 0xC0u, 0x7Eu, 0x4Du, 0x4Cu, 0x8Bu, 0x4Fu, 0x50u, 0x48u,
            0x63u, 0xD1u, 0x48u, 0x8Du, 0x04u, 0x52u, 0x49u, 0x39u, 0x34u, 0xC1u
        };
        static constexpr uint8_t kLocDupPat[13] = {
            0x45u, 0x85u, 0xDBu, 0x0Fu, 0x8Eu, 0x9Eu, 0x00u, 0x00u, 0x00u,
            0x4Cu, 0x8Bu, 0x7Du, 0x40u
        };
        const uint32_t add_site = FastFindUniqueRaw(pe, kLocAddPat, nullptr, sizeof(kLocAddPat));
        const uint32_t dup_site = FastFindUniqueRaw(pe, kLocDupPat, nullptr, sizeof(kLocDupPat));
        if (add_site) {
            out.rva_loc_add_scan_site = add_site;
            const uint8_t* p = pe.RvaToPtr(add_site, 0x40u);
            if (p) {
                const int8_t miss_rel8 = static_cast<int8_t>(p[4]);
                out.rva_loc_add_miss_tgt = static_cast<uint32_t>(static_cast<int64_t>(add_site + 5u) + miss_rel8);
                // Find `je hit_tgt` (74 xx) right after `cmp dword ptr [r9+rax*8+0x10], ebp`
                for (uint32_t j = 20u; j + 2u <= 36u; ++j) {
                    if (p[j] == 0x74u) {
                        const int8_t hit_rel8 = static_cast<int8_t>(p[j + 1u]);
                        out.rva_loc_add_hit_tgt = static_cast<uint32_t>(static_cast<int64_t>(add_site + j + 2u) + hit_rel8);
                        break;
                    }
                }
            }
        }
        if (dup_site) {
            out.rva_loc_dup_scan_site = dup_site;
            const uint8_t* p = pe.RvaToPtr(dup_site, 0xB0u);
            if (p) {
                int32_t done_rel32 = 0;
                std::memcpy(&done_rel32, p + 5u, 4u);
                // `jle 0x1d5625b` jumps 4 bytes past `mov r15d, [rbp+0x48]` (0x1d56257)!
                const uint32_t skip_tgt = static_cast<uint32_t>(static_cast<int64_t>(dup_site + 9u) + done_rel32);
                const uint8_t* sp = pe.RvaToPtr(skip_tgt - 4u, 4u);
                if (sp && sp[0] == 0x44u && sp[1] == 0x8Bu && sp[2] == 0x7Du && sp[3] == 0x48u) {
                    out.rva_loc_dup_done_tgt = skip_tgt - 4u;
                }
                // Extract g_LocStringPool from `mov rax, [rip+disp]; add rcx, [rax+0x28]`
                for (uint32_t j = 0x20u; j + 11u <= 0x60u; ++j) {
                    if (p[j] == 0x48u && p[j + 1u] == 0x8Bu && p[j + 2u] == 0x05u &&
                        p[j + 7u] == 0x48u && p[j + 8u] == 0x03u && p[j + 9u] == 0x48u && p[j + 10u] == 0x28u) {
                        const uint32_t tgt = DecodeRel32Target(pe, dup_site + j, 3u, 7u, false);
                        if (tgt && IsDataVirtualRva(pe, tgt, 8u)) {
                            out.rva_loc_string_pool = tgt;
                            break;
                        }
                    }
                }
            }
        }
    }

    // All 13 ParallelFor Main-Thread Busy-Spin + QPC Storm Wait Sites (0x00C93D39, etc.)
    {
        static constexpr uint8_t kParForPause[12] = {
            0xB8u, 0x02u, 0x00u, 0x00u, 0x00u, 0x86u, 0x43u, 0x4Cu, 0xEBu, 0x02u, 0xF3u, 0x90u
        };
        static constexpr uint8_t kCmpSteal[5] = {0x48u, 0x3Bu, 0xCAu, 0x74u, 0x45u};
        static constexpr uint8_t kCheckTask[16] = {
            0x48u, 0x8Bu, 0x07u, 0x48u, 0x8Bu, 0x50u, 0x10u, 0x48u,
            0x85u, 0xD2u, 0x74u, 0x0Eu, 0x0Fu, 0xB6u, 0x42u, 0x4Cu
        };
        uint32_t pf_cnt = 0u;
        if (ts >= 0x1C0u) {
            const uint8_t* cur = text + 0x100u + 10u;
            const uint8_t* const end_p = text + ts - 0xC0u + 11u;
            while (cur < end_p && pf_cnt < kMaxParForSites) {
                const auto* hit = static_cast<const uint8_t*>(
                    std::memchr(cur, 0xF3, static_cast<size_t>(end_p - cur)));
                if (!hit) break;
                const uint32_t i = static_cast<uint32_t>(hit - text) - 10u;
                if (text[i] == 0xB8u && std::memcmp(text + i, kParForPause, sizeof(kParForPause)) == 0) {
                    const uint32_t rva      = tv + i;
                    const uint32_t site_rva = rva - 0x40u;
                    const uint32_t pump_rva = rva + 12u;
                    const uint8_t* sp = pe.RvaToPtr(site_rva, 5u);
                    const uint8_t* cp = pe.RvaToPtr(rva - 0xF9u, sizeof(kCheckTask));
                    if (sp && std::memcmp(sp, kCmpSteal, sizeof(kCmpSteal)) == 0 &&
                        cp && std::memcmp(cp, kCheckTask, sizeof(kCheckTask)) == 0) {
                        uint32_t loop_rva = 0u;
                        ForEachInsnFrom(pe, pump_rva, 0xB0u, [&](uint32_t j, const uint8_t*, const sig_x64::InsnInfo& info) -> bool {
                            if (j >= 0x60u && j + 5u <= 0xA8u && info.is_direct_jmp_rel32) {
                                const uint32_t dst = ValidDirectBranchTarget(pe, pump_rva + j, info);
                                if (dst && dst < site_rva && (site_rva - dst) < 0x120u) {
                                    loop_rva = dst;
                                    return false;
                                }
                            }
                            return true;
                        });
                        if (loop_rva) {
                            const uint32_t fn_rva = ResolveRootFunctionRva(pe, site_rva);
                            out.parfor_sites[pf_cnt].site_rva = site_rva;
                            out.parfor_sites[pf_cnt].loop_rva = loop_rva;
                            out.parfor_sites[pf_cnt].pump_rva = pump_rva;
                            out.parfor_sites[pf_cnt].fn_rva   = fn_rva;
                            out.parfor_sites[pf_cnt].near_fn  = fn_rva ? ComputeSafeHookLen(pe, fn_rva) : 0u;
                            ++pf_cnt;
                        }
                    }
                }
                cur = hit + 1u;
            }
        }
        out.parfor_count = pf_cnt;
    }

    // Inlined 64-bit idiv Newton-Raphson Integer-Sqrt Sites (CFixedPoint::Sqrt, flex 0..15B NOP alignment)
    {
        static constexpr uint8_t kSqrtR8Head[14] = {
            0x49u, 0x8Bu, 0xC0u, 0x48u, 0x99u, 0x48u, 0x2Bu, 0xC2u, 0x48u, 0xD1u, 0xF8u, 0x48u, 0x8Bu, 0xC8u
        };
        static constexpr uint8_t kSqrtR8Tail[33] = {
            0x49u, 0x8Bu, 0xC0u, 0x4Cu, 0x8Bu, 0xC9u, 0x48u, 0x99u, 0x48u, 0xF7u, 0xF9u, 0x48u, 0x03u, 0xC1u,
            0x48u, 0x99u, 0x48u, 0x2Bu, 0xC2u, 0x48u, 0xD1u, 0xF8u, 0x48u, 0x8Bu, 0xC8u, 0x49u, 0x3Bu, 0xC1u,
            0x7Cu, 0xE2u, 0x4Du, 0x8Bu, 0xC1u
        };
        static constexpr uint8_t kSqrtRcxHead[14] = {
            0x48u, 0x8Bu, 0xC1u, 0x48u, 0x99u, 0x48u, 0x2Bu, 0xC2u, 0x48u, 0xD1u, 0xF8u, 0x4Cu, 0x8Bu, 0xC0u
        };
        static constexpr uint8_t kSqrtRcxTail[33] = {
            0x48u, 0x8Bu, 0xC1u, 0x4Du, 0x8Bu, 0xC8u, 0x48u, 0x99u, 0x49u, 0xF7u, 0xF8u, 0x49u, 0x03u, 0xC0u,
            0x48u, 0x99u, 0x48u, 0x2Bu, 0xC2u, 0x48u, 0xD1u, 0xF8u, 0x4Cu, 0x8Bu, 0xC0u, 0x49u, 0x3Bu, 0xC1u,
            0x7Cu, 0xE2u, 0x49u, 0x8Bu, 0xC9u
        };
        uint32_t sq_cnt = 0u;
        if (ts >= 68u) {
            // Both variants contain `48 99` (cqo) at offset +9 from site start
            const uint8_t* cur = text + 10u;
            const uint8_t* const end_p = text + ts - 57u;
            while (cur < end_p && sq_cnt < kMaxIsqrtSites) {
                const auto* hit = static_cast<const uint8_t*>(
                    std::memchr(cur, 0x99, static_cast<size_t>(end_p - cur)));
                if (!hit) break;
                const uint32_t i = static_cast<uint32_t>(hit - text) - 10u;
                if (text[i] == 0x49u && text[i + 1u] == 0x83u && text[i + 2u] == 0xF8u && text[i + 3u] == 0x01u &&
                    text[i + 4u] == 0x7Eu && text[i + 5u] >= 0x2Fu && text[i + 5u] <= 0x3Eu) {
                    const uint32_t pad = static_cast<uint32_t>(text[i + 5u] - 0x2Fu);
                    if (std::memcmp(text + i + 6u, kSqrtR8Head, sizeof(kSqrtR8Head)) == 0 &&
                        std::memcmp(text + i + 20u + pad, kSqrtR8Tail, sizeof(kSqrtR8Tail)) == 0) {
                        out.isqrt_sites[sq_cnt++] = {tv + i, tv + i + 53u + pad, 0u, {}};
                        cur = text + i + 53u + pad + 10u;
                        continue;
                    }
                } else if (text[i] == 0x48u && text[i + 1u] == 0x83u && text[i + 2u] == 0xF9u && text[i + 3u] == 0x01u &&
                           text[i + 4u] == 0x7Eu && text[i + 5u] >= 0x2Fu && text[i + 5u] <= 0x3Eu) {
                    const uint32_t pad = static_cast<uint32_t>(text[i + 5u] - 0x2Fu);
                    if (std::memcmp(text + i + 6u, kSqrtRcxHead, sizeof(kSqrtRcxHead)) == 0 &&
                        std::memcmp(text + i + 20u + pad, kSqrtRcxTail, sizeof(kSqrtRcxTail)) == 0) {
                        out.isqrt_sites[sq_cnt++] = {tv + i, tv + i + 53u + pad, 1u, {}};
                        cur = text + i + 53u + pad + 10u;
                        continue;
                    }
                }
                cur = hit + 1u;
            }
        }
        out.isqrt_count = sq_cnt;
    }

    // CScriptedTrigger::EvaluateImpl (0x1AF9BF0) — 0-RVA structural anchor for JIT unwrapping
    {
        static constexpr uint8_t kLoadChild[7] = {0x48u, 0x8Bu, 0x89u, 0xD0u, 0x00u, 0x00u, 0x00u};
        static constexpr uint8_t kModeCheck[9] = {0x0Fu, 0xB6u, 0x83u, 0xE8u, 0x00u, 0x00u, 0x00u, 0x3Cu, 0x01u};
        static constexpr uint8_t kCmp3CB[6]    = {0x81u, 0xFAu, 0xCBu, 0x03u, 0x00u, 0x00u};
        uint32_t matched = 0u;
        ForEachImm32PrimaryFn(pe, 0x3CBu, [&](uint32_t fn_b, uint32_t fn_e) -> bool {
            const uint32_t sz = fn_e - fn_b;
            if (sz < 0x120u) return true;
            const uint8_t* p = pe.RvaToPtr(fn_b, sz);
            if (!p) return true;
            if (!ContainsBytes(p, sz, kLoadChild, sizeof(kLoadChild))) return true;
            if (!ContainsBytes(p, sz, kModeCheck, sizeof(kModeCheck))) return true;
            if (!ContainsBytes(p, sz, kCmp3CB, sizeof(kCmp3CB))) return true;
            if (matched != 0u && matched != fn_b) { matched = 0u; return false; }
            matched = fn_b;
            return true;
        });
        out.rva_scripted_trigger_eval = matched;
    }
}

void ResolveExtendedLateCluster(const sig_engine::PeView& pe,
                                ResolvedSigs& out,
                                ParallelRawAobCache& aob_cache,
                                bool collect_only) {
    if (!pe.text.ptr) return;
    const uint8_t* text = pe.text.ptr;
    const uint32_t tv   = pe.text.va;
    const uint32_t ts   = pe.text.SpanSize();

    // Late-game combat/tech/modifier/sensor/fleet/array 0-RVA anchors
    {
        auto find_unique = [&](const uint8_t* pat, size_t plen) -> uint32_t {
            if (collect_only) {
                aob_cache.Add(pat, nullptr, plen);
                return 0u;
            }
            uint32_t cached = 0u;
            if (aob_cache.LookupUnique(pat, nullptr, plen, cached)) return cached;
            return FastFindUniqueRaw(pe, pat, nullptr, plen);
        };
        auto find_masked = [&](const uint8_t* pat, const uint8_t* mask, size_t len) -> uint32_t {
            if (collect_only) {
                aob_cache.Add(pat, mask, len);
                return 0u;
            }
            uint32_t cached = 0u;
            if (aob_cache.LookupUnique(pat, mask, len, cached)) return cached;
            return FastFindUniqueRaw(pe, pat, mask, len);
        };
        auto for_each_match = [&](const uint8_t* pat, const uint8_t* mask, size_t len, auto&& cb) {
            if (collect_only) {
                aob_cache.Add(pat, mask, len, true);
                return;
            }
            if (const auto* hits = aob_cache.LookupAll(pat, mask, len)) {
                for (uint32_t rva : *hits) {
                    if (!cb(rva - tv)) break;
                }
                return;
            }
            // Fallback linear memchr scan if pattern was inside a conditional block skipped in Pass 1
            size_t best_off = 0u;
            uint32_t best_sc = 0u;
            bool has_a = false;
            for (size_t j = 0u; j < len; ++j) {
                if (mask && mask[j] == 0u) continue;
                const uint32_t sc = PickByteRarityScore(pat[j]);
                if (!has_a || sc > best_sc) { best_sc = sc; best_off = j; has_a = true; }
            }
            if (!has_a || len > ts) return;
            const uint8_t anchor = pat[best_off];
            const uint8_t* cur = text + best_off;
            const uint8_t* const end_p = text + (ts - len) + best_off + 1u;
            while (cur < end_p) {
                const auto* hit = static_cast<const uint8_t*>(
                    std::memchr(cur, anchor, static_cast<size_t>(end_p - cur)));
                if (!hit) break;
                const uint32_t s = static_cast<uint32_t>((hit - text) - static_cast<ptrdiff_t>(best_off));
                bool ok = true;
                if (!mask) {
                    ok = (std::memcmp(text + s, pat, len) == 0);
                } else {
                    for (size_t j = 0u; j < len; ++j) {
                        if (mask[j] && text[s + j] != pat[j]) { ok = false; break; }
                    }
                }
                if (ok && !cb(s)) break;
                cur = hit + 1u;
            }
        };

        // 0x02EE140 ternary 7x CArray copy (`cmp byte [rbx+4], 0xff; je +0x147; lea rax, [rip+...]`)
        {
            static constexpr uint8_t kPat[13] = {
                0x80u, 0x7Bu, 0x04u, 0xFFu, 0x0Fu, 0x84u, 0x47u, 0x01u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x05u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                const uint32_t copy_site = hit + 10u; // 0x02EE278
                // Verify `or r14d, 1; xor ebx, ebx; jmp rel32` near +0x13C
                ForEachInsnFrom(pe, copy_site, 0x160u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (j >= 0x120u && j + 11u <= 0x158u && info.len == 4u &&
                        ip[0] == 0x41u && ip[1] == 0x83u && ip[2] == 0xCEu && ip[3] == 0x01u &&
                        ip[4] == 0x33u && ip[5] == 0xDBu) {
                        const auto jinfo = sig_x64::DecodeInsn(ip + 6u, 0x160u - (j + 6u));
                        if (jinfo.is_direct_jmp_rel32) {
                            const uint32_t tgt = ValidDirectBranchTarget(pe, copy_site + j + 6u, jinfo);
                            if (tgt) {
                                out.rva_ship_upd_copy_site = copy_site;
                                out.rva_ship_upd_call_tgt  = tgt;
                            }
                            return false;
                        }
                    }
                    return true;
                });
            }
        }

        // 0x02EEA90 missile loop skip + ternary 7x CArray copy
        {
            static constexpr uint8_t kSkipPat[16] = {
                0x8Bu, 0x43u, 0x30u, 0x89u, 0x85u, 0xB8u, 0x02u, 0x00u, 0x00u,
                0x4Cu, 0x8Du, 0x85u, 0xB8u, 0x02u, 0x00u, 0x00u
            };
            static constexpr uint8_t kCopyPat[16] = {
                0x48u, 0x85u, 0xFFu, 0x0Fu, 0x84u, 0x6Bu, 0x01u, 0x00u, 0x00u,
                0x4Cu, 0x89u, 0xADu, 0xB8u, 0x00u, 0x00u, 0x00u
            };
            const uint32_t skip_site = find_unique(kSkipPat, sizeof(kSkipPat));
            const uint32_t copy_hdr  = find_unique(kCopyPat, sizeof(kCopyPat));
            if (skip_site && copy_hdr) {
                const uint32_t copy_site = copy_hdr + 9u; // 0x02EF5C5
                const uint8_t* p = pe.RvaToPtr(copy_site, 0x480u);
                if (p) {
                    // Find `or r14d, 1; jmp rel32` -> call_tgt (0x02EF805)
                    ForEachInsnFrom(pe, copy_site, 0x180u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                        if (j >= 0x140u && j + 9u <= 0x180u && info.len == 4u &&
                            ip[0] == 0x41u && ip[1] == 0x83u && ip[2] == 0xCEu && ip[3] == 0x01u) {
                            const auto jinfo = sig_x64::DecodeInsn(ip + 4u, 0x180u - (j + 4u));
                            if (jinfo.is_direct_jmp_rel32) {
                                const uint32_t call_tgt = ValidDirectBranchTarget(pe, copy_site + j + 4u, jinfo);
                                if (call_tgt) {
                                    out.rva_fleet_mis_skip_site = skip_site;
                                    out.rva_fleet_mis_copy_site = copy_site;
                                    out.rva_fleet_mis_call_tgt  = call_tgt;
                                    // Extract `call CStrikeCraftManager::Update` at call_tgt + 0x0E (`lea rcx, [rbx+0x930]; call rel32`)
                                    ForEachInsnFrom(pe, call_tgt, 0x28u, [&](uint32_t k, const uint8_t* kip, const sig_x64::InsnInfo& kinfo) -> bool {
                                        if (k + 12u <= 0x24u && kinfo.len == 7u &&
                                            kip[0] == 0x48u && kip[1] == 0x8Du && kip[2] == 0x8Bu &&
                                            kip[3] == 0x30u && kip[4] == 0x09u) {
                                            const auto cinfo = sig_x64::DecodeInsn(kip + 7u, 0x28u - (k + 7u));
                                            if (cinfo.is_direct_call_rel32) {
                                                const uint32_t sc_tgt = ValidDirectBranchTarget(pe, call_tgt + k + 7u, cinfo);
                                                if (sc_tgt) {
                                                    out.rva_strike_craft_mgr_upd = sc_tgt;
                                                    return false;
                                                }
                                            }
                                        }
                                        return true;
                                    });
                                    // Find `inc r15; cmp r15, r12; jl` (49 FF C7 4D 3B FC 0F 8C) for next_tgt (0x02EFA24)
                                    for (uint32_t k = 0x3E0u; k + 8u <= 0x478u; ++k) {
                                        if (p[k] == 0x49u && p[k + 1u] == 0xFFu && p[k + 2u] == 0xC7u &&
                                            p[k + 3u] == 0x4Du && p[k + 4u] == 0x3Bu && p[k + 5u] == 0xFCu &&
                                            p[k + 6u] == 0x0Fu && p[k + 7u] == 0x8Cu) {
                                            out.rva_fleet_mis_next_tgt = copy_site + k;
                                            break;
                                        }
                                    }
                                }
                                return false;
                            }
                        }
                        return true;
                    });
                }
            }
        }

        // All `imul rcx, rax, 0xB0; mov rax, [g_ModDefDB]; or dword ptr [rcx+rax+0xA8], 0x20000000`
        {
            static constexpr uint8_t kOr20m[11] = {
                0x81u, 0x8Cu, 0x01u, 0xA8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u
            };
            uint32_t oc = 0u;
            for_each_match(kOr20m, nullptr, sizeof(kOr20m), [&](uint32_t i) -> bool {
                if (i < 16u || oc >= kMaxModDefOr20mSites) return (oc < kMaxModDefOr20mSites);
                // Verify preceding `imul rcx, rax, 0xB0` (48 69 C8 B0 00 00 00) + `mov rax, [rip+disp]` (48 8B 05)
                if (text[i - 14u] == 0x48u && text[i - 13u] == 0x69u && text[i - 12u] == 0xC8u &&
                    text[i - 11u] == 0xB0u && text[i - 7u] == 0x48u && text[i - 6u] == 0x8Bu && text[i - 5u] == 0x05u) {
                    const uint32_t db_tgt = DecodeRel32Target(pe, tv + i - 7u, 3u, 7u, false);
                    if (out.rva_mod_def_db_ptr == 0u || db_tgt == out.rva_mod_def_db_ptr) {
                        out.moddef_or20m_sites[oc++] = tv + i;
                    }
                }
                return oc < kMaxModDefOr20mSites;
            });
            out.moddef_or20m_count = oc;
        }

        {
            static constexpr uint8_t kPat[24] = {
                0x80u, 0x7Au, 0x71u, 0x00u, 0x48u, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0xE9u, 0x75u, 0x75u,
                0x83u, 0xBAu, 0x04u, 0x01u, 0x00u, 0x00u, 0x00u, 0x74u, 0x43u, 0x48u, 0x8Bu, 0x82u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                out.rva_tech_can_research = ResolveRootFunctionRva(pe, hit);
            }
        }

        // 0x00820130 (UpdateSystemAccessAndStatusCache) + 0x008206F3 loop + 0x007EC0B0
        {
            static constexpr uint8_t kPat[9] = {0x66u, 0x41u, 0x83u, 0xCFu, 0x10u, 0x49u, 0x8Bu, 0xCCu, 0xE8u};
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                out.rva_sys_access_update = ResolveRootFunctionRva(pe, hit);
                const uint32_t loop_site = hit + 13u; // 0x008206F3 (`mov rdi, rax; mov ebx, esi`)
                const uint8_t* p = pe.RvaToPtr(loop_site, 0x40u);
                if (p && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0xF8u && p[3] == 0x8Bu && p[4] == 0xDEu) {
                    out.rva_sys_access_loop_site = loop_site;
                    ForEachInsnFrom(pe, loop_site, 0x40u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                        if (j >= 0x10u && j + 10u <= 0x38u) {
                            if (info.is_direct_call_rel32 && ip[5] == 0x84u && ip[6] == 0xC0u) {
                                const uint32_t tgt = ValidDirectBranchTarget(pe, loop_site + j, info);
                                if (tgt) out.rva_sys_access_check_fn = tgt;
                            }
                            if (info.len == 3u && ip[0] == 0x83u && ip[1] == 0xFBu && ip[2] == 0x06u && ip[3] == 0x7Cu) {
                                out.rva_sys_access_loop_done = loop_site + j + 5u; // 0x00820726
                                return false;
                            }
                        }
                        return true;
                    });
                }
            }
        }

        // 0x007E4721 (CanSeeFleet unconditional cloak probe) + 0x007E4750 (return 1)
        {
            static constexpr uint8_t kPat[11] = {
                0x8Bu, 0x54u, 0x24u, 0x40u, 0x48u, 0x8Du, 0x8Eu, 0x68u, 0x17u, 0x00u, 0x00u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit && hit >= 13u) {
                const uint32_t site = hit - 13u; // 0x007E4721 (`mov rdx, rdi; lea rcx, [rsp+0x40]`)
                const uint8_t* p = pe.RvaToPtr(site, 0x38u);
                if (p && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0xD7u &&
                    p[3] == 0x48u && p[4] == 0x8Du && p[5] == 0x4Cu && p[6] == 0x24u && p[7] == 0x40u) {
                    out.rva_can_see_fleet_cloak_site = site;
                    for (uint32_t j = 0x20u; j + 6u <= 0x34u; ++j) {
                        if (p[j] == 0x84u && p[j + 1u] == 0xC0u && p[j + 2u] == 0x75u &&
                            p[j + 4u] == 0xB0u && p[j + 5u] == 0x01u) {
                            out.rva_can_see_fleet_ret1_tgt = site + j + 4u; // 0x007E4750
                            break;
                        }
                    }
                }
            }
        }

        // 0x00E8F591 (FindTargetsInRange inner O(S1*S2) ship-pair loop)
        {
            static constexpr uint8_t kPat[15] = {
                0x45u, 0x33u, 0xE4u, 0x48u, 0x63u, 0x81u, 0x2Cu, 0x03u, 0x00u, 0x00u,
                0x48u, 0x89u, 0x44u, 0x24u, 0x78u
            };
            const uint32_t site = find_unique(kPat, sizeof(kPat));
            if (site) {
                const uint8_t* p = pe.RvaToPtr(site, 0x160u);
                if (p) {
                    out.rva_fleet_combat_pair_site = site;
                    // Extract g_ShipPool (`mov rdx, [rip+disp]` at +0x1F) & g_NullShip (`mov rcx, [rip+disp]` at +0x5C)
                    for (uint32_t j = 0x18u; j + 7u <= 0x70u; ++j) {
                        if (!out.rva_ship_pool_ptr && p[j] == 0x48u && p[j + 1u] == 0x8Bu && p[j + 2u] == 0x15u) {
                            const uint32_t tgt = DecodeRel32Target(pe, site + j, 3u, 7u, false);
                            if (tgt && IsDataVirtualRva(pe, tgt, 8u)) out.rva_ship_pool_ptr = tgt;
                        }
                        if (!out.rva_null_ship_ptr && p[j] == 0x48u && p[j + 1u] == 0x8Bu && p[j + 2u] == 0x0Du) {
                            const uint32_t tgt = DecodeRel32Target(pe, site + j, 3u, 7u, false);
                            if (tgt && IsDataVirtualRva(pe, tgt, 8u)) out.rva_null_ship_ptr = tgt;
                        }
                    }
                    // Extract call 0x3a9a00 + hit_tgt (0xE8F6BA) + miss_tgt (0xE8F6D3)
                    ForEachInsnFrom(pe, site, 0x160u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                        if (j >= 0xE0u && j + 16u <= 0x150u) {
                            if (info.is_direct_call_rel32 && ip[5] == 0x4Cu && ip[6] == 0x39u && ip[7] == 0x6Cu &&
                                ip[8] == 0x24u && ip[9] == 0x70u && ip[10] == 0x7Cu) {
                                const uint32_t tgt = ValidDirectBranchTarget(pe, site + j, info);
                                if (tgt) out.rva_vec2_len_sq_fn = tgt;
                                const int8_t hit_rel8 = static_cast<int8_t>(ip[11]);
                                const uint32_t hit_rva = static_cast<uint32_t>(static_cast<int64_t>(site + j + 12u) + hit_rel8);
                                if (pe.IsTextRva(hit_rva)) out.rva_fleet_combat_hit_tgt = hit_rva;
                            }
                            if (ip[0] == 0x4Cu && ip[1] == 0x3Bu && ip[2] == 0x64u && ip[3] == 0x24u &&
                                ip[4] == 0x78u && ip[5] == 0x7Du) {
                                const int8_t miss_rel8 = static_cast<int8_t>(ip[6]);
                                const uint32_t miss_rva = static_cast<uint32_t>(static_cast<int64_t>(site + j + 7u) + miss_rel8);
                                if (pe.IsTextRva(miss_rva)) out.rva_fleet_combat_miss_tgt = miss_rva;
                                return false;
                            }
                        }
                        return true;
                    });
                }
            }
        }

        // 0x00DB8F20 (CalcSmoothShipRotation) + 2*pi + threshold
        {
            static constexpr uint8_t kPat[9] = {0x49u, 0x81u, 0xF8u, 0x58u, 0xCBu, 0x04u, 0x00u, 0x7Eu, 0x17u};
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                const uint32_t fn = ResolveRootFunctionRva(pe, hit);
                out.rva_smooth_rot_fn = fn;
                const uint8_t* p = pe.RvaToPtr(hit, 0x50u);
                if (p) {
                    // `sub r8, [rip+disp]` (4C 2B 05) for 2*pi, `mov rdi, [rip+disp]` (48 8B 3D) for threshold
                    for (uint32_t j = 0u; j + 7u <= 0x48u; ++j) {
                        if (!out.rva_two_pi_fp && p[j] == 0x4Cu && p[j + 1u] == 0x2Bu && p[j + 2u] == 0x05u) {
                            const uint32_t tgt = DecodeRel32Target(pe, hit + j, 3u, 7u, false);
                            if (tgt && IsDataVirtualRva(pe, tgt, 8u)) out.rva_two_pi_fp = tgt;
                        }
                        if (!out.rva_smooth_rot_thresh && p[j] == 0x48u && p[j + 1u] == 0x8Bu && p[j + 2u] == 0x3Du) {
                            const uint32_t tgt = DecodeRel32Target(pe, hit + j, 3u, 7u, false);
                            if (tgt && IsDataVirtualRva(pe, tgt, 8u)) out.rva_smooth_rot_thresh = tgt;
                        }
                    }
                }
            }
        }

        // 0x00343600 (Dirty CHashSet merge/clear) + 0x002D27F0
        {
            static constexpr uint8_t kPat[12] = {
                0x49u, 0x8Bu, 0xB8u, 0x80u, 0x05u, 0x00u, 0x00u, 0x48u, 0x85u, 0xFFu, 0x0Fu, 0x84u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                out.rva_dirty_hashset_merge = ResolveRootFunctionRva(pe, hit);
                ForEachInsnFrom(pe, hit, 0xD0u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (j >= 0x80u && j + 9u <= 0xC8u && info.is_direct_call_rel32 &&
                        ip[5] == 0x48u && ip[6] == 0x83u && ip[7] == 0xC3u && ip[8] == 0x08u) {
                        const uint32_t tgt = ValidDirectBranchTarget(pe, hit + j, info);
                        if (tgt) {
                            out.rva_dirty_hashset_insert = tgt;
                            return false;
                        }
                    }
                    return true;
                });
            }
        }

        // 0x00DC2550 (CShip::IsAlive) + auto-extract CShip+0x20 vtable IsDead slot (0x318 / 0x308)
        {
            static constexpr uint8_t kPat[28] = {
                0x48u, 0x83u, 0xECu, 0x28u, 0x48u, 0x83u, 0xB9u, 0xE0u, 0x0Au, 0x00u, 0x00u, 0x00u,
                0x7Eu, 0x19u, 0x48u, 0x8Bu, 0x41u, 0x20u, 0x48u, 0x83u, 0xC1u, 0x20u,
                0xFFu, 0x90u, 0x00u, 0x00u, 0x00u, 0x00u
            };
            static constexpr uint8_t kMsk[28] = {
                1,1,1,1,1,1,1,1,1,1,1,1,
                1,1,1,1,1,1,1,1,1,1,
                1,1,0,0,1,1
            };
            out.rva_ship_is_alive = find_masked(kPat, kMsk, sizeof(kPat));
            if (out.rva_ship_is_alive) {
                const uint8_t* sp = pe.RvaToPtr(out.rva_ship_is_alive, 28u);
                if (sp) {
                    uint32_t vslot = 0u;
                    std::memcpy(&vslot, sp + 24u, 4u);
                    if (vslot >= 0x200u && vslot <= 0x500u && (vslot & 7u) == 0u) {
                        out.off_ship_alive_vslot = vslot;
                    }
                }
            }
        }

        {
            static constexpr uint8_t kPat[45] = {
                0x4Cu, 0x8Bu, 0x41u, 0x08u, 0x4Cu, 0x8Bu, 0xC9u, 0x48u, 0x8Bu, 0x02u, 0x48u, 0x89u,
                0x41u, 0x08u, 0x8Bu, 0x42u, 0x08u, 0x4Cu, 0x89u, 0x02u, 0x44u, 0x8Bu, 0x41u, 0x10u,
                0x89u, 0x41u, 0x10u, 0x8Bu, 0x42u, 0x0Cu, 0x44u, 0x89u, 0x42u, 0x08u, 0x8Bu, 0x49u,
                0x14u, 0x41u, 0x89u, 0x41u, 0x14u, 0x89u, 0x4Au, 0x0Cu, 0xC3u
            };
            out.rva_carray_swap_internal = find_unique(kPat, sizeof(kPat));
        }

        // A-bonus: 0x00BC22B0 (CCountry relation lower_bound) + null sentinel
        {
            static constexpr uint8_t kPat[19] = {
                0x40u, 0x53u, 0x4Cu, 0x8Bu, 0xD1u, 0x48u, 0x3Bu, 0x51u, 0x08u, 0x74u, 0x6Bu,
                0x4Cu, 0x8Bu, 0x59u, 0x60u, 0x4Cu, 0x63u, 0x49u, 0x6Cu
            };
            const uint32_t fn = find_unique(kPat, sizeof(kPat));
            if (fn) {
                out.rva_country_rel_lookup = fn;
                const uint8_t* p = pe.RvaToPtr(fn + 0x70u, 0x10u);
                if (p) {
                    for (uint32_t j = 0u; j + 7u <= 0x10u; ++j) {
                        if (p[j] == 0x48u && p[j + 1u] == 0x8Bu && p[j + 2u] == 0x05u) {
                            const uint32_t tgt = DecodeRel32Target(pe, fn + 0x70u + j, 3u, 7u, false);
                            if (tgt && IsDataVirtualRva(pe, tgt, 8u)) out.rva_country_rel_null = tgt;
                            break;
                        }
                    }
                }
            }
        }

        // 0x00E427F0 (CShipSize::GetModifierValue) + 0x00E44BE0
        {
            static constexpr uint8_t kPat[9] = {0x41u, 0x8Bu, 0x70u, 0x1Cu, 0x33u, 0xDBu, 0x4Cu, 0x8Bu, 0x3Du};
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                const uint32_t fn = ResolveRootFunctionRva(pe, hit);
                out.rva_shipsize_get_mod_val = fn;
                ForEachInsnFrom(pe, hit, 0x50u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (j >= 0x20u && j + 8u <= 0x50u && info.len == 3u &&
                        ip[0] == 0x49u && ip[1] == 0x8Bu && ip[2] == 0xCAu) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 3u, 0x50u - (j + 3u));
                        if (cinfo.is_direct_call_rel32) {
                            const uint32_t tgt = ValidDirectBranchTarget(pe, hit + j + 3u, cinfo);
                            if (tgt) {
                                out.rva_shipsize_alias_fn = tgt;
                                return false;
                            }
                        }
                    }
                    return true;
                });
            }
        }

        // 0x00BFAA30 (UpdateSharedDetection) loop site 0x00BFAAC5 -> done 0x00BFAC76 + upsert 0x00BFD2F0
        {
            static constexpr uint8_t kPat[26] = {
                0x48u, 0x81u, 0xC3u, 0xACu, 0x00u, 0x00u, 0x00u, 0x0Fu, 0xB6u, 0x03u, 0x84u, 0xC0u,
                0x74u, 0xF2u, 0x3Cu, 0xFFu, 0x0Fu, 0x84u, 0x90u, 0x01u, 0x00u, 0x00u, 0x4Cu, 0x8Du, 0x77u, 0x28u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit && hit >= 11u) {
                const uint32_t site = hit - 11u; // 0x00BFAAC5 (`mov rbx, [rdi+0x10]`)
                const uint8_t* p = pe.RvaToPtr(site, 0x1D0u);
                if (p && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x5Fu && p[3] == 0x10u) {
                    out.rva_cloak_shared_site = site;
                    int32_t rel = 0;
                    std::memcpy(&rel, text + (hit - tv) + 18u, 4u);
                    out.rva_cloak_shared_done = static_cast<uint32_t>(static_cast<int64_t>(hit + 22u) + rel);
                    ForEachInsnFrom(pe, site, 0x1D0u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                        if (j >= 0x160u && j + 10u <= 0x195u && info.len == 3u &&
                            ip[0] == 0x49u && ip[1] == 0x8Bu && ip[2] == 0xCEu) {
                            const auto cinfo = sig_x64::DecodeInsn(ip + 3u, 0x1D0u - (j + 3u));
                            if (cinfo.is_direct_call_rel32) {
                                const uint32_t tgt = ValidDirectBranchTarget(pe, site + j + 3u, cinfo);
                                if (tgt) {
                                    out.rva_cloak_map_upsert = tgt;
                                    return false;
                                }
                            }
                        }
                        return true;
                    });
                }
            }
        }

        // 0x00D9F450 (CheckAuraChangesAndQueueDirtyShips) + g_DirtyAuraShips + push_back
        {
            static constexpr uint8_t kPat[20] = {
                0x44u, 0x8Bu, 0x4Au, 0x14u, 0x48u, 0x8Bu, 0xFAu, 0x8Bu, 0x81u, 0x1Cu,
                0x13u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xF1u, 0x48u, 0x8Bu, 0x52u, 0x08u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                const uint32_t fn = ResolveRootFunctionRva(pe, hit);
                out.rva_check_aura_changes = fn;
                ForEachInsnFrom(pe, fn, 0x1B8u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (j >= 0x180u && j + 12u <= 0x1B0u && info.len == 7u &&
                        ip[0] == 0x48u && ip[1] == 0x8Du && ip[2] == 0x0Du) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 7u, 0x1B8u - (j + 7u));
                        if (cinfo.is_direct_call_rel32) {
                            const uint32_t vec = DecodeRel32Target(pe, fn + j, 3u, 7u, false);
                            const uint32_t pfn = ValidDirectBranchTarget(pe, fn + j + 7u, cinfo);
                            if (vec && pfn && IsDataVirtualRva(pe, vec, 16u)) {
                                out.rva_dirty_ships_vec  = vec;
                                out.rva_dirty_ships_push = pfn;
                            }
                            return false;
                        }
                    }
                    return true;
                });
            }
        }

        // 0x002C93B0 (CModifier::AddModifier) — caller of both rva_cmod_add_single & rva_cmod_add_scaled
        {
            static constexpr uint8_t kPat[19] = {
                0x44u, 0x8Bu, 0xB6u, 0xACu, 0x00u, 0x00u, 0x00u,
                0x44u, 0x23u, 0xB4u, 0x24u, 0xC0u, 0x00u, 0x00u, 0x00u,
                0x44u, 0x8Bu, 0xACu, 0x24u
            };
            const uint32_t hit = find_unique(kPat, sizeof(kPat));
            if (hit) {
                out.rva_cmod_add_modifier = ResolveRootFunctionRva(pe, hit);
            }
        }

        // 0x002D750F & 0x002D75F3 (dead std::rotate calls in CModifier::CopyScaled)
        {
            static constexpr uint8_t kRotA[16] = {
                0x49u, 0x63u, 0x47u, 0x1Cu, 0x4Cu, 0x8Du, 0x04u, 0x81u,
                0x49u, 0x8Du, 0x50u, 0xFCu, 0x48u, 0x8Du, 0x0Cu, 0xB9u
            };
            static constexpr uint8_t kRotB[18] = {
                0x4Du, 0x63u, 0x47u, 0x44u, 0x49u, 0xC1u, 0xE0u, 0x04u,
                0x4Cu, 0x03u, 0xC1u, 0x49u, 0x03u, 0xC9u, 0x49u, 0x8Du, 0x50u, 0xF0u
            };
            const uint32_t ra = find_unique(kRotA, sizeof(kRotA));
            const uint32_t rb = find_unique(kRotB, sizeof(kRotB));
            if (ra && rb && rb > ra && (rb - ra) < 0x140u) {
                const uint8_t* pa = pe.RvaToPtr(ra, 21u);
                const uint8_t* pb = pe.RvaToPtr(rb, 23u);
                if (pa && pa[16] == 0xE8u && pb && pb[18] == 0xE8u) {
                    out.rva_copy_scaled_rot_a = ra;
                    out.rva_copy_scaled_rot_b = rb;
                }
            }
        }

        // Extract rva_strike_craft_launch & rva_combat_regen_def from rva_econ_mod_twin (0x0072E280)
        if (out.rva_econ_mod_twin) {
            ForEachInsnFrom(pe, out.rva_econ_mod_twin, 0x350u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                if (j >= 0x270u && j + 12u <= 0x320u) {
                    if (!out.rva_strike_craft_launch && info.len == 7u &&
                        ip[0] == 0x48u && ip[1] == 0x81u && ip[2] == 0xC1u &&
                        ip[3] == 0x30u && ip[4] == 0x09u) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 7u, 0x350u - (j + 7u));
                        if (cinfo.is_direct_call_rel32) {
                            const uint32_t tgt = ValidDirectBranchTarget(pe, out.rva_econ_mod_twin + j + 7u, cinfo);
                            if (tgt) out.rva_strike_craft_launch = tgt;
                        }
                    }
                    if (!out.rva_combat_regen_def && info.len == 7u &&
                        ip[0] == 0x4Cu && ip[1] == 0x8Bu && ip[2] == 0x0Du) {
                        const uint32_t tgt = DecodeRel32Target(pe, out.rva_econ_mod_twin + j, 3u, 7u, false);
                        if (tgt && IsDataVirtualRva(pe, tgt, 8u)) out.rva_combat_regen_def = tgt;
                    }
                }
                return !(out.rva_strike_craft_launch && out.rva_combat_regen_def);
            });
        }

        // Deep Gameplay & Main-Thread Acceleration Cluster

        // Auto Ship Designer (0x007B42A0, 0x00E562EA, 0x00722980, 0x005E23E0, 0x00720790, 0x007B47A0)
        {
            static constexpr uint8_t kReb[33] = {
                0x44u, 0x88u, 0x44u, 0x24u, 0x18u, 0x89u, 0x54u, 0x24u, 0x10u, 0x53u, 0x55u,
                0x56u, 0x57u, 0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                0x48u, 0x81u, 0xECu, 0x88u, 0x00u, 0x00u, 0x00u, 0x45u, 0x8Bu, 0xE1u, 0x4Cu, 0x8Bu
            };
            out.rva_rebuild_designs = find_unique(kReb, sizeof(kReb));

            static constexpr uint8_t kUpd[26] = {
                0x40u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0x81u, 0x00u, 0x00u, 0x00u, 0x00u,
                0x48u, 0x8Bu, 0xF9u, 0x4Cu, 0x8Bu, 0x88u, 0x80u, 0x00u, 0x00u, 0x00u, 0x49u, 0xC1u, 0xE9u
            };
            static constexpr uint8_t kUpdM[26] = {
                1,1,1,1,1,1,1,1,1,0,0,1,1,
                1,1,1,1,1,1,1,1,1,1,1,1,1
            };
            out.rva_upd_ship_designs = find_masked(kUpd, kUpdM, sizeof(kUpd));
            if (out.rva_upd_ship_designs) {
                const uint8_t* up = pe.RvaToPtr(out.rva_upd_ship_designs, 16u);
                if (up) {
                    uint32_t ctype_off = 0u;
                    std::memcpy(&ctype_off, up + 9u, 4u);
                    if (ctype_off >= 0x2EE8u && ctype_off <= 0x3800u) {
                        out.off_country_hi_delta = ctype_off - 0x2EE8u;
                    }
                }
            }

            static constexpr uint8_t kPre[35] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x74u, 0x24u, 0x18u,
                0x48u, 0x89u, 0x7Cu, 0x24u, 0x20u, 0x55u, 0x41u, 0x54u, 0x41u, 0x55u,
                0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x8Bu, 0xECu, 0x48u, 0x83u, 0xECu,
                0x60u, 0x41u, 0x8Bu, 0xF8u, 0x48u
            };
            // Match unique trailing `test byte ptr [rcx+0x88], 1` (+40..46)
            uint32_t pre_hit = 0u;
            for_each_match(kPre, nullptr, sizeof(kPre), [&](uint32_t i) -> bool {
                if (i + 47u <= ts && text[i + 40u] == 0xF6u && text[i + 41u] == 0x81u &&
                    text[i + 42u] == 0x88u && text[i + 46u] == 0x01u) {
                    if (pre_hit != 0u) { pre_hit = 0u; return false; }
                    pre_hit = tv + i;
                }
                return true;
            });
            out.rva_comp_has_prereqs = pre_hit;

            // PickBestWeaponComponent inverted check at 0x00E562EA
            static constexpr uint8_t kMid[31] = {
                0x8Bu, 0x85u, 0xD8u, 0x00u, 0x00u, 0x00u, 0x4Du, 0x8Bu, 0xC5u,
                0x4Cu, 0x8Bu, 0x8Du, 0xC8u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xD3u,
                0xC6u, 0x44u, 0x24u, 0x28u, 0x00u, 0x49u, 0x8Bu, 0xCCu,
                0x89u, 0x44u, 0x24u, 0x20u
            };
            const uint32_t mid_hit = find_unique(kMid, sizeof(kMid));
            if (mid_hit && mid_hit > 16u) {
                const uint32_t site = mid_hit - 16u;
                const uint8_t* p = pe.RvaToPtr(site, 56u);
                if (p && p[0] == 0xE8u && p[5] == 0x48u && p[10] == 0x0Fu && p[11] == 0x8Eu && p[47] == 0xE8u) {
                    out.rva_pick_wep_site       = site;
                    out.rva_comp_eval_ai_weight = DecodeRel32Target(pe, site, 1u, 5u, true);
                    int32_t skip_rel = 0;
                    std::memcpy(&skip_rel, p + 12u, 4u);
                    out.rva_pick_wep_skip_tgt   = static_cast<uint32_t>(static_cast<int64_t>(site + 16u) + skip_rel);
                    out.rva_comp_can_equip      = DecodeRel32Target(pe, site + 47u, 1u, 5u, true);
                }
            }
        }

        // Sensor / Visibility 4-in-1 (0x007E31DC, 0x007E4680, 0x007E47F0, 0x007E42E0, 0x0082025C)
        {
            static constexpr uint8_t kStorm[21] = {
                0x49u, 0x8Bu, 0x9Fu, 0x80u, 0x03u, 0x00u, 0x00u,
                0x49u, 0x63u, 0x87u, 0x8Cu, 0x03u, 0x00u, 0x00u,
                0x48u, 0x8Du, 0x3Cu, 0x83u, 0x48u, 0x3Bu, 0xDFu
            };
            const uint32_t st_mid = find_unique(kStorm, sizeof(kStorm));
            if (st_mid && st_mid > 7u) {
                const uint32_t site = st_mid - 7u;
                const uint8_t* p = pe.RvaToPtr(site, 0xE8u);
                if (p && p[0] == 0x4Cu && p[1] == 0x8Bu && p[2] == 0x3Du && p[28] == 0x0Fu && p[29] == 0x84u) {
                    out.rva_vis_fleets_storm_site = site;
                    out.rva_gamestate_ptr         = DecodeRel32Target(pe, site, 3u, 7u, false);
                    int32_t done_rel = 0;
                    std::memcpy(&done_rel, p + 30u, 4u);
                    out.rva_vis_fleets_storm_done = static_cast<uint32_t>(static_cast<int64_t>(site + 34u) + done_rel);
                    // Extract g_pGameRules (0x67: 48 8B 0D), CanForceSee (0x6E: E8), Insert (0xC9: E8)
                    if (p[0x67u] == 0x48u && p[0x68u] == 0x8Bu && p[0x69u] == 0x0Du && p[0x6Eu] == 0xE8u) {
                        out.rva_gamerules_ptr    = DecodeRel32Target(pe, site + 0x67u, 3u, 7u, false);
                        out.rva_can_force_see_fn = DecodeRel32Target(pe, site + 0x6Eu, 1u, 5u, true);
                    }
                    if (p[0xC9u] == 0xE8u) {
                        out.rva_force_vis_insert_fn = DecodeRel32Target(pe, site + 0xC9u, 1u, 5u, true);
                    }
                }
            }

            static constexpr uint8_t kFv[21] = {
                0x8Bu, 0x8Fu, 0xA8u, 0x05u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0x8Eu, 0x58u, 0x1Fu, 0x00u, 0x00u,
                0x0Fu, 0xB6u, 0xC1u, 0x35u, 0xC5u, 0x9Du, 0x1Cu, 0x81u
            };
            const uint32_t fv_hit = find_unique(kFv, sizeof(kFv));
            if (fv_hit) {
                const uint8_t* p = pe.RvaToPtr(fv_hit, 0x98u);
                if (p && p[0x8Fu] == 0x45u && p[0x90u] == 0x33u && p[0x91u] == 0xC0u) {
                    out.rva_cansee_forcevis_site = fv_hit;
                    out.rva_cansee_forcevis_skip = fv_hit + 0x8Fu;
                }
            }

            static constexpr uint8_t kCsSys[25] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x74u, 0x24u, 0x10u,
                0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x41u, 0x0Fu, 0xB6u, 0xF8u,
                0x48u, 0x8Bu, 0xDAu, 0x48u, 0x8Bu, 0xF1u
            };
            uint32_t css_hit = 0u;
            for_each_match(kCsSys, nullptr, sizeof(kCsSys), [&](uint32_t i) -> bool {
                if (i + 34u <= ts && text[i + 25u] == 0xE8u && text[i + 30u] == 0x3Cu &&
                    text[i + 31u] == 0x03u && text[i + 32u] == 0x72u) {
                    if (css_hit != 0u) { css_hit = 0u; return false; }
                    css_hit = tv + i;
                }
                return true;
            });
            if (css_hit) {
                out.rva_cansee_sys_fn    = css_hit;
                out.rva_get_sys_intel_fn = DecodeRel32Target(pe, css_hit + 25u, 1u, 5u, true);
                if (out.rva_get_sys_intel_fn) {
                    const uint8_t* p = pe.RvaToPtr(out.rva_get_sys_intel_fn, 0xF0u);
                    if (p && p[8] == 0x80u && p[9] == 0x3Du && p[14] == 0x00u) {
                        out.rva_observer_flag = DecodeRel32Target(pe, out.rva_get_sys_intel_fn + 8u, 2u, 7u, false);
                    }
                    if (p && p[0xBDu] == 0x4Cu && p[0xBEu] == 0x8Bu && p[0xBFu] == 0x15u &&
                        p[0xDFu] == 0x48u && p[0xE0u] == 0x8Bu && p[0xE1u] == 0x35u) {
                        out.rva_null_site_ptr = DecodeRel32Target(pe, out.rva_get_sys_intel_fn + 0xBDu, 3u, 7u, false);
                        out.rva_site_pool_ptr = DecodeRel32Target(pe, out.rva_get_sys_intel_fn + 0xDFu, 3u, 7u, false);
                    }
                }
            }

            // Double GetSystemIntelLevel jb in UpdateSystemAccessAndStatusCache (0x0082025C)
            if (out.rva_sys_access_update && out.rva_get_sys_intel_fn) {
                ForEachInsnFrom(pe, out.rva_sys_access_update, 0x160u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (j >= 0x100u && j + 28u <= 0x160u && info.len == 3u &&
                        ip[0] == 0x49u && ip[1] == 0x8Bu && ip[2] == 0xD4u &&
                        ip[3] == 0x49u && ip[4] == 0x8Bu && ip[5] == 0xCDu) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 6u, 0x160u - (j + 6u));
                        if (cinfo.is_direct_call_rel32 &&
                            ip[11] == 0x3Cu && ip[12] == 0x03u && ip[13] == 0x0Fu && ip[14] == 0x82u) {
                            const uint32_t cal = ValidDirectBranchTarget(pe, out.rva_sys_access_update + j + 6u, cinfo);
                            if (cal == out.rva_get_sys_intel_fn) {
                                out.rva_sysacc_dbl_intel_jb = out.rva_sys_access_update + j + 13u;
                                return false;
                            }
                        }
                    }
                    return true;
                });
            }
        }

        // CEconomicCategory::TryGetTriggeredModifier (0x0046449F) + 4 caller secondary linear scans
        {
            static constexpr uint8_t kTrigScan[25] = {
                0x44u, 0x0Fu, 0xB6u, 0x5Du, 0x77u, 0x4Fu, 0x8Du, 0x14u, 0x5Bu,
                0x49u, 0x63u, 0xC1u, 0x4Cu, 0x69u, 0xF0u, 0x38u, 0x01u, 0x00u, 0x00u,
                0x4Eu, 0x03u, 0xB4u, 0xD1u, 0x10u, 0x01u
            };
            // Match unique +0x33 (`8B C3 41 8B 48 1C`) distinguishing 0x464440 from 0x464180
            uint32_t thit = 0u;
            for_each_match(kTrigScan, nullptr, sizeof(kTrigScan), [&](uint32_t i) -> bool {
                if (i + 0x5Au <= ts && text[i + 0x33u] == 0x8Bu && text[i + 0x34u] == 0xC3u &&
                    text[i + 0x35u] == 0x41u && text[i + 0x36u] == 0x8Bu && text[i + 0x37u] == 0x48u &&
                    text[i + 0x38u] == 0x1Cu) {
                    if (thit != 0u) { thit = 0u; return false; }
                    thit = tv + i;
                }
                return true;
            });
            if (thit) {
                const uint32_t site = thit + 0x33u; // 0x0046449F
                const uint8_t* p = pe.RvaToPtr(site, 0x30u);
                if (p && p[8] == 0x0Fu && p[9] == 0x8Eu && p[0x21u] == 0xE9u) {
                    int32_t miss_rel = 0;
                    std::memcpy(&miss_rel, p + 10u, 4u);
                    out.rva_econ_trig_scan_site = site;
                    out.rva_econ_trig_hit_tgt   = site + 0x26u; // 0x004644C5
                    out.rva_econ_trig_miss_tgt  = static_cast<uint32_t>(static_cast<int64_t>(site + 14u) + miss_rel);
                }
            }

            // Secondary scalar linear-scan sites in TryGetTriggeredModifier callers (4 sites)
            static constexpr uint8_t kC2Pat[26] = {
                0x48u, 0x63u, 0x47u, 0x1Cu, 0x33u, 0xC9u, 0x85u, 0xC0u, 0x7Eu, 0x1Du,
                0x48u, 0x8Bu, 0xD0u, 0x48u, 0x8Bu, 0x47u, 0x10u, 0x0Fu, 0x1Fu, 0x44u,
                0x00u, 0x00u, 0x44u, 0x39u, 0x18u, 0x74u
            };
            uint32_t c2_cnt = 0u;
            for_each_match(kC2Pat, nullptr, sizeof(kC2Pat), [&](uint32_t i) -> bool {
                if (i + 40u <= ts && c2_cnt < kMaxEconCaller2Sites) {
                    out.econ_caller2_sites[c2_cnt++] = tv + i;
                }
                return c2_cnt < kMaxEconCaller2Sites;
            });
            out.econ_caller2_count = c2_cnt;
        }

        // CShip::UpdateWeaponAndHangarComponents (0x00DB5700) + g_FleetPool + g_NullFleet
        {
            static constexpr uint8_t kWh[20] = {
                0x40u, 0x56u, 0x41u, 0x55u, 0x48u, 0x83u, 0xECu, 0x58u,
                0x48u, 0x8Bu, 0x15u, 0x00u, 0x00u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0xE9u, 0x48u, 0x89u
            };
            static constexpr uint8_t kWhAnc[11] = {
                0x40u, 0x56u, 0x41u, 0x55u, 0u, 0u, 0u, 0x58u, 0x48u, 0x8Bu, 0x15u
            };
            static constexpr uint8_t kWhMsk[11] = {
                1u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 1u, 1u, 1u
            };
            uint32_t wh_hit = 0u;
            for_each_match(kWhAnc, kWhMsk, sizeof(kWhAnc), [&](uint32_t i) -> bool {
                if (i + 0x50u <= ts &&
                    text[i + 15u] == 0x4Cu && text[i + 16u] == 0x8Bu && text[i + 17u] == 0xE9u &&
                    text[i + 0x1Cu] == 0x44u && text[i + 0x1Du] == 0x8Bu && text[i + 0x1Eu] == 0x81u &&
                    text[i + 0x1Fu] == 0x58u && text[i + 0x20u] == 0x0Au) {
                    if (wh_hit != 0u) { wh_hit = 0u; return false; }
                    wh_hit = tv + i;
                }
                return true;
            });
            if (wh_hit) {
                out.rva_ship_wep_hangar_fn = wh_hit;
                const uint8_t* p = pe.RvaToPtr(wh_hit, 0x58u);
                if (p && p[0x49u] == 0x48u && p[0x4Au] == 0x8Bu && p[0x4Bu] == 0x15u) {
                    out.rva_fleet_pool_ptr = DecodeRel32Target(pe, wh_hit + 8u, 3u, 7u, false);
                    out.rva_null_fleet_ptr = DecodeRel32Target(pe, wh_hit + 0x49u, 3u, 7u, false);
                }
            }
            (void)kWh;
        }

        // CollectFleetAuraSources O(S^2) inner dedup scan (0x00EADC96)
        {
            static constexpr uint8_t kAuraScan[35] = {
                0x33u, 0xC0u, 0x41u, 0x8Bu, 0x55u, 0x44u, 0x85u, 0xD2u, 0x7Eu, 0x1Du,
                0x49u, 0x8Bu, 0x4Du, 0x38u, 0x39u, 0x19u, 0x74u, 0x0Cu, 0xFFu, 0xC0u,
                0x48u, 0x83u, 0xC1u, 0x04u, 0x3Bu, 0xC2u, 0x7Cu, 0xF2u, 0xEBu, 0x09u,
                0x83u, 0xF8u, 0xFFu, 0x0Fu, 0x85u
            };
            const uint32_t ahit = find_unique(kAuraScan, sizeof(kAuraScan));
            if (ahit) {
                const uint8_t* p = pe.RvaToPtr(ahit, 40u);
                if (p) {
                    int32_t dup_rel = 0;
                    std::memcpy(&dup_rel, p + 35u, 4u);
                    out.rva_aura_arr30_scan_site = ahit;
                    out.rva_aura_arr30_new_tgt   = ahit + 39u; // 0x00EADCBD
                    out.rva_aura_arr30_dup_tgt   = static_cast<uint32_t>(static_cast<int64_t>(ahit + 39u) + dup_rel);
                }
            }
        }

        // CModifier::CopyScaled (0x002D72A0) + reserve helpers
        {
            static constexpr uint8_t kCs[33] = {
                0x48u, 0x89u, 0x54u, 0x24u, 0x10u, 0x53u, 0x55u, 0x56u, 0x57u, 0x41u, 0x54u, 0x41u, 0x56u, 0x41u, 0x57u,
                0x48u, 0x83u, 0xECu, 0x50u, 0x0Fu, 0xB6u, 0x82u, 0xB0u, 0x00u, 0x00u, 0x00u, 0x4Cu, 0x8Bu, 0xF9u,
                0x88u, 0x81u, 0xB0u, 0x00u
            };
            const uint32_t cshit = find_unique(kCs, sizeof(kCs));
            if (cshit) {
                const uint8_t* p = pe.RvaToPtr(cshit, 0x98u);
                if (p && p[0x7Cu] == 0xE8u && p[0x8Fu] == 0xE8u) {
                    out.rva_cmod_copy_scaled_fn = cshit;
                    out.rva_cmod_res_keys_fn    = DecodeRel32Target(pe, cshit + 0x7Cu, 1u, 5u, true);
                    out.rva_cmod_res_vals_fn    = DecodeRel32Target(pe, cshit + 0x8Fu, 1u, 5u, true);
                }
            }
        }

        // CCountry::GetOpinionOf (0x007D4400) via unique call site to CalcOpinion
        {
            static constexpr uint8_t kOp[36] = {
                0xC7u, 0x44u, 0x24u, 0x28u, 0x04u, 0x00u, 0x00u, 0x00u,
                0x89u, 0x44u, 0x24u, 0x30u, 0x4Cu, 0x89u, 0x64u, 0x24u, 0x34u,
                0x4Cu, 0x89u, 0x64u, 0x24u, 0x3Cu, 0x4Du, 0x8Bu, 0xCFu,
                0x4Cu, 0x8Du, 0x44u, 0x24u, 0x20u, 0x48u, 0x8Bu, 0xD6u, 0x49u, 0x8Bu, 0xCEu
            };
            const uint32_t ohit = find_unique(kOp, sizeof(kOp));
            if (ohit) {
                out.rva_get_opinion_of_fn = ResolveRootFunctionRva(pe, ohit);
            }
        }

        // CCountry::UpdateCasusBelli (0x0076F440 loop entry + 0x0076F542 dedup scan)
        {
            static constexpr uint8_t kCbEntry[24] = {
                0x48u, 0x8Bu, 0x42u, 0x58u, 0x48u, 0x8Bu, 0x3Cu, 0x01u, 0x48u, 0x89u, 0x7Du, 0x48u,
                0x80u, 0x7Du, 0x01u, 0x00u, 0x74u, 0x0Du, 0x48u, 0x3Bu, 0xBDu, 0xC0u, 0x03u, 0x00u
            };
            const uint32_t ehit = find_unique(kCbEntry, sizeof(kCbEntry));
            if (ehit) {
                const uint8_t* p = pe.RvaToPtr(ehit, 0x1F0u);
                if (p && p[0x1DFu] == 0x0Fu && p[0x1E0u] == 0x8Cu && p[0x1E5u] == 0x48u) {
                    out.rva_cb_loop_entry_site = ehit;
                    out.rva_cb_loop_exit_tgt   = ehit + 0x1E5u; // 0x0076F625
                }
            }

            static constexpr uint8_t kCbDedup[25] = {
                0x33u, 0xC9u, 0x8Bu, 0x55u, 0x24u, 0x85u, 0xD2u, 0x7Eu, 0x21u,
                0x48u, 0x8Bu, 0x45u, 0x18u, 0x90u, 0x48u, 0x39u, 0x38u, 0x75u, 0x06u,
                0x48u, 0x39u, 0x58u, 0x08u, 0x74u, 0x0Cu
            };
            const uint32_t dhit = find_unique(kCbDedup, sizeof(kCbDedup));
            if (dhit) {
                const uint8_t* p = pe.RvaToPtr(dhit, 0x30u);
                if (p && p[0x28u] == 0x75u) {
                    const int8_t rel8 = static_cast<int8_t>(p[0x29u]);
                    out.rva_cb_dedup_site    = dhit;
                    out.rva_cb_dedup_new_tgt = dhit + 0x2Au; // 0x0076F56C
                    out.rva_cb_dedup_dup_tgt = static_cast<uint32_t>(static_cast<int64_t>(dhit + 0x2Au) + rel8);
                }
            }
        }

        // MurmurHash3_x86_32 one-shot (0x01CFDAB0) + twin 16B dirty-hash sites (0x0039F2F6 & 0x003A625F)
        {
            static constexpr uint8_t kMmh[27] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x41u, 0x8Bu, 0xD8u, 0x89u, 0x4Cu, 0x24u, 0x30u,
                0x45u, 0x8Bu, 0xC8u, 0xC7u, 0x44u, 0x24u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4Cu, 0x8Bu, 0xC2u
            };
            out.rva_mmh3_oneshot_fn = find_unique(kMmh, sizeof(kMmh));

            static constexpr uint8_t kDh[35] = {
                0x8Bu, 0x8Fu, 0x3Cu, 0x11u, 0x00u, 0x00u, 0x8Bu, 0xF1u, 0x8Bu, 0x87u, 0x9Cu, 0x02u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0x87u, 0x30u, 0x11u, 0x00u, 0x00u, 0xC1u, 0xE6u, 0x04u,
                0x89u, 0x8Fu, 0x9Cu, 0x02u, 0x00u, 0x00u, 0x44u, 0x8Bu, 0xCEu, 0x3Bu, 0xC1u
            };
            uint32_t dh_sites[2]{};
            uint32_t dh_dones[2]{};
            uint32_t dh_cnt = 0u;
            for_each_match(kDh, nullptr, sizeof(kDh), [&](uint32_t i) -> bool {
                if (i + 0x160u > ts || dh_cnt >= 2u) return dh_cnt < 2u;
                const uint32_t site = tv + i;
                const uint8_t* p = pe.RvaToPtr(site, 0x160u);
                if (p) {
                    for (uint32_t j = 0x110u; j + 10u <= 0x155u; ++j) {
                        // `or dword ptr [rdi + 0x2a0], 2` = 83 8F A0 02 00 00 02
                        if (p[j] == 0x83u && p[j + 1u] == 0x8Fu && p[j + 2u] == 0xA0u &&
                            p[j + 3u] == 0x02u && p[j + 6u] == 0x02u) {
                            dh_sites[dh_cnt] = site;
                            dh_dones[dh_cnt] = site + j + 7u;
                            ++dh_cnt;
                            break;
                        }
                    }
                }
                return dh_cnt < 2u;
            });
            if (dh_cnt == 2u) {
                out.rva_dirty_hash_site_a = dh_sites[0];
                out.rva_dirty_hash_done_a = dh_dones[0];
                out.rva_dirty_hash_site_b = dh_sites[1];
                out.rva_dirty_hash_done_b = dh_dones[1];
            }
        }

        {
            static constexpr uint8_t kSin[38] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u,
                0x48u, 0x89u, 0x74u, 0x24u, 0x20u, 0x48u, 0x89u, 0x4Cu, 0x24u, 0x08u,
                0x57u, 0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                0x4Cu, 0x8Bu, 0x02u, 0xBDu, 0x01u, 0x00u, 0x00u, 0x00u, 0x41u
            };
            out.rva_sin_taylor_fn = find_unique(kSin, sizeof(kSin));
        }

        // CFleetCombat::Update (0x00E905C0) + UpdateCombatCenter (0x00E93D20) + Vec2Div (0x003A9820)
        {
            static constexpr uint8_t kFcu[40] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u,
                0x48u, 0x89u, 0x74u, 0x24u, 0x20u, 0x57u, 0x41u, 0x54u, 0x41u, 0x55u,
                0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x83u, 0xECu, 0x50u, 0x48u, 0x8Bu,
                0xF9u, 0x48u, 0x8Bu, 0x51u, 0x78u, 0x8Bu, 0x8Au, 0x90u, 0x06u, 0x00u
            };
            out.rva_fc_update_fn = find_unique(kFcu, sizeof(kFcu));

            static constexpr uint8_t kFcc[23] = {
                0x4Cu, 0x8Bu, 0xDCu, 0x57u, 0x41u, 0x55u, 0x48u, 0x81u, 0xECu, 0x88u, 0x00u, 0x00u, 0x00u,
                0x48u, 0x63u, 0x41u, 0x1Cu, 0x48u, 0x8Bu, 0xF9u, 0x0Fu, 0x10u, 0x41u
            };
            const uint32_t fcc = find_unique(kFcc, sizeof(kFcc));
            if (fcc) {
                out.rva_fc_center_fn = fcc;
                const uint8_t* p = pe.RvaToPtr(fcc, 0x2D8u);
                if (p && p[0x2CFu] == 0xE8u) {
                    out.rva_vec2_div_fn = DecodeRel32Target(pe, fcc + 0x2CFu, 1u, 5u, true);
                }
            }
        }

        // CommitShipMovement (0x00F5D65D) + UpdateMovementParallel early-out (0x00DB994F)
        {
            static constexpr uint8_t kCsm[28] = {
                0x48u, 0x8Bu, 0x47u, 0x20u, 0x48u, 0x8Du, 0x4Fu, 0x20u, 0xFFu, 0x50u, 0x70u,
                0x84u, 0xC0u, 0x0Fu, 0x84u, 0xA8u, 0x00u, 0x00u, 0x00u,
                0x80u, 0xBFu, 0x20u, 0x13u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x84u
            };
            const uint32_t chit = find_unique(kCsm, sizeof(kCsm));
            if (chit) {
                const uint8_t* p = pe.RvaToPtr(chit, 36u);
                if (p) {
                    int32_t skip_rel = 0;
                    std::memcpy(&skip_rel, p + 15u, 4u);
                    out.rva_commit_ship_site = chit;
                    out.rva_commit_ship_skip = static_cast<uint32_t>(static_cast<int64_t>(chit + 19u) + skip_rel);
                    out.rva_commit_ship_copy = chit + 32u; // 0x00F5D67D
                }
            }

            static constexpr uint8_t kSme[28] = {
                0x48u, 0x8Bu, 0x83u, 0xB0u, 0x0Au, 0x00u, 0x00u, 0x48u, 0x89u, 0x83u, 0xD0u, 0x12u, 0x00u, 0x00u,
                0x48u, 0x8Bu, 0x83u, 0xB8u, 0x0Au, 0x00u, 0x00u, 0x48u, 0x89u, 0x83u, 0xD8u, 0x12u, 0x00u, 0x00u
            };
            const uint32_t smhit = find_unique(kSme, sizeof(kSme));
            if (smhit && smhit > 6u) {
                const uint8_t* prev = pe.RvaToPtr(smhit - 6u, 6u);
                if (prev && prev[0] == 0x0Fu && prev[1] == 0x84u) {
                    int32_t ret_rel = 0;
                    std::memcpy(&ret_rel, prev + 2u, 4u);
                    out.rva_ship_mov_early_site = smhit;
                    out.rva_ship_mov_ret_tgt    = static_cast<uint32_t>(static_cast<int64_t>(smhit) + ret_rel);
                }
            }
        }

        // ApplyMovementSerial reorder (0x00F51015)
        {
            static constexpr uint8_t kAms[17] = {
                0x48u, 0x8Bu, 0x43u, 0x08u, 0x8Bu, 0x88u, 0x68u, 0x12u, 0x00u, 0x00u,
                0x8Bu, 0xC1u, 0xC1u, 0xE8u, 0x09u, 0xA8u, 0x01u
            };
            const uint32_t mid = find_unique(kAms, sizeof(kAms));
            if (mid && mid > 0x11u) {
                const uint32_t site = mid - 0x11u;
                const uint8_t* p = pe.RvaToPtr(site, 0x2Au);
                if (p && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x49u && p[3] == 0x08u &&
                    p[4] == 0xE8u && p[11] == 0x0Fu && p[12] == 0x85u) {
                    int32_t skip_rel = 0;
                    std::memcpy(&skip_rel, p + 13u, 4u);
                    out.rva_apply_mov_site = site;
                    out.rva_apply_mov_skip = static_cast<uint32_t>(static_cast<int64_t>(site + 17u) + skip_rel);
                }
            }
        }

        // CPlanetDecision::Potential prereq loop (0x004E8865)
        {
            static constexpr uint8_t kDec[22] = {
                0x45u, 0x33u, 0xEDu, 0x44u, 0x39u, 0xAFu, 0x1Cu, 0x0Cu, 0x00u, 0x00u,
                0x0Fu, 0x84u, 0x8Au, 0x00u, 0x00u, 0x00u, 0x41u, 0x8Bu, 0xCDu, 0x89u, 0x4Du, 0x87u
            };
            const uint32_t dhit = find_unique(kDec, sizeof(kDec));
            if (dhit) {
                const uint8_t* p = pe.RvaToPtr(dhit, 0x260u);
                if (p) {
                    int32_t pass_rel = 0;
                    std::memcpy(&pass_rel, p + 12u, 4u);
                    out.rva_dec_prereq_site = dhit;
                    out.rva_dec_prereq_pass = static_cast<uint32_t>(static_cast<int64_t>(dhit + 16u) + pass_rel);
                    // Locate `xor al, al; mov rbx, [rsp+0x108]` at +0x248
                    if (p[0x248u] == 0x32u && p[0x249u] == 0xC0u) {
                        out.rva_dec_prereq_fail = dhit + 0x248u; // 0x004E8AAD
                    }
                }
            }
        }

        // COrbitTarget::IsValid (0x00F59A60) + FleetMovement tick entry (0x00F4EA20)
        {
            static constexpr uint8_t kOrb[34] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x44u, 0x0Fu, 0xB6u, 0x42u, 0x04u,
                0x48u, 0x8Bu, 0xD9u, 0x41u, 0x83u, 0xE8u, 0x01u, 0x0Fu, 0x84u, 0xF5u, 0x00u, 0x00u, 0x00u,
                0x41u, 0x83u, 0xE8u, 0x01u, 0x0Fu, 0x84u, 0xA2u, 0x00u, 0x00u, 0x00u
            };
            out.rva_orbit_is_valid_fn = find_unique(kOrb, sizeof(kOrb));

            static constexpr uint8_t kFme[37] = {
                0x48u, 0x89u, 0x54u, 0x24u, 0x10u, 0x48u, 0x89u, 0x4Cu, 0x24u, 0x08u,
                0x55u, 0x53u, 0x56u, 0x57u, 0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                0x48u, 0x81u, 0xECu, 0xA8u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x6Cu, 0x24u, 0x30u,
                0x4Cu, 0x63u, 0x3Du
            };
            out.rva_fleet_mov_entry_fn = find_unique(kFme, sizeof(kFme));
        }

        // 2D CPdxArray copy (0x00463E90), 0x0E8ED70 cloak skip (0x00E8F0B5), 0x07BC250 surveyed scan (0x007BC2EA)
        {
            static constexpr uint8_t kA2d[26] = {
                0x40u, 0x55u, 0x56u, 0x41u, 0x55u, 0x48u, 0x83u, 0xECu, 0x30u,
                0x49u, 0x8Bu, 0xF0u, 0x4Cu, 0x8Bu, 0xEAu, 0x48u, 0x8Bu, 0xE9u,
                0x48u, 0x3Bu, 0xCAu, 0x0Fu, 0x84u, 0xD5u, 0x00u, 0x00u
            };
            out.rva_arr2d_copy_fn = find_unique(kA2d, sizeof(kA2d));

            static constexpr uint8_t kE8c[16] = {
                0x49u, 0x8Du, 0x8Cu, 0x24u, 0x68u, 0x17u, 0x00u, 0x00u,
                0x48u, 0x8Bu, 0x44u, 0x24u, 0x40u, 0x8Bu, 0x50u, 0x08u
            };
            uint32_t e8hit = 0u;
            for_each_match(kE8c, nullptr, sizeof(kE8c), [&](uint32_t i) -> bool {
                if (i + 0x28u <= ts && text[i + 16u] == 0xE8u && text[i + 23u] == 0x41u &&
                    text[i + 24u] == 0x8Bu && text[i + 25u] == 0x8Eu && text[i + 26u] == 0x68u &&
                    text[i + 27u] == 0x12u) {
                    if (e8hit != 0u) { e8hit = 0u; return false; }
                    e8hit = tv + i;
                }
                return true;
            });
            if (e8hit) {
                const uint8_t* p = pe.RvaToPtr(e8hit, 0x30u);
                if (p && p[0x24u] == 0x74u) {
                    const int8_t rel8 = static_cast<int8_t>(p[0x25u]);
                    out.rva_e8ed70_cloak_site = e8hit;
                    out.rva_e8ed70_cloak_skip = static_cast<uint32_t>(static_cast<int64_t>(e8hit + 0x26u) + rel8);
                }
            }

            static constexpr uint8_t kVss[29] = {
                0x49u, 0x8Bu, 0x47u, 0x18u, 0x33u, 0xD2u, 0x44u, 0x8Bu, 0x4Bu, 0x08u,
                0x48u, 0x8Bu, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x63u, 0x48u, 0x5Cu,
                0x85u, 0xC9u, 0x7Eu, 0x2Cu, 0x48u, 0x8Bu, 0x40u, 0x50u
            };
            static constexpr uint8_t kVssM[29] = {
                1,1,1,1,1,1,1,1,1,1,
                1,1,1,0,0,1,1,1,1,1,1,
                1,1,1,1,1,1,1,1
            };
            const uint32_t vhit = find_masked(kVss, kVssM, sizeof(kVss));
            if (vhit) {
                const uint8_t* p = pe.RvaToPtr(vhit, 0x4Au);
                if (p && p[0x40u] == 0x41u && p[0x41u] == 0xC6u && p[0x44u] == 0x01u) {
                    out.rva_vis_sys_scan_site = vhit;
                    out.rva_vis_sys_scan_hit  = vhit + 0x40u; // 0x007BC32A
                    out.rva_vis_sys_scan_miss = vhit + 0x45u; // 0x007BC32F
                }
            }
        }

        // Extended Gameplay Engine & Save/Load/Startup IO Cluster (0-RVA)

        // g_FleetCombatTargetCache empty-insert skip, pre-reserve skip, 0x02EE140 miss fast-path, SObj0xAA move-ctor
        {
            static constexpr uint8_t kFcIns[20] = {
                0x41u, 0x8Bu, 0xC0u, 0xC1u, 0xE8u, 0x08u, 0x0Fu, 0xB6u, 0xC8u, 0x41u,
                0x0Fu, 0xB6u, 0xC0u, 0x35u, 0xC5u, 0x9Du, 0x1Cu, 0x81u, 0x69u, 0xC0u
            };
            uint32_t ins_hit = 0u;
            for_each_match(kFcIns, nullptr, sizeof(kFcIns), [&](uint32_t i) -> bool {
                if (i >= 11u && i + 28u <= ts &&
                    text[i - 11u] == 0x44u && text[i - 10u] == 0x8Bu &&
                    text[i - 9u] == 0x43u && text[i - 8u] == 0x30u &&
                    text[i - 7u] == 0x44u && text[i - 6u] == 0x89u && text[i - 5u] == 0x85u) {
                    if (ins_hit != 0u) { ins_hit = 0u; return false; }
                    ins_hit = tv + i - 11u;
                }
                return true;
            });
            if (ins_hit) {
                const uint8_t* p = pe.RvaToPtr(ins_hit, 0x168u);
                if (p && p[0x6Eu] == 0x75u && p[0xA1u] == 0x48u && p[0x15Au] == 0x48u && p[0x15Bu] == 0xFFu && p[0x15Cu] == 0xC7u) {
                    out.rva_fc_cache_skip_site = ins_hit;
                    out.rva_fc_cache_dtor_tgt  = ins_hit + 0xA1u;  // 0x002EF11E
                    out.rva_fc_cache_next_tgt  = ins_hit + 0x15Au; // 0x002EF1D7
                }
            }

            // Pre-reserve jle at 0x002EEF03 (preceded by `44 3B C0 7E 0E 8B D1 48 8D 0D`)
            static constexpr uint8_t kPrHead[10] = {
                0x44u, 0x3Bu, 0xC0u, 0x7Eu, 0x0Eu, 0x8Bu, 0xD1u, 0x48u, 0x8Du, 0x0Du
            };
            uint32_t pr_hit = 0u;
            for_each_match(kPrHead, nullptr, sizeof(kPrHead), [&](uint32_t i) -> bool {
                if (i + 36u <= ts &&
                    text[i + 14u] == 0xE8u && text[i + 19u] == 0x48u &&
                    text[i + 20u] == 0x8Bu && text[i + 21u] == 0xFEu && text[i + 22u] == 0x4Cu &&
                    text[i + 23u] == 0x8Du && text[i + 24u] == 0x25u && text[i + 29u] == 0x4Cu &&
                    text[i + 30u] == 0x8Bu && text[i + 31u] == 0x7Cu && text[i + 32u] == 0x24u) {
                    if (pr_hit != 0u) { pr_hit = 0u; return false; }
                    pr_hit = tv + i + 3u;
                }
                return true;
            });
            out.rva_fc_cache_preres_site = pr_hit;

            // 0x002EE3BF cache-miss static empty branch in 0x002EE140
            static constexpr uint8_t kMissHead[18] = {
                0x0Fu, 0x57u, 0xC0u, 0x33u, 0xC0u, 0x0Fu, 0x11u, 0x44u, 0x24u, 0x20u,
                0x48u, 0x89u, 0x44u, 0x24u, 0x30u, 0x48u, 0x8Du, 0x0Du
            };
            static constexpr uint8_t kMissTail[18] = {
                0x48u, 0x89u, 0x4Cu, 0x24u, 0x20u, 0x33u, 0xDBu, 0x48u, 0x89u, 0x5Cu,
                0x24u, 0x28u, 0x89u, 0x5Cu, 0x24u, 0x30u, 0x0Fu, 0x11u
            };
            uint32_t m_hit = 0u;
            for_each_match(kMissHead, nullptr, sizeof(kMissHead), [&](uint32_t i) -> bool {
                if (i + 40u <= ts && std::memcmp(text + i + 22u, kMissTail, sizeof(kMissTail)) == 0) {
                    if (m_hit != 0u) { m_hit = 0u; return false; }
                    m_hit = tv + i;
                }
                return true;
            });
            out.rva_ship_upd_miss_site = m_hit;

            // SObj0xAA move-ctor (0x0034E7F0)
            static constexpr uint8_t kMcHead[33] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x74u, 0x24u, 0x10u,
                0x48u, 0x89u, 0x7Cu, 0x24u, 0x18u, 0x4Cu, 0x89u, 0x74u, 0x24u, 0x20u,
                0x55u, 0x48u, 0x8Bu, 0xECu, 0x48u, 0x83u, 0xECu, 0x30u, 0x45u, 0x33u,
                0xF6u, 0x48u, 0x8Du
            };
            static constexpr uint8_t kMcTail[24] = {
                0x48u, 0x89u, 0x31u, 0x48u, 0x8Bu, 0xDAu, 0x4Cu, 0x89u, 0x71u, 0x08u,
                0x48u, 0x8Bu, 0xF9u, 0x4Cu, 0x89u, 0x71u, 0x10u, 0x48u, 0x8Bu, 0xCBu,
                0x48u, 0x8Bu, 0x02u, 0x48u
            };
            uint32_t mc_hit = 0u;
            for_each_match(kMcHead, nullptr, sizeof(kMcHead), [&](uint32_t i) -> bool {
                if (i + 64u <= ts && text[i + 33u] == 0x35u &&
                    std::memcmp(text + i + 38u, kMcTail, sizeof(kMcTail)) == 0) {
                    if (mc_hit != 0u) { mc_hit = 0u; return false; }
                    mc_hit = tv + i;
                }
                return true;
            });
            out.rva_sobj_aa_movector = mc_hit;
        }

        // WorkerLoop unconditional wake site (0x01CFCB00)
        {
            static constexpr uint8_t kWlw[34] = {
                0x41u, 0x8Bu, 0xC5u, 0xF0u, 0x0Fu, 0xC1u, 0x85u, 0x80u, 0x00u, 0x00u, 0x00u,
                0xFFu, 0xC0u, 0x83u, 0xF8u, 0x01u, 0x75u, 0x14u, 0x8Bu, 0x85u, 0xC0u, 0x00u,
                0x00u, 0x00u, 0x85u, 0xC0u, 0x75u, 0x0Au, 0x33u, 0xD2u, 0x48u, 0x8Bu, 0xCDu, 0xE8u
            };
            out.rva_worker_loop_wake_site = find_unique(kWlw, sizeof(kWlw));
        }

        // CCheckModifierValueTrigger::GetValue (0x01B1C2B0) + CEventScope::GetModifierHolder (0x00429660)
        {
            static constexpr uint8_t kCmv1[25] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x74u, 0x24u, 0x10u,
                0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0xF1u, 0x49u, 0x8Bu,
                0xF8u, 0x48u, 0x8Bu, 0xCAu, 0xE8u
            };
            static constexpr uint8_t kCmv2[23] = {
                0x48u, 0x8Bu, 0xC8u, 0x48u, 0x8Bu, 0xD8u, 0x48u, 0x8Bu, 0x10u, 0xFFu,
                0x52u, 0x78u, 0x84u, 0xC0u, 0x74u, 0x2Cu, 0x44u, 0x8Bu, 0x86u, 0x50u,
                0x04u, 0x00u, 0x00u
            };
            uint32_t cmv_hit = 0u;
            for_each_match(kCmv1, nullptr, sizeof(kCmv1), [&](uint32_t i) -> bool {
                if (i + 54u <= ts && text[i + 24u] == 0xE8u &&
                    std::memcmp(text + i + 29u, kCmv2, sizeof(kCmv2)) == 0) {
                    if (cmv_hit != 0u) { cmv_hit = 0u; return false; }
                    cmv_hit = tv + i;
                }
                return true;
            });
            if (cmv_hit) {
                out.rva_check_mod_val_trig_fn = cmv_hit;
                out.rva_get_mod_holder_fn     = DecodeRel32Target(pe, cmv_hit + 24u, 1u, 5u, true);
            }
        }

        // CScopeSwitchTrigger::Evaluate ErrorLog site (0x01AF74AC -> 0x01AF768D)
        {
            static constexpr uint8_t kSse1[32] = {
                0x48u, 0x8Du, 0x59u, 0x50u, 0x4Cu, 0x8Bu, 0xCBu, 0x48u, 0x83u, 0x7Bu,
                0x18u, 0x10u, 0x72u, 0x03u, 0x4Cu, 0x8Bu, 0x0Bu, 0x4Du, 0x8Bu, 0xC6u,
                0x48u, 0x8Du, 0x95u, 0xC0u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0x89u,
                0xC8u, 0x00u
            };
            static constexpr uint8_t kSse2[14] = {
                0x48u, 0x8Bu, 0x87u, 0xC8u, 0x00u, 0x00u, 0x00u,
                0x80u, 0xB8u, 0x99u, 0x01u, 0x00u, 0x00u, 0x00u
            };
            uint32_t sse_hit = 0u;
            for_each_match(kSse1, nullptr, 17u, [&](uint32_t i) -> bool {
                if (i + 0x70u <= ts && text[i + 0x4Fu] == 0x48u && text[i + 0x5Du] == 0x0Fu &&
                    text[i + 0x5Eu] == 0x85u &&
                    (text[i + 17u] & 0xFEu) == 0x4Cu &&
                    std::memcmp(text + i + 18u, kSse1 + 18u, sizeof(kSse1) - 18u) == 0 &&
                    std::memcmp(text + i + 0x4Fu, kSse2, sizeof(kSse2)) == 0) {
                    if (sse_hit != 0u) { sse_hit = 0u; return false; }
                    sse_hit = tv + i + 0x4Fu;
                }
                return true;
            });
            if (sse_hit) {
                const uint8_t* p = pe.RvaToPtr(sse_hit, 24u);
                if (p && p[14] == 0x0Fu && p[15] == 0x85u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + 16u, 4u);
                    out.rva_scope_switch_err_site = sse_hit;
                    out.rva_scope_switch_err_skip = static_cast<uint32_t>(static_cast<int64_t>(sse_hit + 20u) + rel);
                }
            }
        }

        // CModifierChildren::Clear (0x002D8330) + CopyChildren (0x002D7A10) + g_NullSource + CPooledModifier vtable
        {
            static constexpr uint8_t kClr[43] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x10u,
                0x48u, 0x89u, 0x74u, 0x24u, 0x18u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xEAu, 0x48u, 0x8Bu, 0xF1u, 0x48u, 0x8Bu, 0x59u, 0x08u,
                0x48u, 0x63u, 0x41u, 0x14u, 0x48u, 0x8Bu, 0xF8u, 0x48u, 0xC1u, 0xE7u,
                0x05u, 0x48u, 0x03u
            };
            const uint32_t clr_hit = find_unique(kClr, sizeof(kClr));
            if (clr_hit) {
                out.rva_cmod_children_clear_fn = clr_hit;
                const uint8_t* p = pe.RvaToPtr(clr_hit, 0x60u);
                if (p && p[0x52u] == 0x48u && p[0x53u] == 0x8Du && p[0x54u] == 0x2Du) {
                    out.rva_cmod_null_source_ptr = DecodeRel32Target(pe, clr_hit + 0x52u, 3u, 7u, false);
                }
            }

            static constexpr uint8_t kCpy[35] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u,
                0x56u, 0x57u, 0x41u, 0x56u, 0x48u, 0x83u, 0xECu, 0x50u, 0x49u, 0x8Bu,
                0xE8u, 0x48u, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0xF1u, 0x8Bu, 0x52u, 0x14u,
                0x85u, 0xD2u, 0x0Fu, 0x84u, 0xB2u
            };
            const uint32_t cpy_hit = find_unique(kCpy, sizeof(kCpy));
            if (cpy_hit) {
                const uint8_t* p = pe.RvaToPtr(cpy_hit, 0x35u);
                if (p && p[0x26u] == 0xE8u) {
                    out.rva_cmod_children_copy_fn    = cpy_hit;
                    out.rva_cmod_children_reserve_fn = DecodeRel32Target(pe, cpy_hit + 0x26u, 1u, 5u, true);
                }
            }

            // CPooledModifier vtable: unique vtable in .rdata whose slot +0x58 == CPooledMod::Release (calls rva_cmod_children_clear_fn)
            if (out.rva_cmod_children_clear_fn && pe.rdata.ptr) {
                static constexpr uint8_t kRel[25] = {
                    0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0xD9u,
                    0xB8u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xF0u, 0x0Fu, 0xC1u, 0x81u,
                    0xB8u, 0x00u, 0x00u, 0x00u, 0x83u, 0xF8u, 0x01u
                };
                const uint32_t rel_fn = find_unique(kRel, sizeof(kRel));
                if (rel_fn) {
                    const uint64_t target_va = pe.image_base + rel_fn;
                    const uint8_t* rd = pe.rdata.ptr;
                    const uint32_t rsz = pe.rdata.SpanSize();
                    uint32_t vt_hit = 0u;
                    for (uint32_t off = 0x58u; off + 8u <= rsz; off += 8u) {
                        uint64_t v = 0ULL;
                        std::memcpy(&v, rd + off, 8u);
                        if (v == target_va) {
                            const uint32_t cand = pe.rdata.va + off - 0x58u;
                            if (vt_hit != 0u) { vt_hit = 0u; break; }
                            vt_hit = cand;
                        }
                    }
                    out.rva_pooled_mod_vtable = vt_hit;
                }
            }
        }

        // CCountry::ExpandSensorBFS (0x00834BA0) + InsertAt + BypassPool + 8 bypass helpers
        {
            static constexpr uint8_t kBfs[45] = {
                0x44u, 0x88u, 0x4Cu, 0x24u, 0x20u, 0x4Cu, 0x89u, 0x44u, 0x24u, 0x18u,
                0x48u, 0x89u, 0x4Cu, 0x24u, 0x08u, 0x53u, 0x55u, 0x56u, 0x57u, 0x41u,
                0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x83u, 0xECu,
                0x78u, 0x0Fu, 0x29u, 0x74u, 0x24u, 0x60u, 0x49u, 0x8Bu, 0xD8u, 0x4Cu,
                0x8Bu, 0xEAu, 0x48u, 0x8Bu, 0x12u
            };
            const uint32_t bfs = find_unique(kBfs, sizeof(kBfs));
            if (bfs) {
                const uint8_t* p = pe.RvaToPtr(bfs, 0x600u);
                if (p && p[0xA1u] == 0xE8u && p[0x39Eu] == 0x48u && p[0x3C3u] == 0x48u &&
                    p[0x457u] == 0xE8u && p[0x470u] == 0xE8u && p[0x4BDu] == 0xE8u &&
                    p[0x4CBu] == 0xE8u && p[0x4F9u] == 0xE8u && p[0x50Eu] == 0xE8u &&
                    p[0x52Fu] == 0xE8u && p[0x542u] == 0xE8u) {
                    out.rva_expand_sensor_bfs_fn = bfs;
                    out.rva_sensor_out_insert_fn = DecodeRel32Target(pe, bfs + 0xA1u,  1u, 5u, true);
                    out.rva_bypass_pool_ptr      = DecodeRel32Target(pe, bfs + 0x39Eu, 3u, 7u, false);
                    out.rva_null_bypass_ptr      = DecodeRel32Target(pe, bfs + 0x3C3u, 3u, 7u, false);
                    out.rva_bfs_bypass_fn1       = DecodeRel32Target(pe, bfs + 0x457u, 1u, 5u, true);
                    out.rva_bfs_bypass_fn2       = DecodeRel32Target(pe, bfs + 0x470u, 1u, 5u, true);
                    out.rva_bfs_bypass_fn3       = DecodeRel32Target(pe, bfs + 0x4BDu, 1u, 5u, true);
                    out.rva_bfs_bypass_fn4       = DecodeRel32Target(pe, bfs + 0x4CBu, 1u, 5u, true);
                    out.rva_bfs_bypass_fn5       = DecodeRel32Target(pe, bfs + 0x4F9u, 1u, 5u, true);
                    out.rva_bfs_bypass_fn6       = DecodeRel32Target(pe, bfs + 0x50Eu, 1u, 5u, true);
                    out.rva_bfs_bypass_fn7       = DecodeRel32Target(pe, bfs + 0x52Fu, 1u, 5u, true);
                    out.rva_bfs_bypass_fn8       = DecodeRel32Target(pe, bfs + 0x542u, 1u, 5u, true);
                }
            }
        }

        // CTechnology::CanResearch (0x0085B090) + 5 pure callees
        {
            static constexpr uint8_t kTcr1[7]  = {0x49u, 0x8Bu, 0xD5u, 0x48u, 0x8Bu, 0xCEu, 0xE8u};
            static constexpr uint8_t kTcr2[14] = {
                0x41u, 0xB7u, 0x01u, 0x48u, 0x8Bu, 0xD6u, 0x49u, 0x8Du, 0x8Du, 0xA0u, 0x1Au, 0x00u, 0x00u, 0xE8u
            };
            uint32_t tcr_mid = 0u;
            for_each_match(kTcr1, nullptr, sizeof(kTcr1), [&](uint32_t i) -> bool {
                if (i + 48u <= ts && text[i + 19u] == 0x41u &&
                    text[i + 37u] == 0x84u && text[i + 38u] == 0xC0u && text[i + 39u] == 0x74u && text[i + 40u] == 0x5Bu &&
                    std::memcmp(text + i + 19u, kTcr2, sizeof(kTcr2)) == 0) {
                    if (tcr_mid != 0u) { tcr_mid = 0u; return false; }
                    tcr_mid = tv + i;
                }
                return true;
            });
            if (tcr_mid) {
                const uint32_t root = ResolveRootFunctionRva(pe, tcr_mid);
                if (root && tcr_mid > root) {
                    const uint8_t* p = pe.RvaToPtr(tcr_mid, 0x180u);
                    if (p && p[0x91u] == 0xE8u && p[0x13Eu] == 0xE8u && p[0x165u] == 0xE8u) {
                        out.rva_tech_can_res_full_fn = root;
                        out.rva_tech_check_pot_fn    = DecodeRel32Target(pe, tcr_mid + 0x06u,  1u, 5u, true);
                        out.rva_tech_in_queue_fn     = DecodeRel32Target(pe, tcr_mid + 0x20u,  1u, 5u, true);
                        out.rva_tech_already_res_fn  = DecodeRel32Target(pe, tcr_mid + 0x91u,  1u, 5u, true);
                        out.rva_tech_has_prereqs_fn  = DecodeRel32Target(pe, tcr_mid + 0x13Eu, 1u, 5u, true);
                        out.rva_tech_has_tier_fn     = DecodeRel32Target(pe, tcr_mid + 0x165u, 1u, 5u, true);
                    }
                }
            }
        }

        // 8 EconCategory twins (16 Site A/B + 8 Site C = 24 scans) + sibling 0x0464180 (0x04641CE)
        {
            static constexpr uint8_t kAb[15] = {
                0x33u, 0xDBu, 0x49u, 0x63u, 0x46u, 0x1Cu, 0x48u, 0x85u, 0xC0u, 0x7Eu,
                0x00u, 0x49u, 0x8Bu, 0x4Eu, 0x10u
            };
            static constexpr uint8_t kAbM[15] = {
                1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
                0u, 1u, 1u, 1u, 1u
            };
            uint32_t ab_cnt = 0u;
            for_each_match(kAb, kAbM, sizeof(kAb), [&](uint32_t i) -> bool {
                if (i + 26u > ts || ab_cnt >= kMaxEconTwinAbSites) return ab_cnt < kMaxEconTwinAbSites;
                const uint32_t cmp_off = (text[i + 15u] == 0x90u) ? 16u : 15u;
                if (text[i + cmp_off] == 0x39u && text[i + cmp_off + 1u] == 0x34u &&
                    text[i + cmp_off + 2u] == 0x99u && text[i + cmp_off + 3u] == 0x0Fu &&
                    text[i + cmp_off + 4u] == 0x84u) {
                    out.econ_twin_ab_sites[ab_cnt++] = tv + i;
                }
                return ab_cnt < kMaxEconTwinAbSites;
            });
            out.econ_twin_ab_count = ab_cnt;

            static constexpr uint8_t kTwinC[19] = {
                0x33u, 0xC0u, 0x49u, 0x63u, 0x4Eu, 0x1Cu, 0x48u, 0x85u, 0xC9u, 0x0Fu, 0x8Eu,
                0u, 0u, 0u, 0u, 0x49u, 0x8Bu, 0x56u, 0x10u
            };
            static constexpr uint8_t kTwinCM[19] = {
                1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
                0u, 0u, 0u, 0u, 1u, 1u, 1u, 1u
            };
            uint32_t c_cnt = 0u;
            for_each_match(kTwinC, kTwinCM, sizeof(kTwinC), [&](uint32_t i) -> bool {
                if (i + 34u > ts || c_cnt >= kMaxEconTwinCSites) return c_cnt < kMaxEconTwinCSites;
                bool ok = false;
                for (uint32_t pad = 0u; pad <= 8u; ++pad) {
                    const uint32_t co = 19u + pad;
                    if (text[i + co] == 0x39u && text[i + co + 1u] == 0x34u &&
                        text[i + co + 2u] == 0x82u && text[i + co + 3u] == 0x0Fu &&
                        text[i + co + 4u] == 0x84u) {
                        ok = true;
                        break;
                    }
                }
                if (ok) out.econ_twin_c_sites[c_cnt++] = tv + i;
                return c_cnt < kMaxEconTwinCSites;
            });
            out.econ_twin_c_count = c_cnt;

            // Sibling 0x0464180 (0x04641CE)
            static constexpr uint8_t kSib[22] = {
                0x4Cu, 0x69u, 0xF0u, 0x38u, 0x01u, 0x00u, 0x00u,
                0x4Eu, 0x03u, 0xB4u, 0xD1u, 0x10u, 0x01u, 0x00u, 0x00u,
                0x49u, 0x63u, 0xBEu, 0x34u, 0x01u, 0x00u, 0x00u
            };
            uint32_t sib_hit = 0u;
            for_each_match(kSib, nullptr, sizeof(kSib), [&](uint32_t i) -> bool {
                if (i + 0x48u <= ts && text[i + 22u] == 0x8Bu && text[i + 23u] == 0xC3u &&
                    text[i + 24u] == 0x41u && text[i + 25u] == 0x8Bu && text[i + 26u] == 0x48u &&
                    text[i + 27u] == 0x1Cu && text[i + 28u] == 0x85u && text[i + 29u] == 0xC9u &&
                    text[i + 30u] == 0x0Fu && text[i + 31u] == 0x8Eu) {
                    if (sib_hit != 0u) { sib_hit = 0u; return false; }
                    sib_hit = tv + i + 22u;
                }
                return true;
            });
            if (sib_hit) {
                const uint8_t* p = pe.RvaToPtr(sib_hit, 0x30u);
                if (p && p[8] == 0x0Fu && p[9] == 0x8Eu) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + 10u, 4u);
                    out.rva_econ_trig_sib_site = sib_hit;
                    out.rva_econ_trig_sib_hit  = sib_hit + 0x26u; // 0x04641F4
                    out.rva_econ_trig_sib_miss = static_cast<uint32_t>(static_cast<int64_t>(sib_hit + 14u) + rel);
                }
            }
        }

        // 0x17CA630 (ParallelEconResourceReduce) 6 unguarded zero-skip atomic sites
        {
            static constexpr uint8_t kA0[36] = {
                0x4Fu, 0x8Bu, 0x04u, 0xD0u, 0x49u, 0x8Bu, 0x01u, 0x90u, 0x66u, 0x0Fu, 0x1Fu, 0x44u,
                0x00u, 0x00u, 0x48u, 0x85u, 0xC0u, 0x7Eu, 0x17u, 0x48u, 0x8Bu, 0xC8u, 0x4Cu, 0x3Bu,
                0xC0u, 0x49u, 0x0Fu, 0x4Cu, 0xC8u, 0x48u, 0x8Bu, 0xD0u, 0x48u, 0x2Bu, 0xD1u, 0xF0u
            };
            out.rva_econ_red_cmpxchg_site = find_unique(kA0, sizeof(kA0));

            static constexpr uint8_t kA1[35] = {
                0x49u, 0x8Bu, 0x4Cu, 0x32u, 0x08u, 0x4Eu, 0x8Du, 0x04u, 0xC9u, 0x48u, 0x8Bu, 0x0Cu,
                0x3Bu, 0x48u, 0x8Bu, 0x11u, 0x48u, 0x8Bu, 0x0Cu, 0xC2u, 0xF0u, 0x49u, 0x0Fu, 0xC1u,
                0x08u, 0x45u, 0x8Du, 0x49u, 0x01u, 0x48u, 0xFFu, 0xC0u, 0x49u, 0x3Bu, 0xC3u
            };
            if (const uint32_t h = find_unique(kA1, sizeof(kA1))) out.rva_econ_red_xadd_0 = h + 0x10u;

            static constexpr uint8_t kA2[38] = {
                0x49u, 0x8Bu, 0x44u, 0x00u, 0x08u, 0x4Au, 0x8Du, 0x14u, 0xC8u, 0x48u, 0x8Bu, 0x85u,
                0x00u, 0x01u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0x08u, 0x4Au, 0x8Bu, 0x04u, 0xC1u, 0xF0u,
                0x48u, 0x0Fu, 0xC1u, 0x02u, 0x45u, 0x8Du, 0x49u, 0x01u, 0x49u, 0xFFu, 0xC0u, 0x4Du,
                0x3Bu, 0xC3u
            };
            static constexpr uint8_t kA2M[38] = {
                1,1,1,0,1,1,1,1,1,1,1,1,
                0,1,1,1,1,1,1,1,1,1,1,1,
                1,1,1,1,1,1,1,1,1,1,1,1,
                1,1
            };
            if (const uint32_t h = find_masked(kA2, kA2M, sizeof(kA2))) out.rva_econ_red_xadd_1 = h + 0x13u;

            static constexpr uint8_t kA3[38] = {
                0x48u, 0x63u, 0x45u, 0x00u, 0x48u, 0x8Du, 0x0Cu, 0x40u, 0x48u, 0x8Bu, 0x45u, 0x10u,
                0x48u, 0x8Bu, 0x40u, 0x20u, 0x48u, 0x8Du, 0x14u, 0xC8u, 0x48u, 0x8Bu, 0x45u, 0x28u,
                0x48u, 0x63u, 0x48u, 0x08u, 0x48u, 0x8Bu, 0x42u, 0x08u, 0xF0u, 0x4Cu, 0x0Fu, 0xC1u,
                0x04u, 0xC8u
            };
            static constexpr uint8_t kA3M[38] = {
                1,1,1,0,1,1,1,1,1,1,1,1,
                1,1,1,1,1,1,1,1,1,1,1,1,
                1,1,1,1,1,1,1,1,1,1,1,1,
                1,1
            };
            if (const uint32_t h = find_masked(kA3, kA3M, sizeof(kA3))) out.rva_econ_red_xadd_2 = h + 0x20u;

            static constexpr uint8_t kA4[30] = {
                0x4Cu, 0x8Bu, 0x55u, 0x10u, 0x49u, 0x8Bu, 0x42u, 0x20u, 0x48u, 0x8Du, 0x14u, 0xC8u,
                0x48u, 0x8Bu, 0x75u, 0x28u, 0x48u, 0x63u, 0x4Eu, 0x08u, 0x48u, 0x8Bu, 0x42u, 0x08u,
                0xF0u, 0x48u, 0x0Fu, 0xC1u, 0x1Cu, 0xC8u
            };
            if (const uint32_t h = find_unique(kA4, sizeof(kA4))) out.rva_econ_red_xadd_3 = h + 0x18u;

            static constexpr uint8_t kA5[27] = {
                0x49u, 0x8Bu, 0x54u, 0x24u, 0x20u, 0x48u, 0x63u, 0x4Eu, 0x08u, 0x48u, 0x8Bu, 0x44u,
                0x00u, 0x08u, 0xF0u, 0x48u, 0x0Fu, 0xC1u, 0x00u, 0xC8u, 0x48u, 0x8Du, 0x8Du, 0x00u,
                0x03u, 0x00u, 0x00u
            };
            static constexpr uint8_t kA5M[27] = {
                1,1,1,1,1,1,1,1,1,1,1,1,
                0,1,1,1,1,1,0,1,1,1,1,0,
                1,1,1
            };
            if (const uint32_t h = find_masked(kA5, kA5M, sizeof(kA5))) out.rva_econ_red_xadd_4 = h + 0x0Eu;
        }

        // CMemoryFile::Write (0x01D04900) + GetSize (0x01D04820) + CPdxArray<u8>::Reserve (0x00183240)
        {
            static constexpr uint8_t kMfw[48] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u, 0x57u, 0x48u,
                0x83u, 0xECu, 0x20u, 0x48u, 0x83u, 0xB9u, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u,
                0x8Bu, 0xEAu, 0x41u, 0x8Bu, 0xF8u, 0x48u, 0x8Bu, 0xD9u, 0x74u, 0x6Eu, 0x48u, 0x8Bu,
                0x01u, 0x48u, 0x89u, 0x74u, 0x24u, 0x30u, 0xFFu, 0x90u, 0x80u, 0x00u, 0x00u, 0x00u
            };
            const uint32_t mfw = find_unique(kMfw, sizeof(kMfw));
            if (mfw) {
                out.rva_memfile_write_fn = mfw;
                ForEachCallInWindow(pe, mfw, 0x58u, 0x7Cu, [&](uint32_t, uint32_t append_fn) -> bool {
                    ForEachCallInWindow(pe, append_fn, 0x20u, 0x44u, [&](uint32_t, uint32_t res_fn) -> bool {
                        out.rva_bytearr_reserve_fn = res_fn;
                        return false;
                    });
                    return out.rva_bytearr_reserve_fn == 0u;
                });
                // Resolve CMemoryFile::GetSize (0x1D04820) & GetChar (0x1D04690) from CMemoryFile vtable in .rdata
                if (pe.rdata.ptr) {
                    const uint64_t mfw_va = pe.image_base + mfw;
                    const uint8_t* rd = pe.rdata.ptr;
                    const uint32_t rsz = pe.rdata.SpanSize();
                    for (uint32_t off = 0x48u; off + 0x40u <= rsz; off += 8u) {
                        uint64_t v = 0ULL;
                        std::memcpy(&v, rd + off, 8u);
                        if (v == mfw_va) {
                            const uint32_t vt_off = off - 0x48u;
                            uint64_t gch_va = 0ULL, gsz_va = 0ULL;
                            std::memcpy(&gch_va, rd + vt_off + 0x08u, 8u);
                            std::memcpy(&gsz_va, rd + vt_off + 0x80u, 8u);
                            if (gch_va > pe.image_base && gsz_va > pe.image_base) {
                                out.rva_memfile_getchar_fn = static_cast<uint32_t>(gch_va - pe.image_base);
                                out.rva_memfile_getsize_fn = static_cast<uint32_t>(gsz_va - pe.image_base);
                            }
                            break;
                        }
                    }
                }
            }
        }

        // FixedVec2::operator/= (0x003E16B0) + CalcQuadModDiff1e5 (0x006E758E)
        {
            static constexpr uint8_t kVda[45] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x10u,
                0x48u, 0x89u, 0x74u, 0x24u, 0x18u, 0x48u, 0x89u, 0x7Cu, 0x24u, 0x20u,
                0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x8Bu,
                0x1Au, 0x48u, 0x8Bu, 0xF2u, 0x48u, 0x8Bu, 0x39u, 0x4Cu, 0x8Bu, 0xD9u,
                0xBDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
            };
            out.rva_vec2_div_assign_fn = find_unique(kVda, sizeof(kVda));

            static constexpr uint8_t kQmd[28] = {
                0x33u, 0xC9u, 0x8Bu, 0xC1u, 0x44u, 0x8Bu, 0x02u, 0x41u, 0xBFu, 0xA0u, 0x86u, 0x01u, 0x00u,
                0x45u, 0x85u, 0xC0u, 0x7Eu, 0x1Bu, 0x49u, 0x8Bu, 0x12u, 0x4Cu, 0x63u, 0xC8u, 0x42u, 0x81u, 0x3Cu, 0x8Au
            };
            const uint32_t qmd = find_unique(kQmd, sizeof(kQmd));
            if (qmd) {
                const uint8_t* p = pe.RvaToPtr(qmd, 0x320u);
                if (p && p[0x2EEu] == 0x48u && p[0x2EFu] == 0x8Bu && p[0x2F0u] == 0x05u &&
                    p[0x2FFu] == 0x4Cu && p[0x300u] == 0x3Bu && p[0x301u] == 0x0Du &&
                    p[0x311u] == 0x49u && p[0x312u] == 0x8Bu && p[0x313u] == 0xC6u) {
                    out.rva_quad_mod_diff_site = qmd;
                    out.rva_quad_mod_diff_done = qmd + 0x311u; // 0x006E789F
                    out.rva_quad_mod_min_ptr   = DecodeRel32Target(pe, qmd + 0x2EEu, 3u, 7u, false);
                    out.rva_quad_mod_max_ptr   = DecodeRel32Target(pe, qmd + 0x2FFu, 3u, 7u, false);
                    uint32_t ids[4]{};
                    uint32_t id_cnt = 0u;
                    for (uint32_t j = 0u; j + 8u <= 0x2E0u && id_cnt < 4u; ++j) {
                        // `cmp dword ptr [r + idx*4], imm32` = (42/43)? 81 3C .. imm32
                        if (p[j] == 0x81u && p[j + 1u] == 0x3Cu) {
                            uint32_t v = 0u;
                            std::memcpy(&v, p + j + 3u, 4u);
                            if (v > 0u && v < 0x10000u) {
                                ids[id_cnt++] = v;
                                j += 6u;
                            }
                        }
                    }
                    if (id_cnt == 4u) {
                        out.quad_mod_id0 = ids[0];
                        out.quad_mod_id1 = ids[1];
                        out.quad_mod_id2 = ids[2];
                        out.quad_mod_id3 = ids[3];
                    }
                }
            }
        }

        {
            static constexpr uint8_t kEsiv[42] = {
                0x48u, 0x83u, 0xECu, 0x28u, 0x48u, 0x8Bu, 0x41u, 0x08u, 0x49u, 0xB9u, 0x00u, 0x00u,
                0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x48u, 0x3Du, 0x00u, 0x00u, 0x20u, 0x00u,
                0x74u, 0x0Au, 0x49u, 0x3Bu, 0xC1u, 0x74u, 0x05u, 0x41u, 0xB0u, 0x01u, 0xEBu, 0x03u,
                0x45u, 0x32u, 0xC0u, 0x48u, 0x8Bu, 0x51u
            };
            out.rva_event_scope_isvalid_fn = find_unique(kEsiv, sizeof(kEsiv));
        }

        // CEventScope::CopyCtor (0x00428B00) + vtables
        {
            static constexpr uint8_t kEscc[37] = {
                0x48u, 0x89u, 0x4Cu, 0x24u, 0x08u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xD9u, 0x33u, 0xC9u, 0x48u, 0x89u, 0x4Bu, 0x08u, 0x89u,
                0x4Bu, 0x10u, 0x48u, 0x89u, 0x4Bu, 0x14u, 0x48u, 0x89u, 0x4Bu, 0x1Cu,
                0xC7u, 0x43u, 0x24u, 0xFFu, 0xFFu, 0xFFu, 0xFFu
            };
            const uint32_t cc = find_unique(kEscc, sizeof(kEscc));
            if (cc) {
                const uint8_t* p = pe.RvaToPtr(cc, 0x75u);
                if (p && p[0x25u] == 0x48u && p[0x26u] == 0x8Du && p[0x27u] == 0x05u &&
                    p[0x67u] == 0x48u && p[0x68u] == 0x8Du && p[0x69u] == 0x05u) {
                    out.rva_event_scope_copyctor_fn = cc;
                    out.rva_event_scope_vtbl_a      = DecodeRel32Target(pe, cc + 0x25u, 3u, 7u, false);
                    out.rva_event_scope_vtbl_b      = DecodeRel32Target(pe, cc + 0x67u, 3u, 7u, false);
                }
            }
        }

        // ApplyMovementSerial (0x00F511B1) + UpdateMovementParallel (0x00F513A7) 256B staging reset
        {
            static constexpr uint8_t kAmr[13] = {
                0x33u, 0xD2u, 0x41u, 0xB8u, 0x00u, 0x01u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x4Cu, 0x24u, 0x68u
            };
            uint32_t amr_hit = 0u;
            for_each_match(kAmr, nullptr, sizeof(kAmr), [&](uint32_t i) -> bool {
                if (i + 48u <= ts && text[i + 13u] == 0xE8u && text[i + 23u] == 0xE8u &&
                    text[i + 38u] == 0xE8u && text[i + 31u] == 0x48u && text[i + 32u] == 0x8Du &&
                    text[i + 33u] == 0x8Bu && text[i + 34u] == 0x88u && text[i + 35u] == 0x01u) {
                    if (amr_hit != 0u) { amr_hit = 0u; return false; }
                    amr_hit = tv + i;
                }
                return true;
            });
            out.rva_apply_mov_reset_site = amr_hit;

            static constexpr uint8_t kUmr[35] = {
                0x40u, 0x55u, 0x53u, 0x56u, 0x57u, 0x48u, 0x8Du, 0xACu, 0x24u, 0xC8u, 0xFEu, 0xFFu, 0xFFu,
                0x48u, 0x81u, 0xECu, 0x38u, 0x02u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xF1u,
                0x33u, 0xD2u, 0x48u, 0x8Du, 0x4Du, 0x30u, 0x41u, 0xB8u, 0x00u, 0x01u, 0x00u, 0x00u
            };
            if (const uint32_t h = find_unique(kUmr, sizeof(kUmr))) {
                out.rva_upd_mov_reset_site = h + 0x17u; // 0x00F513A7
            }
        }

        // CGameRules::HasFullSensorRange (0x00630590) + ParallelFor MT work-steal loop (0x01CF9F80)
        {
            static constexpr uint8_t kHfs[27] = {
                0x8Bu, 0x47u, 0x20u, 0x48u, 0xC7u, 0x45u, 0xA8u, 0x04u, 0x00u, 0x00u, 0x00u,
                0x89u, 0x45u, 0xB0u, 0x4Cu, 0x89u, 0x75u, 0xB4u, 0x4Cu, 0x89u, 0x75u, 0xBCu,
                0x48u, 0x8Du, 0x4Eu, 0x30u, 0xBAu
            };
            uint32_t hfs_mid = 0u;
            for_each_match(kHfs, nullptr, sizeof(kHfs), [&](uint32_t i) -> bool {
                if (i + 40u <= ts && text[i + 27u] == 0x2Bu && text[i + 28u] == 0x00u &&
                    text[i + 31u] == 0xE8u) {
                    if (hfs_mid != 0u) { hfs_mid = 0u; return false; }
                    hfs_mid = tv + i;
                }
                return true;
            });
            if (hfs_mid) {
                out.rva_has_full_sensor_fn = ResolveRootFunctionRva(pe, hfs_mid);
            }

            static constexpr uint8_t kPmp[39] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u,
                0x56u, 0x57u, 0x41u, 0x56u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0x79u, 0x08u, 0x40u, 0x32u, 0xEDu, 0x48u, 0x63u, 0x41u, 0x14u,
                0x48u, 0x8Du, 0x1Cu, 0xC7u, 0x48u, 0x3Bu, 0xDFu, 0x74u, 0x5Au, 0x41u
            };
            out.rva_parfor_mt_pump_fn = find_unique(kPmp, sizeof(kPmp));
        }

        // AddEconScaledMod (0x00463AF0) + SumPlanetPopModifiers (0x00B2477A)
        {
            static constexpr uint8_t kAes[29] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u,
                0x48u, 0x89u, 0x7Cu, 0x24u, 0x20u, 0x41u, 0x56u, 0x48u, 0x83u, 0xECu,
                0x50u, 0x48u, 0x8Bu, 0xEAu, 0x48u, 0x89u, 0x74u, 0x24u, 0x60u
            };
            uint32_t aes_hit = 0u;
            for_each_match(kAes, nullptr, sizeof(kAes), [&](uint32_t i) -> bool {
                if (i >= 13u && i + 32u <= ts &&
                    text[i - 13u] == 0x41u && text[i - 12u] == 0x81u &&
                    text[i - 11u] == 0xF8u && text[i - 6u] == 0x0Fu && text[i - 5u] == 0x84u) {
                    if (aes_hit != 0u) { aes_hit = 0u; return false; }
                    aes_hit = tv + i - 13u;
                }
                return true;
            });
            if (aes_hit) {
                const uint8_t* p = pe.RvaToPtr(aes_hit, 0x130u);
                if (p && p[0x11Bu] == 0xE8u) {
                    out.rva_add_econ_scaled_fn  = aes_hit;
                    out.rva_add_econ_tooltip_fn = DecodeRel32Target(pe, aes_hit + 0x11Bu, 1u, 5u, true);
                    std::memcpy(&out.add_econ_invalid_id, p + 3u, 4u);
                }
            }

            static constexpr uint8_t kSpp[12] = {
                0x33u, 0xC0u, 0x8Bu, 0x4Bu, 0x1Cu, 0x4Cu, 0x8Bu, 0x1Du, 0x00u, 0x00u, 0x00u, 0x00u
            };
            static constexpr uint8_t kSppHead[8] = {
                0x33u, 0xC0u, 0x8Bu, 0x4Bu, 0x1Cu, 0x4Cu, 0x8Bu, 0x1Du
            };
            uint32_t spp_hit = 0u;
            for_each_match(kSppHead, nullptr, sizeof(kSppHead), [&](uint32_t i) -> bool {
                if (i + 0xA0u <= ts &&
                    text[i + 12u] == 0x85u &&
                    text[i + 13u] == 0xC9u && text[i + 14u] == 0x7Eu && text[i + 15u] == 0x19u &&
                    text[i + 16u] == 0x4Cu && text[i + 17u] == 0x8Bu && text[i + 18u] == 0x43u &&
                    text[i + 19u] == 0x10u && text[i + 25u] == 0x45u && text[i + 26u] == 0x39u &&
                    text[i + 27u] == 0x34u && text[i + 28u] == 0x90u && text[i + 0x93u] == 0x4Du &&
                    text[i + 0x94u] == 0x01u && text[i + 0x95u] == 0x07u) {
                    if (spp_hit != 0u) { spp_hit = 0u; return false; }
                    spp_hit = tv + i;
                }
                return true;
            });
            if (spp_hit) {
                out.rva_sum_planet_pop_site = spp_hit;
                out.rva_sum_planet_pop_done = spp_hit + 0x96u; // 0x00B24810
            }
            (void)kSpp;
        }

        // StripCRToCString (0x01D061C0) + CString::Assign (0x00174070)
        {
            static constexpr uint8_t kScr[37] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x74u, 0x24u, 0x10u,
                0x48u, 0x89u, 0x7Cu, 0x24u, 0x18u, 0x55u, 0x41u, 0x54u, 0x41u, 0x55u,
                0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x8Bu, 0xECu, 0x48u, 0x83u, 0xECu,
                0x40u, 0x48u, 0x8Bu, 0xF2u, 0x48u, 0x8Bu, 0xD9u
            };
            uint32_t scr_hit = 0u;
            for_each_match(kScr, nullptr, sizeof(kScr), [&](uint32_t i) -> bool {
                if (i + 52u <= ts && text[i + 37u] == 0x4Cu && text[i + 38u] == 0x8Du &&
                    text[i + 44u] == 0x4Cu && text[i + 45u] == 0x89u && text[i + 46u] == 0x6Du &&
                    text[i + 47u] == 0xE0u) {
                    if (scr_hit != 0u) { scr_hit = 0u; return false; }
                    scr_hit = tv + i;
                }
                return true;
            });
            if (scr_hit) {
                out.rva_strip_cr_fn = scr_hit;
                // Decode CString::Assign (0x00174070) from `mov rcx, rsi; call rel32` near end of StripCRToCString
                ForEachInsnFrom(pe, scr_hit, 0x2B8u, [&](uint32_t j, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (j >= 0x260u && j + 12u <= 0x2B0u && info.len == 3u &&
                        ip[0] == 0x48u && ip[1] == 0x8Bu && ip[2] == 0xCEu) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 3u, 0x2B8u - (j + 3u));
                        if (cinfo.is_direct_call_rel32) {
                            const uint32_t tgt = ValidDirectBranchTarget(pe, scr_hit + j + 3u, cinfo);
                            if (tgt) {
                                out.rva_cstring_assign_fn = tgt;
                                return false;
                            }
                        }
                    }
                    return true;
                });
            }
        }

        // CLexer::NextToken (0x01D72B70) + CTokenTable::Lookup (0x01D73920)
        {
            static constexpr uint8_t kLex[31] = {
                0x48u, 0x8Bu, 0xC4u, 0x48u, 0x89u, 0x58u, 0x10u, 0x48u, 0x89u, 0x68u,
                0x18u, 0x48u, 0x89u, 0x70u, 0x20u, 0x57u, 0x41u, 0x54u, 0x41u, 0x55u,
                0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x81u, 0xECu, 0x30u, 0x01u, 0x00u, 0x00u
            };
            const uint32_t lex = find_unique(kLex, sizeof(kLex));
            if (lex) {
                const uint8_t* p = pe.RvaToPtr(lex, 0x510u);
                if (p && p[0x334u] == 0xE8u && p[0x4FDu] == 0xE8u) {
                    out.rva_lexer_next_token_fn = lex;
                    out.rva_token_setchar_fn    = DecodeRel32Target(pe, lex + 0x334u, 1u, 5u, true);
                    out.rva_get_token_table_fn  = DecodeRel32Target(pe, lex + 0x4FDu, 1u, 5u, true);
                }
            }

            static constexpr uint8_t kTtl[16] = {
                0x40u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x83u,
                0x79u, 0x08u, 0x00u, 0x48u, 0x8Bu, 0xFAu, 0x75u, 0x08u
            };
            out.rva_toktable_lookup_fn = find_unique(kTtl, sizeof(kTtl));
        }

        // CWriter Save-Game Serialization Suite
        {
            static constexpr uint8_t kWi[40] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x10u,
                0x48u, 0x89u, 0x74u, 0x24u, 0x18u, 0x48u, 0x89u, 0x7Cu, 0x24u, 0x20u,
                0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x81u, 0xECu, 0x40u,
                0x01u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xF9u, 0x80u, 0x79u, 0x18u, 0x00u
            };
            out.rva_writer_indent_fn = find_unique(kWi, sizeof(kWi));

            static constexpr uint8_t kWkw[40] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x10u,
                0x48u, 0x89u, 0x74u, 0x24u, 0x18u, 0x48u, 0x89u, 0x7Cu, 0x24u, 0x20u,
                0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x81u, 0xECu, 0x40u,
                0x01u, 0x00u, 0x00u, 0x48u, 0x63u, 0xFAu, 0x4Cu, 0x8Bu, 0xF9u, 0xE8u
            };
            out.rva_writer_kw_tok_fn = find_unique(kWkw, sizeof(kWkw));

            auto find_writer_tok_fn = [&](uint32_t tok_id) -> uint32_t {
                uint8_t pat[24] = {
                    0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x57u, 0x48u, 0x81u, 0xECu, 0x40u,
                    0x01u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xD9u, 0xC7u, 0x44u, 0x24u, 0x20u,
                    0x00u, 0x00u, 0x00u, 0x00u
                };
                std::memcpy(pat + 20u, &tok_id, 4u);
                return find_unique(pat, sizeof(pat));
            };
            out.rva_writer_int32_fn    = find_writer_tok_fn(0x0Cu);
            out.rva_writer_uint32_fn   = find_writer_tok_fn(0x14u);
            out.rva_writer_int64_fn    = find_writer_tok_fn(0x414u);
            out.rva_writer_uint64_fn   = find_writer_tok_fn(0x29Cu);
            out.rva_writer_fixedq15_fn = find_writer_tok_fn(0x167u);
            out.rva_writer_bool_fn     = find_writer_tok_fn(0x0Eu);

            static constexpr uint8_t kTff[32] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x18u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x20u,
                0x48u, 0x89u, 0x4Cu, 0x24u, 0x08u, 0x56u, 0x57u, 0x41u, 0x56u, 0x48u,
                0x83u, 0xECu, 0x30u, 0x48u, 0x8Bu, 0xF9u, 0xC7u, 0x01u, 0x0Du, 0x00u, 0x00u, 0x00u
            };
            const uint32_t tff = find_unique(kTff, sizeof(kTff));
            if (tff) {
                out.rva_tok_from_fixed_fn = tff;
                const uint8_t* p = pe.RvaToPtr(tff, 0x40u);
                if (p && p[0x33u] == 0x48u && p[0x34u] == 0x8Du && p[0x35u] == 0x05u) {
                    out.rva_ctoken_arr_vtbl = DecodeRel32Target(pe, tff + 0x33u, 3u, 7u, false);
                }
            }

            static constexpr uint8_t kWf1e5[25] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x4Cu, 0x89u, 0x44u, 0x24u, 0x18u,
                0x57u, 0x48u, 0x81u, 0xECu, 0x40u, 0x01u, 0x00u, 0x00u, 0x49u, 0x8Bu,
                0xD8u, 0x48u, 0x8Bu, 0xF9u, 0xE8u
            };
            const uint32_t wf1e5 = find_unique(kWf1e5, sizeof(kWf1e5));
            if (wf1e5) {
                out.rva_writer_fixed1e5_fn = wf1e5;
                out.rva_writer_key_eq_fn   = DecodeRel32Target(pe, wf1e5 + 0x18u, 1u, 5u, true);
            }

            static constexpr uint8_t kWstr[24] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x44u, 0x88u, 0x44u, 0x24u, 0x18u,
                0x55u, 0x56u, 0x57u, 0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u,
                0x57u, 0x48u, 0x8Bu, 0xECu
            };
            const uint32_t wstr = find_unique(kWstr, sizeof(kWstr));
            if (wstr) {
                out.rva_writer_string_fn = wstr;
                if (!out.rva_cstring_assign_fn) {
                    const uint8_t* p = pe.RvaToPtr(wstr, 0xA0u);
                    if (p && p[0x91u] == 0xE8u) {
                        out.rva_cstring_assign_fn = DecodeRel32Target(pe, wstr + 0x91u, 1u, 5u, true);
                    }
                }
            }
        }

        // CReader Load-Time Suite (GetFixedPoint, GetBool, GetTokenCopy)
        {
            static constexpr uint8_t kTgf[16] = {
                0x40u, 0x53u, 0x56u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xFAu, 0x4Cu, 0x8Du, 0x44u, 0x24u, 0x58u
            };
            out.rva_tok_get_fixed_fn = find_unique(kTgf, sizeof(kTgf));

            static constexpr uint8_t kTgb[20] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xDAu, 0x48u, 0x8Bu, 0xF9u, 0x48u, 0x8Bu, 0x51u, 0x10u
            };
            out.rva_tok_get_bool_fn = find_unique(kTgb, sizeof(kTgb));

            static constexpr uint8_t kRgt[34] = {
                0x48u, 0x8Bu, 0xC4u, 0x4Cu, 0x89u, 0x40u, 0x18u, 0x48u, 0x89u, 0x50u,
                0x10u, 0x48u, 0x89u, 0x48u, 0x08u, 0x55u, 0x53u, 0x56u, 0x57u, 0x41u,
                0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x8Du, 0xA8u,
                0xE8u, 0xFCu, 0xFFu, 0xFFu
            };
            const uint32_t rgt = find_unique(kRgt, sizeof(kRgt));
            if (rgt) {
                out.rva_reader_get_tok_fn = rgt;
                const uint8_t* p = pe.RvaToPtr(rgt, 0xC30u);
                if (p && p[0xB5u] == 0x0Fu && p[0xB6u] == 0x85u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + 0xB7u, 4u);
                    const uint32_t exit_off = static_cast<uint32_t>(static_cast<int64_t>(0xBB) + rel);
                    if (exit_off + 0x10u < 0xC30u && p[exit_off + 10u] == 0xE8u) {
                        out.rva_ctoken_copyctor_fn = DecodeRel32Target(pe, rgt + exit_off + 10u, 1u, 5u, true);
                    }
                }
            }
        }

        // Deep Simulation, Script, Distance-Cache, Combat-Mod, Parser & UI (0-RVA)
        auto match_cstr_at_rva = [&](uint32_t srva, const char* expected) -> bool {
            const size_t elen = std::strlen(expected);
            const uint8_t* sp = pe.RvaToPtr(srva, static_cast<uint32_t>(elen + 1u));
            return sp && std::memcmp(sp, expected, elen + 1u) == 0;
        };

        // CModifierNode::InvalidateDependents (0x002D2070) + CModifierSystem::MarkNodeDirty (0x002D3300)
        {
            static constexpr uint8_t kD1aP[38] = {
                0x85u, 0xD2u, 0x0Fu, 0x84u, 0,0,0,0,
                0x48u, 0x8Bu, 0xC4u, 0x48u, 0x89u, 0x58u, 0x08u, 0x48u,
                0x89u, 0x70u, 0x18u, 0x48u, 0x89u, 0x78u, 0x20u, 0x89u,
                0x50u, 0x10u, 0x55u, 0x41u, 0x54u, 0x41u, 0x55u, 0x41u,
                0x56u, 0x41u, 0x57u, 0x48u, 0x8Du, 0x68u
            };
            static constexpr uint8_t kD1aM[38] = {
                1,1,1,1, 0,0,0,0,
                1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
                1,1,1,1,1,1,1,1, 1,1,1,1,1,1
            };
            const uint32_t d1a = find_masked(kD1aP, kD1aM, sizeof(kD1aP));
            if (d1a) {
                // Hook at d1a + 8 (right after `test edx, edx; je ret` leaf — 0 register/stack mutation, clean prologue!)
                out.rva_modnode_inval_dep_fn = d1a + 8u;
                const uint8_t* p = pe.RvaToPtr(d1a, 0x170u);
                if (p && p[0x13Cu] == 0x48u && p[0x13Du] == 0x8Bu && p[0x13Eu] == 0x0Du) {
                    out.rva_modmgr_ptr = DecodeRel32Target(pe, d1a + 0x13Cu, 3u, 7u, false);
                }
                if (p && p[0x162u] == 0xE8u) {
                    out.rva_modnode_mark_rec_fn = DecodeRel32Target(pe, d1a + 0x162u, 1u, 5u, true);
                }
            }

            static constexpr uint8_t kD1b[25] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x89u, 0x54u, 0x24u, 0x10u, 0x57u,
                0x48u, 0x83u, 0xECu, 0x40u, 0x48u, 0x8Bu, 0xF9u, 0x41u, 0x8Bu, 0xD8u,
                0x48u, 0x83u, 0xC1u, 0x30u, 0xE8u
            };
            const uint32_t d1b = find_unique(kD1b, sizeof(kD1b));
            if (d1b) {
                out.rva_modsys_mark_dirty_fn = d1b;
                const uint8_t* p = pe.RvaToPtr(d1b, 0x70u);
                if (p && p[0x18u] == 0xE8u && p[0x67u] == 0xE8u) {
                    out.rva_modsys_get_tls_fn   = DecodeRel32Target(pe, d1b + 0x18u, 1u, 5u, true);
                    out.rva_modsys_dirty_ins_fn = DecodeRel32Target(pe, d1b + 0x67u, 1u, 5u, true);
                }
            }
        }

        // CVariableValue 5-function family (0x003E5F60, 0x003E4670, 0x003E3B40, 0x003E4E90, 0x003E6CF0)
        {
            static constexpr uint8_t kD2a[24] = {
                0x40u, 0x53u, 0x48u, 0x81u, 0xECu, 0xA0u, 0x01u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0xD2u, 0x48u, 0x8Bu, 0xD9u, 0x48u, 0x83u, 0xB9u,
                0xB8u, 0x03u, 0x00u, 0x00u, 0x00u, 0x75u
            };
            const uint32_t d2a = find_unique(kD2a, sizeof(kD2a));
            if (d2a) {
                out.rva_varval_get_int_fn = d2a;
                const uint8_t* p = pe.RvaToPtr(d2a, 0xD0u);
                if (p && p[0xBBu] == 0xE9u) {
                    out.rva_varval_get_int_eval_fn = DecodeRel32Target(pe, d2a + 0xBBu, 1u, 5u, true);
                }
            }

            static constexpr uint8_t kD2b[28] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x57u, 0x48u, 0x81u, 0xECu, 0xA0u, 0x01u, 0x00u, 0x00u,
                0x4Du, 0x8Bu, 0xD0u, 0x48u, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0xD9u,
                0x48u, 0x83u, 0xB9u, 0xB8u, 0x03u, 0x00u
            };
            out.rva_varval_get_fixed_fn = find_unique(kD2b, sizeof(kD2b));

            static constexpr uint8_t kD2c[22] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x83u, 0xB9u, 0xB8u, 0x03u, 0x00u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0xCAu, 0x48u, 0x8Bu, 0xD9u, 0x0Fu, 0x84u
            };
            const uint32_t d2c = find_unique(kD2c, sizeof(kD2c));
            if (d2c) {
                out.rva_varval_check_3b40_fn = d2c;
                const uint8_t* p = pe.RvaToPtr(d2c, 0x4A0u);
                if (p && p[0x482u] == 0xE9u) {
                    out.rva_varval_3b40_eval_fn = DecodeRel32Target(pe, d2c + 0x482u, 1u, 5u, true);
                }
            }

            static constexpr uint8_t kD2d[28] = {
                0x48u, 0x8Du, 0xACu, 0x24u, 0xF0u, 0xFDu, 0xFFu, 0xFFu,
                0x48u, 0x81u, 0xECu, 0x10u, 0x03u, 0x00u, 0x00u,
                0x4Cu, 0x8Bu, 0xF2u, 0x48u, 0x8Bu, 0xD9u,
                0x48u, 0x83u, 0xB9u, 0xB8u, 0x03u, 0x00u, 0x00u
            };
            const uint32_t d2d_mid = find_unique(kD2d, sizeof(kD2d));
            if (d2d_mid) {
                const uint32_t d2d = ResolveRootFunctionRva(pe, d2d_mid);
                out.rva_varval_get_fixed2_fn = d2d;
                // Extract CEventScope::operator= (0x0042C180) and CArray<T_0x2E>::Clear (0x002CEBF0) directly
                const uint8_t* p = pe.RvaToPtr(d2d, 0x640u);
                if (p && p[0xD1u] == 0xE8u) {
                    out.rva_event_scope_assign_fn = DecodeRel32Target(pe, d2d + 0xD1u, 1u, 5u, true);
                }
                if (p && p[0x619u] == 0xE8u) {
                    out.rva_arr2e_clear_fn = DecodeRel32Target(pe, d2d + 0x619u, 1u, 5u, true);
                }
            }

            static constexpr uint8_t kD2eP[23] = {
                0x48u, 0x8Bu, 0xD1u, 0x4Cu, 0x8Du, 0x05u, 0,0,0,0,
                0x66u, 0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u,
                0x80u, 0xBAu, 0x98u, 0x01u, 0x00u, 0x00u, 0x00u
            };
            static constexpr uint8_t kD2eM[23] = {
                1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1, 1,1,1,1,1,1,1
            };
            out.rva_varval_has_scope_fn = find_masked(kD2eP, kD2eM, sizeof(kD2eP));
        }

        // CEventScope lifecycle (~CEventScope, ~CSmallArray, DefaultCtor, SeedCtor)
        {
            static constexpr uint8_t kD3bP[27] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0xD9u,
                0x48u, 0x83u, 0xC1u, 0x70u, 0xE8u, 0,0,0,0,
                0x48u, 0x8Bu, 0x4Bu, 0x60u, 0x48u, 0x85u, 0xC9u, 0x74u, 0x0Au
            };
            static constexpr uint8_t kD3bM[27] = {
                1,1,1,1,1,1,1,1,1, 1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1
            };
            const uint32_t d3b = find_masked(kD3bP, kD3bM, sizeof(kD3bP));
            if (d3b) {
                out.rva_event_scope_dtor_fn = d3b;
                const uint8_t* p = pe.RvaToPtr(d3b, 0x5Au);
                if (p && p[0x0Du] == 0xE8u && p[0x54u] == 0xE9u) {
                    const uint32_t d3a = DecodeRel32Target(pe, d3b + 0x0Du, 1u, 5u, true);
                    out.rva_smallarr_saved_dtor_fn = d3a;
                    out.rva_event_scope_free_ext_fn = DecodeRel32Target(pe, d3b + 0x54u, 1u, 5u, true);
                    const uint8_t* pa = pe.RvaToPtr(d3a, 0x48u);
                    if (pa && pa[0x13u] == 0xE8u && pa[0x2Au] == 0xE8u &&
                        pa[0x2Fu] == 0x48u && pa[0x30u] == 0x8Du && pa[0x31u] == 0x05u) {
                        out.rva_smallarr_saved_clear_fn = DecodeRel32Target(pe, d3a + 0x13u, 1u, 5u, true);
                        out.rva_crt_free_fn             = DecodeRel32Target(pe, d3a + 0x2Au, 1u, 5u, true);
                        out.rva_smallarr_saved_vtbl2    = DecodeRel32Target(pe, d3a + 0x2Fu, 3u, 7u, false);
                    }
                }
            }

            static constexpr uint8_t kD3dP[32] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0xD9u,
                0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x33u, 0xC9u, 0x33u, 0xD2u,
                0x48u, 0x89u, 0x03u, 0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x48u, 0x89u
            };
            static constexpr uint8_t kD3dM[32] = {
                1,1,1,1,1,1,1,1,1, 1,1,1, 0,0,0,0, 1,1,1,1, 1,1,1,1,1,1, 0,0,0,0, 1,1
            };
            out.rva_event_scope_defctor_fn = find_masked(kD3dP, kD3dM, sizeof(kD3dP));

            static constexpr uint8_t kD3eP[31] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0xD9u,
                0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x33u, 0xC9u,
                0x48u, 0x89u, 0x03u, 0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x48u, 0x89u, 0x4Bu
            };
            static constexpr uint8_t kD3eM[31] = {
                1,1,1,1,1,1,1,1,1, 1,1,1, 0,0,0,0, 1,1, 1,1,1,1,1,1, 0,0,0,0, 1,1,1
            };
            out.rva_event_scope_seedctor_fn = find_masked(kD3eP, kD3eM, sizeof(kD3eP));
        }

        // CCountry Hyperlane Distance Cache (Clear + 4 GetDist siblings)
        {
            static constexpr uint8_t kD4Clr[23] = {
                0x4Cu, 0x8Bu, 0xD1u, 0x4Cu, 0x8Du, 0x81u, 0x00u, 0x00u, 0x00u, 0x00u,
                0x48u, 0x8Du, 0x81u, 0x00u, 0x00u, 0x00u, 0x00u, 0x41u, 0xB9u, 0x03u, 0x00u, 0x00u, 0x00u
            };
            static constexpr uint8_t kD4ClrM[23] = {
                1,1,1,1,1,1,0,0,1,1,
                1,1,1,0,0,1,1,1,1,1,1,1,1
            };
            out.rva_galaxy_clear_dist_fn = find_masked(kD4Clr, kD4ClrM, sizeof(kD4Clr));

            static constexpr uint8_t kD4BodyTail[19] = {
                0x75u, 0x15u,
                0x48u, 0xC7u, 0x02u, 0x60u, 0x79u, 0xFEu, 0xFFu,
                0xB9u, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x66u, 0x89u, 0x4Au, 0x08u, 0xE9u
            };
            const uint32_t exp_cnt_off = 0x3944u + out.off_country_hi_delta;
            const uint32_t exp_arr_off = 0x39B0u + out.off_country_hi_delta;
            uint32_t d4_t1_cnt = 0u;
            for_each_match(kD4BodyTail, nullptr, sizeof(kD4BodyTail), [&](uint32_t m) -> bool {
                if (m < 7u) return true;
                const uint32_t i = m - 7u;
                if (i + 40u > ts) return true;
                if (text[i] == 0x83u && text[i + 1u] == 0xB9u && text[i + 6u] == 0x00u &&
                    text[i + 30u] == 0x48u && text[i + 31u] == 0x8Du && text[i + 32u] == 0x99u) {
                    uint32_t cnt_off = 0u, arr_off = 0u;
                    std::memcpy(&cnt_off, text + i + 2u, 4u);
                    std::memcpy(&arr_off, text + i + 33u, 4u);
                    if (cnt_off != exp_cnt_off) return true;
                    const uint32_t fn = ResolveRootFunctionRva(pe, tv + i);
                    if (arr_off == exp_arr_off && !out.rva_galaxy_get_dist1_fn) {
                        out.rva_galaxy_get_dist1_fn = fn;
                    } else if (arr_off == exp_arr_off + 4u) {
                        if (d4_t1_cnt == 0u) out.rva_galaxy_get_dist2_fn = fn;
                        else if (d4_t1_cnt == 1u) out.rva_galaxy_get_dist3_fn = fn;
                        ++d4_t1_cnt;
                    } else if (arr_off == exp_arr_off + 8u && !out.rva_galaxy_get_dist4_fn) {
                        out.rva_galaxy_get_dist4_fn = fn;
                    }
                }
                return true;
            });
        }

        // CStarGraph::GetHyperlaneEdgeCost (0x00850490)
        {
            static constexpr uint8_t kD5[27] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x74u, 0x24u, 0x18u,
                0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x49u, 0x63u, 0xD9u, 0x48u, 0x8Bu,
                0xF9u, 0x8Bu, 0x8Au, 0x5Cu, 0x06u, 0x00u, 0x00u
            };
            const uint32_t d5 = find_unique(kD5, sizeof(kD5));
            if (d5) {
                out.rva_hyperlane_edge_cost_fn = d5;
                const uint8_t* p = pe.RvaToPtr(d5, 0x44u);
                if (p && p[0x30u] == 0x48u && p[0x31u] == 0x8Bu && p[0x32u] == 0x1Du &&
                    p[0x37u] == 0x4Cu && p[0x38u] == 0x8Bu && p[0x39u] == 0x15u) {
                    out.rva_hl_cost_add_ptr = DecodeRel32Target(pe, d5 + 0x30u, 3u, 7u, false);
                    out.rva_hl_cost_div_ptr = DecodeRel32Target(pe, d5 + 0x37u, 3u, 7u, false);
                }
            }
        }

        // PopCountToScale (0x007408E0) & WorkforceToScale (0x00916B00)
        {
            static constexpr uint8_t kD6a[21] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x63u, 0xC2u, 0x4Cu, 0x8Bu, 0xD1u,
                0x48u, 0x69u, 0xD8u, 0xA0u, 0x86u, 0x01u, 0x00u, 0x48u, 0x63u, 0x05u
            };
            const uint32_t d6a = find_unique(kD6a, sizeof(kD6a));
            if (d6a) {
                out.rva_pop_count_to_scale_fn = d6a;
                out.rva_pop_amount_scale_ptr  = DecodeRel32Target(pe, d6a + 0x12u, 3u, 7u, false);
            }

            static constexpr uint8_t kD6bP[24] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x63u, 0x05u, 0,0,0,0,
                0x4Cu, 0x8Bu, 0xC2u, 0x48u, 0x69u, 0xD8u, 0xA0u, 0x86u, 0x01u, 0x00u, 0x4Cu, 0x8Bu
            };
            static constexpr uint8_t kD6bM[24] = {
                1,1,1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1,1,1,1
            };
            out.rva_workforce_to_scale_fn = find_masked(kD6bP, kD6bM, sizeof(kD6bP));
        }

        // Remaining 3 hot inlined CModifier scans (0x00BAE5C0, 0x00DBD0A0, 0x00B226DF)
        {
            static constexpr uint8_t kD7a[26] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u,
                0x56u, 0x57u, 0x41u, 0x56u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x33u, 0xDBu, 0x41u, 0xBEu, 0xA0u, 0x86u, 0x01u, 0x00u
            };
            const uint32_t d7a = find_unique(kD7a, sizeof(kD7a));
            if (d7a) {
                out.rva_calc_combat_wep_mods_fn = d7a;
                const uint8_t* p = pe.RvaToPtr(d7a, 0x130u);
                if (p && p[0x122u] == 0x48u && p[0x123u] == 0x8Du && p[0x124u] == 0x0Du) {
                    out.rva_wep_type_mod_tbl = DecodeRel32Target(pe, d7a + 0x122u, 3u, 7u, false);
                }
            }

            static constexpr uint8_t kD7bP[30] = {
                0x44u, 0x8Du, 0x4Bu, 0x2Fu, 0x4Cu, 0x8Bu, 0xC0u, 0x48u, 0x8Du, 0x54u, 0x24u, 0x50u,
                0x48u, 0x8Bu, 0xCDu, 0x48u, 0x8Bu, 0xF0u, 0xE8u, 0,0,0,0,
                0x44u, 0x8Bu, 0x56u, 0x1Cu, 0x48u, 0x8Du, 0x3Cu
            };
            static constexpr uint8_t kD7bM[30] = {
                1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1
            };
            const uint32_t d7b_mid = find_masked(kD7bP, kD7bM, sizeof(kD7bP));
            if (d7b_mid) {
                out.rva_get_dmg_red_mods_fn = ResolveRootFunctionRva(pe, d7b_mid);
                const uint8_t* p = pe.RvaToPtr(d7b_mid, 0x30u);
                if (p && p[0x23u] == 0x4Cu && p[0x24u] == 0x8Du && p[0x25u] == 0x25u) {
                    out.rva_dmg_red_mod_tbl = DecodeRel32Target(pe, d7b_mid + 0x23u, 3u, 7u, false);
                }
            }

            static constexpr uint8_t kD7cP[23] = {
                0x48u, 0x8Bu, 0x0Du, 0,0,0,0,
                0x48u, 0x89u, 0x4Cu, 0x24u, 0x70u, 0x33u, 0xD2u,
                0x8Bu, 0x86u, 0xF4u, 0x01u, 0x00u, 0x00u, 0x4Cu, 0x8Bu, 0x15u
            };
            static constexpr uint8_t kD7cM[23] = {
                1,1,1, 0,0,0,0, 1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1
            };
            const uint32_t d7c = find_masked(kD7cP, kD7cM, sizeof(kD7cP));
            if (d7c) {
                const uint8_t* p = pe.RvaToPtr(d7c, 0xC0u);
                // Check `cmp dword ptr [r9 + r8*4], imm32` at +0x34 and `jmp rel32` at +0xB2
                if (p && p[0x34u] == 0x43u && p[0x35u] == 0x81u && p[0x36u] == 0x3Cu &&
                    p[0x37u] == 0x81u && p[0xB2u] == 0xE9u) {
                    out.rva_calc_hab_scan_site = d7c;
                    out.rva_hab_base_ptr       = DecodeRel32Target(pe, d7c, 3u, 7u, false);
                    std::memcpy(&out.hab_mod_id, p + 0x38u, 4u);
                    out.rva_calc_hab_scan_done = DecodeRel32Target(pe, d7c + 0xB2u, 1u, 5u, true);
                }
            }
        }

        // CEventScope::GetOwner (0x0042A160)
        {
            static constexpr uint8_t kD8P[25] = {
                0x48u, 0x83u, 0xECu, 0x28u, 0x48u, 0x8Bu, 0x41u, 0x08u,
                0xA8u, 0x0Au, 0x0Fu, 0x84u, 0,0,0,0,
                0x48u, 0x83u, 0xF8u, 0x02u, 0x75u, 0x09u, 0x8Bu, 0x41u, 0x10u
            };
            static constexpr uint8_t kD8M[25] = {
                1,1,1,1,1,1,1,1, 1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1
            };
            uint32_t d8_hit = 0u;
            for_each_match(kD8P, kD8M, sizeof(kD8P), [&](uint32_t i) -> bool {
                if (i + 0x98u <= ts && text[i + 0x80u] == 0x4Cu && text[i + 0x81u] == 0x8Bu &&
                    text[i + 0x82u] == 0x41u && text[i + 0x83u] == 0x58u &&
                    text[i + 0x8Au] == 0x48u && text[i + 0x8Bu] == 0x8Bu && text[i + 0x8Cu] == 0x15u) {
                    if (d8_hit != 0u) { d8_hit = 0u; return false; }
                    d8_hit = tv + i;
                }
                return true;
            });
            out.rva_event_scope_getowner_fn = d8_hit;
        }

        // CLocalisationDatabase::Find (0x01D55E20) & U2: CContainerWindow::FindChildByName (0x01DDA1A0)
        {
            static constexpr uint8_t kU1[24] = {
                0x48u, 0x83u, 0xECu, 0x18u, 0x48u, 0x63u, 0x41u, 0x44u,
                0x4Du, 0x8Bu, 0xD8u, 0x4Cu, 0x8Bu, 0xCAu, 0x85u, 0xC0u,
                0x75u, 0x14u, 0x33u, 0xC0u, 0xC6u, 0x42u, 0x0Cu, 0x01u
            };
            const uint32_t u1 = find_unique(kU1, sizeof(kU1));
            if (u1) {
                out.rva_loc_db_find_fn = u1;
                const uint8_t* p = pe.RvaToPtr(u1, 0x90u);
                if (p && p[0x80u] == 0x48u && p[0x81u] == 0x8Bu && p[0x82u] == 0x05u) {
                    out.rva_loc_str_arena_ptr = DecodeRel32Target(pe, u1 + 0x80u, 3u, 7u, false);
                }
            }

            static constexpr uint8_t kU2[27] = {
                0x4Cu, 0x89u, 0x44u, 0x24u, 0x18u, 0x55u, 0x41u, 0x54u, 0x41u, 0x55u,
                0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Du, 0x6Cu, 0x24u, 0x20u, 0x4Cu, 0x63u, 0x61u, 0x20u
            };
            out.rva_gui_find_child_fn = find_unique(kU2, sizeof(kU2));
        }

        // CWriter::WriteKeyAndEquals helpers (already have rva_writer_key_eq_fn)
        if (out.rva_writer_key_eq_fn) {
            const uint8_t* p = pe.RvaToPtr(out.rva_writer_key_eq_fn, 0x60u);
            if (p && p[0x43u] == 0xE8u && p[0x57u] == 0xE8u) {
                out.rva_toktable_rebuild_fn = DecodeRel32Target(pe, out.rva_writer_key_eq_fn + 0x43u, 1u, 5u, true);
                out.rva_writer_str_tok_fn   = DecodeRel32Target(pe, out.rva_writer_key_eq_fn + 0x57u, 1u, 5u, true);
            }
        }

        // CReader::GetInt / GetFloat / GetUInt + ReportMalformed
        {
            static constexpr uint8_t kI3[22] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0xD9u,
                0x4Cu, 0x8Bu, 0xC2u, 0x48u, 0x8Bu, 0x89u, 0x88u, 0x02u, 0x00u, 0x00u,
                0x48u, 0x8Du, 0x15u
            };
            for_each_match(kI3, nullptr, sizeof(kI3), [&](uint32_t i) -> bool {
                if (i + 0x36u <= ts && text[i + 0x2Bu] == 0xE9u) {
                    const uint32_t fn = tv + i;
                    const uint32_t fmt_rva = DecodeRel32Target(pe, fn + 19u, 3u, 7u, false);
                    if (match_cstr_at_rva(fmt_rva, "%i")) {
                        out.rva_reader_get_int_fn = fn;
                        out.rva_reader_report_malformed_fn = DecodeRel32Target(pe, fn + 0x2Bu, 1u, 5u, true);
                    } else if (match_cstr_at_rva(fmt_rva, "%f")) {
                        out.rva_reader_get_float_fn = fn;
                    } else if (match_cstr_at_rva(fmt_rva, "%u")) {
                        out.rva_reader_get_uint_fn = fn;
                    }
                }
                return true;
            });
        }

        // CPersistent::Read (0x01D66E60) -> ReadNextStatement (0x01D6BF00), plus CReader::GetString (0x01D6C710)
        {
            static constexpr uint8_t kI5a[26] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x55u, 0x56u, 0x57u, 0x41u, 0x56u, 0x41u, 0x57u,
                0x48u, 0x8Du, 0xACu, 0x24u, 0x40u, 0xFEu, 0xFFu, 0xFFu, 0x48u, 0x81u, 0xECu, 0xC0u, 0x02u, 0x00u
            };
            const uint32_t i5a = find_unique(kI5a, sizeof(kI5a));
            if (i5a) {
                const uint8_t* p = pe.RvaToPtr(i5a, 0x100u);
                if (p && p[0x73u] == 0xE8u && p[0xD4u] == 0x48u && p[0xD5u] == 0x8Du &&
                    p[0xDBu] == 0xE8u && p[0xE8u] == 0xE8u && p[0xF0u] == 0x0Fu && p[0xF1u] == 0x84u) {
                    const uint32_t nst = DecodeRel32Target(pe, i5a + 0x73u, 1u, 5u, true);
                    out.rva_reader_next_stmt_fn      = nst;
                    out.rva_persistent_read_err_site = i5a + 0xD4u;
                    out.rva_persistent_read_loop_tgt = DecodeRel32Target(pe, i5a + 0xF0u, 2u, 6u, true);
                    const uint8_t* pn = pe.RvaToPtr(nst, 0x200u);
                    if (pn && pn[0x8Au] == 0xE8u && pn[0xB6u] == 0xE8u &&
                        pn[0x15Cu] == 0xE8u && pn[0x1E1u] == 0xE8u) {
                        out.rva_reader_read_var_fn    = DecodeRel32Target(pe, nst + 0x8Au,  1u, 5u, true);
                        out.rva_ctoken_assign_fn      = DecodeRel32Target(pe, nst + 0xB6u,  1u, 5u, true);
                        out.rva_toktable_getstr_fn    = DecodeRel32Target(pe, nst + 0x15Cu, 1u, 5u, true);
                        out.rva_ctoken_move_assign_fn = DecodeRel32Target(pe, nst + 0x1E1u, 1u, 5u, true);
                    }
                }
            }

            static constexpr uint8_t kI5b[26] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x18u, 0x48u, 0x89u, 0x6Cu, 0x24u, 0x20u,
                0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x41u, 0x0Fu, 0xB6u, 0xD8u,
                0x48u, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0x91u, 0x88u
            };
            out.rva_reader_get_string_fn = find_unique(kI5b, sizeof(kI5b));
        }

        // CWriter::WriteOpenBlock / WriteCloseBlock / WriteFixedPoint / WriteFloat
        {
            static constexpr uint8_t kI6a[21] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0x8Bu, 0x41u, 0x08u,
                0x48u, 0x8Bu, 0xD9u, 0x85u, 0xC0u, 0x78u, 0x35u, 0xBAu, 0x10u, 0x00u, 0x00u, 0x00u
            };
            out.rva_writer_open_blk_fn = find_unique(kI6a, sizeof(kI6a));

            static constexpr uint8_t kI6bP[28] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u, 0xFFu, 0x49u, 0x08u,
                0x48u, 0x8Bu, 0xD9u, 0xE8u, 0,0,0,0, 0x83u, 0x7Bu, 0x08u, 0x00u,
                0x7Cu, 0x1Fu, 0xBAu, 0x04u, 0x00u, 0x00u, 0x00u
            };
            static constexpr uint8_t kI6bM[28] = {
                1,1,1,1,1,1,1,1,1, 1,1,1,1, 0,0,0,0, 1,1,1,1, 1,1,1,1,1,1,1
            };
            out.rva_writer_close_blk_fn = find_masked(kI6bP, kI6bM, sizeof(kI6bP));

            static constexpr uint8_t kI6c[21] = {
                0x40u, 0x53u, 0x48u, 0x81u, 0xECu, 0x40u, 0x01u, 0x00u, 0x00u,
                0x48u, 0x8Bu, 0xD9u, 0x80u, 0x79u, 0x18u, 0x00u, 0x74u, 0x10u, 0x48u, 0x8Bu, 0x12u
            };
            out.rva_writer_fixed_fn = find_unique(kI6c, sizeof(kI6c));

            static constexpr uint8_t kI6d[24] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x57u, 0x48u, 0x81u, 0xECu, 0x40u, 0x01u, 0x00u, 0x00u,
                0x48u, 0x8Bu, 0xD9u, 0xC7u, 0x44u, 0x24u, 0x20u, 0x0Du, 0x00u, 0x00u, 0x00u
            };
            out.rva_writer_float_fn = find_unique(kI6d, sizeof(kI6d));
        }

        // Bulk array readers, CFixedPoint::FromString, GetFixedPoint, CBinaryLexer::NextToken, WriteToken
        {
            static constexpr uint8_t kI7Arr[10] = {
                0x4Cu, 0x8Du, 0x85u, 0x30u, 0x01u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x15u
            };
            for_each_match(kI7Arr, nullptr, sizeof(kI7Arr), [&](uint32_t i) -> bool {
                if (i + 28u <= ts &&
                    text[i + 14u] == 0x48u && text[i + 15u] == 0x8Bu && text[i + 16u] == 0x8Eu &&
                    text[i + 17u] == 0x88u && text[i + 18u] == 0x02u && text[i + 21u] == 0xE8u) {
                    const uint32_t fmt_rva = DecodeRel32Target(pe, tv + i + 7u, 3u, 7u, false);
                    const uint32_t fn = ResolveRootFunctionRva(pe, tv + i);
                    if (match_cstr_at_rva(fmt_rva, "%f")) out.rva_reader_float_arr_fn = fn;
                    else if (match_cstr_at_rva(fmt_rva, "%i")) out.rva_reader_int_arr_fn = fn;
                    else if (match_cstr_at_rva(fmt_rva, "%u")) out.rva_reader_uint_arr_fn = fn;
                }
                return true;
            });

            static constexpr uint8_t kI7dP[30] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x56u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xF1u, 0x48u, 0x8Bu, 0xDAu, 0x48u, 0x8Bu, 0xCAu, 0xE8u,
                0,0,0,0, 0x45u, 0x33u, 0xC0u, 0x4Cu, 0x8Bu, 0xD8u
            };
            static constexpr uint8_t kI7dM[30] = {
                1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1
            };
            out.rva_fixed_from_str_fn = find_masked(kI7dP, kI7dM, sizeof(kI7dP));

            static constexpr uint8_t kI7e[30] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xD9u, 0x48u, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0x49u, 0x30u,
                0x48u, 0x8Bu, 0x01u, 0xFFu, 0x50u, 0x18u, 0x84u, 0xC0u, 0x74u, 0x38u
            };
            for_each_match(kI7e, nullptr, sizeof(kI7e), [&](uint32_t i) -> bool {
                if (i + 0x6Au <= ts && text[i + 0x60u] == 0xE8u) {
                    const uint32_t tgt = DecodeRel32Target(pe, tv + i + 0x60u, 1u, 5u, true);
                    if (out.rva_tok_get_fixed_fn && tgt == out.rva_tok_get_fixed_fn) {
                        out.rva_reader_get_fixed_fn = tv + i;
                        return false;
                    }
                }
                return true;
            });

            static constexpr uint8_t kI7f[25] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x18u, 0x55u, 0x56u, 0x57u, 0x48u, 0x8Bu, 0xECu,
                0x48u, 0x83u, 0xECu, 0x50u, 0x48u, 0x8Bu, 0xF1u, 0x80u, 0xB9u, 0x3Cu, 0x01u, 0x00u, 0x00u, 0x01u
            };
            const uint32_t i7f = find_unique(kI7f, sizeof(kI7f));
            if (i7f) {
                out.rva_bin_lexer_next_fn = i7f;
                const uint8_t* p = pe.RvaToPtr(i7f, 0x230u);
                if (p && p[0xC6u] == 0xE8u && p[0x228u] == 0xE8u) {
                    out.rva_tok_reserve_fn     = DecodeRel32Target(pe, i7f + 0xC6u,  1u, 5u, true);
                    out.rva_tok_lookup_cstr_fn = DecodeRel32Target(pe, i7f + 0x228u, 1u, 5u, true);
                }
            }

            static constexpr uint8_t kI7g[24] = {
                0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x55u, 0x56u, 0x57u, 0x48u, 0x8Bu, 0xECu,
                0x48u, 0x83u, 0xECu, 0x50u, 0x80u, 0x79u, 0x18u, 0x00u, 0x48u, 0x8Bu, 0xFAu, 0x8Bu, 0x1Au
            };
            out.rva_writer_token_fn = find_unique(kI7g, sizeof(kI7g));
        }

        // True CPU Visual-Frame Decoupler & GUI/Timer Freeze Eliminator (18 RVAs)
        {
            const uint8_t* const g_text    = pe.RvaToPtr(pe.text.va, pe.text.vsize);
            const size_t         g_text_sz = pe.text.vsize;
            auto find_all_sites = [&](const uint8_t* pat, size_t plen) -> std::vector<uint32_t> {
                std::vector<uint32_t> hits;
                if (!g_text || g_text_sz < plen) return hits;
                for (size_t i = 0u; i + plen <= g_text_sz; ++i) {
                    if (g_text[i] == pat[0] && std::memcmp(g_text + i, pat, plen) == 0) {
                        hits.push_back(pe.text.va + static_cast<uint32_t>(i));
                    }
                }
                return hits;
            };

            static constexpr uint8_t kG1[12] = {
                0x8Bu, 0x90u, 0x34u, 0x01u, 0x00u, 0x00u, // mov edx, [rax+0x134]
                0x8Bu, 0x88u, 0x38u, 0x01u, 0x00u, 0x00u  // mov ecx, [rax+0x138]
            };
            const uint32_t g1_site = find_unique(kG1, sizeof(kG1));
            if (g1_site) {
                const uint32_t g1_fn = ResolveRootFunctionRva(pe, g1_site);
                if (g1_fn) out.rva_is_time_to_render_fn = g1_fn;
            }

            // CGameApplication::DoRender (0x00A363A0) — direct caller of G1 after `test dl, dl; je +0x15; movsd xmm1, [rip+...]`
            if (out.rva_is_time_to_render_fn) {
                static constexpr uint8_t kG2Pre[8] = { 0x84u, 0xD2u, 0x74u, 0x15u, 0xF2u, 0x0Fu, 0x10u, 0x0Du };
                const auto g2_hits = find_all_sites(kG2Pre, sizeof(kG2Pre));
                for (uint32_t s : g2_hits) {
                    const uint32_t tgt = DecodeRel32Target(pe, s + 12u, 1u, 5u, true);
                    if (tgt == out.rva_is_time_to_render_fn) {
                        out.rva_app_do_render_fn = ResolveRootFunctionRva(pe, s);
                        break;
                    }
                }
            }

            static constexpr uint8_t kG3[21] = {
                0x4Cu, 0x89u, 0xA1u, 0x80u, 0x01u, 0x00u, 0x00u,
                0x44u, 0x89u, 0xA1u, 0x9Cu, 0x01u, 0x00u, 0x00u,
                0x48u, 0x8Bu, 0x99u, 0x08u, 0x01u, 0x00u, 0x00u
            };
            const uint32_t g3_site = find_unique(kG3, sizeof(kG3));
            if (g3_site) out.rva_gui_handle_input_fn = ResolveRootFunctionRva(pe, g3_site);

            static constexpr uint8_t kG4a[16] = {
                0x40u, 0x53u, 0x48u, 0x83u, 0xECu, 0x20u,
                0x48u, 0x8Bu, 0xD9u, 0x48u, 0x81u, 0xC1u, 0xD0u, 0x07u, 0x00u, 0x00u
            };
            out.rva_ingame_mapicons_fn = find_unique(kG4a, sizeof(kG4a));

            static constexpr uint8_t kG4b[19] = {
                0x41u, 0x56u, 0x48u, 0x83u, 0xECu, 0x40u,
                0x4Cu, 0x8Bu, 0xF1u, 0x48u, 0x8Bu, 0x89u, 0x80u, 0x0Au, 0x00u, 0x00u,
                0x48u, 0x85u, 0xC9u
            };
            out.rva_ingame_uigrid_fn = find_unique(kG4b, sizeof(kG4b));

            // CGui::Update deferred-delete O(K*N) batch loop (0x01DC6BC0..0x01DC6CD1)
            static constexpr uint8_t kG5[10] = {
                0xC6u, 0x83u, 0x39u, 0x02u, 0x00u, 0x00u, 0x01u, // mov byte [rbx+0x239], 1
                0x48u, 0x63u, 0x2Du                              // movsxd rbp, [rip+disp32]
            };
            const uint32_t g5_site = find_unique(kG5, sizeof(kG5));
            if (g5_site) {
                const uint32_t loop_entry = g5_site + 7u;
                const uint8_t* p = pe.RvaToPtr(loop_entry, 0x120u);
                // Verify `js rel32` at +12 (`0F 88 disp32`) jumping to loop_done (0x01DC6CD1) and `mov rax, [rip+disp32]` at +0x20
                if (p && p[12] == 0x0Fu && p[13] == 0x88u &&
                    p[0x20] == 0x48u && p[0x21] == 0x8Bu && p[0x22] == 0x05u) {
                    const uint32_t cnt_rva = DecodeRel32Target(pe, loop_entry, 3u, 7u, false);
                    const uint32_t arr_rva = DecodeRel32Target(pe, loop_entry + 0x20u, 3u, 7u, false);
                    const uint32_t done_rva = DecodeRel32Target(pe, loop_entry + 12u, 2u, 6u, true);
                    if (IsDataVirtualRva(pe, cnt_rva) && IsDataVirtualRva(pe, arr_rva) &&
                        done_rva > loop_entry && done_rva < loop_entry + 0x200u) {
                        out.rva_gui_update_loop_site = loop_entry;
                        out.rva_gui_update_loop_done = done_rva;
                        out.rva_gui_deferred_del_cnt = cnt_rva;
                        out.rva_gui_deferred_del_arr = arr_rva;
                    }
                }
            }

            // CTimer::CTimer (0x01D605E0) & CTimer::~CTimer (0x01D60760) O(N) linked-list -> O(1)
            static constexpr uint8_t kG6a[12] = {
                0xC6u, 0x41u, 0x28u, 0x01u,
                0x48u, 0xC7u, 0x41u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u
            };
            const uint32_t g6a_site = find_unique(kG6a, sizeof(kG6a));
            if (g6a_site) {
                const uint32_t ctor_fn = ResolveRootFunctionRva(pe, g6a_site);
                if (ctor_fn) {
                    out.rva_timer_ctor_fn = ctor_fn;
                    // Search right after ctor_fn for CTimer::~CTimer containing the linked-list scan
                    static constexpr uint8_t kG6b[16] = {
                        0x48u, 0x39u, 0x19u, 0x74u, 0x0Eu,
                        0x48u, 0x8Bu, 0x40u, 0x10u,
                        0x48u, 0x8Bu, 0xC8u,
                        0x48u, 0x85u, 0xC0u, 0x75u
                    };
                    const auto g6b_hits = find_all_sites(kG6b, sizeof(kG6b));
                    for (uint32_t hs : g6b_hits) {
                        if (hs > ctor_fn && hs < ctor_fn + 0x400u) {
                            const uint32_t dtor_fn = ResolveRootFunctionRva(pe, hs);
                            const uint8_t* dp = dtor_fn ? pe.RvaToPtr(dtor_fn, 0xD8u) : nullptr;
                            if (dp &&
                                dp[0x0A] == 0x48u && dp[0x0B] == 0x8Du && dp[0x0C] == 0x05u && // lea rax, [rip+vtbl_a]
                                dp[0x19] == 0x4Cu && dp[0x1A] == 0x8Bu && dp[0x1B] == 0x05u && // mov r8, [rip+head]
                                dp[0x43] == 0x80u && dp[0x44] == 0x3Du &&                      // cmp byte [rip+iter], 0
                                dp[0x81] == 0x48u && dp[0x82] == 0x8Bu && dp[0x83] == 0x05u && // mov rax, [rip+tail]
                                dp[0xA2] == 0xE8u &&                                           // call operator delete
                                dp[0xA7] == 0xFFu && dp[0xA8] == 0x0Du &&                      // dec dword [rip+cnt]
                                dp[0xAD] == 0x48u && dp[0xAE] == 0x8Du && dp[0xAF] == 0x05u) { // lea rax, [rip+vtbl_b]
                                const uint32_t head_rva = DecodeRel32Target(pe, dtor_fn + 0x19u, 3u, 7u, false);
                                const uint32_t tail_rva = DecodeRel32Target(pe, dtor_fn + 0x81u, 3u, 7u, false);
                                const uint32_t cnt_rva  = DecodeRel32Target(pe, dtor_fn + 0xA7u, 2u, 6u, false);
                                const uint32_t iter_rva = DecodeRel32Target(pe, dtor_fn + 0x43u, 2u, 7u, false);
                                const uint32_t vt_a     = DecodeRel32Target(pe, dtor_fn + 0x0Au, 3u, 7u, false);
                                const uint32_t vt_b     = DecodeRel32Target(pe, dtor_fn + 0xADu, 3u, 7u, false);
                                const uint32_t del_fn   = DecodeRel32Target(pe, dtor_fn + 0xA2u, 1u, 5u, true);
                                if (IsDataVirtualRva(pe, head_rva) && tail_rva == head_rva + 8u &&
                                    cnt_rva == head_rva + 16u && iter_rva == head_rva + 20u &&
                                    vt_a && vt_b && del_fn) {
                                    out.rva_timer_dtor_fn       = dtor_fn;
                                    out.rva_timer_list_head     = head_rva;
                                    out.rva_timer_list_tail     = tail_rva;
                                    out.rva_timer_list_cnt      = cnt_rva;
                                    out.rva_timer_list_iter     = iter_rva;
                                    out.rva_timer_vtbl_a        = vt_a;
                                    out.rva_timer_vtbl_b        = vt_b;
                                    out.rva_crt_delete_sized_fn = del_fn;
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // Main & Worker Late-Game Cluster
            auto find_e8_callers = [&](uint32_t target_rva) -> std::vector<uint32_t> {
                std::vector<uint32_t> hits;
                ForEachCallTo(pe, target_rva, [&](uint32_t site) -> bool {
                    hits.push_back(site);
                    return true;
                });
                return hits;
            };

            // EffectButton loop (0x003CF656), CEffectButton::Update (0x01024600), CButtonEffect::Potential (0x00930DF0)
            {
                static constexpr uint8_t kM2LoopP[34] = {
                    0x4Cu, 0x63u, 0x3Du, 0,0,0,0, 0x4Du, 0x85u, 0xFFu, 0x7Eu, 0x33u,
                    0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x48u, 0x8Bu, 0x3Cu, 0xD8u,
                    0x48u, 0x8Bu, 0x07u, 0x48u, 0x8Bu, 0xCFu, 0xFFu, 0x90u, 0x90u, 0x03u, 0x00u
                };
                static constexpr uint8_t kM2LoopM[34] = {
                    1,1,1, 0,0,0,0, 1,1,1,1,1, 1,1,1, 0,0,0,0, 1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1
                };
                const uint32_t lp = find_masked(kM2LoopP, kM2LoopM, sizeof(kM2LoopP));
                if (lp) {
                    const uint8_t* p = pe.RvaToPtr(lp, 0x44u);
                    if (p && p[0x26u] == 0xE8u && p[0x32u] == 0xE8u) {
                        out.rva_effbtn_loop_site     = lp;
                        out.rva_effbtn_loop_done     = lp + 0x0Cu + static_cast<uint32_t>(static_cast<int8_t>(p[0x0Bu]));
                        out.rva_effbtn_arr_cnt       = DecodeRel32Target(pe, lp, 3u, 7u, false);
                        out.rva_effbtn_arr_ptr       = DecodeRel32Target(pe, lp + 0x0Cu, 3u, 7u, false);
                        out.rva_gui_is_parent_vis_fn = DecodeRel32Target(pe, lp + 0x26u, 1u, 5u, true);
                        out.rva_effbtn_update_fn     = DecodeRel32Target(pe, lp + 0x32u, 1u, 5u, true);
                    }
                }
                if (out.rva_effbtn_update_fn) {
                    const uint8_t* p = pe.RvaToPtr(out.rva_effbtn_update_fn, 0x3E0u);
                    if (p && p[0x3CDu] == 0xE8u) {
                        out.rva_btneff_potential_fn = DecodeRel32Target(pe, out.rva_effbtn_update_fn + 0x3CDu, 1u, 5u, true);
                    }
                }
            }

            // CGuiObject::UpdatePosition serial fast-path (`cmp edi, 1; jne +0x23`)
            {
                static constexpr uint8_t kM3a[23] = {
                    0x41u, 0x0Fu, 0x4Cu, 0xF8u, 0x83u, 0xFFu, 0x01u, 0x75u, 0x23u,
                    0x44u, 0x89u, 0xB5u, 0xE0u, 0x01u, 0x00u, 0x00u,
                    0x44u, 0x89u, 0x8Du, 0xE4u, 0x01u, 0x00u, 0x00u
                };
                const uint32_t m3a = find_unique(kM3a, sizeof(kM3a));
                if (m3a) out.rva_guipos_parfor_jne_site = m3a + 7u;
            }

            {
                static constexpr uint8_t kVis[8] = { 0x0Fu, 0xB6u, 0x81u, 0x08u, 0x01u, 0x00u, 0x00u, 0xC3u };
                static constexpr uint8_t kShd[8] = { 0x0Fu, 0xB6u, 0x81u, 0xB9u, 0x00u, 0x00u, 0x00u, 0xC3u };
                out.rva_gui_is_visible_fn    = find_unique(kVis, sizeof(kVis));
                out.rva_gui_should_render_fn = find_unique(kShd, sizeof(kShd));

                // Resolve ICF `mov al, 1; ret` (0x001C8A60) from .rdata vtable sibling of ShouldRender (+0x78 -> +0x2B8)
                if (out.rva_gui_should_render_fn && out.rva_gui_is_visible_fn) {
                    const uint64_t shd_va = pe.image_base + out.rva_gui_should_render_fn;
                    const uint64_t vis_va = pe.image_base + out.rva_gui_is_visible_fn;
                    const uint8_t* rd = pe.RvaToPtr(pe.rdata.va, pe.rdata.vsize);
                    if (rd && pe.rdata.vsize > 0x2C0u) {
                        for (uint32_t off = 0u; off + 0x248u <= pe.rdata.vsize; off += 8u) {
                            uint64_t v = 0;
                            std::memcpy(&v, rd + off, 8u);
                            if (v == shd_va) {
                                uint64_t v2 = 0;
                                std::memcpy(&v2, rd + off + (0x2B8u - 0x78u), 8u);
                                if (v2 != vis_va && v2 > pe.image_base && v2 < pe.image_base + pe.size_of_image) {
                                    const uint32_t cand = static_cast<uint32_t>(v2 - pe.image_base);
                                    const uint8_t* cp = pe.RvaToPtr(cand, 3u);
                                    if (cp && cp[0] == 0xB0u && cp[1] == 0x01u && cp[2] == 0xC3u) {
                                        out.rva_icf_ret_true_fn = cand;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                static constexpr uint8_t kRndP[34] = {
                    0x4Du, 0x85u, 0xC0u, 0x0Fu, 0x84u, 0,0,0,0,
                    0x4Cu, 0x8Bu, 0xDCu, 0x4Du, 0x89u, 0x43u, 0x18u, 0x49u, 0x89u, 0x53u, 0x10u,
                    0x55u, 0x53u, 0x57u, 0x41u, 0x56u, 0x49u, 0x8Du, 0x6Bu, 0xB9u,
                    0x48u, 0x81u, 0xECu, 0xF8u, 0x00u
                };
                static constexpr uint8_t kRndM[34] = {
                    1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1, 1,1,1,1,1
                };
                const uint32_t rnd = find_masked(kRndP, kRndM, sizeof(kRndP));
                if (rnd) {
                    const uint8_t* p = pe.RvaToPtr(rnd, 0xB0u);
                    if (p && p[0x60u] == 0x48u && p[0x61u] == 0x8Bu && p[0x62u] == 0x03u &&
                        p[0x9Bu] == 0x0Fu && p[0x9Cu] == 0x84u) {
                        out.rva_gui_render_node_loop_site = rnd + 0x60u;
                        out.rva_gui_render_node_draw_tgt  = rnd + 0xA1u;
                        out.rva_gui_render_node_skip_tgt  = DecodeRel32Target(pe, rnd + 0x9Bu, 2u, 6u, true);
                    }
                }
            }

            // s_AuraScratch Clear/Resize/ParFor + CollectFleetAuraSources
            {
                static constexpr uint8_t kM5P[25] = {
                    0x48u, 0x8Du, 0x0Du, 0,0,0,0, 0xE8u, 0,0,0,0,
                    0x8Du, 0x53u, 0x01u, 0xE8u, 0,0,0,0,
                    0x42u, 0x8Bu, 0x04u, 0x2Eu, 0x39u
                };
                static constexpr uint8_t kM5M[25] = {
                    1,1,1, 0,0,0,0, 1, 0,0,0,0, 1,1,1,1, 0,0,0,0, 1,1,1,1,1
                };
                const uint32_t ua = find_masked(kM5P, kM5M, sizeof(kM5P));
                if (ua) {
                    out.rva_aura_scratch_global    = DecodeRel32Target(pe, ua, 3u, 7u, false);
                    out.rva_aura_scratch_clear_fn  = DecodeRel32Target(pe, ua + 0x07u, 1u, 5u, true);
                    out.rva_aura_scratch_resize_fn = DecodeRel32Target(pe, ua + 0x0Fu, 1u, 5u, true);
                    const uint8_t* p = pe.RvaToPtr(ua + 0x27Eu, 5u);
                    if (p && p[0] == 0xE8u) {
                        out.rva_aura_parfor_fn = DecodeRel32Target(pe, ua + 0x27Eu, 1u, 5u, true);
                    }
                }
                if (out.rva_aura_arr30_scan_site) {
                    const uint32_t ca = ResolveRootFunctionRva(pe, out.rva_aura_arr30_scan_site);
                    if (ca) {
                        out.rva_collect_aura_sources_fn = ca;
                        const uint8_t* p = pe.RvaToPtr(ca, 0x800u);
                        if (p && p[0x650u] == 0xE8u && p[0x662u] == 0xE8u &&
                            p[0x6B7u] == 0xE8u && p[0x782u] == 0xE8u) {
                            out.rva_ship_get_owner_fn      = DecodeRel32Target(pe, ca + 0x650u, 1u, 5u, true);
                            out.rva_country_is_hostile_fn  = DecodeRel32Target(pe, ca + 0x662u, 1u, 5u, true);
                            out.rva_crt_new_fn             = DecodeRel32Target(pe, ca + 0x6B7u, 1u, 5u, true);
                            out.rva_country_is_friendly_fn = DecodeRel32Target(pe, ca + 0x782u, 1u, 5u, true);
                        }
                    }
                }
            }

            {
                static constexpr uint8_t kM6a[10] = { 0x48u, 0x6Bu, 0xC1u, 0x38u, 0x46u, 0x39u, 0x14u, 0x08u, 0x74u, 0x50u };
                const uint32_t m6s = find_unique(kM6a, sizeof(kM6a));
                if (m6s) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, m6s);
                    const uint8_t* p  = fn ? pe.RvaToPtr(fn, 0xE0u) : nullptr;
                    if (p && p[0x06u] == 0x48u && p[0x8Bu] == 0xF3u && p[0xB2u] == 0xE8u && p[0xC0u] == 0xF3u) {
                        out.rva_get_graph_pos_fn  = fn;
                        out.rva_ingame_idler_ptr  = DecodeRel32Target(pe, fn + 0x06u, 3u, 7u, false);
                        out.rva_graph_scale_a_ptr = DecodeRel32Target(pe, fn + 0x8Bu, 4u, 8u, false);
                        out.rva_vec3_copy_fn      = DecodeRel32Target(pe, fn + 0xB2u, 1u, 5u, true);
                        out.rva_graph_scale_b_ptr = DecodeRel32Target(pe, fn + 0xC0u, 4u, 8u, false);
                    }
                }
                static constexpr uint8_t kM6bP[45] = {
                    0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x55u, 0x56u, 0x57u,
                    0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                    0x48u, 0x8Du, 0x6Cu, 0x24u, 0xD9u, 0x48u, 0x81u, 0xECu, 0xC0u, 0x00u, 0x00u, 0x00u,
                    0x48u, 0x8Bu, 0xF9u, 0x4Cu, 0x8Bu, 0x2Du, 0,0,0,0,
                    0x49u, 0x63u, 0x85u, 0xE4u, 0x04u, 0x00u, 0x00u
                };
                static constexpr uint8_t kM6bM[45] = {
                    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1
                };
                out.rva_graph_pos_loop_fn = find_masked(kM6bP, kM6bM, sizeof(kM6bP));
            }

            {
                static constexpr uint8_t kM7[32] = {
                    0x48u, 0x89u, 0x4Cu, 0x24u, 0x08u, 0x55u, 0x57u, 0x41u, 0x57u,
                    0x48u, 0x83u, 0xECu, 0x20u, 0x8Bu, 0x41u, 0x6Cu, 0x45u, 0x33u, 0xD2u,
                    0x33u, 0xFFu, 0x89u, 0x04u, 0x24u, 0x49u, 0x63u, 0xE9u, 0x44u, 0x8Bu, 0xFAu, 0x4Du, 0x8Bu
                };
                out.rva_get_entities_in_scenes_fn = find_unique(kM7, sizeof(kM7));
            }

            // CFleetCombat::Update (0x00E8E080) isqrt64 + target dedup
            {
                static constexpr uint8_t kM8[38] = {
                    0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x55u, 0x56u, 0x57u,
                    0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                    0x48u, 0x8Du, 0x6Cu, 0x24u, 0xD9u, 0x48u, 0x81u, 0xECu, 0xB0u, 0x00u, 0x00u, 0x00u,
                    0x44u, 0x8Bu, 0x79u, 0x1Cu, 0x45u, 0x33u, 0xE4u, 0x4Cu, 0x8Bu, 0xEAu
                };
                const uint32_t m8 = find_unique(kM8, sizeof(kM8));
                if (m8) {
                    out.rva_fc_update_m8_fn = m8;
                    const uint8_t* p = pe.RvaToPtr(m8, 0x800u);
                    if (p && p[0x1CEu] == 0xE8u && p[0x1F6u] == 0x48u && p[0x1F7u] == 0x8Bu && p[0x1F8u] == 0x3Du &&
                        p[0x75Fu] == 0x49u && p[0x760u] == 0x83u && p[0x761u] == 0xF8u && p[0x762u] == 0x01u) {
                        out.rva_fc_target_dedup_site = m8 + 0x1CEu;
                        out.rva_fc_target_dedup_done = m8 + 0x1FDu;
                        out.rva_fc_resolve_target_fn = DecodeRel32Target(pe, m8 + 0x1CEu, 1u, 5u, true);
                        out.rva_fc_null_target_ptr   = DecodeRel32Target(pe, m8 + 0x1F6u, 3u, 7u, false);
                        out.rva_fc_update_isqrt_site = m8 + 0x75Fu;
                        out.rva_fc_update_isqrt_done = m8 + 0x7A1u;
                    }
                }
            }

            // CMapIcon::UpdateFadeAndProject (0x01799DC0) + Worker (0x017845A0)
            {
                static constexpr uint8_t kW12[30] = {
                    0x48u, 0x8Bu, 0xC4u, 0x53u, 0x56u, 0x57u, 0x48u, 0x81u, 0xECu, 0xA0u, 0x00u, 0x00u, 0x00u,
                    0x0Fu, 0x29u, 0x70u, 0xD8u, 0x48u, 0x8Bu, 0xF9u,
                    0x0Fu, 0xB6u, 0x89u, 0x84u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x29u, 0x78u
                };
                const uint32_t mi = find_unique(kW12, sizeof(kW12));
                if (mi) {
                    out.rva_mapicon_update_fn = mi;
                    const uint8_t* p = pe.RvaToPtr(mi, 0x140u);
                    if (p && p[0x1Fu] == 0x48u && p[0x124u] == 0x48u) {
                        out.rva_game_ptr     = DecodeRel32Target(pe, mi + 0x1Fu, 3u, 7u, false);
                        out.rva_graphics_ptr = DecodeRel32Target(pe, mi + 0x124u, 3u, 7u, false);
                    }
                    for (uint32_t csite : find_e8_callers(mi)) {
                        const uint32_t root = ResolveRootFunctionRva(pe, csite);
                        const uint8_t* rp = root ? pe.RvaToPtr(root, 0xC0u) : nullptr;
                        if (rp && rp[0x23u] == 0xF0u && rp[0x24u] == 0x0Fu && rp[0x25u] == 0xC1u && rp[0x26u] == 0x19u &&
                            rp[0xAFu] == 0x48u && rp[0xB6u] == 0xE8u) {
                            out.rva_mapicon_worker_fn = root;
                            out.rva_tls_ctx_reg_ptr   = DecodeRel32Target(pe, root + 0xAFu, 3u, 7u, false);
                            out.rva_tls_ctx_get_fn    = DecodeRel32Target(pe, root + 0xB6u, 1u, 5u, true);
                            break;
                        }
                    }
                }
            }

            // Eigen bloat in Octree (0x010BBEE0), Skeleton (0x01E70B90), EigenAssert (0x003A9770), Slerp (0x01E73FA0)
            {
                static constexpr uint8_t kOct[38] = {
                    0x48u, 0x8Bu, 0xC4u, 0x4Cu, 0x89u, 0x40u, 0x18u, 0x89u, 0x50u, 0x10u, 0x89u, 0x48u, 0x08u,
                    0x55u, 0x53u, 0x56u, 0x57u, 0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                    0x48u, 0x8Du, 0xA8u, 0xF8u, 0xF9u, 0xFFu, 0xFFu, 0x48u, 0x81u, 0xECu, 0xC8u, 0x06u, 0x00u
                };
                const uint32_t oct = find_unique(kOct, sizeof(kOct));
                if (oct) {
                    uint32_t b = 0, e = 0;
                    if (pe.LookupFunction(oct, b, e)) {
                        out.rva_octree_update_fn  = b;
                        out.rva_octree_update_end = e;
                    }
                }
                static constexpr uint8_t kSkel[34] = {
                    0x48u, 0x89u, 0x54u, 0x24u, 0x10u, 0x55u, 0x56u, 0x57u,
                    0x41u, 0x54u, 0x41u, 0x55u, 0x41u, 0x56u, 0x41u, 0x57u,
                    0x48u, 0x81u, 0xECu, 0x80u, 0x09u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x6Cu, 0x24u, 0x20u,
                    0x48u, 0x89u, 0x9Du, 0xA0u, 0x09u, 0x00u
                };
                const uint32_t sk = find_unique(kSkel, sizeof(kSkel));
                if (sk) {
                    uint32_t b = 0, e = 0;
                    if (pe.LookupFunction(sk, b, e)) {
                        out.rva_skel_update_fn  = b;
                        out.rva_skel_update_end = e;
                        ForEachCallInWindow(pe, b, 0u, e - b, [&](uint32_t, uint32_t tgt) -> bool {
                            const uint8_t* tp = pe.RvaToPtr(tgt, 24u);
                            if (!tp) return true;
                            if (!out.rva_eigen_ret4_fn && tp[0] == 0xB8u && tp[1] == 0x04u && tp[2] == 0x00u &&
                                tp[3] == 0x00u && tp[4] == 0x00u && tp[5] == 0xC3u) {
                                out.rva_eigen_ret4_fn = tgt;
                            } else if (!out.rva_eigen_noop_fn && tp[0] == 0xC2u && tp[1] == 0x00u && tp[2] == 0x00u) {
                                out.rva_eigen_noop_fn = tgt;
                            } else if (!out.rva_eigen_assert_store_fn &&
                                       tp[0] == 0x48u && tp[1] == 0x89u && tp[2] == 0x5Cu && tp[3] == 0x24u && tp[4] == 0x08u &&
                                       tp[15] == 0x57u && tp[20] == 0x49u && tp[21] == 0x8Bu && tp[22] == 0xE9u) {
                                out.rva_eigen_assert_store_fn = tgt;
                            }
                            return !(out.rva_eigen_ret4_fn && out.rva_eigen_noop_fn && out.rva_eigen_assert_store_fn);
                        });
                    }
                }
                static constexpr uint8_t kSlerp[34] = {
                    0x48u, 0x8Bu, 0xC4u, 0x48u, 0x89u, 0x68u, 0x18u, 0x48u, 0x89u, 0x70u, 0x20u, 0x57u,
                    0x48u, 0x81u, 0xECu, 0xC0u, 0x00u, 0x00u, 0x00u, 0x44u, 0x0Fu, 0x29u, 0x40u, 0xC8u,
                    0x48u, 0x8Bu, 0xFAu, 0x44u, 0x0Fu, 0x29u, 0x48u, 0xB8u, 0x49u, 0x8Bu
                };
                out.rva_quat_slerp_fn = find_unique(kSlerp, sizeof(kSlerp));
            }

            // Opinion Trigger (0x0077AF00) + Bilinear Loop (0x007D6A57)
            {
                static constexpr uint8_t kW1P[34] = {
                    0x48u, 0x8Bu, 0x0Du, 0,0,0,0, 0x48u, 0x89u, 0x4Cu, 0x24u, 0x68u,
                    0x8Bu, 0x81u, 0xFCu, 0x02u, 0x00u, 0x00u, 0x85u, 0xC0u, 0x0Fu, 0x8Eu, 0,0,0,0,
                    0x45u, 0x33u, 0xFFu, 0x48u, 0x89u, 0x85u, 0xD8u, 0x0Eu
                };
                static constexpr uint8_t kW1M[34] = {
                    1,1,1, 0,0,0,0, 1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1
                };
                const uint32_t op = find_masked(kW1P, kW1M, sizeof(kW1P));
                if (op) {
                    const uint8_t* p = pe.RvaToPtr(op, 0x60u);
                    if (p && p[0x3Au] == 0xE8u && p[0x51u] == 0xE8u) {
                        out.rva_calc_opinion_loop_site = op;
                        out.rva_calc_opinion_loop_done = DecodeRel32Target(pe, op + 0x14u, 2u, 6u, true);
                        out.rva_opmod_db_ptr           = DecodeRel32Target(pe, op, 3u, 7u, false);
                        out.rva_opmod_eval_trig_fn     = DecodeRel32Target(pe, op + 0x3Au, 1u, 5u, true);
                        out.rva_opmod_eval_val_fn      = DecodeRel32Target(pe, op + 0x51u, 1u, 5u, true);
                    }
                }
            }

            // Casus Belli outer filter (0x0076F45F) + Potential (0x008AB820) / IsValid (0x008AB9B0)
            if (out.rva_cb_loop_entry_site && out.rva_cb_dedup_new_tgt) {
                const uint32_t flt = out.rva_cb_loop_entry_site + 0x1Fu;
                const uint8_t* p = pe.RvaToPtr(flt, 0x30u);
                if (p && p[0] == 0x4Cu && p[1] == 0x8Bu && p[2] == 0x3Du && p[0x24u] == 0x0Fu && p[0x25u] == 0x8Du) {
                    out.rva_cb_outer_filter_site = flt;
                    out.rva_cb_outer_next_tgt    = DecodeRel32Target(pe, flt + 0x24u, 2u, 6u, true);
                }
                const uint8_t* q = pe.RvaToPtr(out.rva_cb_dedup_new_tgt, 0x50u);
                if (q && q[0x31u] == 0xE8u && q[0x41u] == 0xE8u) {
                    out.rva_cb_potential_fn = DecodeRel32Target(pe, out.rva_cb_dedup_new_tgt + 0x31u, 1u, 5u, true);
                    out.rva_cb_isvalid_fn   = DecodeRel32Target(pe, out.rva_cb_dedup_new_tgt + 0x41u, 1u, 5u, true);
                }
            }

            if (out.rva_dec_prereq_site) {
                const uint32_t dp = ResolveRootFunctionRva(pe, out.rva_dec_prereq_site);
                const uint8_t* p  = dp ? pe.RvaToPtr(dp, 0x2D0u) : nullptr;
                if (p && p[0x34u] == 0xE8u && p[0x63u] == 0x48u && p[0x98u] == 0x48u &&
                    p[0xB8u] == 0x4Cu && p[0xEAu] == 0x48u && p[0x158u] == 0xE8u &&
                    p[0x21Du] == 0x4Cu && p[0x24Fu] == 0x48u && p[0x26Cu] == 0x4Cu &&
                    p[0x29Eu] == 0x48u && p[0x2B4u] == 0x48u) {
                    out.rva_dec_potential_fn       = dp;
                    out.rva_scope_get_planet_fn    = DecodeRel32Target(pe, dp + 0x34u,  1u, 5u, true);
                    out.rva_country_pool_ptr       = DecodeRel32Target(pe, dp + 0x63u,  3u, 7u, false);
                    out.rva_null_country_ptr       = DecodeRel32Target(pe, dp + 0x98u,  3u, 7u, false);
                    out.rva_planet_sys_pool_ptr    = DecodeRel32Target(pe, dp + 0xB8u,  3u, 7u, false);
                    out.rva_null_planet_sys_ptr    = DecodeRel32Target(pe, dp + 0xEAu,  3u, 7u, false);
                    out.rva_planet_is_occupied_fn  = DecodeRel32Target(pe, dp + 0x158u, 1u, 5u, true);
                    out.rva_buildq_pool_ptr        = DecodeRel32Target(pe, dp + 0x21Du, 3u, 7u, false);
                    out.rva_null_buildq_ptr        = DecodeRel32Target(pe, dp + 0x24Fu, 3u, 7u, false);
                    out.rva_builditem_pool_ptr     = DecodeRel32Target(pe, dp + 0x26Cu, 3u, 7u, false);
                    out.rva_null_builditem_ptr     = DecodeRel32Target(pe, dp + 0x29Eu, 3u, 7u, false);
                    out.rva_dec_item_type_desc_ptr = DecodeRel32Target(pe, dp + 0x2B4u, 3u, 7u, false);
                }
            }

            // CSR Fleet Visibility Index (0x007E3180, 0x00348DD0, 0x007E45B0, 0x00F94030, 0x007A46C0)
            {
                static constexpr uint8_t kW3Vis[24] = {
                    0x48u, 0x8Bu, 0xF1u, 0x48u, 0x8Bu, 0x89u, 0x58u, 0x1Fu, 0x00u, 0x00u,
                    0x8Bu, 0x86u, 0x60u, 0x1Fu, 0x00u, 0x00u, 0x85u, 0xC0u, 0x7Eu, 0x1Fu, 0x0Fu, 0x1Fu, 0x00u, 0x80u
                };
                const uint32_t vs = find_unique(kW3Vis, sizeof(kW3Vis));
                if (vs) {
                    const uint32_t vf = ResolveRootFunctionRva(pe, vs);
                    if (vf) {
                        out.rva_vis_fleets_fn = vf;
                        const uint8_t* p = pe.RvaToPtr(vf, 0x440u);
                        if (p && p[0x3CDu] == 0xE8u) {
                            out.rva_u32_arr_insert_fn = DecodeRel32Target(pe, vf + 0x3CDu, 1u, 5u, true);
                        }
                        for (uint32_t csite : find_e8_callers(vf)) {
                            const uint32_t wr = ResolveRootFunctionRva(pe, csite);
                            if (!wr) continue;
                            const auto wcallers = find_e8_callers(wr);
                            if (wcallers.size() == 1u) {
                                const uint32_t pf = ResolveRootFunctionRva(pe, wcallers[0]);
                                if (pf && pf != wr) {
                                    out.rva_vis_fleets_parfor_fn = pf;
                                    break;
                                }
                            }
                        }
                    }
                }
                static constexpr uint8_t kW3Csf[24] = {
                    0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x48u, 0x89u, 0x74u, 0x24u, 0x10u,
                    0x44u, 0x88u, 0x44u, 0x24u, 0x18u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                    0x48u, 0x8Bu, 0x42u, 0x18u
                };
                const uint32_t csf = find_unique(kW3Csf, sizeof(kW3Csf));
                if (csf) {
                    out.rva_can_see_fleet_fn = csf;
                    const uint8_t* p = pe.RvaToPtr(csf, 0x1B0u);
                    if (p && p[0x197u] == 0xE8u) {
                        out.rva_fleet_is_uncloaked_fn = DecodeRel32Target(pe, csf + 0x197u, 1u, 5u, true);
                    }
                }
                static constexpr uint8_t kW3Eff[29] = {
                    0x40u, 0x57u, 0x48u, 0x81u, 0xECu, 0xA0u, 0x00u, 0x00u, 0x00u,
                    0x83u, 0xBAu, 0x90u, 0x06u, 0x00u, 0x00u, 0x04u,
                    0x4Cu, 0x8Bu, 0xD2u, 0x48u, 0x8Bu, 0xF9u, 0x74u, 0x14u,
                    0x8Bu, 0x82u, 0xA8u, 0x05u, 0x00u
                };
                out.rva_fleet_get_eff_sys_fn = find_unique(kW3Eff, sizeof(kW3Eff));

                static constexpr uint8_t kW3Rel[26] = {
                    0x41u, 0x8Bu, 0x40u, 0x20u, 0x49u, 0x8Bu, 0xF0u,
                    0x25u, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x48u, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0xD9u,
                    0x3Bu, 0x81u, 0x00u, 0x00u, 0x00u, 0x00u, 0x7Du, 0x23u
                };
                static constexpr uint8_t kW3RelM[26] = {
                    1,1,1,1,1,1,1,
                    1,1,1,1,1,1,1,1,1,1,1,
                    1,1,0,0,1,1,1,1
                };
                const uint32_t rfs = find_masked(kW3Rel, kW3RelM, sizeof(kW3Rel));
                if (rfs) out.rva_country_get_rel_flags_fn = ResolveRootFunctionRva(pe, rfs);
            }

            // CScopeChangeTrigger::EvaluateProfiled & ResolveScopeLink
            if (out.rva_scope_switch_err_site) {
                const uint32_t sc = ResolveRootFunctionRva(pe, out.rva_scope_switch_err_site);
                if (sc) {
                    ForEachInsnFrom(pe, sc, 0x78u, [&](uint32_t off, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                        if (off >= 0x38u && off + 12u <= 0x74u && info.len == 7u &&
                            ip[0] == 0x48u && ip[1] == 0x8Bu && ip[2] == 0x89u &&
                            ip[3] == 0xC8u && ip[4] == 0x00u && ip[5] == 0x00u && ip[6] == 0x00u) {
                            const auto cinfo = sig_x64::DecodeInsn(ip + 7u, 0x78u - (off + 7u));
                            if (cinfo.is_direct_call_rel32) {
                                const uint32_t tgt = ValidDirectBranchTarget(pe, sc + off + 7u, cinfo);
                                if (tgt) {
                                    out.rva_scope_change_eval_fn  = sc;
                                    out.rva_resolve_scope_link_fn = tgt;
                                    return false;
                                }
                            }
                        }
                        return true;
                    });
                }
            }

            // CShip::UpdateMovementParallel (0x00DB9930) + Worker (0x00F5D860)
            {
                static constexpr uint8_t kW5[23] = {
                    0x40u, 0x53u, 0x48u, 0x81u, 0xECu, 0x90u, 0x00u, 0x00u, 0x00u,
                    0x48u, 0x8Bu, 0x41u, 0x20u, 0x48u, 0x8Bu, 0xD9u, 0x48u, 0x83u, 0xC1u, 0x20u, 0xFFu, 0x50u, 0x70u
                };
                const uint32_t sm = find_unique(kW5, sizeof(kW5));
                if (sm) {
                    out.rva_ship_mov_par_fn = sm;
                    const uint8_t* p = pe.RvaToPtr(sm, 0x230u);
                    if (p && p[0x12Eu] == 0xE8u && p[0x136u] == 0xE8u &&
                        p[0x160u] == 0x48u && p[0x183u] == 0xE8u &&
                        p[0x1FBu] == 0xE8u && p[0x21Fu] == 0xE8u) {
                        out.rva_fleet_handle_resolve_fn = DecodeRel32Target(pe, sm + 0x12Eu, 1u, 5u, true);
                        out.rva_fleet_chk_a_fn          = DecodeRel32Target(pe, sm + 0x136u, 1u, 5u, true);
                        out.rva_fleet_chk_b_str_ptr     = DecodeRel32Target(pe, sm + 0x160u, 3u, 7u, false);
                        out.rva_fleet_chk_b_fn          = DecodeRel32Target(pe, sm + 0x183u, 1u, 5u, true);
                        out.rva_ship_combat_mov_fn      = DecodeRel32Target(pe, sm + 0x1FBu, 1u, 5u, true);
                        out.rva_ship_noncbt_mov_fn      = DecodeRel32Target(pe, sm + 0x21Fu, 1u, 5u, true);
                    }
                    if (out.rva_ship_noncbt_mov_fn) {
                        const uint8_t* np = pe.RvaToPtr(out.rva_ship_noncbt_mov_fn, 0xB0u);
                        if (np && np[0x19u] == 0x80u && np[0x8Au] == 0xE8u && np[0x99u] == 0xE8u) {
                            out.rva_instant_move_flag = DecodeRel32Target(pe, out.rva_ship_noncbt_mov_fn + 0x19u, 2u, 7u, false);
                            out.rva_fixed_cos_fn      = DecodeRel32Target(pe, out.rva_ship_noncbt_mov_fn + 0x8Au, 1u, 5u, true);
                            out.rva_fixed_sin_fn      = DecodeRel32Target(pe, out.rva_ship_noncbt_mov_fn + 0x99u, 1u, 5u, true);
                        }
                    }
                    for (uint32_t csite : find_e8_callers(sm)) {
                        const uint32_t root = ResolveRootFunctionRva(pe, csite);
                        const uint8_t* rp = root ? pe.RvaToPtr(root, 0x110u) : nullptr;
                        if (rp && rp[0x28u] == 0xF0u && rp[0x29u] == 0x0Fu && rp[0x2Au] == 0xC1u && rp[0x2Bu] == 0x19u &&
                            rp[0xF8u] == 0x48u && rp[0xF9u] == 0x8Bu && rp[0xFAu] == 0x0Du) {
                            out.rva_ship_mov_worker_fn = root;
                            out.rva_ship_mov_delta_ptr = DecodeRel32Target(pe, root + 0xF8u, 3u, 7u, false);
                            break;
                        }
                    }
                }
            }

            {
                static constexpr uint8_t kW6a[28] = {
                    0x4Du, 0x8Bu, 0xA5u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4Cu, 0x89u, 0x65u, 0x40u,
                    0x49u, 0x63u, 0x85u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x6Bu, 0xC0u, 0x70u,
                    0x49u, 0x03u, 0xC4u, 0x48u, 0x89u, 0x45u
                };
                static constexpr uint8_t kW6aM[28] = {
                    1,1,1,0,0,1,1,1,1,1,1,
                    1,1,1,0,0,1,1,1,1,1,1,
                    1,1,1,1,1,1
                };
                const uint32_t ui = find_masked(kW6a, kW6aM, sizeof(kW6a));
                if (ui) out.rva_upd_sys_intel_fn = ResolveRootFunctionRva(pe, ui);

                static constexpr uint8_t kW6b[24] = {
                    0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u, 0x48u, 0x89u, 0x74u, 0x24u, 0x18u,
                    0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x48u, 0x8Bu, 0x02u, 0x48u, 0x8Bu, 0xDAu, 0x48u, 0x8Bu, 0xF9u
                };
                out.rva_has_known_obj_fn = find_unique(kW6b, sizeof(kW6b));

                static constexpr uint8_t kOwnA[12] = { 0x8Bu, 0x81u, 0xB0u, 0x00u, 0x00u, 0x00u, 0x89u, 0x02u, 0x48u, 0x8Bu, 0xC2u, 0xC3u };
                static constexpr uint8_t kOwnB[12] = { 0x8Bu, 0x81u, 0x20u, 0x05u, 0x00u, 0x00u, 0x89u, 0x02u, 0x48u, 0x8Bu, 0xC2u, 0xC3u };
                out.rva_obj_get_owner_a_fn = find_unique(kOwnA, sizeof(kOwnA));
                out.rva_obj_get_owner_b_fn = find_unique(kOwnB, sizeof(kOwnB));
            }

            {
                static constexpr uint8_t kW7[29] = {
                    0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u, 0x48u, 0x89u, 0x7Cu, 0x24u, 0x20u,
                    0x41u, 0x54u, 0x41u, 0x56u, 0x41u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u,
                    0x4Cu, 0x8Bu, 0xE1u, 0x33u, 0xEDu, 0x48u, 0x8Bu, 0xCAu, 0xE8u
                };
                const uint32_t ar = find_unique(kW7, sizeof(kW7));
                if (ar) {
                    const uint8_t* p = pe.RvaToPtr(ar, 0xD0u);
                    if (p && p[0x1Cu] == 0xE8u && p[0xB8u] == 0x48u) {
                        out.rva_collect_known_rel_ids_fn = ar;
                        out.rva_scope_get_country_fn     = DecodeRel32Target(pe, ar + 0x1Cu, 1u, 5u, true);
                        out.rva_null_rel_holder_ptr      = DecodeRel32Target(pe, ar + 0xB8u, 3u, 7u, false);
                    }
                }
            }

            {
                static constexpr uint8_t kW8[7] = { 0xC7u, 0x45u, 0xF0u, 0x11u, 0x02u, 0x00u, 0x00u };
                const uint32_t rg = find_unique(kW8, sizeof(kW8));
                if (rg) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, rg);
                    const uint8_t* p  = fn ? pe.RvaToPtr(fn, 0x150u) : nullptr;
                    if (p && p[0x10u] == 0x48u && p[0x52u] == 0x48u && p[0x75u] == 0xE8u &&
                        p[0xC7u] == 0x48u && p[0x13Cu] == 0x48u) {
                        out.rva_ship_upd_regen_fn  = fn;
                        out.rva_regen_hull_def_ptr   = DecodeRel32Target(pe, fn + 0x52u,  3u, 7u, false);
                        out.rva_regen_armor_def_ptr  = DecodeRel32Target(pe, fn + 0xC7u,  3u, 7u, false);
                        out.rva_regen_shield_def_ptr = DecodeRel32Target(pe, fn + 0x13Cu, 3u, 7u, false);
                        const uint32_t sb_cb = DecodeRel32Target(pe, fn + 0x10u, 3u, 7u, false);
                        const uint8_t* sbp = sb_cb ? pe.RvaToPtr(sb_cb, 0x50u) : nullptr;
                        if (sbp && sbp[0] == 0x48u && sbp[0x39u] == 0x48u) {
                            out.rva_starbase_pool_ptr = DecodeRel32Target(pe, sb_cb, 3u, 7u, false);
                            out.rva_null_starbase_ptr = DecodeRel32Target(pe, sb_cb + 0x39u, 3u, 7u, false);
                        }
                        const uint32_t calc_fn = DecodeRel32Target(pe, fn + 0x75u, 1u, 5u, true);
                        const uint8_t* cp = calc_fn ? pe.RvaToPtr(calc_fn, 0x250u) : nullptr;
                        if (cp && cp[0x23Au] == 0x4Cu && cp[0x23Bu] == 0x3Bu && cp[0x23Cu] == 0x15u) {
                            out.rva_regen_combat_min_ptr = DecodeRel32Target(pe, calc_fn + 0x23Au, 3u, 7u, false);
                        }
                    }
                }
            }

            {
                static constexpr uint8_t kW9P[28] = {
                    0x48u, 0x63u, 0x41u, 0x24u, 0x45u, 0x33u, 0xDBu,
                    0x4Cu, 0x8Bu, 0x05u, 0,0,0,0, 0x48u, 0x8Bu, 0xEAu, 0x48u, 0x8Bu, 0xF1u,
                    0x85u, 0xC0u, 0x0Fu, 0x8Eu, 0xD4u, 0x00u, 0x00u, 0x00u
                };
                static constexpr uint8_t kW9M[28] = {
                    1,1,1,1,1,1,1, 1,1,1, 0,0,0,0, 1,1,1,1,1,1, 1,1,1,1,1,1,1,1
                };
                const uint32_t sn = find_masked(kW9P, kW9M, sizeof(kW9P));
                if (sn) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, sn);
                    const uint8_t* p  = fn ? pe.RvaToPtr(fn, 0x40u) : nullptr;
                    if (p && p[0x1Du] == 0x4Cu && p[0x32u] == 0x4Cu) {
                        out.rva_get_spy_network_fn = fn;
                        out.rva_null_spynet_ptr    = DecodeRel32Target(pe, fn + 0x1Du, 3u, 7u, false);
                        out.rva_spynet_pool_ptr    = DecodeRel32Target(pe, fn + 0x32u, 3u, 7u, false);
                    }
                }
            }

            {
                static constexpr uint8_t kW10a[11] = { 0x48u, 0x8Bu, 0x8Bu, 0x40u, 0x01u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0x01u, 0xFFu };
                for (uint32_t hs : find_all_sites(kW10a, sizeof(kW10a))) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, hs);
                    const uint8_t* p  = fn ? pe.RvaToPtr(fn, 0x60u) : nullptr;
                    if (p && p[0x00u] == 0x40u && p[0x01u] == 0x53u &&
                        p[0x06u] == 0x48u && p[0x07u] == 0x8Bu && p[0x08u] == 0x15u &&
                        p[0x15u] == 0x48u && p[0x16u] == 0x8Bu && p[0x17u] == 0x81u && p[0x18u] == 0x30u && p[0x19u] == 0x06u &&
                        p[0x45u] == 0x48u && p[0x46u] == 0x8Bu && p[0x47u] == 0x0Du) {
                        out.rva_has_valid_starbase_fn = fn;
                        out.rva_sb_obj_pool_ptr       = DecodeRel32Target(pe, fn + 0x06u, 3u, 7u, false);
                        out.rva_null_sb_obj_ptr       = DecodeRel32Target(pe, fn + 0x45u, 3u, 7u, false);
                        break;
                    }
                }
            }

            {
                static constexpr uint8_t kW11[24] = {
                    0x48u, 0x83u, 0xECu, 0x58u, 0x4Cu, 0x8Bu, 0xC9u, 0x83u, 0x7Au, 0x08u, 0xFFu,
                    0x0Fu, 0x84u, 0x98u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Du, 0x82u, 0x24u, 0x01u, 0x00u, 0x00u
                };
                out.rva_modnode_add_dep_fn = find_unique(kW11, sizeof(kW11));
            }

            {
                static constexpr uint8_t kW13[27] = {
                    0x4Cu, 0x8Bu, 0xD1u, 0x83u, 0xFAu, 0xFFu, 0x0Fu, 0x84u, 0x92u, 0x00u, 0x00u, 0x00u,
                    0x0Fu, 0xB6u, 0xC2u, 0x35u, 0xC5u, 0x9Du, 0x1Cu, 0x81u, 0x44u, 0x69u, 0xC8u, 0x93u, 0x01u, 0x00u, 0x01u
                };
                out.rva_cloak_det_lookup_fn = find_unique(kW13, sizeof(kW13));
            }

            // Extended Late-Game Cluster

            // ErrorLog variadic + 4 pre-format spam sites
            {
                static constexpr char kVarNotSetStr[] = "Variable %s is not set for scoped %s '%s' at %s";
                const uint32_t var_fn = ResolveUniqueStringFn(pe, kVarNotSetStr, sizeof(kVarNotSetStr) - 1u, true);
                if (var_fn) {
                    const uint8_t* p = pe.RvaToPtr(var_fn, 0x260u);
                    if (p) {
                        for (uint32_t off = 0u; off + 24u < 0x240u; ++off) {
                            // Site 0: lea rax, [rip+..]; mov [rsp+0x30], rax; mov dword [rsp+0x38], 0x11d
                            if (p[off] == 0x48u && p[off + 1u] == 0x8Du && p[off + 2u] == 0x05u &&
                                p[off + 7u] == 0x48u && p[off + 8u] == 0x89u && p[off + 9u] == 0x44u &&
                                p[off + 10u] == 0x24u && p[off + 11u] == 0x30u &&
                                p[off + 12u] == 0xC7u && p[off + 13u] == 0x44u && p[off + 14u] == 0x24u &&
                                p[off + 15u] == 0x38u) {
                                uint32_t line_no = 0u;
                                std::memcpy(&line_no, p + off + 16u, 4u);
                                if (!out.rva_err_var_not_set_site) {
                                    out.rva_err_var_not_set_site = var_fn + off;
                                } else if (!out.rva_err_no_mod_scope_site && line_no > 0x11Du) {
                                    out.rva_err_no_mod_scope_site = var_fn + off;
                                }
                            }
                            // Exit target: mov qword ptr [rbx], 0; mov rax, rbx
                            if (!out.rva_err_var_skip_tgt &&
                                p[off] == 0x48u && p[off + 1u] == 0xC7u && p[off + 2u] == 0x03u &&
                                p[off + 3u] == 0x00u && p[off + 4u] == 0x00u && p[off + 5u] == 0x00u &&
                                p[off + 6u] == 0x00u && p[off + 7u] == 0x48u && p[off + 8u] == 0x8Bu &&
                                p[off + 9u] == 0xC3u) {
                                out.rva_err_var_skip_tgt = var_fn + off;
                            }
                        }
                        // LogError is the direct call immediately before exit/after format setup (around +0x170..+0x200)
                        if (out.rva_err_no_mod_scope_site && out.rva_err_var_skip_tgt) {
                            const uint32_t s1 = out.rva_err_no_mod_scope_site - var_fn;
                            const uint32_t ex = out.rva_err_var_skip_tgt - var_fn;
                            ForEachCallInWindow(pe, var_fn, s1 + 12u, ex, [&](uint32_t, uint32_t callee) -> bool {
                                const uint8_t* cp = pe.RvaToPtr(callee, 16u);
                                // LogError variadic prologue: 48 89 54 24 10 4C 89 44 24 18 4C 89 4C 24 20
                                if (cp && cp[0] == 0x48u && cp[1] == 0x89u && cp[2] == 0x54u &&
                                    cp[3] == 0x24u && cp[4] == 0x10u &&
                                    cp[5] == 0x4Cu && cp[6] == 0x89u && cp[7] == 0x44u &&
                                    cp[8] == 0x24u && cp[9] == 0x18u &&
                                    cp[10] == 0x4Cu && cp[11] == 0x89u && cp[12] == 0x4Cu &&
                                    cp[13] == 0x24u && cp[14] == 0x20u) {
                                    out.rva_log_error_fn = callee;
                                    return false;
                                }
                                return true;
                            });
                        }
                    }
                }

                {
                    static constexpr uint8_t kS2P[35] = {
                        0x48u, 0x8Du, 0x05u, 0,0,0,0, 0x48u, 0x89u, 0x44u, 0x24u, 0x30u,
                        0xC7u, 0x44u, 0x24u, 0x38u, 0x92u, 0x01u, 0x00u, 0x00u,
                        0xC7u, 0x44u, 0x24u, 0x3Cu, 0x00u, 0x10u, 0x00u, 0x00u,
                        0x45u, 0x33u, 0xC0u, 0x48u, 0x8Bu, 0x56u, 0x08u
                    };
                    static constexpr uint8_t kS2M[35] = {
                        1,1,1, 0,0,0,0, 1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1
                    };
                    const uint32_t s2 = find_masked(kS2P, kS2M, sizeof(kS2P));
                    if (s2) {
                        out.rva_err_trig_var_site = s2;
                        const uint8_t* p = pe.RvaToPtr(s2, 0x100u);
                        if (p) {
                            for (uint32_t off = 0x20u; off + 8u < 0xF0u; ++off) {
                                if (p[off] == 0x48u && p[off + 1u] == 0xC7u && p[off + 2u] == 0x03u &&
                                    p[off + 3u] == 0x00u && p[off + 4u] == 0x00u && p[off + 5u] == 0x00u &&
                                    p[off + 6u] == 0x00u && p[off + 7u] == 0xEBu) {
                                    out.rva_err_trig_var_skip_tgt = s2 + off;
                                    break;
                                }
                            }
                        }
                    }
                }

                static constexpr char kDynFlagStr[] = "Could not get dynamic flag '%s' with target '%s' in scope: '%s' at %s";
                const uint32_t df_fn = ResolveUniqueStringFn(pe, kDynFlagStr, sizeof(kDynFlagStr) - 1u, true);
                if (df_fn) {
                    const uint8_t* p = pe.RvaToPtr(df_fn, 0x1C0u);
                    if (p) {
                        for (uint32_t off = 0u; off + 24u < 0x1A0u; ++off) {
                            if (!out.rva_err_dyn_flag_site &&
                                p[off] == 0x48u && p[off + 1u] == 0x8Du && p[off + 2u] == 0x05u &&
                                p[off + 7u] == 0x48u && p[off + 8u] == 0x89u && p[off + 9u] == 0x44u &&
                                p[off + 10u] == 0x24u && p[off + 11u] == 0x30u &&
                                p[off + 12u] == 0xC7u && p[off + 13u] == 0x44u && p[off + 14u] == 0x24u &&
                                p[off + 15u] == 0x38u) {
                                out.rva_err_dyn_flag_site = df_fn + off;
                            }
                            if (out.rva_err_dyn_flag_site && !out.rva_err_dyn_flag_skip_tgt &&
                                df_fn + off > out.rva_err_dyn_flag_site + 0x40u &&
                                p[off] == 0x48u && p[off + 1u] == 0x83u && p[off + 2u] == 0x7Cu &&
                                p[off + 3u] == 0x24u && p[off + 4u] == 0x68u && p[off + 5u] == 0x10u) {
                                out.rva_err_dyn_flag_skip_tgt = df_fn + off;
                                break;
                            }
                        }
                    }
                }
            }

            // CDecision::IsAllowed (0x004E8AF0) — caller of rva_dec_potential_fn with [rsi+0x6d4] check
            if (out.rva_dec_potential_fn) {
                static constexpr uint8_t kDecAlP[17] = {
                    0xE8u, 0,0,0,0, 0x84u, 0xC0u, 0x0Fu, 0x84u, 0,0,0,0,
                    0x44u, 0x39u, 0xAEu, 0xD4u
                };
                static constexpr uint8_t kDecAlM[17] = {
                    1, 0,0,0,0, 1,1, 1,1, 0,0,0,0, 1,1,1,1
                };
                const uint32_t site = find_masked(kDecAlP, kDecAlM, sizeof(kDecAlP));
                if (site && DecodeRel32Target(pe, site, 1u, 5u, true) == out.rva_dec_potential_fn) {
                    out.rva_dec_is_allowed_fn = ResolveRootFunctionRva(pe, site);
                }
            }

            // CModifier breakdown emplace, vals push, AutoFillDesign, GetOrCreateToken
            if (out.rva_cmod_add_modifier) {
                ForEachInsnFrom(pe, out.rva_cmod_add_modifier, 0x200u, [&](uint32_t off, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                    if (off >= 0x100u && off + 12u < 0x1F0u && info.len == 7u &&
                        ip[0] == 0x48u && ip[1] == 0x8Du && ip[2] == 0x8Eu &&
                        ip[3] == 0x88u && ip[4] == 0x00u && ip[5] == 0x00u && ip[6] == 0x00u) {
                        const auto cinfo = sig_x64::DecodeInsn(ip + 7u, 0x200u - (off + 7u));
                        if (cinfo.is_direct_call_rel32) {
                            const uint32_t tgt = ValidDirectBranchTarget(pe, out.rva_cmod_add_modifier + off + 7u, cinfo);
                            if (tgt) {
                                out.rva_cmod_breakdown_emplace_fn = tgt;
                                return false;
                            }
                        }
                    }
                    return true;
                });
            }
            if (out.rva_cmod_add_single) {
                ForEachCallInWindow(pe, out.rva_cmod_add_single, 0x70u, 0xA8u, [&](uint32_t, uint32_t tgt) -> bool {
                    if (tgt != out.rva_cmod_keys_push) {
                        out.rva_cmod_vals_push_fn = tgt;
                        return false;
                    }
                    return true;
                });
            }
            {
                static constexpr uint8_t kAf[23] = {
                    0x8Bu, 0x42u, 0x2Cu, 0x4Cu, 0x8Du, 0xBAu, 0x30u, 0x01u, 0x00u, 0x00u,
                    0x44u, 0x8Bu, 0xA2u, 0x2Cu, 0x01u, 0x00u, 0x00u, 0x33u, 0xEDu, 0x89u, 0x44u, 0x24u, 0x70u
                };
                const uint32_t s = find_unique(kAf, sizeof(kAf));
                if (s) out.rva_ship_autofill_design_fn = ResolveRootFunctionRva(pe, s);
            }
            {
                static constexpr uint8_t kTokP[26] = {
                    0x80u, 0x38u, 0x2Du, 0x0Fu, 0x84u, 0,0,0,0,
                    0x48u, 0x8Bu, 0xC3u, 0x48u, 0x83u, 0xFAu, 0x10u, 0x72u, 0x03u, 0x48u, 0x8Bu, 0x03u,
                    0x0Fu, 0xBEu, 0x00u, 0x83u, 0xC0u
                };
                static constexpr uint8_t kTokM[26] = {
                    1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1
                };
                const uint32_t s = find_masked(kTokP, kTokM, sizeof(kTokP));
                if (s) out.rva_tok_get_or_create_fn = ResolveRootFunctionRva(pe, s);
            }

            // Main-thread scoped GetOpinionOf (FocusDaily, FinishCard, RefreshActiveCards, UpdateStrategicWarData)
            {
                static constexpr char kFinishCardStr[] = "Country %ul %s finished card %ul (type %s)";
                static constexpr char kRefreshCardStr[] = "RefreshActiveCards for country %u";
                static constexpr char kStratWarStr[] = "Country [%u]: creating strategic war data";
                out.rva_focus_finish_card_fn   = ResolveUniqueStringFn(pe, kFinishCardStr,  sizeof(kFinishCardStr) - 1u, true);
                out.rva_focus_refresh_cards_fn = ResolveUniqueStringFn(pe, kRefreshCardStr, sizeof(kRefreshCardStr) - 1u, true);
                out.rva_ai_strat_war_fn        = ResolveUniqueStringFn(pe, kStratWarStr,    sizeof(kStratWarStr) - 1u, true);
                if (out.rva_focus_finish_card_fn && out.rva_focus_refresh_cards_fn) {
                    // Find unique caller of BOTH FinishCard and RefreshActiveCards
                    ForEachCallTo(pe, out.rva_focus_finish_card_fn, [&](uint32_t call_rva) -> bool {
                        const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
                        if (!fn) return true;
                        ForEachCallInWindow(pe, fn, 0u, 0x8F0u, [&](uint32_t, uint32_t tgt) -> bool {
                            if (tgt == out.rva_focus_refresh_cards_fn) {
                                out.rva_focus_daily_upd_fn = fn;
                                return false;
                            }
                            return true;
                        });
                        return out.rva_focus_daily_upd_fn == 0u;
                    });
                }
            }

            // CCountPopGroupTrigger::GetCount + CollectPopGroupsInScope + PopGroupPool
            {
                static constexpr uint8_t kR5P[28] = {
                    0xE8u, 0,0,0,0, 0x90u, 0x33u, 0xD2u, 0x48u, 0x8Bu, 0xCEu,
                    0xE8u, 0,0,0,0, 0x8Bu, 0xF8u, 0x48u, 0x8Bu, 0x9Du, 0xC8u, 0x00u, 0x00u, 0x00u,
                    0x3Bu, 0x43u, 0x14u
                };
                static constexpr uint8_t kR5M[28] = {
                    1, 0,0,0,0, 1,1,1,1,1,1, 1, 0,0,0,0, 1,1,1,1,1,1,1,1,1, 1,1,1
                };
                for_each_match(kR5P, kR5M, sizeof(kR5P), [&](uint32_t i) -> bool {
                    const uint32_t hit = tv + i;
                    const uint32_t fn  = ResolveRootFunctionRva(pe, hit);
                    const uint8_t* fp  = fn ? pe.RvaToPtr(fn, 0x260u) : nullptr;
                    static constexpr uint8_t kOff3D0[4] = { 0xD0u, 0x03u, 0x00u, 0x00u };
                    if (fp && ContainsBytes(fp, 0x250u, kOff3D0, 4u)) {
                        out.rva_count_pop_group_fn    = fn;
                        out.rva_collect_pop_groups_fn = DecodeRel32Target(pe, hit + 11u, 1u, 5u, true);
                        for (uint32_t off = 0x160u; off + 10u < 0x230u; ++off) {
                            if (!out.rva_popgroup_pool_ptr &&
                                fp[off] == 0x4Cu && fp[off + 1u] == 0x8Bu && fp[off + 2u] == 0x05u) {
                                const uint32_t tgt = DecodeRel32Target(pe, fn + off, 3u, 7u, false);
                                if (IsDataVirtualRva(pe, tgt, 8u)) out.rva_popgroup_pool_ptr = tgt;
                            }
                            if (out.rva_popgroup_pool_ptr && !out.rva_null_popgroup_ptr &&
                                fp[off] == 0x48u && fp[off + 1u] == 0x8Bu && fp[off + 2u] == 0x05u) {
                                const uint32_t tgt = DecodeRel32Target(pe, fn + off, 3u, 7u, false);
                                if (IsDataVirtualRva(pe, tgt, 8u) && tgt != out.rva_popgroup_pool_ptr) {
                                    out.rva_null_popgroup_ptr = tgt;
                                    break;
                                }
                            }
                        }
                        return false;
                    }
                    return true;
                });
            }

            // FastForward/Loading progress render throttle (0x0061DF10)
            {
                static constexpr uint8_t kR6P[34] = {
                    0x45u, 0x0Fu, 0xB6u, 0xE1u, 0x45u, 0x8Bu, 0xE8u, 0x4Cu, 0x8Bu, 0xF2u, 0x4Cu, 0x8Bu, 0xF9u,
                    0xE8u, 0,0,0,0, 0x84u, 0xC0u, 0x0Fu, 0x84u, 0,0,0,0,
                    0x48u, 0x83u, 0x3Du, 0,0,0,0, 0x00u
                };
                static constexpr uint8_t kR6M[34] = {
                    1,1,1,1,1,1,1,1,1,1,1,1,1, 1, 0,0,0,0, 1,1,1,1, 0,0,0,0, 1,1,1, 0,0,0,0, 1
                };
                const uint32_t s = find_masked(kR6P, kR6M, sizeof(kR6P));
                if (s) {
                    out.rva_fastfwd_render_fn  = ResolveRootFunctionRva(pe, s);
                    out.rva_loading_screen_ptr = DecodeRel32Target(pe, s + 26u, 3u, 8u, false);
                }
            }

            // GetNumResearchableTechs, AnyGalaxyPlanet, HasModifier, ResolveScObj
            {
                static constexpr uint8_t kNr[28] = {
                    0x48u, 0x8Bu, 0x79u, 0x20u, 0x45u, 0x33u, 0xF6u, 0x48u, 0x63u, 0x41u, 0x2Cu,
                    0x45u, 0x0Fu, 0xB6u, 0xF9u, 0x48u, 0x8Bu, 0xEAu, 0x4Cu, 0x8Bu, 0xE9u,
                    0x4Cu, 0x8Du, 0x14u, 0x80u, 0x4Eu, 0x8Du, 0x24u
                };
                const uint32_t s = find_unique(kNr, sizeof(kNr));
                if (s) out.rva_num_researchable_techs_fn = ResolveRootFunctionRva(pe, s);
            }
            {
                static constexpr uint8_t kAgP[30] = {
                    0xE8u, 0,0,0,0, 0x90u, 0x48u, 0x8Bu, 0x05u, 0,0,0,0,
                    0x8Bu, 0xB8u, 0xC4u, 0x03u, 0x00u, 0x00u,
                    0x48u, 0x8Bu, 0x9Du, 0xC8u, 0x00u, 0x00u, 0x00u, 0x3Bu, 0x7Bu, 0x14u, 0x7Eu
                };
                static constexpr uint8_t kAgM[30] = {
                    1, 0,0,0,0, 1,1,1,1, 0,0,0,0, 1,1,1,1,1,1, 1,1,1,1,1,1,1, 1,1,1,1
                };
                static constexpr uint8_t kCallF8[6] = { 0xFFu, 0x90u, 0xF8u, 0x00u, 0x00u, 0x00u };
                for_each_match(kAgP, kAgM, sizeof(kAgP), [&](uint32_t i) -> bool {
                    const uint32_t hit = tv + i;
                    const uint32_t fn  = ResolveRootFunctionRva(pe, hit);
                    const uint8_t* fp  = fn ? pe.RvaToPtr(fn, 0x220u) : nullptr;
                    if (fp && ContainsBytes(fp, 0x200u, kCallF8, sizeof(kCallF8))) {
                        out.rva_any_galaxy_planet_fn = fn;
                        return false;
                    }
                    return true;
                });
            }
            {
                static constexpr uint8_t kHmP[33] = {
                    0x48u, 0x8Bu, 0x42u, 0x08u, 0x48u, 0x8Bu, 0xF9u, 0xA8u, 0x0Au, 0x0Fu, 0x84u, 0,0,0,0,
                    0x48u, 0x83u, 0xF8u, 0x02u, 0x75u, 0x09u, 0x8Bu, 0x42u, 0x10u, 0x89u, 0x44u, 0x24u, 0x58u,
                    0xEBu, 0x50u, 0x48u, 0x83u, 0xF8u
                };
                static constexpr uint8_t kHmM[33] = {
                    1,1,1,1,1,1,1,1,1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1
                };
                const uint32_t s = find_masked(kHmP, kHmM, sizeof(kHmP));
                if (s) out.rva_has_modifier_trig_fn = ResolveRootFunctionRva(pe, s);
            }
            if (out.rva_collect_pop_groups_fn) {
                ForEachCallInWindow(pe, out.rva_collect_pop_groups_fn, 0u, 0x140u, [&](uint32_t, uint32_t tgt) -> bool {
                    const uint8_t* tp = pe.RvaToPtr(tgt, 0xC5u);
                    // 0x00DE4470 signature: sub rsp, 0x28; mov rax, rcx; shr rax, 0x20; movsx rax, al; add rax, 1
                    if (tp && tp[0] == 0x48u && tp[1] == 0x83u && tp[2] == 0xECu && tp[3] == 0x28u &&
                        tp[4] == 0x48u && tp[5] == 0x8Bu && tp[6] == 0xC1u &&
                        tp[7] == 0x48u && tp[8] == 0xC1u && tp[9] == 0xE8u && tp[10] == 0x20u &&
                        tp[11] == 0x48u && tp[12] == 0x0Fu && tp[13] == 0xBEu && tp[14] == 0xC0u) {
                        out.rva_resolve_scobj_fn = tgt;
                        if (tp[0x6Au] == 0x48u && tp[0x6Bu] == 0x8Bu && tp[0x6Cu] == 0x05u) {
                            out.rva_resolve_scobj_pool0_ptr = DecodeRel32Target(pe, tgt + 0x6Au, 3u, 7u, false);
                        }
                        if (tp[0x99u] == 0x48u && tp[0x9Au] == 0x8Bu && tp[0x9Bu] == 0x05u) {
                            out.rva_resolve_scobj_null0_ptr = DecodeRel32Target(pe, tgt + 0x99u, 3u, 7u, false);
                        }
                        if (tp[0xBCu] == 0xE8u) {
                            out.rva_resolve_scobj_abort_fn = DecodeRel32Target(pe, tgt + 0xBCu, 1u, 5u, true);
                        }
                        return false;
                    }
                    return true;
                });
            }

            {
                static constexpr char kHasBordersStr[] = "HasBorders";
                static constexpr char kUncappedHabStr[] = "SpeciesHasUncappedHabitabilityOnPlanet";
                static constexpr char kFollowIdeoStr[] = "CanPopGroupFollowIdeology";
                out.rva_rules_has_borders_fn  = ResolveUniqueStringFn(pe, kHasBordersStr,  sizeof(kHasBordersStr) - 1u, true);
                out.rva_rules_uncapped_hab_fn = ResolveUniqueStringFn(pe, kUncappedHabStr, sizeof(kUncappedHabStr) - 1u, true);
                out.rva_rules_follow_ideo_fn  = ResolveUniqueStringFn(pe, kFollowIdeoStr,  sizeof(kFollowIdeoStr) - 1u, true);
            }

            // Loop 2 ship update prefetch site (0x002EF420)
            {
                static constexpr uint8_t kL2P[29] = {
                    0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x48u, 0x8Bu, 0x1Cu, 0xF8u,
                    0x48u, 0x8Bu, 0x15u, 0,0,0,0, 0x48u, 0x85u, 0xD2u, 0x74u, 0x2Du,
                    0x44u, 0x8Bu, 0x83u, 0x58u, 0x0Au, 0x00u
                };
                static constexpr uint8_t kL2M[29] = {
                    1,1,1, 0,0,0,0, 1,1,1,1, 1,1,1, 0,0,0,0, 1,1,1,1,1, 1,1,1,1,1,1
                };
                const uint32_t s = find_masked(kL2P, kL2M, sizeof(kL2P));
                if (s) {
                    out.rva_loop2_ship_upd_site = s;
                    out.rva_loop2_ships_arr_ptr = DecodeRel32Target(pe, s, 3u, 7u, false);
                }
            }

            // UpdateSystemVisibility + helper + FleetCombatCheck + CountryIsHostileAlt
            if (out.rva_vis_sys_scan_site) {
                out.rva_upd_sys_vis_fn = ResolveRootFunctionRva(pe, out.rva_vis_sys_scan_site);
                if (out.rva_upd_sys_vis_fn && out.rva_has_known_obj_fn) {
                    uint32_t prev_callee = 0u;
                    ForEachCallInWindow(pe, out.rva_upd_sys_vis_fn, 0x200u, 0x290u, [&](uint32_t, uint32_t c) -> bool {
                        if (c == out.rva_has_known_obj_fn && prev_callee) {
                            out.rva_upd_sys_vis_helper_fn = prev_callee;
                            return false;
                        }
                        prev_callee = c;
                        return true;
                    });
                }
            }
            if (out.rva_e8ed70_cloak_site) {
                out.rva_fleet_combat_check_fn = ResolveRootFunctionRva(pe, out.rva_e8ed70_cloak_site);
            }
            if (out.rva_sys_access_update) {
                // Find repeated call to 0x00820C40 inside UpdateSystemAccessAndStatusCache (at +0x2B7 & +0x316)
                std::vector<uint32_t> calls;
                ForEachCallInWindow(pe, out.rva_sys_access_update, 0x2A0u, 0x340u, [&](uint32_t, uint32_t c) -> bool {
                    calls.push_back(c);
                    return true;
                });
                for (size_t a = 0u; a < calls.size() && !out.rva_country_is_hostile_alt_fn; ++a) {
                    for (size_t b = a + 1u; b < calls.size(); ++b) {
                        if (calls[a] == calls[b]) {
                            out.rva_country_is_hostile_alt_fn = calls[a];
                            break;
                        }
                    }
                }
            }

            if (out.rva_trigger_eval_profiled) {
                static constexpr char kCivicStr[] = "TRIGGER_HAS_VALID_CIVIC";
                const uint32_t cs_fn = ResolveUniqueStringFn(pe, kCivicStr, sizeof(kCivicStr) - 1u, true);
                if (cs_fn) {
                    uint32_t eval_fn = 0u;
                    if (ResolveVtableSibling(pe, cs_fn, out.rva_trigger_eval_profiled, 1, eval_fn)) {
                        out.rva_has_valid_civic_trig_fn = eval_fn;
                    }
                }
            }

            {
                static constexpr uint8_t kTaP[33] = {
                    0x48u, 0x8Bu, 0x42u, 0x08u, 0x48u, 0x8Bu, 0xD9u, 0x48u, 0x3Du, 0x00u, 0x01u, 0x00u, 0x00u,
                    0x0Fu, 0x87u, 0,0,0,0, 0x74u, 0x7Fu, 0x48u, 0x83u, 0xF8u, 0x04u, 0x74u, 0x29u,
                    0x48u, 0x83u, 0xC0u, 0xF0u, 0x48u, 0xA9u
                };
                static constexpr uint8_t kTaM[33] = {
                    1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1, 0,0,0,0, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1
                };
                const uint32_t s = find_masked(kTaP, kTaM, sizeof(kTaP));
                if (s) out.rva_has_trait_a_trig_fn = ResolveRootFunctionRva(pe, s);
            }
            if (out.rva_trigger_eval_profiled) {
                static constexpr char kTraitErrStr[] = "Error in has_trait trigger, cannot find trait with key: ";
                const uint32_t te_fn = ResolveUniqueStringFn(pe, kTraitErrStr, sizeof(kTraitErrStr) - 1u, true);
                if (te_fn) {
                    uint32_t eval_fn = 0u;
                    if (ResolveVtableSibling(pe, te_fn, out.rva_trigger_eval_profiled, 1, eval_fn)) {
                        out.rva_has_trait_b_trig_fn = eval_fn;
                    }
                }
            }

            {
                static constexpr uint8_t kRpP[27] = {
                    0x48u, 0x8Bu, 0x05u, 0,0,0,0, 0x4Cu, 0x63u, 0x80u, 0x8Cu, 0x03u, 0x00u, 0x00u,
                    0x49u, 0x8Bu, 0xC0u, 0x48u, 0xC1u, 0xE0u, 0x03u, 0x4Cu, 0x8Du, 0x48u, 0x0Fu, 0x4Cu, 0x3Bu
                };
                static constexpr uint8_t kRpM[27] = {
                    1,1,1, 0,0,0,0, 1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1
                };
                const uint32_t s = find_masked(kRpP, kRpM, sizeof(kRpP));
                if (s) out.rva_reconstruct_subpaths_fn = ResolveRootFunctionRva(pe, s);
            }
            {
                static constexpr uint8_t kHfP[28] = {
                    0x49u, 0x8Du, 0x88u, 0x68u, 0x17u, 0x00u, 0x00u, 0x41u, 0x8Bu, 0x55u, 0x08u,
                    0xE8u, 0,0,0,0, 0x8Bu, 0xF8u, 0x89u, 0x44u, 0x24u, 0x60u,
                    0x49u, 0x8Bu, 0xB5u, 0x68u, 0x12u, 0x00u
                };
                static constexpr uint8_t kHfM[28] = {
                    1,1,1,1,1,1,1,1,1,1,1, 1, 0,0,0,0, 1,1,1,1,1,1, 1,1,1,1,1,1
                };
                const uint32_t s = find_masked(kHfP, kHfM, sizeof(kHfP));
                if (s) out.rva_has_hostile_fleet_fn = ResolveRootFunctionRva(pe, s);
            }

            {
                static constexpr uint8_t kHr[32] = {
                    0x8Bu, 0x91u, 0x10u, 0x05u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0xF9u, 0x8Bu, 0xC2u,
                    0xC1u, 0xE8u, 0x05u, 0xA8u, 0x01u, 0x75u, 0x09u, 0x8Bu, 0xC2u, 0xC1u, 0xE8u, 0x08u,
                    0xA8u, 0x01u, 0x74u, 0x4Cu, 0xC1u, 0xEAu, 0x06u, 0xF6u, 0xC2u
                };
                const uint32_t s = find_unique(kHr, sizeof(kHr));
                if (s) out.rva_needs_hull_regen_fn = ResolveRootFunctionRva(pe, s);
            }
            {
                static constexpr uint8_t kAs2[16] = {
                    0x48u, 0x63u, 0x6Au, 0x44u, 0x49u, 0x8Bu, 0xD8u, 0x4Cu, 0x8Bu, 0xEAu,
                    0x48u, 0x8Bu, 0xF1u, 0x48u, 0x85u, 0xEDu
                };
                const uint32_t s = find_unique(kAs2, sizeof(kAs2));
                if (s) out.rva_add_mod_scaled2_fn = ResolveRootFunctionRva(pe, s);
            }
            {
                static constexpr uint8_t kCsP[30] = {
                    0x4Cu, 0x8Bu, 0x89u, 0x50u, 0x03u, 0x00u, 0x00u, 0x41u, 0xBFu, 0x33u, 0xF3u, 0x04u, 0xB5u,
                    0x4Cu, 0x8Bu, 0x1Du, 0,0,0,0,
                    0x49u, 0xBCu, 0x66u, 0xE6u, 0x09u, 0x6Au, 0x01u, 0x00u, 0x00u, 0x00u
                };
                static constexpr uint8_t kCsM[30] = {
                    1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1,1
                };
                const uint32_t s = find_masked(kCsP, kCsM, sizeof(kCsP));
                if (s) {
                    out.rva_calc_speed_fn        = ResolveRootFunctionRva(pe, s);
                    out.rva_calc_speed_scale_ptr = DecodeRel32Target(pe, s + 13u, 3u, 7u, false);
                }
            }
            {
                static constexpr uint8_t kFf[27] = {
                    0x48u, 0x8Bu, 0xB9u, 0x20u, 0x03u, 0x00u, 0x00u, 0x48u, 0x63u, 0x81u, 0x2Cu, 0x03u, 0x00u, 0x00u,
                    0x48u, 0x8Du, 0x34u, 0x87u, 0x48u, 0x3Bu, 0xFEu, 0x0Fu, 0x84u, 0x96u, 0x00u, 0x00u, 0x00u
                };
                const uint32_t s = find_unique(kFf, sizeof(kFf));
                if (s) out.rva_fleet_flag_scan_fn = ResolveRootFunctionRva(pe, s);
            }
            if (out.rva_apply_mov_site) {
                const uint8_t* p = pe.RvaToPtr(out.rva_apply_mov_site, 12u);
                if (p && p[4u] == 0xE8u) {
                    out.rva_fleet_inactive_fn = DecodeRel32Target(pe, out.rva_apply_mov_site + 4u, 1u, 5u, true);
                }
            }
            if (out.rva_modnode_mark_rec_fn) {
                const uint8_t* p = pe.RvaToPtr(out.rva_modnode_mark_rec_fn, 0x50u);
                if (p) {
                    for (uint32_t off = 0x10u; off + 11u < 0x48u; ++off) {
                        if (p[off] == 0xB8u && p[off + 1u] == 0x01u && p[off + 2u] == 0x00u &&
                            p[off + 3u] == 0x00u && p[off + 4u] == 0x00u &&
                            p[off + 5u] == 0x86u && p[off + 6u] == 0x81u &&
                            p[off + 7u] == 0x08u && p[off + 8u] == 0x01u) {
                            out.rva_mark_dirty_xchg_site = out.rva_modnode_mark_rec_fn + off;
                            break;
                        }
                    }
                }
            }

            {
                static constexpr uint8_t kAm[26] = {
                    0x4Du, 0x8Bu, 0xF0u, 0x4Cu, 0x8Bu, 0xFAu, 0x48u, 0x8Bu, 0xF1u, 0x45u, 0x33u, 0xE4u,
                    0x44u, 0x89u, 0xA5u, 0xD0u, 0x02u, 0x00u, 0x00u,
                    0x44u, 0x39u, 0xA1u, 0xD4u, 0x05u, 0x00u, 0x00u
                };
                const uint32_t s = find_unique(kAm, sizeof(kAm));
                if (s) out.rva_army_can_spawn_fn = ResolveRootFunctionRva(pe, s);
            }
            {
                static constexpr uint8_t kPmP[32] = {
                    0x45u, 0x8Bu, 0x48u, 0x1Cu, 0x45u, 0x33u, 0xFFu,
                    0x48u, 0x8Bu, 0x3Du, 0,0,0,0,
                    0x49u, 0x8Bu, 0xF0u, 0x4Cu, 0x8Bu, 0xF2u, 0x48u, 0x8Bu, 0xE9u,
                    0x41u, 0x8Bu, 0xC7u, 0x41u, 0xBCu, 0xA0u, 0x86u, 0x01u, 0x00u
                };
                static constexpr uint8_t kPmM[32] = {
                    1,1,1,1,1,1,1, 1,1,1, 0,0,0,0, 1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1
                };
                const uint32_t s = find_masked(kPmP, kPmM, sizeof(kPmP));
                if (s) {
                    out.rva_pop_mod_extract_fn = ResolveRootFunctionRva(pe, s);
                    out.rva_pop_mod_global_ptr = DecodeRel32Target(pe, s + 7u, 3u, 7u, false);
                }
            }

            // Ultra Late-Game Main & Worker Cluster
            {
                auto resolve_u = [&](const uint8_t* pat, size_t len) -> uint32_t {
                    const uint32_t hit = find_unique(pat, len);
                    return hit ? ResolveRootFunctionRva(pe, hit) : 0u;
                };
                auto resolve_m = [&](const uint8_t* pat, const uint8_t* mask, size_t len) -> uint32_t {
                    const uint32_t hit = find_masked(pat, mask, len);
                    return hit ? ResolveRootFunctionRva(pe, hit) : 0u;
                };

                static constexpr uint8_t kU01[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x55u,0x56u,0x57u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Bu,0xECu,0x48u,0x83u,0xECu,0x70u,0x44u,0x8Bu,0xF2u,0x48u,0x8Bu };
                static constexpr uint8_t kU02[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x57u,0x48u,0x83u,0xECu,0x20u,0x33u,0xDBu,0x48u,0x8Bu,0xF9u,0x39u,0x59u,0x14u,0x7Eu,0x45u,0x48u,0x89u,0x74u,0x24u };
                static constexpr uint8_t kU03[24] = { 0x48u,0x89u,0x74u,0x24u,0x20u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0x40u,0x01u,0x00u,0x00u,0x4Cu,0x8Bu,0xF2u };
                static constexpr uint8_t kU04[24] = { 0x40u,0x53u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x48u,0x83u,0xECu,0x28u,0x44u,0x8Bu,0x69u,0x20u,0x4Cu,0x8Bu,0xF1u,0x44u,0x8Bu,0x61u,0x18u,0x41u };
                static constexpr uint8_t kU05[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x57u,0x48u,0x83u,0xECu,0x30u,0x48u,0x8Bu,0x1Au,0x48u,0x8Bu,0xFAu,0x48u,0x8Bu,0xF1u };
                static constexpr uint8_t kU06[24] = { 0x08u,0x48u,0x89u,0x6Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x57u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x30u,0x49u,0x8Bu,0xE8u,0x44u };
                static constexpr uint8_t kU07[24] = { 0x03u,0xC9u,0x49u,0x8Bu,0x40u,0x18u,0x48u,0x8Bu,0x7Cu,0xC8u,0x08u,0x48u,0x85u,0xFFu,0x74u,0x05u,0x39u,0x57u,0x20u,0x74u,0x03u,0x49u,0x8Bu,0xFEu };
                static constexpr uint8_t kU08P[33] = { 0x0Fu,0x84u,0,0,0,0,0x4Du,0x8Du,0x8Eu,0x38u,0x19u,0x00u,0x00u,0x48u,0x8Du,0x05u,0,0,0,0,0x48u,0x89u,0x44u,0x24u,0x30u,0xC7u,0x44u,0x24u,0x38u,0x13u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kU08M[33] = { 1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kU09[24] = { 0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0x80u,0x48u,0x81u,0xECu,0x80u,0x01u,0x00u,0x00u,0x4Du,0x8Bu,0xE1u };
                static constexpr uint8_t kU10[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x70u,0x0Fu,0x29u,0x74u,0x24u };
                static constexpr uint8_t kU11[24] = { 0x8Bu,0x82u,0x2Cu,0x03u,0x00u,0x00u,0x85u,0xC0u,0x74u,0x1Bu,0x2Bu,0x82u,0x40u,0x13u,0x00u,0x00u,0x44u,0x8Bu,0x82u,0x4Cu,0x13u,0x00u,0x00u,0x45u };
                static constexpr uint8_t kU14P[33] = { 0x48u,0x81u,0xECu,0xA8u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x30u,0x0Fu,0x29u,0x75u,0x60u,0x4Cu,0x8Bu,0xC1u,0x48u,0x8Bu,0x05u,0,0,0,0,0x44u,0x8Bu,0x78u,0x24u,0x41u,0xFFu,0xC7u };
                static constexpr uint8_t kU14M[33] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1 };
                static constexpr uint8_t kU15[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x00u,0xFFu };
                static constexpr uint8_t kU16[24] = { 0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0x80u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x30u,0x48u,0x89u,0x9Du,0x98u };
                static constexpr uint8_t kU17[24] = { 0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xD9u,0x48u,0x81u,0xECu,0xB0u,0x00u,0x00u,0x00u,0x4Cu,0x8Bu,0xF1u,0x48u,0x8Bu,0x15u };
                static constexpr uint8_t kU18[24] = { 0x24u,0x08u,0x53u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xA8u,0x00u,0x00u,0x00u,0x48u,0x8Bu,0x0Du };
                static constexpr uint8_t kU19[24] = { 0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xE0u,0x48u,0x81u,0xECu,0x20u,0x01u,0x00u,0x00u,0x4Du,0x8Bu,0xE1u,0x4Du,0x8Bu,0xF0u };
                static constexpr uint8_t kU20[24] = { 0x40u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x48u,0x63u,0x42u,0x44u,0x45u,0x33u,0xC0u,0x48u,0x8Bu,0x71u,0x10u,0x45u,0x8Bu,0xD0u,0x48u,0x89u,0x5Cu };
                static constexpr uint8_t kU21[24] = { 0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x88u,0xF9u,0xFFu };
                static constexpr uint8_t kU22[24] = { 0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x78u,0x48u,0x8Du,0x6Cu,0x24u,0x20u,0x0Fu,0x29u,0x75u,0x40u,0x4Du,0x8Bu,0xF0u,0x48u,0x8Bu };
                static constexpr uint8_t kU23[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x18u,0x56u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x40u,0x48u,0x8Bu,0xF9u,0x4Du,0x8Bu,0xF0u,0x48u };
                static constexpr uint8_t kU24[24] = { 0x0Fu,0x7Fu,0x45u,0x8Fu,0x4Cu,0x89u,0x45u,0xA7u,0x48u,0xC7u,0x45u,0xAFu,0x0Fu,0x00u,0x00u,0x00u,0xC6u,0x45u,0x97u,0x00u,0x41u,0xB8u,0x09u,0x00u };
                static constexpr uint8_t kU25[24] = { 0x54u,0x24u,0x10u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xF1u,0x48u,0x81u,0xECu,0x98u };
                static constexpr uint8_t kU26[24] = { 0x0Fu,0x7Fu,0x45u,0x8Fu,0x4Cu,0x89u,0x45u,0xA7u,0x48u,0xC7u,0x45u,0xAFu,0x0Fu,0x00u,0x00u,0x00u,0xC6u,0x45u,0x97u,0x00u,0x41u,0xB8u,0x0Au,0x00u };
                static constexpr uint8_t kU27[24] = { 0x44u,0x89u,0x44u,0x24u,0x18u,0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x53u,0x41u,0x54u,0x41u,0x55u,0x41u,0x57u,0x48u,0x8Bu,0xECu,0x48u,0x83u,0xECu };
                static constexpr uint8_t kU28[24] = { 0x63u,0xC6u,0x48u,0x89u,0x7Cu,0x24u,0x30u,0x4Cu,0x89u,0x74u,0x24u,0x38u,0x48u,0x8Du,0x3Cu,0x85u,0x00u,0x00u,0x00u,0x00u,0x4Cu,0x8Du,0x34u,0x00u };
                static constexpr uint8_t kU29[24] = { 0x4Cu,0x89u,0x44u,0x24u,0x18u,0x53u,0x55u,0x57u,0x41u,0x55u,0x48u,0x83u,0xECu,0x48u,0x4Cu,0x8Bu,0xE9u,0x49u,0x8Bu,0xD9u,0x33u,0xC9u,0x49u,0x8Bu };
                static constexpr uint8_t kU30[24]  = { 0x8Bu,0xF9u,0x48u,0x89u,0x44u,0x24u,0x70u,0x33u,0xEDu,0x48u,0x89u,0x29u,0x49u,0x8Bu,0xF1u,0x48u,0x8Bu,0x8Au,0x00u,0x00u,0x00u,0x00u,0x4Du,0x8Bu };
                static constexpr uint8_t kU30M[24] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,1,1,1,1 };
                static constexpr uint8_t kU31P[64] = { 0x02u,0x00u,0x00u,0x48u,0x8Bu,0x9Du,0xC8u,0x00u,0x00u,0x00u,0x3Bu,0x7Bu,0x14u,0x7Eu,0x2Au,0x8Bu,0xD7u,0x48u,0x8Bu,0xCBu,0xE8u,0,0,0,0,0x39u,0x7Bu,0x14u,0x7Du,0x1Eu,0x0Fu,0x1Fu,0x40u,0x00u,0x48u,0x63u,0x4Bu,0x14u,0x48u,0x8Bu,0x43u,0x08u,0x33u,0xD2u,0x89u,0x14u,0x88u,0xFFu,0x43u,0x14u,0x39u,0x7Bu,0x14u,0x7Cu,0xEBu,0xEBu,0x03u,0x89u,0x7Bu,0x14u,0x49u,0x8Bu,0xD7u,0x48u };
                static constexpr uint8_t kU31M[64] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kU32[24] = { 0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xF0u,0x48u,0x81u,0xECu,0x10u,0x01u,0x00u,0x00u,0x45u,0x8Bu };

                out.rva_ai_par_update_fn       = resolve_u(kU01, sizeof(kU01));
                out.rva_arr_clear_zero_fn      = resolve_u(kU02, sizeof(kU02));
                out.rva_fleet_order_prog_fn    = resolve_u(kU03, sizeof(kU03));
                out.rva_mod_recalc_worker_fn   = resolve_u(kU04, sizeof(kU04));
                out.rva_pooled_mod_clone_fn    = resolve_u(kU05, sizeof(kU05));
                out.rva_calc_diplo_acc_fn      = resolve_u(kU06, sizeof(kU06));
                out.rva_diplo_res_agr_acc_fn   = resolve_u(kU07, sizeof(kU07));
                out.rva_diplo_def_pact_acc_fn  = resolve_m(kU08P, kU08M, sizeof(kU08P));
                out.rva_diplo_other_acc_fn     = resolve_u(kU09, sizeof(kU09));
                out.rva_mod_dag_dispatch_fn    = resolve_u(kU10, sizeof(kU10));
                out.rva_fleet_mov_calc_fn      = resolve_u(kU11, sizeof(kU11));
                if (out.rva_apply_mov_site)     out.rva_fleet_apply_mov_fn = ResolveRootFunctionRva(pe, out.rva_apply_mov_site);
                if (out.rva_cb_loop_entry_site) out.rva_cb_mgr_update_fn   = ResolveRootFunctionRva(pe, out.rva_cb_loop_entry_site);
                // CStarGraph::FindPath<DefaultAccess> (0x00F7CB60): disambiguate among template instantiations
                // by checking neighbor-expand callee (+0x5CA) -> access check callee (+0x69) has `sub rsp, 0x20`.
                for_each_match(kU14P, kU14M, sizeof(kU14P), [&](uint32_t i) -> bool {
                    const uint32_t fn = ResolveRootFunctionRva(pe, tv + i);
                    const uint8_t* fp = fn ? pe.RvaToPtr(fn, 0x600u) : nullptr;
                    if (!fp || fp[0x5CAu] != 0xE8u) return true;
                    const uint32_t nb = DecodeRel32Target(pe, fn + 0x5CAu, 1u, 5u, true);
                    const uint8_t* np = nb ? pe.RvaToPtr(nb, 0x80u) : nullptr;
                    if (!np || np[0x69u] != 0xE8u) return true;
                    const uint32_t chk = DecodeRel32Target(pe, nb + 0x69u, 1u, 5u, true);
                    const uint8_t* cp  = chk ? pe.RvaToPtr(chk, 0x10u) : nullptr;
                    if (cp && cp[0x0Bu] == 0x48u && cp[0x0Cu] == 0x83u && cp[0x0Du] == 0xECu && cp[0x0Eu] == 0x20u) {
                        out.rva_stargraph_findpath_fn = fn;
                        return false;
                    }
                    return true;
                });
                out.rva_ethic_country_attr_fn  = resolve_u(kU15, sizeof(kU15));
                out.rva_ship_upd_stats_fn      = resolve_u(kU16, sizeof(kU16));
                out.rva_ship_daily_repair_fn   = resolve_u(kU17, sizeof(kU17));
                out.rva_ship_wep_ratios_fn     = resolve_u(kU18, sizeof(kU18));
                out.rva_calc_hab_full_fn       = resolve_u(kU19, sizeof(kU19));
                out.rva_apply_hab_mods_fn      = resolve_u(kU20, sizeof(kU20));
                out.rva_pop_cat_upd_mods_fn    = resolve_u(kU21, sizeof(kU21));
                out.rva_collect_owned_spec_fn  = resolve_u(kU22, sizeof(kU22));
                out.rva_collect_planet_spec_fn = resolve_u(kU23, sizeof(kU23));
                out.rva_bldg_trig_col_mod_fn   = resolve_u(kU24, sizeof(kU24));
                out.rva_zone_trig_col_mod_fn   = resolve_u(kU25, sizeof(kU25));
                out.rva_dist_trig_col_mod_fn   = resolve_u(kU26, sizeof(kU26));
                out.rva_planet_pop_cmp_fn      = resolve_u(kU27, sizeof(kU27));
                out.rva_timed_flags_tick_fn    = resolve_u(kU28, sizeof(kU28));
                out.rva_econ_add_trig_res_fn   = resolve_u(kU29, sizeof(kU29));
                out.rva_intel_from_pacts_fn    = resolve_m(kU30, kU30M, sizeof(kU30));
                out.rva_any_species_trig_fn    = resolve_m(kU31P, kU31M, sizeof(kU31P));
                out.rva_tech_prereq_isful_fn   = resolve_u(kU32, sizeof(kU32));

                // Deep Worker & Shared-Leaf Cluster
                static constexpr uint8_t kW01P[26] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x57u,0x48u,0x83u,0xECu,0x30u,0x48u,0x8Bu,0xF9u,0x80u,0x3Du,0,0,0,0,0x00u,0x0Fu,0x84u,0x81u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kW01M[26] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1 };
                static constexpr uint8_t kW02[27]  = { 0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x7Cu,0x24u,0x20u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0xBAu,0x00u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kW02M[27] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,1,1 };
                const uint32_t ctype_off_w03 = 0x2EE8u + out.off_country_hi_delta;
                uint8_t kW03P[26] = { 0x48u,0x83u,0xECu,0x28u,0x4Cu,0x8Bu,0xC1u,0x48u,0x8Bu,0xCAu,0xE8u,0,0,0,0,0x49u,0x8Bu,0x48u,0x78u,0x48u,0x39u,0x88u,static_cast<uint8_t>(ctype_off_w03 & 0xFFu),static_cast<uint8_t>((ctype_off_w03 >> 8u) & 0xFFu),0x00u,0x00u };
                static constexpr uint8_t kW03M[26] = { 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kW04[39]  = { 0x48u,0x8Bu,0x42u,0x08u,0x48u,0x8Bu,0xD9u,0x48u,0x8Du,0x4Au,0x08u,0x49u,0x8Bu,0xF0u,0x48u,0x8Bu,0xFAu,0xFFu,0x50u,0x08u,0x84u,0xC0u,0x74u,0x0Fu,0x48u,0x8Bu,0x47u,0x08u,0x48u,0x8Du,0x4Fu,0x08u,0xFFu,0x50u,0x08u,0x84u,0xC0u,0x75u,0x0Fu };
                static constexpr uint8_t kW05P[53] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x6Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x57u,0x48u,0x81u,0xECu,0x90u,0x01u,0x00u,0x00u,0x48u,0x8Bu,0xDAu,0x48u,0x8Bu,0xF9u,0x45u,0x33u,0xC9u,0x4Cu,0x8Bu,0xC2u,0x48u,0x8Du,0x54u,0x24u,0x20u,0x48u,0x83u,0xC1u,0x78u,0xE8u,0,0,0,0,0x90u,0x4Cu,0x8Bu,0x00u };
                static constexpr uint8_t kW05M[53] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1 };
                static constexpr uint8_t kW06P[52] = { 0x48u,0x89u,0x6Cu,0x24u,0x18u,0x56u,0x57u,0x41u,0x56u,0x48u,0x83u,0xECu,0x40u,0x48u,0x8Bu,0xF1u,0x48u,0x89u,0x5Cu,0x24u,0x60u,0x48u,0x8Bu,0xCAu,0x4Cu,0x89u,0x7Cu,0x24u,0x68u,0x41u,0x8Bu,0xE9u,0x49u,0x8Bu,0xD8u,0x4Cu,0x8Bu,0xF2u,0xE8u,0,0,0,0,0x48u,0x8Bu,0x05u,0,0,0,0,0x45u,0x33u };
                static constexpr uint8_t kW06M[52] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,0,0,0,0,1,1 };
                static constexpr uint8_t kW07[26]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x57u,0x48u,0x83u,0xECu,0x30u,0x48u,0x8Bu,0xD9u,0x83u,0x79u,0x08u,0xFFu,0x74u,0x65u,0x0Fu,0xB6u,0x81u,0x08u,0x01u,0x00u,0x00u };
                static constexpr uint8_t kW08[32]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x6Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x48u,0x89u,0x7Cu,0x24u,0x20u,0x41u,0x56u,0x48u,0x83u,0xECu,0x60u,0x48u,0x8Bu,0xF2u,0x48u,0x8Bu,0xD9u };
                static constexpr uint8_t kW09P[25] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x57u,0x48u,0x83u,0xECu,0x30u,0x48u,0x8Bu,0xFAu,0x48u,0x8Bu,0xD9u,0x48u,0x3Bu,0xCAu,0x0Fu,0x84u,0,0,0,0 };
                static constexpr uint8_t kW09M[25] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0 };
                static constexpr uint8_t kW10[38]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x4Cu,0x89u,0x4Cu,0x24u,0x20u,0x4Cu,0x89u,0x44u,0x24u,0x18u,0x48u,0x89u,0x54u,0x24u,0x10u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x70u,0xF9u,0xFFu };
                static constexpr uint8_t kW11[32]  = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xE0u,0x48u,0x81u,0xECu,0x20u,0x01u,0x00u,0x00u,0x4Du,0x8Bu };
                static constexpr uint8_t kW12[31]  = { 0x40u,0x53u,0x56u,0x41u,0x55u,0x41u,0x57u,0x48u,0x83u,0xECu,0x38u,0x48u,0x8Bu,0xF1u,0x4Cu,0x8Bu,0xEAu,0x48u,0x8Du,0x8Au,0x00u,0x00u,0x00u,0x00u,0x4Du,0x8Bu,0xF8u,0x45u,0x8Bu,0x40u,0x20u };
                static constexpr uint8_t kW12M[31] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,1,1,1,1,1,1,1,1,1 };

                out.rva_diplo_will_accept_fn       = resolve_m(kW01P, kW01M, sizeof(kW01P));
                out.rva_count_mutual_rivals_fn     = resolve_m(kW02, kW02M, sizeof(kW02));
                out.rva_is_country_type_trig_fn    = resolve_m(kW03P, kW03M, sizeof(kW03P));
                out.rva_get_species_rights_fn      = resolve_u(kW04, sizeof(kW04));
                out.rva_exists_trig_eval_fn        = resolve_m(kW05P, kW05M, sizeof(kW05P));
                out.rva_modnode_add_node_fn        = resolve_m(kW06P, kW06M, sizeof(kW06P));
                out.rva_modnode_ensure_uptodate_fn = resolve_u(kW07, sizeof(kW07));
                out.rva_collect_colonizable_sp_fn  = resolve_u(kW08, sizeof(kW08));
                out.rva_rh_u64_assign_fn           = resolve_m(kW09P, kW09M, sizeof(kW09P));
                out.rva_pop_calc_happiness_fn      = resolve_u(kW10, sizeof(kW10));
                out.rva_pop_calc_mod16e_fn         = resolve_u(kW11, sizeof(kW11));
                out.rva_intel_entry_update_fn      = resolve_m(kW12, kW12M, sizeof(kW12));
                if (out.rva_get_species_rights_fn) {
                    const uint8_t* sp = pe.RvaToPtr(out.rva_get_species_rights_fn, 0xA0u);
                    if (sp && sp[0x7Du] == 0xE8u) {
                        out.rva_species_parent_or_self_fn = DecodeRel32Target(pe, out.rva_get_species_rights_fn + 0x7Du, 1u, 5u, true);
                    }
                }

                // Inter-System Pathfinding Cluster
                static constexpr uint8_t kT01[31] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x6Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x57u,0x48u,0x83u,0xECu,0x40u,0x83u,0x7Au,0x6Cu,0x00u,0x41u,0x8Bu,0xF1u,0x41u,0x0Fu,0xB6u,0xE8u };
                static constexpr uint8_t kT02[32] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x10u,0x57u,0x48u,0x83u,0xECu,0x20u,0x8Bu,0x42u,0x1Cu,0x48u,0x8Bu,0xDAu,0x48u,0x8Bu,0x72u,0x08u,0x48u,0x8Bu,0xF9u,0xD1u,0xE8u,0xA8u,0x01u };
                static constexpr uint8_t kT03[37] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x10u,0x57u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0x02u,0x48u,0x8Bu,0xF9u,0x48u,0x8Bu,0xCAu,0x41u,0x8Bu,0xF0u,0x48u,0x8Bu,0xDAu,0xFFu,0x50u,0x08u,0x84u,0xC0u,0x75u,0x10u };
                out.rva_is_dangerous_country_fn = resolve_u(kT01, sizeof(kT01));
                out.rva_can_enter_sys_nav_fn    = resolve_u(kT02, sizeof(kT02));
                out.rva_is_dangerous_cached_fn  = resolve_u(kT03, sizeof(kT03));

                // Deep Late-Game Excavation Cluster
                static constexpr uint8_t kD01[28] = { 0x49u,0x63u,0x46u,0x08u,0x3Bu,0x87u,0x94u,0x00u,0x00u,0x00u,0x7Du,0x21u,0x48u,0x6Bu,0xC8u,0x38u,0x48u,0x03u,0x8Fu,0x88u,0x00u,0x00u,0x00u,0x74u,0x14u,0xF6u,0x41u,0x30u };
                static constexpr uint8_t kD02[24] = { 0x41u,0x83u,0x7Au,0x14u,0x00u,0x0Fu,0x84u,0x82u,0x08u,0x00u,0x00u,0x45u,0x0Fu,0xB6u,0x58u,0x08u,0x44u,0x88u,0x5Cu,0x24u,0x30u,0x4Du,0x8Bu,0x00u };
                static constexpr uint8_t kD03P[20] = { 0x49u,0x8Du,0x4Eu,0x30u,0xBAu,0x3Eu,0x00u,0x00u,0x00u,0xE8u,0,0,0,0,0xC6u,0x44u,0x24u,0x20u,0x00u,0x45u };
                static constexpr uint8_t kD03M[20] = { 1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1 };
                static constexpr uint8_t kD04[24] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0xD9u,0x8Bu,0x49u,0x34u,0x85u,0xC9u,0x75u,0x0Eu,0x48u,0x8Du,0x4Bu,0x20u,0x48u,0x83u,0xC4u,0x20u };
                static constexpr uint8_t kD05[26] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x41u,0x56u,0x48u,0x8Bu,0x01u,0x4Cu,0x8Bu,0xF2u,0x48u,0x8Bu,0xF1u,0x4Cu,0x63u,0x48u,0x0Cu,0x4Du };
                static constexpr uint8_t kD06[26] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x6Cu,0x24u,0x18u,0x56u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0xE9u,0x48u,0x8Bu,0xD1u,0x48u,0x83u,0xC1u,0x70u,0xE8u };
                static constexpr uint8_t kD07[24] = { 0x8Bu,0x8Fu,0x0Cu,0x06u,0x00u,0x00u,0x03u,0x8Fu,0x64u,0x05u,0x00u,0x00u,0x42u,0xFEu,0x04u,0x22u,0x42u,0x0Fu,0xB6u,0x04u,0x22u,0x3Bu,0xC1u,0x7Cu };
                static constexpr uint8_t kD08[24] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x20u,0x8Bu,0x51u,0x14u,0x33u,0xC0u,0x4Cu,0x8Bu,0xC9u,0x44u,0x8Bu,0xC2u,0x85u,0xD2u,0x7Eu,0x38u,0x44u,0x8Bu,0xD0u };
                static constexpr uint8_t kD09[36] = { 0x48u,0x8Bu,0xF0u,0x48u,0x8Bu,0x10u,0x48u,0x8Bu,0xC8u,0xFFu,0x52u,0x38u,0x84u,0xC0u,0x74u,0x12u,0xF6u,0x86u,0xE8u,0x02u,0x00u,0x00u,0x01u,0x75u,0x09u,0x48u,0x81u,0xC6u,0x18u,0x01u,0x00u,0x00u,0xEBu,0x07u,0x49u,0x8Du };
                static constexpr uint8_t kD10[26] = { 0x8Bu,0xCEu,0x48u,0x03u,0xC9u,0x44u,0x8Bu,0x1Cu,0xC8u,0x8Bu,0x74u,0xC8u,0x08u,0x44u,0x8Bu,0x54u,0xC8u,0x04u,0x44u,0x8Bu,0x4Cu,0xC8u,0x0Cu,0x44u,0x3Bu,0xDEu };
                static constexpr uint8_t kD11P[24] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x20u,0x83u,0xB9u,0x2Cu,0x03u,0x00u,0x00u,0x00u,0x74u,0x3Cu,0x48u,0x8Bu,0x15u,0,0,0,0,0x48u,0x85u };
                static constexpr uint8_t kD11M[24] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1 };
                static constexpr uint8_t kD12[20] = { 0x40u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xD8u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kD13[22] = { 0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x78u,0xFDu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x88u,0x03u,0x00u,0x00u,0x48u,0x8Bu,0xFAu };
                static constexpr uint8_t kD14[21] = { 0x4Cu,0x89u,0x7Cu,0x24u,0x3Cu,0x48u,0x8Du,0x85u,0x90u,0x00u,0x00u,0x00u,0x48u,0x89u,0x44u,0x24u,0x58u,0x80u,0x7Eu,0x71u,0x00u };
                static constexpr uint8_t kD15[22] = { 0x55u,0x57u,0x41u,0x56u,0x48u,0x8Du,0xACu,0x24u,0x00u,0xFFu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x00u,0x02u,0x00u,0x00u,0x4Du,0x8Bu,0xF0u };
                static constexpr uint8_t kD16[28] = { 0xF2u,0x48u,0x8Bu,0xD9u,0xB8u,0xFFu,0xFFu,0x00u,0x00u,0x66u,0x89u,0x01u,0x4Du,0x8Bu,0xC8u,0x4Cu,0x8Bu,0xC2u,0x49u,0x8Bu,0xD7u,0x48u,0x8Du,0x4Cu,0x24u,0x40u,0xE8u,0x01u };
                static constexpr uint8_t kD17[32] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x57u,0x48u,0x83u,0xECu,0x20u,0x48u,0x81u,0x7Au,0x08u,0x00u,0x00u,0x00u,0x08u,0x48u,0x8Bu,0xFAu,0x4Cu,0x8Bu,0xC9u,0x75u,0x2Du,0x48u,0x8Bu,0x42u,0x24u,0x48u,0x8Bu };
                static constexpr uint8_t kD18[24] = { 0x48u,0x8Bu,0xC4u,0x44u,0x89u,0x48u,0x20u,0x4Cu,0x89u,0x40u,0x18u,0x55u,0x41u,0x54u,0x41u,0x55u,0x41u,0x57u,0x48u,0x83u,0xECu,0x68u,0x45u,0x8Bu };
                static constexpr uint8_t kD19[24] = { 0x48u,0x89u,0x54u,0x24u,0x10u,0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x56u,0x48u,0x81u,0xECu,0xA0u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kD21[24] = { 0x40u,0x55u,0x56u,0x41u,0x55u,0x41u,0x57u,0x48u,0x81u,0xECu,0x58u,0x01u,0x00u,0x00u,0x69u,0xC2u,0xB3u,0x85u,0xD6u,0x4Au,0x4Cu,0x8Bu,0xE9u,0xBAu };
                static constexpr uint8_t kD22P[31] = { 0x8Bu,0x81u,0x68u,0x12u,0x00u,0x00u,0xC1u,0xE8u,0x15u,0xA8u,0x01u,0x75u,0x0Cu,0x48u,0x81u,0xC1u,0x98u,0x07u,0x00u,0x00u,0xE8u,0,0,0,0,0xFFu,0xC3u,0x3Bu,0xDFu,0x75u,0x8Bu };
                static constexpr uint8_t kD22M[31] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1 };
                static constexpr uint8_t kD23P[21] = { 0x48u,0x63u,0x05u,0,0,0,0,0x48u,0x8Bu,0x1Du,0,0,0,0,0x48u,0x8Du,0x3Cu,0xC3u,0x48u,0x3Bu,0xDFu };
                static constexpr uint8_t kD23M[21] = { 1,1,1,0,0,0,0,1,1,1,0,0,0,0,1,1,1,1,1,1,1 };
                static constexpr uint8_t kD24[24] = { 0x4Cu,0x8Bu,0xDCu,0x55u,0x56u,0x41u,0x54u,0x49u,0x8Du,0x6Bu,0xC8u,0x48u,0x81u,0xECu,0x20u,0x01u,0x00u,0x00u,0x48u,0x63u,0x81u,0xE4u,0x0Du,0x00u };
                static constexpr uint8_t kD25[24] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x30u,0x48u,0x8Bu,0xD9u,0x48u,0x8Bu,0x49u,0x40u,0x48u,0x8Bu,0x01u,0xFFu,0x50u,0x38u,0x84u,0xC0u,0x74u,0x0Au,0x48u };

                out.rva_res_is_visible_fn       = resolve_u(kD01, sizeof(kD01));
                out.rva_sensor_bfs2_fn          = resolve_u(kD02, sizeof(kD02));
                out.rva_sys_blocks_sensors_fn   = resolve_m(kD03P, kD03M, sizeof(kD03P));
                out.rva_econ_tbl_reset_fn       = resolve_u(kD04, sizeof(kD04));
                out.rva_econ_tbl_add_fn         = resolve_u(kD05, sizeof(kD05));
                out.rva_econ_unit_net_fn        = resolve_u(kD06, sizeof(kD06));
                out.rva_upd_surveyed_sys_fn     = resolve_u(kD07, sizeof(kD07));
                out.rva_tick_timed_mods_fn      = resolve_u(kD08, sizeof(kD08));
                out.rva_tech_get_mod_fn         = resolve_u(kD09, sizeof(kD09));
                out.rva_border_add_sys_fn       = resolve_u(kD10, sizeof(kD10));
                out.rva_fleet_flagship_des_fn   = resolve_m(kD11P, kD11M, sizeof(kD11P));
                out.rva_ai_enact_decs_fn        = resolve_u(kD12, sizeof(kD12));
                out.rva_ai_enact_dec_lambda_fn  = resolve_u(kD13, sizeof(kD13));
                out.rva_sb_comp_potential_fn    = resolve_u(kD14, sizeof(kD14));
                out.rva_mega_potential_fn       = resolve_u(kD15, sizeof(kD15));
                out.rva_resolve_dyn_flag_fn     = resolve_u(kD16, sizeof(kD16));
                out.rva_is_planet_class_trig_fn = resolve_u(kD17, sizeof(kD17));
                out.rva_rand_gen_bulk_fn        = resolve_u(kD18, sizeof(kD18));
                out.rva_ship_combat_par_fn      = resolve_u(kD19, sizeof(kD19));
                if (out.rva_ship_upd_copy_site) {
                    out.rva_ship_combat_worker_fn = ResolveRootFunctionRva(pe, out.rva_ship_upd_copy_site);
                }
                out.rva_ship_upd_combat_fn      = resolve_u(kD21, sizeof(kD21));
                out.rva_fc_find_worker_fn       = resolve_m(kD22P, kD22M, sizeof(kD22P));
                out.rva_aura_diff_loop_site = find_masked(kD23P, kD23M, sizeof(kD23P));
                out.rva_ship_aura_tick_fn       = resolve_u(kD24, sizeof(kD24));
                out.rva_aura_entry_get_fn       = resolve_u(kD25, sizeof(kD25));
                if (out.rva_ai_enact_dec_lambda_fn) {
                    const uint8_t* p = pe.RvaToPtr(out.rva_ai_enact_dec_lambda_fn, 0x4B0u);
                    if (p && p[0x4A3u] == 0x48u && p[0x4A4u] == 0x8Bu && p[0x4A5u] == 0x0Du) {
                        out.rva_null_planet_obj_ptr = DecodeRel32Target(pe, out.rva_ai_enact_dec_lambda_fn + 0x4A3u, 3u, 7u, false);
                    }
                }

                // AsyncAI, Intel, Diplomatic, MidTick-Frame & Policy Cluster
                static constexpr uint8_t kE01[26] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x18u,0x48u,0x89u,0x7Cu,0x24u,0x20u,0x48u,0x89u,0x54u,0x24u,0x10u,0x41u,0x56u,0x48u,0x83u,0xECu,0x40u };
                static constexpr uint8_t kE02P[24] = { 0x3Bu,0xC6u,0x0Fu,0x4Cu,0xF0u,0x83u,0xFEu,0x01u,0x0Fu,0x85u,0,0,0,0,0x8Bu,0x71u,0x10u,0x8Bu,0x59u,0x0Cu,0x3Bu,0xDEu,0x74u,0x26u };
                static constexpr uint8_t kE02M[24] = { 1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kE06[16]  = { 0x48u,0x83u,0xECu,0x08u,0x4Cu,0x8Bu,0x49u,0x58u,0x4Cu,0x8Bu,0xC2u,0x48u,0x63u,0x41u,0x64u,0x4Du };
                static constexpr uint8_t kE11P[25] = { 0x41u,0x55u,0x41u,0x56u,0x48u,0x83u,0xECu,0x48u,0x48u,0x8Bu,0x05u,0,0,0,0,0x4Cu,0x8Bu,0xF1u,0x33u,0xC9u,0x41u,0x89u,0x8Eu,0xC4u,0x01u };
                static constexpr uint8_t kE11M[25] = { 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kE13[16]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x55u,0x56u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x90u,0xFDu,0xFFu,0xFFu };
                static constexpr uint8_t kE14[16]  = { 0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x74u,0x24u,0x20u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u };
                static constexpr uint8_t kE16[20]  = { 0x4Du,0x8Bu,0xF0u,0x4Cu,0x8Bu,0xFAu,0x48u,0x8Bu,0xF1u,0x83u,0xB9u,0x44u,0x05u,0x00u,0x00u,0x00u,0x74u,0x07u,0x32u,0xC0u };
                static constexpr uint8_t kE17P[41] = { 0x0Fu,0x57u,0xC0u,0xF3u,0x0Fu,0x7Fu,0x45u,0xEFu,0x4Cu,0x89u,0x7Du,0x07u,0x48u,0xC7u,0x45u,0x0Fu,0x0Fu,0x00u,0x00u,0x00u,0x44u,0x88u,0x7Du,0xF7u,0x41u,0x8Du,0x4Fu,0x20u,0xE8u,0,0,0,0,0x48u,0xC7u,0x45u,0x07u,0x1Cu,0x00u,0x00u,0x00u };
                static constexpr uint8_t kE17M[41] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1 };

                out.rva_pump_midtick_frame_fn      = resolve_u(kE01, sizeof(kE01));
                out.rva_async_ai_dispatch_fn       = resolve_m(kE02P, kE02M, sizeof(kE02P));
                {
                    static constexpr char kInfilStr[] = "INFILTRATION_LEVEL_NEXT";
                    out.rva_spy_get_infil_level_fn = ResolveUniqueStringFn(pe, kInfilStr, sizeof(kInfilStr) - 1u, true);
                    static constexpr char kPactStr[]  = "INTEL_FROM_PACT";
                    out.rva_intel_pact_flags_fn    = ResolveUniqueStringFn(pe, kPactStr, sizeof(kPactStr) - 1u, true);
                }
                out.rva_intel_get_level_fn         = resolve_u(kE06, sizeof(kE06));
                out.rva_country_update_policies_fn = resolve_m(kE11P, kE11M, sizeof(kE11P));
                out.rva_diplo_action_possible_fn   = resolve_u(kE13, sizeof(kE13));
                out.rva_count_mutual_pacts_fn      = resolve_u(kE14, sizeof(kE14));
                out.rva_mega_can_build_sys_fn      = resolve_u(kE16, sizeof(kE16));
                out.rva_sb_comp_possible_fn        = resolve_m(kE17P, kE17M, sizeof(kE17P));

                // Call-chain resolved RVAs from existing verified anchors
                if (out.rva_intel_entry_update_fn) {
                    uint32_t first_call = 0u, last_call = 0u;
                    ForEachCallInWindow(pe, out.rva_intel_entry_update_fn, 0u, 0x2F0u, [&](uint32_t, uint32_t tgt) -> bool {
                        if (!first_call) first_call = tgt;
                        last_call = tgt;
                        return true;
                    });
                    if (first_call) out.rva_first_contact_lookup_fn = first_call;
                    if (last_call) {
                        bool saw_lvl = false;
                        ForEachCallInWindow(pe, last_call, 0u, 0x58u, [&](uint32_t, uint32_t tgt) -> bool {
                            if (tgt == out.rva_intel_get_level_fn && tgt != 0u) {
                                saw_lvl = true;
                            } else if (saw_lvl) {
                                out.rva_intel_level_flags_fn = tgt;
                                return false;
                            }
                            return true;
                        });
                    }
                }
                if (out.rva_intel_from_pacts_fn) {
                    static constexpr uint8_t kFedProl[16] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x57u,0x48u,0x83u,0xECu,0x20u,0x8Bu,0x81u,0x20u,0x01u,0x00u,0x00u };
                    ForEachCallInWindow(pe, out.rva_intel_from_pacts_fn, 0u, 0x710u, [&](uint32_t, uint32_t tgt) -> bool {
                        const uint8_t* tp = pe.RvaToPtr(tgt, 0x20u);
                        if (tp && std::memcmp(tp, kFedProl, sizeof(kFedProl)) == 0 &&
                            tp[0x13u] == 0xC1u && tp[0x14u] == 0xE8u) {
                            if (tp[0x15u] == 0x0Bu && !out.rva_fed_intel_a_fn) {
                                out.rva_fed_intel_a_fn = tgt;
                            } else if (tp[0x15u] == 0x1Bu && !out.rva_fed_intel_b_fn) {
                                out.rva_fed_intel_b_fn = tgt;
                            }
                            if (out.rva_fed_intel_a_fn && out.rva_fed_intel_b_fn) return false;
                        }
                        return true;
                    });
                }
                {
                    const uint32_t ships_off = 0x3138u + out.off_country_hi_delta;
                    uint8_t kCntShipP[60] = {
                        0x48u,0x83u,0xECu,0x28u,0x8Bu,0x41u,0x08u,0x83u,0xF8u,0x04u,0x74u,0x1Cu,
                        0x83u,0xF8u,0x40u,0x74u,0x07u,0x33u,0xC0u,0x48u,0x83u,0xC4u,0x28u,0xC3u,
                        0xE8u,0,0,0,0,0x8Bu,0x80u,0x2Cu,0x03u,0x00u,0x00u,0x48u,0x83u,0xC4u,0x28u,
                        0xC3u,0x48u,0x89u,0x5Cu,0x24u,0x20u,0x45u,0x33u,0xDBu,0xE8u,0,0,0,0,
                        0x48u,0x8Bu,0x90u,static_cast<uint8_t>(ships_off & 0xFFu),static_cast<uint8_t>((ships_off >> 8u) & 0xFFu),0x00u,0x00u
                    };
                    static constexpr uint8_t kCntShipM[60] = {
                        1,1,1,1,1,1,1,1,1,1,1,1,
                        1,1,1,1,1,1,1,1,1,1,1,1,
                        1,0,0,0,0,1,1,1,1,1,1,1,1,1,1,
                        1,1,1,1,1,1,1,1,1,1,0,0,0,0,
                        1,1,1,1,1,1,1
                    };
                    const uint32_t cnt_ship_fn = resolve_m(kCntShipP, kCntShipM, sizeof(kCntShipP));
                    if (cnt_ship_fn) {
                        static constexpr uint8_t kPopAnyProl[18] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u };
                        ForEachCallTo(pe, cnt_ship_fn, [&](uint32_t call_rva) -> bool {
                            const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
                            if (!fn || call_rva < fn + 0x20u || call_rva > fn + 0x50u) return true;
                            const uint8_t* fp = pe.RvaToPtr(fn, 0x160u);
                            if (!fp || std::memcmp(fp, kPopAnyProl, sizeof(kPopAnyProl)) != 0) return true;
                            // Verify scope_type == 8 (ship) assignment at +0x14A
                            if (fp[0x14Au] == 0x48u && fp[0x14Bu] == 0xC7u && fp[0x14Fu] == 0x08u) {
                                out.rva_any_owned_pop_group_fn = fn;
                                return false;
                            }
                            return true;
                        });
                    }
                }
                if (out.rva_diplo_action_possible_fn) {
                    static constexpr char kSupremStr[] = "diplo_stance_supremacist";
                    const uint32_t env_fn = ResolveUniqueStringFn(pe, kSupremStr, sizeof(kSupremStr) - 1u, true);
                    if (env_fn) {
                        ForEachCallInWindow(pe, env_fn, 0xC00u, 0xF00u, [&](uint32_t, uint32_t tgt) -> bool {
                            bool calls_base = false;
                            ForEachCallInWindow(pe, tgt, 0x10u, 0x38u, [&](uint32_t, uint32_t inner_tgt) -> bool {
                                if (inner_tgt == out.rva_diplo_action_possible_fn) {
                                    calls_base = true;
                                    return false;
                                }
                                return true;
                            });
                            if (calls_base) {
                                out.rva_make_rival_possible_fn = tgt;
                                return false;
                            }
                            return true;
                        });
                    }
                }
                if (out.rva_diplo_res_agr_acc_fn && out.rva_country_rel_lookup) {
                    uint32_t dist_fn = 0u;
                    ForEachCallInWindow(pe, out.rva_diplo_res_agr_acc_fn, 0xB80u, 0xCE0u, [&](uint32_t, uint32_t tgt) -> bool {
                        bool calls_rel = false;
                        ForEachCallInWindow(pe, tgt, 0x40u, 0x160u, [&](uint32_t, uint32_t inner_tgt) -> bool {
                            if (inner_tgt == out.rva_country_rel_lookup) {
                                calls_rel = true;
                                return false;
                            }
                            return true;
                        });
                        if (calls_rel) {
                            dist_fn = tgt;
                            return false;
                        }
                        return true;
                    });
                    if (dist_fn) out.rva_diplo_dist_factor_fn = dist_fn;
                }

                // Endgame Trigger/ShipDesign/Pathing/Border/AI/Diplo Cluster
                static constexpr uint8_t kF01P[24] = { 0x48u,0x83u,0xECu,0x28u,0x4Cu,0x8Bu,0xC1u,0x48u,0x8Bu,0xCAu,0xE8u,0,0,0,0,0x8Bu,0x90u,0x00u,0x00u,0x00u,0x00u,0xC1u,0xEAu,0x0Bu };
                static constexpr uint8_t kF01M[24] = { 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,0,0,1,1,1,1,1 };
                static constexpr uint8_t kF02P[22] = { 0x48u,0x83u,0xECu,0x28u,0x4Cu,0x8Bu,0xC9u,0x48u,0x8Bu,0xCAu,0xE8u,0,0,0,0,0x45u,0x8Bu,0x91u,0x28u,0x02u,0x00u,0x00u };
                static constexpr uint8_t kF02M[22] = { 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1 };
                static constexpr uint8_t kF03[23]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x57u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0xD9u,0x48u,0x8Bu,0xFAu,0x48u,0x81u,0xC1u,0xC0u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kF04P[35] = { 0x48u,0x8Bu,0x12u,0x48u,0xC7u,0xC0u,0xFFu,0xFFu,0xFFu,0xFFu,0x66u,0x90u,0x48u,0xFFu,0xC0u,0x80u,0x3Cu,0x02u,0x00u,0x75u,0xF7u,0x44u,0x8Bu,0xC0u,0x33u,0xC9u,0xE8u,0,0,0,0,0x44u,0x8Bu,0x53u,0x5Cu };
                static constexpr uint8_t kF04M[35] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1 };
                static constexpr uint8_t kF05[16]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x20u,0x44u,0x88u,0x44u,0x24u,0x18u,0x55u };
                static constexpr uint8_t kF06[23]  = { 0x48u,0x89u,0x48u,0x08u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xA8u,0x38u,0xFAu,0xFFu,0xFFu };
                static constexpr uint8_t kF07[27]  = { 0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0x88u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x30u,0x49u,0x8Bu,0x41u,0x08u };
                static constexpr uint8_t kF08[41]  = { 0x48u,0x03u,0xC9u,0x49u,0x8Bu,0x44u,0x24u,0x18u,0x48u,0x8Bu,0x54u,0xC8u,0x08u,0x48u,0x85u,0xD2u,0x74u,0x05u,0x39u,0x5Au,0x08u,0x74u,0x03u,0x49u,0x8Bu,0xD7u,0x48u,0x8Bu,0x85u,0xD0u,0x00u,0x00u,0x00u,0x48u,0x8Bu,0x00u,0x48u,0x85u,0xC0u,0x75u,0x07u };
                static constexpr uint8_t kF09[44]  = { 0x48u,0x03u,0xC9u,0x49u,0x8Bu,0x44u,0x24u,0x18u,0x48u,0x8Bu,0x54u,0xC8u,0x08u,0x48u,0x85u,0xD2u,0x74u,0x05u,0x39u,0x5Au,0x08u,0x74u,0x03u,0x49u,0x8Bu,0xD7u,0x48u,0x8Bu,0x85u,0xD0u,0x00u,0x00u,0x00u,0x48u,0x8Bu,0x00u,0x48u,0x85u,0xC0u,0xB9u,0xFFu,0xFFu,0xFFu,0xFFu };
                static constexpr uint8_t kF10[29]  = { 0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xB8u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x40u,0x0Fu,0x29u,0x75u,0x60u,0x4Cu,0x8Bu,0xC1u };
                static constexpr uint8_t kF11Prol[29] = { 0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xA8u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x40u,0x0Fu,0x29u,0x75u,0x50u,0x4Cu,0x8Bu,0xC1u };
                static constexpr uint8_t kF12[31]  = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x74u,0x24u,0x20u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x60u,0x4Du,0x8Bu,0xE9u };
                static constexpr uint8_t kF13P[33] = { 0x40u,0x55u,0x48u,0x83u,0xECu,0x70u,0x48u,0x8Du,0x6Cu,0x24u,0x30u,0x48u,0x89u,0x5Du,0x50u,0x48u,0x89u,0x7Du,0x58u,0x48u,0x8Bu,0x05u,0,0,0,0,0x48u,0x63u,0x98u,0x04u,0x02u,0x00u,0x00u };
                static constexpr uint8_t kF13M[33] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1 };
                static constexpr uint8_t kF14[23]  = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x60u,0x4Du,0x8Bu,0xF0u };
                static constexpr uint8_t kF15P[19] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x20u,0x80u,0x79u,0x08u,0x00u,0x48u,0x8Bu,0xD9u,0x0Fu,0x84u,0,0,0,0 };
                static constexpr uint8_t kF15M[19] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0 };
                static constexpr uint8_t kF16P[38] = { 0x48u,0x89u,0x6Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x48u,0x89u,0x7Cu,0x24u,0x20u,0x41u,0x56u,0x48u,0x83u,0xECu,0x30u,0x4Cu,0x8Bu,0x0Du,0,0,0,0,0x45u,0x0Fu,0xB6u,0xF0u,0x48u,0x8Bu,0xEAu,0x48u,0x8Bu,0xF9u };
                static constexpr uint8_t kF16M[38] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kF17[16]  = { 0x48u,0x89u,0x5Cu,0x24u,0x18u,0x55u,0x57u,0x41u,0x57u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0xD9u };
                static constexpr uint8_t kF18[26]  = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x55u,0x56u,0x57u,0x48u,0x8Du,0xACu,0x24u,0xE0u,0xFEu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x20u,0x02u,0x00u,0x00u,0x48u,0x8Bu,0xF9u };
                static constexpr uint8_t kF19[16]  = { 0x48u,0x8Bu,0xC4u,0x66u,0x44u,0x89u,0x48u,0x20u,0x4Cu,0x89u,0x40u,0x18u,0x48u,0x89u,0x50u,0x10u };
                static constexpr uint8_t kF20[16]  = { 0x48u,0x89u,0x5Cu,0x24u,0x18u,0x56u,0x57u,0x41u,0x56u,0x48u,0x83u,0xECu,0x20u,0x44u,0x8Bu,0xF1u };
                static constexpr uint8_t kF21[18]  = { 0x48u,0x8Bu,0xC4u,0x53u,0x55u,0x56u,0x57u,0x48u,0x81u,0xECu,0x58u,0x04u,0x00u,0x00u,0x0Fu,0xB7u,0x59u,0x08u };
                static constexpr uint8_t kF22[32]  = { 0x40u,0x55u,0x48u,0x83u,0xECu,0x70u,0x48u,0x8Du,0x6Cu,0x24u,0x20u,0x48u,0x89u,0x5Du,0x60u,0x48u,0x89u,0x75u,0x68u,0x48u,0x89u,0x7Du,0x70u,0x49u,0x8Bu,0xF0u,0x48u,0x8Bu,0xDAu,0x4Cu,0x8Bu,0xC1u };
                static constexpr uint8_t kF23[31]  = { 0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x90u,0xFDu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x70u,0x03u,0x00u,0x00u,0x4Du,0x8Bu,0xF9u,0x49u,0x8Bu,0xF0u };
                static constexpr uint8_t kF24[24]  = { 0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0x38u,0x01u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x40u };
                static constexpr uint8_t kF25[32]  = { 0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xE1u,0x48u,0x81u,0xECu,0x88u,0x00u,0x00u,0x00u,0x0Fu,0x29u,0x74u,0x24u,0x70u,0x4Cu,0x8Bu,0xEAu,0x4Cu,0x8Bu,0xE1u };
                static constexpr uint8_t kF29P[31] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x6Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x57u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x30u,0x4Cu,0x8Bu,0x15u,0,0,0,0 };
                static constexpr uint8_t kF29M[31] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0 };
                static constexpr uint8_t kF30[22]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x10u,0x57u,0x48u,0x83u,0xECu,0x40u,0x48u,0x8Bu,0x9Au,0x00u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kF30M[22] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,1,1 };
                static constexpr uint8_t kF31[36]  = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x50u,0xFFu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0xB0u,0x01u,0x00u,0x00u,0x4Cu,0x8Bu,0xFAu };

                out.rva_is_ai_trig_fn           = resolve_m(kF01P, kF01M, sizeof(kF01P));
                out.rva_has_tech_trig_fn        = resolve_m(kF02P, kF02M, sizeof(kF02P));
                out.rva_if_trig_fn              = resolve_u(kF03, sizeof(kF03));
                out.rva_comp_db_get_tmpl_fn     = resolve_m(kF04P, kF04M, sizeof(kF04P));
                out.rva_create_mil_design_fn    = resolve_u(kF05, sizeof(kF05));
                out.rva_init_ship_design_fn     = resolve_u(kF06, sizeof(kF06));
                out.rva_pick_best_wep_fn        = resolve_u(kF07, sizeof(kF07));
                out.rva_sector_bfs_exact_fn     = resolve_u(kF08, sizeof(kF08));
                out.rva_sector_bfs_free_fn      = resolve_u(kF09, sizeof(kF09));
                out.rva_galaxy_dijkstra_w_fn    = resolve_u(kF10, sizeof(kF10));
                if (out.rva_galaxy_dijkstra_w_fn) {
                    const uint8_t* wp = pe.RvaToPtr(out.rva_galaxy_dijkstra_w_fn, 0x620u);
                    uint32_t filter_fn = 0u;
                    if (wp && wp[0x5BEu] == 0xE8u) {
                        filter_fn = DecodeRel32Target(pe, out.rva_galaxy_dijkstra_w_fn + 0x5BEu, 1u, 5u, true);
                    }
                    if (filter_fn) {
                        ForEachCallTo(pe, filter_fn, [&](uint32_t call_rva) -> bool {
                            const uint32_t fn_rva = ResolveRootFunctionRva(pe, call_rva);
                            if (!fn_rva || call_rva != fn_rva + 0x5BEu) return true;
                            const uint8_t* up = pe.RvaToPtr(fn_rva, 0x620u);
                            if (up && ContainsBytes(up, 0x620u, kF11Prol, sizeof(kF11Prol))) {
                                out.rva_galaxy_dijkstra_u_fn = fn_rva;
                                return false;
                            }
                            return true;
                        });
                    }
                }
                out.rva_planet_best_hab_fn      = resolve_u(kF12, sizeof(kF12));
                out.rva_collect_col_species_fn  = resolve_m(kF13P, kF13M, sizeof(kF13P));
                out.rva_ship_set_design_fn      = resolve_u(kF14, sizeof(kF14));
                out.rva_compset_clear_fn        = resolve_m(kF15P, kF15M, sizeof(kF15P));
                out.rva_diplo_fed_acc_fn        = resolve_m(kF16P, kF16M, sizeof(kF16P));
                out.rva_count_ally_rivals_fn    = resolve_u(kF17, sizeof(kF17));
                out.rva_tech_check_potential_fn = resolve_u(kF18, sizeof(kF18));
                out.rva_border_sdf_gen_fn       = resolve_u(kF19, sizeof(kF19));
                out.rva_border_sdf_row_fn       = resolve_u(kF20, sizeof(kF20));
                out.rva_border_field_pixel_fn   = resolve_u(kF21, sizeof(kF21));
                out.rva_mega_can_afford_fn      = resolve_u(kF22, sizeof(kF22));
                out.rva_mega_possible_fn        = resolve_u(kF23, sizeof(kF23));
                out.rva_mega_ai_plan_fn         = resolve_u(kF24, sizeof(kF24));
                out.rva_mega_ship_cands_fn      = resolve_u(kF25, sizeof(kF25));
                out.rva_cb_entry_isvalid_fn     = resolve_m(kF29P, kF29M, sizeof(kF29P));
                out.rva_country_has_claim_fn    = resolve_m(kF30, kF30M, sizeof(kF30));
                out.rva_any_rel_country_trig_fn = resolve_u(kF31, sizeof(kF31));

                // Call-chain resolved: sb_size_allow_bldg/mod & sb_can_build_bldg from rva_sb_comp_potential_fn
                if (out.rva_sb_comp_potential_fn) {
                    static constexpr uint8_t kSbSizeProl[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x57u,0x48u,0x83u,0xECu,0x50u,0x48u,0x8Bu,0x89u,0x90u,0x08u,0x00u,0x00u,0x48u,0x8Bu,0xDAu,0x48u,0x8Du,0x54u,0x24u };
                    uint32_t can_bldg_inner = 0u;
                    ForEachCallTo(pe, out.rva_sb_comp_potential_fn, [&](uint32_t call_rva) -> bool {
                        const uint32_t caller_fn = ResolveRootFunctionRva(pe, call_rva);
                        if (!caller_fn || call_rva < caller_fn + 0x100u || call_rva > caller_fn + 0x350u) return true;
                        ForEachCallInWindow(pe, caller_fn, 0x100u, 0x220u, [&](uint32_t, uint32_t tgt) -> bool {
                            const uint8_t* tp = pe.RvaToPtr(tgt, sizeof(kSbSizeProl));
                            if (tp && std::memcmp(tp, kSbSizeProl, sizeof(kSbSizeProl)) == 0) {
                                if (!out.rva_sb_size_allow_bldg_fn) {
                                    out.rva_sb_size_allow_bldg_fn = tgt;
                                    can_bldg_inner = caller_fn;
                                } else if (tgt != out.rva_sb_size_allow_bldg_fn && !out.rva_sb_size_allow_mod_fn) {
                                    out.rva_sb_size_allow_mod_fn = tgt;
                                }
                                return false;
                            }
                            return true;
                        });
                        return !(out.rva_sb_size_allow_bldg_fn && out.rva_sb_size_allow_mod_fn);
                    });
                    if (can_bldg_inner) {
                        ForEachCallTo(pe, can_bldg_inner, [&](uint32_t call_rva) -> bool {
                            out.rva_sb_can_build_bldg_fn = ResolveRootFunctionRva(pe, call_rva);
                            return false;
                        });
                    }
                }
                // Semantic 0-RVA resolution of CAnyCountryTrigger::v[3] (distinct +0x7A no-scope collect call)
                {
                    static constexpr uint8_t kAnyCProl[18] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u };
                    static constexpr uint8_t kAnyCMid[6]   = { 0x8Bu,0xB8u,0x5Cu,0x03u,0x00u,0x00u };
                    for_each_match(kAnyCMid, nullptr, sizeof(kAnyCMid), [&](uint32_t i) -> bool {
                        if (i >= 0x3Bu && i + 0x50u <= ts &&
                            text[i - 7u] == 0x48u && text[i - 6u] == 0x8Bu && text[i - 5u] == 0x05u) {
                            const uint32_t fn_off = i - 0x3Bu;
                            if (std::memcmp(text + fn_off, kAnyCProl, sizeof(kAnyCProl)) == 0 &&
                                text[fn_off + 0x7Au] == 0x48u && text[fn_off + 0x7Bu] == 0x8Bu &&
                                text[fn_off + 0x7Cu] == 0x4Bu && text[fn_off + 0x7Du] == 0x08u &&
                                text[fn_off + 0x7Eu] == 0xE8u) {
                                out.rva_any_country_trig_fn = tv + fn_off;
                                return false;
                            }
                        }
                        return true;
                    });
                }

                // Final Endgame Sweep Cluster
                static constexpr uint8_t kG01[33] = { 0x48u,0x8Bu,0x46u,0x28u,0x48u,0x8Bu,0x08u,0x48u,0x8Bu,0x14u,0xD1u,0x48u,0x8Bu,0x42u,0x50u,0x48u,0x8Du,0x4Au,0x50u,0x48u,0x81u,0xC2u,0x50u,0x01u,0x00u,0x00u,0xFFu,0x50u,0x68u,0xFFu,0xC3u,0x3Bu,0xDFu };
                static constexpr uint8_t kG02[28] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x74u,0x24u,0x20u,0x57u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x70u,0x45u,0x8Bu,0xF1u,0x49u };
                static constexpr uint8_t kG03[40] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x54u,0x24u,0x10u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x30u,0xFDu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0xD0u,0x03u,0x00u,0x00u,0x4Du,0x8Bu,0xE9u,0x4Du };
                static constexpr uint8_t kG04[28] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x74u,0x24u,0x20u,0x57u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x70u,0x49u,0x8Bu,0xE9u,0x48u };
                static constexpr uint8_t kG05[40] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x10u,0x48u,0x89u,0x7Cu,0x24u,0x18u,0x55u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xD1u,0x48u,0x81u,0xECu,0xE0u,0x00u,0x00u,0x00u,0x41u,0x0Fu,0xB6u,0xF1u };
                static constexpr uint8_t kG06[36] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x74u,0x24u,0x20u,0x48u,0x89u,0x54u,0x24u,0x10u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x70u,0x49u,0x8Bu,0xE9u };
                static constexpr uint8_t kG07[40] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x90u,0xFDu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x70u,0x03u,0x00u,0x00u,0x4Du,0x8Bu,0xF9u,0x4Du,0x8Bu,0xE8u,0x4Cu,0x8Bu,0xF2u };
                static constexpr uint8_t kG08[32] = { 0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0x28u,0x06u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x30u,0x4Cu,0x8Bu,0xF9u };
                static constexpr uint8_t kG09[20] = { 0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x7Cu,0x24u,0x20u,0x41u,0x56u,0x48u,0x83u,0xECu,0x20u,0x4Cu,0x63u,0x71u,0x6Cu };
                static constexpr uint8_t kG10[16] = { 0x48u,0x83u,0xECu,0x48u,0x44u,0x0Fu,0xB6u,0x41u,0x10u,0x8Bu,0x41u,0x08u,0x44u,0x0Fu,0xB6u,0x49u };
                static constexpr uint8_t kG11[24] = { 0x40u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xC0u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu,0x24u,0x20u,0x48u,0x89u,0x9Du };
                static constexpr uint8_t kG12P[30] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x10u,0x57u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0x05u,0,0,0,0,0x48u,0x8Bu,0xF1u,0x48u,0x83u,0xC1u,0x78u,0x8Bu };
                static constexpr uint8_t kG12M[30] = { 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1 };
                static constexpr uint8_t kG13[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xE9u,0x48u };
                static constexpr uint8_t kG14[40] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x74u,0x24u,0x10u,0x48u,0x89u,0x7Cu,0x24u,0x18u,0x4Cu,0x89u,0x74u,0x24u,0x20u,0x55u,0x48u,0x8Du,0xACu,0x24u,0x00u,0xFEu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x00u,0x03u,0x00u,0x00u,0x49u,0x8Bu,0xF0u,0x48u };
                static constexpr uint8_t kG15[24] = { 0x40u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xF0u,0x48u,0x81u,0xECu,0x10u,0x01u,0x00u,0x00u,0x48u };
                static constexpr uint8_t kG16[32] = { 0x48u,0x89u,0x5Cu,0x24u,0x08u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0x6Cu,0x24u,0xD9u,0x48u,0x81u,0xECu,0xB0u,0x00u,0x00u,0x00u,0x4Cu,0x8Bu,0xF1u,0x48u };
                static constexpr uint8_t kG17[16] = { 0x40u,0x53u,0x57u,0x41u,0x56u,0x48u,0x83u,0xECu,0x20u,0x48u,0x8Bu,0x41u,0x08u,0x4Cu,0x8Bu,0xF1u };
                static constexpr uint8_t kG18[24] = { 0x48u,0x89u,0x5Cu,0x24u,0x20u,0x55u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x70u,0x48u,0x8Bu,0xE9u,0x44u };
                static constexpr uint8_t kG19[36] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x40u,0xFFu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0xC0u,0x01u,0x00u,0x00u,0x48u,0x8Bu,0xD9u };
                static constexpr uint8_t kG20[36] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x74u,0x24u,0x18u,0x55u,0x57u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x50u,0xFDu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0xB0u,0x03u,0x00u,0x00u,0x49u,0x8Bu,0xF1u };
                static constexpr uint8_t kG21[36] = { 0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xACu,0x24u,0x98u,0xFDu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x68u,0x03u,0x00u,0x00u,0x0Fu,0x29u,0xB4u,0x24u };

                out.rva_mod_clear_parfor_fn      = resolve_u(kG01, sizeof(kG01));
                out.rva_apply_spynet_mod_fn      = resolve_u(kG02, sizeof(kG02));
                out.rva_intel_calc_max_fn        = resolve_u(kG03, sizeof(kG03));
                out.rva_intel_calc_chg_fn        = resolve_u(kG04, sizeof(kG04));
                out.rva_gamerule_eval_fn         = resolve_u(kG05, sizeof(kG05));
                out.rva_mega_replicate_fn        = resolve_u(kG06, sizeof(kG06));
                out.rva_mega_ai_weight_fn        = resolve_u(kG07, sizeof(kG07));
                out.rva_army_type_allow_fn       = resolve_u(kG08, sizeof(kG08));
                out.rva_border_intel_upd_fn      = resolve_u(kG09, sizeof(kG09));
                out.rva_orbit_is_valid_wrap_fn   = resolve_u(kG10, sizeof(kG10));
                out.rva_ship_size_upkeep_fn      = resolve_u(kG11, sizeof(kG11));
                out.rva_econ_unit_clear_fn       = resolve_m(kG12P, kG12M, sizeof(kG12P));
                out.rva_econ_cat_trig_mod_fn     = resolve_u(kG13, sizeof(kG13));
                out.rva_comp_design_pot_fn       = resolve_u(kG14, sizeof(kG14));
                out.rva_strike_craft_upd_fn      = resolve_u(kG15, sizeof(kG15));
                out.rva_ship_repair_upd_fn       = resolve_u(kG16, sizeof(kG16));
                out.rva_task_group_wait_fn       = resolve_u(kG17, sizeof(kG17));
                out.rva_hyperlane_row_parfor_fn  = resolve_u(kG18, sizeof(kG18));
                out.rva_planet_daily_upd_fn      = resolve_u(kG19, sizeof(kG19));
                out.rva_diplo_act_trig_fn        = resolve_u(kG20, sizeof(kG20));
                out.rva_combat_fleets_upd_fn     = resolve_u(kG21, sizeof(kG21));

                // Render/UI/Steam Decouple + Border/StrikeCraft/AI-LPT Cluster
                static constexpr uint8_t kH01[26] = { 0x40u,0x55u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x60u,0x48u,0x8Du,0x6Cu,0x24u,0x30u,0x48u,0x89u,0x5Du,0x60u,0x4Du,0x8Bu,0xE1u };
                static constexpr uint8_t kH02[28] = { 0x48u,0x8Bu,0xC4u,0x48u,0x89u,0x68u,0x10u,0x48u,0x89u,0x70u,0x18u,0x48u,0x89u,0x78u,0x20u,0x41u,0x54u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xF0u,0x00u,0x00u,0x00u };
                static constexpr uint8_t kH03[27] = { 0x48u,0x8Bu,0x8Fu,0x70u,0x0Au,0x00u,0x00u,0x80u,0x79u,0x41u,0x00u,0x0Fu,0x84u,0x93u,0x00u,0x00u,0x00u,0x48u,0x8Bu,0x01u,0x4Cu,0x8Bu,0x80u,0x70u,0x01u,0x00u,0x00u };
                static constexpr uint8_t kH04[42] = { 0x48u,0x8Bu,0xC4u,0x4Cu,0x89u,0x48u,0x20u,0x4Cu,0x89u,0x40u,0x18u,0x55u,0x53u,0x56u,0x57u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xA8u,0xB8u,0xFCu,0xFFu,0xFFu,0x48u,0x81u,0xECu,0x10u,0x04u,0x00u,0x00u,0x44u,0x8Bu,0x71u,0x1Cu,0x4Cu,0x8Bu,0xF9u };
                static constexpr uint8_t kH05[39] = { 0x48u,0x8Bu,0xC4u,0x4Cu,0x89u,0x40u,0x18u,0x89u,0x50u,0x10u,0x89u,0x48u,0x08u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x8Du,0xA8u,0xF8u,0xF9u,0xFFu,0xFFu,0x48u,0x81u,0xECu,0xC8u,0x06u,0x00u,0x00u };
                static constexpr uint8_t kH06[31] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x20u,0x80u,0xB9u,0x09u,0x01u,0x00u,0x00u,0x00u,0x48u,0x8Bu,0xD9u,0x74u,0x0Du,0x80u,0xB9u,0x08u,0x01u,0x00u,0x00u,0x00u,0x0Fu,0x85u,0xDBu,0x00u,0x00u,0x00u };
                static constexpr uint8_t kH07[37] = { 0x40u,0x53u,0x48u,0x83u,0xECu,0x20u,0x80u,0x79u,0x51u,0x00u,0x48u,0x8Bu,0xD9u,0x75u,0x44u,0x48u,0x8Bu,0x49u,0x10u,0x48u,0x85u,0xC9u,0x74u,0x7Cu,0x48u,0x83u,0x7Bu,0x18u,0x00u,0x74u,0x75u,0x48u,0x8Bu,0x01u,0xFFu,0x50u,0x08u };
                static constexpr uint8_t kH08[13] = { 0x4Cu,0x63u,0xB3u,0x84u,0xD8u,0x00u,0x00u,0x49u,0x83u,0xFEu,0x04u,0x0Fu,0x8Cu };
                static constexpr uint8_t kH09[32] = { 0x40u,0x55u,0x53u,0x56u,0x57u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x83u,0xECu,0x78u,0x48u,0x8Du,0x6Cu,0x24u,0x20u,0x0Fu,0x29u,0x75u,0x40u,0x4Cu,0x8Bu,0xF1u,0x0Fu,0xB7u,0x49u };
                static constexpr uint8_t kH10[19] = { 0x41u,0xB9u,0x01u,0x00u,0x00u,0x00u,0x45u,0x8Bu,0xC6u,0x33u,0xD2u,0x48u,0x8Du,0x8Du,0xA0u,0x00u,0x00u,0x00u,0xE8u };
                static constexpr uint8_t kH11[49] = { 0x48u,0x89u,0x4Cu,0x24u,0x08u,0x53u,0x55u,0x41u,0x55u,0x41u,0x57u,0x48u,0x83u,0xECu,0x48u,0x44u,0x8Bu,0x69u,0x20u,0x4Cu,0x8Bu,0xF9u,0x8Bu,0x69u,0x18u,0x41u,0x8Bu,0xDDu,0x89u,0x6Cu,0x24u,0x78u,0x44u,0x89u,0xACu,0x24u,0x80u,0x00u,0x00u,0x00u,0xF0u,0x0Fu,0xC1u,0x19u,0x3Bu,0xDDu,0x0Fu,0x8Du,0x7Fu };
                static constexpr uint8_t kH12[32] = { 0x40u,0x53u,0x55u,0x57u,0x41u,0x57u,0x48u,0x83u,0xECu,0x38u,0x44u,0x8Bu,0x79u,0x20u,0x48u,0x8Bu,0xF9u,0x8Bu,0x69u,0x18u,0x41u,0x8Bu,0xDFu,0x89u,0x6Cu,0x24u,0x60u,0x44u,0x89u,0x7Cu,0x24u,0x68u };
                static constexpr uint8_t kH13[24] = { 0x8Bu,0x07u,0x48u,0x8Bu,0xCFu,0xFFu,0x50u,0x48u,0xFFu,0x8Fu,0x34u,0x03u,0x00u,0x00u,0x83u,0xBFu,0x34u,0x03u,0x00u,0x00u,0x00u,0x7Fu,0x13u,0x48u };

                out.rva_map_graphics_upd_fn      = resolve_u(kH01, sizeof(kH01));
                out.rva_entity_graphics_upd_fn   = resolve_u(kH02, sizeof(kH02));
                out.rva_ingame_topbar_upd_fn     = resolve_u(kH03, sizeof(kH03));
                out.rva_particle_mgr_upd_fn      = resolve_u(kH04, sizeof(kH04));
                out.rva_entity_mgr_scene_upd_fn  = resolve_u(kH05, sizeof(kH05));
                out.rva_steam_upd_fn             = resolve_u(kH06, sizeof(kH06));
                out.rva_steam_cloud_upd_fn       = resolve_u(kH07, sizeof(kH07));
                out.rva_border_field_gen_fn      = resolve_u(kH08, sizeof(kH08));
                out.rva_border_cc_build_fn       = resolve_u(kH09, sizeof(kH09));
                out.rva_strike_craft_chunk_fn    = resolve_u(kH11, sizeof(kH11));
                out.rva_parfor_worker_a7b8a0_fn  = resolve_u(kH12, sizeof(kH12));
                out.rva_country_ai_par_upd_fn    = resolve_u(kH13, sizeof(kH13));

                // Blokkat Freeze / Hyperlane All-Pairs / GUI UpdatePosition Cluster
                static constexpr uint8_t kH14[28] = { 0x48u,0x89u,0x5Cu,0x24u,0x10u,0x48u,0x89u,0x6Cu,0x24u,0x18u,0x48u,0x89u,0x74u,0x24u,0x20u,0x57u,0x48u,0x81u,0xECu,0xA0u,0x01u,0x00u,0x00u,0x48u,0x8Bu,0xDAu,0x48u,0x8Bu };
                static constexpr uint8_t kH15[24] = { 0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,0x48u,0x81u,0xECu,0xC0u,0x00u,0x00u,0x00u,0x48u,0x8Du,0x6Cu };
                static constexpr uint8_t kH16[24] = { 0x48u,0x89u,0x54u,0x24u,0x10u,0x56u,0x48u,0x83u,0xECu,0x30u,0x80u,0xB9u,0xBAu,0x00u,0x00u,0x00u,0x00u,0x41u,0x8Bu,0xF0u,0xF3u,0x0Fu,0x10u,0x54u };
                out.rva_has_hyperlane_to_trig_fn = resolve_u(kH14, sizeof(kH14));
                out.rva_hyperlane_allpairs_fn    = resolve_u(kH15, sizeof(kH15));
                out.rva_gui_update_pos_fn        = resolve_u(kH16, sizeof(kH16));

                // System-Loop O(deg) & Fleet-Action System-Search Cluster
                static constexpr uint8_t kH17P[37] = {
                    0x48u,0x89u,0x5Cu,0x24u,0x08u,0x48u,0x89u,0x7Cu,0x24u,0x10u,
                    0x48u,0x8Bu,0x05u,0,0,0,0,
                    0x45u,0x33u,0xDBu,0x48u,0x8Bu,0xD9u,
                    0x48u,0x8Bu,0x90u,0x80u,0x03u,0x00u,0x00u,
                    0x48u,0x63u,0x80u,0x8Cu,0x03u,0x00u,0x00u
                };
                static constexpr uint8_t kH17M[37] = {
                    1,1,1,1,1,1,1,1,1,1,
                    1,1,1,0,0,0,0,
                    1,1,1,1,1,1,
                    1,1,1,1,1,1,1,
                    1,1,1,1,1,1,1
                };
                static constexpr uint8_t kH18[19] = {
                    0x48u,0x89u,0x4Cu,0x24u,0x08u,0x55u,0x56u,0x57u,
                    0x41u,0x54u,0x41u,0x55u,0x41u,0x56u,0x41u,0x57u,
                    0xB8u,0x50u,0x12u
                };
                out.rva_collect_valid_sys_fn  = resolve_m(kH17P, kH17M, sizeof(kH17P));
                out.rva_find_sys_fleet_act_fn = resolve_u(kH18, sizeof(kH18));
                if (out.rva_collect_valid_sys_fn) {
                    const uint32_t col_rva = out.rva_collect_valid_sys_fn;
                    static constexpr uint8_t kSysScopeRsp[9] = { 0x48u,0xC7u,0x44u,0x24u,0x28u,0x80u,0x00u,0x00u,0x00u };
                    static constexpr uint8_t kCallVtF8[6]    = { 0xFFu,0x90u,0xF8u,0x00u,0x00u,0x00u };
                    static constexpr uint8_t kSysScopeRdi[8] = { 0x48u,0xC7u,0x47u,0x08u,0x80u,0x00u,0x00u,0x00u };
                    static constexpr uint8_t kLeaR15C0[7]    = { 0x49u,0x8Du,0x8Fu,0xC0u,0x00u,0x00u,0x00u };
                    uint32_t any_hits = 0u, flt_hits = 0u;
                    uint32_t any_rva = 0u, flt_rva = 0u;
                    ForEachCallTo(pe, col_rva, [&](uint32_t call_rva) -> bool {
                        const uint32_t fb = ResolveRootFunctionRva(pe, call_rva);
                        if (!fb || call_rva < fb) return true;
                        const uint32_t call_off = call_rva - fb;
                        const uint8_t* fptr = pe.RvaToPtr(fb, 0x200u);
                        if (!fptr) return true;
                        const size_t flen = 0x200u;
                        // FilterSystemCandidates: shrink-wrapped pdata, call at +0x28, mov [rdi+8],0x80 + lea rcx,[r15+0xC0] within +0xD0
                        if (call_off <= 0x38u &&
                            ContainsBytes(fptr, 0xD0u, kSysScopeRdi, sizeof(kSysScopeRdi)) &&
                            ContainsBytes(fptr, 0xD0u, kLeaR15C0, sizeof(kLeaR15C0))) {
                            flt_rva = fb;
                            ++flt_hits;
                            return true;
                        }
                        // CAnySystemTrigger::Evaluate: mov [rsp+0x28],0x80 + call IsValid BEFORE call [rax+0xF8]
                        if (ContainsBytes(fptr, flen, kSysScopeRsp, sizeof(kSysScopeRsp)) &&
                            out.rva_event_scope_isvalid_fn != 0u) {
                            size_t pos_isvalid = 0u, pos_vtf8 = 0u;
                            ForEachInsnFrom(pe, fb, static_cast<uint32_t>(flen), [&](uint32_t k, const uint8_t* ip, const sig_x64::InsnInfo& info) -> bool {
                                if (k >= 0x100u) {
                                    if (!pos_isvalid && info.is_direct_call_rel32) {
                                        if (ValidDirectBranchTarget(pe, fb + k, info) == out.rva_event_scope_isvalid_fn) {
                                            pos_isvalid = k;
                                        }
                                    }
                                    if (!pos_vtf8 && info.len == sizeof(kCallVtF8) &&
                                        std::memcmp(ip, kCallVtF8, sizeof(kCallVtF8)) == 0) {
                                        pos_vtf8 = k;
                                    }
                                }
                                return !(pos_isvalid != 0u && pos_vtf8 != 0u);
                            });
                            if (pos_isvalid != 0u && pos_vtf8 != 0u && pos_isvalid < pos_vtf8) {
                                any_rva = fb;
                                ++any_hits;
                            }
                        }
                        return true;
                    });
                    if (any_hits == 1u) out.rva_any_system_trig_fn  = any_rva;
                    if (flt_hits == 1u) out.rva_filter_sys_cands_fn = flt_rva;
                }
                if (out.rva_strike_craft_mgr_upd) {
                    const uint8_t* sp = pe.RvaToPtr(out.rva_strike_craft_mgr_upd, 0x60u);
                    if (sp && sp[0x40u] == 0xE8u) {
                        const uint32_t par_fn = DecodeRel32Target(pe, out.rva_strike_craft_mgr_upd + 0x40u, 1u, 5u, true);
                        const uint8_t* pp = par_fn ? pe.RvaToPtr(par_fn, 0xB0u) : nullptr;
                        if (pp) {
                            for (uint32_t j = 0x50u; j + sizeof(kH10) <= 0xB0u; ++j) {
                                if (std::memcmp(pp + j, kH10, sizeof(kH10)) == 0) {
                                    out.rva_strike_craft_par_chunk_site = par_fn + j;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

void ResolveRemoveAllDistrictsGuard(const sig_engine::PeView& pe, ResolvedSigs& out) {
    // 100% Pure 0-RVA semantic chain:
    // "REMOVE_ALL_DISTRICTS_EFFECT" -> tooltip fn (vtable+0x38) -> vtable+0x58 (rel_slot=+4)
    // -> CRemoveAllDistrictsEffect::Execute, then instruction-boundary decode offsets & DB ptr.
    static constexpr char kRadStr[] = "REMOVE_ALL_DISTRICTS_EFFECT";
    const uint32_t tt_fn = ResolveUniqueStringFn(pe, kRadStr, sizeof(kRadStr) - 1u, true);
    if (!tt_fn) return;
    uint32_t exec_rva = 0u;
    if (!ResolveVtableSibling(pe, tt_fn, 0u, 4, exec_rva) || !exec_rva || !pe.IsExecRva(exec_rva)) {
        return;
    }
    uint32_t flag_off = 0u;
    uint32_t get_planet_fn = 0u;
    uint32_t count_off = 0u;
    uint32_t data_off = 0u;
    uint32_t db_ptr_rva = 0u;

    const uint32_t win_len = 0x150u;
    const uint8_t* code = pe.RvaToPtr(exec_rva, win_len);
    if (!code) return;
    for (uint32_t pos = 0u; pos < win_len; ) {
        const auto ins = sig_x64::DecodeInsn(code + pos, win_len - pos);
        if (ins.len == 0u) break;
        const uint8_t* ip = code + pos;
        const size_t ilen = ins.len;
        const uint32_t ins_rva = exec_rva + pos;
        // 80 B9 <u32> 00 : cmp byte ptr [rcx + disp32], 0
        if (!flag_off && ilen == 7u && ip[0] == 0x80u && ip[1] == 0xB9u && ip[6] == 0x00u) {
            uint32_t d = 0u;
            std::memcpy(&d, ip + 2, 4u);
            if (d >= 0x40u && d <= 0x200u) flag_off = d;
        }
        // E8 <i32> : first call -> Scope::GetPlanet
        if (!get_planet_fn && ilen == 5u && ip[0] == 0xE8u) {
            const uint32_t tgt = DecodeRel32Target(pe, ins_rva, 1u, 5u, true);
            if (tgt && pe.IsExecRva(tgt)) get_planet_fn = tgt;
        }
        // 8B 9F <u32> : mov ebx, dword ptr [rdi + disp32] (planet->districts.count)
        if (!count_off && ilen == 6u && ip[0] == 0x8Bu && ip[1] == 0x9Fu) {
            uint32_t d = 0u;
            std::memcpy(&d, ip + 2, 4u);
            if (d >= 0x40u && d <= 0x400u) count_off = d;
        }
        // 48 8B 87 <u32> : mov rax, qword ptr [rdi + disp32] (planet->districts.data)
        if (!data_off && ilen == 7u && ip[0] == 0x48u && ip[1] == 0x8Bu && ip[2] == 0x87u) {
            uint32_t d = 0u;
            std::memcpy(&d, ip + 3, 4u);
            if (d >= 0x40u && d <= 0x400u) data_off = d;
        }
        // 48 8B 15 <i32> : mov rdx, qword ptr [rip + disp32] (g_DistrictDB)
        if (ilen == 7u && ip[0] == 0x48u && ip[1] == 0x8Bu && ip[2] == 0x15u) {
            int32_t d = 0;
            std::memcpy(&d, ip + 3, 4u);
            const int64_t tgt = static_cast<int64_t>(ins_rva) + 7LL + static_cast<int64_t>(d);
            if (IsDataVirtualRva(pe, tgt, 8u)) {
                db_ptr_rva = static_cast<uint32_t>(tgt);
            }
        }
        pos += static_cast<uint32_t>(ins.len);
    }

    if (flag_off && get_planet_fn && count_off && data_off && db_ptr_rva && count_off > data_off &&
        (count_off - data_off) <= 0x20u) {
        out.rva_remove_all_districts_fn = exec_rva;
        out.rva_district_db_ptr         = db_ptr_rva;
        out.rva_rad_get_target_fn       = get_planet_fn;
        out.off_rad_flag                = flag_off;
        out.off_rad_data                = data_off;
        out.off_rad_count               = count_off;
    }
}

void ResolveMapIconPruneClones(const sig_engine::PeView& pe, ResolvedSigs& out) {
    const size_t t_size = pe.text.SpanSize();
    if (!pe.text.ptr || t_size < 0x140u) return;
    static constexpr uint8_t kPrologue[32] = {
        0x4Cu, 0x8Bu, 0xDCu, 0x53u, 0x55u, 0x56u, 0x48u, 0x83u,
        0xECu, 0x60u, 0x8Bu, 0x41u, 0x14u, 0x33u, 0xF6u, 0x49u,
        0x89u, 0x7Bu, 0x10u, 0x48u, 0x8Bu, 0xE9u, 0x4Du, 0x89u,
        0x6Bu, 0x18u, 0x49u, 0x8Bu, 0xF8u, 0x4Du, 0x89u, 0x7Bu
    };
    const uint8_t* const base = pe.text.ptr;
    const size_t limit = t_size - 0x130u;
    uint32_t common_insert_fn = 0u;
    uint32_t count = 0u;

    for (size_t off = 0u; off < limit; ) {
        const void* found = std::memchr(base + off, kPrologue[0], limit - off);
        if (!found) break;
        const size_t pos = static_cast<size_t>(static_cast<const uint8_t*>(found) - base);
        off = pos + 1u;
        if (pos + 0x130u > t_size) break;
        const uint8_t* p = base + pos;
        if (std::memcmp(p, kPrologue, sizeof(kPrologue)) != 0) continue;

        if (p[0x24u] != 0x44u || p[0x25u] != 0x8Du || p[0x26u] != 0x78u || p[0x27u] != 0xFFu ||
            p[0x28u] != 0x45u || p[0x29u] != 0x85u || p[0x2Au] != 0xFFu ||
            p[0x2Bu] != 0x0Fu || p[0x2Cu] != 0x88u) {
            continue;
        }
        int32_t js_rel = 0;
        std::memcpy(&js_rel, p + 0x2Du, 4u);
        if (static_cast<int32_t>(0x31) + js_rel != 0x123) continue;

        if (p[0x56u] != 0xFFu || p[0x57u] != 0x50u || p[0x58u] != 0x20u ||
            p[0x67u] != 0xFFu || p[0x68u] != 0x50u || p[0x69u] != 0x58u ||
            p[0x79u] != 0xE8u) {
            continue;
        }
        if (p[0x123u] != 0x4Cu || p[0x124u] != 0x8Bu || p[0x125u] != 0x05u) continue;

        const uint32_t fn_rva = pe.text.va + static_cast<uint32_t>(pos);
        const uint32_t ins_fn = DecodeRel32Target(pe, fn_rva + 0x79u, 1u, 5u, true);
        if (!ins_fn || !pe.IsExecRva(ins_fn)) continue;
        if (common_insert_fn == 0u) {
            common_insert_fn = ins_fn;
        } else if (common_insert_fn != ins_fn) {
            continue;
        }
        if (count < kMaxMapIconPruneSites) {
            out.mapicon_prune_sites[count++] = fn_rva;
        }
    }
    if (count > 0u && common_insert_fn != 0u) {
        out.rva_mapicon_pool_insert_fn = common_insert_fn;
        out.mapicon_prune_count        = count;
    }
}

uint32_t FindUniqueMaskedTextAob(const sig_engine::PeView& pe,
                                 const uint8_t* pat,
                                 const uint8_t* mask,
                                 size_t len) noexcept {
    const size_t t_size = pe.text.SpanSize();
    if (!pe.text.ptr || !pat || !mask || len == 0u || t_size < len) return 0u;

    size_t anchor_off = len;
    uint32_t best_rarity = 0u;
    for (size_t i = 0u; i < len; ++i) {
        if (!mask[i]) continue;
        const uint32_t r = PickByteRarityScore(pat[i]);
        if (anchor_off == len || r > best_rarity) {
            best_rarity = r;
            anchor_off  = i;
        }
    }
    if (anchor_off == len) return 0u;

    const uint8_t anchor = pat[anchor_off];
    const uint8_t* const base = pe.text.ptr;
    const size_t max_start = t_size - len;
    size_t scan = anchor_off;
    const size_t scan_end = max_start + anchor_off + 1u;
    uint32_t found_rva = 0u;
    uint32_t hits = 0u;

    while (scan < scan_end) {
        const void* hit = std::memchr(base + scan, anchor, scan_end - scan);
        if (!hit) break;
        const size_t hit_pos = static_cast<size_t>(static_cast<const uint8_t*>(hit) - base);
        const size_t start = hit_pos - anchor_off;
        scan = hit_pos + 1u;

        bool match = true;
        for (size_t i = 0u; i < len; ++i) {
            if (mask[i] && base[start + i] != pat[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            ++hits;
            if (hits > 1u) return 0u;
            found_rva = pe.text.va + static_cast<uint32_t>(start);
        }
    }
    return (hits == 1u) ? found_rva : 0u;
}

void ResolveVarValUafGuard(const sig_engine::PeView& pe, ResolvedSigs& out) {
    // 1. CVariableValue::~CVariableValue (unique 44B pattern, clean 5B prologue)
    static constexpr uint8_t kDtorPat[44] = {
        0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u, 0x57u, 0x48u, 0x83u,
        0xECu, 0x20u, 0x48u, 0x8Du, 0x05u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x48u, 0x8Bu, 0xD9u, 0x48u, 0x89u, 0x01u, 0x48u,
        0x8Bu, 0x89u, 0xB8u, 0x01u, 0x00u, 0x00u, 0x48u, 0x85u,
        0xC9u, 0x74u, 0x0Au, 0x48u, 0x8Bu, 0x01u, 0xBAu, 0x01u,
        0x00u, 0x00u, 0x00u, 0xFFu
    };
    static constexpr uint8_t kDtorMask[44] = {
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 0u, 0u, 0u,
        0u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u
    };
    const uint32_t dtor_rva = FindUniqueMaskedTextAob(pe, kDtorPat, kDtorMask, sizeof(kDtorPat));
    if (dtor_rva && pe.IsExecRva(dtor_rva)) {
        out.rva_varval_dtor = dtor_rva;
    }

    // 2. g_pDeferredModifierLinks global slot (dual cross-verified via ReadMember push & Init resolve loop)
    // Anchor 1: CVariableValue::ReadMember deferred push
    static constexpr uint8_t kA1Pat[42] = {
        0x41u, 0x89u, 0x86u, 0xA8u, 0x01u, 0x00u, 0x00u, 0x3Du,
        0xFFu, 0xFFu, 0xFFu, 0x7Fu, 0x75u, 0x00u, 0x48u, 0x83u,
        0x3Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x75u, 0x00u,
        0xB9u, 0x18u, 0x00u, 0x00u, 0x00u, 0xE8u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x48u, 0x8Du, 0x0Du, 0x00u, 0x00u, 0x00u,
        0x00u, 0x48u
    };
    static constexpr uint8_t kA1Mask[42] = {
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 0u, 1u, 1u,
        1u, 0u, 0u, 0u, 0u, 1u, 1u, 0u,
        1u, 1u, 1u, 1u, 1u, 1u, 0u, 0u,
        0u, 0u, 1u, 1u, 1u, 0u, 0u, 0u,
        0u, 1u
    };
    uint32_t slot1 = 0u;
    const uint32_t hit1 = FindUniqueMaskedTextAob(pe, kA1Pat, kA1Mask, sizeof(kA1Pat));
    if (hit1) {
        const uint8_t* p1 = pe.RvaToPtr(hit1, 44u);
        if (p1 && p1[42] == 0x89u && p1[43] == 0x08u) {
            int32_t disp1 = 0;
            std::memcpy(&disp1, p1 + 0x0Eu + 3u, 4u);
            const int64_t tgt1 = static_cast<int64_t>(hit1) + 0x0ELL + 8LL + static_cast<int64_t>(disp1);
            if (IsDataVirtualRva(pe, tgt1, 8u)) {
                slot1 = static_cast<uint32_t>(tgt1);
            }
        }
    }

    // Anchor 2: CGameApplication::Init resolve loop
    static constexpr uint8_t kA2Pat[28] = {
        0x4Cu, 0x8Bu, 0x2Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x4Du,
        0x85u, 0xEDu, 0x0Fu, 0x84u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x4Du, 0x8Bu, 0x75u, 0x08u, 0x49u, 0x63u, 0x45u, 0x14u,
        0x4Du, 0x8Du, 0x3Cu, 0xC6u
    };
    static constexpr uint8_t kA2Mask[28] = {
        1u, 1u, 1u, 0u, 0u, 0u, 0u, 1u,
        1u, 1u, 1u, 1u, 0u, 0u, 0u, 0u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u
    };
    uint32_t slot2 = 0u;
    uint32_t clear_from_a2 = 0u;
    const uint32_t hit2 = FindUniqueMaskedTextAob(pe, kA2Pat, kA2Mask, sizeof(kA2Pat));
    if (hit2) {
        const uint8_t* p2 = pe.RvaToPtr(hit2, 31u);
        if (p2 && p2[28] == 0x4Du && p2[29] == 0x3Bu && p2[30] == 0xF7u) {
            int32_t disp2 = 0;
            std::memcpy(&disp2, p2 + 3u, 4u);
            const int64_t tgt2 = static_cast<int64_t>(hit2) + 7LL + static_cast<int64_t>(disp2);
            if (IsDataVirtualRva(pe, tgt2, 8u)) {
                slot2 = static_cast<uint32_t>(tgt2);
            }

            // Semantically extract ClearDeferredModifierLinks call right after the resolve loop:
            //   49 83 C6 08 4D 3B F7 0F 85 <rel32> 49 8B CD E8 <rel32>
            const uint8_t* win = pe.RvaToPtr(hit2, 0x160u);
            if (win) {
                for (uint32_t off = 0x20u; off + 21u <= 0x160u; ++off) {
                    if (win[off + 0u] == 0x49u && win[off + 1u] == 0x83u && win[off + 2u] == 0xC6u &&
                        win[off + 3u] == 0x08u && win[off + 4u] == 0x4Du && win[off + 5u] == 0x3Bu &&
                        win[off + 6u] == 0xF7u && win[off + 7u] == 0x0Fu && win[off + 8u] == 0x85u &&
                        win[off + 13u] == 0x49u && win[off + 14u] == 0x8Bu && win[off + 15u] == 0xCDu &&
                        win[off + 16u] == 0xE8u) {
                        const uint32_t call_rva = hit2 + off + 16u;
                        const uint32_t fn_rva = DecodeRel32Target(pe, call_rva, 1u, 5u, true);
                        if (fn_rva && pe.IsExecRva(fn_rva)) {
                            const uint8_t* fp = pe.RvaToPtr(fn_rva, 25u);
                            static constexpr uint8_t kClrHead[25] = {
                                0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u, 0x48u, 0x89u, 0x74u,
                                0x24u, 0x20u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x33u,
                                0xEDu, 0x48u, 0x8Bu, 0xF1u, 0x8Bu, 0xFDu, 0x39u, 0x69u,
                                0x14u
                            };
                            if (fp && std::memcmp(fp, kClrHead, sizeof(kClrHead)) == 0) {
                                clear_from_a2 = fn_rva;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    if (slot1 && slot2) {
        if (slot1 == slot2) {
            out.rva_deferred_varval_mod_links_slot = slot1;
        }
    } else if (slot1) {
        out.rva_deferred_varval_mod_links_slot = slot1;
    } else if (slot2) {
        out.rva_deferred_varval_mod_links_slot = slot2;
    }

    // 3. ClearDeferredModifierLinks (unique 73B body pattern cross-checked with Anchor 2 semantic call)
    static constexpr uint8_t kClrPat[73] = {
        0x48u, 0x89u, 0x6Cu, 0x24u, 0x18u, 0x48u, 0x89u, 0x74u,
        0x24u, 0x20u, 0x57u, 0x48u, 0x83u, 0xECu, 0x20u, 0x33u,
        0xEDu, 0x48u, 0x8Bu, 0xF1u, 0x8Bu, 0xFDu, 0x39u, 0x69u,
        0x14u, 0x0Fu, 0x8Eu, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u,
        0x89u, 0x5Cu, 0x24u, 0x30u, 0x4Cu, 0x89u, 0x74u, 0x24u,
        0x38u, 0x44u, 0x8Bu, 0xF5u, 0x0Fu, 0x1Fu, 0x40u, 0x00u,
        0x48u, 0x8Bu, 0x5Eu, 0x08u, 0x49u, 0x8Bu, 0x1Cu, 0x1Eu,
        0x48u, 0x85u, 0xDBu, 0x74u, 0x00u, 0x48u, 0x83u, 0x7Bu,
        0x60u, 0x10u, 0x72u, 0x0Fu, 0x83u, 0x7Bu, 0x38u, 0x01u,
        0x74u
    };
    static constexpr uint8_t kClrMask[73] = {
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 0u, 0u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 0u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u,
        1u
    };
    const uint32_t clear_from_pat = FindUniqueMaskedTextAob(pe, kClrPat, kClrMask, sizeof(kClrPat));
    if (clear_from_a2 && clear_from_pat) {
        if (clear_from_a2 == clear_from_pat) {
            out.rva_clear_deferred_varval_mod_links = clear_from_a2;
        }
    } else if (clear_from_a2) {
        out.rva_clear_deferred_varval_mod_links = clear_from_a2;
    } else if (clear_from_pat && pe.IsExecRva(clear_from_pat)) {
        out.rva_clear_deferred_varval_mod_links = clear_from_pat;
    }
}

void ResolveParForGrainSites(const sig_engine::PeView& pe, ResolvedSigs& out) {
    // Helper: verify a function is CPdxParallelForConfig by confirming both /7 and /3 magic multipliers
    auto is_parfor_cfg_fn = [&](uint32_t fn_rva) noexcept -> bool {
        if (!fn_rva || !pe.IsExecRva(fn_rva)) return false;
        uint32_t fb = 0u, fe = 0u;
        if (!pe.LookupFunction(fn_rva, fb, fe) || fb != fn_rva || fe <= fb) return false;
        const uint32_t fsz = fe - fb;
        if (fsz < 0x80u || fsz > 0x400u) return false;
        const uint8_t* p = pe.RvaToPtr(fb, fsz);
        if (!p) return false;
        static constexpr uint8_t kMagic7[5] = {0xB8u, 0x93u, 0x24u, 0x49u, 0x92u};
        static constexpr uint8_t kMagic3[5] = {0xB8u, 0x56u, 0x55u, 0x55u, 0x55u};
        return ContainsBytes(p, fsz, kMagic7, sizeof(kMagic7)) &&
               ContainsBytes(p, fsz, kMagic3, sizeof(kMagic3));
    };

    // 1. UpdateShipParallel: unique string -> inlined /3 magic + mode=1 immediate
    {
        static constexpr char kShipStr[] = "UpdateShipParallel, created %d random values, last one is %d";
        const uint32_t fn_rva = ResolveUniqueStringFn(pe, kShipStr, sizeof(kShipStr) - 1u, true);
        uint32_t fb = 0u, fe = 0u;
        if (fn_rva && pe.LookupFunction(fn_rva, fb, fe) && fe > fb) {
            const uint32_t fsz = fe - fb;
            const uint8_t* p = pe.RvaToPtr(fb, fsz);
            if (p) {
                static constexpr uint8_t kDiv3Seq[14] = {
                    0xB8u, 0x56u, 0x55u, 0x55u, 0x55u, // mov eax, 0x55555556
                    0xF7u, 0xE9u,                      // imul ecx
                    0x8Bu, 0xC2u,                      // mov eax, edx
                    0xC1u, 0xE8u, 0x1Fu,               // shr eax, 31
                    0x03u, 0xD0u                       // add edx, eax
                };
                uint32_t match_cnt = 0u;
                uint32_t div3_imm  = 0u;
                uint32_t mode_imm  = 0u;
                for (uint32_t off = 0u; off + sizeof(kDiv3Seq) + 0x20u <= fsz; ++off) {
                    if (std::memcmp(p + off, kDiv3Seq, sizeof(kDiv3Seq)) == 0) {
                        uint32_t m_off = 0u;
                        for (uint32_t k = static_cast<uint32_t>(sizeof(kDiv3Seq)); k + 7u <= 0x28u && off + k + 7u <= fsz; ++k) {
                            if (p[off + k] == 0xC7u && p[off + k + 1u] == 0x45u &&
                                p[off + k + 3u] == 0x01u && p[off + k + 4u] == 0x00u &&
                                p[off + k + 5u] == 0x00u && p[off + k + 6u] == 0x00u) {
                                m_off = off + k + 3u;
                                break;
                            }
                        }
                        if (m_off) {
                            ++match_cnt;
                            div3_imm = fb + off + 1u;
                            mode_imm = fb + m_off;
                        }
                    }
                }
                if (match_cnt == 1u) {
                    out.rva_parfor_grain_ship_div3 = div3_imm;
                    out.rva_parfor_grain_ship_mode = mode_imm;
                }
            }
        }
    }

    // 2 & 3. Walk direct calls in DailyTick for PopFaction ParFor and PlanetDaily ParFor
    uint32_t dt_b = 0u, dt_e = 0u;
    if (out.rva_daily_update && pe.LookupFunction(out.rva_daily_update, dt_b, dt_e) && dt_e > dt_b) {
        const uint32_t dt_sz = dt_e - dt_b;
        const uint8_t* dt_p  = pe.RvaToPtr(dt_b, dt_sz);

        static constexpr char kSupStr[] = "SUPPORT_FROM_CITIZEN_POPS";
        static constexpr char kAppStr[] = "FACTION_APPROVAL_MODIFIER";
        const uint32_t fn_sup = ResolveUniqueStringFn(pe, kSupStr, sizeof(kSupStr) - 1u, true);
        const uint32_t fn_app = ResolveUniqueStringFn(pe, kAppStr, sizeof(kAppStr) - 1u, true);

        auto fn_calls_target = [&](uint32_t fn_rva, uint32_t tgt_a, uint32_t tgt_b) noexcept -> bool {
            if (!fn_rva || !pe.IsExecRva(fn_rva)) return false;
            // Note: MSVC shrink-wrapping can split lambda .pdata entries; scan bounded window up to int3 pad
            bool hit_a = false, hit_b = (tgt_b == 0u);
            ForEachInsnFrom(pe, fn_rva, 0x180u, [&](uint32_t off, const uint8_t* ptr, const sig_x64::InsnInfo& info) -> bool {
                if (ptr[0] == 0xCCu) return false;
                if (info.is_direct_call_rel32) {
                    const uint32_t dst = ValidDirectBranchTarget(pe, fn_rva + off, info);
                    if (dst == tgt_a) hit_a = true;
                    if (tgt_b && dst == tgt_b) hit_b = true;
                    if (hit_a && hit_b) return false;
                }
                return true;
            });
            return hit_a && hit_b;
        };

        uint32_t fac_hits = 0u, fac_imm = 0u;
        uint32_t pln_hits = 0u, pln_imm = 0u;

        if (dt_p) {
            ForEachInsnFrom(pe, dt_b, dt_sz, [&](uint32_t off, const uint8_t*, const sig_x64::InsnInfo& info) -> bool {
                if (!info.is_direct_call_rel32) return true;
                const uint32_t call_rva = dt_b + off;
                const uint32_t cand = ValidDirectBranchTarget(pe, call_rva, info);
                uint32_t cb = 0u, ce = 0u;
                if (!cand || !pe.LookupFunction(cand, cb, ce) || cb != cand || ce <= cb) return true;
                const uint32_t csz = ce - cb;
                if (csz < 0x60u || csz > 0x600u) return true;
                const uint8_t* cp = pe.RvaToPtr(cb, csz);
                if (!cp) return true;

                uint32_t cfg_call_off = 0u;
                bool calls_fac_lambda = false;
                bool calls_pln_lambda = false;
                static constexpr uint8_t kImul278[7] = {0x48u, 0x69u, 0xD0u, 0x78u, 0x02u, 0x00u, 0x00u};

                ForEachInsnFrom(pe, cb, csz, [&](uint32_t coff, const uint8_t*, const sig_x64::InsnInfo& ci) -> bool {
                    if (!ci.is_direct_call_rel32) return true;
                    const uint32_t sub = ValidDirectBranchTarget(pe, cb + coff, ci);
                    if (!sub) return true;
                    if (!cfg_call_off && is_parfor_cfg_fn(sub)) {
                        cfg_call_off = coff;
                    } else {
                        if (fn_sup && fn_app && !calls_fac_lambda && fn_calls_target(sub, fn_sup, fn_app)) {
                            calls_fac_lambda = true;
                        }
                        if (!calls_pln_lambda) {
                            uint32_t sb = 0u, se = 0u;
                            if (pe.LookupFunction(sub, sb, se) && sb == sub && se > sb && (se - sb) <= 0x300u) {
                                const uint8_t* sp = pe.RvaToPtr(sb, se - sb);
                                if (sp && ContainsBytes(sp, se - sb, kImul278, sizeof(kImul278))) {
                                    calls_pln_lambda = true;
                                }
                            }
                        }
                    }
                    return true;
                });

                // Site 2: PopFaction ParFor (`41 B9 01 00 00 00` right before `call CPdxParallelForConfig`)
                if (cfg_call_off >= 6u && calls_fac_lambda) {
                    const uint32_t win_lo = (cfg_call_off > 0x20u) ? (cfg_call_off - 0x20u) : 0u;
                    for (uint32_t k = win_lo; k + 6u <= cfg_call_off; ++k) {
                        if (cp[k] == 0x41u && cp[k + 1u] == 0xB9u &&
                            cp[k + 2u] == 0x01u && cp[k + 3u] == 0x00u &&
                            cp[k + 4u] == 0x00u && cp[k + 5u] == 0x00u) {
                            ++fac_hits;
                            fac_imm = cb + k + 2u;
                            break;
                        }
                    }
                }

                // Site 3: PlanetDaily ParFor (`45 8B 0E` = `mov r9d, [r14]` before cfg call;
                //         caller in DailyTick sets `mov dword ptr [rbp+disp32], 1` and passes `&[rbp+disp32]` in `[rsp+0x38]`)
                if (cfg_call_off >= 3u && calls_pln_lambda && off >= 0x40u) {
                    const uint32_t win_lo = (cfg_call_off > 0x18u) ? (cfg_call_off - 0x18u) : 0u;
                    bool has_mov_r9d_r14 = false;
                    for (uint32_t k = win_lo; k + 3u <= cfg_call_off; ++k) {
                        if (cp[k] == 0x45u && cp[k + 1u] == 0x8Bu && cp[k + 2u] == 0x0Eu) {
                            has_mov_r9d_r14 = true;
                            break;
                        }
                    }
                    if (has_mov_r9d_r14) {
                        // Scan backward before call_rva in DailyTick for `48 8D 85 <disp32> 48 89 44 24 38`
                        const uint32_t lea_lo = (off > 0x50u) ? (off - 0x50u) : 0u;
                        for (uint32_t j = off - 12u; j >= lea_lo; --j) {
                            if (dt_p[j] == 0x48u && dt_p[j + 1u] == 0x8Du && dt_p[j + 2u] == 0x85u &&
                                dt_p[j + 7u] == 0x48u && dt_p[j + 8u] == 0x89u && dt_p[j + 9u] == 0x44u &&
                                dt_p[j + 10u] == 0x24u && dt_p[j + 11u] == 0x38u) {
                                uint32_t disp = 0u;
                                std::memcpy(&disp, dt_p + j + 3u, 4u);
                                if (j < 10u) break;
                                const uint32_t mov_lo = (j > 0x40u) ? (j - 0x40u) : 0u;
                                for (uint32_t m = j - 10u; m >= mov_lo; --m) {
                                    uint32_t mdisp = 0u;
                                    std::memcpy(&mdisp, dt_p + m + 2u, 4u);
                                    if (dt_p[m] == 0xC7u && dt_p[m + 1u] == 0x85u && mdisp == disp &&
                                        dt_p[m + 6u] == 0x01u && dt_p[m + 7u] == 0x00u &&
                                        dt_p[m + 8u] == 0x00u && dt_p[m + 9u] == 0x00u) {
                                        ++pln_hits;
                                        pln_imm = dt_b + m + 6u;
                                        break;
                                    }
                                    if (m == mov_lo) break;
                                }
                                break;
                            }
                            if (j == lea_lo) break;
                        }
                    }
                }
                return true;
            });
        }

        if (fac_hits == 1u) out.rva_parfor_grain_faction_mode = fac_imm;
        if (pln_hits == 1u) out.rva_parfor_grain_planet_mode  = pln_imm;
    }
}

constexpr uint32_t kRvaCount = 726u;
constexpr uint32_t kOffCount = 34u;
constexpr uint32_t kNearLensBytes = 384u;
constexpr uint32_t kExtraBytes = sizeof(DeadQpcSite) * kMaxDeadQpcSites +
                                 sizeof(ParForWaitSite) * kMaxParForSites +
                                 sizeof(Isqrt64Site) * kMaxIsqrtSites +
                                 sizeof(uint32_t) * kMaxModDefOr20mSites +
                                 sizeof(uint32_t) * kMaxEconCaller2Sites +
                                 sizeof(uint32_t) * kMaxEconTwinAbSites +
                                 sizeof(uint32_t) * kMaxEconTwinCSites +
                                 sizeof(uint32_t) * kMaxMapIconPruneSites +
                                 10u * sizeof(uint32_t) + kNearLensBytes;

void PackToCache(const ResolvedSigs& s,
                 std::vector<uint32_t>& rvas,
                 std::vector<uint32_t>& offs,
                 std::vector<uint8_t>& extra) {
    rvas = {
        s.iat_heap_alloc, s.iat_heap_free, s.iat_heap_realloc, s.iat_heap_size,
        s.iat_switch_to_thread, s.iat_qpc, s.iat_qpf, s.iat_d3d_compile,
        s.rva_physfs_freeze_config, s.rva_physfs_set_buffer, s.rva_physfs_file_length,
        s.rva_daily_update, s.rva_swapchain_present, s.rva_script_profiler_flag,
        s.rva_task_wait, s.rva_worker_try_pop, s.rva_worker_loop, s.rva_worker_entry,
        s.rva_task_add_worker, s.rva_task_add_workers, s.rva_localq_try_pop,
        s.rva_globalq_try_pop, s.rva_worker_wake,
        s.rva_modifier_get_value, s.rva_econ_mod_1e5, s.rva_moddef_read_member,
        s.rva_mod_def_db_ptr, s.rva_mod_def_db_cnt, s.rva_robin_hood_192_find,
        s.rva_trigger_eval_profiled, s.rva_trigger_check_scope,
        s.rva_and_trigger_eval, s.rva_or_trigger_eval, s.rva_nor_trigger_eval,
        s.rva_physfs_open_read, s.rva_physfs_platform_stat,
        s.rva_econ_mod_twin, s.rva_econ_twin_scan_site, s.rva_econ_twin_found_tgt, s.rva_econ_twin_miss_tgt,
        s.rva_register_mod_def, s.rva_reg_mod_scan_site, s.rva_reg_mod_found_tgt, s.rva_reg_mod_miss_tgt,
        s.rva_atomic_xadd_site_a, s.rva_atomic_xadd_site_b, s.rva_atomic_xchg_site,
        s.rva_clog_write, s.rva_clog_nl_loop_site, s.rva_clog_nl_done_tgt, s.rva_cstring_append,
        s.rva_asset_cache_lookup, s.rva_asset_rwlock_var, s.rva_asset_rd_spin_site, s.rva_asset_wr_spin_site,
        s.rva_mtth_eval, s.rva_mtth_eval_sv, s.rva_mtth_apply_op,
        s.rva_cmod_keys_push, s.rva_cmod_add_single, s.rva_cmod_add_scaled,
        s.rva_has_flag_base_eval, s.rva_has_flag_scan_site, s.rva_has_flag_done_tgt,
        s.rva_moddef_scan_site, s.rva_moddef_found_tgt, s.rva_moddef_miss_tgt,
        s.rva_reader_var_lookup, s.rva_reader_var_scan_site, s.rva_reader_var_found_tgt, s.rva_reader_var_miss_tgt,
        s.rva_deferred_ref_remove, s.rva_deferred_ref_insert,
        s.rva_mtth_eval_list, s.rva_find_mod_id_by_tok, s.rva_mod_contains_name,
        s.rva_static_mod_db_ptr, s.rva_static_mod_invalid_ptr,
        s.rva_static_mod_find_by_name, s.rva_static_mod_find_ref_a, s.rva_static_mod_find_ref_b,
        s.rva_ptr_array_remove, s.rva_ptr_array_remove_site, s.rva_ptr_array_remove_done,
        s.rva_loading_pump_events, s.rva_sdl_poll_event,
        s.rva_hyperlane_astar, s.rva_galactic_obj_db, s.rva_invalid_galactic_obj,
        s.rva_loc_add_scan_site, s.rva_loc_add_hit_tgt, s.rva_loc_add_miss_tgt,
        s.rva_loc_dup_scan_site, s.rva_loc_dup_done_tgt, s.rva_loc_string_pool,
        s.rva_scripted_trigger_eval,
        s.rva_ship_upd_copy_site, s.rva_ship_upd_call_tgt,
        s.rva_fleet_mis_skip_site, s.rva_fleet_mis_copy_site, s.rva_fleet_mis_call_tgt, s.rva_fleet_mis_next_tgt,
        s.rva_strike_craft_mgr_upd, s.rva_tech_can_research,
        s.rva_sys_access_update, s.rva_sys_access_loop_site, s.rva_sys_access_loop_done, s.rva_sys_access_check_fn,
        s.rva_can_see_fleet_cloak_site, s.rva_can_see_fleet_ret1_tgt,
        s.rva_fleet_combat_pair_site, s.rva_fleet_combat_hit_tgt, s.rva_fleet_combat_miss_tgt,
        s.rva_ship_pool_ptr, s.rva_null_ship_ptr, s.rva_vec2_len_sq_fn,
        s.rva_smooth_rot_fn, s.rva_two_pi_fp, s.rva_smooth_rot_thresh,
        s.rva_dirty_hashset_merge, s.rva_dirty_hashset_insert,
        s.rva_ship_is_alive, s.rva_carray_swap_internal, s.rva_country_rel_lookup, s.rva_country_rel_null,
        s.rva_shipsize_get_mod_val, s.rva_shipsize_alias_fn,
        s.rva_cloak_shared_site, s.rva_cloak_shared_done, s.rva_cloak_map_upsert,
        s.rva_check_aura_changes, s.rva_dirty_ships_vec, s.rva_dirty_ships_push,
        s.rva_cmod_add_modifier, s.rva_copy_scaled_rot_a, s.rva_copy_scaled_rot_b,
        s.rva_strike_craft_launch, s.rva_combat_regen_def,
        s.rva_rebuild_designs, s.rva_pick_wep_site, s.rva_pick_wep_skip_tgt,
        s.rva_comp_eval_ai_weight, s.rva_comp_can_equip, s.rva_comp_has_prereqs, s.rva_upd_ship_designs,
        s.rva_vis_fleets_storm_site, s.rva_vis_fleets_storm_done, s.rva_gamestate_ptr, s.rva_gamerules_ptr,
        s.rva_can_force_see_fn, s.rva_force_vis_insert_fn, s.rva_cansee_forcevis_site, s.rva_cansee_forcevis_skip,
        s.rva_cansee_sys_fn, s.rva_get_sys_intel_fn, s.rva_observer_flag, s.rva_site_pool_ptr, s.rva_null_site_ptr,
        s.rva_sysacc_dbl_intel_jb,
        s.rva_econ_trig_scan_site, s.rva_econ_trig_hit_tgt, s.rva_econ_trig_miss_tgt,
        s.rva_ship_wep_hangar_fn, s.rva_fleet_pool_ptr, s.rva_null_fleet_ptr,
        s.rva_aura_arr30_scan_site, s.rva_aura_arr30_dup_tgt, s.rva_aura_arr30_new_tgt,
        s.rva_cmod_copy_scaled_fn, s.rva_cmod_res_keys_fn, s.rva_cmod_res_vals_fn,
        s.rva_get_opinion_of_fn,
        s.rva_cb_loop_entry_site, s.rva_cb_loop_exit_tgt, s.rva_cb_dedup_site, s.rva_cb_dedup_dup_tgt, s.rva_cb_dedup_new_tgt,
        s.rva_mmh3_oneshot_fn, s.rva_dirty_hash_site_a, s.rva_dirty_hash_done_a, s.rva_dirty_hash_site_b, s.rva_dirty_hash_done_b,
        s.rva_sin_taylor_fn,
        s.rva_fc_update_fn, s.rva_fc_center_fn, s.rva_vec2_div_fn,
        s.rva_commit_ship_site, s.rva_commit_ship_skip, s.rva_commit_ship_copy, s.rva_ship_mov_early_site, s.rva_ship_mov_ret_tgt,
        s.rva_apply_mov_site, s.rva_apply_mov_skip,
        s.rva_dec_prereq_site, s.rva_dec_prereq_pass, s.rva_dec_prereq_fail,
        s.rva_orbit_is_valid_fn, s.rva_fleet_mov_entry_fn,
        s.rva_arr2d_copy_fn, s.rva_e8ed70_cloak_site, s.rva_e8ed70_cloak_skip,
        s.rva_vis_sys_scan_site, s.rva_vis_sys_scan_hit, s.rva_vis_sys_scan_miss,
        s.rva_fc_cache_skip_site, s.rva_fc_cache_dtor_tgt, s.rva_fc_cache_next_tgt,
        s.rva_fc_cache_preres_site, s.rva_ship_upd_miss_site, s.rva_sobj_aa_movector,
        s.rva_worker_loop_wake_site,
        s.rva_check_mod_val_trig_fn, s.rva_get_mod_holder_fn,
        s.rva_scope_switch_err_site, s.rva_scope_switch_err_skip,
        s.rva_cmod_children_clear_fn, s.rva_cmod_children_copy_fn, s.rva_cmod_children_reserve_fn,
        s.rva_cmod_null_source_ptr, s.rva_pooled_mod_vtable,
        s.rva_expand_sensor_bfs_fn, s.rva_sensor_out_insert_fn, s.rva_bypass_pool_ptr, s.rva_null_bypass_ptr,
        s.rva_bfs_bypass_fn1, s.rva_bfs_bypass_fn2, s.rva_bfs_bypass_fn3, s.rva_bfs_bypass_fn4,
        s.rva_bfs_bypass_fn5, s.rva_bfs_bypass_fn6, s.rva_bfs_bypass_fn7, s.rva_bfs_bypass_fn8,
        s.rva_tech_can_res_full_fn, s.rva_tech_check_pot_fn, s.rva_tech_in_queue_fn,
        s.rva_tech_already_res_fn, s.rva_tech_has_prereqs_fn, s.rva_tech_has_tier_fn,
        s.rva_econ_trig_sib_site, s.rva_econ_trig_sib_hit, s.rva_econ_trig_sib_miss,
        s.rva_econ_red_cmpxchg_site, s.rva_econ_red_xadd_0, s.rva_econ_red_xadd_1,
        s.rva_econ_red_xadd_2, s.rva_econ_red_xadd_3, s.rva_econ_red_xadd_4,
        s.rva_memfile_write_fn, s.rva_memfile_getsize_fn, s.rva_bytearr_reserve_fn,
        s.rva_vec2_div_assign_fn, s.rva_quad_mod_diff_site, s.rva_quad_mod_diff_done,
        s.rva_quad_mod_min_ptr, s.rva_quad_mod_max_ptr,
        s.rva_event_scope_isvalid_fn,
        s.rva_event_scope_copyctor_fn, s.rva_event_scope_vtbl_a, s.rva_event_scope_vtbl_b,
        s.rva_apply_mov_reset_site, s.rva_upd_mov_reset_site,
        s.rva_has_full_sensor_fn, s.rva_parfor_mt_pump_fn,
        s.rva_add_econ_scaled_fn, s.rva_add_econ_tooltip_fn, s.rva_sum_planet_pop_site, s.rva_sum_planet_pop_done,
        s.rva_strip_cr_fn, s.rva_cstring_assign_fn,
        s.rva_lexer_next_token_fn, s.rva_memfile_getchar_fn, s.rva_token_setchar_fn,
        s.rva_get_token_table_fn, s.rva_toktable_lookup_fn,
        s.rva_writer_indent_fn, s.rva_writer_kw_tok_fn, s.rva_writer_int32_fn, s.rva_writer_uint32_fn,
        s.rva_writer_int64_fn, s.rva_writer_uint64_fn, s.rva_writer_fixedq15_fn, s.rva_writer_bool_fn,
        s.rva_tok_from_fixed_fn, s.rva_writer_fixed1e5_fn, s.rva_writer_string_fn,
        s.rva_writer_key_eq_fn, s.rva_ctoken_arr_vtbl,
        s.rva_tok_get_fixed_fn, s.rva_tok_get_bool_fn, s.rva_reader_get_tok_fn, s.rva_ctoken_copyctor_fn,
        s.rva_modnode_inval_dep_fn, s.rva_modmgr_ptr, s.rva_modnode_mark_rec_fn,
        s.rva_modsys_mark_dirty_fn, s.rva_modsys_get_tls_fn, s.rva_modsys_dirty_ins_fn,
        s.rva_varval_get_int_fn, s.rva_varval_get_int_eval_fn, s.rva_varval_get_fixed_fn,
        s.rva_varval_check_3b40_fn, s.rva_varval_3b40_eval_fn, s.rva_varval_get_fixed2_fn, s.rva_varval_has_scope_fn,
        s.rva_smallarr_saved_dtor_fn, s.rva_smallarr_saved_clear_fn, s.rva_smallarr_saved_vtbl2, s.rva_crt_free_fn,
        s.rva_event_scope_dtor_fn, s.rva_event_scope_free_ext_fn, s.rva_event_scope_assign_fn,
        s.rva_event_scope_defctor_fn, s.rva_event_scope_seedctor_fn,
        s.rva_galaxy_clear_dist_fn, s.rva_galaxy_get_dist1_fn, s.rva_galaxy_get_dist2_fn,
        s.rva_galaxy_get_dist3_fn, s.rva_galaxy_get_dist4_fn,
        s.rva_hyperlane_edge_cost_fn, s.rva_hl_cost_add_ptr, s.rva_hl_cost_div_ptr,
        s.rva_pop_count_to_scale_fn, s.rva_workforce_to_scale_fn, s.rva_pop_amount_scale_ptr,
        s.rva_calc_combat_wep_mods_fn, s.rva_wep_type_mod_tbl, s.rva_get_dmg_red_mods_fn,
        s.rva_dmg_red_mod_tbl, s.rva_calc_hab_scan_site, s.rva_calc_hab_scan_done, s.rva_hab_base_ptr,
        s.rva_event_scope_getowner_fn, s.rva_arr2e_clear_fn,
        s.rva_loc_db_find_fn, s.rva_loc_str_arena_ptr, s.rva_gui_find_child_fn,
        s.rva_toktable_rebuild_fn, s.rva_writer_str_tok_fn,
        s.rva_reader_get_int_fn, s.rva_reader_get_float_fn, s.rva_reader_get_uint_fn, s.rva_reader_report_malformed_fn,
        s.rva_reader_next_stmt_fn, s.rva_ctoken_assign_fn, s.rva_ctoken_move_assign_fn,
        s.rva_reader_read_var_fn, s.rva_toktable_getstr_fn,
        s.rva_persistent_read_err_site, s.rva_persistent_read_loop_tgt, s.rva_reader_get_string_fn,
        s.rva_writer_open_blk_fn, s.rva_writer_close_blk_fn, s.rva_writer_fixed_fn, s.rva_writer_float_fn,
        s.rva_reader_float_arr_fn, s.rva_reader_int_arr_fn, s.rva_reader_uint_arr_fn, s.rva_fixed_from_str_fn,
        s.rva_reader_get_fixed_fn, s.rva_bin_lexer_next_fn, s.rva_tok_reserve_fn, s.rva_tok_lookup_cstr_fn,
        s.rva_writer_token_fn,
        s.rva_is_time_to_render_fn, s.rva_app_do_render_fn, s.rva_gui_handle_input_fn,
        s.rva_ingame_mapicons_fn, s.rva_ingame_uigrid_fn,
        s.rva_gui_update_loop_site, s.rva_gui_update_loop_done,
        s.rva_gui_deferred_del_arr, s.rva_gui_deferred_del_cnt,
        s.rva_timer_ctor_fn, s.rva_timer_dtor_fn,
        s.rva_timer_list_head, s.rva_timer_list_tail, s.rva_timer_list_cnt, s.rva_timer_list_iter,
        s.rva_timer_vtbl_a, s.rva_timer_vtbl_b, s.rva_crt_delete_sized_fn,
        s.rva_effbtn_loop_site, s.rva_effbtn_loop_done, s.rva_effbtn_arr_ptr, s.rva_effbtn_arr_cnt,
        s.rva_effbtn_update_fn, s.rva_btneff_potential_fn,
        s.rva_guipos_parfor_jne_site,
        s.rva_gui_is_visible_fn, s.rva_gui_should_render_fn, s.rva_icf_ret_true_fn, s.rva_gui_is_parent_vis_fn,
        s.rva_gui_render_node_loop_site, s.rva_gui_render_node_draw_tgt, s.rva_gui_render_node_skip_tgt,
        s.rva_aura_scratch_global, s.rva_aura_scratch_clear_fn, s.rva_aura_scratch_resize_fn, s.rva_aura_parfor_fn,
        s.rva_collect_aura_sources_fn, s.rva_ship_get_owner_fn, s.rva_country_is_hostile_fn,
        s.rva_country_is_friendly_fn, s.rva_crt_new_fn,
        s.rva_get_graph_pos_fn, s.rva_graph_pos_loop_fn, s.rva_ingame_idler_ptr, s.rva_vec3_copy_fn,
        s.rva_graph_scale_a_ptr, s.rva_graph_scale_b_ptr,
        s.rva_get_entities_in_scenes_fn,
        s.rva_fc_update_m8_fn, s.rva_fc_update_isqrt_site, s.rva_fc_update_isqrt_done,
        s.rva_fc_target_dedup_site, s.rva_fc_target_dedup_done, s.rva_fc_resolve_target_fn, s.rva_fc_null_target_ptr,
        s.rva_mapicon_update_fn, s.rva_mapicon_worker_fn, s.rva_game_ptr, s.rva_graphics_ptr,
        s.rva_tls_ctx_get_fn, s.rva_tls_ctx_reg_ptr,
        s.rva_octree_update_fn, s.rva_octree_update_end, s.rva_skel_update_fn, s.rva_skel_update_end,
        s.rva_eigen_ret4_fn, s.rva_eigen_noop_fn, s.rva_eigen_assert_store_fn, s.rva_quat_slerp_fn,
        s.rva_opmod_eval_trig_fn, s.rva_opmod_eval_val_fn, s.rva_opmod_db_ptr,
        s.rva_calc_opinion_loop_site, s.rva_calc_opinion_loop_done,
        s.rva_cb_outer_filter_site, s.rva_cb_outer_next_tgt, s.rva_cb_potential_fn, s.rva_cb_isvalid_fn,
        s.rva_dec_potential_fn, s.rva_scope_get_planet_fn, s.rva_planet_sys_pool_ptr, s.rva_null_planet_sys_ptr,
        s.rva_planet_is_occupied_fn, s.rva_buildq_pool_ptr, s.rva_null_buildq_ptr,
        s.rva_builditem_pool_ptr, s.rva_null_builditem_ptr, s.rva_dec_item_type_desc_ptr,
        s.rva_vis_fleets_fn, s.rva_vis_fleets_parfor_fn, s.rva_can_see_fleet_fn, s.rva_fleet_get_eff_sys_fn,
        s.rva_country_get_rel_flags_fn, s.rva_fleet_is_uncloaked_fn, s.rva_u32_arr_insert_fn,
        s.rva_country_pool_ptr, s.rva_null_country_ptr,
        s.rva_scope_change_eval_fn, s.rva_resolve_scope_link_fn,
        s.rva_ship_mov_par_fn, s.rva_ship_mov_worker_fn, s.rva_ship_mov_delta_ptr,
        s.rva_fleet_handle_resolve_fn, s.rva_fleet_chk_a_fn, s.rva_fleet_chk_b_fn, s.rva_fleet_chk_b_str_ptr,
        s.rva_ship_combat_mov_fn, s.rva_ship_noncbt_mov_fn, s.rva_instant_move_flag,
        s.rva_fixed_cos_fn, s.rva_fixed_sin_fn,
        s.rva_upd_sys_intel_fn, s.rva_has_known_obj_fn, s.rva_obj_get_owner_a_fn, s.rva_obj_get_owner_b_fn,
        s.rva_collect_known_rel_ids_fn, s.rva_scope_get_country_fn, s.rva_null_rel_holder_ptr,
        s.rva_ship_upd_regen_fn, s.rva_regen_hull_def_ptr, s.rva_regen_armor_def_ptr, s.rva_regen_shield_def_ptr,
        s.rva_regen_combat_min_ptr, s.rva_starbase_pool_ptr, s.rva_null_starbase_ptr,
        s.rva_get_spy_network_fn, s.rva_spynet_pool_ptr, s.rva_null_spynet_ptr,
        s.rva_has_valid_starbase_fn, s.rva_sb_obj_pool_ptr, s.rva_null_sb_obj_ptr,
        s.rva_modnode_add_dep_fn,
        s.rva_cloak_det_lookup_fn,
        s.rva_log_error_fn, s.rva_err_var_not_set_site, s.rva_err_no_mod_scope_site, s.rva_err_var_skip_tgt,
        s.rva_err_trig_var_site, s.rva_err_trig_var_skip_tgt, s.rva_err_dyn_flag_site, s.rva_err_dyn_flag_skip_tgt,
        s.rva_dec_is_allowed_fn,
        s.rva_cmod_breakdown_emplace_fn, s.rva_cmod_vals_push_fn, s.rva_ship_autofill_design_fn, s.rva_tok_get_or_create_fn,
        s.rva_focus_daily_upd_fn, s.rva_focus_finish_card_fn, s.rva_focus_refresh_cards_fn, s.rva_ai_strat_war_fn,
        s.rva_count_pop_group_fn, s.rva_collect_pop_groups_fn, s.rva_popgroup_pool_ptr, s.rva_null_popgroup_ptr,
        s.rva_fastfwd_render_fn, s.rva_loading_screen_ptr,
        s.rva_num_researchable_techs_fn, s.rva_any_galaxy_planet_fn, s.rva_has_modifier_trig_fn,
        s.rva_resolve_scobj_fn, s.rva_resolve_scobj_pool0_ptr, s.rva_resolve_scobj_null0_ptr, s.rva_resolve_scobj_abort_fn,
        s.rva_rules_has_borders_fn, s.rva_rules_uncapped_hab_fn, s.rva_rules_follow_ideo_fn,
        s.rva_loop2_ship_upd_site, s.rva_loop2_ships_arr_ptr,
        s.rva_upd_sys_vis_fn, s.rva_upd_sys_vis_helper_fn, s.rva_fleet_combat_check_fn, s.rva_country_is_hostile_alt_fn,
        s.rva_has_valid_civic_trig_fn,
        s.rva_has_trait_a_trig_fn, s.rva_has_trait_b_trig_fn,
        s.rva_reconstruct_subpaths_fn, s.rva_has_hostile_fleet_fn,
        s.rva_needs_hull_regen_fn, s.rva_add_mod_scaled2_fn, s.rva_calc_speed_fn, s.rva_calc_speed_scale_ptr,
        s.rva_fleet_flag_scan_fn, s.rva_fleet_inactive_fn, s.rva_mark_dirty_xchg_site,
        s.rva_army_can_spawn_fn, s.rva_pop_mod_extract_fn, s.rva_pop_mod_global_ptr,
        s.rva_ai_par_update_fn, s.rva_arr_clear_zero_fn, s.rva_fleet_order_prog_fn,
        s.rva_mod_recalc_worker_fn, s.rva_pooled_mod_clone_fn,
        s.rva_calc_diplo_acc_fn, s.rva_diplo_res_agr_acc_fn, s.rva_diplo_def_pact_acc_fn, s.rva_diplo_other_acc_fn,
        s.rva_mod_dag_dispatch_fn, s.rva_fleet_mov_calc_fn, s.rva_fleet_apply_mov_fn,
        s.rva_cb_mgr_update_fn, s.rva_stargraph_findpath_fn,
        s.rva_ethic_country_attr_fn, s.rva_ship_upd_stats_fn, s.rva_ship_daily_repair_fn, s.rva_ship_wep_ratios_fn,
        s.rva_calc_hab_full_fn, s.rva_apply_hab_mods_fn, s.rva_pop_cat_upd_mods_fn,
        s.rva_collect_owned_spec_fn, s.rva_collect_planet_spec_fn,
        s.rva_bldg_trig_col_mod_fn, s.rva_zone_trig_col_mod_fn, s.rva_dist_trig_col_mod_fn,
        s.rva_planet_pop_cmp_fn, s.rva_timed_flags_tick_fn, s.rva_econ_add_trig_res_fn,
        s.rva_intel_from_pacts_fn, s.rva_any_species_trig_fn, s.rva_tech_prereq_isful_fn,
        s.rva_diplo_will_accept_fn, s.rva_count_mutual_rivals_fn, s.rva_is_country_type_trig_fn,
        s.rva_get_species_rights_fn, s.rva_exists_trig_eval_fn, s.rva_modnode_add_node_fn,
        s.rva_modnode_ensure_uptodate_fn, s.rva_collect_colonizable_sp_fn, s.rva_rh_u64_assign_fn,
        s.rva_pop_calc_happiness_fn, s.rva_pop_calc_mod16e_fn, s.rva_intel_entry_update_fn,
        s.rva_species_parent_or_self_fn,
        s.rva_is_dangerous_country_fn, s.rva_can_enter_sys_nav_fn, s.rva_is_dangerous_cached_fn,
        s.rva_res_is_visible_fn, s.rva_sensor_bfs2_fn, s.rva_sys_blocks_sensors_fn,
        s.rva_econ_tbl_reset_fn, s.rva_econ_tbl_add_fn, s.rva_econ_unit_net_fn,
        s.rva_upd_surveyed_sys_fn, s.rva_tick_timed_mods_fn, s.rva_tech_get_mod_fn,
        s.rva_border_add_sys_fn, s.rva_fleet_flagship_des_fn,
        s.rva_ai_enact_decs_fn, s.rva_ai_enact_dec_lambda_fn,
        s.rva_sb_comp_potential_fn, s.rva_mega_potential_fn,
        s.rva_resolve_dyn_flag_fn, s.rva_is_planet_class_trig_fn,
        s.rva_rand_gen_bulk_fn, s.rva_ship_combat_par_fn, s.rva_ship_combat_worker_fn,
        s.rva_ship_upd_combat_fn, s.rva_fc_find_worker_fn, s.rva_aura_diff_loop_site,
        s.rva_ship_aura_tick_fn, s.rva_aura_entry_get_fn, s.rva_null_planet_obj_ptr,
        s.rva_pump_midtick_frame_fn, s.rva_async_ai_dispatch_fn,
        s.rva_spy_get_infil_level_fn, s.rva_intel_level_flags_fn,
        s.rva_intel_pact_flags_fn, s.rva_intel_get_level_fn,
        s.rva_fed_intel_a_fn, s.rva_fed_intel_b_fn,
        s.rva_first_contact_lookup_fn, s.rva_any_owned_pop_group_fn,
        s.rva_country_update_policies_fn, s.rva_make_rival_possible_fn,
        s.rva_diplo_action_possible_fn, s.rva_count_mutual_pacts_fn,
        s.rva_diplo_dist_factor_fn, s.rva_mega_can_build_sys_fn,
        s.rva_sb_comp_possible_fn,
        s.rva_is_ai_trig_fn, s.rva_has_tech_trig_fn, s.rva_if_trig_fn,
        s.rva_comp_db_get_tmpl_fn, s.rva_create_mil_design_fn, s.rva_init_ship_design_fn,
        s.rva_pick_best_wep_fn, s.rva_sector_bfs_exact_fn, s.rva_sector_bfs_free_fn,
        s.rva_galaxy_dijkstra_w_fn, s.rva_galaxy_dijkstra_u_fn,
        s.rva_planet_best_hab_fn, s.rva_collect_col_species_fn,
        s.rva_ship_set_design_fn, s.rva_compset_clear_fn,
        s.rva_diplo_fed_acc_fn, s.rva_count_ally_rivals_fn, s.rva_tech_check_potential_fn,
        s.rva_border_sdf_gen_fn, s.rva_border_sdf_row_fn, s.rva_border_field_pixel_fn,
        s.rva_mega_can_afford_fn, s.rva_mega_possible_fn, s.rva_mega_ai_plan_fn,
        s.rva_mega_ship_cands_fn, s.rva_sb_size_allow_bldg_fn, s.rva_sb_size_allow_mod_fn,
        s.rva_sb_can_build_bldg_fn, s.rva_cb_entry_isvalid_fn, s.rva_country_has_claim_fn,
        s.rva_any_rel_country_trig_fn, s.rva_any_country_trig_fn,
        s.rva_mod_clear_parfor_fn, s.rva_apply_spynet_mod_fn,
        s.rva_intel_calc_max_fn, s.rva_intel_calc_chg_fn,
        s.rva_gamerule_eval_fn, s.rva_mega_replicate_fn, s.rva_mega_ai_weight_fn,
        s.rva_army_type_allow_fn, s.rva_border_intel_upd_fn,
        s.rva_orbit_is_valid_wrap_fn, s.rva_ship_size_upkeep_fn,
        s.rva_econ_unit_clear_fn, s.rva_econ_cat_trig_mod_fn,
        s.rva_comp_design_pot_fn, s.rva_strike_craft_upd_fn,
        s.rva_ship_repair_upd_fn, s.rva_task_group_wait_fn,
        s.rva_hyperlane_row_parfor_fn, s.rva_planet_daily_upd_fn,
        s.rva_diplo_act_trig_fn, s.rva_combat_fleets_upd_fn,
        s.rva_map_graphics_upd_fn, s.rva_entity_graphics_upd_fn,
        s.rva_ingame_topbar_upd_fn, s.rva_particle_mgr_upd_fn,
        s.rva_entity_mgr_scene_upd_fn, s.rva_steam_upd_fn,
        s.rva_steam_cloud_upd_fn, s.rva_border_field_gen_fn,
        s.rva_border_cc_build_fn, s.rva_strike_craft_par_chunk_site,
        s.rva_strike_craft_chunk_fn, s.rva_parfor_worker_a7b8a0_fn,
        s.rva_country_ai_par_upd_fn,
        s.rva_has_hyperlane_to_trig_fn, s.rva_hyperlane_allpairs_fn,
        s.rva_gui_update_pos_fn,
        s.rva_collect_valid_sys_fn, s.rva_any_system_trig_fn,
        s.rva_filter_sys_cands_fn, s.rva_find_sys_fleet_act_fn,
        s.rva_remove_all_districts_fn, s.rva_district_db_ptr, s.rva_rad_get_target_fn,
        s.iat_get_dblclick, s.rva_mapicon_pool_insert_fn,
        s.rva_varval_dtor, s.rva_deferred_varval_mod_links_slot, s.rva_clear_deferred_varval_mod_links,
        s.rva_parfor_grain_ship_div3, s.rva_parfor_grain_ship_mode,
        s.rva_parfor_grain_faction_mode, s.rva_parfor_grain_planet_mode
    };
    offs = {
        s.off_task_impl, s.off_task_state, s.off_worker_prio, s.off_lane_scouting,
        s.off_lane_global_hdr, s.off_present_vsync,
        s.econ_mod_id_a, s.econ_mod_id_b, s.off_econ_min_val,
        s.off_econ_flag_a, s.off_econ_flag_b,
        s.moddef_skip_tok_a, s.moddef_skip_tok_b, s.dead_qpc_count,
        s.off_physfs_tls_err, s.econ_twin_mod_id,
        s.parfor_count, s.isqrt_count, s.moddef_or20m_count, s.econ_caller2_count,
        s.econ_twin_ab_count, s.econ_twin_c_count,
        s.quad_mod_id0, s.quad_mod_id1, s.quad_mod_id2, s.quad_mod_id3,
        s.add_econ_invalid_id, s.hab_mod_id,
        s.off_country_hi_delta, s.off_ship_alive_vslot,
        s.off_rad_flag, s.off_rad_data, s.off_rad_count,
        s.mapicon_prune_count
    };
    uint32_t z[10] = {
        s.rva_zlib_deflate_init2, s.rva_zlib_deflate, s.rva_zlib_deflate_end,
        s.rva_zlib_deflate_reset, s.rva_zlib_inflate_init2, s.rva_zlib_inflate_init,
        s.rva_zlib_inflate, s.rva_zlib_inflate_end, s.rva_zlib_inflate_reset,
        s.rva_zlib_crc32_little
    };
    extra.assign(kExtraBytes, 0u);
    size_t eo = 0u;
    std::memcpy(extra.data() + eo, s.dead_qpc_sites,     sizeof(s.dead_qpc_sites));     eo += sizeof(s.dead_qpc_sites);
    std::memcpy(extra.data() + eo, s.parfor_sites,       sizeof(s.parfor_sites));       eo += sizeof(s.parfor_sites);
    std::memcpy(extra.data() + eo, s.isqrt_sites,        sizeof(s.isqrt_sites));        eo += sizeof(s.isqrt_sites);
    std::memcpy(extra.data() + eo, s.moddef_or20m_sites, sizeof(s.moddef_or20m_sites)); eo += sizeof(s.moddef_or20m_sites);
    std::memcpy(extra.data() + eo, s.econ_caller2_sites, sizeof(s.econ_caller2_sites)); eo += sizeof(s.econ_caller2_sites);
    std::memcpy(extra.data() + eo, s.econ_twin_ab_sites, sizeof(s.econ_twin_ab_sites)); eo += sizeof(s.econ_twin_ab_sites);
    std::memcpy(extra.data() + eo, s.econ_twin_c_sites,  sizeof(s.econ_twin_c_sites));  eo += sizeof(s.econ_twin_c_sites);
    std::memcpy(extra.data() + eo, s.mapicon_prune_sites, sizeof(s.mapicon_prune_sites)); eo += sizeof(s.mapicon_prune_sites);
    std::memcpy(extra.data() + eo, z,                    sizeof(z));                    eo += sizeof(z);
    uint8_t* nl = extra.data() + eo;
    nl[0]  = s.near_daily_update;
    nl[1]  = s.near_swapchain_present;
    nl[2]  = s.near_task_wait;
    nl[3]  = s.near_worker_try_pop;
    nl[4]  = s.near_worker_entry;
    nl[5]  = s.near_task_add_workers;
    nl[6]  = s.near_modifier_get_value;
    nl[7]  = s.near_econ_mod_1e5;
    nl[8]  = s.near_moddef_read_member;
    nl[9]  = s.near_robin_hood_192_find;
    nl[10] = s.near_trigger_eval_profiled;
    nl[11] = s.near_and_trigger_eval;
    nl[12] = s.near_or_trigger_eval;
    nl[13] = s.near_nor_trigger_eval;
    nl[14] = s.near_physfs_open_read;
    nl[15] = s.near_physfs_platform_stat;
    nl[16] = s.near_mtth_eval;
    nl[17] = s.near_cmod_keys_push;
    nl[18] = s.near_cmod_add_single;
    nl[19] = s.near_cmod_add_scaled;
    nl[20] = s.near_deferred_ref_remove;
    nl[21] = s.near_deferred_ref_insert;
    nl[22] = s.near_mtth_eval_list;
    nl[23] = s.near_find_mod_id_by_tok;
    nl[24] = s.near_mod_contains_name;
    nl[25] = s.near_static_mod_find_name;
    nl[26] = s.near_static_mod_find_ref_a;
    nl[27] = s.near_static_mod_find_ref_b;
    nl[28] = s.near_hyperlane_astar;
    nl[29] = s.near_tech_can_research;
    nl[30] = s.near_sys_access_update;
    nl[31] = s.near_smooth_rot;
    nl[32] = s.near_dirty_hashset_merge;
    nl[33] = s.near_country_rel_lookup;
    nl[34] = s.near_shipsize_get_mod_val;
    nl[35] = s.near_check_aura_changes;
    nl[36] = s.near_cmod_add_modifier;
    nl[37] = s.near_econ_mod_twin;
    nl[38] = s.near_rebuild_designs;
    nl[39] = s.near_comp_eval_ai_weight;
    nl[40] = s.near_comp_has_prereqs;
    nl[41] = s.near_cansee_sys_fn;
    nl[42] = s.near_get_sys_intel_fn;
    nl[43] = s.near_ship_wep_hangar_fn;
    nl[44] = s.near_cmod_copy_scaled_fn;
    nl[45] = s.near_get_opinion_of_fn;
    nl[46] = s.near_mmh3_oneshot_fn;
    nl[47] = s.near_sin_taylor_fn;
    nl[48] = s.near_fc_update_fn;
    nl[49] = s.near_fc_center_fn;
    nl[50] = s.near_orbit_is_valid_fn;
    nl[51] = s.near_fleet_mov_entry_fn;
    nl[52] = s.near_arr2d_copy_fn;
    nl[53] = s.near_worker_wake;
    nl[54] = s.near_check_mod_val_trig_fn;
    nl[55] = s.near_cmod_children_clear_fn;
    nl[56] = s.near_cmod_children_copy_fn;
    nl[57] = s.near_expand_sensor_bfs_fn;
    nl[58] = s.near_tech_can_res_full_fn;
    nl[59] = s.near_memfile_write_fn;
    nl[60] = s.near_vec2_div_assign_fn;
    nl[61] = s.near_event_scope_isvalid_fn;
    nl[62] = s.near_event_scope_copyctor_fn;
    nl[63] = s.near_has_full_sensor_fn;
    nl[64] = s.near_parfor_mt_pump_fn;
    nl[65] = s.near_add_econ_scaled_fn;
    nl[66] = s.near_strip_cr_fn;
    nl[67] = s.near_lexer_next_token_fn;
    nl[68] = s.near_toktable_lookup_fn;
    nl[69] = s.near_writer_indent_fn;
    nl[70] = s.near_writer_kw_tok_fn;
    nl[71] = s.near_writer_int32_fn;
    nl[72] = s.near_writer_uint32_fn;
    nl[73] = s.near_writer_int64_fn;
    nl[74] = s.near_writer_uint64_fn;
    nl[75] = s.near_writer_fixedq15_fn;
    nl[76] = s.near_writer_bool_fn;
    nl[77] = s.near_tok_from_fixed_fn;
    nl[78] = s.near_writer_fixed1e5_fn;
    nl[79] = s.near_writer_string_fn;
    nl[80] = s.near_tok_get_fixed_fn;
    nl[81] = s.near_tok_get_bool_fn;
    nl[82] = s.near_reader_get_tok_fn;
    nl[83]  = s.near_modnode_inval_dep_fn;
    nl[84]  = s.near_modsys_mark_dirty_fn;
    nl[85]  = s.near_varval_get_int_fn;
    nl[86]  = s.near_varval_get_fixed_fn;
    nl[87]  = s.near_varval_check_3b40_fn;
    nl[88]  = s.near_varval_get_fixed2_fn;
    nl[89]  = s.near_varval_has_scope_fn;
    nl[90]  = s.near_smallarr_saved_dtor_fn;
    nl[91]  = s.near_event_scope_dtor_fn;
    nl[92]  = s.near_event_scope_assign_fn;
    nl[93]  = s.near_event_scope_defctor_fn;
    nl[94]  = s.near_event_scope_seedctor_fn;
    nl[95]  = s.near_galaxy_clear_dist_fn;
    nl[96]  = s.near_galaxy_get_dist1_fn;
    nl[97]  = s.near_galaxy_get_dist2_fn;
    nl[98]  = s.near_galaxy_get_dist3_fn;
    nl[99]  = s.near_galaxy_get_dist4_fn;
    nl[100] = s.near_hyperlane_edge_cost_fn;
    nl[101] = s.near_pop_count_to_scale_fn;
    nl[102] = s.near_workforce_to_scale_fn;
    nl[103] = s.near_calc_combat_wep_mods_fn;
    nl[104] = s.near_get_dmg_red_mods_fn;
    nl[105] = s.near_event_scope_getowner_fn;
    nl[106] = s.near_arr2e_clear_fn;
    nl[107] = s.near_loc_db_find_fn;
    nl[108] = s.near_gui_find_child_fn;
    nl[109] = s.near_writer_key_eq_fn;
    nl[110] = s.near_writer_str_tok_fn;
    nl[111] = s.near_reader_get_int_fn;
    nl[112] = s.near_reader_get_float_fn;
    nl[113] = s.near_reader_get_uint_fn;
    nl[114] = s.near_reader_next_stmt_fn;
    nl[115] = s.near_reader_get_string_fn;
    nl[116] = s.near_writer_open_blk_fn;
    nl[117] = s.near_writer_close_blk_fn;
    nl[118] = s.near_writer_fixed_fn;
    nl[119] = s.near_writer_float_fn;
    nl[120] = s.near_reader_float_arr_fn;
    nl[121] = s.near_reader_int_arr_fn;
    nl[122] = s.near_reader_uint_arr_fn;
    nl[123] = s.near_fixed_from_str_fn;
    nl[124] = s.near_reader_get_fixed_fn;
    nl[125] = s.near_bin_lexer_next_fn;
    nl[126] = s.near_writer_token_fn;
    nl[127] = s.near_is_time_to_render_fn;
    nl[128] = s.near_app_do_render_fn;
    nl[129] = s.near_gui_handle_input_fn;
    nl[130] = s.near_ingame_mapicons_fn;
    nl[131] = s.near_ingame_uigrid_fn;
    nl[132] = s.near_timer_ctor_fn;
    nl[133] = s.near_timer_dtor_fn;
    nl[134] = s.near_btneff_potential_fn;
    nl[135] = s.near_gui_is_parent_vis_fn;
    nl[136] = s.near_aura_scratch_clear_fn;
    nl[137] = s.near_aura_scratch_resize_fn;
    nl[138] = s.near_aura_parfor_fn;
    nl[139] = s.near_collect_aura_sources_fn;
    nl[140] = s.near_get_graph_pos_fn;
    nl[141] = s.near_graph_pos_loop_fn;
    nl[142] = s.near_get_entities_in_scenes_fn;
    nl[143] = s.near_mapicon_update_fn;
    nl[144] = s.near_mapicon_worker_fn;
    nl[145] = s.near_eigen_assert_store_fn;
    nl[146] = s.near_quat_slerp_fn;
    nl[147] = s.near_opmod_eval_trig_fn;
    nl[148] = s.near_cb_potential_fn;
    nl[149] = s.near_cb_isvalid_fn;
    nl[150] = s.near_dec_potential_fn;
    nl[151] = s.near_vis_fleets_fn;
    nl[152] = s.near_vis_fleets_parfor_fn;
    nl[153] = s.near_scope_change_eval_fn;
    nl[154] = s.near_resolve_scope_link_fn;
    nl[155] = s.near_ship_mov_par_fn;
    nl[156] = s.near_ship_mov_worker_fn;
    nl[157] = s.near_upd_sys_intel_fn;
    nl[158] = s.near_has_known_obj_fn;
    nl[159] = s.near_collect_known_rel_ids_fn;
    nl[160] = s.near_ship_upd_regen_fn;
    nl[161] = s.near_get_spy_network_fn;
    nl[162] = s.near_has_valid_starbase_fn;
    nl[163] = s.near_modnode_add_dep_fn;
    nl[164] = s.near_cloak_det_lookup_fn;
    nl[165] = s.near_log_error_fn;
    nl[166] = s.near_dec_is_allowed_fn;
    nl[167] = s.near_ship_autofill_design_fn;
    nl[168] = s.near_tok_get_or_create_fn;
    nl[169] = s.near_focus_daily_upd_fn;
    nl[170] = s.near_focus_finish_card_fn;
    nl[171] = s.near_focus_refresh_cards_fn;
    nl[172] = s.near_ai_strat_war_fn;
    nl[173] = s.near_count_pop_group_fn;
    nl[174] = s.near_collect_pop_groups_fn;
    nl[175] = s.near_fastfwd_render_fn;
    nl[176] = s.near_num_researchable_techs_fn;
    nl[177] = s.near_any_galaxy_planet_fn;
    nl[178] = s.near_has_modifier_trig_fn;
    nl[179] = s.near_resolve_scobj_fn;
    nl[180] = s.near_rules_has_borders_fn;
    nl[181] = s.near_rules_uncapped_hab_fn;
    nl[182] = s.near_rules_follow_ideo_fn;
    nl[183] = s.near_upd_sys_vis_fn;
    nl[184] = s.near_fleet_combat_check_fn;
    nl[185] = s.near_tech_has_prereqs_fn;
    nl[186] = s.near_has_valid_civic_trig_fn;
    nl[187] = s.near_has_trait_a_trig_fn;
    nl[188] = s.near_has_trait_b_trig_fn;
    nl[189] = s.near_reconstruct_subpaths_fn;
    nl[190] = s.near_has_hostile_fleet_fn;
    nl[191] = s.near_needs_hull_regen_fn;
    nl[192] = s.near_add_mod_scaled2_fn;
    nl[193] = s.near_calc_speed_fn;
    nl[194] = s.near_fleet_flag_scan_fn;
    nl[195] = s.near_fleet_inactive_fn;
    nl[196] = s.near_army_can_spawn_fn;
    nl[197] = s.near_pop_mod_extract_fn;
    nl[198] = s.near_opmod_eval_val_fn;
    nl[199] = s.near_fc_update_m8_fn;
    nl[200] = s.near_ai_par_update_fn;
    nl[201] = s.near_arr_clear_zero_fn;
    nl[202] = s.near_fleet_order_prog_fn;
    nl[203] = s.near_mod_recalc_worker_fn;
    nl[204] = s.near_pooled_mod_clone_fn;
    nl[205] = s.near_calc_diplo_acc_fn;
    nl[206] = s.near_diplo_res_agr_acc_fn;
    nl[207] = s.near_diplo_def_pact_acc_fn;
    nl[208] = s.near_diplo_other_acc_fn;
    nl[209] = s.near_mod_dag_dispatch_fn;
    nl[210] = s.near_fleet_mov_calc_fn;
    nl[211] = s.near_fleet_apply_mov_fn;
    nl[212] = s.near_cb_mgr_update_fn;
    nl[213] = s.near_stargraph_findpath_fn;
    nl[214] = s.near_ethic_country_attr_fn;
    nl[215] = s.near_ship_upd_stats_fn;
    nl[216] = s.near_ship_daily_repair_fn;
    nl[217] = s.near_ship_wep_ratios_fn;
    nl[218] = s.near_calc_hab_full_fn;
    nl[219] = s.near_apply_hab_mods_fn;
    nl[220] = s.near_pop_cat_upd_mods_fn;
    nl[221] = s.near_collect_owned_spec_fn;
    nl[222] = s.near_collect_planet_spec_fn;
    nl[223] = s.near_bldg_trig_col_mod_fn;
    nl[224] = s.near_zone_trig_col_mod_fn;
    nl[225] = s.near_dist_trig_col_mod_fn;
    nl[226] = s.near_planet_pop_cmp_fn;
    nl[227] = s.near_timed_flags_tick_fn;
    nl[228] = s.near_econ_add_trig_res_fn;
    nl[229] = s.near_intel_from_pacts_fn;
    nl[230] = s.near_any_species_trig_fn;
    nl[231] = s.near_tech_prereq_isful_fn;
    nl[232] = s.near_diplo_will_accept_fn;
    nl[233] = s.near_count_mutual_rivals_fn;
    nl[234] = s.near_is_country_type_trig_fn;
    nl[235] = s.near_get_species_rights_fn;
    nl[236] = s.near_exists_trig_eval_fn;
    nl[237] = s.near_modnode_add_node_fn;
    nl[238] = s.near_modnode_ensure_uptodate_fn;
    nl[239] = s.near_collect_colonizable_sp_fn;
    nl[240] = s.near_rh_u64_assign_fn;
    nl[241] = s.near_pop_calc_happiness_fn;
    nl[242] = s.near_pop_calc_mod16e_fn;
    nl[243] = s.near_intel_entry_update_fn;
    nl[244] = s.near_species_parent_or_self_fn;
    nl[245] = s.near_is_dangerous_country_fn;
    nl[246] = s.near_can_enter_sys_nav_fn;
    nl[247] = s.near_is_dangerous_cached_fn;
    nl[248] = s.near_res_is_visible_fn;
    nl[249] = s.near_sensor_bfs2_fn;
    nl[250] = s.near_sys_blocks_sensors_fn;
    nl[251] = s.near_econ_tbl_reset_fn;
    nl[252] = s.near_econ_tbl_add_fn;
    nl[253] = s.near_econ_unit_net_fn;
    nl[254] = s.near_upd_surveyed_sys_fn;
    nl[255] = s.near_tick_timed_mods_fn;
    nl[256] = s.near_tech_get_mod_fn;
    nl[257] = s.near_border_add_sys_fn;
    nl[258] = s.near_fleet_flagship_des_fn;
    nl[259] = s.near_ai_enact_decs_fn;
    nl[260] = s.near_ai_enact_dec_lambda_fn;
    nl[261] = s.near_sb_comp_potential_fn;
    nl[262] = s.near_mega_potential_fn;
    nl[263] = s.near_resolve_dyn_flag_fn;
    nl[264] = s.near_is_planet_class_trig_fn;
    nl[265] = s.near_rand_gen_bulk_fn;
    nl[266] = s.near_ship_combat_par_fn;
    nl[267] = s.near_ship_combat_worker_fn;
    nl[268] = s.near_ship_upd_combat_fn;
    nl[269] = s.near_fc_find_worker_fn;
    nl[270] = s.near_ship_aura_tick_fn;
    nl[271] = s.near_aura_entry_get_fn;
    nl[272] = s.near_tech_has_tier_fn;
    nl[273] = s.near_pump_midtick_frame_fn;
    nl[274] = s.near_async_ai_dispatch_fn;
    nl[275] = s.near_spy_get_infil_level_fn;
    nl[276] = s.near_intel_level_flags_fn;
    nl[277] = s.near_intel_pact_flags_fn;
    nl[278] = s.near_intel_get_level_fn;
    nl[279] = s.near_fed_intel_a_fn;
    nl[280] = s.near_fed_intel_b_fn;
    nl[281] = s.near_first_contact_lookup_fn;
    nl[282] = s.near_any_owned_pop_group_fn;
    nl[283] = s.near_country_update_policies_fn;
    nl[284] = s.near_make_rival_possible_fn;
    nl[285] = s.near_diplo_action_possible_fn;
    nl[286] = s.near_count_mutual_pacts_fn;
    nl[287] = s.near_diplo_dist_factor_fn;
    nl[288] = s.near_mega_can_build_sys_fn;
    nl[289] = s.near_sb_comp_possible_fn;
    nl[290] = s.near_is_ai_trig_fn;
    nl[291] = s.near_has_tech_trig_fn;
    nl[292] = s.near_if_trig_fn;
    nl[293] = s.near_comp_db_get_tmpl_fn;
    nl[294] = s.near_create_mil_design_fn;
    nl[295] = s.near_init_ship_design_fn;
    nl[296] = s.near_pick_best_wep_fn;
    nl[297] = s.near_sector_bfs_exact_fn;
    nl[298] = s.near_sector_bfs_free_fn;
    nl[299] = s.near_galaxy_dijkstra_w_fn;
    nl[300] = s.near_galaxy_dijkstra_u_fn;
    nl[301] = s.near_planet_best_hab_fn;
    nl[302] = s.near_collect_col_species_fn;
    nl[303] = s.near_ship_set_design_fn;
    nl[304] = s.near_compset_clear_fn;
    nl[305] = s.near_diplo_fed_acc_fn;
    nl[306] = s.near_count_ally_rivals_fn;
    nl[307] = s.near_tech_check_potential_fn;
    nl[308] = s.near_border_sdf_gen_fn;
    nl[309] = s.near_border_sdf_row_fn;
    nl[310] = s.near_border_field_pixel_fn;
    nl[311] = s.near_mega_can_afford_fn;
    nl[312] = s.near_mega_possible_fn;
    nl[313] = s.near_mega_ai_plan_fn;
    nl[314] = s.near_mega_ship_cands_fn;
    nl[315] = s.near_sb_size_allow_bldg_fn;
    nl[316] = s.near_sb_size_allow_mod_fn;
    nl[317] = s.near_sb_can_build_bldg_fn;
    nl[318] = s.near_cb_entry_isvalid_fn;
    nl[319] = s.near_country_has_claim_fn;
    nl[320] = s.near_any_rel_country_trig_fn;
    nl[321] = s.near_any_country_trig_fn;
    nl[322] = s.near_mod_clear_parfor_fn;
    nl[323] = s.near_apply_spynet_mod_fn;
    nl[324] = s.near_intel_calc_max_fn;
    nl[325] = s.near_intel_calc_chg_fn;
    nl[326] = s.near_gamerule_eval_fn;
    nl[327] = s.near_mega_replicate_fn;
    nl[328] = s.near_mega_ai_weight_fn;
    nl[329] = s.near_army_type_allow_fn;
    nl[330] = s.near_border_intel_upd_fn;
    nl[331] = s.near_orbit_is_valid_wrap_fn;
    nl[332] = s.near_ship_size_upkeep_fn;
    nl[333] = s.near_econ_unit_clear_fn;
    nl[334] = s.near_econ_cat_trig_mod_fn;
    nl[335] = s.near_comp_design_pot_fn;
    nl[336] = s.near_strike_craft_upd_fn;
    nl[337] = s.near_strike_craft_mgr_upd;
    nl[338] = s.near_ship_repair_upd_fn;
    nl[339] = s.near_task_group_wait_fn;
    nl[340] = s.near_hyperlane_row_parfor_fn;
    nl[341] = s.near_planet_daily_upd_fn;
    nl[342] = s.near_diplo_act_trig_fn;
    nl[343] = s.near_combat_fleets_upd_fn;
    nl[344] = s.near_map_graphics_upd_fn;
    nl[345] = s.near_entity_graphics_upd_fn;
    nl[346] = s.near_ingame_topbar_upd_fn;
    nl[347] = s.near_particle_mgr_upd_fn;
    nl[348] = s.near_entity_mgr_scene_upd_fn;
    nl[349] = s.near_steam_upd_fn;
    nl[350] = s.near_steam_cloud_upd_fn;
    nl[351] = s.near_border_field_gen_fn;
    nl[352] = s.near_border_cc_build_fn;
    nl[353] = s.near_strike_craft_chunk_fn;
    nl[354] = s.near_parfor_worker_a7b8a0_fn;
    nl[355] = s.near_country_ai_par_upd_fn;
    nl[356] = s.near_has_hyperlane_to_trig_fn;
    nl[357] = s.near_hyperlane_allpairs_fn;
    nl[358] = s.near_gui_update_pos_fn;
    nl[359] = s.near_collect_valid_sys_fn;
    nl[360] = s.near_any_system_trig_fn;
    nl[361] = s.near_filter_sys_cands_fn;
    nl[362] = s.near_find_sys_fleet_act_fn;
    nl[363] = s.near_remove_all_districts_fn;
    nl[364] = s.near_varval_dtor;
    nl[365] = s.near_clear_deferred_varval_mod_links;
}

bool UnpackFromCache(const std::vector<uint32_t>& rvas,
                     const std::vector<uint32_t>& offs,
                     const uint8_t* extra,
                     size_t extra_len,
                     ResolvedSigs& s) {
    if (rvas.size() != kRvaCount || offs.size() != kOffCount || extra_len != kExtraBytes) {
        return false;
    }
    s.iat_heap_alloc             = rvas[0];
    s.iat_heap_free              = rvas[1];
    s.iat_heap_realloc           = rvas[2];
    s.iat_heap_size              = rvas[3];
    s.iat_switch_to_thread       = rvas[4];
    s.iat_qpc                    = rvas[5];
    s.iat_qpf                    = rvas[6];
    s.iat_d3d_compile            = rvas[7];
    s.rva_physfs_freeze_config   = rvas[8];
    s.rva_physfs_set_buffer      = rvas[9];
    s.rva_physfs_file_length     = rvas[10];
    s.rva_daily_update           = rvas[11];
    s.rva_swapchain_present      = rvas[12];
    s.rva_script_profiler_flag   = rvas[13];
    s.rva_task_wait              = rvas[14];
    s.rva_worker_try_pop         = rvas[15];
    s.rva_worker_loop            = rvas[16];
    s.rva_worker_entry           = rvas[17];
    s.rva_task_add_worker        = rvas[18];
    s.rva_task_add_workers       = rvas[19];
    s.rva_localq_try_pop         = rvas[20];
    s.rva_globalq_try_pop        = rvas[21];
    s.rva_worker_wake            = rvas[22];
    s.rva_modifier_get_value     = rvas[23];
    s.rva_econ_mod_1e5           = rvas[24];
    s.rva_moddef_read_member     = rvas[25];
    s.rva_mod_def_db_ptr         = rvas[26];
    s.rva_mod_def_db_cnt         = rvas[27];
    s.rva_robin_hood_192_find    = rvas[28];
    s.rva_trigger_eval_profiled  = rvas[29];
    s.rva_trigger_check_scope    = rvas[30];
    s.rva_and_trigger_eval       = rvas[31];
    s.rva_or_trigger_eval        = rvas[32];
    s.rva_nor_trigger_eval       = rvas[33];
    s.rva_physfs_open_read       = rvas[34];
    s.rva_physfs_platform_stat   = rvas[35];
    s.rva_econ_mod_twin          = rvas[36];
    s.rva_econ_twin_scan_site    = rvas[37];
    s.rva_econ_twin_found_tgt    = rvas[38];
    s.rva_econ_twin_miss_tgt     = rvas[39];
    s.rva_register_mod_def       = rvas[40];
    s.rva_reg_mod_scan_site      = rvas[41];
    s.rva_reg_mod_found_tgt      = rvas[42];
    s.rva_reg_mod_miss_tgt       = rvas[43];
    s.rva_atomic_xadd_site_a     = rvas[44];
    s.rva_atomic_xadd_site_b     = rvas[45];
    s.rva_atomic_xchg_site       = rvas[46];
    s.rva_clog_write             = rvas[47];
    s.rva_clog_nl_loop_site      = rvas[48];
    s.rva_clog_nl_done_tgt       = rvas[49];
    s.rva_cstring_append         = rvas[50];
    s.rva_asset_cache_lookup     = rvas[51];
    s.rva_asset_rwlock_var       = rvas[52];
    s.rva_asset_rd_spin_site     = rvas[53];
    s.rva_asset_wr_spin_site     = rvas[54];
    s.rva_mtth_eval              = rvas[55];
    s.rva_mtth_eval_sv           = rvas[56];
    s.rva_mtth_apply_op          = rvas[57];
    s.rva_cmod_keys_push         = rvas[58];
    s.rva_cmod_add_single        = rvas[59];
    s.rva_cmod_add_scaled        = rvas[60];
    s.rva_has_flag_base_eval     = rvas[61];
    s.rva_has_flag_scan_site     = rvas[62];
    s.rva_has_flag_done_tgt      = rvas[63];
    s.rva_moddef_scan_site       = rvas[64];
    s.rva_moddef_found_tgt       = rvas[65];
    s.rva_moddef_miss_tgt        = rvas[66];
    s.rva_reader_var_lookup      = rvas[67];
    s.rva_reader_var_scan_site   = rvas[68];
    s.rva_reader_var_found_tgt   = rvas[69];
    s.rva_reader_var_miss_tgt    = rvas[70];
    s.rva_deferred_ref_remove     = rvas[71];
    s.rva_deferred_ref_insert     = rvas[72];
    s.rva_mtth_eval_list          = rvas[73];
    s.rva_find_mod_id_by_tok      = rvas[74];
    s.rva_mod_contains_name       = rvas[75];
    s.rva_static_mod_db_ptr       = rvas[76];
    s.rva_static_mod_invalid_ptr  = rvas[77];
    s.rva_static_mod_find_by_name = rvas[78];
    s.rva_static_mod_find_ref_a   = rvas[79];
    s.rva_static_mod_find_ref_b   = rvas[80];
    s.rva_ptr_array_remove        = rvas[81];
    s.rva_ptr_array_remove_site   = rvas[82];
    s.rva_ptr_array_remove_done   = rvas[83];
    s.rva_loading_pump_events     = rvas[84];
    s.rva_sdl_poll_event          = rvas[85];
    s.rva_hyperlane_astar         = rvas[86];
    s.rva_galactic_obj_db         = rvas[87];
    s.rva_invalid_galactic_obj    = rvas[88];
    s.rva_loc_add_scan_site       = rvas[89];
    s.rva_loc_add_hit_tgt         = rvas[90];
    s.rva_loc_add_miss_tgt        = rvas[91];
    s.rva_loc_dup_scan_site       = rvas[92];
    s.rva_loc_dup_done_tgt        = rvas[93];
    s.rva_loc_string_pool         = rvas[94];
    s.rva_scripted_trigger_eval   = rvas[95];
    s.rva_ship_upd_copy_site       = rvas[96];
    s.rva_ship_upd_call_tgt        = rvas[97];
    s.rva_fleet_mis_skip_site      = rvas[98];
    s.rva_fleet_mis_copy_site      = rvas[99];
    s.rva_fleet_mis_call_tgt       = rvas[100];
    s.rva_fleet_mis_next_tgt       = rvas[101];
    s.rva_strike_craft_mgr_upd     = rvas[102];
    s.rva_tech_can_research        = rvas[103];
    s.rva_sys_access_update        = rvas[104];
    s.rva_sys_access_loop_site     = rvas[105];
    s.rva_sys_access_loop_done     = rvas[106];
    s.rva_sys_access_check_fn      = rvas[107];
    s.rva_can_see_fleet_cloak_site = rvas[108];
    s.rva_can_see_fleet_ret1_tgt   = rvas[109];
    s.rva_fleet_combat_pair_site   = rvas[110];
    s.rva_fleet_combat_hit_tgt     = rvas[111];
    s.rva_fleet_combat_miss_tgt    = rvas[112];
    s.rva_ship_pool_ptr            = rvas[113];
    s.rva_null_ship_ptr            = rvas[114];
    s.rva_vec2_len_sq_fn           = rvas[115];
    s.rva_smooth_rot_fn            = rvas[116];
    s.rva_two_pi_fp                = rvas[117];
    s.rva_smooth_rot_thresh        = rvas[118];
    s.rva_dirty_hashset_merge      = rvas[119];
    s.rva_dirty_hashset_insert     = rvas[120];
    s.rva_ship_is_alive            = rvas[121];
    s.rva_carray_swap_internal     = rvas[122];
    s.rva_country_rel_lookup       = rvas[123];
    s.rva_country_rel_null         = rvas[124];
    s.rva_shipsize_get_mod_val     = rvas[125];
    s.rva_shipsize_alias_fn        = rvas[126];
    s.rva_cloak_shared_site        = rvas[127];
    s.rva_cloak_shared_done        = rvas[128];
    s.rva_cloak_map_upsert         = rvas[129];
    s.rva_check_aura_changes       = rvas[130];
    s.rva_dirty_ships_vec          = rvas[131];
    s.rva_dirty_ships_push         = rvas[132];
    s.rva_cmod_add_modifier        = rvas[133];
    s.rva_copy_scaled_rot_a        = rvas[134];
    s.rva_copy_scaled_rot_b        = rvas[135];
    s.rva_strike_craft_launch      = rvas[136];
    s.rva_combat_regen_def         = rvas[137];
    s.rva_rebuild_designs          = rvas[138];
    s.rva_pick_wep_site            = rvas[139];
    s.rva_pick_wep_skip_tgt        = rvas[140];
    s.rva_comp_eval_ai_weight      = rvas[141];
    s.rva_comp_can_equip           = rvas[142];
    s.rva_comp_has_prereqs         = rvas[143];
    s.rva_upd_ship_designs         = rvas[144];
    s.rva_vis_fleets_storm_site    = rvas[145];
    s.rva_vis_fleets_storm_done    = rvas[146];
    s.rva_gamestate_ptr            = rvas[147];
    s.rva_gamerules_ptr            = rvas[148];
    s.rva_can_force_see_fn         = rvas[149];
    s.rva_force_vis_insert_fn      = rvas[150];
    s.rva_cansee_forcevis_site     = rvas[151];
    s.rva_cansee_forcevis_skip     = rvas[152];
    s.rva_cansee_sys_fn            = rvas[153];
    s.rva_get_sys_intel_fn         = rvas[154];
    s.rva_observer_flag            = rvas[155];
    s.rva_site_pool_ptr            = rvas[156];
    s.rva_null_site_ptr            = rvas[157];
    s.rva_sysacc_dbl_intel_jb      = rvas[158];
    s.rva_econ_trig_scan_site      = rvas[159];
    s.rva_econ_trig_hit_tgt        = rvas[160];
    s.rva_econ_trig_miss_tgt       = rvas[161];
    s.rva_ship_wep_hangar_fn       = rvas[162];
    s.rva_fleet_pool_ptr           = rvas[163];
    s.rva_null_fleet_ptr           = rvas[164];
    s.rva_aura_arr30_scan_site     = rvas[165];
    s.rva_aura_arr30_dup_tgt       = rvas[166];
    s.rva_aura_arr30_new_tgt       = rvas[167];
    s.rva_cmod_copy_scaled_fn      = rvas[168];
    s.rva_cmod_res_keys_fn         = rvas[169];
    s.rva_cmod_res_vals_fn         = rvas[170];
    s.rva_get_opinion_of_fn        = rvas[171];
    s.rva_cb_loop_entry_site       = rvas[172];
    s.rva_cb_loop_exit_tgt         = rvas[173];
    s.rva_cb_dedup_site            = rvas[174];
    s.rva_cb_dedup_dup_tgt         = rvas[175];
    s.rva_cb_dedup_new_tgt         = rvas[176];
    s.rva_mmh3_oneshot_fn          = rvas[177];
    s.rva_dirty_hash_site_a        = rvas[178];
    s.rva_dirty_hash_done_a        = rvas[179];
    s.rva_dirty_hash_site_b        = rvas[180];
    s.rva_dirty_hash_done_b        = rvas[181];
    s.rva_sin_taylor_fn            = rvas[182];
    s.rva_fc_update_fn             = rvas[183];
    s.rva_fc_center_fn             = rvas[184];
    s.rva_vec2_div_fn              = rvas[185];
    s.rva_commit_ship_site         = rvas[186];
    s.rva_commit_ship_skip         = rvas[187];
    s.rva_commit_ship_copy         = rvas[188];
    s.rva_ship_mov_early_site      = rvas[189];
    s.rva_ship_mov_ret_tgt         = rvas[190];
    s.rva_apply_mov_site           = rvas[191];
    s.rva_apply_mov_skip           = rvas[192];
    s.rva_dec_prereq_site          = rvas[193];
    s.rva_dec_prereq_pass          = rvas[194];
    s.rva_dec_prereq_fail          = rvas[195];
    s.rva_orbit_is_valid_fn        = rvas[196];
    s.rva_fleet_mov_entry_fn       = rvas[197];
    s.rva_arr2d_copy_fn            = rvas[198];
    s.rva_e8ed70_cloak_site        = rvas[199];
    s.rva_e8ed70_cloak_skip        = rvas[200];
    s.rva_vis_sys_scan_site        = rvas[201];
    s.rva_vis_sys_scan_hit         = rvas[202];
    s.rva_vis_sys_scan_miss        = rvas[203];
    s.rva_fc_cache_skip_site       = rvas[204];
    s.rva_fc_cache_dtor_tgt        = rvas[205];
    s.rva_fc_cache_next_tgt        = rvas[206];
    s.rva_fc_cache_preres_site     = rvas[207];
    s.rva_ship_upd_miss_site       = rvas[208];
    s.rva_sobj_aa_movector         = rvas[209];
    s.rva_worker_loop_wake_site    = rvas[210];
    s.rva_check_mod_val_trig_fn    = rvas[211];
    s.rva_get_mod_holder_fn        = rvas[212];
    s.rva_scope_switch_err_site    = rvas[213];
    s.rva_scope_switch_err_skip    = rvas[214];
    s.rva_cmod_children_clear_fn   = rvas[215];
    s.rva_cmod_children_copy_fn    = rvas[216];
    s.rva_cmod_children_reserve_fn = rvas[217];
    s.rva_cmod_null_source_ptr     = rvas[218];
    s.rva_pooled_mod_vtable        = rvas[219];
    s.rva_expand_sensor_bfs_fn     = rvas[220];
    s.rva_sensor_out_insert_fn     = rvas[221];
    s.rva_bypass_pool_ptr          = rvas[222];
    s.rva_null_bypass_ptr          = rvas[223];
    s.rva_bfs_bypass_fn1           = rvas[224];
    s.rva_bfs_bypass_fn2           = rvas[225];
    s.rva_bfs_bypass_fn3           = rvas[226];
    s.rva_bfs_bypass_fn4           = rvas[227];
    s.rva_bfs_bypass_fn5           = rvas[228];
    s.rva_bfs_bypass_fn6           = rvas[229];
    s.rva_bfs_bypass_fn7           = rvas[230];
    s.rva_bfs_bypass_fn8           = rvas[231];
    s.rva_tech_can_res_full_fn     = rvas[232];
    s.rva_tech_check_pot_fn        = rvas[233];
    s.rva_tech_in_queue_fn         = rvas[234];
    s.rva_tech_already_res_fn      = rvas[235];
    s.rva_tech_has_prereqs_fn      = rvas[236];
    s.rva_tech_has_tier_fn         = rvas[237];
    s.rva_econ_trig_sib_site       = rvas[238];
    s.rva_econ_trig_sib_hit        = rvas[239];
    s.rva_econ_trig_sib_miss       = rvas[240];
    s.rva_econ_red_cmpxchg_site    = rvas[241];
    s.rva_econ_red_xadd_0          = rvas[242];
    s.rva_econ_red_xadd_1          = rvas[243];
    s.rva_econ_red_xadd_2          = rvas[244];
    s.rva_econ_red_xadd_3          = rvas[245];
    s.rva_econ_red_xadd_4          = rvas[246];
    s.rva_memfile_write_fn         = rvas[247];
    s.rva_memfile_getsize_fn       = rvas[248];
    s.rva_bytearr_reserve_fn       = rvas[249];
    s.rva_vec2_div_assign_fn       = rvas[250];
    s.rva_quad_mod_diff_site       = rvas[251];
    s.rva_quad_mod_diff_done       = rvas[252];
    s.rva_quad_mod_min_ptr         = rvas[253];
    s.rva_quad_mod_max_ptr         = rvas[254];
    s.rva_event_scope_isvalid_fn   = rvas[255];
    s.rva_event_scope_copyctor_fn  = rvas[256];
    s.rva_event_scope_vtbl_a       = rvas[257];
    s.rva_event_scope_vtbl_b       = rvas[258];
    s.rva_apply_mov_reset_site     = rvas[259];
    s.rva_upd_mov_reset_site       = rvas[260];
    s.rva_has_full_sensor_fn       = rvas[261];
    s.rva_parfor_mt_pump_fn        = rvas[262];
    s.rva_add_econ_scaled_fn       = rvas[263];
    s.rva_add_econ_tooltip_fn      = rvas[264];
    s.rva_sum_planet_pop_site      = rvas[265];
    s.rva_sum_planet_pop_done      = rvas[266];
    s.rva_strip_cr_fn              = rvas[267];
    s.rva_cstring_assign_fn        = rvas[268];
    s.rva_lexer_next_token_fn      = rvas[269];
    s.rva_memfile_getchar_fn       = rvas[270];
    s.rva_token_setchar_fn         = rvas[271];
    s.rva_get_token_table_fn       = rvas[272];
    s.rva_toktable_lookup_fn       = rvas[273];
    s.rva_writer_indent_fn         = rvas[274];
    s.rva_writer_kw_tok_fn         = rvas[275];
    s.rva_writer_int32_fn          = rvas[276];
    s.rva_writer_uint32_fn         = rvas[277];
    s.rva_writer_int64_fn          = rvas[278];
    s.rva_writer_uint64_fn         = rvas[279];
    s.rva_writer_fixedq15_fn       = rvas[280];
    s.rva_writer_bool_fn           = rvas[281];
    s.rva_tok_from_fixed_fn        = rvas[282];
    s.rva_writer_fixed1e5_fn       = rvas[283];
    s.rva_writer_string_fn         = rvas[284];
    s.rva_writer_key_eq_fn         = rvas[285];
    s.rva_ctoken_arr_vtbl          = rvas[286];
    s.rva_tok_get_fixed_fn         = rvas[287];
    s.rva_tok_get_bool_fn          = rvas[288];
    s.rva_reader_get_tok_fn        = rvas[289];
    s.rva_ctoken_copyctor_fn       = rvas[290];
    s.rva_modnode_inval_dep_fn     = rvas[291];
    s.rva_modmgr_ptr               = rvas[292];
    s.rva_modnode_mark_rec_fn      = rvas[293];
    s.rva_modsys_mark_dirty_fn     = rvas[294];
    s.rva_modsys_get_tls_fn        = rvas[295];
    s.rva_modsys_dirty_ins_fn      = rvas[296];
    s.rva_varval_get_int_fn        = rvas[297];
    s.rva_varval_get_int_eval_fn   = rvas[298];
    s.rva_varval_get_fixed_fn      = rvas[299];
    s.rva_varval_check_3b40_fn     = rvas[300];
    s.rva_varval_3b40_eval_fn      = rvas[301];
    s.rva_varval_get_fixed2_fn     = rvas[302];
    s.rva_varval_has_scope_fn      = rvas[303];
    s.rva_smallarr_saved_dtor_fn   = rvas[304];
    s.rva_smallarr_saved_clear_fn  = rvas[305];
    s.rva_smallarr_saved_vtbl2     = rvas[306];
    s.rva_crt_free_fn              = rvas[307];
    s.rva_event_scope_dtor_fn      = rvas[308];
    s.rva_event_scope_free_ext_fn  = rvas[309];
    s.rva_event_scope_assign_fn    = rvas[310];
    s.rva_event_scope_defctor_fn   = rvas[311];
    s.rva_event_scope_seedctor_fn  = rvas[312];
    s.rva_galaxy_clear_dist_fn     = rvas[313];
    s.rva_galaxy_get_dist1_fn      = rvas[314];
    s.rva_galaxy_get_dist2_fn      = rvas[315];
    s.rva_galaxy_get_dist3_fn      = rvas[316];
    s.rva_galaxy_get_dist4_fn      = rvas[317];
    s.rva_hyperlane_edge_cost_fn   = rvas[318];
    s.rva_hl_cost_add_ptr          = rvas[319];
    s.rva_hl_cost_div_ptr          = rvas[320];
    s.rva_pop_count_to_scale_fn    = rvas[321];
    s.rva_workforce_to_scale_fn    = rvas[322];
    s.rva_pop_amount_scale_ptr     = rvas[323];
    s.rva_calc_combat_wep_mods_fn  = rvas[324];
    s.rva_wep_type_mod_tbl         = rvas[325];
    s.rva_get_dmg_red_mods_fn      = rvas[326];
    s.rva_dmg_red_mod_tbl          = rvas[327];
    s.rva_calc_hab_scan_site       = rvas[328];
    s.rva_calc_hab_scan_done       = rvas[329];
    s.rva_hab_base_ptr             = rvas[330];
    s.rva_event_scope_getowner_fn  = rvas[331];
    s.rva_arr2e_clear_fn           = rvas[332];
    s.rva_loc_db_find_fn           = rvas[333];
    s.rva_loc_str_arena_ptr        = rvas[334];
    s.rva_gui_find_child_fn        = rvas[335];
    s.rva_toktable_rebuild_fn      = rvas[336];
    s.rva_writer_str_tok_fn        = rvas[337];
    s.rva_reader_get_int_fn        = rvas[338];
    s.rva_reader_get_float_fn      = rvas[339];
    s.rva_reader_get_uint_fn       = rvas[340];
    s.rva_reader_report_malformed_fn = rvas[341];
    s.rva_reader_next_stmt_fn      = rvas[342];
    s.rva_ctoken_assign_fn         = rvas[343];
    s.rva_ctoken_move_assign_fn    = rvas[344];
    s.rva_reader_read_var_fn       = rvas[345];
    s.rva_toktable_getstr_fn       = rvas[346];
    s.rva_persistent_read_err_site = rvas[347];
    s.rva_persistent_read_loop_tgt = rvas[348];
    s.rva_reader_get_string_fn     = rvas[349];
    s.rva_writer_open_blk_fn       = rvas[350];
    s.rva_writer_close_blk_fn      = rvas[351];
    s.rva_writer_fixed_fn          = rvas[352];
    s.rva_writer_float_fn          = rvas[353];
    s.rva_reader_float_arr_fn      = rvas[354];
    s.rva_reader_int_arr_fn        = rvas[355];
    s.rva_reader_uint_arr_fn       = rvas[356];
    s.rva_fixed_from_str_fn        = rvas[357];
    s.rva_reader_get_fixed_fn      = rvas[358];
    s.rva_bin_lexer_next_fn        = rvas[359];
    s.rva_tok_reserve_fn           = rvas[360];
    s.rva_tok_lookup_cstr_fn       = rvas[361];
    s.rva_writer_token_fn          = rvas[362];
    s.rva_is_time_to_render_fn     = rvas[363];
    s.rva_app_do_render_fn         = rvas[364];
    s.rva_gui_handle_input_fn      = rvas[365];
    s.rva_ingame_mapicons_fn       = rvas[366];
    s.rva_ingame_uigrid_fn         = rvas[367];
    s.rva_gui_update_loop_site     = rvas[368];
    s.rva_gui_update_loop_done     = rvas[369];
    s.rva_gui_deferred_del_arr     = rvas[370];
    s.rva_gui_deferred_del_cnt     = rvas[371];
    s.rva_timer_ctor_fn            = rvas[372];
    s.rva_timer_dtor_fn            = rvas[373];
    s.rva_timer_list_head          = rvas[374];
    s.rva_timer_list_tail          = rvas[375];
    s.rva_timer_list_cnt           = rvas[376];
    s.rva_timer_list_iter          = rvas[377];
    s.rva_timer_vtbl_a             = rvas[378];
    s.rva_timer_vtbl_b             = rvas[379];
    s.rva_crt_delete_sized_fn      = rvas[380];
    s.rva_effbtn_loop_site         = rvas[381];
    s.rva_effbtn_loop_done         = rvas[382];
    s.rva_effbtn_arr_ptr           = rvas[383];
    s.rva_effbtn_arr_cnt           = rvas[384];
    s.rva_effbtn_update_fn         = rvas[385];
    s.rva_btneff_potential_fn      = rvas[386];
    s.rva_guipos_parfor_jne_site   = rvas[387];
    s.rva_gui_is_visible_fn        = rvas[388];
    s.rva_gui_should_render_fn     = rvas[389];
    s.rva_icf_ret_true_fn          = rvas[390];
    s.rva_gui_is_parent_vis_fn     = rvas[391];
    s.rva_gui_render_node_loop_site = rvas[392];
    s.rva_gui_render_node_draw_tgt  = rvas[393];
    s.rva_gui_render_node_skip_tgt  = rvas[394];
    s.rva_aura_scratch_global      = rvas[395];
    s.rva_aura_scratch_clear_fn    = rvas[396];
    s.rva_aura_scratch_resize_fn   = rvas[397];
    s.rva_aura_parfor_fn           = rvas[398];
    s.rva_collect_aura_sources_fn  = rvas[399];
    s.rva_ship_get_owner_fn        = rvas[400];
    s.rva_country_is_hostile_fn    = rvas[401];
    s.rva_country_is_friendly_fn   = rvas[402];
    s.rva_crt_new_fn               = rvas[403];
    s.rva_get_graph_pos_fn         = rvas[404];
    s.rva_graph_pos_loop_fn        = rvas[405];
    s.rva_ingame_idler_ptr         = rvas[406];
    s.rva_vec3_copy_fn             = rvas[407];
    s.rva_graph_scale_a_ptr        = rvas[408];
    s.rva_graph_scale_b_ptr        = rvas[409];
    s.rva_get_entities_in_scenes_fn = rvas[410];
    s.rva_fc_update_m8_fn          = rvas[411];
    s.rva_fc_update_isqrt_site     = rvas[412];
    s.rva_fc_update_isqrt_done     = rvas[413];
    s.rva_fc_target_dedup_site     = rvas[414];
    s.rva_fc_target_dedup_done     = rvas[415];
    s.rva_fc_resolve_target_fn     = rvas[416];
    s.rva_fc_null_target_ptr       = rvas[417];
    s.rva_mapicon_update_fn        = rvas[418];
    s.rva_mapicon_worker_fn        = rvas[419];
    s.rva_game_ptr                 = rvas[420];
    s.rva_graphics_ptr             = rvas[421];
    s.rva_tls_ctx_get_fn           = rvas[422];
    s.rva_tls_ctx_reg_ptr          = rvas[423];
    s.rva_octree_update_fn         = rvas[424];
    s.rva_octree_update_end        = rvas[425];
    s.rva_skel_update_fn           = rvas[426];
    s.rva_skel_update_end          = rvas[427];
    s.rva_eigen_ret4_fn            = rvas[428];
    s.rva_eigen_noop_fn            = rvas[429];
    s.rva_eigen_assert_store_fn    = rvas[430];
    s.rva_quat_slerp_fn            = rvas[431];
    s.rva_opmod_eval_trig_fn       = rvas[432];
    s.rva_opmod_eval_val_fn        = rvas[433];
    s.rva_opmod_db_ptr             = rvas[434];
    s.rva_calc_opinion_loop_site   = rvas[435];
    s.rva_calc_opinion_loop_done   = rvas[436];
    s.rva_cb_outer_filter_site     = rvas[437];
    s.rva_cb_outer_next_tgt        = rvas[438];
    s.rva_cb_potential_fn          = rvas[439];
    s.rva_cb_isvalid_fn            = rvas[440];
    s.rva_dec_potential_fn         = rvas[441];
    s.rva_scope_get_planet_fn      = rvas[442];
    s.rva_planet_sys_pool_ptr      = rvas[443];
    s.rva_null_planet_sys_ptr      = rvas[444];
    s.rva_planet_is_occupied_fn    = rvas[445];
    s.rva_buildq_pool_ptr          = rvas[446];
    s.rva_null_buildq_ptr          = rvas[447];
    s.rva_builditem_pool_ptr       = rvas[448];
    s.rva_null_builditem_ptr       = rvas[449];
    s.rva_dec_item_type_desc_ptr   = rvas[450];
    s.rva_vis_fleets_fn            = rvas[451];
    s.rva_vis_fleets_parfor_fn     = rvas[452];
    s.rva_can_see_fleet_fn         = rvas[453];
    s.rva_fleet_get_eff_sys_fn     = rvas[454];
    s.rva_country_get_rel_flags_fn = rvas[455];
    s.rva_fleet_is_uncloaked_fn    = rvas[456];
    s.rva_u32_arr_insert_fn        = rvas[457];
    s.rva_country_pool_ptr         = rvas[458];
    s.rva_null_country_ptr         = rvas[459];
    s.rva_scope_change_eval_fn     = rvas[460];
    s.rva_resolve_scope_link_fn    = rvas[461];
    s.rva_ship_mov_par_fn          = rvas[462];
    s.rva_ship_mov_worker_fn       = rvas[463];
    s.rva_ship_mov_delta_ptr       = rvas[464];
    s.rva_fleet_handle_resolve_fn  = rvas[465];
    s.rva_fleet_chk_a_fn           = rvas[466];
    s.rva_fleet_chk_b_fn           = rvas[467];
    s.rva_fleet_chk_b_str_ptr      = rvas[468];
    s.rva_ship_combat_mov_fn       = rvas[469];
    s.rva_ship_noncbt_mov_fn       = rvas[470];
    s.rva_instant_move_flag        = rvas[471];
    s.rva_fixed_cos_fn             = rvas[472];
    s.rva_fixed_sin_fn             = rvas[473];
    s.rva_upd_sys_intel_fn         = rvas[474];
    s.rva_has_known_obj_fn         = rvas[475];
    s.rva_obj_get_owner_a_fn       = rvas[476];
    s.rva_obj_get_owner_b_fn       = rvas[477];
    s.rva_collect_known_rel_ids_fn = rvas[478];
    s.rva_scope_get_country_fn     = rvas[479];
    s.rva_null_rel_holder_ptr      = rvas[480];
    s.rva_ship_upd_regen_fn        = rvas[481];
    s.rva_regen_hull_def_ptr       = rvas[482];
    s.rva_regen_armor_def_ptr      = rvas[483];
    s.rva_regen_shield_def_ptr     = rvas[484];
    s.rva_regen_combat_min_ptr     = rvas[485];
    s.rva_starbase_pool_ptr        = rvas[486];
    s.rva_null_starbase_ptr        = rvas[487];
    s.rva_get_spy_network_fn       = rvas[488];
    s.rva_spynet_pool_ptr          = rvas[489];
    s.rva_null_spynet_ptr          = rvas[490];
    s.rva_has_valid_starbase_fn    = rvas[491];
    s.rva_sb_obj_pool_ptr          = rvas[492];
    s.rva_null_sb_obj_ptr          = rvas[493];
    s.rva_modnode_add_dep_fn       = rvas[494];
    s.rva_cloak_det_lookup_fn      = rvas[495];
    s.rva_log_error_fn             = rvas[496];
    s.rva_err_var_not_set_site     = rvas[497];
    s.rva_err_no_mod_scope_site    = rvas[498];
    s.rva_err_var_skip_tgt         = rvas[499];
    s.rva_err_trig_var_site        = rvas[500];
    s.rva_err_trig_var_skip_tgt    = rvas[501];
    s.rva_err_dyn_flag_site        = rvas[502];
    s.rva_err_dyn_flag_skip_tgt    = rvas[503];
    s.rva_dec_is_allowed_fn        = rvas[504];
    s.rva_cmod_breakdown_emplace_fn = rvas[505];
    s.rva_cmod_vals_push_fn        = rvas[506];
    s.rva_ship_autofill_design_fn  = rvas[507];
    s.rva_tok_get_or_create_fn     = rvas[508];
    s.rva_focus_daily_upd_fn       = rvas[509];
    s.rva_focus_finish_card_fn     = rvas[510];
    s.rva_focus_refresh_cards_fn   = rvas[511];
    s.rva_ai_strat_war_fn          = rvas[512];
    s.rva_count_pop_group_fn       = rvas[513];
    s.rva_collect_pop_groups_fn    = rvas[514];
    s.rva_popgroup_pool_ptr        = rvas[515];
    s.rva_null_popgroup_ptr        = rvas[516];
    s.rva_fastfwd_render_fn        = rvas[517];
    s.rva_loading_screen_ptr       = rvas[518];
    s.rva_num_researchable_techs_fn = rvas[519];
    s.rva_any_galaxy_planet_fn     = rvas[520];
    s.rva_has_modifier_trig_fn     = rvas[521];
    s.rva_resolve_scobj_fn         = rvas[522];
    s.rva_resolve_scobj_pool0_ptr  = rvas[523];
    s.rva_resolve_scobj_null0_ptr  = rvas[524];
    s.rva_resolve_scobj_abort_fn   = rvas[525];
    s.rva_rules_has_borders_fn     = rvas[526];
    s.rva_rules_uncapped_hab_fn    = rvas[527];
    s.rva_rules_follow_ideo_fn     = rvas[528];
    s.rva_loop2_ship_upd_site      = rvas[529];
    s.rva_loop2_ships_arr_ptr      = rvas[530];
    s.rva_upd_sys_vis_fn           = rvas[531];
    s.rva_upd_sys_vis_helper_fn    = rvas[532];
    s.rva_fleet_combat_check_fn    = rvas[533];
    s.rva_country_is_hostile_alt_fn = rvas[534];
    s.rva_has_valid_civic_trig_fn  = rvas[535];
    s.rva_has_trait_a_trig_fn      = rvas[536];
    s.rva_has_trait_b_trig_fn      = rvas[537];
    s.rva_reconstruct_subpaths_fn  = rvas[538];
    s.rva_has_hostile_fleet_fn     = rvas[539];
    s.rva_needs_hull_regen_fn      = rvas[540];
    s.rva_add_mod_scaled2_fn       = rvas[541];
    s.rva_calc_speed_fn            = rvas[542];
    s.rva_calc_speed_scale_ptr     = rvas[543];
    s.rva_fleet_flag_scan_fn       = rvas[544];
    s.rva_fleet_inactive_fn        = rvas[545];
    s.rva_mark_dirty_xchg_site     = rvas[546];
    s.rva_army_can_spawn_fn        = rvas[547];
    s.rva_pop_mod_extract_fn       = rvas[548];
    s.rva_pop_mod_global_ptr       = rvas[549];
    s.rva_ai_par_update_fn         = rvas[550];
    s.rva_arr_clear_zero_fn        = rvas[551];
    s.rva_fleet_order_prog_fn      = rvas[552];
    s.rva_mod_recalc_worker_fn     = rvas[553];
    s.rva_pooled_mod_clone_fn      = rvas[554];
    s.rva_calc_diplo_acc_fn        = rvas[555];
    s.rva_diplo_res_agr_acc_fn     = rvas[556];
    s.rva_diplo_def_pact_acc_fn    = rvas[557];
    s.rva_diplo_other_acc_fn       = rvas[558];
    s.rva_mod_dag_dispatch_fn      = rvas[559];
    s.rva_fleet_mov_calc_fn        = rvas[560];
    s.rva_fleet_apply_mov_fn       = rvas[561];
    s.rva_cb_mgr_update_fn         = rvas[562];
    s.rva_stargraph_findpath_fn    = rvas[563];
    s.rva_ethic_country_attr_fn    = rvas[564];
    s.rva_ship_upd_stats_fn        = rvas[565];
    s.rva_ship_daily_repair_fn     = rvas[566];
    s.rva_ship_wep_ratios_fn       = rvas[567];
    s.rva_calc_hab_full_fn         = rvas[568];
    s.rva_apply_hab_mods_fn        = rvas[569];
    s.rva_pop_cat_upd_mods_fn      = rvas[570];
    s.rva_collect_owned_spec_fn    = rvas[571];
    s.rva_collect_planet_spec_fn   = rvas[572];
    s.rva_bldg_trig_col_mod_fn     = rvas[573];
    s.rva_zone_trig_col_mod_fn     = rvas[574];
    s.rva_dist_trig_col_mod_fn     = rvas[575];
    s.rva_planet_pop_cmp_fn        = rvas[576];
    s.rva_timed_flags_tick_fn      = rvas[577];
    s.rva_econ_add_trig_res_fn     = rvas[578];
    s.rva_intel_from_pacts_fn      = rvas[579];
    s.rva_any_species_trig_fn      = rvas[580];
    s.rva_tech_prereq_isful_fn     = rvas[581];
    s.rva_diplo_will_accept_fn     = rvas[582];
    s.rva_count_mutual_rivals_fn   = rvas[583];
    s.rva_is_country_type_trig_fn  = rvas[584];
    s.rva_get_species_rights_fn    = rvas[585];
    s.rva_exists_trig_eval_fn      = rvas[586];
    s.rva_modnode_add_node_fn      = rvas[587];
    s.rva_modnode_ensure_uptodate_fn = rvas[588];
    s.rva_collect_colonizable_sp_fn = rvas[589];
    s.rva_rh_u64_assign_fn         = rvas[590];
    s.rva_pop_calc_happiness_fn    = rvas[591];
    s.rva_pop_calc_mod16e_fn       = rvas[592];
    s.rva_intel_entry_update_fn    = rvas[593];
    s.rva_species_parent_or_self_fn = rvas[594];
    s.rva_is_dangerous_country_fn  = rvas[595];
    s.rva_can_enter_sys_nav_fn     = rvas[596];
    s.rva_is_dangerous_cached_fn   = rvas[597];
    s.rva_res_is_visible_fn        = rvas[598];
    s.rva_sensor_bfs2_fn           = rvas[599];
    s.rva_sys_blocks_sensors_fn    = rvas[600];
    s.rva_econ_tbl_reset_fn        = rvas[601];
    s.rva_econ_tbl_add_fn          = rvas[602];
    s.rva_econ_unit_net_fn         = rvas[603];
    s.rva_upd_surveyed_sys_fn      = rvas[604];
    s.rva_tick_timed_mods_fn       = rvas[605];
    s.rva_tech_get_mod_fn          = rvas[606];
    s.rva_border_add_sys_fn        = rvas[607];
    s.rva_fleet_flagship_des_fn    = rvas[608];
    s.rva_ai_enact_decs_fn         = rvas[609];
    s.rva_ai_enact_dec_lambda_fn   = rvas[610];
    s.rva_sb_comp_potential_fn     = rvas[611];
    s.rva_mega_potential_fn        = rvas[612];
    s.rva_resolve_dyn_flag_fn      = rvas[613];
    s.rva_is_planet_class_trig_fn  = rvas[614];
    s.rva_rand_gen_bulk_fn         = rvas[615];
    s.rva_ship_combat_par_fn       = rvas[616];
    s.rva_ship_combat_worker_fn    = rvas[617];
    s.rva_ship_upd_combat_fn       = rvas[618];
    s.rva_fc_find_worker_fn        = rvas[619];
    s.rva_aura_diff_loop_site      = rvas[620];
    s.rva_ship_aura_tick_fn        = rvas[621];
    s.rva_aura_entry_get_fn        = rvas[622];
    s.rva_null_planet_obj_ptr      = rvas[623];
    s.rva_pump_midtick_frame_fn    = rvas[624];
    s.rva_async_ai_dispatch_fn     = rvas[625];
    s.rva_spy_get_infil_level_fn   = rvas[626];
    s.rva_intel_level_flags_fn     = rvas[627];
    s.rva_intel_pact_flags_fn      = rvas[628];
    s.rva_intel_get_level_fn       = rvas[629];
    s.rva_fed_intel_a_fn           = rvas[630];
    s.rva_fed_intel_b_fn           = rvas[631];
    s.rva_first_contact_lookup_fn  = rvas[632];
    s.rva_any_owned_pop_group_fn   = rvas[633];
    s.rva_country_update_policies_fn = rvas[634];
    s.rva_make_rival_possible_fn   = rvas[635];
    s.rva_diplo_action_possible_fn = rvas[636];
    s.rva_count_mutual_pacts_fn    = rvas[637];
    s.rva_diplo_dist_factor_fn     = rvas[638];
    s.rva_mega_can_build_sys_fn    = rvas[639];
    s.rva_sb_comp_possible_fn      = rvas[640];
    s.rva_is_ai_trig_fn            = rvas[641];
    s.rva_has_tech_trig_fn         = rvas[642];
    s.rva_if_trig_fn               = rvas[643];
    s.rva_comp_db_get_tmpl_fn      = rvas[644];
    s.rva_create_mil_design_fn     = rvas[645];
    s.rva_init_ship_design_fn      = rvas[646];
    s.rva_pick_best_wep_fn         = rvas[647];
    s.rva_sector_bfs_exact_fn      = rvas[648];
    s.rva_sector_bfs_free_fn       = rvas[649];
    s.rva_galaxy_dijkstra_w_fn     = rvas[650];
    s.rva_galaxy_dijkstra_u_fn     = rvas[651];
    s.rva_planet_best_hab_fn       = rvas[652];
    s.rva_collect_col_species_fn   = rvas[653];
    s.rva_ship_set_design_fn       = rvas[654];
    s.rva_compset_clear_fn         = rvas[655];
    s.rva_diplo_fed_acc_fn         = rvas[656];
    s.rva_count_ally_rivals_fn     = rvas[657];
    s.rva_tech_check_potential_fn  = rvas[658];
    s.rva_border_sdf_gen_fn        = rvas[659];
    s.rva_border_sdf_row_fn        = rvas[660];
    s.rva_border_field_pixel_fn    = rvas[661];
    s.rva_mega_can_afford_fn       = rvas[662];
    s.rva_mega_possible_fn         = rvas[663];
    s.rva_mega_ai_plan_fn          = rvas[664];
    s.rva_mega_ship_cands_fn       = rvas[665];
    s.rva_sb_size_allow_bldg_fn    = rvas[666];
    s.rva_sb_size_allow_mod_fn     = rvas[667];
    s.rva_sb_can_build_bldg_fn     = rvas[668];
    s.rva_cb_entry_isvalid_fn      = rvas[669];
    s.rva_country_has_claim_fn     = rvas[670];
    s.rva_any_rel_country_trig_fn  = rvas[671];
    s.rva_any_country_trig_fn      = rvas[672];
    s.rva_mod_clear_parfor_fn      = rvas[673];
    s.rva_apply_spynet_mod_fn      = rvas[674];
    s.rva_intel_calc_max_fn        = rvas[675];
    s.rva_intel_calc_chg_fn        = rvas[676];
    s.rva_gamerule_eval_fn         = rvas[677];
    s.rva_mega_replicate_fn        = rvas[678];
    s.rva_mega_ai_weight_fn        = rvas[679];
    s.rva_army_type_allow_fn       = rvas[680];
    s.rva_border_intel_upd_fn      = rvas[681];
    s.rva_orbit_is_valid_wrap_fn   = rvas[682];
    s.rva_ship_size_upkeep_fn      = rvas[683];
    s.rva_econ_unit_clear_fn       = rvas[684];
    s.rva_econ_cat_trig_mod_fn     = rvas[685];
    s.rva_comp_design_pot_fn       = rvas[686];
    s.rva_strike_craft_upd_fn      = rvas[687];
    s.rva_ship_repair_upd_fn       = rvas[688];
    s.rva_task_group_wait_fn       = rvas[689];
    s.rva_hyperlane_row_parfor_fn  = rvas[690];
    s.rva_planet_daily_upd_fn      = rvas[691];
    s.rva_diplo_act_trig_fn        = rvas[692];
    s.rva_combat_fleets_upd_fn     = rvas[693];
    s.rva_map_graphics_upd_fn      = rvas[694];
    s.rva_entity_graphics_upd_fn   = rvas[695];
    s.rva_ingame_topbar_upd_fn     = rvas[696];
    s.rva_particle_mgr_upd_fn      = rvas[697];
    s.rva_entity_mgr_scene_upd_fn  = rvas[698];
    s.rva_steam_upd_fn             = rvas[699];
    s.rva_steam_cloud_upd_fn       = rvas[700];
    s.rva_border_field_gen_fn      = rvas[701];
    s.rva_border_cc_build_fn       = rvas[702];
    s.rva_strike_craft_par_chunk_site = rvas[703];
    s.rva_strike_craft_chunk_fn    = rvas[704];
    s.rva_parfor_worker_a7b8a0_fn  = rvas[705];
    s.rva_country_ai_par_upd_fn    = rvas[706];
    s.rva_has_hyperlane_to_trig_fn = rvas[707];
    s.rva_hyperlane_allpairs_fn    = rvas[708];
    s.rva_gui_update_pos_fn        = rvas[709];
    s.rva_collect_valid_sys_fn     = rvas[710];
    s.rva_any_system_trig_fn       = rvas[711];
    s.rva_filter_sys_cands_fn      = rvas[712];
    s.rva_find_sys_fleet_act_fn    = rvas[713];
    s.rva_remove_all_districts_fn  = rvas[714];
    s.rva_district_db_ptr          = rvas[715];
    s.rva_rad_get_target_fn        = rvas[716];
    s.iat_get_dblclick             = rvas[717];
    s.rva_mapicon_pool_insert_fn   = rvas[718];
    s.rva_varval_dtor                     = rvas[719];
    s.rva_deferred_varval_mod_links_slot  = rvas[720];
    s.rva_clear_deferred_varval_mod_links = rvas[721];
    s.rva_parfor_grain_ship_div3          = rvas[722];
    s.rva_parfor_grain_ship_mode          = rvas[723];
    s.rva_parfor_grain_faction_mode       = rvas[724];
    s.rva_parfor_grain_planet_mode        = rvas[725];

    s.off_task_impl       = offs[0];
    s.off_task_state      = offs[1];
    s.off_worker_prio     = offs[2];
    s.off_lane_scouting   = offs[3];
    s.off_lane_global_hdr = offs[4];
    s.off_present_vsync   = offs[5];
    s.econ_mod_id_a       = offs[6];
    s.econ_mod_id_b       = offs[7];
    s.off_econ_min_val    = offs[8];
    s.off_econ_flag_a     = offs[9];
    s.off_econ_flag_b     = offs[10];
    s.moddef_skip_tok_a   = offs[11];
    s.moddef_skip_tok_b   = offs[12];
    s.dead_qpc_count      = (offs[13] <= kMaxDeadQpcSites) ? offs[13] : 0u;
    s.off_physfs_tls_err  = offs[14];
    s.econ_twin_mod_id    = offs[15];
    s.parfor_count        = (offs[16] <= kMaxParForSites) ? offs[16] : 0u;
    s.isqrt_count         = (offs[17] <= kMaxIsqrtSites)  ? offs[17] : 0u;
    s.moddef_or20m_count  = (offs[18] <= kMaxModDefOr20mSites) ? offs[18] : 0u;
    s.econ_caller2_count  = (offs[19] <= kMaxEconCaller2Sites) ? offs[19] : 0u;
    s.econ_twin_ab_count  = (offs[20] <= kMaxEconTwinAbSites)  ? offs[20] : 0u;
    s.econ_twin_c_count   = (offs[21] <= kMaxEconTwinCSites)   ? offs[21] : 0u;
    s.quad_mod_id0        = offs[22];
    s.quad_mod_id1        = offs[23];
    s.quad_mod_id2        = offs[24];
    s.quad_mod_id3        = offs[25];
    s.add_econ_invalid_id = offs[26];
    s.hab_mod_id          = offs[27];
    s.off_country_hi_delta = offs[28];
    s.off_ship_alive_vslot = offs[29];
    s.off_rad_flag         = offs[30];
    s.off_rad_data         = offs[31];
    s.off_rad_count        = offs[32];
    s.mapicon_prune_count  = (offs[33] <= kMaxMapIconPruneSites) ? offs[33] : 0u;

    size_t eo = 0u;
    std::memcpy(s.dead_qpc_sites,     extra + eo, sizeof(s.dead_qpc_sites));     eo += sizeof(s.dead_qpc_sites);
    std::memcpy(s.parfor_sites,       extra + eo, sizeof(s.parfor_sites));       eo += sizeof(s.parfor_sites);
    std::memcpy(s.isqrt_sites,        extra + eo, sizeof(s.isqrt_sites));        eo += sizeof(s.isqrt_sites);
    std::memcpy(s.moddef_or20m_sites, extra + eo, sizeof(s.moddef_or20m_sites)); eo += sizeof(s.moddef_or20m_sites);
    std::memcpy(s.econ_caller2_sites, extra + eo, sizeof(s.econ_caller2_sites)); eo += sizeof(s.econ_caller2_sites);
    std::memcpy(s.econ_twin_ab_sites, extra + eo, sizeof(s.econ_twin_ab_sites)); eo += sizeof(s.econ_twin_ab_sites);
    std::memcpy(s.econ_twin_c_sites,  extra + eo, sizeof(s.econ_twin_c_sites));  eo += sizeof(s.econ_twin_c_sites);
    std::memcpy(s.mapicon_prune_sites, extra + eo, sizeof(s.mapicon_prune_sites)); eo += sizeof(s.mapicon_prune_sites);
    uint32_t z[10]{};
    std::memcpy(z, extra + eo, sizeof(z)); eo += sizeof(z);
    s.rva_zlib_deflate_init2 = z[0];
    s.rva_zlib_deflate       = z[1];
    s.rva_zlib_deflate_end   = z[2];
    s.rva_zlib_deflate_reset = z[3];
    s.rva_zlib_inflate_init2 = z[4];
    s.rva_zlib_inflate_init  = z[5];
    s.rva_zlib_inflate       = z[6];
    s.rva_zlib_inflate_end   = z[7];
    s.rva_zlib_inflate_reset = z[8];
    s.rva_zlib_crc32_little  = z[9];

    const uint8_t* nl = extra + eo;
    s.near_daily_update          = nl[0];
    s.near_swapchain_present     = nl[1];
    s.near_task_wait             = nl[2];
    s.near_worker_try_pop        = nl[3];
    s.near_worker_entry          = nl[4];
    s.near_task_add_workers      = nl[5];
    s.near_modifier_get_value    = nl[6];
    s.near_econ_mod_1e5          = nl[7];
    s.near_moddef_read_member    = nl[8];
    s.near_robin_hood_192_find   = nl[9];
    s.near_trigger_eval_profiled = nl[10];
    s.near_and_trigger_eval      = nl[11];
    s.near_or_trigger_eval       = nl[12];
    s.near_nor_trigger_eval      = nl[13];
    s.near_physfs_open_read      = nl[14];
    s.near_physfs_platform_stat  = nl[15];
    s.near_mtth_eval             = nl[16];
    s.near_cmod_keys_push        = nl[17];
    s.near_cmod_add_single       = nl[18];
    s.near_cmod_add_scaled       = nl[19];
    s.near_deferred_ref_remove   = nl[20];
    s.near_deferred_ref_insert   = nl[21];
    s.near_mtth_eval_list        = nl[22];
    s.near_find_mod_id_by_tok    = nl[23];
    s.near_mod_contains_name     = nl[24];
    s.near_static_mod_find_name  = nl[25];
    s.near_static_mod_find_ref_a = nl[26];
    s.near_static_mod_find_ref_b = nl[27];
    s.near_hyperlane_astar       = nl[28];
    s.near_tech_can_research     = nl[29];
    s.near_sys_access_update     = nl[30];
    s.near_smooth_rot            = nl[31];
    s.near_dirty_hashset_merge   = nl[32];
    s.near_country_rel_lookup    = nl[33];
    s.near_shipsize_get_mod_val  = nl[34];
    s.near_check_aura_changes    = nl[35];
    s.near_cmod_add_modifier     = nl[36];
    s.near_econ_mod_twin         = nl[37];
    s.near_rebuild_designs       = nl[38];
    s.near_comp_eval_ai_weight   = nl[39];
    s.near_comp_has_prereqs      = nl[40];
    s.near_cansee_sys_fn         = nl[41];
    s.near_get_sys_intel_fn      = nl[42];
    s.near_ship_wep_hangar_fn    = nl[43];
    s.near_cmod_copy_scaled_fn   = nl[44];
    s.near_get_opinion_of_fn     = nl[45];
    s.near_mmh3_oneshot_fn       = nl[46];
    s.near_sin_taylor_fn         = nl[47];
    s.near_fc_update_fn          = nl[48];
    s.near_fc_center_fn          = nl[49];
    s.near_orbit_is_valid_fn       = nl[50];
    s.near_fleet_mov_entry_fn      = nl[51];
    s.near_arr2d_copy_fn           = nl[52];
    s.near_worker_wake             = nl[53];
    s.near_check_mod_val_trig_fn   = nl[54];
    s.near_cmod_children_clear_fn  = nl[55];
    s.near_cmod_children_copy_fn   = nl[56];
    s.near_expand_sensor_bfs_fn    = nl[57];
    s.near_tech_can_res_full_fn    = nl[58];
    s.near_memfile_write_fn        = nl[59];
    s.near_vec2_div_assign_fn      = nl[60];
    s.near_event_scope_isvalid_fn  = nl[61];
    s.near_event_scope_copyctor_fn = nl[62];
    s.near_has_full_sensor_fn      = nl[63];
    s.near_parfor_mt_pump_fn       = nl[64];
    s.near_add_econ_scaled_fn      = nl[65];
    s.near_strip_cr_fn             = nl[66];
    s.near_lexer_next_token_fn     = nl[67];
    s.near_toktable_lookup_fn      = nl[68];
    s.near_writer_indent_fn        = nl[69];
    s.near_writer_kw_tok_fn        = nl[70];
    s.near_writer_int32_fn         = nl[71];
    s.near_writer_uint32_fn        = nl[72];
    s.near_writer_int64_fn         = nl[73];
    s.near_writer_uint64_fn        = nl[74];
    s.near_writer_fixedq15_fn      = nl[75];
    s.near_writer_bool_fn          = nl[76];
    s.near_tok_from_fixed_fn       = nl[77];
    s.near_writer_fixed1e5_fn      = nl[78];
    s.near_writer_string_fn        = nl[79];
    s.near_tok_get_fixed_fn        = nl[80];
    s.near_tok_get_bool_fn         = nl[81];
    s.near_reader_get_tok_fn       = nl[82];
    s.near_modnode_inval_dep_fn    = nl[83];
    s.near_modsys_mark_dirty_fn    = nl[84];
    s.near_varval_get_int_fn       = nl[85];
    s.near_varval_get_fixed_fn     = nl[86];
    s.near_varval_check_3b40_fn    = nl[87];
    s.near_varval_get_fixed2_fn    = nl[88];
    s.near_varval_has_scope_fn     = nl[89];
    s.near_smallarr_saved_dtor_fn  = nl[90];
    s.near_event_scope_dtor_fn     = nl[91];
    s.near_event_scope_assign_fn   = nl[92];
    s.near_event_scope_defctor_fn  = nl[93];
    s.near_event_scope_seedctor_fn = nl[94];
    s.near_galaxy_clear_dist_fn    = nl[95];
    s.near_galaxy_get_dist1_fn     = nl[96];
    s.near_galaxy_get_dist2_fn     = nl[97];
    s.near_galaxy_get_dist3_fn     = nl[98];
    s.near_galaxy_get_dist4_fn     = nl[99];
    s.near_hyperlane_edge_cost_fn  = nl[100];
    s.near_pop_count_to_scale_fn   = nl[101];
    s.near_workforce_to_scale_fn   = nl[102];
    s.near_calc_combat_wep_mods_fn = nl[103];
    s.near_get_dmg_red_mods_fn     = nl[104];
    s.near_event_scope_getowner_fn = nl[105];
    s.near_arr2e_clear_fn          = nl[106];
    s.near_loc_db_find_fn          = nl[107];
    s.near_gui_find_child_fn       = nl[108];
    s.near_writer_key_eq_fn        = nl[109];
    s.near_writer_str_tok_fn       = nl[110];
    s.near_reader_get_int_fn       = nl[111];
    s.near_reader_get_float_fn     = nl[112];
    s.near_reader_get_uint_fn      = nl[113];
    s.near_reader_next_stmt_fn     = nl[114];
    s.near_reader_get_string_fn    = nl[115];
    s.near_writer_open_blk_fn      = nl[116];
    s.near_writer_close_blk_fn     = nl[117];
    s.near_writer_fixed_fn         = nl[118];
    s.near_writer_float_fn         = nl[119];
    s.near_reader_float_arr_fn     = nl[120];
    s.near_reader_int_arr_fn       = nl[121];
    s.near_reader_uint_arr_fn      = nl[122];
    s.near_fixed_from_str_fn       = nl[123];
    s.near_reader_get_fixed_fn     = nl[124];
    s.near_bin_lexer_next_fn       = nl[125];
    s.near_writer_token_fn         = nl[126];
    s.near_is_time_to_render_fn    = nl[127];
    s.near_app_do_render_fn        = nl[128];
    s.near_gui_handle_input_fn     = nl[129];
    s.near_ingame_mapicons_fn      = nl[130];
    s.near_ingame_uigrid_fn        = nl[131];
    s.near_timer_ctor_fn           = nl[132];
    s.near_timer_dtor_fn           = nl[133];
    s.near_btneff_potential_fn     = nl[134];
    s.near_gui_is_parent_vis_fn    = nl[135];
    s.near_aura_scratch_clear_fn   = nl[136];
    s.near_aura_scratch_resize_fn  = nl[137];
    s.near_aura_parfor_fn          = nl[138];
    s.near_collect_aura_sources_fn = nl[139];
    s.near_get_graph_pos_fn        = nl[140];
    s.near_graph_pos_loop_fn       = nl[141];
    s.near_get_entities_in_scenes_fn = nl[142];
    s.near_mapicon_update_fn       = nl[143];
    s.near_mapicon_worker_fn       = nl[144];
    s.near_eigen_assert_store_fn   = nl[145];
    s.near_quat_slerp_fn           = nl[146];
    s.near_opmod_eval_trig_fn      = nl[147];
    s.near_cb_potential_fn         = nl[148];
    s.near_cb_isvalid_fn           = nl[149];
    s.near_dec_potential_fn        = nl[150];
    s.near_vis_fleets_fn           = nl[151];
    s.near_vis_fleets_parfor_fn    = nl[152];
    s.near_scope_change_eval_fn    = nl[153];
    s.near_resolve_scope_link_fn   = nl[154];
    s.near_ship_mov_par_fn         = nl[155];
    s.near_ship_mov_worker_fn      = nl[156];
    s.near_upd_sys_intel_fn        = nl[157];
    s.near_has_known_obj_fn        = nl[158];
    s.near_collect_known_rel_ids_fn = nl[159];
    s.near_ship_upd_regen_fn       = nl[160];
    s.near_get_spy_network_fn      = nl[161];
    s.near_has_valid_starbase_fn   = nl[162];
    s.near_modnode_add_dep_fn      = nl[163];
    s.near_cloak_det_lookup_fn     = nl[164];
    s.near_log_error_fn            = nl[165];
    s.near_dec_is_allowed_fn       = nl[166];
    s.near_ship_autofill_design_fn = nl[167];
    s.near_tok_get_or_create_fn    = nl[168];
    s.near_focus_daily_upd_fn      = nl[169];
    s.near_focus_finish_card_fn    = nl[170];
    s.near_focus_refresh_cards_fn  = nl[171];
    s.near_ai_strat_war_fn         = nl[172];
    s.near_count_pop_group_fn      = nl[173];
    s.near_collect_pop_groups_fn   = nl[174];
    s.near_fastfwd_render_fn       = nl[175];
    s.near_num_researchable_techs_fn = nl[176];
    s.near_any_galaxy_planet_fn    = nl[177];
    s.near_has_modifier_trig_fn    = nl[178];
    s.near_resolve_scobj_fn        = nl[179];
    s.near_rules_has_borders_fn    = nl[180];
    s.near_rules_uncapped_hab_fn   = nl[181];
    s.near_rules_follow_ideo_fn    = nl[182];
    s.near_upd_sys_vis_fn          = nl[183];
    s.near_fleet_combat_check_fn   = nl[184];
    s.near_tech_has_prereqs_fn     = nl[185];
    s.near_has_valid_civic_trig_fn = nl[186];
    s.near_has_trait_a_trig_fn     = nl[187];
    s.near_has_trait_b_trig_fn     = nl[188];
    s.near_reconstruct_subpaths_fn = nl[189];
    s.near_has_hostile_fleet_fn    = nl[190];
    s.near_needs_hull_regen_fn     = nl[191];
    s.near_add_mod_scaled2_fn      = nl[192];
    s.near_calc_speed_fn           = nl[193];
    s.near_fleet_flag_scan_fn      = nl[194];
    s.near_fleet_inactive_fn       = nl[195];
    s.near_army_can_spawn_fn       = nl[196];
    s.near_pop_mod_extract_fn      = nl[197];
    s.near_opmod_eval_val_fn       = nl[198];
    s.near_fc_update_m8_fn         = nl[199];
    s.near_ai_par_update_fn        = nl[200];
    s.near_arr_clear_zero_fn       = nl[201];
    s.near_fleet_order_prog_fn     = nl[202];
    s.near_mod_recalc_worker_fn    = nl[203];
    s.near_pooled_mod_clone_fn     = nl[204];
    s.near_calc_diplo_acc_fn       = nl[205];
    s.near_diplo_res_agr_acc_fn    = nl[206];
    s.near_diplo_def_pact_acc_fn   = nl[207];
    s.near_diplo_other_acc_fn      = nl[208];
    s.near_mod_dag_dispatch_fn     = nl[209];
    s.near_fleet_mov_calc_fn       = nl[210];
    s.near_fleet_apply_mov_fn      = nl[211];
    s.near_cb_mgr_update_fn        = nl[212];
    s.near_stargraph_findpath_fn   = nl[213];
    s.near_ethic_country_attr_fn   = nl[214];
    s.near_ship_upd_stats_fn       = nl[215];
    s.near_ship_daily_repair_fn    = nl[216];
    s.near_ship_wep_ratios_fn      = nl[217];
    s.near_calc_hab_full_fn        = nl[218];
    s.near_apply_hab_mods_fn       = nl[219];
    s.near_pop_cat_upd_mods_fn     = nl[220];
    s.near_collect_owned_spec_fn   = nl[221];
    s.near_collect_planet_spec_fn  = nl[222];
    s.near_bldg_trig_col_mod_fn    = nl[223];
    s.near_zone_trig_col_mod_fn    = nl[224];
    s.near_dist_trig_col_mod_fn    = nl[225];
    s.near_planet_pop_cmp_fn       = nl[226];
    s.near_timed_flags_tick_fn     = nl[227];
    s.near_econ_add_trig_res_fn    = nl[228];
    s.near_intel_from_pacts_fn     = nl[229];
    s.near_any_species_trig_fn     = nl[230];
    s.near_tech_prereq_isful_fn    = nl[231];
    s.near_diplo_will_accept_fn    = nl[232];
    s.near_count_mutual_rivals_fn  = nl[233];
    s.near_is_country_type_trig_fn = nl[234];
    s.near_get_species_rights_fn   = nl[235];
    s.near_exists_trig_eval_fn     = nl[236];
    s.near_modnode_add_node_fn     = nl[237];
    s.near_modnode_ensure_uptodate_fn = nl[238];
    s.near_collect_colonizable_sp_fn = nl[239];
    s.near_rh_u64_assign_fn        = nl[240];
    s.near_pop_calc_happiness_fn   = nl[241];
    s.near_pop_calc_mod16e_fn      = nl[242];
    s.near_intel_entry_update_fn   = nl[243];
    s.near_species_parent_or_self_fn = nl[244];
    s.near_is_dangerous_country_fn = nl[245];
    s.near_can_enter_sys_nav_fn    = nl[246];
    s.near_is_dangerous_cached_fn  = nl[247];
    s.near_res_is_visible_fn       = nl[248];
    s.near_sensor_bfs2_fn          = nl[249];
    s.near_sys_blocks_sensors_fn   = nl[250];
    s.near_econ_tbl_reset_fn       = nl[251];
    s.near_econ_tbl_add_fn         = nl[252];
    s.near_econ_unit_net_fn        = nl[253];
    s.near_upd_surveyed_sys_fn     = nl[254];
    s.near_tick_timed_mods_fn      = nl[255];
    s.near_tech_get_mod_fn         = nl[256];
    s.near_border_add_sys_fn       = nl[257];
    s.near_fleet_flagship_des_fn   = nl[258];
    s.near_ai_enact_decs_fn        = nl[259];
    s.near_ai_enact_dec_lambda_fn  = nl[260];
    s.near_sb_comp_potential_fn    = nl[261];
    s.near_mega_potential_fn       = nl[262];
    s.near_resolve_dyn_flag_fn     = nl[263];
    s.near_is_planet_class_trig_fn = nl[264];
    s.near_rand_gen_bulk_fn        = nl[265];
    s.near_ship_combat_par_fn      = nl[266];
    s.near_ship_combat_worker_fn   = nl[267];
    s.near_ship_upd_combat_fn      = nl[268];
    s.near_fc_find_worker_fn       = nl[269];
    s.near_ship_aura_tick_fn       = nl[270];
    s.near_aura_entry_get_fn       = nl[271];
    s.near_tech_has_tier_fn        = nl[272];
    s.near_pump_midtick_frame_fn   = nl[273];
    s.near_async_ai_dispatch_fn    = nl[274];
    s.near_spy_get_infil_level_fn  = nl[275];
    s.near_intel_level_flags_fn    = nl[276];
    s.near_intel_pact_flags_fn     = nl[277];
    s.near_intel_get_level_fn      = nl[278];
    s.near_fed_intel_a_fn          = nl[279];
    s.near_fed_intel_b_fn          = nl[280];
    s.near_first_contact_lookup_fn = nl[281];
    s.near_any_owned_pop_group_fn  = nl[282];
    s.near_country_update_policies_fn = nl[283];
    s.near_make_rival_possible_fn  = nl[284];
    s.near_diplo_action_possible_fn = nl[285];
    s.near_count_mutual_pacts_fn   = nl[286];
    s.near_diplo_dist_factor_fn    = nl[287];
    s.near_mega_can_build_sys_fn   = nl[288];
    s.near_sb_comp_possible_fn     = nl[289];
    s.near_is_ai_trig_fn           = nl[290];
    s.near_has_tech_trig_fn        = nl[291];
    s.near_if_trig_fn              = nl[292];
    s.near_comp_db_get_tmpl_fn     = nl[293];
    s.near_create_mil_design_fn    = nl[294];
    s.near_init_ship_design_fn     = nl[295];
    s.near_pick_best_wep_fn        = nl[296];
    s.near_sector_bfs_exact_fn     = nl[297];
    s.near_sector_bfs_free_fn      = nl[298];
    s.near_galaxy_dijkstra_w_fn    = nl[299];
    s.near_galaxy_dijkstra_u_fn    = nl[300];
    s.near_planet_best_hab_fn      = nl[301];
    s.near_collect_col_species_fn  = nl[302];
    s.near_ship_set_design_fn      = nl[303];
    s.near_compset_clear_fn        = nl[304];
    s.near_diplo_fed_acc_fn        = nl[305];
    s.near_count_ally_rivals_fn    = nl[306];
    s.near_tech_check_potential_fn = nl[307];
    s.near_border_sdf_gen_fn       = nl[308];
    s.near_border_sdf_row_fn       = nl[309];
    s.near_border_field_pixel_fn   = nl[310];
    s.near_mega_can_afford_fn      = nl[311];
    s.near_mega_possible_fn        = nl[312];
    s.near_mega_ai_plan_fn         = nl[313];
    s.near_mega_ship_cands_fn      = nl[314];
    s.near_sb_size_allow_bldg_fn   = nl[315];
    s.near_sb_size_allow_mod_fn    = nl[316];
    s.near_sb_can_build_bldg_fn    = nl[317];
    s.near_cb_entry_isvalid_fn     = nl[318];
    s.near_country_has_claim_fn    = nl[319];
    s.near_any_rel_country_trig_fn = nl[320];
    s.near_any_country_trig_fn     = nl[321];
    s.near_mod_clear_parfor_fn     = nl[322];
    s.near_apply_spynet_mod_fn     = nl[323];
    s.near_intel_calc_max_fn       = nl[324];
    s.near_intel_calc_chg_fn       = nl[325];
    s.near_gamerule_eval_fn        = nl[326];
    s.near_mega_replicate_fn       = nl[327];
    s.near_mega_ai_weight_fn       = nl[328];
    s.near_army_type_allow_fn      = nl[329];
    s.near_border_intel_upd_fn     = nl[330];
    s.near_orbit_is_valid_wrap_fn  = nl[331];
    s.near_ship_size_upkeep_fn     = nl[332];
    s.near_econ_unit_clear_fn      = nl[333];
    s.near_econ_cat_trig_mod_fn    = nl[334];
    s.near_comp_design_pot_fn      = nl[335];
    s.near_strike_craft_upd_fn     = nl[336];
    s.near_strike_craft_mgr_upd    = nl[337];
    s.near_ship_repair_upd_fn      = nl[338];
    s.near_task_group_wait_fn      = nl[339];
    s.near_hyperlane_row_parfor_fn = nl[340];
    s.near_planet_daily_upd_fn     = nl[341];
    s.near_diplo_act_trig_fn       = nl[342];
    s.near_combat_fleets_upd_fn    = nl[343];
    s.near_map_graphics_upd_fn     = nl[344];
    s.near_entity_graphics_upd_fn  = nl[345];
    s.near_ingame_topbar_upd_fn    = nl[346];
    s.near_particle_mgr_upd_fn     = nl[347];
    s.near_entity_mgr_scene_upd_fn = nl[348];
    s.near_steam_upd_fn            = nl[349];
    s.near_steam_cloud_upd_fn      = nl[350];
    s.near_border_field_gen_fn     = nl[351];
    s.near_border_cc_build_fn      = nl[352];
    s.near_strike_craft_chunk_fn   = nl[353];
    s.near_parfor_worker_a7b8a0_fn = nl[354];
    s.near_country_ai_par_upd_fn   = nl[355];
    s.near_has_hyperlane_to_trig_fn = nl[356];
    s.near_hyperlane_allpairs_fn    = nl[357];
    s.near_gui_update_pos_fn        = nl[358];
    s.near_collect_valid_sys_fn     = nl[359];
    s.near_any_system_trig_fn       = nl[360];
    s.near_filter_sys_cands_fn      = nl[361];
    s.near_find_sys_fleet_act_fn    = nl[362];
    s.near_remove_all_districts_fn  = nl[363];
    s.near_varval_dtor                     = nl[364];
    s.near_clear_deferred_varval_mod_links = nl[365];

    uint32_t resolved_offs = 0u;
    if (s.off_task_impl)       ++resolved_offs;
    if (s.off_task_state)      ++resolved_offs;
    if (s.off_worker_prio)     ++resolved_offs;
    if (s.off_lane_scouting)   ++resolved_offs;
    if (s.off_lane_global_hdr) ++resolved_offs;
    if (s.off_present_vsync)   ++resolved_offs;
    s.struct_offsets_resolved = resolved_offs;
    return true;
}

bool SolveAllOnPeView(sig_engine::PeView& pe, ResolvedSigs& out) {
    out.pe_timestamp     = pe.timestamp;
    out.pe_size_of_image = pe.size_of_image;
    out.pe_checksum      = pe.checksum;
    out.auto_wildcard_rescued = 0u;
    g_standalone_aw_rescued.store(0u, std::memory_order_relaxed);

    // Build unified RIP-xref + imm32 + call-edge index once in parallel so all
    // string/IAT/caller/imm32 resolvers execute in O(log N).
    sig_engine::BuildUnifiedCodeIndex(pe, pe.allow_parallel);

    out.iat_heap_alloc       = pe.ResolveIatSlot("kernel32.dll", "HeapAlloc");
    out.iat_heap_free        = pe.ResolveIatSlot("kernel32.dll", "HeapFree");
    out.iat_heap_realloc     = pe.ResolveIatSlot("kernel32.dll", "HeapReAlloc");
    out.iat_heap_size        = pe.ResolveIatSlot("kernel32.dll", "HeapSize");
    out.iat_switch_to_thread = pe.ResolveIatSlot("kernel32.dll", "SwitchToThread");
    out.iat_qpc              = pe.ResolveIatSlot("kernel32.dll", "QueryPerformanceCounter");
    out.iat_qpf              = pe.ResolveIatSlot("kernel32.dll", "QueryPerformanceFrequency");
    out.iat_d3d_compile      = pe.ResolveIatSlot("d3dcompiler_47.dll", "D3DCompile");
    out.iat_get_dblclick     = pe.ResolveIatSlot("user32.dll", "GetDoubleClickTime");

    ResolveExportPrefix(pe, "PHYSFS_freezeConfig", out.rva_physfs_freeze_config);
    ResolveExportPrefix(pe, "PHYSFS_setBuffer",    out.rva_physfs_set_buffer);
    ResolveExportPrefix(pe, "PHYSFS_fileLength",   out.rva_physfs_file_length);

    // Core simulation & frame anchors ("DailyUpdate" has 18 LEA xrefs all inside CGameState::DailyUpdate)
    static constexpr char kDailyUpdateStr[] = "DailyUpdate";
    out.rva_daily_update      = ResolveUniqueStringFn(pe, kDailyUpdateStr, sizeof(kDailyUpdateStr) - 1u, true);
    out.rva_swapchain_present = ResolveSwapChainPresent(pe, out.off_present_vsync);

    out.rva_task_wait = ResolveTaskWait(pe, out.off_task_impl, out.off_task_state);
    ResolveThreadPoolCluster(pe, out);

    ResolveDeadStoreQpcSites(pe, out);

    ResolveModifierAndEconCluster(pe, out);

    ResolveTriggerCluster(pe, out);

    ResolveZlibCluster(pe, out);

    // Extended hotspots (PhysFS neg-cache, RegisterModDef, TwinEcon1e5, atomics, CLog, asset spinlock)
    ResolveExtendedHotspots(pe, out);
    {
        ParallelRawAobCache aob_cache;
        auto scratch_out = std::make_unique<ResolvedSigs>(out);
        ResolveExtendedLateCluster(pe, *scratch_out, aob_cache, true);
        aob_cache.ScanParallel(pe);
        ResolveExtendedLateCluster(pe, out, aob_cache, false);
        out.auto_wildcard_rescued += aob_cache.auto_wildcard_rescued;
    }
    ResolveRemoveAllDistrictsGuard(pe, out);
    ResolveMapIconPruneClones(pe, out);
    ResolveVarValUafGuard(pe, out);
    ResolveParForGrainSites(pe, out);
    out.auto_wildcard_rescued += g_standalone_aw_rescued.load(std::memory_order_relaxed);

    uint32_t off_cnt = 0u;
    if (out.off_task_impl)       ++off_cnt;
    if (out.off_task_state)      ++off_cnt;
    if (out.off_worker_prio)     ++off_cnt;
    if (out.off_lane_scouting)   ++off_cnt;
    if (out.off_lane_global_hdr) ++off_cnt;
    if (out.off_present_vsync)   ++off_cnt;
    out.struct_offsets_resolved = off_cnt;

    if (out.rva_daily_update)          out.near_daily_update          = ComputeSafeHookLen(pe, out.rva_daily_update);
    if (out.rva_swapchain_present)     out.near_swapchain_present     = ComputeSafeHookLen(pe, out.rva_swapchain_present);
    if (out.rva_task_wait)             out.near_task_wait             = ComputeSafeHookLen(pe, out.rva_task_wait);
    if (out.rva_worker_try_pop)        out.near_worker_try_pop        = ComputeSafeHookLen(pe, out.rva_worker_try_pop);
    if (out.rva_worker_entry)          out.near_worker_entry          = ComputeSafeHookLen(pe, out.rva_worker_entry);
    if (out.rva_task_add_workers)      out.near_task_add_workers      = ComputeSafeHookLen(pe, out.rva_task_add_workers);
    if (out.rva_modifier_get_value)    out.near_modifier_get_value    = ComputeSafeHookLen(pe, out.rva_modifier_get_value);
    if (out.rva_econ_mod_1e5)          out.near_econ_mod_1e5          = ComputeSafeHookLen(pe, out.rva_econ_mod_1e5);
    if (out.rva_moddef_read_member)    out.near_moddef_read_member    = ComputeSafeHookLen(pe, out.rva_moddef_read_member);
    if (out.rva_robin_hood_192_find)   out.near_robin_hood_192_find   = ComputeSafeHookLen(pe, out.rva_robin_hood_192_find);
    if (out.rva_trigger_eval_profiled) out.near_trigger_eval_profiled = ComputeSafeHookLen(pe, out.rva_trigger_eval_profiled);
    if (out.rva_and_trigger_eval)      out.near_and_trigger_eval      = ComputeSafeHookLen(pe, out.rva_and_trigger_eval);
    if (out.rva_or_trigger_eval)       out.near_or_trigger_eval       = ComputeSafeHookLen(pe, out.rva_or_trigger_eval);
    if (out.rva_nor_trigger_eval)      out.near_nor_trigger_eval      = ComputeSafeHookLen(pe, out.rva_nor_trigger_eval);
    if (out.rva_physfs_open_read)      out.near_physfs_open_read      = ComputeSafeHookLen(pe, out.rva_physfs_open_read);
    if (out.rva_physfs_platform_stat)  out.near_physfs_platform_stat  = ComputeSafeHookLen(pe, out.rva_physfs_platform_stat);
    if (out.rva_mtth_eval)             out.near_mtth_eval             = ComputeSafeHookLen(pe, out.rva_mtth_eval);
    if (out.rva_cmod_keys_push)        out.near_cmod_keys_push        = ComputeSafeHookLen(pe, out.rva_cmod_keys_push);
    if (out.rva_cmod_add_single)       out.near_cmod_add_single       = ComputeSafeHookLen(pe, out.rva_cmod_add_single);
    if (out.rva_cmod_add_scaled)       out.near_cmod_add_scaled       = ComputeSafeHookLen(pe, out.rva_cmod_add_scaled);
    if (out.rva_deferred_ref_remove)     out.near_deferred_ref_remove   = ComputeSafeHookLen(pe, out.rva_deferred_ref_remove);
    if (out.rva_deferred_ref_insert)     out.near_deferred_ref_insert   = ComputeSafeHookLen(pe, out.rva_deferred_ref_insert);
    if (out.rva_mtth_eval_list)          out.near_mtth_eval_list        = ComputeSafeHookLen(pe, out.rva_mtth_eval_list);
    if (out.rva_find_mod_id_by_tok)      out.near_find_mod_id_by_tok    = ComputeSafeHookLen(pe, out.rva_find_mod_id_by_tok);
    if (out.rva_mod_contains_name)       out.near_mod_contains_name     = ComputeSafeHookLen(pe, out.rva_mod_contains_name);
    if (out.rva_static_mod_find_by_name) out.near_static_mod_find_name  = ComputeSafeHookLen(pe, out.rva_static_mod_find_by_name);
    if (out.rva_static_mod_find_ref_a)   out.near_static_mod_find_ref_a = ComputeSafeHookLen(pe, out.rva_static_mod_find_ref_a);
    if (out.rva_static_mod_find_ref_b)   out.near_static_mod_find_ref_b = ComputeSafeHookLen(pe, out.rva_static_mod_find_ref_b);
    if (out.rva_hyperlane_astar)         out.near_hyperlane_astar       = ComputeSafeHookLen(pe, out.rva_hyperlane_astar);
    if (out.rva_tech_can_research)       out.near_tech_can_research     = ComputeSafeHookLen(pe, out.rva_tech_can_research);
    if (out.rva_sys_access_update)       out.near_sys_access_update     = ComputeSafeHookLen(pe, out.rva_sys_access_update);
    if (out.rva_smooth_rot_fn)           out.near_smooth_rot            = ComputeSafeHookLen(pe, out.rva_smooth_rot_fn);
    if (out.rva_dirty_hashset_merge)     out.near_dirty_hashset_merge   = ComputeSafeHookLen(pe, out.rva_dirty_hashset_merge);
    if (out.rva_country_rel_lookup)      out.near_country_rel_lookup    = ComputeSafeHookLen(pe, out.rva_country_rel_lookup);
    if (out.rva_shipsize_get_mod_val)    out.near_shipsize_get_mod_val  = ComputeSafeHookLen(pe, out.rva_shipsize_get_mod_val);
    if (out.rva_check_aura_changes)      out.near_check_aura_changes    = ComputeSafeHookLen(pe, out.rva_check_aura_changes);
    if (out.rva_cmod_add_modifier)       out.near_cmod_add_modifier     = ComputeSafeHookLen(pe, out.rva_cmod_add_modifier);
    if (out.rva_econ_mod_twin)           out.near_econ_mod_twin         = ComputeSafeHookLen(pe, out.rva_econ_mod_twin);
    if (out.rva_rebuild_designs)         out.near_rebuild_designs       = ComputeSafeHookLen(pe, out.rva_rebuild_designs);
    if (out.rva_comp_eval_ai_weight)     out.near_comp_eval_ai_weight   = ComputeSafeHookLen(pe, out.rva_comp_eval_ai_weight);
    if (out.rva_comp_has_prereqs)        out.near_comp_has_prereqs      = ComputeSafeHookLen(pe, out.rva_comp_has_prereqs);
    if (out.rva_cansee_sys_fn)           out.near_cansee_sys_fn         = ComputeSafeHookLen(pe, out.rva_cansee_sys_fn);
    if (out.rva_get_sys_intel_fn)        out.near_get_sys_intel_fn      = ComputeSafeHookLen(pe, out.rva_get_sys_intel_fn);
    if (out.rva_ship_wep_hangar_fn)      out.near_ship_wep_hangar_fn    = ComputeSafeHookLen(pe, out.rva_ship_wep_hangar_fn);
    if (out.rva_cmod_copy_scaled_fn)     out.near_cmod_copy_scaled_fn   = ComputeSafeHookLen(pe, out.rva_cmod_copy_scaled_fn);
    if (out.rva_get_opinion_of_fn)       out.near_get_opinion_of_fn     = ComputeSafeHookLen(pe, out.rva_get_opinion_of_fn);
    if (out.rva_mmh3_oneshot_fn)         out.near_mmh3_oneshot_fn       = ComputeSafeHookLen(pe, out.rva_mmh3_oneshot_fn);
    if (out.rva_sin_taylor_fn)           out.near_sin_taylor_fn         = ComputeSafeHookLen(pe, out.rva_sin_taylor_fn);
    if (out.rva_fc_update_fn)            out.near_fc_update_fn          = ComputeSafeHookLen(pe, out.rva_fc_update_fn);
    if (out.rva_fc_center_fn)            out.near_fc_center_fn          = ComputeSafeHookLen(pe, out.rva_fc_center_fn);
    if (out.rva_orbit_is_valid_fn)       out.near_orbit_is_valid_fn       = ComputeSafeHookLen(pe, out.rva_orbit_is_valid_fn);
    if (out.rva_fleet_mov_entry_fn)      out.near_fleet_mov_entry_fn      = ComputeSafeHookLen(pe, out.rva_fleet_mov_entry_fn);
    if (out.rva_arr2d_copy_fn)           out.near_arr2d_copy_fn           = ComputeSafeHookLen(pe, out.rva_arr2d_copy_fn);
    if (out.rva_worker_wake)             out.near_worker_wake             = ComputeSafeHookLen(pe, out.rva_worker_wake);
    if (out.rva_check_mod_val_trig_fn)   out.near_check_mod_val_trig_fn   = ComputeSafeHookLen(pe, out.rva_check_mod_val_trig_fn);
    if (out.rva_cmod_children_clear_fn)  out.near_cmod_children_clear_fn  = ComputeSafeHookLen(pe, out.rva_cmod_children_clear_fn);
    if (out.rva_cmod_children_copy_fn)   out.near_cmod_children_copy_fn   = ComputeSafeHookLen(pe, out.rva_cmod_children_copy_fn);
    if (out.rva_expand_sensor_bfs_fn)    out.near_expand_sensor_bfs_fn    = ComputeSafeHookLen(pe, out.rva_expand_sensor_bfs_fn);
    if (out.rva_tech_can_res_full_fn)    out.near_tech_can_res_full_fn    = ComputeSafeHookLen(pe, out.rva_tech_can_res_full_fn);
    if (out.rva_memfile_write_fn)        out.near_memfile_write_fn        = ComputeSafeHookLen(pe, out.rva_memfile_write_fn);
    if (out.rva_vec2_div_assign_fn)      out.near_vec2_div_assign_fn      = ComputeSafeHookLen(pe, out.rva_vec2_div_assign_fn);
    if (out.rva_event_scope_isvalid_fn)  out.near_event_scope_isvalid_fn  = ComputeSafeHookLen(pe, out.rva_event_scope_isvalid_fn);
    if (out.rva_event_scope_copyctor_fn) out.near_event_scope_copyctor_fn = ComputeSafeHookLen(pe, out.rva_event_scope_copyctor_fn);
    if (out.rva_has_full_sensor_fn)      out.near_has_full_sensor_fn      = ComputeSafeHookLen(pe, out.rva_has_full_sensor_fn);
    if (out.rva_parfor_mt_pump_fn)       out.near_parfor_mt_pump_fn       = ComputeSafeHookLen(pe, out.rva_parfor_mt_pump_fn);
    if (out.rva_add_econ_scaled_fn)      out.near_add_econ_scaled_fn      = ComputeSafeHookLen(pe, out.rva_add_econ_scaled_fn);
    if (out.rva_strip_cr_fn)             out.near_strip_cr_fn             = ComputeSafeHookLen(pe, out.rva_strip_cr_fn);
    if (out.rva_lexer_next_token_fn)     out.near_lexer_next_token_fn     = ComputeSafeHookLen(pe, out.rva_lexer_next_token_fn);
    if (out.rva_toktable_lookup_fn)      out.near_toktable_lookup_fn      = ComputeSafeHookLen(pe, out.rva_toktable_lookup_fn);
    if (out.rva_writer_indent_fn)        out.near_writer_indent_fn        = ComputeSafeHookLen(pe, out.rva_writer_indent_fn);
    if (out.rva_writer_kw_tok_fn)        out.near_writer_kw_tok_fn        = ComputeSafeHookLen(pe, out.rva_writer_kw_tok_fn);
    if (out.rva_writer_int32_fn)         out.near_writer_int32_fn         = ComputeSafeHookLen(pe, out.rva_writer_int32_fn);
    if (out.rva_writer_uint32_fn)        out.near_writer_uint32_fn        = ComputeSafeHookLen(pe, out.rva_writer_uint32_fn);
    if (out.rva_writer_int64_fn)         out.near_writer_int64_fn         = ComputeSafeHookLen(pe, out.rva_writer_int64_fn);
    if (out.rva_writer_uint64_fn)        out.near_writer_uint64_fn        = ComputeSafeHookLen(pe, out.rva_writer_uint64_fn);
    if (out.rva_writer_fixedq15_fn)      out.near_writer_fixedq15_fn      = ComputeSafeHookLen(pe, out.rva_writer_fixedq15_fn);
    if (out.rva_writer_bool_fn)          out.near_writer_bool_fn          = ComputeSafeHookLen(pe, out.rva_writer_bool_fn);
    if (out.rva_tok_from_fixed_fn)       out.near_tok_from_fixed_fn       = ComputeSafeHookLen(pe, out.rva_tok_from_fixed_fn);
    if (out.rva_writer_fixed1e5_fn)      out.near_writer_fixed1e5_fn      = ComputeSafeHookLen(pe, out.rva_writer_fixed1e5_fn);
    if (out.rva_writer_string_fn)        out.near_writer_string_fn        = ComputeSafeHookLen(pe, out.rva_writer_string_fn);
    if (out.rva_tok_get_fixed_fn)        out.near_tok_get_fixed_fn        = ComputeSafeHookLen(pe, out.rva_tok_get_fixed_fn);
    if (out.rva_tok_get_bool_fn)         out.near_tok_get_bool_fn         = ComputeSafeHookLen(pe, out.rva_tok_get_bool_fn);
    if (out.rva_reader_get_tok_fn)       out.near_reader_get_tok_fn       = ComputeSafeHookLen(pe, out.rva_reader_get_tok_fn);
    if (out.rva_modnode_inval_dep_fn)    out.near_modnode_inval_dep_fn    = ComputeSafeHookLen(pe, out.rva_modnode_inval_dep_fn);
    if (out.rva_modsys_mark_dirty_fn)    out.near_modsys_mark_dirty_fn    = ComputeSafeHookLen(pe, out.rva_modsys_mark_dirty_fn);
    if (out.rva_varval_get_int_fn)       out.near_varval_get_int_fn       = ComputeSafeHookLen(pe, out.rva_varval_get_int_fn);
    if (out.rva_varval_get_fixed_fn)     out.near_varval_get_fixed_fn     = ComputeSafeHookLen(pe, out.rva_varval_get_fixed_fn);
    if (out.rva_varval_check_3b40_fn)    out.near_varval_check_3b40_fn    = ComputeSafeHookLen(pe, out.rva_varval_check_3b40_fn);
    if (out.rva_varval_get_fixed2_fn)    out.near_varval_get_fixed2_fn    = ComputeSafeHookLen(pe, out.rva_varval_get_fixed2_fn);
    if (out.rva_varval_has_scope_fn)     out.near_varval_has_scope_fn     = ComputeSafeHookLen(pe, out.rva_varval_has_scope_fn);
    if (out.rva_smallarr_saved_dtor_fn)  out.near_smallarr_saved_dtor_fn  = ComputeSafeHookLen(pe, out.rva_smallarr_saved_dtor_fn);
    if (out.rva_event_scope_dtor_fn)     out.near_event_scope_dtor_fn     = ComputeSafeHookLen(pe, out.rva_event_scope_dtor_fn);
    if (out.rva_event_scope_assign_fn)   out.near_event_scope_assign_fn   = ComputeSafeHookLen(pe, out.rva_event_scope_assign_fn);
    if (out.rva_event_scope_defctor_fn)  out.near_event_scope_defctor_fn  = ComputeSafeHookLen(pe, out.rva_event_scope_defctor_fn);
    if (out.rva_event_scope_seedctor_fn) out.near_event_scope_seedctor_fn = ComputeSafeHookLen(pe, out.rva_event_scope_seedctor_fn);
    if (out.rva_galaxy_clear_dist_fn)    out.near_galaxy_clear_dist_fn    = ComputeSafeHookLen(pe, out.rva_galaxy_clear_dist_fn);
    if (out.rva_galaxy_get_dist1_fn)     out.near_galaxy_get_dist1_fn     = ComputeSafeHookLen(pe, out.rva_galaxy_get_dist1_fn);
    if (out.rva_galaxy_get_dist2_fn)     out.near_galaxy_get_dist2_fn     = ComputeSafeHookLen(pe, out.rva_galaxy_get_dist2_fn);
    if (out.rva_galaxy_get_dist3_fn)     out.near_galaxy_get_dist3_fn     = ComputeSafeHookLen(pe, out.rva_galaxy_get_dist3_fn);
    if (out.rva_galaxy_get_dist4_fn)     out.near_galaxy_get_dist4_fn     = ComputeSafeHookLen(pe, out.rva_galaxy_get_dist4_fn);
    if (out.rva_hyperlane_edge_cost_fn)  out.near_hyperlane_edge_cost_fn  = ComputeSafeHookLen(pe, out.rva_hyperlane_edge_cost_fn);
    if (out.rva_pop_count_to_scale_fn)   out.near_pop_count_to_scale_fn   = ComputeSafeHookLen(pe, out.rva_pop_count_to_scale_fn);
    if (out.rva_workforce_to_scale_fn)   out.near_workforce_to_scale_fn   = ComputeSafeHookLen(pe, out.rva_workforce_to_scale_fn);
    if (out.rva_calc_combat_wep_mods_fn) out.near_calc_combat_wep_mods_fn = ComputeSafeHookLen(pe, out.rva_calc_combat_wep_mods_fn);
    if (out.rva_get_dmg_red_mods_fn)     out.near_get_dmg_red_mods_fn     = ComputeSafeHookLen(pe, out.rva_get_dmg_red_mods_fn);
    if (out.rva_event_scope_getowner_fn) out.near_event_scope_getowner_fn = ComputeSafeHookLen(pe, out.rva_event_scope_getowner_fn);
    if (out.rva_arr2e_clear_fn)          out.near_arr2e_clear_fn          = ComputeSafeHookLen(pe, out.rva_arr2e_clear_fn);
    if (out.rva_loc_db_find_fn)          out.near_loc_db_find_fn          = ComputeSafeHookLen(pe, out.rva_loc_db_find_fn);
    if (out.rva_gui_find_child_fn)       out.near_gui_find_child_fn       = ComputeSafeHookLen(pe, out.rva_gui_find_child_fn);
    if (out.rva_writer_key_eq_fn)        out.near_writer_key_eq_fn        = ComputeSafeHookLen(pe, out.rva_writer_key_eq_fn);
    if (out.rva_writer_str_tok_fn)       out.near_writer_str_tok_fn       = ComputeSafeHookLen(pe, out.rva_writer_str_tok_fn);
    if (out.rva_reader_get_int_fn)       out.near_reader_get_int_fn       = ComputeSafeHookLen(pe, out.rva_reader_get_int_fn);
    if (out.rva_reader_get_float_fn)     out.near_reader_get_float_fn     = ComputeSafeHookLen(pe, out.rva_reader_get_float_fn);
    if (out.rva_reader_get_uint_fn)      out.near_reader_get_uint_fn      = ComputeSafeHookLen(pe, out.rva_reader_get_uint_fn);
    if (out.rva_reader_next_stmt_fn)     out.near_reader_next_stmt_fn     = ComputeSafeHookLen(pe, out.rva_reader_next_stmt_fn);
    if (out.rva_reader_get_string_fn)    out.near_reader_get_string_fn    = ComputeSafeHookLen(pe, out.rva_reader_get_string_fn);
    if (out.rva_writer_open_blk_fn)      out.near_writer_open_blk_fn      = ComputeSafeHookLen(pe, out.rva_writer_open_blk_fn);
    if (out.rva_writer_close_blk_fn)     out.near_writer_close_blk_fn     = ComputeSafeHookLen(pe, out.rva_writer_close_blk_fn);
    if (out.rva_writer_fixed_fn)         out.near_writer_fixed_fn         = ComputeSafeHookLen(pe, out.rva_writer_fixed_fn);
    if (out.rva_writer_float_fn)         out.near_writer_float_fn         = ComputeSafeHookLen(pe, out.rva_writer_float_fn);
    if (out.rva_reader_float_arr_fn)     out.near_reader_float_arr_fn     = ComputeSafeHookLen(pe, out.rva_reader_float_arr_fn);
    if (out.rva_reader_int_arr_fn)       out.near_reader_int_arr_fn       = ComputeSafeHookLen(pe, out.rva_reader_int_arr_fn);
    if (out.rva_reader_uint_arr_fn)      out.near_reader_uint_arr_fn      = ComputeSafeHookLen(pe, out.rva_reader_uint_arr_fn);
    if (out.rva_fixed_from_str_fn)       out.near_fixed_from_str_fn       = ComputeSafeHookLen(pe, out.rva_fixed_from_str_fn);
    if (out.rva_reader_get_fixed_fn)     out.near_reader_get_fixed_fn     = ComputeSafeHookLen(pe, out.rva_reader_get_fixed_fn);
    if (out.rva_bin_lexer_next_fn)       out.near_bin_lexer_next_fn       = ComputeSafeHookLen(pe, out.rva_bin_lexer_next_fn);
    if (out.rva_writer_token_fn)         out.near_writer_token_fn         = ComputeSafeHookLen(pe, out.rva_writer_token_fn);
    if (out.rva_is_time_to_render_fn)    out.near_is_time_to_render_fn    = ComputeSafeHookLen(pe, out.rva_is_time_to_render_fn);
    if (out.rva_app_do_render_fn)        out.near_app_do_render_fn        = ComputeSafeHookLen(pe, out.rva_app_do_render_fn);
    if (out.rva_gui_handle_input_fn)     out.near_gui_handle_input_fn     = ComputeSafeHookLen(pe, out.rva_gui_handle_input_fn);
    if (out.rva_ingame_mapicons_fn)      out.near_ingame_mapicons_fn      = ComputeSafeHookLen(pe, out.rva_ingame_mapicons_fn);
    if (out.rva_ingame_uigrid_fn)        out.near_ingame_uigrid_fn        = ComputeSafeHookLen(pe, out.rva_ingame_uigrid_fn);
    if (out.rva_timer_ctor_fn)           out.near_timer_ctor_fn           = ComputeSafeHookLen(pe, out.rva_timer_ctor_fn);
    if (out.rva_timer_dtor_fn)           out.near_timer_dtor_fn           = ComputeSafeHookLen(pe, out.rva_timer_dtor_fn);
    if (out.rva_btneff_potential_fn)     out.near_btneff_potential_fn     = ComputeSafeHookLen(pe, out.rva_btneff_potential_fn);
    if (out.rva_gui_is_parent_vis_fn)    out.near_gui_is_parent_vis_fn    = ComputeSafeHookLen(pe, out.rva_gui_is_parent_vis_fn);
    if (out.rva_aura_scratch_clear_fn)   out.near_aura_scratch_clear_fn   = ComputeSafeHookLen(pe, out.rva_aura_scratch_clear_fn);
    if (out.rva_aura_scratch_resize_fn)  out.near_aura_scratch_resize_fn  = ComputeSafeHookLen(pe, out.rva_aura_scratch_resize_fn);
    if (out.rva_aura_parfor_fn)          out.near_aura_parfor_fn          = ComputeSafeHookLen(pe, out.rva_aura_parfor_fn);
    if (out.rva_collect_aura_sources_fn) out.near_collect_aura_sources_fn = ComputeSafeHookLen(pe, out.rva_collect_aura_sources_fn);
    if (out.rva_get_graph_pos_fn)        out.near_get_graph_pos_fn        = ComputeSafeHookLen(pe, out.rva_get_graph_pos_fn);
    if (out.rva_graph_pos_loop_fn)       out.near_graph_pos_loop_fn       = ComputeSafeHookLen(pe, out.rva_graph_pos_loop_fn);
    if (out.rva_get_entities_in_scenes_fn) out.near_get_entities_in_scenes_fn = ComputeSafeHookLen(pe, out.rva_get_entities_in_scenes_fn);
    if (out.rva_mapicon_update_fn)       out.near_mapicon_update_fn       = ComputeSafeHookLen(pe, out.rva_mapicon_update_fn);
    if (out.rva_mapicon_worker_fn)       out.near_mapicon_worker_fn       = ComputeSafeHookLen(pe, out.rva_mapicon_worker_fn);
    if (out.rva_eigen_assert_store_fn)   out.near_eigen_assert_store_fn   = ComputeSafeHookLen(pe, out.rva_eigen_assert_store_fn);
    if (out.rva_quat_slerp_fn)           out.near_quat_slerp_fn           = ComputeSafeHookLen(pe, out.rva_quat_slerp_fn);
    if (out.rva_opmod_eval_trig_fn)      out.near_opmod_eval_trig_fn      = ComputeSafeHookLen(pe, out.rva_opmod_eval_trig_fn);
    if (out.rva_cb_potential_fn)         out.near_cb_potential_fn         = ComputeSafeHookLen(pe, out.rva_cb_potential_fn);
    if (out.rva_cb_isvalid_fn)           out.near_cb_isvalid_fn           = ComputeSafeHookLen(pe, out.rva_cb_isvalid_fn);
    if (out.rva_dec_potential_fn)        out.near_dec_potential_fn        = ComputeSafeHookLen(pe, out.rva_dec_potential_fn);
    if (out.rva_vis_fleets_fn)           out.near_vis_fleets_fn           = ComputeSafeHookLen(pe, out.rva_vis_fleets_fn);
    if (out.rva_vis_fleets_parfor_fn)    out.near_vis_fleets_parfor_fn    = ComputeSafeHookLen(pe, out.rva_vis_fleets_parfor_fn);
    if (out.rva_scope_change_eval_fn)    out.near_scope_change_eval_fn    = ComputeSafeHookLen(pe, out.rva_scope_change_eval_fn);
    if (out.rva_resolve_scope_link_fn)   out.near_resolve_scope_link_fn   = ComputeSafeHookLen(pe, out.rva_resolve_scope_link_fn);
    if (out.rva_ship_mov_par_fn)         out.near_ship_mov_par_fn         = ComputeSafeHookLen(pe, out.rva_ship_mov_par_fn);
    if (out.rva_ship_mov_worker_fn)      out.near_ship_mov_worker_fn      = ComputeSafeHookLen(pe, out.rva_ship_mov_worker_fn);
    if (out.rva_upd_sys_intel_fn)        out.near_upd_sys_intel_fn        = ComputeSafeHookLen(pe, out.rva_upd_sys_intel_fn);
    if (out.rva_has_known_obj_fn)        out.near_has_known_obj_fn        = ComputeSafeHookLen(pe, out.rva_has_known_obj_fn);
    if (out.rva_collect_known_rel_ids_fn) out.near_collect_known_rel_ids_fn = ComputeSafeHookLen(pe, out.rva_collect_known_rel_ids_fn);
    if (out.rva_ship_upd_regen_fn)       out.near_ship_upd_regen_fn       = ComputeSafeHookLen(pe, out.rva_ship_upd_regen_fn);
    if (out.rva_get_spy_network_fn)      out.near_get_spy_network_fn      = ComputeSafeHookLen(pe, out.rva_get_spy_network_fn);
    if (out.rva_has_valid_starbase_fn)   out.near_has_valid_starbase_fn   = ComputeSafeHookLen(pe, out.rva_has_valid_starbase_fn);
    if (out.rva_modnode_add_dep_fn)      out.near_modnode_add_dep_fn      = ComputeSafeHookLen(pe, out.rva_modnode_add_dep_fn);
    if (out.rva_cloak_det_lookup_fn)     out.near_cloak_det_lookup_fn     = ComputeSafeHookLen(pe, out.rva_cloak_det_lookup_fn);
    if (out.rva_log_error_fn)            out.near_log_error_fn            = ComputeSafeHookLen(pe, out.rva_log_error_fn);
    if (out.rva_dec_is_allowed_fn)       out.near_dec_is_allowed_fn       = ComputeSafeHookLen(pe, out.rva_dec_is_allowed_fn);
    if (out.rva_ship_autofill_design_fn) out.near_ship_autofill_design_fn = ComputeSafeHookLen(pe, out.rva_ship_autofill_design_fn);
    if (out.rva_tok_get_or_create_fn)    out.near_tok_get_or_create_fn    = ComputeSafeHookLen(pe, out.rva_tok_get_or_create_fn);
    if (out.rva_focus_daily_upd_fn)      out.near_focus_daily_upd_fn      = ComputeSafeHookLen(pe, out.rva_focus_daily_upd_fn);
    if (out.rva_focus_finish_card_fn)    out.near_focus_finish_card_fn    = ComputeSafeHookLen(pe, out.rva_focus_finish_card_fn);
    if (out.rva_focus_refresh_cards_fn)  out.near_focus_refresh_cards_fn  = ComputeSafeHookLen(pe, out.rva_focus_refresh_cards_fn);
    if (out.rva_ai_strat_war_fn)         out.near_ai_strat_war_fn         = ComputeSafeHookLen(pe, out.rva_ai_strat_war_fn);
    if (out.rva_count_pop_group_fn)      out.near_count_pop_group_fn      = ComputeSafeHookLen(pe, out.rva_count_pop_group_fn);
    if (out.rva_collect_pop_groups_fn)   out.near_collect_pop_groups_fn   = ComputeSafeHookLen(pe, out.rva_collect_pop_groups_fn);
    if (out.rva_fastfwd_render_fn)       out.near_fastfwd_render_fn       = ComputeSafeHookLen(pe, out.rva_fastfwd_render_fn);
    if (out.rva_num_researchable_techs_fn) out.near_num_researchable_techs_fn = ComputeSafeHookLen(pe, out.rva_num_researchable_techs_fn);
    if (out.rva_any_galaxy_planet_fn)    out.near_any_galaxy_planet_fn    = ComputeSafeHookLen(pe, out.rva_any_galaxy_planet_fn);
    if (out.rva_has_modifier_trig_fn)    out.near_has_modifier_trig_fn    = ComputeSafeHookLen(pe, out.rva_has_modifier_trig_fn);
    if (out.rva_resolve_scobj_fn)        out.near_resolve_scobj_fn        = ComputeSafeHookLen(pe, out.rva_resolve_scobj_fn);
    if (out.rva_rules_has_borders_fn)    out.near_rules_has_borders_fn    = ComputeSafeHookLen(pe, out.rva_rules_has_borders_fn);
    if (out.rva_rules_uncapped_hab_fn)   out.near_rules_uncapped_hab_fn   = ComputeSafeHookLen(pe, out.rva_rules_uncapped_hab_fn);
    if (out.rva_rules_follow_ideo_fn)    out.near_rules_follow_ideo_fn    = ComputeSafeHookLen(pe, out.rva_rules_follow_ideo_fn);
    if (out.rva_upd_sys_vis_fn)          out.near_upd_sys_vis_fn          = ComputeSafeHookLen(pe, out.rva_upd_sys_vis_fn);
    if (out.rva_fleet_combat_check_fn)   out.near_fleet_combat_check_fn   = ComputeSafeHookLen(pe, out.rva_fleet_combat_check_fn);
    if (out.rva_tech_has_prereqs_fn)     out.near_tech_has_prereqs_fn     = ComputeSafeHookLen(pe, out.rva_tech_has_prereqs_fn);
    if (out.rva_has_valid_civic_trig_fn) out.near_has_valid_civic_trig_fn = ComputeSafeHookLen(pe, out.rva_has_valid_civic_trig_fn);
    if (out.rva_has_trait_a_trig_fn)     out.near_has_trait_a_trig_fn     = ComputeSafeHookLen(pe, out.rva_has_trait_a_trig_fn);
    if (out.rva_has_trait_b_trig_fn)     out.near_has_trait_b_trig_fn     = ComputeSafeHookLen(pe, out.rva_has_trait_b_trig_fn);
    if (out.rva_reconstruct_subpaths_fn) out.near_reconstruct_subpaths_fn = ComputeSafeHookLen(pe, out.rva_reconstruct_subpaths_fn);
    if (out.rva_has_hostile_fleet_fn)    out.near_has_hostile_fleet_fn    = ComputeSafeHookLen(pe, out.rva_has_hostile_fleet_fn);
    if (out.rva_needs_hull_regen_fn)     out.near_needs_hull_regen_fn     = ComputeSafeHookLen(pe, out.rva_needs_hull_regen_fn);
    if (out.rva_add_mod_scaled2_fn)      out.near_add_mod_scaled2_fn      = ComputeSafeHookLen(pe, out.rva_add_mod_scaled2_fn);
    if (out.rva_calc_speed_fn)           out.near_calc_speed_fn           = ComputeSafeHookLen(pe, out.rva_calc_speed_fn);
    if (out.rva_fleet_flag_scan_fn)      out.near_fleet_flag_scan_fn      = ComputeSafeHookLen(pe, out.rva_fleet_flag_scan_fn);
    if (out.rva_fleet_inactive_fn)       out.near_fleet_inactive_fn       = ComputeSafeHookLen(pe, out.rva_fleet_inactive_fn);
    if (out.rva_army_can_spawn_fn)       out.near_army_can_spawn_fn       = ComputeSafeHookLen(pe, out.rva_army_can_spawn_fn);
    if (out.rva_pop_mod_extract_fn)      out.near_pop_mod_extract_fn      = ComputeSafeHookLen(pe, out.rva_pop_mod_extract_fn);
    if (out.rva_opmod_eval_val_fn)       out.near_opmod_eval_val_fn       = ComputeSafeHookLen(pe, out.rva_opmod_eval_val_fn);
    if (out.rva_fc_update_m8_fn)         out.near_fc_update_m8_fn         = ComputeSafeHookLen(pe, out.rva_fc_update_m8_fn);
    if (out.rva_ai_par_update_fn)        out.near_ai_par_update_fn        = ComputeSafeHookLen(pe, out.rva_ai_par_update_fn);
    if (out.rva_arr_clear_zero_fn)       out.near_arr_clear_zero_fn       = ComputeSafeHookLen(pe, out.rva_arr_clear_zero_fn);
    if (out.rva_fleet_order_prog_fn)     out.near_fleet_order_prog_fn     = ComputeSafeHookLen(pe, out.rva_fleet_order_prog_fn);
    if (out.rva_mod_recalc_worker_fn)    out.near_mod_recalc_worker_fn    = ComputeSafeHookLen(pe, out.rva_mod_recalc_worker_fn);
    if (out.rva_pooled_mod_clone_fn)     out.near_pooled_mod_clone_fn     = ComputeSafeHookLen(pe, out.rva_pooled_mod_clone_fn);
    if (out.rva_calc_diplo_acc_fn)       out.near_calc_diplo_acc_fn       = ComputeSafeHookLen(pe, out.rva_calc_diplo_acc_fn);
    if (out.rva_diplo_res_agr_acc_fn)    out.near_diplo_res_agr_acc_fn    = ComputeSafeHookLen(pe, out.rva_diplo_res_agr_acc_fn);
    if (out.rva_diplo_def_pact_acc_fn)   out.near_diplo_def_pact_acc_fn   = ComputeSafeHookLen(pe, out.rva_diplo_def_pact_acc_fn);
    if (out.rva_diplo_other_acc_fn)      out.near_diplo_other_acc_fn      = ComputeSafeHookLen(pe, out.rva_diplo_other_acc_fn);
    if (out.rva_mod_dag_dispatch_fn)     out.near_mod_dag_dispatch_fn     = ComputeSafeHookLen(pe, out.rva_mod_dag_dispatch_fn);
    if (out.rva_fleet_mov_calc_fn)       out.near_fleet_mov_calc_fn       = ComputeSafeHookLen(pe, out.rva_fleet_mov_calc_fn);
    if (out.rva_fleet_apply_mov_fn)      out.near_fleet_apply_mov_fn      = ComputeSafeHookLen(pe, out.rva_fleet_apply_mov_fn);
    if (out.rva_cb_mgr_update_fn)        out.near_cb_mgr_update_fn        = ComputeSafeHookLen(pe, out.rva_cb_mgr_update_fn);
    if (out.rva_stargraph_findpath_fn)   out.near_stargraph_findpath_fn   = ComputeSafeHookLen(pe, out.rva_stargraph_findpath_fn);
    if (out.rva_ethic_country_attr_fn)   out.near_ethic_country_attr_fn   = ComputeSafeHookLen(pe, out.rva_ethic_country_attr_fn);
    if (out.rva_ship_upd_stats_fn)       out.near_ship_upd_stats_fn       = ComputeSafeHookLen(pe, out.rva_ship_upd_stats_fn);
    if (out.rva_ship_daily_repair_fn)    out.near_ship_daily_repair_fn    = ComputeSafeHookLen(pe, out.rva_ship_daily_repair_fn);
    if (out.rva_ship_wep_ratios_fn)      out.near_ship_wep_ratios_fn      = ComputeSafeHookLen(pe, out.rva_ship_wep_ratios_fn);
    if (out.rva_calc_hab_full_fn)        out.near_calc_hab_full_fn        = ComputeSafeHookLen(pe, out.rva_calc_hab_full_fn);
    if (out.rva_apply_hab_mods_fn)       out.near_apply_hab_mods_fn       = ComputeSafeHookLen(pe, out.rva_apply_hab_mods_fn);
    if (out.rva_pop_cat_upd_mods_fn)     out.near_pop_cat_upd_mods_fn     = ComputeSafeHookLen(pe, out.rva_pop_cat_upd_mods_fn);
    if (out.rva_collect_owned_spec_fn)   out.near_collect_owned_spec_fn   = ComputeSafeHookLen(pe, out.rva_collect_owned_spec_fn);
    if (out.rva_collect_planet_spec_fn)  out.near_collect_planet_spec_fn  = ComputeSafeHookLen(pe, out.rva_collect_planet_spec_fn);
    if (out.rva_bldg_trig_col_mod_fn)    out.near_bldg_trig_col_mod_fn    = ComputeSafeHookLen(pe, out.rva_bldg_trig_col_mod_fn);
    if (out.rva_zone_trig_col_mod_fn)    out.near_zone_trig_col_mod_fn    = ComputeSafeHookLen(pe, out.rva_zone_trig_col_mod_fn);
    if (out.rva_dist_trig_col_mod_fn)    out.near_dist_trig_col_mod_fn    = ComputeSafeHookLen(pe, out.rva_dist_trig_col_mod_fn);
    if (out.rva_planet_pop_cmp_fn)       out.near_planet_pop_cmp_fn       = ComputeSafeHookLen(pe, out.rva_planet_pop_cmp_fn);
    if (out.rva_timed_flags_tick_fn)     out.near_timed_flags_tick_fn     = ComputeSafeHookLen(pe, out.rva_timed_flags_tick_fn);
    if (out.rva_econ_add_trig_res_fn)    out.near_econ_add_trig_res_fn    = ComputeSafeHookLen(pe, out.rva_econ_add_trig_res_fn);
    if (out.rva_intel_from_pacts_fn)     out.near_intel_from_pacts_fn     = ComputeSafeHookLen(pe, out.rva_intel_from_pacts_fn);
    if (out.rva_any_species_trig_fn)     out.near_any_species_trig_fn     = ComputeSafeHookLen(pe, out.rva_any_species_trig_fn);
    if (out.rva_tech_prereq_isful_fn)    out.near_tech_prereq_isful_fn    = ComputeSafeHookLen(pe, out.rva_tech_prereq_isful_fn);
    if (out.rva_diplo_will_accept_fn)    out.near_diplo_will_accept_fn    = ComputeSafeHookLen(pe, out.rva_diplo_will_accept_fn);
    if (out.rva_count_mutual_rivals_fn)  out.near_count_mutual_rivals_fn  = ComputeSafeHookLen(pe, out.rva_count_mutual_rivals_fn);
    if (out.rva_is_country_type_trig_fn) out.near_is_country_type_trig_fn = ComputeSafeHookLen(pe, out.rva_is_country_type_trig_fn);
    if (out.rva_get_species_rights_fn)   out.near_get_species_rights_fn   = ComputeSafeHookLen(pe, out.rva_get_species_rights_fn);
    if (out.rva_exists_trig_eval_fn)     out.near_exists_trig_eval_fn     = ComputeSafeHookLen(pe, out.rva_exists_trig_eval_fn);
    if (out.rva_modnode_add_node_fn)     out.near_modnode_add_node_fn     = ComputeSafeHookLen(pe, out.rva_modnode_add_node_fn);
    if (out.rva_modnode_ensure_uptodate_fn) out.near_modnode_ensure_uptodate_fn = ComputeSafeHookLen(pe, out.rva_modnode_ensure_uptodate_fn);
    if (out.rva_collect_colonizable_sp_fn) out.near_collect_colonizable_sp_fn = ComputeSafeHookLen(pe, out.rva_collect_colonizable_sp_fn);
    if (out.rva_rh_u64_assign_fn)        out.near_rh_u64_assign_fn        = ComputeSafeHookLen(pe, out.rva_rh_u64_assign_fn);
    if (out.rva_pop_calc_happiness_fn)   out.near_pop_calc_happiness_fn   = ComputeSafeHookLen(pe, out.rva_pop_calc_happiness_fn);
    if (out.rva_pop_calc_mod16e_fn)      out.near_pop_calc_mod16e_fn      = ComputeSafeHookLen(pe, out.rva_pop_calc_mod16e_fn);
    if (out.rva_intel_entry_update_fn)   out.near_intel_entry_update_fn   = ComputeSafeHookLen(pe, out.rva_intel_entry_update_fn);
    if (out.rva_species_parent_or_self_fn) out.near_species_parent_or_self_fn = ComputeSafeHookLen(pe, out.rva_species_parent_or_self_fn);
    if (out.rva_is_dangerous_country_fn) out.near_is_dangerous_country_fn = ComputeSafeHookLen(pe, out.rva_is_dangerous_country_fn);
    if (out.rva_can_enter_sys_nav_fn)    out.near_can_enter_sys_nav_fn    = ComputeSafeHookLen(pe, out.rva_can_enter_sys_nav_fn);
    if (out.rva_is_dangerous_cached_fn)  out.near_is_dangerous_cached_fn  = ComputeSafeHookLen(pe, out.rva_is_dangerous_cached_fn);
    if (out.rva_res_is_visible_fn)       out.near_res_is_visible_fn       = ComputeSafeHookLen(pe, out.rva_res_is_visible_fn);
    if (out.rva_sensor_bfs2_fn)          out.near_sensor_bfs2_fn          = ComputeSafeHookLen(pe, out.rva_sensor_bfs2_fn);
    if (out.rva_sys_blocks_sensors_fn)   out.near_sys_blocks_sensors_fn   = ComputeSafeHookLen(pe, out.rva_sys_blocks_sensors_fn);
    if (out.rva_econ_tbl_reset_fn)       out.near_econ_tbl_reset_fn       = ComputeSafeHookLen(pe, out.rva_econ_tbl_reset_fn);
    if (out.rva_econ_tbl_add_fn)         out.near_econ_tbl_add_fn         = ComputeSafeHookLen(pe, out.rva_econ_tbl_add_fn);
    if (out.rva_econ_unit_net_fn)        out.near_econ_unit_net_fn        = ComputeSafeHookLen(pe, out.rva_econ_unit_net_fn);
    if (out.rva_upd_surveyed_sys_fn)     out.near_upd_surveyed_sys_fn     = ComputeSafeHookLen(pe, out.rva_upd_surveyed_sys_fn);
    if (out.rva_tick_timed_mods_fn)      out.near_tick_timed_mods_fn      = ComputeSafeHookLen(pe, out.rva_tick_timed_mods_fn);
    if (out.rva_tech_get_mod_fn)         out.near_tech_get_mod_fn         = ComputeSafeHookLen(pe, out.rva_tech_get_mod_fn);
    if (out.rva_border_add_sys_fn)       out.near_border_add_sys_fn       = ComputeSafeHookLen(pe, out.rva_border_add_sys_fn);
    if (out.rva_fleet_flagship_des_fn)   out.near_fleet_flagship_des_fn   = ComputeSafeHookLen(pe, out.rva_fleet_flagship_des_fn);
    if (out.rva_ai_enact_decs_fn)        out.near_ai_enact_decs_fn        = ComputeSafeHookLen(pe, out.rva_ai_enact_decs_fn);
    if (out.rva_ai_enact_dec_lambda_fn)  out.near_ai_enact_dec_lambda_fn  = ComputeSafeHookLen(pe, out.rva_ai_enact_dec_lambda_fn);
    if (out.rva_sb_comp_potential_fn)    out.near_sb_comp_potential_fn    = ComputeSafeHookLen(pe, out.rva_sb_comp_potential_fn);
    if (out.rva_mega_potential_fn)       out.near_mega_potential_fn       = ComputeSafeHookLen(pe, out.rva_mega_potential_fn);
    if (out.rva_resolve_dyn_flag_fn)     out.near_resolve_dyn_flag_fn     = ComputeSafeHookLen(pe, out.rva_resolve_dyn_flag_fn);
    if (out.rva_is_planet_class_trig_fn) out.near_is_planet_class_trig_fn = ComputeSafeHookLen(pe, out.rva_is_planet_class_trig_fn);
    if (out.rva_rand_gen_bulk_fn)        out.near_rand_gen_bulk_fn        = ComputeSafeHookLen(pe, out.rva_rand_gen_bulk_fn);
    if (out.rva_ship_combat_par_fn)      out.near_ship_combat_par_fn      = ComputeSafeHookLen(pe, out.rva_ship_combat_par_fn);
    if (out.rva_ship_combat_worker_fn)   out.near_ship_combat_worker_fn   = ComputeSafeHookLen(pe, out.rva_ship_combat_worker_fn);
    if (out.rva_ship_upd_combat_fn)      out.near_ship_upd_combat_fn      = ComputeSafeHookLen(pe, out.rva_ship_upd_combat_fn);
    if (out.rva_fc_find_worker_fn)       out.near_fc_find_worker_fn       = ComputeSafeHookLen(pe, out.rva_fc_find_worker_fn);
    if (out.rva_ship_aura_tick_fn)       out.near_ship_aura_tick_fn       = ComputeSafeHookLen(pe, out.rva_ship_aura_tick_fn);
    if (out.rva_aura_entry_get_fn)       out.near_aura_entry_get_fn       = ComputeSafeHookLen(pe, out.rva_aura_entry_get_fn);
    if (out.rva_tech_has_tier_fn)        out.near_tech_has_tier_fn        = ComputeSafeHookLen(pe, out.rva_tech_has_tier_fn);
    if (out.rva_pump_midtick_frame_fn)   out.near_pump_midtick_frame_fn   = ComputeSafeHookLen(pe, out.rva_pump_midtick_frame_fn);
    if (out.rva_async_ai_dispatch_fn)    out.near_async_ai_dispatch_fn    = ComputeSafeHookLen(pe, out.rva_async_ai_dispatch_fn);
    if (out.rva_spy_get_infil_level_fn)  out.near_spy_get_infil_level_fn  = ComputeSafeHookLen(pe, out.rva_spy_get_infil_level_fn);
    if (out.rva_intel_level_flags_fn)    out.near_intel_level_flags_fn    = ComputeSafeHookLen(pe, out.rva_intel_level_flags_fn);
    if (out.rva_intel_pact_flags_fn)     out.near_intel_pact_flags_fn     = ComputeSafeHookLen(pe, out.rva_intel_pact_flags_fn);
    if (out.rva_intel_get_level_fn)      out.near_intel_get_level_fn      = ComputeSafeHookLen(pe, out.rva_intel_get_level_fn);
    if (out.rva_fed_intel_a_fn)          out.near_fed_intel_a_fn          = ComputeSafeHookLen(pe, out.rva_fed_intel_a_fn);
    if (out.rva_fed_intel_b_fn)          out.near_fed_intel_b_fn          = ComputeSafeHookLen(pe, out.rva_fed_intel_b_fn);
    if (out.rva_first_contact_lookup_fn) out.near_first_contact_lookup_fn = ComputeSafeHookLen(pe, out.rva_first_contact_lookup_fn);
    if (out.rva_any_owned_pop_group_fn)  out.near_any_owned_pop_group_fn  = ComputeSafeHookLen(pe, out.rva_any_owned_pop_group_fn);
    if (out.rva_country_update_policies_fn) out.near_country_update_policies_fn = ComputeSafeHookLen(pe, out.rva_country_update_policies_fn);
    if (out.rva_make_rival_possible_fn)  out.near_make_rival_possible_fn  = ComputeSafeHookLen(pe, out.rva_make_rival_possible_fn);
    if (out.rva_diplo_action_possible_fn) out.near_diplo_action_possible_fn = ComputeSafeHookLen(pe, out.rva_diplo_action_possible_fn);
    if (out.rva_count_mutual_pacts_fn)   out.near_count_mutual_pacts_fn   = ComputeSafeHookLen(pe, out.rva_count_mutual_pacts_fn);
    if (out.rva_diplo_dist_factor_fn)    out.near_diplo_dist_factor_fn    = ComputeSafeHookLen(pe, out.rva_diplo_dist_factor_fn);
    if (out.rva_mega_can_build_sys_fn)   out.near_mega_can_build_sys_fn   = ComputeSafeHookLen(pe, out.rva_mega_can_build_sys_fn);
    if (out.rva_sb_comp_possible_fn)     out.near_sb_comp_possible_fn     = ComputeSafeHookLen(pe, out.rva_sb_comp_possible_fn);
    if (out.rva_is_ai_trig_fn)           out.near_is_ai_trig_fn           = ComputeSafeHookLen(pe, out.rva_is_ai_trig_fn);
    if (out.rva_has_tech_trig_fn)        out.near_has_tech_trig_fn        = ComputeSafeHookLen(pe, out.rva_has_tech_trig_fn);
    if (out.rva_if_trig_fn)              out.near_if_trig_fn              = ComputeSafeHookLen(pe, out.rva_if_trig_fn);
    if (out.rva_comp_db_get_tmpl_fn)     out.near_comp_db_get_tmpl_fn     = ComputeSafeHookLen(pe, out.rva_comp_db_get_tmpl_fn);
    if (out.rva_create_mil_design_fn)    out.near_create_mil_design_fn    = ComputeSafeHookLen(pe, out.rva_create_mil_design_fn);
    if (out.rva_init_ship_design_fn)     out.near_init_ship_design_fn     = ComputeSafeHookLen(pe, out.rva_init_ship_design_fn);
    if (out.rva_pick_best_wep_fn)        out.near_pick_best_wep_fn        = ComputeSafeHookLen(pe, out.rva_pick_best_wep_fn);
    if (out.rva_sector_bfs_exact_fn)     out.near_sector_bfs_exact_fn     = ComputeSafeHookLen(pe, out.rva_sector_bfs_exact_fn);
    if (out.rva_sector_bfs_free_fn)      out.near_sector_bfs_free_fn      = ComputeSafeHookLen(pe, out.rva_sector_bfs_free_fn);
    if (out.rva_galaxy_dijkstra_w_fn)    out.near_galaxy_dijkstra_w_fn    = ComputeSafeHookLen(pe, out.rva_galaxy_dijkstra_w_fn);
    if (out.rva_galaxy_dijkstra_u_fn)    out.near_galaxy_dijkstra_u_fn    = ComputeSafeHookLen(pe, out.rva_galaxy_dijkstra_u_fn);
    if (out.rva_planet_best_hab_fn)      out.near_planet_best_hab_fn      = ComputeSafeHookLen(pe, out.rva_planet_best_hab_fn);
    if (out.rva_collect_col_species_fn)  out.near_collect_col_species_fn  = ComputeSafeHookLen(pe, out.rva_collect_col_species_fn);
    if (out.rva_ship_set_design_fn)      out.near_ship_set_design_fn      = ComputeSafeHookLen(pe, out.rva_ship_set_design_fn);
    if (out.rva_compset_clear_fn)        out.near_compset_clear_fn        = ComputeSafeHookLen(pe, out.rva_compset_clear_fn);
    if (out.rva_diplo_fed_acc_fn)        out.near_diplo_fed_acc_fn        = ComputeSafeHookLen(pe, out.rva_diplo_fed_acc_fn);
    if (out.rva_count_ally_rivals_fn)    out.near_count_ally_rivals_fn    = ComputeSafeHookLen(pe, out.rva_count_ally_rivals_fn);
    if (out.rva_tech_check_potential_fn) out.near_tech_check_potential_fn = ComputeSafeHookLen(pe, out.rva_tech_check_potential_fn);
    if (out.rva_border_sdf_gen_fn)       out.near_border_sdf_gen_fn       = ComputeSafeHookLen(pe, out.rva_border_sdf_gen_fn);
    if (out.rva_border_sdf_row_fn)       out.near_border_sdf_row_fn       = ComputeSafeHookLen(pe, out.rva_border_sdf_row_fn);
    if (out.rva_border_field_pixel_fn)   out.near_border_field_pixel_fn   = ComputeSafeHookLen(pe, out.rva_border_field_pixel_fn);
    if (out.rva_mega_can_afford_fn)      out.near_mega_can_afford_fn      = ComputeSafeHookLen(pe, out.rva_mega_can_afford_fn);
    if (out.rva_mega_possible_fn)        out.near_mega_possible_fn        = ComputeSafeHookLen(pe, out.rva_mega_possible_fn);
    if (out.rva_mega_ai_plan_fn)         out.near_mega_ai_plan_fn         = ComputeSafeHookLen(pe, out.rva_mega_ai_plan_fn);
    if (out.rva_mega_ship_cands_fn)      out.near_mega_ship_cands_fn      = ComputeSafeHookLen(pe, out.rva_mega_ship_cands_fn);
    if (out.rva_sb_size_allow_bldg_fn)   out.near_sb_size_allow_bldg_fn   = ComputeSafeHookLen(pe, out.rva_sb_size_allow_bldg_fn);
    if (out.rva_sb_size_allow_mod_fn)    out.near_sb_size_allow_mod_fn    = ComputeSafeHookLen(pe, out.rva_sb_size_allow_mod_fn);
    if (out.rva_sb_can_build_bldg_fn)    out.near_sb_can_build_bldg_fn    = ComputeSafeHookLen(pe, out.rva_sb_can_build_bldg_fn);
    if (out.rva_cb_entry_isvalid_fn)     out.near_cb_entry_isvalid_fn     = ComputeSafeHookLen(pe, out.rva_cb_entry_isvalid_fn);
    if (out.rva_country_has_claim_fn)    out.near_country_has_claim_fn    = ComputeSafeHookLen(pe, out.rva_country_has_claim_fn);
    if (out.rva_any_rel_country_trig_fn) out.near_any_rel_country_trig_fn = ComputeSafeHookLen(pe, out.rva_any_rel_country_trig_fn);
    if (out.rva_any_country_trig_fn)     out.near_any_country_trig_fn     = ComputeSafeHookLen(pe, out.rva_any_country_trig_fn);
    if (out.rva_mod_clear_parfor_fn)     out.near_mod_clear_parfor_fn     = ComputeSafeHookLen(pe, out.rva_mod_clear_parfor_fn);
    if (out.rva_apply_spynet_mod_fn)     out.near_apply_spynet_mod_fn     = ComputeSafeHookLen(pe, out.rva_apply_spynet_mod_fn);
    if (out.rva_intel_calc_max_fn)       out.near_intel_calc_max_fn       = ComputeSafeHookLen(pe, out.rva_intel_calc_max_fn);
    if (out.rva_intel_calc_chg_fn)       out.near_intel_calc_chg_fn       = ComputeSafeHookLen(pe, out.rva_intel_calc_chg_fn);
    if (out.rva_gamerule_eval_fn)        out.near_gamerule_eval_fn        = ComputeSafeHookLen(pe, out.rva_gamerule_eval_fn);
    if (out.rva_mega_replicate_fn)       out.near_mega_replicate_fn       = ComputeSafeHookLen(pe, out.rva_mega_replicate_fn);
    if (out.rva_mega_ai_weight_fn)       out.near_mega_ai_weight_fn       = ComputeSafeHookLen(pe, out.rva_mega_ai_weight_fn);
    if (out.rva_army_type_allow_fn)      out.near_army_type_allow_fn      = ComputeSafeHookLen(pe, out.rva_army_type_allow_fn);
    if (out.rva_border_intel_upd_fn)     out.near_border_intel_upd_fn     = ComputeSafeHookLen(pe, out.rva_border_intel_upd_fn);
    if (out.rva_orbit_is_valid_wrap_fn)  out.near_orbit_is_valid_wrap_fn  = ComputeSafeHookLen(pe, out.rva_orbit_is_valid_wrap_fn);
    if (out.rva_ship_size_upkeep_fn)     out.near_ship_size_upkeep_fn     = ComputeSafeHookLen(pe, out.rva_ship_size_upkeep_fn);
    if (out.rva_econ_unit_clear_fn)      out.near_econ_unit_clear_fn      = ComputeSafeHookLen(pe, out.rva_econ_unit_clear_fn);
    if (out.rva_econ_cat_trig_mod_fn)    out.near_econ_cat_trig_mod_fn    = ComputeSafeHookLen(pe, out.rva_econ_cat_trig_mod_fn);
    if (out.rva_comp_design_pot_fn)      out.near_comp_design_pot_fn      = ComputeSafeHookLen(pe, out.rva_comp_design_pot_fn);
    if (out.rva_strike_craft_upd_fn)     out.near_strike_craft_upd_fn     = ComputeSafeHookLen(pe, out.rva_strike_craft_upd_fn);
    if (out.rva_strike_craft_mgr_upd)    out.near_strike_craft_mgr_upd    = ComputeSafeHookLen(pe, out.rva_strike_craft_mgr_upd);
    if (out.rva_ship_repair_upd_fn)      out.near_ship_repair_upd_fn      = ComputeSafeHookLen(pe, out.rva_ship_repair_upd_fn);
    if (out.rva_task_group_wait_fn)      out.near_task_group_wait_fn      = ComputeSafeHookLen(pe, out.rva_task_group_wait_fn);
    if (out.rva_hyperlane_row_parfor_fn) out.near_hyperlane_row_parfor_fn = ComputeSafeHookLen(pe, out.rva_hyperlane_row_parfor_fn);
    if (out.rva_planet_daily_upd_fn)     out.near_planet_daily_upd_fn     = ComputeSafeHookLen(pe, out.rva_planet_daily_upd_fn);
    if (out.rva_diplo_act_trig_fn)       out.near_diplo_act_trig_fn       = ComputeSafeHookLen(pe, out.rva_diplo_act_trig_fn);
    if (out.rva_combat_fleets_upd_fn)    out.near_combat_fleets_upd_fn    = ComputeSafeHookLen(pe, out.rva_combat_fleets_upd_fn);
    if (out.rva_map_graphics_upd_fn)     out.near_map_graphics_upd_fn     = ComputeSafeHookLen(pe, out.rva_map_graphics_upd_fn);
    if (out.rva_entity_graphics_upd_fn)  out.near_entity_graphics_upd_fn  = ComputeSafeHookLen(pe, out.rva_entity_graphics_upd_fn);
    if (out.rva_ingame_topbar_upd_fn)    out.near_ingame_topbar_upd_fn    = ComputeSafeHookLen(pe, out.rva_ingame_topbar_upd_fn);
    if (out.rva_particle_mgr_upd_fn)     out.near_particle_mgr_upd_fn     = ComputeSafeHookLen(pe, out.rva_particle_mgr_upd_fn);
    if (out.rva_entity_mgr_scene_upd_fn) out.near_entity_mgr_scene_upd_fn = ComputeSafeHookLen(pe, out.rva_entity_mgr_scene_upd_fn);
    if (out.rva_steam_upd_fn)            out.near_steam_upd_fn            = ComputeSafeHookLen(pe, out.rva_steam_upd_fn);
    if (out.rva_steam_cloud_upd_fn)      out.near_steam_cloud_upd_fn      = ComputeSafeHookLen(pe, out.rva_steam_cloud_upd_fn);
    if (out.rva_border_field_gen_fn)     out.near_border_field_gen_fn     = ComputeSafeHookLen(pe, out.rva_border_field_gen_fn);
    if (out.rva_border_cc_build_fn)      out.near_border_cc_build_fn      = ComputeSafeHookLen(pe, out.rva_border_cc_build_fn);
    if (out.rva_strike_craft_chunk_fn)   out.near_strike_craft_chunk_fn   = ComputeSafeHookLen(pe, out.rva_strike_craft_chunk_fn);
    if (out.rva_parfor_worker_a7b8a0_fn) out.near_parfor_worker_a7b8a0_fn = ComputeSafeHookLen(pe, out.rva_parfor_worker_a7b8a0_fn);
    if (out.rva_country_ai_par_upd_fn)   out.near_country_ai_par_upd_fn   = ComputeSafeHookLen(pe, out.rva_country_ai_par_upd_fn);
    if (out.rva_has_hyperlane_to_trig_fn) out.near_has_hyperlane_to_trig_fn = ComputeSafeHookLen(pe, out.rva_has_hyperlane_to_trig_fn);
    if (out.rva_hyperlane_allpairs_fn)    out.near_hyperlane_allpairs_fn    = ComputeSafeHookLen(pe, out.rva_hyperlane_allpairs_fn);
    if (out.rva_gui_update_pos_fn)        out.near_gui_update_pos_fn        = ComputeSafeHookLen(pe, out.rva_gui_update_pos_fn);
    if (out.rva_collect_valid_sys_fn)     out.near_collect_valid_sys_fn     = ComputeSafeHookLen(pe, out.rva_collect_valid_sys_fn);
    if (out.rva_any_system_trig_fn)       out.near_any_system_trig_fn       = ComputeSafeHookLen(pe, out.rva_any_system_trig_fn);
    if (out.rva_filter_sys_cands_fn)      out.near_filter_sys_cands_fn      = ComputeSafeHookLen(pe, out.rva_filter_sys_cands_fn);
    if (out.rva_find_sys_fleet_act_fn)    out.near_find_sys_fleet_act_fn    = ComputeSafeHookLen(pe, out.rva_find_sys_fleet_act_fn);
    if (out.rva_remove_all_districts_fn)  out.near_remove_all_districts_fn  = ComputeSafeHookLen(pe, out.rva_remove_all_districts_fn);
    if (out.rva_varval_dtor)                     out.near_varval_dtor                     = ComputeSafeHookLen(pe, out.rva_varval_dtor);
    if (out.rva_clear_deferred_varval_mod_links) out.near_clear_deferred_varval_mod_links = ComputeSafeHookLen(pe, out.rva_clear_deferred_varval_mod_links);

    return out.iat_heap_alloc != 0u;
}

std::wstring JoinOverridePath(const wchar_t* dir_w) {
    if (!dir_w || !dir_w[0]) return {};
    std::wstring path(dir_w);
    const wchar_t back = path.back();
    if (back != L'\\' && back != L'/') {
        path.push_back(L'\\');
    }
    path += L"stellaris_overrides.json";
    return path;
}

bool FileExistsNonDirW(const wchar_t* path) noexcept {
    if (!path || !path[0]) return false;
    const DWORD attrs = GetFileAttributesW(path);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u;
}

bool TryLoadOverrideTable(const sig_engine::PeView& pe,
                          const wchar_t* cache_dir_w,
                          bool is_live_host,
                          sig_engine::OverrideTable& out_tbl) {
    out_tbl = sig_engine::OverrideTable{};
    std::vector<std::wstring> candidates;

    if (is_live_host) {
        HMODULE self_mod = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(&TryLoadOverrideTable),
                               &self_mod) && self_mod) {
            wchar_t mod_path[MAX_PATH]{};
            const DWORD n = GetModuleFileNameW(self_mod, mod_path, MAX_PATH);
            if (n > 0u && n < MAX_PATH) {
                wchar_t* sl = wcsrchr(mod_path, L'\\');
                if (sl) {
                    *(sl + 1) = L'\0';
                    candidates.push_back(JoinOverridePath(mod_path));
                }
            }
        }
    }
    if (cache_dir_w && cache_dir_w[0]) {
        std::wstring cpath = JoinOverridePath(cache_dir_w);
        bool dup = false;
        for (const auto& existing : candidates) {
            if (_wcsicmp(existing.c_str(), cpath.c_str()) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) candidates.push_back(std::move(cpath));
    }

    for (const auto& cand : candidates) {
        if (!FileExistsNonDirW(cand.c_str())) continue;
        sig_engine::PeFingerprint fp{};
        if (!sig_engine::ComputePeFingerprint(pe, fp, is_live_host, nullptr)) {
            return false;
        }
        if (out_tbl.LoadFromFile(cand.c_str(), fp, &pe)) {
            return true;
        }
    }
    return false;
}

bool ResolveOnPeViewWithCache(sig_engine::PeView& pe,
                              bool use_disk_cache,
                              const wchar_t* cache_dir_w,
                              ResolvedSigs& out_sigs,
                              uint8_t body_contract_mode,
                              bool is_live_host) {
    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    g_force_disabled_subsystems.clear();
    g_override_log_lines.clear();

    sig_engine::OverrideTable override_tbl{};
    const bool has_override = TryLoadOverrideTable(pe, cache_dir_w, is_live_host, override_tbl);

    uint64_t schema_hash = ComputeSchemaHash();
    if (has_override && override_tbl.matched_pe && override_tbl.override_hash != 0ULL) {
        schema_hash = sig_engine::Fnv1a64(&override_tbl.override_hash,
                                          sizeof(override_tbl.override_hash),
                                          schema_hash);
    }
    const size_t expected_extra = kExtraBytes;

    if (use_disk_cache && cache_dir_w && cache_dir_w[0]) {
        sig_engine::DiskCacheConfig ccfg{};
        ccfg.cache_dir      = cache_dir_w;
        ccfg.file_prefix    = L"stellaris_sigs";
        ccfg.magic          = kCacheMagic;
        ccfg.format_version = kCacheVersion;

        std::vector<uint32_t> rvas, offs;
        std::vector<uint8_t> extra(expected_extra, 0u);
        if (sig_engine::RvaDiskCache::Load(ccfg,
                                           pe.timestamp,
                                           pe.size_of_image,
                                           pe.checksum,
                                           schema_hash,
                                           kRvaCount,
                                           kOffCount,
                                           static_cast<uint32_t>(expected_extra),
                                           rvas,
                                           offs,
                                           extra.data())) {
            out_sigs.pe_timestamp     = pe.timestamp;
            out_sigs.pe_size_of_image = pe.size_of_image;
            out_sigs.pe_checksum      = pe.checksum;
            if (UnpackFromCache(rvas, offs, extra.data(), extra.size(), out_sigs)) {
                ApplyBodyContracts(pe, out_sigs, body_contract_mode);
                if (has_override) {
                    ApplyOverrideTable(pe, override_tbl, out_sigs);
                }
                QueryPerformanceCounter(&t1);
                out_sigs.from_disk_cache = true;
                out_sigs.solve_ms = (freq.QuadPart > 0)
                    ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart))
                    : 0.0;
                return true;
            }
        }
    }

    // Respect pe.allow_parallel (false on live /MT host startup to avoid spawning threads
    // before host _initterm_e completes; true on offline buffer runs).
    const bool ok = SolveAllOnPeView(pe, out_sigs);
    // Universal Post-Solve RVA Bounds Gate: zero any out-of-image RVA before caching or hooking.
    if (ok) {
        std::vector<uint32_t> san_rvas, san_offs;
        std::vector<uint8_t> san_extra;
        PackToCache(out_sigs, san_rvas, san_offs, san_extra);
        bool any_bad = false;
        for (uint32_t& v : san_rvas) {
            if (v >= pe.size_of_image) {
                v = 0u;
                any_bad = true;
            }
        }
        if (any_bad) {
            UnpackFromCache(san_rvas, san_offs, san_extra.data(), san_extra.size(), out_sigs);
        }
    }
    QueryPerformanceCounter(&t1);
    out_sigs.from_disk_cache = false;
    out_sigs.solve_ms = (freq.QuadPart > 0)
        ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart))
        : 0.0;

    if (ok && use_disk_cache && cache_dir_w && cache_dir_w[0]) {
        sig_engine::DiskCacheConfig ccfg{};
        ccfg.cache_dir      = cache_dir_w;
        ccfg.file_prefix    = L"stellaris_sigs";
        ccfg.magic          = kCacheMagic;
        ccfg.format_version = kCacheVersion;
        std::vector<uint32_t> rvas, offs;
        std::vector<uint8_t> extra;
        PackToCache(out_sigs, rvas, offs, extra);
        sig_engine::RvaDiskCache::Save(ccfg,
                                       pe.timestamp,
                                       pe.size_of_image,
                                       pe.checksum,
                                       schema_hash,
                                       rvas,
                                       offs,
                                       extra.data(),
                                       static_cast<uint32_t>(extra.size()));
    }
    if (ok) {
        ApplyBodyContracts(pe, out_sigs, body_contract_mode);
        if (has_override) {
            ApplyOverrideTable(pe, override_tbl, out_sigs);
        }
    }
    QueryPerformanceCounter(&t1);
    out_sigs.from_disk_cache = false;
    out_sigs.solve_ms = (freq.QuadPart > 0)
        ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart))
        : 0.0;
    return ok;
}

} // namespace

bool IsSubsystemForceDisabled(const char* name) noexcept {
    if (!name || !name[0]) return false;
    for (const auto& s : g_force_disabled_subsystems) {
        if (_stricmp(s.c_str(), name) == 0) return true;
    }
    return false;
}

size_t GetOverrideAppliedLogCount() noexcept {
    return g_override_log_lines.size();
}

const char* GetOverrideAppliedLogLine(size_t idx) noexcept {
    if (idx >= g_override_log_lines.size()) return nullptr;
    return g_override_log_lines[idx].c_str();
}

void ApplyOverrideTable(const sig_engine::PeView& pe,
                        const sig_engine::OverrideTable& tbl,
                        ResolvedSigs& out_sigs) {
    g_force_disabled_subsystems.clear();
    g_override_log_lines.clear();
    out_sigs.override_loaded              = false;
    out_sigs.override_syms_applied        = 0u;
    out_sigs.override_offs_applied        = 0u;
    out_sigs.override_subsystems_disabled = 0u;
    if (!tbl.matched_pe || tbl.Empty()) return;

    out_sigs.override_loaded = true;

    auto push_log = [](const char* line) {
        if (line && line[0]) g_override_log_lines.emplace_back(line);
    };

    auto apply_code_slot = [&](const char* short_name,
                               const char* field_name,
                               uint32_t& rva_field,
                               uint8_t* near_field) {
        uint32_t new_rva = 0u;
        const char* matched_key = nullptr;
        if (short_name && tbl.LookupSym(short_name, new_rva)) {
            matched_key = short_name;
        } else if (field_name && tbl.LookupSym(field_name, new_rva)) {
            matched_key = field_name;
        }
        if (!matched_key) return;

        if (new_rva != 0u && !pe.IsTextRva(new_rva, 1u)) {
            char buf[224];
            _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                        "[OVERRIDE] rejected sym=%s: RVA 0x%X outside .text",
                        matched_key, new_rva);
            push_log(buf);
            return;
        }
        const uint32_t old_rva = rva_field;
        rva_field = new_rva;
        if (near_field != nullptr) {
            *near_field = (new_rva != 0u) ? ComputeSafeHookLen(pe, new_rva) : 0u;
        }
        ++out_sigs.override_syms_applied;
        char buf[224];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[OVERRIDE] applied sym=%s: 0x%X -> 0x%X",
                    matched_key, old_rva, new_rva);
        push_log(buf);
    };

    auto apply_data_slot = [&](const char* short_name,
                               const char* field_name,
                               uint32_t& rva_field) {
        uint32_t new_rva = 0u;
        const char* matched_key = nullptr;
        if (short_name && tbl.LookupSym(short_name, new_rva)) {
            matched_key = short_name;
        } else if (field_name && tbl.LookupSym(field_name, new_rva)) {
            matched_key = field_name;
        }
        if (!matched_key) return;

        if (new_rva != 0u && new_rva >= pe.size_of_image) {
            char buf[224];
            _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                        "[OVERRIDE] rejected sym=%s: RVA 0x%X >= size_of_image 0x%X",
                        matched_key, new_rva, pe.size_of_image);
            push_log(buf);
            return;
        }
        const uint32_t old_rva = rva_field;
        rva_field = new_rva;
        ++out_sigs.override_syms_applied;
        char buf[224];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[OVERRIDE] applied sym=%s: 0x%X -> 0x%X",
                    matched_key, old_rva, new_rva);
        push_log(buf);
    };

    if (!tbl.sym_overrides.empty()) {
#define STELLARIS_APPLY_CONTRACT_SYM(nm, rf, nf, dh1, dh2, bh1, bh2) \
        apply_code_slot(nm, #rf, out_sigs.rf, &out_sigs.nf);
        STELLARIS_BODY_CONTRACT_SLOTS(STELLARIS_APPLY_CONTRACT_SYM)
#undef STELLARIS_APPLY_CONTRACT_SYM

        // Additional key executable & helper RVAs outside STELLARIS_BODY_CONTRACT_SLOTS
        apply_code_slot("swapchain_present", "rva_swapchain_present", out_sigs.rva_swapchain_present, &out_sigs.near_swapchain_present);
        apply_code_slot("physfs_open_read", "rva_physfs_open_read", out_sigs.rva_physfs_open_read, &out_sigs.near_physfs_open_read);
        apply_code_slot("physfs_platform_stat", "rva_physfs_platform_stat", out_sigs.rva_physfs_platform_stat, &out_sigs.near_physfs_platform_stat);
        apply_code_slot("static_mod_find_by_name", "rva_static_mod_find_by_name", out_sigs.rva_static_mod_find_by_name, &out_sigs.near_static_mod_find_name);
        apply_code_slot("strip_cr_fn", "rva_strip_cr_fn", out_sigs.rva_strip_cr_fn, &out_sigs.near_strip_cr_fn);
        apply_code_slot("steam_upd_fn", "rva_steam_upd_fn", out_sigs.rva_steam_upd_fn, &out_sigs.near_steam_upd_fn);
        apply_code_slot("steam_cloud_upd_fn", "rva_steam_cloud_upd_fn", out_sigs.rva_steam_cloud_upd_fn, &out_sigs.near_steam_cloud_upd_fn);
        apply_code_slot("localq_try_pop", "rva_localq_try_pop", out_sigs.rva_localq_try_pop, nullptr);
        apply_code_slot("globalq_try_pop", "rva_globalq_try_pop", out_sigs.rva_globalq_try_pop, nullptr);
        apply_code_slot("worker_loop", "rva_worker_loop", out_sigs.rva_worker_loop, nullptr);
        apply_code_slot("task_add_worker", "rva_task_add_worker", out_sigs.rva_task_add_worker, nullptr);
        apply_code_slot("physfs_freeze_config", "rva_physfs_freeze_config", out_sigs.rva_physfs_freeze_config, nullptr);
        apply_code_slot("physfs_set_buffer", "rva_physfs_set_buffer", out_sigs.rva_physfs_set_buffer, nullptr);
        apply_code_slot("physfs_file_length", "rva_physfs_file_length", out_sigs.rva_physfs_file_length, nullptr);
        apply_code_slot("zlib_deflate_init2", "rva_zlib_deflate_init2", out_sigs.rva_zlib_deflate_init2, nullptr);
        apply_code_slot("zlib_deflate", "rva_zlib_deflate", out_sigs.rva_zlib_deflate, nullptr);
        apply_code_slot("zlib_deflate_end", "rva_zlib_deflate_end", out_sigs.rva_zlib_deflate_end, nullptr);
        apply_code_slot("zlib_deflate_reset", "rva_zlib_deflate_reset", out_sigs.rva_zlib_deflate_reset, nullptr);
        apply_code_slot("zlib_inflate_init2", "rva_zlib_inflate_init2", out_sigs.rva_zlib_inflate_init2, nullptr);
        apply_code_slot("zlib_inflate_init", "rva_zlib_inflate_init", out_sigs.rva_zlib_inflate_init, nullptr);
        apply_code_slot("zlib_inflate", "rva_zlib_inflate", out_sigs.rva_zlib_inflate, nullptr);
        apply_code_slot("zlib_inflate_end", "rva_zlib_inflate_end", out_sigs.rva_zlib_inflate_end, nullptr);
        apply_code_slot("zlib_inflate_reset", "rva_zlib_inflate_reset", out_sigs.rva_zlib_inflate_reset, nullptr);
        apply_code_slot("zlib_crc32_little", "rva_zlib_crc32_little", out_sigs.rva_zlib_crc32_little, nullptr);
        apply_code_slot("parfor_grain_ship_div3", "rva_parfor_grain_ship_div3", out_sigs.rva_parfor_grain_ship_div3, nullptr);
        apply_code_slot("parfor_grain_ship_mode", "rva_parfor_grain_ship_mode", out_sigs.rva_parfor_grain_ship_mode, nullptr);
        apply_code_slot("parfor_grain_faction_mode", "rva_parfor_grain_faction_mode", out_sigs.rva_parfor_grain_faction_mode, nullptr);
        apply_code_slot("parfor_grain_planet_mode", "rva_parfor_grain_planet_mode", out_sigs.rva_parfor_grain_planet_mode, nullptr);

        // Key global data RVAs
        apply_data_slot("gamestate_ptr", "rva_gamestate_ptr", out_sigs.rva_gamestate_ptr);
        apply_data_slot("gamerules_ptr", "rva_gamerules_ptr", out_sigs.rva_gamerules_ptr);
        apply_data_slot("mod_def_db_ptr", "rva_mod_def_db_ptr", out_sigs.rva_mod_def_db_ptr);
        apply_data_slot("mod_def_db_cnt", "rva_mod_def_db_cnt", out_sigs.rva_mod_def_db_cnt);
        apply_data_slot("deferred_varval_mod_links_slot", "rva_deferred_varval_mod_links_slot", out_sigs.rva_deferred_varval_mod_links_slot);
    }

    if (!tbl.off_overrides.empty()) {
        auto apply_off = [&](const char* name, uint32_t& field) {
            uint32_t new_val = 0u;
            if (!tbl.LookupOff(name, new_val)) return;
            const uint32_t old_val = field;
            field = new_val;
            ++out_sigs.override_offs_applied;
            char buf[224];
            _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                        "[OVERRIDE] applied off=%s: 0x%X -> 0x%X",
                        name, old_val, new_val);
            push_log(buf);
        };
#define STELLARIS_APPLY_OFF(f) apply_off(#f, out_sigs.f);
        STELLARIS_APPLY_OFF(off_task_impl)
        STELLARIS_APPLY_OFF(off_task_state)
        STELLARIS_APPLY_OFF(off_worker_prio)
        STELLARIS_APPLY_OFF(off_lane_scouting)
        STELLARIS_APPLY_OFF(off_lane_global_hdr)
        STELLARIS_APPLY_OFF(off_present_vsync)
        STELLARIS_APPLY_OFF(econ_mod_id_a)
        STELLARIS_APPLY_OFF(econ_mod_id_b)
        STELLARIS_APPLY_OFF(off_econ_min_val)
        STELLARIS_APPLY_OFF(off_econ_flag_a)
        STELLARIS_APPLY_OFF(off_econ_flag_b)
        STELLARIS_APPLY_OFF(moddef_skip_tok_a)
        STELLARIS_APPLY_OFF(moddef_skip_tok_b)
        STELLARIS_APPLY_OFF(off_physfs_tls_err)
        STELLARIS_APPLY_OFF(econ_twin_mod_id)
        STELLARIS_APPLY_OFF(quad_mod_id0)
        STELLARIS_APPLY_OFF(quad_mod_id1)
        STELLARIS_APPLY_OFF(quad_mod_id2)
        STELLARIS_APPLY_OFF(quad_mod_id3)
        STELLARIS_APPLY_OFF(add_econ_invalid_id)
        STELLARIS_APPLY_OFF(hab_mod_id)
        STELLARIS_APPLY_OFF(off_country_hi_delta)
        STELLARIS_APPLY_OFF(off_ship_alive_vslot)
        STELLARIS_APPLY_OFF(off_rad_flag)
        STELLARIS_APPLY_OFF(off_rad_data)
        STELLARIS_APPLY_OFF(off_rad_count)
#undef STELLARIS_APPLY_OFF

        uint32_t off_cnt = 0u;
        if (out_sigs.off_task_impl)       ++off_cnt;
        if (out_sigs.off_task_state)      ++off_cnt;
        if (out_sigs.off_worker_prio)     ++off_cnt;
        if (out_sigs.off_lane_scouting)   ++off_cnt;
        if (out_sigs.off_lane_global_hdr) ++off_cnt;
        if (out_sigs.off_present_vsync)   ++off_cnt;
        out_sigs.struct_offsets_resolved = off_cnt;
    }

    g_force_disabled_subsystems = tbl.force_disable_subsystems;
    out_sigs.override_subsystems_disabled = static_cast<uint32_t>(g_force_disabled_subsystems.size());
    for (const auto& sub : g_force_disabled_subsystems) {
        char buf[224];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[OVERRIDE] force_disable subsystem=%s", sub.c_str());
        push_log(buf);
    }
}

bool ResolveStellarisSigs(uintptr_t host_base,
                          bool use_disk_cache,
                          const wchar_t* cache_dir_w,
                          ResolvedSigs& out_sigs,
                          uint8_t body_contract_mode) {
    out_sigs = ResolvedSigs{};
    sig_engine::PeView pe{};
    if (!pe.InitFromMappedImage(host_base, true)) {
        return false;
    }
    return ResolveOnPeViewWithCache(pe, use_disk_cache, cache_dir_w, out_sigs, body_contract_mode, true);
}

bool ResolveStellarisSigsFromBuffer(const uint8_t* image_buf,
                                    size_t image_size,
                                    bool is_mapped_image,
                                    ResolvedSigs& out_sigs,
                                    bool use_disk_cache,
                                    const wchar_t* cache_dir_w,
                                    uint8_t body_contract_mode) {
    out_sigs = ResolvedSigs{};
    if (!image_buf || image_size < 0x400u) return false;
    sig_engine::PeView pe{};
    if (!pe.InitFromMappedImage(reinterpret_cast<uintptr_t>(image_buf), is_mapped_image)) {
        return false;
    }
    return ResolveOnPeViewWithCache(pe, use_disk_cache, cache_dir_w, out_sigs, body_contract_mode, false);
}

bool DumpStellarisBodyContractsHeader(const uint8_t* image_buf,
                                      size_t image_size,
                                      bool is_mapped_image,
                                      const ResolvedSigs& s,
                                      const char* out_header_path) {
    if (!image_buf || image_size < 0x400u || !out_header_path || !out_header_path[0]) return false;
    sig_engine::PeView pe{};
    if (!pe.InitFromMappedImage(reinterpret_cast<uintptr_t>(image_buf), is_mapped_image)) {
        return false;
    }
    FILE* fp = nullptr;
    if (fopen_s(&fp, out_header_path, "wb") != 0 || !fp) return false;

    fprintf(fp, "#pragma once\n");
    fprintf(fp, "#include <cstdint>\n\n");
    fprintf(fp, "// Auto-generated Normalized Body & Struct-Displacement Contracts for Stellaris.\n");
    fprintf(fp, "// Source PE: ts=0x%08X img=0x%X\n", pe.timestamp, pe.size_of_image);
    fprintf(fp, "// Refresh after any Stellaris game update via:\n");
    fprintf(fp, "//   test_stellaris_offline.exe --dump-contracts <path/to/stellaris.exe> <out_header.h>\n");
    fprintf(fp, "// Format: X(name, rva_field, near_field, disp_hash_1, disp_hash_2, body_hash_1, body_hash_2)\n");
    fprintf(fp, "#define STELLARIS_BODY_CONTRACT_SLOTS(X) \\\n");

    struct Row { const char* name; const char* rf; const char* nf; uint32_t rva; uint64_t dh1; uint64_t dh2; uint64_t bh1; uint64_t bh2; };
    std::vector<Row> rows;
#define STELLARIS_COLLECT_SLOT(nm, rf, nf, dh1, dh2, bh1, bh2) \
    rows.push_back(Row{nm, #rf, #nf, s.rf, dh1, dh2, bh1, bh2});
    STELLARIS_BODY_CONTRACT_SLOTS(STELLARIS_COLLECT_SLOT)
#undef STELLARIS_COLLECT_SLOT

    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        const auto d = r.rva ? sig_engine::ComputeFunctionBodyContract(pe, r.rva, 0u)
                             : sig_engine::BodyContractDigest{};
        const uint64_t sec_dh = (r.dh1 != 0ULL && r.dh1 != d.disp_hash)
                                    ? r.dh1
                                    : ((r.dh2 != 0ULL && r.dh2 != d.disp_hash) ? r.dh2 : 0ULL);
        const uint64_t sec_bh = (r.bh1 != 0ULL && r.bh1 != d.body_hash)
                                    ? r.bh1
                                    : ((r.bh2 != 0ULL && r.bh2 != d.body_hash) ? r.bh2 : 0ULL);
        const char* cont = (i + 1u < rows.size()) ? " \\" : "";
        fprintf(fp, "    X(\"%s\", %s, %s, 0x%016llXULL, 0x%016llXULL, 0x%016llXULL, 0x%016llXULL)%s\n",
                r.name, r.rf, r.nf,
                static_cast<unsigned long long>(d.disp_hash),
                static_cast<unsigned long long>(sec_dh),
                static_cast<unsigned long long>(d.body_hash),
                static_cast<unsigned long long>(sec_bh),
                cont);
    }
    fclose(fp);
    return true;
}

} // namespace stellaris_sigs

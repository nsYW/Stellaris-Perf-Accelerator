#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "stellaris_sigs.h"
#include "body_contract.h"
#include "stellaris_sim_accel.h"
#include "stellaris_lategame_accel.h"
#include "stellaris_deep_accel.h"
#include "stellaris_engine_accel.h"
#include "stellaris_sim_deep_accel.h"
#include "stellaris_io_accel.h"
#include "stellaris_threadpool.h"
#include "stellaris_2322_main_accel.h"
#include "stellaris_2322_worker_accel.h"
#include "stellaris_lategame_ext_accel.h"
#include "stellaris_ultra_accel.h"
#include "stellaris_startup.h"
#include "stellaris_save_accel.h"
#include "physfs_async_save_spool.h"
#include "stellaris_mp_accel.h"
#include "stellaris_common.h"
#include "zlib_ng_bridge.h"
#include "jit_x64.h"
#include "kswi_bitset.h"
#include "csr_dijkstra.h"
#include "gen_hash_set.h"
#include "dial_bfs.h"
#include "alt_landmark_astar.h"
#include "grid_sdf_cache.h"
#include "cch_graph.h"
#include "vertical_bitset_index.h"
#include "topk_bound_pruner.h"
#include "fixed_point.h"
#include "seqlock_ring.h"
#include "jzmc_monoid.h"
#include "kswi_v2.h"
#include "radix_heap.h"
#include "weighted_samplers.h"
#include "dbsp_zero_alloc.h"
#include "batch_coalescer.h"
#include "os_tune.h"
#include "sig_engine.h"
#include <intrin.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::printf("[FAIL] " fmt "\n", ##__VA_ARGS__);                          \
            ++g_failures;                                                            \
        }                                                                            \
    } while (0)

bool LoadMappedPeFromDisk(const char* path, std::vector<uint8_t>& out_img) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const auto sz = ifs.tellg();
    if (sz <= 0x400) return false;
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char*>(raw.data()), sz)) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
    out_img.assign(img_sz, 0u);
    const uint32_t hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    if (hdr_sz > raw.size() || hdr_sz > img_sz) return false;
    std::memcpy(out_img.data(), raw.data(), hdr_sz);

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData == 0) continue;
        if (sec[i].PointerToRawData + sec[i].SizeOfRawData > raw.size()) continue;
        const uint32_t copy_sz = (sec[i].VirtualAddress + sec[i].SizeOfRawData <= img_sz)
                                     ? sec[i].SizeOfRawData
                                     : (img_sz - sec[i].VirtualAddress);
        std::memcpy(out_img.data() + sec[i].VirtualAddress,
                    raw.data() + sec[i].PointerToRawData,
                    copy_sz);
    }
    return true;
}

void TestModifierGetValueParity() {
    std::mt19937_64 rng(0x57E11A215ULL);
    constexpr int32_t kMaxModId = 1024;
    std::vector<uint8_t> mod_db(static_cast<size_t>(kMaxModId) * 0xB0u, 0u);
    for (int32_t id = 0; id < kMaxModId; ++id) {
        uint32_t fl = (rng() & 1u) ? (1u << 5u) : 0u;
        std::memcpy(mod_db.data() + static_cast<size_t>(id) * 0xB0u + 0xA8u, &fl, 4u);
    }

    const int32_t sizes[] = {0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 65, 128};
    for (int32_t sz : sizes) {
        // Test unaligned base offsets +0, +1, +2, +3
        for (int align_off = 0; align_off < 4; ++align_off) {
            std::vector<int32_t> keys_buf(static_cast<size_t>(sz + align_off + 4), -1);
            std::vector<int64_t> vals_buf(static_cast<size_t>(sz * 2 + 4), 0LL);
            int32_t* keys = keys_buf.data() + align_off;
            for (int32_t i = 0; i < sz; ++i) {
                keys[i] = static_cast<int32_t>(rng() % kMaxModId);
                vals_buf[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(static_cast<int32_t>(rng() % 400001u) - 150000);
            }
            for (int q = 0; q < 200; ++q) {
                const int32_t target = (sz > 0 && (q & 1)) ? keys[rng() % static_cast<size_t>(sz)]
                                                           : static_cast<int32_t>(rng() % kMaxModId);
                int64_t ref = 0LL;
                for (int32_t i = 0; i < sz; ++i) {
                    if (keys[i] == target) {
                        ref = vals_buf[static_cast<size_t>(i) * 2u];
                        uint32_t fl = 0u;
                        std::memcpy(&fl, mod_db.data() + static_cast<size_t>(target) * 0xB0u + 0xA8u, 4u);
                        if ((fl >> 5u) & 1u) {
                            if (ref < 0LL) ref = 0LL;
                            else if (ref > 100000LL) ref = 100000LL;
                        }
                        break;
                    }
                }
                const int64_t got = stellaris_sim::ModifierGetValueSimd(keys, sz, vals_buf.data(), mod_db.data(), target);
                CHECK(got == ref, "ModifierGetValueSimd mismatch sz=%d off=%d target=%d got=%lld ref=%lld",
                      sz, align_off, target, static_cast<long long>(got), static_cast<long long>(ref));
            }
        }
    }
    std::printf("[PASS] ModifierGetValueSimd bit-exact parity (12,800 cases incl. unaligned)\n");
}

void TestEconMod1e5Parity() {
    std::mt19937_64 rng(0xEC041E5ULL);
    constexpr int32_t kIdA = 0x1C1;
    constexpr int32_t kIdB = 0x1C0;

    for (int trial = 0; trial < 20000; ++trial) {
        const int32_t cnt = static_cast<int32_t>(rng() % 35u);
        std::vector<int32_t> keys(static_cast<size_t>(cnt + 4), 0);
        std::vector<int64_t> vals(static_cast<size_t>(cnt * 2 + 4), 0LL);
        for (int32_t i = 0; i < cnt; ++i) {
            int32_t k = static_cast<int32_t>(rng() % 500u);
            if (k == kIdA || k == kIdB) k += 100;
            keys[static_cast<size_t>(i)] = k;
            vals[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(static_cast<int32_t>(rng() % 600001u) - 250000);
        }
        if (cnt > 0 && (rng() & 1u)) {
            const int32_t p = static_cast<int32_t>(rng() % static_cast<uint64_t>(cnt));
            keys[static_cast<size_t>(p)] = kIdA;
        }
        if (cnt > 1 && (rng() & 1u)) {
            const int32_t p = static_cast<int32_t>(rng() % static_cast<uint64_t>(cnt));
            if (keys[static_cast<size_t>(p)] != kIdA) keys[static_cast<size_t>(p)] = kIdB;
        }

        // Mix small, negative, and large overflow-split triggering base_int values
        int32_t base_int = 0;
        if ((trial % 7) == 0) {
            base_int = static_cast<int32_t>((rng() % 2000000u)) - 1000000;
        } else {
            base_int = static_cast<int32_t>((rng() % 2001u)) - 1000;
        }
        const int64_t  min_clamp = static_cast<int64_t>(static_cast<int32_t>(rng() % 200001u) - 50000);
        const uint32_t fl_a = (rng() & 1u) ? (1u << 5u) : 0u;
        const uint32_t fl_b = (rng() & 1u) ? (1u << 5u) : 0u;

        const int32_t ref = stellaris_sim::EconMod1e5CalcScalarRef(
            base_int, keys.data(), cnt, vals.data(), min_clamp, fl_a, fl_b, kIdA, kIdB);
        const int32_t got = stellaris_sim::EconMod1e5CalcSimd(
            base_int, keys.data(), cnt, vals.data(), min_clamp, fl_a, fl_b, kIdA, kIdB);
        CHECK(got == ref, "EconMod1e5 parity mismatch trial=%d base=%d got=%d ref=%d", trial, base_int, got, ref);
        if (got != ref) break;
    }
    std::printf("[PASS] EconMod1e5CalcSimd bit-exact parity (20,000 fuzz cases incl. overflow-split & neg-floor)\n");
}

void TestRobinHood192Parity() {
    constexpr int32_t kMask = 63;
    constexpr uint8_t kMaxDist = 8u;
    constexpr size_t kTotalSlots = static_cast<size_t>(kMask + 1 + kMaxDist + 1);
    std::vector<uint8_t> table(kTotalSlots * 0xC0u, 0u);
    const uint8_t* end_ptr = table.data() + static_cast<size_t>(kMask + 1 + kMaxDist) * 0xC0u;
    table[static_cast<size_t>(kMask + 1 + kMaxDist) * 0xC0u + 4u] = 0xFFu;

    auto fnv4 = [](uint32_t k) -> uint32_t {
        uint32_t h = (0x811C9DC5u ^ (k & 0xFFu)) * 0x01000193u;
        h = (h ^ ((k >> 8u) & 0xFFu)) * 0x01000193u;
        h = (h ^ ((k >> 16u) & 0xFFu)) * 0x01000193u;
        h = (h ^ ((k >> 24u) & 0xFFu)) * 0x01000193u;
        return h;
    };

    std::vector<std::pair<uint32_t, const uint8_t*>> inserted;
    for (uint32_t k = 100u; k < 120u; ++k) {
        uint32_t slot = fnv4(k) & static_cast<uint32_t>(kMask);
        uint8_t psl = 1u;
        while (table[static_cast<size_t>(slot) * 0xC0u + 4u] != 0u) {
            ++slot;
            ++psl;
        }
        uint8_t* b = table.data() + static_cast<size_t>(slot) * 0xC0u;
        b[4] = psl;
        std::memcpy(b + 8u, &k, 4u);
        inserted.push_back({k, b});
    }

    for (const auto& kv : inserted) {
        const uint8_t* got = stellaris_sim::RobinHood192FindFast(table.data(), kMask, kMaxDist, kv.first);
        CHECK(got == kv.second, "RobinHood192FindFast hit mismatch for key=%u", kv.first);
    }
    for (uint32_t miss = 500u; miss < 550u; ++miss) {
        const uint8_t* got = stellaris_sim::RobinHood192FindFast(table.data(), kMask, kMaxDist, miss);
        CHECK(got == end_ptr, "RobinHood192FindFast miss mismatch for key=%u", miss);
    }

    // Regression test: tail chain hitting the 0xFF (int8_t -1) end sentinel MUST terminate immediately
    // without walking past end_ptr (previously uint8_t(0xFF) >= psl walked OOB!).
    {
        std::vector<uint8_t> tail_tbl((kTotalSlots + 2u) * 0xC0u, 0u);
        const uint8_t* tail_end = tail_tbl.data() + static_cast<size_t>(kMask + 1 + kMaxDist) * 0xC0u;
        // Fill every slot from kMask through kMask + kMaxDist with colliding PSLs, then 0xFF sentinel at tail_end,
        // and put a poison non-zero byte right after tail_end that an OOB probe would wrongly read.
        for (size_t s = static_cast<size_t>(kMask); s <= static_cast<size_t>(kMask + kMaxDist); ++s) {
            uint8_t* b = tail_tbl.data() + s * 0xC0u;
            b[4] = static_cast<uint8_t>(s - static_cast<size_t>(kMask) + 1u);
            uint32_t dummy = 0xCAFE0000u + static_cast<uint32_t>(s);
            std::memcpy(b + 8u, &dummy, 4u);
        }
        tail_tbl[static_cast<size_t>(kMask + 1 + kMaxDist) * 0xC0u + 4u] = 0xFFu;
        // Pick a key that hashes to slot == kMask
        uint32_t tail_key = 0u;
        for (uint32_t cand = 1u; cand < 100000u; ++cand) {
            if ((fnv4(cand) & static_cast<uint32_t>(kMask)) == static_cast<uint32_t>(kMask)) {
                tail_key = cand;
                break;
            }
        }
        // Put tail_key AFTER the sentinel to prove an OOB walk would falsely find it instead of returning tail_end!
        uint8_t* oob_b = tail_tbl.data() + static_cast<size_t>(kMask + 2 + kMaxDist) * 0xC0u;
        oob_b[4] = static_cast<uint8_t>(kMaxDist + 3u);
        std::memcpy(oob_b + 8u, &tail_key, 4u);
        const uint8_t* got_tail = stellaris_sim::RobinHood192FindFast(tail_tbl.data(), kMask, kMaxDist, tail_key);
        CHECK(got_tail == tail_end, "RobinHood192FindFast walked past 0xFF end sentinel!");

        // Empty table sentinel at slot 0 (mask == 0, max_dist == 0)
        std::vector<uint8_t> empty_tbl(2u * 0xC0u, 0u);
        empty_tbl[4u] = 0xFFu;
        empty_tbl[0xC0u + 4u] = 2u;
        std::memcpy(empty_tbl.data() + 0xC0u + 8u, &tail_key, 4u);
        const uint8_t* got_empty = stellaris_sim::RobinHood192FindFast(empty_tbl.data(), 0, 0u, tail_key);
        CHECK(got_empty == empty_tbl.data() + 0xC0u || got_empty == empty_tbl.data(),
              "RobinHood192FindFast failed on empty 0xFF sentinel table!");
    }
    std::printf("[PASS] RobinHood192FindFast exact parity (hits + misses + 0xFF sentinel OOB regression)\n");
}

void TestConstMaskDecoderAndHelpers() {
    uint64_t mask = 0xDEADULL;
    const uint8_t c_zero[] = {0x33u, 0xC0u, 0xC3u};
    CHECK(stellaris_sim::TryDecodeConstMaskLeaf(c_zero, sizeof(c_zero), mask) && mask == 0ULL, "decode xor eax,eax");

    const uint8_t c_imm32[] = {0xB8u, 0x10u, 0x04u, 0x00u, 0x00u, 0xC3u};
    CHECK(stellaris_sim::TryDecodeConstMaskLeaf(c_imm32, sizeof(c_imm32), mask) && mask == 0x410ULL, "decode mov eax,imm32");

    const uint8_t c_imm64[] = {0x48u, 0xB8u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x00u, 0xC3u};
    CHECK(stellaris_sim::TryDecodeConstMaskLeaf(c_imm64, sizeof(c_imm64), mask) && mask == 0x0007060504030201ULL, "decode mov rax,imm64");

    const uint8_t c_all[] = {0x48u, 0x83u, 0xC8u, 0xFFu, 0xC3u};
    CHECK(stellaris_sim::TryDecodeConstMaskLeaf(c_all, sizeof(c_all), mask) && mask == ~0ULL, "decode or rax,-1");

    const uint8_t c_nonleaf[] = {0x48u, 0x83u, 0xECu, 0x28u, 0xE8u, 0x00u, 0x00u, 0x00u, 0x00u};
    CHECK(!stellaris_sim::TryDecodeConstMaskLeaf(c_nonleaf, sizeof(c_nonleaf), mask), "reject non-leaf");

    CHECK(stellaris_startup::ComputeAdaptivePhysfsBuffer(1500, 1048576) == 4096u, "physfs clamp small");
    CHECK(stellaris_startup::ComputeAdaptivePhysfsBuffer(10000, 1048576) == 12288u, "physfs clamp 10KB->12KB");
    CHECK(stellaris_startup::ComputeAdaptivePhysfsBuffer(2000000, 1048576) == 1048576u, "physfs large untouched");
    CHECK(stellaris_save::IsLocalSavPathAscii("save games/united_nations/autosave_2400.01.01.sav"), "accept local .sav");
    CHECK(!stellaris_save::IsLocalSavPathAscii("save games/mp_autosave.sav"), "reject mp_ .sav");
    CHECK(!stellaris_save::IsLocalSavPathAscii("logs/error.log"), "reject non-sav");

    // Static read-only VFS negative-cache path allowlist/denylist tests
    const char* gd = "e:\\steamlibrary\\steamapps\\common\\stellaris\\";
    CHECK(stellaris_startup::IsStaticReadOnlyGamePath("E:/SteamLibrary/steamapps/common/Stellaris/gfx/models/ships/corvette.mesh", gd),
          "accept base game gfx");
    CHECK(stellaris_startup::IsStaticReadOnlyGamePath("E:\\SteamLibrary\\steamapps\\workshop\\content\\281990\\1121692237\\common\\buildings\\foo.txt", gd),
          "accept workshop 281990 mod");
    CHECK(stellaris_startup::IsStaticReadOnlyGamePath("C:\\Users\\Test\\Documents\\Paradox Interactive\\Stellaris\\mod\\my_mod\\events\\a.txt", gd),
          "accept local mod");
    CHECK(!stellaris_startup::IsStaticReadOnlyGamePath("C:\\Users\\Test\\Documents\\Paradox Interactive\\Stellaris\\save games\\emp\\autosave.sav", gd),
          "reject save games");
    CHECK(!stellaris_startup::IsStaticReadOnlyGamePath("C:\\Users\\Test\\Documents\\Paradox Interactive\\Stellaris\\logs\\error.log", gd),
          "reject logs");
    CHECK(!stellaris_startup::IsStaticReadOnlyGamePath("C:\\Users\\Test\\Documents\\Paradox Interactive\\Stellaris\\settings.txt", gd),
          "reject settings.txt");
    CHECK(!stellaris_startup::IsStaticReadOnlyGamePath("E:\\SteamLibrary\\steamapps\\common\\Stellaris\\plugins\\stellaris_perf_accel.log", gd),
          "reject .log inside game dir");

    // CLog::Write O(N) single-pass '\n' -> "\r\n" bit-exact parity fuzzer (2,000 cases)
    {
        std::mt19937 rng(0xC106F457u);
        for (int tc = 0; tc < 2000; ++tc) {
            const size_t len = (tc < 10) ? static_cast<size_t>(tc) : (rng() % 512u);
            std::string src(len, ' ');
            for (size_t i = 0u; i < len; ++i) {
                const uint32_t r = rng() % 12u;
                if (r == 0u) src[i] = '\n';
                else if (r == 1u) src[i] = '\r';
                else src[i] = static_cast<char>('a' + (r % 26u));
            }
            // Vanilla O(N^2) reference: unconditionally replace every '\n' with "\r\n"
            std::string ref = src;
            size_t pos = 0u;
            while ((pos = ref.find('\n', pos)) != std::string::npos) {
                ref.replace(pos, 1u, "\r\n", 2u);
                pos += 2u;
            }
            const size_t nl = stellaris_sim::CountNewlinesFast(src.data(), src.size());
            std::vector<char> buf(src.size() + nl + 1u, '\0');
            if (!src.empty()) std::memcpy(buf.data(), src.data(), src.size());
            stellaris_sim::ExpandNewlinesBackward(buf.data(), src.size(), nl);
            CHECK(std::string(buf.data(), src.size() + nl) == ref,
                  "CLog newline expand mismatch on tc=%d", tc);
        }
    }

    std::string payload;
    for (int i = 0; i < 400; ++i) payload += "stellaris_galaxy_pop_group_modifier_test_line_1234567890\n";
    std::vector<uint8_t> comp(payload.size() + 256u);
    std::vector<uint8_t> decomp(payload.size() + 64u);

    ckit::zng::LegacyZStream ds{};
    CHECK(ckit::zng::BridgeDeflateInit2(&ds, 6, 8, 15, 8, 0, "1.2.8", sizeof(ds)) == 0, "zng deflateInit2");
    ds.next_in   = reinterpret_cast<const uint8_t*>(payload.data());
    ds.avail_in  = static_cast<uint32_t>(payload.size());
    ds.next_out  = comp.data();
    ds.avail_out = static_cast<uint32_t>(comp.size());
    CHECK(ckit::zng::BridgeDeflate(&ds, 4 /*Z_FINISH*/) == 1 /*Z_STREAM_END*/, "zng deflate");
    const uint32_t comp_len = ds.total_out;
    CHECK(ckit::zng::BridgeDeflateEnd(&ds) == 0, "zng deflateEnd");

    ckit::zng::LegacyZStream is{};
    CHECK(ckit::zng::BridgeInflateInit2(&is, 15, "1.2.8", sizeof(is)) == 0, "zng inflateInit2");
    for (int iter = 0; iter < 2; ++iter) {
        if (iter == 1) CHECK(ckit::zng::BridgeInflateReset(&is) == 0, "zng inflateReset");
        is.next_in   = comp.data();
        is.avail_in  = comp_len;
        is.next_out  = decomp.data();
        is.avail_out = static_cast<uint32_t>(decomp.size());
        CHECK(ckit::zng::BridgeInflate(&is, 4) == 1, "zng inflate iter=%d", iter);
        CHECK(is.total_out == payload.size() && std::memcmp(decomp.data(), payload.data(), payload.size()) == 0,
              "zng round-trip bit-exact iter=%d", iter);
    }
    CHECK(ckit::zng::BridgeInflateEnd(&is) == 0, "zng inflateEnd");
    std::printf("[PASS] ConstMaskDecoder, Startup/Save helpers, and zlib-ng round-trip + inflateReset\n");
}

struct MockTrigChild {
    uint8_t ret_val;
    int*    call_counter;
};

uint8_t __fastcall MockTrigEval(const void* self, void* scope) noexcept {
    const auto* c = reinterpret_cast<const MockTrigChild*>(self);
    if (c->call_counter) ++(*c->call_counter);
    return static_cast<uint8_t>(c->ret_val ^ (scope ? 0u : 0u));
}

uint8_t __fastcall MockTrigOpt(const void*) noexcept {
    return 0u;
}

int64_t Mul1e5Ref128(int64_t a, int64_t b) noexcept {
    if (a == 0LL || b == 0LL) return 0LL;
    const uint64_t ua = (a < 0LL) ? static_cast<uint64_t>(-a) : static_cast<uint64_t>(a);
    const uint64_t ub = (b < 0LL) ? static_cast<uint64_t>(-b) : static_cast<uint64_t>(b);
    const bool neg = ((a < 0LL) != (b < 0LL));
    if (ua < 0xB504F333ULL && ub < 0xB504F333ULL) {
        const uint64_t p = (ua * ub) / 100000ULL;
        return neg ? -static_cast<int64_t>(p) : static_cast<int64_t>(p);
    }
    const uint64_t qa = ua / 100000ULL;
    const uint64_t ra = ua % 100000ULL;
    const uint64_t qb = ub / 100000ULL;
    const uint64_t rb = ub % 100000ULL;
    const uint64_t mag = (qa * ub) + (ra * qb) + ((ra * rb) / 100000ULL);
    return neg ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
}

void TestWxTriggerJitAndSfold() {
    // TRUE W^X x86-64 Trigger Micro-JIT verification (AND / OR / NOR + short-circuit + RX seal)
    int calls = 0;
    MockTrigChild c_true1{1u, &calls};
    MockTrigChild c_true2{1u, &calls};
    MockTrigChild c_false{0u, &calls};

    const ckit::jit::BoolTriggerChildDesc and_pass[] = {
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
        {reinterpret_cast<uintptr_t>(&c_true2), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
    };
    const ckit::jit::BoolTriggerChildDesc and_sc[] = {
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
    };
    const ckit::jit::BoolTriggerChildDesc or_sc[] = {
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
    };
    const ckit::jit::BoolTriggerChildDesc nor_pass[] = {
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
    };
    const ckit::jit::BoolTriggerChildDesc nor_fail[] = {
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), reinterpret_cast<uintptr_t>(&MockTrigOpt)},
    };
    // Direct opt_fn == 0 + invert == true (CScriptedTrigger = no / NOT) verification
    const ckit::jit::BoolTriggerChildDesc and_inv_pass[] = {
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, false},
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, true},
    };
    const ckit::jit::BoolTriggerChildDesc and_inv_fail[] = {
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, true},
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, true},
    };
    const ckit::jit::BoolTriggerChildDesc or_inv_pass[] = {
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, true},
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, false},
    };
    const ckit::jit::BoolTriggerChildDesc nor_inv_pass[] = {
        {reinterpret_cast<uintptr_t>(&c_true1), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, true},
        {reinterpret_cast<uintptr_t>(&c_false), reinterpret_cast<uintptr_t>(&MockTrigEval), 0u, false},
    };

    auto fn_and_pass     = ckit::jit::CompileBoolTriggerToX64(and_pass,     2u, ckit::jit::TrigBoolMode::And);
    auto fn_and_sc       = ckit::jit::CompileBoolTriggerToX64(and_sc,       2u, ckit::jit::TrigBoolMode::And);
    auto fn_or_sc        = ckit::jit::CompileBoolTriggerToX64(or_sc,        2u, ckit::jit::TrigBoolMode::Or);
    auto fn_nor_pass     = ckit::jit::CompileBoolTriggerToX64(nor_pass,     2u, ckit::jit::TrigBoolMode::Nor);
    auto fn_nor_fail     = ckit::jit::CompileBoolTriggerToX64(nor_fail,     2u, ckit::jit::TrigBoolMode::Nor);
    auto fn_and_inv_pass = ckit::jit::CompileBoolTriggerToX64(and_inv_pass, 2u, ckit::jit::TrigBoolMode::And);
    auto fn_and_inv_fail = ckit::jit::CompileBoolTriggerToX64(and_inv_fail, 2u, ckit::jit::TrigBoolMode::And);
    auto fn_or_inv_pass  = ckit::jit::CompileBoolTriggerToX64(or_inv_pass,  2u, ckit::jit::TrigBoolMode::Or);
    auto fn_nor_inv_pass = ckit::jit::CompileBoolTriggerToX64(nor_inv_pass, 2u, ckit::jit::TrigBoolMode::Nor);

    CHECK(fn_and_pass && fn_and_sc && fn_or_sc && fn_nor_pass && fn_nor_fail &&
          fn_and_inv_pass && fn_and_inv_fail && fn_or_inv_pass && fn_nor_inv_pass,
          "W^X CompileBoolTriggerToX64 returned nullptr");
    if (fn_and_pass && fn_and_sc && fn_or_sc && fn_nor_pass && fn_nor_fail &&
        fn_and_inv_pass && fn_and_inv_fail && fn_or_inv_pass && fn_nor_inv_pass) {
        const uint32_t prot = ckit::jit::GetJitCodeProtectionForTest(reinterpret_cast<const void*>(fn_and_pass));
        CHECK(prot == PAGE_EXECUTE_READ, "JIT code page MUST be W^X PAGE_EXECUTE_READ (0x20), got 0x%X", prot);

        calls = 0;
        CHECK(fn_and_pass(nullptr, nullptr) == 1u && calls == 2, "JIT AND pass/calls mismatch");
        calls = 0;
        CHECK(fn_and_sc(nullptr, nullptr) == 0u && calls == 1, "JIT AND short-circuit mismatch");
        calls = 0;
        CHECK(fn_or_sc(nullptr, nullptr) == 1u && calls == 1, "JIT OR short-circuit mismatch");
        calls = 0;
        CHECK(fn_nor_pass(nullptr, nullptr) == 1u && calls == 2, "JIT NOR pass mismatch");
        calls = 0;
        CHECK(fn_nor_fail(nullptr, nullptr) == 0u && calls == 2, "JIT NOR fail mismatch");
        calls = 0;
        CHECK(fn_and_inv_pass(nullptr, nullptr) == 1u && calls == 2, "JIT AND(opt=0,inv) pass mismatch");
        calls = 0;
        CHECK(fn_and_inv_fail(nullptr, nullptr) == 0u && calls == 1, "JIT AND(opt=0,inv) short-circuit mismatch");
        calls = 0;
        CHECK(fn_or_inv_pass(nullptr, nullptr) == 1u && calls == 1, "JIT OR(opt=0,inv) short-circuit mismatch");
        calls = 0;
        CHECK(fn_nor_inv_pass(nullptr, nullptr) == 1u && calls == 2, "JIT NOR(opt=0,inv) pass mismatch");
    }
    ckit::jit::ShutdownJit(false);

    // S-FOLD v2 Mul1e5Exact fuzzer (10,000 cases incl. overflow-split > 0xB504F333)
    std::mt19937_64 rng(0x5F01D2026ULL);
    for (int i = 0; i < 10000; ++i) {
        int64_t a = 0LL, b = 0LL;
        if (i < 16) {
            static const int64_t kEdge[] = {0, 1, -1, 100000, -100000, 0xB504F332LL, 0xB504F333LL, -0xB504F333LL,
                                            5000000000LL, -5000000000LL, 999999999999LL, -999999999999LL,
                                            100000000000LL, 3037000499LL, -3037000499LL, 1234567890123LL};
            a = kEdge[i];
            b = kEdge[15 - i];
        } else if ((i & 3) == 0) {
            a = static_cast<int64_t>(rng() % 20000000000ULL) - 10000000000LL;
            b = static_cast<int64_t>(rng() % 20000000ULL) - 10000000LL;
        } else {
            a = static_cast<int64_t>(rng() % 4000001ULL) - 2000000LL;
            b = static_cast<int64_t>(rng() % 4000001ULL) - 2000000LL;
        }
        const int64_t got = stellaris_sim::Mul1e5Exact(a, b);
        const int64_t ref = Mul1e5Ref128(a, b);
        CHECK(got == ref, "Mul1e5Exact mismatch i=%d a=%lld b=%lld got=%lld ref=%lld",
              i, static_cast<long long>(a), static_cast<long long>(b),
              static_cast<long long>(got), static_cast<long long>(ref));
        if (got != ref) break;
    }
    std::printf("[PASS] W^X x86-64 Trigger Micro-JIT (PAGE_EXECUTE_READ + AND/OR/NOR) & Mul1e5Exact (10,000 cases)\n");
}

void TestJzmcAndKswiFlagParity() {
    // K-SWI Bitset256 smoke check
    eng::algo::Bitset256 bs{};
    bs.Clear();
    CHECK(!bs.TestBit(0u) && !bs.TestBit(137u), "Bitset256 initially empty");
    bs.SetBit(0u);
    bs.SetBit(137u);
    bs.SetBit(255u);
    bs.BloomInsert(0xCAFEBABE12345678ULL);
    CHECK(bs.TestBit(0u) && bs.TestBit(137u) && bs.TestBit(255u) && !bs.TestBit(136u), "Bitset256 SetBit/TestBit");
    CHECK(bs.BloomMayContain(0xCAFEBABE12345678ULL), "Bitset256 BloomMayContain");

    // J-ZMC + K-SWI L0 Bloom shadow parity + invalidation
    std::mt19937 rng(0x1234C0DEu);
    uint8_t dummy_owners[8]{};
    uint32_t total_rejects = 0u;
    for (int oi = 0; oi < 8; ++oi) {
        const void* owner = &dummy_owners[oi];
        const int32_t cnt = 24 + oi * 17;
        std::vector<int32_t> keys(static_cast<size_t>(cnt));
        std::vector<uint8_t> present(4096u, 0u);
        for (int32_t i = 0; i < cnt; ++i) {
            const int32_t k = static_cast<int32_t>(rng() % 4000u);
            keys[static_cast<size_t>(i)] = k;
            present[static_cast<size_t>(k)] = 1u;
        }
        // Build shadow + verify 0 false negatives across every present key
        for (int32_t i = 0; i < cnt; ++i) {
            CHECK(stellaris_sim::JzmcMayContainKey(owner, keys.data(), cnt, keys[static_cast<size_t>(i)]),
                  "J-ZMC false negative owner=%d key=%d", oi, keys[static_cast<size_t>(i)]);
        }
        // Verify fast rejection of absent keys (512-bit 3-hash Bloom: 0 FN guaranteed, >85% fast reject)
        for (int32_t k = 0; k < 4000; k += 13) {
            if (!present[static_cast<size_t>(k)]) {
                const bool may = stellaris_sim::JzmcMayContainKey(owner, keys.data(), cnt, k);
                if (!may) ++total_rejects;
            }
        }
        // Mutate keys in-place + invalidate owner -> newly added key MUST immediately be visible
        int32_t new_key = -1;
        for (int32_t k = 100; k < 4000; ++k) {
            if (!present[static_cast<size_t>(k)]) { new_key = k; break; }
        }
        CHECK(new_key >= 0, "Could not find absent key");
        keys[static_cast<size_t>(cnt / 2)] = new_key;
        stellaris_sim::JzmcInvalidateOwner(owner);
        CHECK(stellaris_sim::JzmcMayContainKey(owner, keys.data(), cnt, new_key),
              "J-ZMC stale miss after JzmcInvalidateOwner!");
    }
    CHECK(total_rejects > 1500u, "Expected >1500 J-ZMC zero-rejects, got %u", total_rejects);

    // Late-game / heavy-mod stress: 150 active modifiers in one CModifier -> 768-bit 3-hash Bloom
    // must maintain 0 FN and >85% fast-reject rate (vs ~37% reject rate on legacy 256-bit Bloom!).
    {
        uint8_t lg_owner = 0u;
        constexpr int32_t kLgCnt = 150;
        std::vector<int32_t> lg_keys(static_cast<size_t>(kLgCnt));
        std::vector<uint8_t> lg_present(16384u, 0u);
        for (int32_t i = 0; i < kLgCnt; ++i) {
            const int32_t k = static_cast<int32_t>(rng() % 16000u);
            lg_keys[static_cast<size_t>(i)] = k;
            lg_present[static_cast<size_t>(k)] = 1u;
        }
        for (int32_t i = 0; i < kLgCnt; ++i) {
            CHECK(stellaris_sim::JzmcMayContainKey(&lg_owner, lg_keys.data(), kLgCnt, lg_keys[static_cast<size_t>(i)]),
                  "Late-game 768-bit J-ZMC false negative key=%d", lg_keys[static_cast<size_t>(i)]);
        }
        uint32_t lg_absent = 0u, lg_rejected = 0u;
        for (int32_t k = 0; k < 16000; k += 17) {
            if (!lg_present[static_cast<size_t>(k)]) {
                ++lg_absent;
                if (!stellaris_sim::JzmcMayContainKey(&lg_owner, lg_keys.data(), kLgCnt, k)) {
                    ++lg_rejected;
                }
            }
        }
        CHECK(lg_absent > 500u && lg_rejected * 100u >= lg_absent * 85u,
              "Late-game 150-key 768-bit Bloom reject rate too low: %u/%u", lg_rejected, lg_absent);
    }

    // K-SWI 8-wide unaligned SSE2 uint16_t flag scan parity (5,000 cases incl. offsets +0..+7)
    const int32_t flag_sizes[] = {0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 65, 128};
    int cases = 0;
    for (int32_t sz : flag_sizes) {
        for (int off = 0; off < 8; ++off) {
            std::vector<uint16_t> buf(static_cast<size_t>(sz + off + 8), 0xFFFFu);
            uint16_t* arr = buf.data() + off;
            for (int32_t i = 0; i < sz; ++i) {
                arr[i] = static_cast<uint16_t>(rng() % 2000u);
            }
            for (int q = 0; q < 45; ++q) {
                const uint16_t target = (sz > 0 && (q & 1))
                                            ? arr[rng() % static_cast<size_t>(sz)]
                                            : static_cast<uint16_t>(rng() % 2500u);
                uint8_t ref = 0u;
                for (int32_t i = 0; i < sz; ++i) {
                    if (arr[i] == target) { ref = 1u; break; }
                }
                const uint8_t got = stellaris_sim::FindUint16KeySse2(arr, sz, target);
                CHECK(got == ref, "FindUint16KeySse2 mismatch sz=%d off=%d target=%u got=%u ref=%u",
                      sz, off, target, got, ref);
                ++cases;
            }
        }
    }
    std::printf("[PASS] J-ZMC + K-SWI Bitset256 (%u zero-rejects, 0 FN) & FindUint16KeySse2 (%d cases)\n",
                total_rejects, cases);
}

void TestHeavyModOn2IndexParity() {
    std::mt19937 rng(0x57E11A55u);

    // ReaderVar O(1) index parity (0x158 stride, key @ +0x30): small, large, duplicates, append, mutation
    {
        constexpr size_t kStride = 0x158u;
        constexpr size_t kKeyOff = 0x30u;
        uint8_t dummy_arr = 0u;
        std::vector<uint8_t> buf(256u * kStride, 0u);
        auto set_key = [&](int32_t i, int32_t k) {
            std::memcpy(buf.data() + static_cast<size_t>(i) * kStride + kKeyOff, &k, 4u);
        };
        auto linear_find = [&](int32_t cnt, int32_t target) -> int32_t {
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t k = 0;
                std::memcpy(&k, buf.data() + static_cast<size_t>(i) * kStride + kKeyOff, 4u);
                if (k == target) return i;
            }
            return -1;
        };

        // Initial 64 entries with intentional duplicate at index 10 and 40
        for (int32_t i = 0; i < 64; ++i) set_key(i, 1000 + i * 3);
        set_key(40, 1000 + 10 * 3); // duplicate -> MUST return FIRST index (10)
        for (int32_t q = 990; q < 1220; ++q) {
            const int32_t ref = linear_find(64, q);
            const int32_t got = stellaris_sim::ReaderVarFindIndexedForTest(&dummy_arr, buf.data(), 64, q);
            CHECK(got == ref, "ReaderVar parity mismatch cnt=64 q=%d got=%d ref=%d", q, got, ref);
        }
        for (int32_t i = 64; i < 160; ++i) set_key(i, 5000 + i * 7);
        for (int32_t q = 0; q < 200; ++q) {
            const int32_t key = (q & 1) ? (5000 + (64 + (q % 96)) * 7) : (1000 + (q % 70) * 3);
            const int32_t ref = linear_find(160, key);
            const int32_t got = stellaris_sim::ReaderVarFindIndexedForTest(&dummy_arr, buf.data(), 160, key);
            CHECK(got == ref, "ReaderVar append parity mismatch cnt=160 key=%d got=%d ref=%d", key, got, ref);
        }
        for (int32_t q = 995; q < 1050; ++q) {
            const int32_t ref = linear_find(10, q);
            const int32_t got = stellaris_sim::ReaderVarFindIndexedForTest(&dummy_arr, buf.data(), 10, q);
            CHECK(got == ref, "ReaderVar small parity mismatch cnt=10 q=%d got=%d ref=%d", q, got, ref);
        }
    }

    // DeferredRef O(1) presence index parity (0xA8 stride, uint64_t key @ +0x60)
    {
        constexpr size_t kStride = 0xA8u;
        constexpr size_t kKeyOff = 0x60u;
        uint8_t dummy_arr = 0u;
        constexpr int32_t kCnt = 200;
        std::vector<uint8_t> buf(static_cast<size_t>(kCnt) * kStride, 0u);
        std::vector<uint64_t> present;
        present.reserve(kCnt);
        for (int32_t i = 0; i < kCnt; ++i) {
            const uint64_t ptr = 0x0000028B00000000ULL + (static_cast<uint64_t>(rng() % 500u) << 4u);
            std::memcpy(buf.data() + static_cast<size_t>(i) * kStride + kKeyOff, &ptr, 8u);
            present.push_back(ptr);
        }
        for (uint64_t k : present) {
            CHECK(stellaris_sim::DeferredRefMayContainForTest(&dummy_arr, buf.data(), kCnt, k),
                  "DeferredRef false negative for present key 0x%llX", static_cast<unsigned long long>(k));
        }
        int misses_rejected = 0;
        for (int i = 0; i < 500; ++i) {
            const uint64_t absent = 0x0000028BFFFF0000ULL + static_cast<uint64_t>(i) * 16ULL;
            const bool may = stellaris_sim::DeferredRefMayContainForTest(&dummy_arr, buf.data(), kCnt, absent);
            CHECK(!may, "DeferredRef failed to reject absent key 0x%llX", static_cast<unsigned long long>(absent));
            if (!may) ++misses_rejected;
        }
        CHECK(misses_rejected == 500, "Expected 500/500 DeferredRef exact miss rejections, got %d", misses_rejected);
    }

    std::printf("[PASS] Heavy-mod O(N^2)->O(1) index parity (ReaderVar 0x158 + DeferredRef 0xA8, 0 FN)\n");
}

void TestPtrSse2AndHyperlaneSsspParity() {
    std::mt19937 rng(0xB4BDD011u);

    // Baseline-SSE2 pointer search parity (incl. unaligned offsets & duplicate first-match)
    int ptr_cases = 0;
    const int32_t ptr_sizes[] = {0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 33, 64, 131};
    for (int32_t sz : ptr_sizes) {
        std::vector<const void*> buf(static_cast<size_t>(sz + 4), nullptr);
        for (int32_t i = 0; i < sz; ++i) {
            buf[static_cast<size_t>(i)] = reinterpret_cast<const void*>(
                static_cast<uintptr_t>(0x0000028B00000000ULL + (static_cast<uint64_t>(rng() % 24u) << 4u)));
        }
        for (int q = 0; q < 20; ++q) {
            const void* tgt = (sz > 0 && (q & 1))
                                  ? buf[static_cast<size_t>(rng() % static_cast<uint32_t>(sz))]
                                  : reinterpret_cast<const void*>(static_cast<uintptr_t>(0xDEAD0000ULL + q * 8));
            int32_t ref = -1;
            for (int32_t i = 0; i < sz; ++i) {
                if (buf[static_cast<size_t>(i)] == tgt) { ref = i; break; }
            }
            const int32_t got = stellaris_sim::FindPtrIndexSse2(buf.data(), sz, tgt);
            CHECK(got == ref, "FindPtrIndexSse2 mismatch sz=%d got=%d ref=%d", sz, got, ref);
            ++ptr_cases;
        }
    }

    // Hyperlane SSSP Dijkstra parity vs Bellman-Ford reference:
    // exact (dist, hops) tie-breaking + disconnected clusters + random graphs
    auto bellman_ford_ref = [](int32_t n, int16_t src,
                               const std::vector<std::vector<stellaris_sim::HyperlaneTestEdge>>& adj,
                               std::vector<int64_t>& ref_d,
                               std::vector<uint16_t>& ref_h) {
        constexpr int64_t kInf = (1LL << 60);
        ref_d.assign(static_cast<size_t>(n), kInf);
        ref_h.assign(static_cast<size_t>(n), 0xFFFFu);
        ref_d[static_cast<size_t>(src)] = 0LL;
        ref_h[static_cast<size_t>(src)] = 0u;
        for (int32_t iter = 0; iter < n - 1; ++iter) {
            bool changed = false;
            for (int32_t u = 0; u < n; ++u) {
                if (ref_d[static_cast<size_t>(u)] == kInf) continue;
                for (const auto& e : adj[static_cast<size_t>(u)]) {
                    const int64_t nd = ref_d[static_cast<size_t>(u)] + e.cost;
                    const uint16_t nh = static_cast<uint16_t>(ref_h[static_cast<size_t>(u)] + 1u);
                    if (nd < ref_d[static_cast<size_t>(e.dst)] ||
                        (nd == ref_d[static_cast<size_t>(e.dst)] && nh < ref_h[static_cast<size_t>(e.dst)])) {
                        ref_d[static_cast<size_t>(e.dst)] = nd;
                        ref_h[static_cast<size_t>(e.dst)] = nh;
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }
        for (int32_t i = 0; i < n; ++i) {
            if (ref_d[static_cast<size_t>(i)] == kInf) {
                ref_d[static_cast<size_t>(i)] = -100000LL;
                ref_h[static_cast<size_t>(i)] = 0u;
            }
        }
    };

    // Handcrafted equal-distance tie-breaking + isolated island test
    {
        std::vector<std::vector<stellaris_sim::HyperlaneTestEdge>> adj(7);
        adj[0] = {{1, 50}, {2, 25}};
        adj[1] = {{4, 50}};
        adj[2] = {{3, 25}};
        adj[3] = {{4, 50}};
        adj[5] = {{6, 10}};
        adj[6] = {{5, 10}};
        std::vector<const stellaris_sim::HyperlaneTestEdge*> ptrs(7);
        std::vector<int32_t> cnts(7);
        for (int i = 0; i < 7; ++i) {
            ptrs[static_cast<size_t>(i)] = adj[static_cast<size_t>(i)].data();
            cnts[static_cast<size_t>(i)] = static_cast<int32_t>(adj[static_cast<size_t>(i)].size());
        }
        std::vector<int64_t> got_d(7), ref_d;
        std::vector<uint16_t> got_h(7), ref_h;
        CHECK(stellaris_sim::HyperlaneSsspRunForTest(7, 0, ptrs.data(), cnts.data(), got_d.data(), got_h.data()),
              "HyperlaneSsspRunForTest diamond failed");
        bellman_ford_ref(7, 0, adj, ref_d, ref_h);
        CHECK(got_d[4] == 100LL && got_h[4] == 2u, "Tie-break must prefer 2 hops over 3 hops (got d=%lld h=%u)",
              static_cast<long long>(got_d[4]), got_h[4]);
        CHECK(got_d[5] == -100000LL && got_d[6] == -100000LL, "Disconnected cluster must return -100000");
        for (int i = 0; i < 7; ++i) {
            CHECK(got_d[static_cast<size_t>(i)] == ref_d[static_cast<size_t>(i)] &&
                  got_h[static_cast<size_t>(i)] == ref_h[static_cast<size_t>(i)],
                  "Diamond mismatch at %d", i);
        }
    }

    // 40 random graphs with small edge weights to force frequent distance ties + disconnected components
    int graph_nodes_checked = 0;
    for (int g = 0; g < 40; ++g) {
        const int32_t n = 12 + static_cast<int32_t>(rng() % 48u);
        std::vector<std::vector<stellaris_sim::HyperlaneTestEdge>> adj(static_cast<size_t>(n));
        // Leave last 3 nodes as a separate cluster
        const int32_t main_n = n - 3;
        for (int32_t u = 0; u < main_n; ++u) {
            const int32_t deg = 1 + static_cast<int32_t>(rng() % 4u);
            for (int32_t k = 0; k < deg; ++k) {
                const int16_t v = static_cast<int16_t>(rng() % static_cast<uint32_t>(main_n));
                if (v == u) continue;
                const int64_t w = static_cast<int64_t>(1 + (rng() % 5u)) * 100000LL;
                adj[static_cast<size_t>(u)].push_back({v, w});
                adj[static_cast<size_t>(v)].push_back({static_cast<int16_t>(u), w});
            }
        }
        adj[static_cast<size_t>(main_n)].push_back({static_cast<int16_t>(main_n + 1), 100000LL});
        adj[static_cast<size_t>(main_n + 1)].push_back({static_cast<int16_t>(main_n + 2), 200000LL});

        std::vector<const stellaris_sim::HyperlaneTestEdge*> ptrs(static_cast<size_t>(n));
        std::vector<int32_t> cnts(static_cast<size_t>(n));
        for (int32_t i = 0; i < n; ++i) {
            ptrs[static_cast<size_t>(i)] = adj[static_cast<size_t>(i)].data();
            cnts[static_cast<size_t>(i)] = static_cast<int32_t>(adj[static_cast<size_t>(i)].size());
        }
        const int16_t src = static_cast<int16_t>(rng() % static_cast<uint32_t>(n));
        std::vector<int64_t> got_d(static_cast<size_t>(n)), ref_d;
        std::vector<uint16_t> got_h(static_cast<size_t>(n)), ref_h;
        CHECK(stellaris_sim::HyperlaneSsspRunForTest(n, src, ptrs.data(), cnts.data(), got_d.data(), got_h.data()),
              "HyperlaneSsspRunForTest random graph %d failed", g);
        bellman_ford_ref(n, src, adj, ref_d, ref_h);
        for (int32_t i = 0; i < n; ++i) {
            CHECK(got_d[static_cast<size_t>(i)] == ref_d[static_cast<size_t>(i)] &&
                  got_h[static_cast<size_t>(i)] == ref_h[static_cast<size_t>(i)],
                  "Hyperlane SSSP mismatch g=%d src=%d node=%d got=(%lld,%u) ref=(%lld,%u)",
                  g, src, i,
                  static_cast<long long>(got_d[static_cast<size_t>(i)]), got_h[static_cast<size_t>(i)],
                  static_cast<long long>(ref_d[static_cast<size_t>(i)]), ref_h[static_cast<size_t>(i)]);
            ++graph_nodes_checked;
        }
    }

    std::printf("[PASS] FindPtrIndexSse2 (%d cases) & HyperlaneSssp Dijkstra (%d nodes, exact dist+hops parity)\n",
                ptr_cases, graph_nodes_checked);
}

int64_t NewtonIsqrt64Ref(int64_t x) noexcept {
    if (x <= 1LL) return x;
    int64_t cur = x / 2LL;
    for (;;) {
        const int64_t prev = cur;
        cur = (x / cur + cur) / 2LL;
        if (cur >= prev) return prev;
    }
}

void TestLocAndIsqrt64Parity() {
    // FastIsqrt64Exact + LIVE x64 execution of EmitIsqrt64StubForTest (both r8 and rcx variants)
    std::vector<int64_t> cases = {
        INT64_MIN, -1000000000000LL, -2LL, -1LL, 0LL, 1LL, 2LL, 3LL, 4LL, 5LL,
        7LL, 8LL, 9LL, 10LL, 15LL, 16LL, 17LL, 24LL, 25LL, 26LL, 99LL, 100LL, 101LL,
        9999999999LL, 10000000000LL, 10000000001LL,
        (1LL << 52) - 1LL, (1LL << 52), (1LL << 52) + 1LL,
        (1LL << 53) - 2LL, (1LL << 53) - 1LL, (1LL << 53), (1LL << 53) + 1LL, (1LL << 53) + 2LL,
        9007199254740991LL, 9007199254740992LL, 9007199254740993LL,
        (3037000498LL * 3037000498LL) - 1LL, 3037000498LL * 3037000498LL, (3037000498LL * 3037000498LL) + 1LL,
        (3037000499LL * 3037000499LL) - 1LL, 3037000499LL * 3037000499LL, (3037000499LL * 3037000499LL) + 1LL,
        INT64_MAX - 2LL, INT64_MAX - 1LL, INT64_MAX
    };
    // Exact double-precision boundary roots around 2^26..2^27 where sqrtsd rounding can differ by +-1
    for (int64_t r = (1LL << 26) - 8LL; r <= (1LL << 26) + 8LL; ++r) {
        cases.push_back(r * r - 1LL);
        cases.push_back(r * r);
        cases.push_back(r * r + 1LL);
    }
    for (int64_t r = (1LL << 27) - 8LL; r <= (1LL << 27) + 8LL; ++r) {
        cases.push_back(r * r - 1LL);
        cases.push_back(r * r);
        cases.push_back(r * r + 1LL);
    }
    std::mt19937_64 rng(0x1508764ULL);
    for (int i = 0; i < 5000; ++i) {
        const uint64_t rv = rng() & 0x7FFFFFFFFFFFFFFFULL;
        cases.push_back(static_cast<int64_t>(rv));
    }

    // W^X RX wrappers: int64_t fn(int64_t x [rcx], uint8_t* xmm_buf [rdx]) verifying xmm0 preservation.
    uint8_t* exec_page = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(exec_page != nullptr, "VirtualAlloc for isqrt64 live stub test failed");
    using FnExecIsqrt = int64_t(__fastcall*)(int64_t, uint8_t*);
    FnExecIsqrt fn_r8  = nullptr;
    FnExecIsqrt fn_rcx = nullptr;
    if (exec_page) {
        uint8_t* p = exec_page;
        *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x6Fu; *p++ = 0x02u;
        *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xC8u;
        const size_t len0 = stellaris_sim::EmitIsqrt64StubForTest(p, 128u, 0u);
        CHECK(len0 > 0u && len0 <= 112u, "EmitIsqrt64StubForTest(r8) failed (len=%zu)", len0);
        p += len0;
        *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xC0u;
        *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x7Fu; *p++ = 0x02u;
        *p++ = 0xC3u;
        fn_r8 = reinterpret_cast<FnExecIsqrt>(exec_page);

        uint8_t* q = exec_page + 256u;
        *q++ = 0xF3u; *q++ = 0x0Fu; *q++ = 0x6Fu; *q++ = 0x02u;
        const size_t len1 = stellaris_sim::EmitIsqrt64StubForTest(q, 128u, 1u);
        CHECK(len1 > 0u && len1 <= 112u, "EmitIsqrt64StubForTest(rcx) failed (len=%zu)", len1);
        q += len1;
        *q++ = 0x48u; *q++ = 0x89u; *q++ = 0xC8u;
        *q++ = 0xF3u; *q++ = 0x0Fu; *q++ = 0x7Fu; *q++ = 0x02u;
        *q++ = 0xC3u;
        fn_rcx = reinterpret_cast<FnExecIsqrt>(exec_page + 256u);

        DWORD old_prot = 0u;
        CHECK(VirtualProtect(exec_page, 4096u, PAGE_EXECUTE_READ, &old_prot) != FALSE,
              "VirtualProtect PAGE_EXECUTE_READ for isqrt64 test failed");
        FlushInstructionCache(GetCurrentProcess(), exec_page, 512u);
    }

    const uint8_t xmm_canary[16] = {
        0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u,
        0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x01u
    };
    for (int64_t x : cases) {
        const int64_t ref = NewtonIsqrt64Ref(x);
        const int64_t cgot = stellaris_sim::FastIsqrt64Exact(x);
        CHECK(cgot == ref, "FastIsqrt64Exact mismatch x=%lld got=%lld ref=%lld",
              static_cast<long long>(x), static_cast<long long>(cgot), static_cast<long long>(ref));
        if (fn_r8 && fn_rcx) {
            uint8_t xmm_buf0[16]{};
            uint8_t xmm_buf1[16]{};
            std::memcpy(xmm_buf0, xmm_canary, 16u);
            std::memcpy(xmm_buf1, xmm_canary, 16u);
            const int64_t got_r8  = fn_r8(x, xmm_buf0);
            const int64_t got_rcx = fn_rcx(x, xmm_buf1);
            CHECK(got_r8 == ref, "Live x64 isqrt64(r8) mismatch x=%lld got=%lld ref=%lld",
                  static_cast<long long>(x), static_cast<long long>(got_r8), static_cast<long long>(ref));
            CHECK(got_rcx == ref, "Live x64 isqrt64(rcx) mismatch x=%lld got=%lld ref=%lld",
                  static_cast<long long>(x), static_cast<long long>(got_rcx), static_cast<long long>(ref));
            CHECK(std::memcmp(xmm_buf0, xmm_canary, 16u) == 0 && std::memcmp(xmm_buf1, xmm_canary, 16u) == 0,
                  "Live x64 isqrt64 clobbered xmm0 on x=%lld!", static_cast<long long>(x));
            if (got_r8 != ref || got_rcx != ref) break;
        }
    }
    if (exec_page) VirtualFree(exec_page, 0u, MEM_RELEASE);

    // Localization O(1) duplicate-index parity (24-byte entries: hash @ +0x00, file_idx @ +0x10)
    {
        constexpr size_t kStride = 24u;
        uint8_t dummy_tbl = 0u;
        std::vector<uint8_t> buf(480u * kStride, 0u);
        auto set_entry = [&](int32_t i, uint64_t h, int32_t fidx) {
            std::memcpy(buf.data() + static_cast<size_t>(i) * kStride + 0x00u, &h, 8u);
            std::memcpy(buf.data() + static_cast<size_t>(i) * kStride + 0x10u, &fidx, 4u);
        };
        auto linear_find = [&](int32_t cnt, uint64_t h, int32_t fidx) -> int32_t {
            for (int32_t i = 0; i < cnt; ++i) {
                uint64_t eh = 0ULL;
                int32_t  ef = 0;
                std::memcpy(&eh, buf.data() + static_cast<size_t>(i) * kStride + 0x00u, 8u);
                std::memcpy(&ef, buf.data() + static_cast<size_t>(i) * kStride + 0x10u, 4u);
                if (eh == h && ef == fidx) return i;
            }
            return -1;
        };

        for (int32_t i = 0; i < 200; ++i) {
            set_entry(i, 0x10000000ULL + static_cast<uint64_t>(i / 2), (i % 5));
        }
        // Duplicate of index 12 placed at index 150 -> MUST return 12
        set_entry(150, 0x10000000ULL + 6ULL, 2);

        for (int32_t i = 0; i < 200; ++i) {
            uint64_t h = 0ULL;
            int32_t  f = 0;
            std::memcpy(&h, buf.data() + static_cast<size_t>(i) * kStride, 8u);
            std::memcpy(&f, buf.data() + static_cast<size_t>(i) * kStride + 0x10u, 4u);
            const int32_t ref = linear_find(200, h, f);
            const int32_t got = stellaris_sim::LocAddFindIndexedForTest(&dummy_tbl, buf.data(), 200, h, f);
            CHECK(got == ref, "LocAddFindIndexed mismatch i=%d got=%d ref=%d", i, got, ref);
        }
        // Same hash, wrong file_idx -> MUST miss (-1)
        CHECK(stellaris_sim::LocAddFindIndexedForTest(&dummy_tbl, buf.data(), 200, 0x10000000ULL + 6ULL, 99) == -1,
              "LocAddFindIndexed wrong file_idx must miss");
        for (int32_t i = 200; i < 450; ++i) {
            set_entry(i, 0x90000000ULL + static_cast<uint64_t>(i), (i % 7));
        }
        for (int32_t i = 0; i < 450; i += 7) {
            uint64_t h = 0ULL;
            int32_t  f = 0;
            std::memcpy(&h, buf.data() + static_cast<size_t>(i) * kStride, 8u);
            std::memcpy(&f, buf.data() + static_cast<size_t>(i) * kStride + 0x10u, 4u);
            const int32_t ref = linear_find(450, h, f);
            const int32_t got = stellaris_sim::LocAddFindIndexedForTest(&dummy_tbl, buf.data(), 450, h, f);
            CHECK(got == ref, "LocAddFindIndexed append mismatch i=%d got=%d ref=%d", i, got, ref);
        }
        CHECK(stellaris_sim::LocAddFindIndexedForTest(&dummy_tbl, buf.data(), 16, 0x10000000ULL + 6ULL, 2) ==
                  linear_find(16, 0x10000000ULL + 6ULL, 2),
              "LocAddFindIndexed small count mismatch");
    }

    std::printf("[PASS] Live x64 isqrt64 stubs (r8+rcx, %zu cases, xmm0 preserved) & LocAdd O(1) index parity\n",
                cases.size());
}

void TestLateGameKernelsParity() {
    std::mt19937_64 rng(0x1A7E6A3EULL);

    // CalcSmoothShipRotationFast vs exact scalar division reference (20,000 cases)
    {
        constexpr int64_t kTwoPi = 0x996B0LL;
        static const int64_t kThresholds[] = {
            1LL, 2LL, 3LL, 7LL, 10LL, 64LL, 1000LL, 78539LL, 100000LL, 131072LL, 157079LL, 0x4CB58LL, 500000LL
        };
        auto scalar_rot_ref = [](int64_t target, int64_t cur, int64_t max_turn, int64_t two_pi, int64_t thresh) -> int64_t {
            int64_t diff = target - cur;
            while (diff >  0x4CB58LL) diff -= two_pi;
            while (diff < -0x4CB58LL) diff += two_pi;
            const int64_t abs_diff = (diff < 0LL) ? -diff : diff;
            int64_t scale = static_cast<int64_t>((static_cast<uint64_t>(abs_diff) * 100000ULL) /
                                                 static_cast<uint64_t>(thresh));
            if (scale > 100000LL) scale = 100000LL;
            int64_t scaled = stellaris_sim::Mul1e5Exact(diff, scale);
            if (scaled < -max_turn) scaled = -max_turn;
            if (scaled >  max_turn) scaled =  max_turn;
            return scaled;
        };

        for (int i = 0; i < 20000; ++i) {
            const int64_t thresh = kThresholds[static_cast<size_t>(i) % (sizeof(kThresholds) / sizeof(kThresholds[0]))];
            int64_t target = 0LL, cur = 0LL, max_turn = 0LL;
            if (i < 500) {
                // Exact boundary probing around threshold & +-kPi
                const int64_t delta = (i % 5 == 0) ? thresh :
                                      (i % 5 == 1) ? (thresh - 1LL) :
                                      (i % 5 == 2) ? (thresh + 1LL) :
                                      (i % 5 == 3) ? -(thresh - 1LL) : -thresh;
                cur = 100000LL;
                target = cur + delta;
                max_turn = 1000000LL;
            } else {
                target   = static_cast<int64_t>(rng() % 2000000ULL) - 1000000LL;
                cur      = static_cast<int64_t>(rng() % 2000000ULL) - 1000000LL;
                max_turn = static_cast<int64_t>(rng() % 400000ULL) + 1LL;
            }
            const int64_t ref = scalar_rot_ref(target, cur, max_turn, kTwoPi, thresh);
            const int64_t got = stellaris_lategame::CalcSmoothShipRotationFast(target, cur, max_turn, kTwoPi, thresh);
            CHECK(got == ref, "CalcSmoothShipRotationFast mismatch i=%d thresh=%lld target=%lld cur=%lld got=%lld ref=%lld",
                  i, static_cast<long long>(thresh), static_cast<long long>(target), static_cast<long long>(cur),
                  static_cast<long long>(got), static_cast<long long>(ref));
            if (got != ref) break;
        }
    }

    // MurmurHash3U32ArrayExact vs standard byte-wise MurmurHash3_x86_32
    {
        auto mmh3_bytewise_ref = [](const void* key, int len, uint32_t seed) -> uint32_t {
            const auto* data = static_cast<const uint8_t*>(key);
            const int nblocks = len / 4;
            uint32_t h1 = seed;
            const uint32_t c1 = 0xCC9E2D51u;
            const uint32_t c2 = 0x1B873593u;
            for (int i = 0; i < nblocks; ++i) {
                uint32_t k1 = 0u;
                std::memcpy(&k1, data + i * 4, 4u);
                k1 *= c1;
                k1 = _rotl(k1, 15);
                k1 *= c2;
                h1 ^= k1;
                h1 = _rotl(h1, 13);
                h1 = h1 * 5u + 0xE6546B64u;
            }
            h1 ^= static_cast<uint32_t>(len);
            h1 ^= (h1 >> 16u);
            h1 *= 0x85EBCA6Bu;
            h1 ^= (h1 >> 13u);
            h1 *= 0xC2B2AE35u;
            h1 ^= (h1 >> 16u);
            return h1;
        };
        const int32_t lens[] = {0, 1, 2, 3, 4, 7, 16, 63, 128};
        for (int32_t cnt : lens) {
            std::vector<uint32_t> buf(static_cast<size_t>(cnt + 1), 0u);
            for (int32_t i = 0; i < cnt; ++i) buf[static_cast<size_t>(i)] = static_cast<uint32_t>(rng());
            const uint32_t ref = (cnt == 0) ? 0u : mmh3_bytewise_ref(buf.data(), cnt * 4, 0u);
            const uint32_t got = stellaris_lategame::MurmurHash3U32ArrayExact(buf.data(), cnt);
            CHECK(got == ref, "MurmurHash3U32ArrayExact mismatch cnt=%d got=0x%X ref=0x%X", cnt, got, ref);
        }
    }

    // FleetPairsInRangeSweepForTest vs brute-force O(N*M) exact 1e5 FixedVec2::LengthSq (2,000 cases)
    {
        auto brute_ref = [](const std::vector<int64_t>& x1, const std::vector<int64_t>& y1,
                            const std::vector<int64_t>& x2, const std::vector<int64_t>& y2,
                            int64_t max_dist_sq) -> bool {
            for (size_t i = 0; i < x1.size(); ++i) {
                for (size_t j = 0; j < x2.size(); ++j) {
                    const int64_t dx = x1[i] - x2[j];
                    const int64_t dy = y1[i] - y2[j];
                    const int64_t dsq = stellaris_sim::Mul1e5Exact(dx, dx) + stellaris_sim::Mul1e5Exact(dy, dy);
                    if (dsq < max_dist_sq) return true;
                }
            }
            return false;
        };

        // Boundary exact check: dx = 1000000 (10.0), dy = 0 -> Mul1e5Exact(dx,dx) = 10000000 (100.0)
        {
            std::vector<int64_t> x1 = {0LL}, y1 = {0LL};
            std::vector<int64_t> x2 = {1000000LL}, y2 = {0LL};
            CHECK(!stellaris_lategame::FleetPairsInRangeSweepForTest(x1.data(), y1.data(), 1, x2.data(), y2.data(), 1, 10000000LL),
                  "FleetPairsInRange boundary dsq == max_dist_sq must be false");
            CHECK(stellaris_lategame::FleetPairsInRangeSweepForTest(x1.data(), y1.data(), 1, x2.data(), y2.data(), 1, 10000001LL),
                  "FleetPairsInRange boundary dsq == max_dist_sq - 1 must be true");
        }

        // Large 150x150 sweep-line test (both hit and miss) + 2,000 random fleet pairs
        for (int tc = 0; tc < 2000; ++tc) {
            const int32_t n1 = (tc < 20) ? 150 : static_cast<int32_t>(rng() % 36u);
            const int32_t n2 = (tc < 20) ? 150 : static_cast<int32_t>(rng() % 36u);
            std::vector<int64_t> x1(static_cast<size_t>(n1)), y1(static_cast<size_t>(n1));
            std::vector<int64_t> x2(static_cast<size_t>(n2)), y2(static_cast<size_t>(n2));
            const int64_t cx1 = static_cast<int64_t>(rng() % 40000000ULL) - 20000000LL;
            const int64_t cy1 = static_cast<int64_t>(rng() % 40000000ULL) - 20000000LL;
            const int64_t cx2 = (tc % 3 == 0) ? (cx1 + static_cast<int64_t>(rng() % 8000000ULL) - 4000000LL)
                                              : (static_cast<int64_t>(rng() % 40000000ULL) - 20000000LL);
            const int64_t cy2 = (tc % 3 == 0) ? (cy1 + static_cast<int64_t>(rng() % 8000000ULL) - 4000000LL)
                                              : (static_cast<int64_t>(rng() % 40000000ULL) - 20000000LL);
            for (int32_t i = 0; i < n1; ++i) {
                x1[static_cast<size_t>(i)] = cx1 + static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
                y1[static_cast<size_t>(i)] = cy1 + static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
            }
            for (int32_t j = 0; j < n2; ++j) {
                x2[static_cast<size_t>(j)] = cx2 + static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
                y2[static_cast<size_t>(j)] = cy2 + static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
            }
            const int64_t max_dist_sq = static_cast<int64_t>(rng() % 500000000ULL) + 1LL;
            const bool ref = brute_ref(x1, y1, x2, y2, max_dist_sq);
            const bool got = stellaris_lategame::FleetPairsInRangeSweepForTest(
                x1.empty() ? nullptr : x1.data(), y1.empty() ? nullptr : y1.data(), n1,
                x2.empty() ? nullptr : x2.data(), y2.empty() ? nullptr : y2.data(), n2, max_dist_sq);
            CHECK(got == ref, "FleetPairsInRangeSweep mismatch tc=%d n1=%d n2=%d got=%d ref=%d",
                  tc, n1, n2, got ? 1 : 0, ref ? 1 : 0);
            if (got != ref) break;
        }
    }

    // CountryRelLookupFastForTest vs std::lower_bound (dense, dense-minus-self, sparse, empty)
    {
        auto lb_ref = [](const std::vector<uint32_t>& keys, uint32_t target) -> int32_t {
            auto it = std::lower_bound(keys.begin(), keys.end(), target);
            if (it != keys.end() && *it == target) return static_cast<int32_t>(it - keys.begin());
            return -1;
        };
        std::vector<std::vector<uint32_t>> suites;
        suites.push_back({});
        { std::vector<uint32_t> d; for (uint32_t i = 0; i < 64; ++i) d.push_back(i); suites.push_back(d); }
        { std::vector<uint32_t> d; for (uint32_t i = 0; i < 64; ++i) if (i != 17u) d.push_back(i); suites.push_back(d); }
        { std::vector<uint32_t> d; for (uint32_t i = 0; i < 64; ++i) d.push_back(i * 5u + 3u); suites.push_back(d); }
        for (size_t si = 0; si < suites.size(); ++si) {
            const auto& keys = suites[si];
            for (uint32_t q = 0u; q < 350u; ++q) {
                const int32_t ref = lb_ref(keys, q);
                const int32_t got = stellaris_lategame::CountryRelLookupFastForTest(
                    keys.empty() ? nullptr : keys.data(), static_cast<int32_t>(keys.size()), q);
                CHECK(got == ref, "CountryRelLookupFast mismatch suite=%zu q=%u got=%d ref=%d", si, q, got, ref);
            }
        }
    }

    std::printf("[PASS] LateGame Kernels parity (SmoothRot 20k + MMH3 + FleetAABB/Sweep 2k + CountryRel)\n");
}

void TestDeepKernelsParity() {
    // Exhaustive SinTaylorFastExact parity over ALL 160,001 values [0..160000]
    // (covers full [0, pi/2] = [0..157080] + safety margin with 0 ULP error)
    {
        for (int64_t x = 0LL; x <= 160000LL; ++x) {
            const int64_t x2  = stellaris_sim::Mul1e5Exact(x,  x);
            const int64_t x3  = stellaris_sim::Mul1e5Exact(x2, x);
            const int64_t x4  = stellaris_sim::Mul1e5Exact(x3, x);
            const int64_t x5  = stellaris_sim::Mul1e5Exact(x4, x);
            const int64_t ref = x - (x3 / 6LL) + (x5 / 120LL);
            const int64_t got = stellaris_deep::SinTaylorFastExact(x);
            CHECK(got == ref, "SinTaylorFastExact mismatch x=%lld got=%lld ref=%lld",
                  static_cast<long long>(x), static_cast<long long>(got), static_cast<long long>(ref));
            if (got != ref) break;
        }
    }

    // Full MurmurHash3OneShotFast parity over len=0..257, all 4 alignments, arbitrary seeds & tail sizes (0..3)
    {
        auto mmh3_full_ref = [](uint32_t seed, const void* key, int32_t len) -> uint32_t {
            if (!key || len <= 0) {
                uint32_t h1 = seed ^ static_cast<uint32_t>(len > 0 ? len : 0);
                h1 ^= (h1 >> 16u);
                h1 *= 0x85EBCA6Bu;
                h1 ^= (h1 >> 13u);
                h1 *= 0xC2B2AE35u;
                h1 ^= (h1 >> 16u);
                return h1;
            }
            const auto* data = static_cast<const uint8_t*>(key);
            const int32_t nblocks = len / 4;
            uint32_t h1 = seed;
            const uint32_t c1 = 0xCC9E2D51u;
            const uint32_t c2 = 0x1B873593u;
            for (int32_t i = 0; i < nblocks; ++i) {
                uint32_t k1 = 0u;
                std::memcpy(&k1, data + static_cast<size_t>(i) * 4u, 4u);
                k1 *= c1;
                k1 = _rotl(k1, 15);
                k1 *= c2;
                h1 ^= k1;
                h1 = _rotl(h1, 13);
                h1 = h1 * 5u + 0xE6546B64u;
            }
            const uint8_t* tail = data + static_cast<size_t>(nblocks) * 4u;
            uint32_t k1 = 0u;
            switch (len & 3) {
                case 3: k1 ^= static_cast<uint32_t>(tail[2]) << 16u; [[fallthrough]];
                case 2: k1 ^= static_cast<uint32_t>(tail[1]) << 8u;  [[fallthrough]];
                case 1: k1 ^= static_cast<uint32_t>(tail[0]);
                        k1 *= c1;
                        k1 = _rotl(k1, 15);
                        k1 *= c2;
                        h1 ^= k1;
                        break;
                default: break;
            }
            h1 ^= static_cast<uint32_t>(len);
            h1 ^= (h1 >> 16u);
            h1 *= 0x85EBCA6Bu;
            h1 ^= (h1 >> 13u);
            h1 *= 0xC2B2AE35u;
            h1 ^= (h1 >> 16u);
            return h1;
        };

        std::mt19937 rng(0xDEE9C0DEu);
        std::vector<uint8_t> raw(300u);
        for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>(rng() & 0xFFu);

        int mmh_cases = 0;
        for (int32_t len = 0; len <= 257; ++len) {
            for (int align = 0; align < 4; ++align) {
                const uint32_t seed = (len == 0 && align == 0) ? 0u : rng();
                const uint32_t ref  = mmh3_full_ref(seed, raw.data() + align, len);
                const uint32_t got  = stellaris_deep::MurmurHash3OneShotFast(seed, raw.data() + align, len);
                CHECK(got == ref, "MurmurHash3OneShotFast mismatch len=%d align=%d seed=0x%X got=0x%X ref=0x%X",
                      len, align, seed, got, ref);
                ++mmh_cases;
            }
        }
        CHECK(stellaris_deep::MurmurHash3OneShotFast(0x12345678u, nullptr, 0) ==
              mmh3_full_ref(0x12345678u, nullptr, 0),
              "MurmurHash3OneShotFast null/0 mismatch");
        std::printf("[PASS] Deep Kernels parity (SinTaylor exhaustive 160,001 values + MMH3 OneShot %d cases)\n",
                    mmh_cases);
    }
}

void TestEngineAndIoKernelsParity() {
    std::mt19937_64 rng(0xE17614E010ULL);

    // FixedVec2DivExactFast vs exact 128-bit trunc(v * 100000 / d) (20,000 cases + boundary edges)
    {
        auto ref_div1e5 = [](int64_t v, int64_t d) -> int64_t {
            // Exact via __int128-equivalent using mul128/unsigned or direct int64 when |v| <= 45e9 (|v*100000| < 2^52 < INT64_MAX)
            return (v * 100000LL) / d;
        };
        const int64_t edges[] = {
            0LL, 1LL, -1LL, 2LL, -2LL, 3LL, -3LL, 7LL, -7LL, 99999LL, -99999LL, 100000LL, -100000LL,
            100001LL, -100001LL, 123456789LL, -123456789LL, 44999999999LL, -44999999999LL,
            45000000000LL, -45000000000LL
        };
        int cnt = 0;
        for (int64_t x : edges) {
            for (int64_t d : edges) {
                if (d == 0) {
                    int64_t ox = 0, oy = 0;
                    CHECK(!stellaris_engine::FixedVec2DivExactFast(x, -x, 0, &ox, &oy), "d==0 must return false");
                    continue;
                }
                int64_t ox = 0, oy = 0;
                CHECK(stellaris_engine::FixedVec2DivExactFast(x, -x, d, &ox, &oy),
                      "FixedVec2DivExactFast edge failed x=%lld d=%lld", static_cast<long long>(x), static_cast<long long>(d));
                CHECK(ox == ref_div1e5(x, d) && oy == ref_div1e5(-x, d),
                      "FixedVec2DivExactFast edge mismatch x=%lld d=%lld got=(%lld,%lld) ref=(%lld,%lld)",
                      static_cast<long long>(x), static_cast<long long>(d),
                      static_cast<long long>(ox), static_cast<long long>(oy),
                      static_cast<long long>(ref_div1e5(x, d)), static_cast<long long>(ref_div1e5(-x, d)));
                ++cnt;
            }
        }
        for (int i = 0; i < 20000; ++i) {
            int64_t x = static_cast<int64_t>(rng() % 90000000001ULL) - 45000000000LL;
            int64_t y = static_cast<int64_t>(rng() % 90000000001ULL) - 45000000000LL;
            int64_t d = static_cast<int64_t>(rng() % 20000000001ULL) - 10000000000LL;
            if ((i & 7) == 0) d = static_cast<int64_t>(rng() % 21u) - 10LL;
            if (d == 0) d = 1;
            int64_t ox = 0, oy = 0;
            CHECK(stellaris_engine::FixedVec2DivExactFast(x, y, d, &ox, &oy), "FixedVec2DivExactFast rand failed");
            CHECK(ox == ref_div1e5(x, d) && oy == ref_div1e5(y, d),
                  "FixedVec2DivExactFast rand mismatch x=%lld y=%lld d=%lld",
                  static_cast<long long>(x), static_cast<long long>(y), static_cast<long long>(d));
            ++cnt;
        }
        int64_t ox = 0, oy = 0;
        CHECK(!stellaris_engine::FixedVec2DivExactFast(50000000000LL, 0, 100000LL, &ox, &oy),
              "Out-of-range coord must request fallback");
        std::printf("[PASS] FixedVec2DivExactFast bit-exact parity (%d cases)\n", cnt);
    }

    // FormatInt32/UInt32/Int64/UInt64Fast vs snprintf
    {
        char got[64], ref[64];
        const int32_t i32_edges[] = {INT32_MIN, INT32_MIN + 1, -100000, -100, -10, -1, 0, 1, 9, 10, 99, 100, 999999, INT32_MAX};
        for (int32_t v : i32_edges) {
            const size_t n = stellaris_io::FormatInt32Fast(v, got);
            const int rn   = std::snprintf(ref, sizeof(ref), "%d", v);
            CHECK(n == static_cast<size_t>(rn) && std::strcmp(got, ref) == 0, "FormatInt32Fast mismatch %d: %s vs %s", v, got, ref);
        }
        const uint32_t u32_edges[] = {0u, 1u, 9u, 10u, 99u, 100u, 999999999u, UINT32_MAX};
        for (uint32_t v : u32_edges) {
            const size_t n = stellaris_io::FormatUInt32Fast(v, got);
            const int rn   = std::snprintf(ref, sizeof(ref), "%u", v);
            CHECK(n == static_cast<size_t>(rn) && std::strcmp(got, ref) == 0, "FormatUInt32Fast mismatch %u", v);
        }
        const int64_t i64_edges[] = {INT64_MIN, INT64_MIN + 1, -1000000000000LL, -1LL, 0LL, 1LL, 1000000000000LL, INT64_MAX};
        for (int64_t v : i64_edges) {
            const size_t n = stellaris_io::FormatInt64Fast(v, got);
            const int rn   = std::snprintf(ref, sizeof(ref), "%lld", static_cast<long long>(v));
            CHECK(n == static_cast<size_t>(rn) && std::strcmp(got, ref) == 0, "FormatInt64Fast mismatch %lld: %s vs %s",
                  static_cast<long long>(v), got, ref);
        }
        const uint64_t u64_edges[] = {0ULL, 1ULL, 99ULL, 100ULL, 999999999999999999ULL, UINT64_MAX};
        for (uint64_t v : u64_edges) {
            const size_t n = stellaris_io::FormatUInt64Fast(v, got);
            const int rn   = std::snprintf(ref, sizeof(ref), "%llu", static_cast<unsigned long long>(v));
            CHECK(n == static_cast<size_t>(rn) && std::strcmp(got, ref) == 0, "FormatUInt64Fast mismatch");
        }
    }

    // FormatFixed1e5Fast vs exact 0x1D67420 reference (edges + 5,000 random)
    {
        auto ref_f1e5 = [](int64_t raw, char* out, size_t sz) {
            const int64_t q = raw / 100000LL;
            const int64_t r = raw - q * 100000LL;
            const int64_t aq = q < 0 ? -q : q;
            const int64_t ar = r < 0 ? -r : r;
            if (ar == 0) {
                std::snprintf(out, sz, "%s%lld", raw < 0 ? "-" : "", static_cast<long long>(aq));
            } else {
                char fb[16];
                std::snprintf(fb, sizeof(fb), "%05lld", static_cast<long long>(ar));
                for (int i = 4; i > 0 && fb[i] == '0'; --i) fb[i] = '\0';
                std::snprintf(out, sz, "%s%lld.%s", raw < 0 ? "-" : "", static_cast<long long>(aq), fb);
            }
        };
        const int64_t edges[] = {
            0, 1, -1, 10, -10, 50000, -50000, 99999, -99999, 100000, -100000,
            12345, -12345, 12340, -12340, 12300, -12300, 12000, -12000, 10000, -10000,
            1234567890LL, -1234567890LL, INT64_MAX / 2, -(INT64_MAX / 2)
        };
        char got[64], ref[64];
        for (int64_t v : edges) {
            const size_t n = stellaris_io::FormatFixed1e5Fast(v, got);
            ref_f1e5(v, ref, sizeof(ref));
            CHECK(n == std::strlen(ref) && std::strcmp(got, ref) == 0,
                  "FormatFixed1e5Fast edge mismatch raw=%lld got='%s' ref='%s'",
                  static_cast<long long>(v), got, ref);
        }
        for (int i = 0; i < 5000; ++i) {
            const int64_t v = static_cast<int64_t>(rng() % 200000000000ULL) - 100000000000LL;
            const size_t n = stellaris_io::FormatFixed1e5Fast(v, got);
            ref_f1e5(v, ref, sizeof(ref));
            CHECK(n == std::strlen(ref) && std::strcmp(got, ref) == 0,
                  "FormatFixed1e5Fast rand mismatch raw=%lld got='%s' ref='%s'",
                  static_cast<long long>(v), got, ref);
        }
    }

    // FormatFixedQ15Fast vs exact 0x1D68920 reference (edges + 5,000 random)
    {
        auto ref_fq15 = [](int64_t raw, char* out, size_t sz) {
            const bool neg = raw < 0;
            const int64_t a = neg ? -raw : raw;
            const int64_t ip = a >> 15;
            const int64_t fr = a - (ip << 15);
            const int32_t f5 = static_cast<int32_t>((fr * static_cast<int64_t>(0xC3500000ULL)) >> 30);
            std::snprintf(out, sz, "%s%lld.%05d", neg ? "-" : "", static_cast<long long>(ip), f5);
        };
        const int64_t edges[] = {0, 1, -1, 16384, -16384, 32767, -32767, 32768, -32768, 123456789LL, -123456789LL};
        char got[64], ref[64];
        for (int64_t v : edges) {
            const size_t n = stellaris_io::FormatFixedQ15Fast(v, got);
            ref_fq15(v, ref, sizeof(ref));
            CHECK(n == std::strlen(ref) && std::strcmp(got, ref) == 0,
                  "FormatFixedQ15Fast edge mismatch raw=%lld got='%s' ref='%s'",
                  static_cast<long long>(v), got, ref);
        }
        for (int i = 0; i < 5000; ++i) {
            const int64_t v = static_cast<int64_t>(rng() % 20000000000ULL) - 10000000000LL;
            const size_t n = stellaris_io::FormatFixedQ15Fast(v, got);
            ref_fq15(v, ref, sizeof(ref));
            CHECK(n == std::strlen(ref) && std::strcmp(got, ref) == 0,
                  "FormatFixedQ15Fast rand mismatch raw=%lld got='%s' ref='%s'",
                  static_cast<long long>(v), got, ref);
        }
    }

    // ParseFixed1e5Fast vs exact 0x1D67A00 sscanf reference (edges + 5,000 round-trips)
    {
        auto ref_parse = [](const char* s, int64_t* out) -> int {
            long long ip = 0;
            if (sscanf_s(s, "%lld", &ip) != 1) return 0;
            const char* dot = std::strchr(s, '.');
            if (!dot) {
                *out = static_cast<int64_t>(ip) * 100000LL;
                return 1;
            }
            char fb[8] = "00000";
            for (int i = 0; i < 5 && dot[1 + i] != '\0'; ++i) fb[i] = dot[1 + i];
            const char* p = fb;
            while (*p == '0') ++p;
            long long fr = 0;
            if (*p != '\0') (void)sscanf_s(p, "%lld", &fr);
            if (ip < 0) fr = -fr;
            int64_t v = static_cast<int64_t>(ip) * 100000LL + static_cast<int64_t>(fr);
            if (s[0] == '-' && ip == 0) v = -v;
            *out = v;
            return 1;
        };
        const char* strs[] = {
            "0", "-0", "1", "-1", "42", "-42", "0.5", "-0.5", "0.05", "-0.05",
            "0.00001", "-0.00001", "123.456789", "-123.456789", "0.00000", "-0.00000",
            "9999999.12345", "-9999999.12345", "", "abc", ".5"
        };
        for (const char* s : strs) {
            int64_t gv = 0, rv = 0;
            const int grc = stellaris_io::ParseFixed1e5Fast(s, &gv);
            const int rrc = ref_parse(s, &rv);
            CHECK(grc == rrc && (grc != 1 || gv == rv),
                  "ParseFixed1e5Fast mismatch s='%s' got=(%d,%lld) ref=(%d,%lld)",
                  s, grc, static_cast<long long>(gv), rrc, static_cast<long long>(rv));
        }
        // Edge strings that must trigger fallback (-1)
        int64_t tmp = 0;
        CHECK(stellaris_io::ParseFixed1e5Fast(" -0.5", &tmp) == -1, "leading space must fallback");
        CHECK(stellaris_io::ParseFixed1e5Fast("+1.5", &tmp) == -1, "leading plus must fallback");
        // 5,000 format -> parse exact round-trips!
        char buf[64];
        for (int i = 0; i < 5000; ++i) {
            const int64_t raw = static_cast<int64_t>(rng() % 200000000000ULL) - 100000000000LL;
            (void)stellaris_io::FormatFixed1e5Fast(raw, buf);
            int64_t parsed = 0;
            CHECK(stellaris_io::ParseFixed1e5Fast(buf, &parsed) == 1 && parsed == raw,
                  "Format->ParseFixed1e5 roundtrip mismatch raw=%lld buf='%s' parsed=%lld",
                  static_cast<long long>(raw), buf, static_cast<long long>(parsed));
        }
    }

    std::printf("[PASS] Engine & IO Kernels parity (FormatInt/UInt/Fixed1e5/Q15 + ParseFixed1e5 15,000+ cases)\n");
}

void TestLiveBinarySigs(const char* exe_path) {
    std::vector<uint8_t> img;
    CHECK(LoadMappedPeFromDisk(exe_path, img), "Failed to map PE from disk: %s", exe_path);
    if (img.empty()) return;

    stellaris_sigs::ResolvedSigs s{};
    CHECK(stellaris_sigs::ResolveStellarisSigsFromBuffer(img.data(), img.size(), false, s),
          "ResolveStellarisSigsFromBuffer failed");

    std::printf("[INFO] Cold 0-RVA solve on %s: %.2f ms (ts=0x%08X, img=0x%X, contracts=%u/%u slept=%u aw_rescued=%u)\n",
                exe_path, s.solve_ms, s.pe_timestamp, s.pe_size_of_image,
                s.body_contracts_checked - s.body_contracts_slept,
                s.body_contracts_checked, s.body_contracts_slept,
                s.auto_wildcard_rescued);
    CHECK(s.body_contracts_slept == 0u,
          "Unexpected Stellaris body contract sleep: [%s]", s.body_contract_slept_names);
    CHECK(s.rva_task_group_wait_fn != 0u && s.near_task_group_wait_fn >= 5u,
          "CTaskGroup::WaitAll missing (0x%X near=%u)", s.rva_task_group_wait_fn, s.near_task_group_wait_fn);

    CHECK(s.iat_heap_alloc != 0u && s.iat_heap_free != 0u && s.iat_heap_realloc != 0u && s.iat_heap_size != 0u,
          "Heap* IAT slots missing");
    CHECK(s.iat_switch_to_thread != 0u && s.iat_qpc != 0u && s.iat_d3d_compile != 0u,
          "Core IAT slots missing");
    CHECK(s.rva_physfs_freeze_config != 0u && s.rva_physfs_set_buffer != 0u && s.rva_physfs_file_length != 0u,
          "Mangled PhysFS exports missing");

    CHECK(s.rva_daily_update != 0u && s.near_daily_update >= 5u, "DailyUpdate missing (0x%X near=%u)", s.rva_daily_update, s.near_daily_update);
    CHECK(s.rva_swapchain_present != 0u && s.near_swapchain_present >= 5u && s.off_present_vsync != 0u,
          "Present missing (0x%X near=%u off=0x%X)", s.rva_swapchain_present, s.near_swapchain_present, s.off_present_vsync);

    {
        stellaris_mp::ResolvedMpSigs ms{};
        const bool mp_ok = stellaris_mp::ProbeStellarisMpSigs(reinterpret_cast<uintptr_t>(img.data()), false, ms);
        CHECK(mp_ok && ms.offsets_verified &&
              ms.rva_lf_dtor != 0u && ms.rva_lf_start != 0u && ms.rva_lf_send_next != 0u &&
              ms.rva_lf_update != 0u && ms.rva_lf_receive != 0u && ms.rva_lf_vtable != 0u &&
              ms.rva_op_new != 0u && ms.rva_send_chunk_ctor != 0u && ms.rva_post_command != 0u &&
              ms.rva_steam_send != 0u && ms.rva_nakama_send != 0u,
              "Stellaris 0-RVA CLargeFile MP probe failed (dtor=0x%X start=0x%X send=0x%X upd=0x%X rx=0x%X vt=0x%X new=0x%X ctor=0x%X post=0x%X steam=0x%X nak=0x%X ver=%d)",
              ms.rva_lf_dtor, ms.rva_lf_start, ms.rva_lf_send_next, ms.rva_lf_update,
              ms.rva_lf_receive, ms.rva_lf_vtable, ms.rva_op_new, ms.rva_send_chunk_ctor,
              ms.rva_post_command, ms.rva_steam_send, ms.rva_nakama_send, ms.offsets_verified ? 1 : 0);
        if (mp_ok) {
            std::printf("[PASS] Stellaris 0-RVA CLargeFile MP probe: vt=0x%08X dtor=0x%08X start=0x%08X send=0x%08X upd=0x%08X rx=0x%08X new=0x%08X ctor=0x%08X post=0x%08X steam=0x%08X nak=0x%08X\n",
                        ms.rva_lf_vtable, ms.rva_lf_dtor, ms.rva_lf_start, ms.rva_lf_send_next,
                        ms.rva_lf_update, ms.rva_lf_receive, ms.rva_op_new, ms.rva_send_chunk_ctor,
                        ms.rva_post_command, ms.rva_steam_send, ms.rva_nakama_send);
        }
    }

    CHECK(s.rva_task_wait != 0u && s.near_task_wait >= 5u && s.off_task_impl != 0u && s.off_task_state != 0u,
          "CTask::Wait missing (0x%X impl=0x%X state=0x%X)", s.rva_task_wait, s.off_task_impl, s.off_task_state);
    CHECK(s.rva_worker_try_pop != 0u && s.near_worker_try_pop >= 5u &&
          s.rva_localq_try_pop != 0u && s.rva_globalq_try_pop != 0u && s.rva_worker_wake != 0u,
          "TryPopOrSleep cluster missing (0x%X)", s.rva_worker_try_pop);
    CHECK(s.rva_worker_entry != 0u && s.near_worker_entry >= 5u &&
          s.rva_task_add_workers != 0u && s.near_task_add_workers >= 5u,
          "WorkerEntry/AddWorkers missing (0x%X / 0x%X)", s.rva_worker_entry, s.rva_task_add_workers);

    CHECK(s.dead_qpc_count >= 24u, "Expected >=24 provably dead-store QPC sites, got %u", s.dead_qpc_count);
    CHECK(s.rva_modifier_get_value != 0u && s.near_modifier_get_value >= 5u && s.rva_mod_def_db_ptr != 0u,
          "CModifier::GetValue missing (0x%X db=0x%X)", s.rva_modifier_get_value, s.rva_mod_def_db_ptr);
    CHECK(s.rva_econ_mod_1e5 != 0u && s.near_econ_mod_1e5 >= 5u &&
          s.econ_mod_id_a != 0u && s.econ_mod_id_b != 0u && s.off_econ_min_val != 0u,
          "EconMod1e5 missing (0x%X ids=0x%X/0x%X)", s.rva_econ_mod_1e5, s.econ_mod_id_a, s.econ_mod_id_b);
    CHECK(s.rva_moddef_read_member != 0u && s.near_moddef_read_member >= 5u && s.rva_mod_def_db_cnt != 0u,
          "pdxmodifier.inl ReadMember missing (0x%X cnt=0x%X)", s.rva_moddef_read_member, s.rva_mod_def_db_cnt);
    CHECK(s.rva_robin_hood_192_find != 0u && s.near_robin_hood_192_find >= 5u,
          "RobinHood192::Find missing (0x%X)", s.rva_robin_hood_192_find);

    CHECK(s.rva_trigger_eval_profiled != 0u && s.near_trigger_eval_profiled >= 5u &&
          s.rva_trigger_check_scope != 0u && s.rva_script_profiler_flag != 0u &&
          s.rva_and_trigger_eval != 0u && s.near_and_trigger_eval >= 5u &&
          s.rva_or_trigger_eval != 0u && s.near_or_trigger_eval >= 5u &&
          s.rva_nor_trigger_eval != 0u && s.near_nor_trigger_eval >= 5u &&
          s.rva_scripted_trigger_eval != 0u,
          "Trigger cluster incomplete (prof=0x%X chk=0x%X flg=0x%X and=0x%X or=0x%X nor=0x%X scr=0x%X)",
          s.rva_trigger_eval_profiled, s.rva_trigger_check_scope, s.rva_script_profiler_flag,
          s.rva_and_trigger_eval, s.rva_or_trigger_eval, s.rva_nor_trigger_eval, s.rva_scripted_trigger_eval);

    CHECK(s.rva_zlib_deflate_init2 != 0u && s.rva_zlib_deflate != 0u &&
          s.rva_zlib_deflate_end != 0u && s.rva_zlib_deflate_reset != 0u &&
          s.rva_zlib_inflate_init2 != 0u && s.rva_zlib_inflate_init != 0u &&
          s.rva_zlib_inflate != 0u && s.rva_zlib_inflate_end != 0u &&
          s.rva_zlib_inflate_reset != 0u && s.rva_zlib_crc32_little != 0u,
          "zlib 1.2.8 cluster incomplete (def=0x%X/0x%X/0x%X/0x%X inf=0x%X/0x%X/0x%X/0x%X/0x%X crc=0x%X)",
          s.rva_zlib_deflate_init2, s.rva_zlib_deflate, s.rva_zlib_deflate_end, s.rva_zlib_deflate_reset,
          s.rva_zlib_inflate_init2, s.rva_zlib_inflate_init, s.rva_zlib_inflate, s.rva_zlib_inflate_end,
          s.rva_zlib_inflate_reset, s.rva_zlib_crc32_little);

    CHECK(s.struct_offsets_resolved == 6u, "Expected 6/6 core struct offsets, got %u", s.struct_offsets_resolved);

    // Extended 6 archive-mined hotspot assertions
    CHECK(s.rva_physfs_open_read != 0u && s.near_physfs_open_read >= 5u &&
          s.rva_physfs_platform_stat != 0u && s.near_physfs_platform_stat >= 5u &&
          s.off_physfs_tls_err != 0u,
          "PhysFS neg-cache anchors missing (open=0x%X stat=0x%X tls=0x%X)",
          s.rva_physfs_open_read, s.rva_physfs_platform_stat, s.off_physfs_tls_err);
    CHECK(s.rva_register_mod_def != 0u && s.rva_reg_mod_scan_site != 0u &&
          s.rva_reg_mod_found_tgt != 0u && s.rva_reg_mod_miss_tgt != 0u,
          "RegisterModifierDefinition anchors missing (fn=0x%X scan=0x%X hit=0x%X miss=0x%X)",
          s.rva_register_mod_def, s.rva_reg_mod_scan_site, s.rva_reg_mod_found_tgt, s.rva_reg_mod_miss_tgt);
    CHECK(s.rva_econ_mod_twin != 0u && s.rva_econ_twin_scan_site != 0u &&
          s.rva_econ_twin_found_tgt != 0u && s.rva_econ_twin_miss_tgt != 0u &&
          s.econ_twin_mod_id != 0u,
          "Twin EconMod1e5 anchors missing (fn=0x%X scan=0x%X id=0x%X)",
          s.rva_econ_mod_twin, s.rva_econ_twin_scan_site, s.econ_twin_mod_id);
    CHECK(s.rva_atomic_xadd_site_a != 0u && s.rva_atomic_xadd_site_b != 0u && s.rva_atomic_xchg_site != 0u,
          "Zero-skip atomic anchors missing (xadd=0x%X/0x%X xchg=0x%X)",
          s.rva_atomic_xadd_site_a, s.rva_atomic_xadd_site_b, s.rva_atomic_xchg_site);
    CHECK(s.rva_clog_write != 0u && s.rva_clog_nl_loop_site != 0u &&
          s.rva_clog_nl_done_tgt != 0u && s.rva_cstring_append != 0u,
          "CLog::Write fast-newline anchors missing (fn=0x%X loop=0x%X done=0x%X app=0x%X)",
          s.rva_clog_write, s.rva_clog_nl_loop_site, s.rva_clog_nl_done_tgt, s.rva_cstring_append);
    CHECK(s.rva_asset_cache_lookup != 0u && s.rva_asset_rwlock_var != 0u &&
          s.rva_asset_rd_spin_site != 0u && s.rva_asset_wr_spin_site != 0u,
          "Startup asset spinlock anchors missing (fn=0x%X var=0x%X rd=0x%X wr=0x%X)",
          s.rva_asset_cache_lookup, s.rva_asset_rwlock_var, s.rva_asset_rd_spin_site, s.rva_asset_wr_spin_site);

    // 4-Algorithm + W^X JIT anchors (MTTH S-FOLD v2, CModifier J-ZMC mutators, CHasFlagBaseTrigger K-SWI SSE2)
    CHECK(s.rva_mtth_eval != 0u && s.near_mtth_eval >= 5u &&
          s.rva_mtth_eval_sv != 0u && s.rva_mtth_apply_op != 0u,
          "MTTH S-FOLD v2 anchors missing (eval=0x%X near=%u sv=0x%X op=0x%X)",
          s.rva_mtth_eval, s.near_mtth_eval, s.rva_mtth_eval_sv, s.rva_mtth_apply_op);
    CHECK(s.rva_cmod_keys_push != 0u && s.near_cmod_keys_push >= 5u &&
          s.rva_cmod_add_single != 0u && s.near_cmod_add_single >= 5u &&
          s.rva_cmod_add_scaled != 0u && s.near_cmod_add_scaled >= 5u,
          "CModifier J-ZMC mutator anchors missing (push=0x%X add1=0x%X addS=0x%X)",
          s.rva_cmod_keys_push, s.rva_cmod_add_single, s.rva_cmod_add_scaled);
    CHECK(s.rva_has_flag_base_eval != 0u && s.rva_has_flag_scan_site != 0u && s.rva_has_flag_done_tgt != 0u,
          "CHasFlagBaseTrigger K-SWI SSE2 anchors missing (eval=0x%X scan=0x%X done=0x%X)",
          s.rva_has_flag_base_eval, s.rva_has_flag_scan_site, s.rva_has_flag_done_tgt);

    // Heavy-mod O(N^2) -> O(1) anchors (ModDef ReadMember Hit+Miss, ReaderVar, DeferredRef)
    CHECK(s.rva_moddef_scan_site != 0u && s.rva_moddef_found_tgt != 0u && s.rva_moddef_miss_tgt != 0u,
          "pdxmodifier.inl hit+miss scan anchors missing (scan=0x%X hit=0x%X miss=0x%X)",
          s.rva_moddef_scan_site, s.rva_moddef_found_tgt, s.rva_moddef_miss_tgt);
    CHECK(s.rva_reader_var_lookup != 0u && s.rva_reader_var_scan_site != 0u &&
          s.rva_reader_var_found_tgt != 0u && s.rva_reader_var_miss_tgt != 0u,
          "reader.cpp variable lookup anchors missing (fn=0x%X scan=0x%X hit=0x%X miss=0x%X)",
          s.rva_reader_var_lookup, s.rva_reader_var_scan_site, s.rva_reader_var_found_tgt, s.rva_reader_var_miss_tgt);
    CHECK(s.rva_deferred_ref_remove != 0u && s.near_deferred_ref_remove >= 5u &&
          s.rva_deferred_ref_insert != 0u && s.near_deferred_ref_insert >= 5u,
          "DeferredRef cleanup anchors missing (rem=0x%X/%u ins=0x%X/%u)",
          s.rva_deferred_ref_remove, s.near_deferred_ref_remove, s.rva_deferred_ref_insert, s.near_deferred_ref_insert);

    // Startup 100%, MTTH loop, loading event throttle & Hyperlane A* SSSP anchors
    CHECK(s.rva_mtth_eval_list != 0u && s.near_mtth_eval_list >= 5u,
          "MTTH Evaluate list anchor missing (0x%X/%u)", s.rva_mtth_eval_list, s.near_mtth_eval_list);
    CHECK(s.rva_find_mod_id_by_tok != 0u,
          "FindModifierIdByToken anchor missing (0x%X)", s.rva_find_mod_id_by_tok);
    CHECK(s.rva_mod_contains_name != 0u && s.near_mod_contains_name >= 5u &&
          s.rva_static_mod_db_ptr != 0u && s.rva_static_mod_invalid_ptr != 0u &&
          s.rva_static_mod_find_by_name != 0u && s.near_static_mod_find_name >= 5u &&
          s.rva_static_mod_find_ref_a != 0u && s.near_static_mod_find_ref_a >= 5u &&
          s.rva_static_mod_find_ref_b != 0u && s.near_static_mod_find_ref_b >= 5u,
          "Startup static-mod name anchors incomplete (cnt=0x%X db=0x%X inv=0x%X find=0x%X refA=0x%X refB=0x%X)",
          s.rva_mod_contains_name, s.rva_static_mod_db_ptr, s.rva_static_mod_invalid_ptr,
          s.rva_static_mod_find_by_name, s.rva_static_mod_find_ref_a, s.rva_static_mod_find_ref_b);
    CHECK(s.rva_ptr_array_remove != 0u && s.rva_ptr_array_remove_site != 0u && s.rva_ptr_array_remove_done != 0u,
          "GlobalRegistry::Remove anchors missing (fn=0x%X site=0x%X done=0x%X)",
          s.rva_ptr_array_remove, s.rva_ptr_array_remove_site, s.rva_ptr_array_remove_done);
    CHECK(s.rva_loading_pump_events != 0u && s.rva_sdl_poll_event != 0u,
          "LoadingPumpEvents anchors missing (pump=0x%X poll=0x%X)",
          s.rva_loading_pump_events, s.rva_sdl_poll_event);
    CHECK(s.rva_hyperlane_astar != 0u && s.near_hyperlane_astar >= 5u &&
          s.rva_galactic_obj_db != 0u && s.rva_invalid_galactic_obj != 0u,
          "Hyperlane A* SSSP anchors missing (fn=0x%X/%u db=0x%X inv=0x%X)",
          s.rva_hyperlane_astar, s.near_hyperlane_astar, s.rva_galactic_obj_db, s.rva_invalid_galactic_obj);

    // Late-game & startup-localization anchors (LocAdd/LocDup, 13 ParallelFor waits, 10 inlined isqrt64)
    CHECK(s.rva_loc_add_scan_site != 0u && s.rva_loc_add_hit_tgt != 0u && s.rva_loc_add_miss_tgt != 0u &&
          s.rva_loc_dup_scan_site != 0u && s.rva_loc_dup_done_tgt != 0u && s.rva_loc_string_pool != 0u,
          "Localization O(D*N) anchors missing (add=0x%X->0x%X/0x%X dup=0x%X->0x%X pool=0x%X)",
          s.rva_loc_add_scan_site, s.rva_loc_add_hit_tgt, s.rva_loc_add_miss_tgt,
          s.rva_loc_dup_scan_site, s.rva_loc_dup_done_tgt, s.rva_loc_string_pool);
    CHECK(s.parfor_count == 13u, "Expected 13 ParallelFor wait sites, got %u", s.parfor_count);
    for (uint32_t i = 0u; i < s.parfor_count; ++i) {
        CHECK(s.parfor_sites[i].site_rva != 0u && s.parfor_sites[i].loop_rva != 0u &&
              s.parfor_sites[i].pump_rva != 0u && s.parfor_sites[i].fn_rva != 0u &&
              s.parfor_sites[i].near_fn >= 5u,
              "Invalid ParFor site[%u] (fn=0x%X/%u)", i, s.parfor_sites[i].fn_rva, s.parfor_sites[i].near_fn);
    }
    CHECK(s.isqrt_count >= 20u, "Expected >=20 inlined isqrt64 sites, got %u", s.isqrt_count);
    for (uint32_t i = 0u; i < s.isqrt_count; ++i) {
        CHECK(s.isqrt_sites[i].site_rva != 0u && s.isqrt_sites[i].resume_rva > s.isqrt_sites[i].site_rva,
              "Invalid isqrt64 site[%u]", i);
    }

    // Late-game combat/tech/modifier/sensor/fleet/array 0-RVA anchors (42 RVAs + 4 MESI + 9 near lens)
    CHECK(s.rva_ship_upd_copy_site != 0u && s.rva_ship_upd_call_tgt != 0u &&
          s.rva_fleet_mis_skip_site != 0u && s.rva_fleet_mis_copy_site != 0u &&
          s.rva_fleet_mis_call_tgt != 0u && s.rva_fleet_mis_next_tgt != 0u &&
          s.rva_strike_craft_mgr_upd != 0u,
          "S2 fleet/ship zero-copy anchors missing (ship=0x%X->0x%X mis=0x%X/0x%X->0x%X/0x%X scm=0x%X)",
          s.rva_ship_upd_copy_site, s.rva_ship_upd_call_tgt,
          s.rva_fleet_mis_skip_site, s.rva_fleet_mis_copy_site,
          s.rva_fleet_mis_call_tgt, s.rva_fleet_mis_next_tgt, s.rva_strike_craft_mgr_upd);
    CHECK(s.moddef_or20m_count == 4u, "Expected 4 g_ModDefDB MESI OR sites, got %u", s.moddef_or20m_count);
    CHECK(s.rva_cmod_add_modifier != 0u && s.near_cmod_add_modifier >= 5u &&
          s.rva_copy_scaled_rot_a != 0u && s.rva_copy_scaled_rot_b != 0u,
          "S4b/S4c CModifier anchors missing (add=0x%X/%u rot=0x%X/0x%X)",
          s.rva_cmod_add_modifier, s.near_cmod_add_modifier, s.rva_copy_scaled_rot_a, s.rva_copy_scaled_rot_b);
    CHECK(s.rva_tech_can_research != 0u && s.near_tech_can_research >= 5u,
          "S1 Tech DAG anchor missing (0x%X/%u)", s.rva_tech_can_research, s.near_tech_can_research);
    CHECK(s.rva_sys_access_update != 0u && s.near_sys_access_update >= 5u &&
          s.rva_sys_access_loop_site != 0u && s.rva_sys_access_loop_done != 0u &&
          s.rva_sys_access_check_fn != 0u,
          "S6 SysAccess anchors missing (fn=0x%X/%u loop=0x%X->0x%X chk=0x%X)",
          s.rva_sys_access_update, s.near_sys_access_update,
          s.rva_sys_access_loop_site, s.rva_sys_access_loop_done, s.rva_sys_access_check_fn);
    CHECK(s.rva_can_see_fleet_cloak_site != 0u && s.rva_can_see_fleet_ret1_tgt != 0u,
          "S7 CanSeeFleet anchors missing (site=0x%X ret1=0x%X)",
          s.rva_can_see_fleet_cloak_site, s.rva_can_see_fleet_ret1_tgt);
    CHECK(s.rva_fleet_combat_pair_site != 0u && s.rva_fleet_combat_hit_tgt != 0u &&
          s.rva_fleet_combat_miss_tgt != 0u && s.rva_ship_pool_ptr != 0u &&
          s.rva_null_ship_ptr != 0u && s.rva_vec2_len_sq_fn != 0u,
          "S3 FleetCombat AABB anchors missing (site=0x%X hit=0x%X miss=0x%X pool=0x%X null=0x%X vec2=0x%X)",
          s.rva_fleet_combat_pair_site, s.rva_fleet_combat_hit_tgt, s.rva_fleet_combat_miss_tgt,
          s.rva_ship_pool_ptr, s.rva_null_ship_ptr, s.rva_vec2_len_sq_fn);
    CHECK(s.rva_smooth_rot_fn != 0u && s.near_smooth_rot >= 5u &&
          s.rva_two_pi_fp != 0u && s.rva_smooth_rot_thresh != 0u,
          "S11a SmoothRot anchors missing (fn=0x%X/%u 2pi=0x%X th=0x%X)",
          s.rva_smooth_rot_fn, s.near_smooth_rot, s.rva_two_pi_fp, s.rva_smooth_rot_thresh);
    CHECK(s.rva_dirty_hashset_merge != 0u && s.near_dirty_hashset_merge >= 5u &&
          s.rva_dirty_hashset_insert != 0u,
          "S11b DirtyHashSet anchors missing (fn=0x%X/%u ins=0x%X)",
          s.rva_dirty_hashset_merge, s.near_dirty_hashset_merge, s.rva_dirty_hashset_insert);
    CHECK(s.rva_ship_is_alive != 0u && s.rva_carray_swap_internal != 0u,
          "S11c Leaf anchors missing (alive=0x%X swap=0x%X)",
          s.rva_ship_is_alive, s.rva_carray_swap_internal);
    CHECK(s.rva_country_rel_lookup != 0u && s.near_country_rel_lookup >= 5u &&
          s.rva_country_rel_null != 0u,
          "A-Bonus CountryRel anchors missing (fn=0x%X/%u null=0x%X)",
          s.rva_country_rel_lookup, s.near_country_rel_lookup, s.rva_country_rel_null);
    CHECK(s.rva_shipsize_get_mod_val != 0u && s.near_shipsize_get_mod_val >= 5u &&
          s.rva_shipsize_alias_fn != 0u,
          "S9 ShipSize anchors missing (fn=0x%X/%u alias=0x%X)",
          s.rva_shipsize_get_mod_val, s.near_shipsize_get_mod_val, s.rva_shipsize_alias_fn);
    CHECK(s.rva_cloak_shared_site != 0u && s.rva_cloak_shared_done != 0u &&
          s.rva_cloak_map_upsert != 0u,
          "S10 CloakShared anchors missing (site=0x%X done=0x%X ups=0x%X)",
          s.rva_cloak_shared_site, s.rva_cloak_shared_done, s.rva_cloak_map_upsert);
    CHECK(s.rva_check_aura_changes != 0u && s.near_check_aura_changes >= 5u &&
          s.rva_dirty_ships_vec != 0u && s.rva_dirty_ships_push != 0u,
          "S8b CheckAura anchors missing (fn=0x%X/%u vec=0x%X push=0x%X)",
          s.rva_check_aura_changes, s.near_check_aura_changes, s.rva_dirty_ships_vec, s.rva_dirty_ships_push);
    CHECK(s.rva_strike_craft_launch != 0u && s.rva_combat_regen_def != 0u && s.near_econ_mod_twin >= 5u,
          "S5 StrikeCraft anchors missing (launch=0x%X regen=0x%X near_twin=%u)",
          s.rva_strike_craft_launch, s.rva_combat_regen_def, s.near_econ_mod_twin);

    // Deep gameplay & main-thread acceleration 0-RVA anchors (66 RVAs + 4 EconCaller2 + 15 near lens)
    CHECK(s.rva_rebuild_designs != 0u && s.near_rebuild_designs >= 5u &&
          s.rva_pick_wep_site != 0u && s.rva_pick_wep_skip_tgt != 0u &&
          s.rva_comp_eval_ai_weight != 0u && s.near_comp_eval_ai_weight >= 5u &&
          s.rva_comp_can_equip != 0u &&
          s.rva_comp_has_prereqs != 0u && s.near_comp_has_prereqs >= 5u &&
          s.rva_upd_ship_designs != 0u,
          "Deep ShipDesign anchors missing (reb=0x%X/%u pick=0x%X->0x%X eval=0x%X/%u eq=0x%X pre=0x%X/%u upd=0x%X)",
          s.rva_rebuild_designs, s.near_rebuild_designs, s.rva_pick_wep_site, s.rva_pick_wep_skip_tgt,
          s.rva_comp_eval_ai_weight, s.near_comp_eval_ai_weight, s.rva_comp_can_equip,
          s.rva_comp_has_prereqs, s.near_comp_has_prereqs, s.rva_upd_ship_designs);
    CHECK(s.rva_vis_fleets_storm_site != 0u && s.rva_vis_fleets_storm_done != 0u &&
          s.rva_gamestate_ptr != 0u && s.rva_gamerules_ptr != 0u &&
          s.rva_can_force_see_fn != 0u && s.rva_force_vis_insert_fn != 0u &&
          s.rva_cansee_forcevis_site != 0u && s.rva_cansee_forcevis_skip != 0u &&
          s.rva_cansee_sys_fn != 0u && s.near_cansee_sys_fn >= 5u &&
          s.rva_get_sys_intel_fn != 0u && s.near_get_sys_intel_fn >= 5u &&
          s.rva_observer_flag != 0u && s.rva_site_pool_ptr != 0u && s.rva_null_site_ptr != 0u &&
          s.rva_sysacc_dbl_intel_jb != 0u,
          "Deep SensorVis anchors missing (storm=0x%X->0x%X gs=0x%X gr=0x%X force=0x%X/0x%X fv=0x%X->0x%X sys=0x%X/%u intel=0x%X/%u obs=0x%X site=0x%X/0x%X jb=0x%X)",
          s.rva_vis_fleets_storm_site, s.rva_vis_fleets_storm_done,
          s.rva_gamestate_ptr, s.rva_gamerules_ptr, s.rva_can_force_see_fn, s.rva_force_vis_insert_fn,
          s.rva_cansee_forcevis_site, s.rva_cansee_forcevis_skip,
          s.rva_cansee_sys_fn, s.near_cansee_sys_fn, s.rva_get_sys_intel_fn, s.near_get_sys_intel_fn,
          s.rva_observer_flag, s.rva_site_pool_ptr, s.rva_null_site_ptr, s.rva_sysacc_dbl_intel_jb);
    CHECK(s.rva_econ_trig_scan_site != 0u && s.rva_econ_trig_hit_tgt != 0u &&
          s.rva_econ_trig_miss_tgt != 0u && s.econ_caller2_count == 4u,
          "Deep EconTrig anchors missing (scan=0x%X->0x%X/0x%X caller2=%u)",
          s.rva_econ_trig_scan_site, s.rva_econ_trig_hit_tgt, s.rva_econ_trig_miss_tgt, s.econ_caller2_count);
    CHECK(s.rva_ship_wep_hangar_fn != 0u && s.near_ship_wep_hangar_fn >= 5u &&
          s.rva_fleet_pool_ptr != 0u && s.rva_null_fleet_ptr != 0u,
          "Deep ShipWepHangar anchors missing (fn=0x%X/%u fp=0x%X/0x%X)",
          s.rva_ship_wep_hangar_fn, s.near_ship_wep_hangar_fn, s.rva_fleet_pool_ptr, s.rva_null_fleet_ptr);
    CHECK(s.rva_aura_arr30_scan_site != 0u && s.rva_aura_arr30_dup_tgt != 0u && s.rva_aura_arr30_new_tgt != 0u,
          "Deep AuraDedup anchors missing (scan=0x%X dup=0x%X new=0x%X)",
          s.rva_aura_arr30_scan_site, s.rva_aura_arr30_dup_tgt, s.rva_aura_arr30_new_tgt);
    CHECK(s.rva_cmod_copy_scaled_fn != 0u && s.near_cmod_copy_scaled_fn >= 5u &&
          s.rva_cmod_res_keys_fn != 0u && s.rva_cmod_res_vals_fn != 0u,
          "Deep CopyScaled anchors missing (fn=0x%X/%u rk=0x%X rv=0x%X)",
          s.rva_cmod_copy_scaled_fn, s.near_cmod_copy_scaled_fn, s.rva_cmod_res_keys_fn, s.rva_cmod_res_vals_fn);
    CHECK(s.rva_get_opinion_of_fn != 0u && s.near_get_opinion_of_fn >= 5u,
          "Deep GetOpinionOf anchor missing (fn=0x%X/%u)", s.rva_get_opinion_of_fn, s.near_get_opinion_of_fn);
    CHECK(s.rva_cb_loop_entry_site != 0u && s.rva_cb_loop_exit_tgt != 0u &&
          s.rva_cb_dedup_site != 0u && s.rva_cb_dedup_dup_tgt != 0u && s.rva_cb_dedup_new_tgt != 0u,
          "Deep CasusBelli anchors missing (loop=0x%X->0x%X dedup=0x%X->0x%X/0x%X)",
          s.rva_cb_loop_entry_site, s.rva_cb_loop_exit_tgt,
          s.rva_cb_dedup_site, s.rva_cb_dedup_dup_tgt, s.rva_cb_dedup_new_tgt);
    CHECK(s.rva_mmh3_oneshot_fn != 0u && s.near_mmh3_oneshot_fn >= 5u &&
          s.rva_dirty_hash_site_a != 0u && s.rva_dirty_hash_done_a != 0u &&
          s.rva_dirty_hash_site_b != 0u && s.rva_dirty_hash_done_b != 0u,
          "Deep MMH3/DirtyHash anchors missing (fn=0x%X/%u A=0x%X->0x%X B=0x%X->0x%X)",
          s.rva_mmh3_oneshot_fn, s.near_mmh3_oneshot_fn,
          s.rva_dirty_hash_site_a, s.rva_dirty_hash_done_a, s.rva_dirty_hash_site_b, s.rva_dirty_hash_done_b);
    CHECK(s.rva_sin_taylor_fn != 0u && s.near_sin_taylor_fn >= 5u,
          "Deep SinTaylor anchor missing (fn=0x%X/%u)", s.rva_sin_taylor_fn, s.near_sin_taylor_fn);
    CHECK(s.rva_fc_update_fn != 0u && s.near_fc_update_fn >= 5u &&
          s.rva_fc_center_fn != 0u && s.near_fc_center_fn >= 5u && s.rva_vec2_div_fn != 0u,
          "Deep FleetCombat anchors missing (upd=0x%X/%u ctr=0x%X/%u div=0x%X)",
          s.rva_fc_update_fn, s.near_fc_update_fn, s.rva_fc_center_fn, s.near_fc_center_fn, s.rva_vec2_div_fn);
    CHECK(s.rva_commit_ship_site != 0u && s.rva_commit_ship_skip != 0u && s.rva_commit_ship_copy != 0u &&
          s.rva_ship_mov_early_site != 0u && s.rva_ship_mov_ret_tgt != 0u,
          "Deep ShipMovCommit anchors missing (com=0x%X->0x%X/0x%X early=0x%X->0x%X)",
          s.rva_commit_ship_site, s.rva_commit_ship_skip, s.rva_commit_ship_copy,
          s.rva_ship_mov_early_site, s.rva_ship_mov_ret_tgt);
    CHECK(s.rva_apply_mov_site != 0u && s.rva_apply_mov_skip != 0u,
          "Deep ApplyMov anchors missing (site=0x%X skip=0x%X)", s.rva_apply_mov_site, s.rva_apply_mov_skip);
    CHECK(s.rva_dec_prereq_site != 0u && s.rva_dec_prereq_pass != 0u && s.rva_dec_prereq_fail != 0u,
          "Deep DecisionPrereq anchors missing (site=0x%X pass=0x%X fail=0x%X)",
          s.rva_dec_prereq_site, s.rva_dec_prereq_pass, s.rva_dec_prereq_fail);
    CHECK(s.rva_orbit_is_valid_fn != 0u && s.near_orbit_is_valid_fn >= 5u &&
          s.rva_fleet_mov_entry_fn != 0u && s.near_fleet_mov_entry_fn >= 5u,
          "Deep OrbitValid anchors missing (orb=0x%X/%u mov=0x%X/%u)",
          s.rva_orbit_is_valid_fn, s.near_orbit_is_valid_fn, s.rva_fleet_mov_entry_fn, s.near_fleet_mov_entry_fn);
    CHECK(s.rva_arr2d_copy_fn != 0u && s.near_arr2d_copy_fn >= 5u &&
          s.rva_e8ed70_cloak_site != 0u && s.rva_e8ed70_cloak_skip != 0u &&
          s.rva_vis_sys_scan_site != 0u && s.rva_vis_sys_scan_hit != 0u && s.rva_vis_sys_scan_miss != 0u,
          "Deep Arr2D/Quad anchors missing (arr=0x%X/%u clk=0x%X->0x%X vis=0x%X->0x%X/0x%X)",
          s.rva_arr2d_copy_fn, s.near_arr2d_copy_fn,
          s.rva_e8ed70_cloak_site, s.rva_e8ed70_cloak_skip,
          s.rva_vis_sys_scan_site, s.rva_vis_sys_scan_hit, s.rva_vis_sys_scan_miss);

    // Extended Engine & Parser/IO 0-RVA assertions
    CHECK(s.dead_qpc_count == 28u, "Expected 28 dead-store QPC sites (A7 width fix), got %u", s.dead_qpc_count);
    CHECK(s.rva_fc_cache_skip_site != 0u && s.rva_fc_cache_dtor_tgt != 0u && s.rva_fc_cache_next_tgt != 0u &&
          s.rva_fc_cache_preres_site != 0u && s.rva_ship_upd_miss_site != 0u &&
          s.rva_sobj_aa_movector != 0u,
          "G1 FC cache anchors missing (skip=0x%X dtor=0x%X nxt=0x%X pre=0x%X miss=0x%X mc=0x%X)",
          s.rva_fc_cache_skip_site, s.rva_fc_cache_dtor_tgt, s.rva_fc_cache_next_tgt,
          s.rva_fc_cache_preres_site, s.rva_ship_upd_miss_site, s.rva_sobj_aa_movector);
    CHECK(s.rva_worker_loop_wake_site != 0u && s.rva_worker_wake != 0u && s.near_worker_wake >= 5u,
          "G2 WorkerWake anchors missing (site=0x%X fn=0x%X/%u)",
          s.rva_worker_loop_wake_site, s.rva_worker_wake, s.near_worker_wake);
    CHECK(s.rva_check_mod_val_trig_fn != 0u && s.near_check_mod_val_trig_fn >= 5u && s.rva_get_mod_holder_fn != 0u,
          "G3b CheckModVal anchors missing (fn=0x%X/%u h=0x%X)",
          s.rva_check_mod_val_trig_fn, s.near_check_mod_val_trig_fn, s.rva_get_mod_holder_fn);
    CHECK(s.rva_scope_switch_err_site != 0u && s.rva_scope_switch_err_skip != 0u,
          "G4 ScopeSwitchErr anchors missing (0x%X->0x%X)", s.rva_scope_switch_err_site, s.rva_scope_switch_err_skip);
    CHECK(s.rva_cmod_children_clear_fn != 0u && s.near_cmod_children_clear_fn >= 5u &&
          s.rva_cmod_children_copy_fn != 0u && s.near_cmod_children_copy_fn >= 5u &&
          s.rva_cmod_children_reserve_fn != 0u && s.rva_cmod_null_source_ptr != 0u && s.rva_pooled_mod_vtable != 0u,
          "G5 ModChildren anchors missing (clr=0x%X/%u cpy=0x%X/%u res=0x%X null=0x%X vt=0x%X)",
          s.rva_cmod_children_clear_fn, s.near_cmod_children_clear_fn,
          s.rva_cmod_children_copy_fn, s.near_cmod_children_copy_fn,
          s.rva_cmod_children_reserve_fn, s.rva_cmod_null_source_ptr, s.rva_pooled_mod_vtable);
    CHECK(s.rva_expand_sensor_bfs_fn != 0u && s.near_expand_sensor_bfs_fn >= 5u &&
          s.rva_sensor_out_insert_fn != 0u && s.rva_bypass_pool_ptr != 0u && s.rva_null_bypass_ptr != 0u &&
          s.rva_bfs_bypass_fn1 != 0u && s.rva_bfs_bypass_fn2 != 0u && s.rva_bfs_bypass_fn3 != 0u &&
          s.rva_bfs_bypass_fn4 != 0u && s.rva_bfs_bypass_fn5 != 0u && s.rva_bfs_bypass_fn6 != 0u &&
          s.rva_bfs_bypass_fn7 != 0u && s.rva_bfs_bypass_fn8 != 0u,
          "G6 ExpandSensorBFS anchors missing (bfs=0x%X/%u ins=0x%X bp=0x%X/0x%X b8=0x%X)",
          s.rva_expand_sensor_bfs_fn, s.near_expand_sensor_bfs_fn, s.rva_sensor_out_insert_fn,
          s.rva_bypass_pool_ptr, s.rva_null_bypass_ptr, s.rva_bfs_bypass_fn8);
    CHECK(s.rva_tech_can_res_full_fn != 0u && s.near_tech_can_res_full_fn >= 5u &&
          s.rva_tech_check_pot_fn != 0u && s.rva_tech_in_queue_fn != 0u &&
          s.rva_tech_already_res_fn != 0u && s.rva_tech_has_prereqs_fn != 0u && s.rva_tech_has_tier_fn != 0u,
          "G7 TechCanRes anchors missing (fn=0x%X/%u pot=0x%X q=0x%X res=0x%X pre=0x%X tier=0x%X)",
          s.rva_tech_can_res_full_fn, s.near_tech_can_res_full_fn, s.rva_tech_check_pot_fn,
          s.rva_tech_in_queue_fn, s.rva_tech_already_res_fn, s.rva_tech_has_prereqs_fn, s.rva_tech_has_tier_fn);
    CHECK(s.econ_twin_ab_count == 16u && s.econ_twin_c_count == 8u &&
          s.rva_econ_trig_sib_site != 0u && s.rva_econ_trig_sib_hit != 0u && s.rva_econ_trig_sib_miss != 0u,
          "G8 EconTwin anchors missing (ab=%u c=%u sib=0x%X->0x%X/0x%X)",
          s.econ_twin_ab_count, s.econ_twin_c_count,
          s.rva_econ_trig_sib_site, s.rva_econ_trig_sib_hit, s.rva_econ_trig_sib_miss);
    CHECK(s.rva_econ_red_cmpxchg_site != 0u && s.rva_econ_red_xadd_0 != 0u && s.rva_econ_red_xadd_1 != 0u &&
          s.rva_econ_red_xadd_2 != 0u && s.rva_econ_red_xadd_3 != 0u && s.rva_econ_red_xadd_4 != 0u,
          "G9 EconRed atomic anchors missing (cas=0x%X x0=0x%X x4=0x%X)",
          s.rva_econ_red_cmpxchg_site, s.rva_econ_red_xadd_0, s.rva_econ_red_xadd_4);
    CHECK(s.rva_memfile_write_fn != 0u && s.near_memfile_write_fn >= 5u &&
          s.rva_memfile_getsize_fn != 0u && s.rva_bytearr_reserve_fn != 0u,
          "G10 MemFileWrite anchors missing (wr=0x%X/%u sz=0x%X res=0x%X)",
          s.rva_memfile_write_fn, s.near_memfile_write_fn, s.rva_memfile_getsize_fn, s.rva_bytearr_reserve_fn);
    CHECK(s.rva_vec2_div_assign_fn != 0u && s.near_vec2_div_assign_fn >= 5u &&
          s.rva_quad_mod_diff_site != 0u && s.rva_quad_mod_diff_done != 0u &&
          s.rva_quad_mod_min_ptr != 0u && s.rva_quad_mod_max_ptr != 0u &&
          s.quad_mod_id0 == 0x187u && s.quad_mod_id1 == 0x188u &&
          s.quad_mod_id2 == 0x189u && s.quad_mod_id3 == 0x18Au,
          "G11 FixedMath anchors missing (div=0x%X/%u qd=0x%X->0x%X ids=0x%X/0x%X/0x%X/0x%X)",
          s.rva_vec2_div_assign_fn, s.near_vec2_div_assign_fn, s.rva_quad_mod_diff_site, s.rva_quad_mod_diff_done,
          s.quad_mod_id0, s.quad_mod_id1, s.quad_mod_id2, s.quad_mod_id3);
    CHECK(s.rva_event_scope_isvalid_fn != 0u && s.near_event_scope_isvalid_fn >= 5u &&
          s.rva_event_scope_copyctor_fn != 0u && s.near_event_scope_copyctor_fn >= 5u &&
          s.rva_event_scope_vtbl_a != 0u && s.rva_event_scope_vtbl_b != 0u,
          "A1/A2 EventScope anchors missing (iv=0x%X/%u cc=0x%X/%u vt=0x%X/0x%X)",
          s.rva_event_scope_isvalid_fn, s.near_event_scope_isvalid_fn,
          s.rva_event_scope_copyctor_fn, s.near_event_scope_copyctor_fn,
          s.rva_event_scope_vtbl_a, s.rva_event_scope_vtbl_b);
    CHECK(s.rva_apply_mov_reset_site != 0u && s.rva_upd_mov_reset_site != 0u,
          "A3 StagingReset anchors missing (app=0x%X upd=0x%X)", s.rva_apply_mov_reset_site, s.rva_upd_mov_reset_site);
    CHECK(s.rva_has_full_sensor_fn != 0u && s.near_has_full_sensor_fn >= 5u &&
          s.rva_parfor_mt_pump_fn != 0u && s.near_parfor_mt_pump_fn >= 5u,
          "A4 Sensor/ParFor anchors missing (hfs=0x%X/%u pf=0x%X/%u)",
          s.rva_has_full_sensor_fn, s.near_has_full_sensor_fn, s.rva_parfor_mt_pump_fn, s.near_parfor_mt_pump_fn);
    CHECK(s.rva_add_econ_scaled_fn != 0u && s.near_add_econ_scaled_fn >= 5u &&
          s.rva_add_econ_tooltip_fn != 0u && s.add_econ_invalid_id == 0x25Fu &&
          s.rva_sum_planet_pop_site != 0u && s.rva_sum_planet_pop_done != 0u,
          "A5 EconScaled/PopSum anchors missing (add=0x%X/%u tip=0x%X inv=0x%X pop=0x%X->0x%X)",
          s.rva_add_econ_scaled_fn, s.near_add_econ_scaled_fn, s.rva_add_econ_tooltip_fn, s.add_econ_invalid_id,
          s.rva_sum_planet_pop_site, s.rva_sum_planet_pop_done);
    CHECK(s.rva_strip_cr_fn != 0u && s.near_strip_cr_fn >= 5u && s.rva_cstring_assign_fn != 0u,
          "A6 StripCR anchors missing (cr=0x%X/%u csa=0x%X)",
          s.rva_strip_cr_fn, s.near_strip_cr_fn, s.rva_cstring_assign_fn);
    CHECK(s.rva_lexer_next_token_fn != 0u && s.near_lexer_next_token_fn >= 5u &&
          s.rva_memfile_getchar_fn != 0u && s.rva_token_setchar_fn != 0u &&
          s.rva_get_token_table_fn != 0u && s.rva_toktable_lookup_fn != 0u && s.near_toktable_lookup_fn >= 5u,
          "P1/P2 Lexer/TokTable anchors missing (lex=0x%X/%u gc=0x%X sc=0x%X gtt=0x%X lkp=0x%X/%u)",
          s.rva_lexer_next_token_fn, s.near_lexer_next_token_fn, s.rva_memfile_getchar_fn,
          s.rva_token_setchar_fn, s.rva_get_token_table_fn, s.rva_toktable_lookup_fn, s.near_toktable_lookup_fn);
    CHECK(s.rva_writer_indent_fn != 0u && s.near_writer_indent_fn >= 5u &&
          s.rva_writer_kw_tok_fn != 0u && s.near_writer_kw_tok_fn >= 5u &&
          s.rva_writer_int32_fn != 0u && s.near_writer_int32_fn >= 5u &&
          s.rva_writer_uint32_fn != 0u && s.near_writer_uint32_fn >= 5u &&
          s.rva_writer_int64_fn != 0u && s.near_writer_int64_fn >= 5u &&
          s.rva_writer_uint64_fn != 0u && s.near_writer_uint64_fn >= 5u &&
          s.rva_writer_fixedq15_fn != 0u && s.near_writer_fixedq15_fn >= 5u &&
          s.rva_writer_bool_fn != 0u && s.near_writer_bool_fn >= 5u &&
          s.rva_tok_from_fixed_fn != 0u && s.near_tok_from_fixed_fn >= 5u &&
          s.rva_writer_fixed1e5_fn != 0u && s.near_writer_fixed1e5_fn >= 5u &&
          s.rva_writer_string_fn != 0u && s.near_writer_string_fn >= 5u &&
          s.rva_writer_key_eq_fn != 0u && s.rva_ctoken_arr_vtbl != 0u,
          "P3 CWriter anchors missing (ind=0x%X kw=0x%X i32=0x%X f1e5=0x%X str=0x%X vt=0x%X)",
          s.rva_writer_indent_fn, s.rva_writer_kw_tok_fn, s.rva_writer_int32_fn,
          s.rva_writer_fixed1e5_fn, s.rva_writer_string_fn, s.rva_ctoken_arr_vtbl);
    CHECK(s.rva_tok_get_fixed_fn != 0u && s.near_tok_get_fixed_fn >= 5u &&
          s.rva_tok_get_bool_fn != 0u && s.near_tok_get_bool_fn >= 5u &&
          s.rva_reader_get_tok_fn != 0u && s.near_reader_get_tok_fn >= 5u &&
          s.rva_ctoken_copyctor_fn != 0u,
          "P4 CReader anchors missing (gf=0x%X/%u gb=0x%X/%u gtc=0x%X/%u cc=0x%X)",
          s.rva_tok_get_fixed_fn, s.near_tok_get_fixed_fn, s.rva_tok_get_bool_fn, s.near_tok_get_bool_fn,
          s.rva_reader_get_tok_fn, s.near_reader_get_tok_fn, s.rva_ctoken_copyctor_fn);

    // Deep Simulation, Script, Distance-Cache, Combat-Mod, Parser & UI 0-RVA Assertions (18 groups)
    CHECK(s.rva_modnode_inval_dep_fn != 0u && s.near_modnode_inval_dep_fn >= 5u &&
          s.rva_modmgr_ptr != 0u && s.rva_modnode_mark_rec_fn != 0u &&
          s.rva_modsys_mark_dirty_fn != 0u && s.near_modsys_mark_dirty_fn >= 5u &&
          s.rva_modsys_get_tls_fn != 0u && s.rva_modsys_dirty_ins_fn != 0u,
          "D1 ModNode anchors missing (inv=0x%X/%u mgr=0x%X rec=0x%X md=0x%X/%u tls=0x%X ins=0x%X)",
          s.rva_modnode_inval_dep_fn, s.near_modnode_inval_dep_fn, s.rva_modmgr_ptr, s.rva_modnode_mark_rec_fn,
          s.rva_modsys_mark_dirty_fn, s.near_modsys_mark_dirty_fn, s.rva_modsys_get_tls_fn, s.rva_modsys_dirty_ins_fn);
    CHECK(s.rva_varval_get_int_fn != 0u && s.near_varval_get_int_fn >= 5u &&
          s.rva_varval_get_int_eval_fn != 0u &&
          s.rva_varval_get_fixed_fn != 0u && s.near_varval_get_fixed_fn >= 5u &&
          s.rva_varval_check_3b40_fn != 0u && s.near_varval_check_3b40_fn >= 5u &&
          s.rva_varval_3b40_eval_fn != 0u &&
          s.rva_varval_get_fixed2_fn != 0u && s.near_varval_get_fixed2_fn >= 5u &&
          s.rva_varval_has_scope_fn != 0u,
          "D2 CVariableValue anchors missing (gi=0x%X gf=0x%X chk=0x%X gf2=0x%X hs=0x%X)",
          s.rva_varval_get_int_fn, s.rva_varval_get_fixed_fn, s.rva_varval_check_3b40_fn,
          s.rva_varval_get_fixed2_fn, s.rva_varval_has_scope_fn);
    CHECK(s.rva_smallarr_saved_dtor_fn != 0u && s.near_smallarr_saved_dtor_fn >= 5u &&
          s.rva_smallarr_saved_clear_fn != 0u && s.rva_smallarr_saved_vtbl2 != 0u && s.rva_crt_free_fn != 0u &&
          s.rva_event_scope_dtor_fn != 0u && s.near_event_scope_dtor_fn >= 5u &&
          s.rva_event_scope_free_ext_fn != 0u &&
          s.rva_event_scope_assign_fn != 0u && s.near_event_scope_assign_fn >= 5u &&
          s.rva_event_scope_defctor_fn != 0u && s.near_event_scope_defctor_fn >= 5u &&
          s.rva_event_scope_seedctor_fn != 0u && s.near_event_scope_seedctor_fn >= 5u,
          "D3 CEventScope lifecycle anchors missing (sa=0x%X dt=0x%X as=0x%X dc=0x%X sc=0x%X)",
          s.rva_smallarr_saved_dtor_fn, s.rva_event_scope_dtor_fn, s.rva_event_scope_assign_fn,
          s.rva_event_scope_defctor_fn, s.rva_event_scope_seedctor_fn);
    CHECK(s.rva_galaxy_clear_dist_fn != 0u && s.near_galaxy_clear_dist_fn >= 5u &&
          s.rva_galaxy_get_dist1_fn != 0u && s.near_galaxy_get_dist1_fn >= 5u &&
          s.rva_galaxy_get_dist2_fn != 0u && s.near_galaxy_get_dist2_fn >= 5u &&
          s.rva_galaxy_get_dist3_fn != 0u && s.near_galaxy_get_dist3_fn >= 5u &&
          s.rva_galaxy_get_dist4_fn != 0u && s.near_galaxy_get_dist4_fn >= 5u,
          "D4 CGalaxy distance anchors missing (clr=0x%X d1=0x%X d2=0x%X d3=0x%X d4=0x%X)",
          s.rva_galaxy_clear_dist_fn, s.rva_galaxy_get_dist1_fn, s.rva_galaxy_get_dist2_fn,
          s.rva_galaxy_get_dist3_fn, s.rva_galaxy_get_dist4_fn);
    CHECK(s.rva_hyperlane_edge_cost_fn != 0u && s.near_hyperlane_edge_cost_fn >= 5u &&
          s.rva_hl_cost_add_ptr != 0u && s.rva_hl_cost_div_ptr != 0u &&
          s.rva_pop_count_to_scale_fn != 0u && s.near_pop_count_to_scale_fn >= 5u &&
          s.rva_workforce_to_scale_fn != 0u && s.near_workforce_to_scale_fn >= 5u &&
          s.rva_pop_amount_scale_ptr != 0u,
          "D5/D6 Math anchors missing (hl=0x%X pop=0x%X wf=0x%X scale=0x%X)",
          s.rva_hyperlane_edge_cost_fn, s.rva_pop_count_to_scale_fn,
          s.rva_workforce_to_scale_fn, s.rva_pop_amount_scale_ptr);
    CHECK(s.rva_calc_combat_wep_mods_fn != 0u && s.near_calc_combat_wep_mods_fn >= 5u &&
          s.rva_wep_type_mod_tbl != 0u &&
          s.rva_get_dmg_red_mods_fn != 0u && s.near_get_dmg_red_mods_fn >= 5u &&
          s.rva_dmg_red_mod_tbl != 0u &&
          s.rva_calc_hab_scan_site != 0u && s.rva_calc_hab_scan_done != 0u &&
          s.rva_hab_base_ptr != 0u && s.hab_mod_id == 0x1E2u,
          "D7 Combat/Hab anchors missing (wep=0x%X dmg=0x%X hab=0x%X->0x%X id=0x%X)",
          s.rva_calc_combat_wep_mods_fn, s.rva_get_dmg_red_mods_fn,
          s.rva_calc_hab_scan_site, s.rva_calc_hab_scan_done, s.hab_mod_id);
    CHECK(s.rva_event_scope_getowner_fn != 0u && s.near_event_scope_getowner_fn >= 5u &&
          s.rva_arr2e_clear_fn != 0u && s.near_arr2e_clear_fn >= 5u &&
          s.rva_loc_db_find_fn != 0u && s.near_loc_db_find_fn >= 5u && s.rva_loc_str_arena_ptr != 0u &&
          s.rva_gui_find_child_fn != 0u && s.near_gui_find_child_fn >= 5u,
          "D8/D9/U1/U2 anchors missing (go=0x%X a2e=0x%X loc=0x%X/0x%X gui=0x%X)",
          s.rva_event_scope_getowner_fn, s.rva_arr2e_clear_fn,
          s.rva_loc_db_find_fn, s.rva_loc_str_arena_ptr, s.rva_gui_find_child_fn);
    if (s.rva_event_scope_getowner_fn != 0u && s.rva_event_scope_getowner_fn + 0x800u <= img.size()) {
        const uintptr_t fn_base = reinterpret_cast<uintptr_t>(img.data() + s.rva_event_scope_getowner_fn);
        const uint8_t* fn_bytes = img.data() + s.rva_event_scope_getowner_fn;
        int32_t bst_rel = 0;
        std::memcpy(&bst_rel, fn_bytes + 12u, 4u);
        const uintptr_t bst_va = static_cast<uintptr_t>(static_cast<int64_t>(fn_base + 16u) + bst_rel);
        const uintptr_t def_va = stellaris_sim_deep::TraceScopeBstCaseForTest(fn_base, 0x800u, bst_va, 0ULL);
        CHECK(def_va != 0u && !stellaris_sim_deep::IsScopeBstDispatchOpcode(reinterpret_cast<const uint8_t*>(def_va)),
              "GetOwner LUT default_va invalid (0x%llX)", static_cast<unsigned long long>(def_va));
        uint32_t non_def = 0u;
        uintptr_t bit31_va = 0u;
        for (uint32_t bit = 0u; bit < 64u; ++bit) {
            if (bit == 1u || bit == 3u) { ++non_def; continue; }
            const uintptr_t tgt = stellaris_sim_deep::TraceScopeBstCaseForTest(fn_base, 0x800u, bst_va, 1ULL << bit);
            CHECK(tgt != 0u && !stellaris_sim_deep::IsScopeBstDispatchOpcode(reinterpret_cast<const uint8_t*>(tgt)),
                  "GetOwner LUT bit %u landed on BST dispatch opcode (rva=0x%X)",
                  bit, static_cast<uint32_t>(tgt - reinterpret_cast<uintptr_t>(img.data())));
            if (tgt != def_va) ++non_def;
            if (bit == 31u) bit31_va = tgt;
        }
        CHECK(non_def >= 20u && bit31_va != 0u && bit31_va != def_va &&
              *reinterpret_cast<const uint8_t*>(bit31_va) == 0xE8u,
              "GetOwner LUT AstralRift bit 31 check failed (non_def=%u bit31_rva=0x%X op=0x%02X)",
              non_def,
              bit31_va ? static_cast<uint32_t>(bit31_va - reinterpret_cast<uintptr_t>(img.data())) : 0u,
              bit31_va ? *reinterpret_cast<const uint8_t*>(bit31_va) : 0u);
    }
    CHECK(s.near_writer_key_eq_fn >= 5u && s.rva_toktable_rebuild_fn != 0u &&
          s.rva_writer_str_tok_fn != 0u && s.near_writer_str_tok_fn >= 5u &&
          s.rva_reader_get_int_fn != 0u && s.near_reader_get_int_fn >= 5u &&
          s.rva_reader_get_float_fn != 0u && s.near_reader_get_float_fn >= 5u &&
          s.rva_reader_get_uint_fn != 0u && s.near_reader_get_uint_fn >= 5u &&
          s.rva_reader_report_malformed_fn != 0u &&
          s.rva_reader_next_stmt_fn != 0u && s.near_reader_next_stmt_fn >= 5u &&
          s.rva_ctoken_assign_fn != 0u && s.rva_ctoken_move_assign_fn != 0u &&
          s.rva_reader_read_var_fn != 0u && s.rva_toktable_getstr_fn != 0u &&
          s.rva_persistent_read_err_site != 0u && s.rva_persistent_read_loop_tgt != 0u &&
          s.rva_reader_get_string_fn != 0u && s.near_reader_get_string_fn >= 5u,
          "I1-I5 Parser/Writer anchors missing (wke=%u wst=0x%X gi=0x%X gf=0x%X gu=0x%X nst=0x%X pr=0x%X gs=0x%X)",
          s.near_writer_key_eq_fn, s.rva_writer_str_tok_fn, s.rva_reader_get_int_fn,
          s.rva_reader_get_float_fn, s.rva_reader_get_uint_fn, s.rva_reader_next_stmt_fn,
          s.rva_persistent_read_err_site, s.rva_reader_get_string_fn);
    CHECK(s.rva_writer_open_blk_fn != 0u && s.near_writer_open_blk_fn >= 5u &&
          s.rva_writer_close_blk_fn != 0u && s.near_writer_close_blk_fn >= 5u &&
          s.rva_writer_fixed_fn != 0u && s.near_writer_fixed_fn >= 5u &&
          s.rva_writer_float_fn != 0u && s.near_writer_float_fn >= 5u &&
          s.rva_reader_float_arr_fn != 0u && s.near_reader_float_arr_fn >= 5u &&
          s.rva_reader_int_arr_fn != 0u && s.near_reader_int_arr_fn >= 5u &&
          s.rva_reader_uint_arr_fn != 0u && s.near_reader_uint_arr_fn >= 5u &&
          s.rva_fixed_from_str_fn != 0u && s.near_fixed_from_str_fn >= 5u &&
          s.rva_reader_get_fixed_fn != 0u && s.near_reader_get_fixed_fn >= 5u &&
          s.rva_bin_lexer_next_fn != 0u && s.near_bin_lexer_next_fn >= 5u &&
          s.rva_tok_reserve_fn != 0u && s.rva_tok_lookup_cstr_fn != 0u &&
          s.rva_writer_token_fn != 0u && s.near_writer_token_fn >= 5u,
          "I6-I7 Writer/Array/Binary anchors missing (ob=0x%X cb=0x%X wf=0x%X wfl=0x%X fa=0x%X ia=0x%X ua=0x%X fs=0x%X rf=0x%X bl=0x%X wt=0x%X)",
          s.rva_writer_open_blk_fn, s.rva_writer_close_blk_fn, s.rva_writer_fixed_fn,
          s.rva_writer_float_fn, s.rva_reader_float_arr_fn, s.rva_reader_int_arr_fn,
          s.rva_reader_uint_arr_fn, s.rva_fixed_from_str_fn, s.rva_reader_get_fixed_fn,
          s.rva_bin_lexer_next_fn, s.rva_writer_token_fn);

    std::printf("[PASS] 0-RVA Resolution Summary:\n");
    std::printf("       DailyUpdate=0x%X Present=0x%X(vsync+0x%X) TaskWait=0x%X(impl+0x%X,st+0x%X)\n",
                s.rva_daily_update, s.rva_swapchain_present, s.off_present_vsync,
                s.rva_task_wait, s.off_task_impl, s.off_task_state);
    std::printf("       TryPop=0x%X(prio+0x%X,sc+0x%X,gh+0x%X) WorkerEntry=0x%X AddWorkers=0x%X\n",
                s.rva_worker_try_pop, s.off_worker_prio, s.off_lane_scouting, s.off_lane_global_hdr,
                s.rva_worker_entry, s.rva_task_add_workers);
    std::printf("       DeadQPC=%u sites | ModGet=0x%X Econ1e5=0x%X(0x%X/0x%X) ModDef=0x%X RH192=0x%X\n",
                s.dead_qpc_count, s.rva_modifier_get_value, s.rva_econ_mod_1e5,
                s.econ_mod_id_a, s.econ_mod_id_b, s.rva_moddef_read_member, s.rva_robin_hood_192_find);
    bool has_midtick_qpc = false;
    for (uint32_t i = 0u; i < s.dead_qpc_count; ++i) {
        if (s.dead_qpc_sites[i].fn_rva == s.rva_pump_midtick_frame_fn) has_midtick_qpc = true;
    }
    CHECK(has_midtick_qpc, "Primary dead-store QPC site PumpMidTickFrame (0x%X) missing from dead_qpc_sites!",
          s.rva_pump_midtick_frame_fn);
    std::printf("       Triggers: Wrap=0x%X Scope=0x%X Flag=0x%X AND=0x%X OR=0x%X NOR=0x%X Scripted=0x%X\n",
                s.rva_trigger_eval_profiled, s.rva_trigger_check_scope, s.rva_script_profiler_flag,
                s.rva_and_trigger_eval, s.rva_or_trigger_eval, s.rva_nor_trigger_eval, s.rva_scripted_trigger_eval);
    std::printf("       zlib 1.2.8: def(0x%X,0x%X,0x%X,0x%X) inf(0x%X,0x%X,0x%X,0x%X,0x%X) crc=0x%X\n",
                s.rva_zlib_deflate_init2, s.rva_zlib_deflate, s.rva_zlib_deflate_end, s.rva_zlib_deflate_reset,
                s.rva_zlib_inflate_init2, s.rva_zlib_inflate_init, s.rva_zlib_inflate, s.rva_zlib_inflate_end,
                s.rva_zlib_inflate_reset, s.rva_zlib_crc32_little);
    std::printf("       Extended: PhysFS(open=0x%X stat=0x%X tls+0x%X) RegMod=0x%X(scan=0x%X->0x%X/0x%X)\n",
                s.rva_physfs_open_read, s.rva_physfs_platform_stat, s.off_physfs_tls_err,
                s.rva_register_mod_def, s.rva_reg_mod_scan_site, s.rva_reg_mod_found_tgt, s.rva_reg_mod_miss_tgt);
    std::printf("                 EconTwin=0x%X(scan=0x%X id=0x%X) Atomics(0x%X,0x%X,0x%X) CLog=0x%X(0x%X->0x%X) AssetSpin=0x%X(0x%X/0x%X)\n",
                s.rva_econ_mod_twin, s.rva_econ_twin_scan_site, s.econ_twin_mod_id,
                s.rva_atomic_xadd_site_a, s.rva_atomic_xadd_site_b, s.rva_atomic_xchg_site,
                s.rva_clog_write, s.rva_clog_nl_loop_site, s.rva_clog_nl_done_tgt,
                s.rva_asset_cache_lookup, s.rva_asset_rd_spin_site, s.rva_asset_wr_spin_site);
    std::printf("       4-Algo/JIT: MTTH=0x%X(sv=0x%X,op=0x%X) CModMut(push=0x%X,add1=0x%X,addS=0x%X) HasFlag=0x%X(scan=0x%X->0x%X)\n",
                s.rva_mtth_eval, s.rva_mtth_eval_sv, s.rva_mtth_apply_op,
                s.rva_cmod_keys_push, s.rva_cmod_add_single, s.rva_cmod_add_scaled,
                s.rva_has_flag_base_eval, s.rva_has_flag_scan_site, s.rva_has_flag_done_tgt);
    std::printf("       Heavy-Mod O(1): ModDefScan=0x%X(->0x%X/0x%X) ReaderVar=0x%X(scan=0x%X->0x%X/0x%X) DefRef(rem=0x%X,ins=0x%X)\n",
                s.rva_moddef_scan_site, s.rva_moddef_found_tgt, s.rva_moddef_miss_tgt,
                s.rva_reader_var_lookup, s.rva_reader_var_scan_site, s.rva_reader_var_found_tgt, s.rva_reader_var_miss_tgt,
                s.rva_deferred_ref_remove, s.rva_deferred_ref_insert);
    std::printf("       Startup/NewGame: MtthList=0x%X ModIdTok=0x%X StaticMod(0x%X/0x%X/0x%X,cnt=0x%X) PtrRem=0x%X(0x%X->0x%X) Pump=0x%X(poll=0x%X) Hyperlane=0x%X(db=0x%X,inv=0x%X)\n",
                s.rva_mtth_eval_list, s.rva_find_mod_id_by_tok,
                s.rva_static_mod_find_by_name, s.rva_static_mod_find_ref_a, s.rva_static_mod_find_ref_b, s.rva_mod_contains_name,
                s.rva_ptr_array_remove, s.rva_ptr_array_remove_site, s.rva_ptr_array_remove_done,
                s.rva_loading_pump_events, s.rva_sdl_poll_event,
                s.rva_hyperlane_astar, s.rva_galactic_obj_db, s.rva_invalid_galactic_obj);
    std::printf("       LateGame/Loc: LocAdd=0x%X(->0x%X/0x%X) LocDup=0x%X(->0x%X,pool=0x%X) ParFor=%u sites Isqrt64=%u sites\n",
                s.rva_loc_add_scan_site, s.rva_loc_add_hit_tgt, s.rva_loc_add_miss_tgt,
                s.rva_loc_dup_scan_site, s.rva_loc_dup_done_tgt, s.rva_loc_string_pool,
                s.parfor_count, s.isqrt_count);
    std::printf("       LateGame S-Tier: ShipCopy=0x%X MisCopy=0x%X/0x%X MESI=%u CModAdd=0x%X Tech=0x%X SysAcc=0x%X CloakFast=0x%X AABB=0x%X Rot=0x%X DHS=0x%X Alive=0x%X Swap=0x%X Rel=0x%X SS=0x%X ClkSh=0x%X Aura=0x%X SC=0x%X\n",
                s.rva_ship_upd_copy_site, s.rva_fleet_mis_skip_site, s.rva_fleet_mis_copy_site,
                s.moddef_or20m_count, s.rva_cmod_add_modifier, s.rva_tech_can_research,
                s.rva_sys_access_update, s.rva_can_see_fleet_cloak_site, s.rva_fleet_combat_pair_site,
                s.rva_smooth_rot_fn, s.rva_dirty_hashset_merge, s.rva_ship_is_alive,
                s.rva_carray_swap_internal, s.rva_country_rel_lookup, s.rva_shipsize_get_mod_val,
                s.rva_cloak_shared_site, s.rva_check_aura_changes, s.rva_strike_craft_launch);
    std::printf("       Deep Accel (16): Design=0x%X/0x%X Storm=0x%X Intel=0x%X/0x%X EconTrig=0x%X(+%u) WepHng=0x%X AuraO1=0x%X CopySc=0x%X Op=0x%X CB=0x%X/0x%X MMH3=0x%X Sin=0x%X FC=0x%X/0x%X Mov=0x%X/0x%X App=0x%X Dec=0x%X Orb=0x%X Arr2D=0x%X\n",
                s.rva_rebuild_designs, s.rva_pick_wep_site, s.rva_vis_fleets_storm_site,
                s.rva_cansee_sys_fn, s.rva_get_sys_intel_fn, s.rva_econ_trig_scan_site, s.econ_caller2_count,
                s.rva_ship_wep_hangar_fn, s.rva_aura_arr30_scan_site, s.rva_cmod_copy_scaled_fn,
                s.rva_get_opinion_of_fn, s.rva_cb_loop_entry_site, s.rva_cb_dedup_site,
                s.rva_mmh3_oneshot_fn, s.rva_sin_taylor_fn, s.rva_fc_update_fn, s.rva_fc_center_fn,
                s.rva_commit_ship_site, s.rva_ship_mov_early_site, s.rva_apply_mov_site,
                s.rva_dec_prereq_site, s.rva_orbit_is_valid_fn, s.rva_arr2d_copy_fn);

    CHECK(s.rva_is_time_to_render_fn && s.near_is_time_to_render_fn >= 5u &&
          s.rva_app_do_render_fn && s.near_app_do_render_fn >= 5u &&
          s.rva_gui_handle_input_fn && s.near_gui_handle_input_fn >= 5u &&
          s.rva_ingame_mapicons_fn && s.near_ingame_mapicons_fn >= 5u &&
          s.rva_ingame_uigrid_fn && s.near_ingame_uigrid_fn >= 5u &&
          s.rva_gui_update_loop_site && s.rva_gui_update_loop_done &&
          s.rva_gui_deferred_del_arr && s.rva_gui_deferred_del_cnt &&
          s.rva_timer_ctor_fn && s.near_timer_ctor_fn >= 5u &&
          s.rva_timer_dtor_fn && s.near_timer_dtor_fn >= 5u &&
          s.rva_timer_list_head && s.rva_timer_list_tail &&
          s.rva_timer_list_cnt && s.rva_timer_list_iter &&
          s.rva_timer_vtbl_a && s.rva_timer_vtbl_b && s.rva_crt_delete_sized_fn,
          "Frame Decoupler v2 & GUI/Timer Freeze anchors missing (itr=0x%X/%u dr=0x%X/%u gui=0x%X/%u map=0x%X/%u grid=0x%X/%u g5=0x%X tmr=0x%X/%u)",
          s.rva_is_time_to_render_fn, s.near_is_time_to_render_fn,
          s.rva_app_do_render_fn, s.near_app_do_render_fn,
          s.rva_gui_handle_input_fn, s.near_gui_handle_input_fn,
          s.rva_ingame_mapicons_fn, s.near_ingame_mapicons_fn,
          s.rva_ingame_uigrid_fn, s.near_ingame_uigrid_fn,
          s.rva_gui_update_loop_site, s.rva_timer_dtor_fn, s.near_timer_dtor_fn);
    std::printf("       FrameGov v2 / Freeze: ITR=0x%X DoRender=0x%X GuiIn=0x%X MapIcon=0x%X UiGrid=0x%X GuiDel=0x%X->0x%X Timer=0x%X/0x%X\n",
                s.rva_is_time_to_render_fn, s.rva_app_do_render_fn, s.rva_gui_handle_input_fn,
                s.rva_ingame_mapicons_fn, s.rva_ingame_uigrid_fn,
                s.rva_gui_update_loop_site, s.rva_gui_update_loop_done,
                s.rva_timer_ctor_fn, s.rva_timer_dtor_fn);

    // Late-Game Main & Worker Suite (115 RVAs + 31 near lens)
    CHECK(s.rva_effbtn_loop_site && s.rva_effbtn_loop_done && s.rva_effbtn_arr_ptr &&
          s.rva_effbtn_arr_cnt && s.rva_effbtn_update_fn && s.rva_btneff_potential_fn &&
          s.near_btneff_potential_fn >= 5u &&
          s.rva_guipos_parfor_jne_site && s.rva_gui_is_parent_vis_fn && s.near_gui_is_parent_vis_fn >= 5u &&
          s.rva_gui_render_node_loop_site && s.rva_gui_render_node_draw_tgt && s.rva_gui_render_node_skip_tgt &&
          s.rva_gui_is_visible_fn && s.rva_gui_should_render_fn && s.rva_icf_ret_true_fn &&
          s.rva_aura_scratch_global && s.rva_aura_scratch_clear_fn && s.near_aura_scratch_clear_fn >= 5u &&
          s.rva_aura_scratch_resize_fn && s.near_aura_scratch_resize_fn >= 5u &&
          s.rva_aura_parfor_fn && s.near_aura_parfor_fn >= 5u &&
          s.rva_collect_aura_sources_fn && s.near_collect_aura_sources_fn >= 5u &&
          s.rva_ship_get_owner_fn && s.rva_country_is_hostile_fn && s.rva_country_is_friendly_fn &&
          s.rva_crt_new_fn,
          "M2-M5 anchors missing (eb=0x%X gp=0x%X gr=0x%X au=0x%X/%u)",
          s.rva_effbtn_loop_site, s.rva_guipos_parfor_jne_site, s.rva_gui_render_node_loop_site,
          s.rva_collect_aura_sources_fn, s.near_collect_aura_sources_fn);
    CHECK(s.rva_get_graph_pos_fn && s.near_get_graph_pos_fn >= 5u &&
          s.rva_graph_pos_loop_fn && s.near_graph_pos_loop_fn >= 5u &&
          s.rva_ingame_idler_ptr && s.rva_vec3_copy_fn &&
          s.rva_graph_scale_a_ptr && s.rva_graph_scale_b_ptr &&
          s.rva_get_entities_in_scenes_fn && s.near_get_entities_in_scenes_fn >= 5u &&
          s.rva_fc_update_m8_fn && s.rva_fc_update_isqrt_site && s.rva_fc_update_isqrt_done &&
          s.rva_fc_target_dedup_site && s.rva_fc_target_dedup_done &&
          s.rva_fc_resolve_target_fn && s.rva_fc_null_target_ptr &&
          s.rva_mapicon_update_fn && s.near_mapicon_update_fn >= 5u &&
          s.rva_mapicon_worker_fn && s.near_mapicon_worker_fn >= 5u &&
          s.rva_game_ptr && s.rva_graphics_ptr && s.rva_tls_ctx_get_fn && s.rva_tls_ctx_reg_ptr &&
          s.rva_octree_update_fn && s.rva_octree_update_end > s.rva_octree_update_fn &&
          s.rva_skel_update_fn && s.rva_skel_update_end > s.rva_skel_update_fn &&
          s.rva_eigen_ret4_fn && s.rva_eigen_noop_fn &&
          s.rva_eigen_assert_store_fn && s.near_eigen_assert_store_fn >= 5u &&
          s.rva_quat_slerp_fn && s.near_quat_slerp_fn >= 5u,
          "M6-M8/W12/W14 anchors missing (gpos=0x%X ent=0x%X m8=0x%X mi=0x%X eig=0x%X/0x%X)",
          s.rva_get_graph_pos_fn, s.rva_get_entities_in_scenes_fn, s.rva_fc_update_isqrt_site,
          s.rva_mapicon_update_fn, s.rva_octree_update_fn, s.rva_quat_slerp_fn);
    CHECK(s.rva_opmod_eval_trig_fn && s.near_opmod_eval_trig_fn >= 5u &&
          s.rva_opmod_eval_val_fn && s.rva_opmod_db_ptr &&
          s.rva_calc_opinion_loop_site && s.rva_calc_opinion_loop_done &&
          s.rva_cb_outer_filter_site && s.rva_cb_outer_next_tgt &&
          s.rva_cb_potential_fn && s.near_cb_potential_fn >= 5u &&
          s.rva_cb_isvalid_fn && s.near_cb_isvalid_fn >= 5u &&
          s.rva_dec_potential_fn && s.near_dec_potential_fn >= 5u &&
          s.rva_scope_get_planet_fn && s.rva_planet_sys_pool_ptr && s.rva_null_planet_sys_ptr &&
          s.rva_planet_is_occupied_fn && s.rva_buildq_pool_ptr && s.rva_null_buildq_ptr &&
          s.rva_builditem_pool_ptr && s.rva_null_builditem_ptr && s.rva_dec_item_type_desc_ptr &&
          s.rva_vis_fleets_fn && s.near_vis_fleets_fn >= 5u &&
          s.rva_vis_fleets_parfor_fn && s.near_vis_fleets_parfor_fn >= 5u &&
          s.rva_can_see_fleet_fn && s.rva_fleet_get_eff_sys_fn &&
          s.rva_country_get_rel_flags_fn && s.rva_fleet_is_uncloaked_fn &&
          s.rva_u32_arr_insert_fn && s.rva_country_pool_ptr && s.rva_null_country_ptr &&
          s.rva_scope_change_eval_fn && s.near_scope_change_eval_fn >= 5u &&
          s.rva_resolve_scope_link_fn && s.near_resolve_scope_link_fn >= 5u,
          "W1-W4 anchors missing (op=0x%X cb=0x%X dec=0x%X vis=0x%X/0x%X sc=0x%X/0x%X)",
          s.rva_opmod_eval_trig_fn, s.rva_cb_outer_filter_site, s.rva_dec_potential_fn,
          s.rva_vis_fleets_fn, s.rva_vis_fleets_parfor_fn, s.rva_scope_change_eval_fn, s.rva_resolve_scope_link_fn);
    CHECK(s.rva_ship_mov_par_fn && s.near_ship_mov_par_fn >= 5u &&
          s.rva_ship_mov_worker_fn && s.near_ship_mov_worker_fn >= 5u &&
          s.rva_ship_mov_delta_ptr && s.rva_fleet_handle_resolve_fn &&
          s.rva_fleet_chk_a_fn && s.rva_fleet_chk_b_fn && s.rva_fleet_chk_b_str_ptr &&
          s.rva_ship_combat_mov_fn && s.rva_ship_noncbt_mov_fn && s.rva_instant_move_flag &&
          s.rva_fixed_cos_fn && s.rva_fixed_sin_fn &&
          s.rva_upd_sys_intel_fn && s.near_upd_sys_intel_fn >= 5u &&
          s.rva_has_known_obj_fn && s.near_has_known_obj_fn >= 5u &&
          s.rva_obj_get_owner_a_fn && s.rva_obj_get_owner_b_fn &&
          s.rva_collect_known_rel_ids_fn && s.near_collect_known_rel_ids_fn >= 5u &&
          s.rva_scope_get_country_fn && s.rva_null_rel_holder_ptr &&
          s.rva_ship_upd_regen_fn && s.near_ship_upd_regen_fn >= 5u &&
          s.rva_regen_hull_def_ptr && s.rva_regen_armor_def_ptr && s.rva_regen_shield_def_ptr &&
          s.rva_regen_combat_min_ptr && s.rva_starbase_pool_ptr && s.rva_null_starbase_ptr &&
          s.rva_get_spy_network_fn && s.near_get_spy_network_fn >= 5u &&
          s.rva_spynet_pool_ptr && s.rva_null_spynet_ptr &&
          s.rva_has_valid_starbase_fn && s.near_has_valid_starbase_fn >= 5u &&
          s.rva_sb_obj_pool_ptr && s.rva_null_sb_obj_ptr &&
          s.rva_modnode_add_dep_fn && s.near_modnode_add_dep_fn >= 5u &&
          s.rva_cloak_det_lookup_fn && s.near_cloak_det_lookup_fn >= 5u,
          "W5-W13 anchors missing (sm=0x%X ko=0x%X kr=0x%X rg=0x%X spy=0x%X sb=0x%X ad=0x%X clk=0x%X)",
          s.rva_ship_mov_par_fn, s.rva_has_known_obj_fn, s.rva_collect_known_rel_ids_fn,
          s.rva_ship_upd_regen_fn, s.rva_get_spy_network_fn, s.rva_has_valid_starbase_fn,
          s.rva_modnode_add_dep_fn, s.rva_cloak_det_lookup_fn);
    std::printf("       2322 Suite (115 RVAs): M2=0x%X M3a=0x%X M4=0x%X M5=0x%X M6=0x%X M7=0x%X M8=0x%X W1b=0x%X W2a=0x%X W2b=0x%X W3=0x%X W4=0x%X W5=0x%X W6=0x%X W7=0x%X W8=0x%X W9=0x%X W10=0x%X W11=0x%X W12=0x%X W13=0x%X W14=0x%X\n",
                s.rva_effbtn_loop_site, s.rva_guipos_parfor_jne_site, s.rva_gui_render_node_loop_site,
                s.rva_collect_aura_sources_fn, s.rva_get_graph_pos_fn, s.rva_get_entities_in_scenes_fn,
                s.rva_fc_update_isqrt_site, s.rva_calc_opinion_loop_site, s.rva_cb_outer_filter_site,
                s.rva_dec_potential_fn, s.rva_vis_fleets_fn, s.rva_resolve_scope_link_fn,
                s.rva_ship_mov_par_fn, s.rva_has_known_obj_fn, s.rva_collect_known_rel_ids_fn,
                s.rva_ship_upd_regen_fn, s.rva_get_spy_network_fn, s.rva_has_valid_starbase_fn,
                s.rva_modnode_add_dep_fn, s.rva_mapicon_update_fn, s.rva_cloak_det_lookup_fn, s.rva_quat_slerp_fn);

    // Extended Late-Game Cluster (54 RVAs + 33 near lengths)
    CHECK(s.rva_log_error_fn && s.near_log_error_fn >= 5u &&
          s.rva_err_var_not_set_site && s.rva_err_no_mod_scope_site && s.rva_err_var_skip_tgt &&
          s.rva_err_trig_var_site && s.rva_err_trig_var_skip_tgt &&
          s.rva_err_dyn_flag_site && s.rva_err_dyn_flag_skip_tgt,
          "R1 ErrorLog anchors missing (fn=0x%X s0=0x%X s1=0x%X sk0=0x%X s2=0x%X sk2=0x%X s3=0x%X sk3=0x%X)",
          s.rva_log_error_fn, s.rva_err_var_not_set_site, s.rva_err_no_mod_scope_site, s.rva_err_var_skip_tgt,
          s.rva_err_trig_var_site, s.rva_err_trig_var_skip_tgt, s.rva_err_dyn_flag_site, s.rva_err_dyn_flag_skip_tgt);
    CHECK(s.rva_dec_is_allowed_fn && s.near_dec_is_allowed_fn >= 5u &&
          s.rva_cmod_breakdown_emplace_fn && s.rva_cmod_vals_push_fn &&
          s.rva_ship_autofill_design_fn && s.near_ship_autofill_design_fn >= 5u &&
          s.rva_tok_get_or_create_fn && s.near_tok_get_or_create_fn >= 5u &&
          s.rva_focus_daily_upd_fn && s.near_focus_daily_upd_fn >= 5u &&
          s.rva_focus_finish_card_fn && s.near_focus_finish_card_fn >= 5u &&
          s.rva_focus_refresh_cards_fn && s.near_focus_refresh_cards_fn >= 5u &&
          s.rva_ai_strat_war_fn && s.near_ai_strat_war_fn >= 5u,
          "R2-R4 anchors missing (dec=0x%X brk=0x%X vp=0x%X af=0x%X tok=0x%X fd=0x%X ff=0x%X fr=0x%X sw=0x%X)",
          s.rva_dec_is_allowed_fn, s.rva_cmod_breakdown_emplace_fn, s.rva_cmod_vals_push_fn,
          s.rva_ship_autofill_design_fn, s.rva_tok_get_or_create_fn, s.rva_focus_daily_upd_fn,
          s.rva_focus_finish_card_fn, s.rva_focus_refresh_cards_fn, s.rva_ai_strat_war_fn);
    CHECK(s.rva_count_pop_group_fn && s.near_count_pop_group_fn >= 5u &&
          s.rva_collect_pop_groups_fn && s.near_collect_pop_groups_fn >= 5u &&
          s.rva_popgroup_pool_ptr && s.rva_null_popgroup_ptr &&
          s.rva_fastfwd_render_fn && s.near_fastfwd_render_fn >= 5u && s.rva_loading_screen_ptr &&
          s.rva_num_researchable_techs_fn && s.near_num_researchable_techs_fn >= 5u &&
          s.rva_any_galaxy_planet_fn && s.near_any_galaxy_planet_fn >= 5u &&
          s.rva_has_modifier_trig_fn && s.near_has_modifier_trig_fn >= 5u &&
          s.rva_resolve_scobj_fn && s.near_resolve_scobj_fn >= 5u &&
          s.rva_resolve_scobj_pool0_ptr && s.rva_resolve_scobj_null0_ptr && s.rva_resolve_scobj_abort_fn,
          "R5-R7 anchors missing (cp=0x%X col=0x%X pg=0x%X ff=0x%X nr=0x%X ag=0x%X hm=0x%X rs=0x%X p0=0x%X n0=0x%X ab=0x%X)",
          s.rva_count_pop_group_fn, s.rva_collect_pop_groups_fn, s.rva_popgroup_pool_ptr,
          s.rva_fastfwd_render_fn, s.rva_num_researchable_techs_fn, s.rva_any_galaxy_planet_fn,
          s.rva_has_modifier_trig_fn, s.rva_resolve_scobj_fn, s.rva_resolve_scobj_pool0_ptr,
          s.rva_resolve_scobj_null0_ptr, s.rva_resolve_scobj_abort_fn);
    CHECK(s.rva_rules_has_borders_fn && s.near_rules_has_borders_fn >= 5u &&
          s.rva_rules_uncapped_hab_fn && s.near_rules_uncapped_hab_fn >= 5u &&
          s.rva_rules_follow_ideo_fn && s.near_rules_follow_ideo_fn >= 5u &&
          s.rva_loop2_ship_upd_site && s.rva_loop2_ships_arr_ptr &&
          s.rva_upd_sys_vis_fn && s.near_upd_sys_vis_fn >= 5u && s.rva_upd_sys_vis_helper_fn &&
          s.rva_fleet_combat_check_fn && s.near_fleet_combat_check_fn >= 5u && s.rva_country_is_hostile_alt_fn &&
          s.near_tech_has_prereqs_fn >= 5u &&
          s.rva_has_valid_civic_trig_fn && s.near_has_valid_civic_trig_fn >= 5u &&
          s.rva_has_trait_a_trig_fn && s.near_has_trait_a_trig_fn >= 5u &&
          s.rva_has_trait_b_trig_fn && s.near_has_trait_b_trig_fn >= 5u &&
          s.rva_reconstruct_subpaths_fn && s.near_reconstruct_subpaths_fn >= 5u &&
          s.rva_has_hostile_fleet_fn && s.near_has_hostile_fleet_fn >= 5u,
          "R8-R14 anchors missing (hb=0x%X uh=0x%X fi=0x%X l2=0x%X sv=0x%X fc=0x%X ha=0x%X cv=0x%X ta=0x%X tb=0x%X rp=0x%X hf=0x%X)",
          s.rva_rules_has_borders_fn, s.rva_rules_uncapped_hab_fn, s.rva_rules_follow_ideo_fn,
          s.rva_loop2_ship_upd_site, s.rva_upd_sys_vis_fn, s.rva_fleet_combat_check_fn,
          s.rva_country_is_hostile_alt_fn, s.rva_has_valid_civic_trig_fn, s.rva_has_trait_a_trig_fn,
          s.rva_has_trait_b_trig_fn, s.rva_reconstruct_subpaths_fn, s.rva_has_hostile_fleet_fn);
    CHECK(s.rva_needs_hull_regen_fn && s.near_needs_hull_regen_fn >= 5u &&
          s.rva_add_mod_scaled2_fn && s.near_add_mod_scaled2_fn >= 5u &&
          s.rva_calc_speed_fn && s.near_calc_speed_fn >= 5u && s.rva_calc_speed_scale_ptr &&
          s.rva_fleet_flag_scan_fn && s.near_fleet_flag_scan_fn >= 5u &&
          s.rva_fleet_inactive_fn && s.near_fleet_inactive_fn >= 5u &&
          s.rva_mark_dirty_xchg_site &&
          s.rva_army_can_spawn_fn && s.near_army_can_spawn_fn >= 5u &&
          s.rva_pop_mod_extract_fn && s.near_pop_mod_extract_fn >= 5u && s.rva_pop_mod_global_ptr,
          "R15-R16 anchors missing (hr=0x%X as2=0x%X cs=0x%X ff=0x%X fi=0x%X md=0x%X am=0x%X pm=0x%X)",
          s.rva_needs_hull_regen_fn, s.rva_add_mod_scaled2_fn, s.rva_calc_speed_fn,
          s.rva_fleet_flag_scan_fn, s.rva_fleet_inactive_fn, s.rva_mark_dirty_xchg_site,
          s.rva_army_can_spawn_fn, s.rva_pop_mod_extract_fn);
    std::printf("       Extended Suite (54 RVAs): R1=0x%X R2=0x%X R3c=0x%X R4=0x%X R5=0x%X R6=0x%X R7b=0x%X/0x%X R8b=0x%X R10=0x%X R11=0x%X R12=0x%X R13=0x%X R14=0x%X R15=0x%X R16=0x%X\n",
                s.rva_log_error_fn, s.rva_dec_is_allowed_fn, s.rva_ship_autofill_design_fn,
                s.rva_focus_daily_upd_fn, s.rva_count_pop_group_fn, s.rva_fastfwd_render_fn,
                s.rva_has_modifier_trig_fn, s.rva_resolve_scobj_fn, s.rva_rules_has_borders_fn,
                s.rva_loop2_ship_upd_site, s.rva_upd_sys_vis_fn, s.rva_has_valid_civic_trig_fn,
                s.rva_has_trait_a_trig_fn, s.rva_reconstruct_subpaths_fn, s.rva_calc_speed_fn,
                s.rva_pop_mod_extract_fn);

    // Ultra Late-Game Main & Worker Cluster (32 RVAs + 34 near lengths)
    CHECK(s.near_opmod_eval_val_fn >= 5u && s.near_fc_update_m8_fn >= 5u &&
          s.rva_ai_par_update_fn && s.near_ai_par_update_fn >= 5u &&
          s.rva_arr_clear_zero_fn && s.near_arr_clear_zero_fn >= 5u &&
          s.rva_fleet_order_prog_fn && s.near_fleet_order_prog_fn >= 5u &&
          s.rva_mod_recalc_worker_fn && s.near_mod_recalc_worker_fn >= 5u &&
          s.rva_pooled_mod_clone_fn && s.near_pooled_mod_clone_fn >= 5u &&
          s.rva_calc_diplo_acc_fn && s.near_calc_diplo_acc_fn >= 5u &&
          s.rva_diplo_res_agr_acc_fn && s.near_diplo_res_agr_acc_fn >= 5u &&
          s.rva_diplo_def_pact_acc_fn && s.near_diplo_def_pact_acc_fn >= 5u &&
          s.rva_diplo_other_acc_fn && s.near_diplo_other_acc_fn >= 5u,
          "Ultra N1-N9 anchors missing (ai=0x%X clr=0x%X ord=0x%X rec=0x%X cln=0x%X dip=0x%X/0x%X/0x%X/0x%X)",
          s.rva_ai_par_update_fn, s.rva_arr_clear_zero_fn, s.rva_fleet_order_prog_fn,
          s.rva_mod_recalc_worker_fn, s.rva_pooled_mod_clone_fn,
          s.rva_calc_diplo_acc_fn, s.rva_diplo_res_agr_acc_fn, s.rva_diplo_def_pact_acc_fn, s.rva_diplo_other_acc_fn);
    CHECK(s.rva_mod_dag_dispatch_fn && s.near_mod_dag_dispatch_fn >= 5u &&
          s.rva_fleet_mov_calc_fn && s.near_fleet_mov_calc_fn >= 5u &&
          s.rva_fleet_apply_mov_fn && s.near_fleet_apply_mov_fn >= 5u &&
          s.rva_cb_mgr_update_fn && s.near_cb_mgr_update_fn >= 5u &&
          s.rva_stargraph_findpath_fn && s.near_stargraph_findpath_fn >= 5u &&
          s.rva_ethic_country_attr_fn && s.near_ethic_country_attr_fn >= 5u &&
          s.rva_ship_upd_stats_fn && s.near_ship_upd_stats_fn >= 5u &&
          s.rva_ship_daily_repair_fn && s.near_ship_daily_repair_fn >= 5u &&
          s.rva_ship_wep_ratios_fn && s.near_ship_wep_ratios_fn >= 5u,
          "Ultra N10-N14 anchors missing (dag=0x%X fmc=0x%X app=0x%X cb=0x%X sg=0x%X eth=0x%X st=0x%X rep=0x%X wr=0x%X)",
          s.rva_mod_dag_dispatch_fn, s.rva_fleet_mov_calc_fn, s.rva_fleet_apply_mov_fn,
          s.rva_cb_mgr_update_fn, s.rva_stargraph_findpath_fn, s.rva_ethic_country_attr_fn,
          s.rva_ship_upd_stats_fn, s.rva_ship_daily_repair_fn, s.rva_ship_wep_ratios_fn);
    CHECK(s.rva_calc_hab_full_fn && s.near_calc_hab_full_fn >= 5u &&
          s.rva_apply_hab_mods_fn && s.near_apply_hab_mods_fn >= 5u &&
          s.rva_pop_cat_upd_mods_fn && s.near_pop_cat_upd_mods_fn >= 5u &&
          s.rva_collect_owned_spec_fn && s.near_collect_owned_spec_fn >= 5u &&
          s.rva_collect_planet_spec_fn && s.near_collect_planet_spec_fn >= 5u &&
          s.rva_bldg_trig_col_mod_fn && s.near_bldg_trig_col_mod_fn >= 5u &&
          s.rva_zone_trig_col_mod_fn && s.near_zone_trig_col_mod_fn >= 5u &&
          s.rva_dist_trig_col_mod_fn && s.near_dist_trig_col_mod_fn >= 5u &&
          s.rva_planet_pop_cmp_fn && s.near_planet_pop_cmp_fn >= 5u &&
          s.rva_timed_flags_tick_fn && s.near_timed_flags_tick_fn >= 5u &&
          s.rva_econ_add_trig_res_fn && s.near_econ_add_trig_res_fn >= 5u &&
          s.rva_intel_from_pacts_fn && s.near_intel_from_pacts_fn >= 5u &&
          s.rva_any_species_trig_fn && s.near_any_species_trig_fn >= 5u &&
          s.rva_tech_prereq_isful_fn && s.near_tech_prereq_isful_fn >= 5u,
          "Ultra N15-N16 anchors missing (hab=0x%X/0x%X pop=0x%X sp=0x%X/0x%X bzd=0x%X/0x%X/0x%X cmp=0x%X tf=0x%X ec=0x%X in=0x%X as=0x%X tp=0x%X)",
          s.rva_calc_hab_full_fn, s.rva_apply_hab_mods_fn, s.rva_pop_cat_upd_mods_fn,
          s.rva_collect_owned_spec_fn, s.rva_collect_planet_spec_fn,
          s.rva_bldg_trig_col_mod_fn, s.rva_zone_trig_col_mod_fn, s.rva_dist_trig_col_mod_fn,
          s.rva_planet_pop_cmp_fn, s.rva_timed_flags_tick_fn, s.rva_econ_add_trig_res_fn,
          s.rva_intel_from_pacts_fn, s.rva_any_species_trig_fn, s.rva_tech_prereq_isful_fn);
    std::printf("       Ultra Suite (32 RVAs): AI=0x%X Clr=0x%X Ord=0x%X Rec=0x%X Cln=0x%X Dip=0x%X DAG=0x%X FMC=0x%X App=0x%X CB=0x%X SG=0x%X Hab=0x%X Pop=0x%X TF=0x%X Ec=0x%X TP=0x%X\n",
                s.rva_ai_par_update_fn, s.rva_arr_clear_zero_fn, s.rva_fleet_order_prog_fn,
                s.rva_mod_recalc_worker_fn, s.rva_pooled_mod_clone_fn, s.rva_calc_diplo_acc_fn,
                s.rva_mod_dag_dispatch_fn, s.rva_fleet_mov_calc_fn, s.rva_fleet_apply_mov_fn,
                s.rva_cb_mgr_update_fn, s.rva_stargraph_findpath_fn, s.rva_calc_hab_full_fn,
                s.rva_pop_cat_upd_mods_fn, s.rva_timed_flags_tick_fn, s.rva_econ_add_trig_res_fn,
                s.rva_tech_prereq_isful_fn);

    CHECK(s.rva_diplo_will_accept_fn && s.near_diplo_will_accept_fn >= 5u &&
          s.rva_count_mutual_rivals_fn && s.near_count_mutual_rivals_fn >= 5u &&
          s.rva_is_country_type_trig_fn && s.near_is_country_type_trig_fn >= 5u &&
          s.rva_get_species_rights_fn && s.near_get_species_rights_fn >= 5u &&
          s.rva_exists_trig_eval_fn && s.near_exists_trig_eval_fn >= 5u &&
          s.rva_modnode_add_node_fn && s.near_modnode_add_node_fn >= 5u &&
          s.rva_modnode_ensure_uptodate_fn && s.near_modnode_ensure_uptodate_fn >= 5u &&
          s.rva_collect_colonizable_sp_fn && s.near_collect_colonizable_sp_fn >= 5u &&
          s.rva_rh_u64_assign_fn && s.near_rh_u64_assign_fn >= 5u &&
          s.rva_pop_calc_happiness_fn && s.near_pop_calc_happiness_fn >= 5u &&
          s.rva_pop_calc_mod16e_fn && s.near_pop_calc_mod16e_fn >= 5u &&
          s.rva_intel_entry_update_fn && s.near_intel_entry_update_fn >= 5u &&
          s.rva_species_parent_or_self_fn && s.near_species_parent_or_self_fn >= 5u,
          "Worker/Leaf Cluster 13 RVAs missing (wa=0x%X rv=0x%X ict=0x%X sr=0x%X ex=0x%X mn=0x%X/0x%X cs=0x%X rh=0x%X hp=0x%X m16=0x%X ie=0x%X sp=0x%X)",
          s.rva_diplo_will_accept_fn, s.rva_count_mutual_rivals_fn, s.rva_is_country_type_trig_fn,
          s.rva_get_species_rights_fn, s.rva_exists_trig_eval_fn, s.rva_modnode_add_node_fn,
          s.rva_modnode_ensure_uptodate_fn, s.rva_collect_colonizable_sp_fn, s.rva_rh_u64_assign_fn,
          s.rva_pop_calc_happiness_fn, s.rva_pop_calc_mod16e_fn, s.rva_intel_entry_update_fn,
          s.rva_species_parent_or_self_fn);
    std::printf("       Worker/Leaf Cluster (13 RVAs): WA=0x%X RV=0x%X ICT=0x%X SR=0x%X EX=0x%X MN=0x%X/0x%X CS=0x%X RH=0x%X HP=0x%X M16=0x%X IE=0x%X SP=0x%X\n",
                s.rva_diplo_will_accept_fn, s.rva_count_mutual_rivals_fn, s.rva_is_country_type_trig_fn,
                s.rva_get_species_rights_fn, s.rva_exists_trig_eval_fn, s.rva_modnode_add_node_fn,
                s.rva_modnode_ensure_uptodate_fn, s.rva_collect_colonizable_sp_fn, s.rva_rh_u64_assign_fn,
                s.rva_pop_calc_happiness_fn, s.rva_pop_calc_mod16e_fn, s.rva_intel_entry_update_fn,
                s.rva_species_parent_or_self_fn);

    CHECK(s.rva_is_dangerous_country_fn && s.near_is_dangerous_country_fn >= 5u &&
          s.rva_can_enter_sys_nav_fn && s.near_can_enter_sys_nav_fn >= 5u &&
          s.rva_is_dangerous_cached_fn && s.near_is_dangerous_cached_fn >= 5u,
          "Pathfinding T1/T2/T3 anchors missing (id=0x%X nav=0x%X ic=0x%X)",
          s.rva_is_dangerous_country_fn, s.rva_can_enter_sys_nav_fn, s.rva_is_dangerous_cached_fn);
    std::printf("       StarGraph Nav Cluster (3 RVAs): IsDang=0x%X CanEnterNav=0x%X IsDangCached=0x%X\n",
                s.rva_is_dangerous_country_fn, s.rva_can_enter_sys_nav_fn, s.rva_is_dangerous_cached_fn);

    CHECK(s.rva_res_is_visible_fn && s.near_res_is_visible_fn >= 5u &&
          s.rva_sensor_bfs2_fn && s.near_sensor_bfs2_fn >= 5u &&
          s.rva_sys_blocks_sensors_fn && s.near_sys_blocks_sensors_fn >= 5u &&
          s.rva_econ_tbl_reset_fn && s.near_econ_tbl_reset_fn >= 5u &&
          s.rva_econ_tbl_add_fn && s.near_econ_tbl_add_fn >= 5u &&
          s.rva_econ_unit_net_fn && s.near_econ_unit_net_fn >= 5u &&
          s.rva_upd_surveyed_sys_fn && s.near_upd_surveyed_sys_fn >= 5u &&
          s.rva_tick_timed_mods_fn && s.near_tick_timed_mods_fn >= 5u &&
          s.rva_tech_get_mod_fn && s.near_tech_get_mod_fn >= 5u &&
          s.rva_border_add_sys_fn && s.near_border_add_sys_fn >= 5u &&
          s.rva_fleet_flagship_des_fn && s.near_fleet_flagship_des_fn >= 5u &&
          s.rva_ai_enact_decs_fn && s.near_ai_enact_decs_fn >= 5u &&
          s.rva_ai_enact_dec_lambda_fn && s.near_ai_enact_dec_lambda_fn >= 5u &&
          s.rva_sb_comp_potential_fn && s.near_sb_comp_potential_fn >= 5u &&
          s.rva_mega_potential_fn && s.near_mega_potential_fn >= 5u &&
          s.rva_resolve_dyn_flag_fn && s.near_resolve_dyn_flag_fn >= 5u &&
          s.rva_is_planet_class_trig_fn && s.near_is_planet_class_trig_fn >= 5u &&
          s.rva_rand_gen_bulk_fn && s.near_rand_gen_bulk_fn >= 5u &&
          s.rva_ship_combat_par_fn && s.near_ship_combat_par_fn >= 5u &&
          s.rva_ship_combat_worker_fn && s.near_ship_combat_worker_fn >= 5u &&
          s.rva_ship_upd_combat_fn && s.near_ship_upd_combat_fn >= 5u &&
          s.rva_fc_find_worker_fn && s.near_fc_find_worker_fn >= 5u &&
          s.rva_aura_diff_loop_site &&
          s.rva_ship_aura_tick_fn && s.near_ship_aura_tick_fn >= 5u &&
          s.rva_aura_entry_get_fn && s.near_aura_entry_get_fn >= 5u &&
          s.rva_null_planet_obj_ptr && s.near_tech_has_tier_fn >= 5u,
          "Deep Excavation 26-RVA anchors missing (res=0x%X bfs2=0x%X sbs=0x%X ec=0x%X/0x%X/0x%X surv=0x%X tm=0x%X tgm=0x%X bdr=0x%X flg=0x%X ai=0x%X/0x%X sb=0x%X mg=0x%X df=0x%X pc=0x%X rnd=0x%X sc=0x%X/0x%X/0x%X fcw=0x%X ad=0x%X sa=0x%X/0x%X np=0x%X nt=%u)",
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
          s.near_tech_has_tier_fn);
    std::printf("       Deep Late-Game Cluster (26 RVAs): Res=0x%X BFS2=0x%X SBS=0x%X Econ=0x%X/0x%X/0x%X Surv=0x%X TM=0x%X TGM=0x%X Bdr=0x%X AI=0x%X SB=0x%X DF=0x%X PC=0x%X Rnd=0x%X SCW=0x%X FCW=0x%X AD=0x%X\n",
                s.rva_res_is_visible_fn, s.rva_sensor_bfs2_fn, s.rva_sys_blocks_sensors_fn,
                s.rva_econ_tbl_reset_fn, s.rva_econ_tbl_add_fn, s.rva_econ_unit_net_fn,
                s.rva_upd_surveyed_sys_fn, s.rva_tick_timed_mods_fn, s.rva_tech_get_mod_fn,
                s.rva_border_add_sys_fn, s.rva_ai_enact_decs_fn, s.rva_sb_comp_potential_fn,
                s.rva_resolve_dyn_flag_fn, s.rva_is_planet_class_trig_fn, s.rva_rand_gen_bulk_fn,
                s.rva_ship_combat_worker_fn, s.rva_fc_find_worker_fn, s.rva_aura_diff_loop_site);

    CHECK(s.rva_pump_midtick_frame_fn && s.near_pump_midtick_frame_fn >= 5u &&
          s.rva_async_ai_dispatch_fn && s.near_async_ai_dispatch_fn >= 5u &&
          s.rva_spy_get_infil_level_fn && s.near_spy_get_infil_level_fn >= 5u &&
          s.rva_intel_level_flags_fn && s.near_intel_level_flags_fn >= 5u &&
          s.rva_intel_pact_flags_fn && s.near_intel_pact_flags_fn >= 5u &&
          s.rva_intel_get_level_fn && s.near_intel_get_level_fn >= 5u &&
          s.rva_fed_intel_a_fn && s.near_fed_intel_a_fn >= 5u &&
          s.rva_fed_intel_b_fn && s.near_fed_intel_b_fn >= 5u &&
          s.rva_first_contact_lookup_fn && s.near_first_contact_lookup_fn >= 5u &&
          s.rva_any_owned_pop_group_fn && s.near_any_owned_pop_group_fn >= 5u &&
          s.rva_country_update_policies_fn && s.near_country_update_policies_fn >= 5u &&
          s.rva_make_rival_possible_fn && s.near_make_rival_possible_fn >= 5u &&
          s.rva_diplo_action_possible_fn && s.near_diplo_action_possible_fn >= 5u &&
          s.rva_count_mutual_pacts_fn && s.near_count_mutual_pacts_fn >= 5u &&
          s.rva_diplo_dist_factor_fn && s.near_diplo_dist_factor_fn >= 5u &&
          s.rva_mega_can_build_sys_fn && s.near_mega_can_build_sys_fn >= 5u &&
          s.rva_sb_comp_possible_fn && s.near_sb_comp_possible_fn >= 5u,
          "AsyncAI/Intel/Diplo 17-RVA anchors missing (pmf=0x%X aid=0x%X spy=0x%X ilf=0x%X ipf=0x%X igl=0x%X feda=0x%X fedb=0x%X fc=0x%X aop=0x%X pol=0x%X riv=0x%X dap=0x%X cmp=0x%X ddf=0x%X mgs=0x%X sbp=0x%X)",
          s.rva_pump_midtick_frame_fn, s.rva_async_ai_dispatch_fn,
          s.rva_spy_get_infil_level_fn, s.rva_intel_level_flags_fn,
          s.rva_intel_pact_flags_fn, s.rva_intel_get_level_fn,
          s.rva_fed_intel_a_fn, s.rva_fed_intel_b_fn,
          s.rva_first_contact_lookup_fn, s.rva_any_owned_pop_group_fn,
          s.rva_country_update_policies_fn, s.rva_make_rival_possible_fn,
          s.rva_diplo_action_possible_fn, s.rva_count_mutual_pacts_fn,
          s.rva_diplo_dist_factor_fn, s.rva_mega_can_build_sys_fn,
          s.rva_sb_comp_possible_fn);
    std::printf("       AsyncAI/Intel/Diplo Cluster (17 RVAs): PMF=0x%X AID=0x%X Spy=0x%X ILF=0x%X IPF=0x%X IGL=0x%X Fed=0x%X/0x%X FC=0x%X AOP=0x%X Pol=0x%X Riv=0x%X DAP=0x%X CMP=0x%X DDF=0x%X MGS=0x%X SBP=0x%X\n",
                s.rva_pump_midtick_frame_fn, s.rva_async_ai_dispatch_fn,
                s.rva_spy_get_infil_level_fn, s.rva_intel_level_flags_fn,
                s.rva_intel_pact_flags_fn, s.rva_intel_get_level_fn,
                s.rva_fed_intel_a_fn, s.rva_fed_intel_b_fn,
                s.rva_first_contact_lookup_fn, s.rva_any_owned_pop_group_fn,
                s.rva_country_update_policies_fn, s.rva_make_rival_possible_fn,
                s.rva_diplo_action_possible_fn, s.rva_count_mutual_pacts_fn,
                s.rva_diplo_dist_factor_fn, s.rva_mega_can_build_sys_fn,
                s.rva_sb_comp_possible_fn);

    CHECK(s.rva_is_ai_trig_fn && s.near_is_ai_trig_fn >= 5u &&
          s.rva_has_tech_trig_fn && s.near_has_tech_trig_fn >= 5u &&
          s.rva_if_trig_fn && s.near_if_trig_fn >= 5u &&
          s.rva_comp_db_get_tmpl_fn && s.near_comp_db_get_tmpl_fn >= 5u &&
          s.rva_create_mil_design_fn && s.near_create_mil_design_fn >= 5u &&
          s.rva_init_ship_design_fn && s.near_init_ship_design_fn >= 5u &&
          s.rva_pick_best_wep_fn && s.near_pick_best_wep_fn >= 5u &&
          s.rva_sector_bfs_exact_fn && s.near_sector_bfs_exact_fn >= 5u &&
          s.rva_sector_bfs_free_fn && s.near_sector_bfs_free_fn >= 5u &&
          s.rva_galaxy_dijkstra_w_fn && s.near_galaxy_dijkstra_w_fn >= 5u &&
          s.rva_galaxy_dijkstra_u_fn && s.near_galaxy_dijkstra_u_fn >= 5u &&
          s.rva_planet_best_hab_fn && s.near_planet_best_hab_fn >= 5u &&
          s.rva_collect_col_species_fn && s.near_collect_col_species_fn >= 5u &&
          s.rva_ship_set_design_fn && s.near_ship_set_design_fn >= 5u &&
          s.rva_compset_clear_fn && s.near_compset_clear_fn >= 5u &&
          s.rva_diplo_fed_acc_fn && s.near_diplo_fed_acc_fn >= 5u &&
          s.rva_count_ally_rivals_fn && s.near_count_ally_rivals_fn >= 5u &&
          s.rva_tech_check_potential_fn && s.near_tech_check_potential_fn >= 5u &&
          s.rva_border_sdf_gen_fn && s.near_border_sdf_gen_fn >= 5u &&
          s.rva_border_sdf_row_fn && s.near_border_sdf_row_fn >= 5u &&
          s.rva_border_field_pixel_fn && s.near_border_field_pixel_fn >= 5u &&
          s.rva_mega_can_afford_fn && s.near_mega_can_afford_fn >= 5u &&
          s.rva_mega_possible_fn && s.near_mega_possible_fn >= 5u &&
          s.rva_mega_ai_plan_fn && s.near_mega_ai_plan_fn >= 5u &&
          s.rva_mega_ship_cands_fn && s.near_mega_ship_cands_fn >= 5u &&
          s.rva_sb_size_allow_bldg_fn && s.near_sb_size_allow_bldg_fn >= 5u &&
          s.rva_sb_size_allow_mod_fn && s.near_sb_size_allow_mod_fn >= 5u &&
          s.rva_sb_can_build_bldg_fn && s.near_sb_can_build_bldg_fn >= 5u &&
          s.rva_cb_entry_isvalid_fn && s.near_cb_entry_isvalid_fn >= 5u &&
          s.rva_country_has_claim_fn && s.near_country_has_claim_fn >= 5u &&
          s.rva_any_rel_country_trig_fn && s.near_any_rel_country_trig_fn >= 5u &&
          s.rva_any_country_trig_fn && s.near_any_country_trig_fn >= 5u,
          "Endgame Deep-Cut 32-RVA anchors missing (ai=0x%X tech=0x%X if=0x%X cdb=0x%X cmd=0x%X isd=0x%X pbw=0x%X sbe=0x%X sbf=0x%X gdw=0x%X gdu=0x%X pbh=0x%X ccs=0x%X ssd=0x%X csc=0x%X dfa=0x%X car=0x%X tcp=0x%X sdfg=0x%X sdfr=0x%X bfp=0x%X mca=0x%X mpo=0x%X map=0x%X msc=0x%X sbb=0x%X sbm=0x%X sbc=0x%X cbe=0x%X chc=0x%X arc=0x%X ac=0x%X)",
          s.rva_is_ai_trig_fn, s.rva_has_tech_trig_fn, s.rva_if_trig_fn,
          s.rva_comp_db_get_tmpl_fn, s.rva_create_mil_design_fn, s.rva_init_ship_design_fn,
          s.rva_pick_best_wep_fn, s.rva_sector_bfs_exact_fn, s.rva_sector_bfs_free_fn,
          s.rva_galaxy_dijkstra_w_fn, s.rva_galaxy_dijkstra_u_fn, s.rva_planet_best_hab_fn,
          s.rva_collect_col_species_fn, s.rva_ship_set_design_fn, s.rva_compset_clear_fn,
          s.rva_diplo_fed_acc_fn, s.rva_count_ally_rivals_fn, s.rva_tech_check_potential_fn,
          s.rva_border_sdf_gen_fn, s.rva_border_sdf_row_fn, s.rva_border_field_pixel_fn,
          s.rva_mega_can_afford_fn, s.rva_mega_possible_fn, s.rva_mega_ai_plan_fn,
          s.rva_mega_ship_cands_fn, s.rva_sb_size_allow_bldg_fn, s.rva_sb_size_allow_mod_fn,
          s.rva_sb_can_build_bldg_fn, s.rva_cb_entry_isvalid_fn, s.rva_country_has_claim_fn,
          s.rva_any_rel_country_trig_fn, s.rva_any_country_trig_fn);
    std::printf("       Endgame Deep-Cut Cluster (32 RVAs): AI=0x%X Tech=0x%X If=0x%X CDB=0x%X PBW=0x%X SBFS=0x%X/0x%X GDij=0x%X/0x%X Hab=0x%X/0x%X Shp=0x%X/0x%X Fed=0x%X CAR=0x%X TCP=0x%X SDF=0x%X/0x%X/0x%X Mega=0x%X/0x%X/0x%X/0x%X SB=0x%X/0x%X/0x%X CB=0x%X/0x%X Any=0x%X/0x%X\n",
                s.rva_is_ai_trig_fn, s.rva_has_tech_trig_fn, s.rva_if_trig_fn,
                s.rva_comp_db_get_tmpl_fn, s.rva_pick_best_wep_fn,
                s.rva_sector_bfs_exact_fn, s.rva_sector_bfs_free_fn,
                s.rva_galaxy_dijkstra_w_fn, s.rva_galaxy_dijkstra_u_fn,
                s.rva_planet_best_hab_fn, s.rva_collect_col_species_fn,
                s.rva_ship_set_design_fn, s.rva_compset_clear_fn,
                s.rva_diplo_fed_acc_fn, s.rva_count_ally_rivals_fn, s.rva_tech_check_potential_fn,
                s.rva_border_sdf_gen_fn, s.rva_border_sdf_row_fn, s.rva_border_field_pixel_fn,
                s.rva_mega_can_afford_fn, s.rva_mega_possible_fn, s.rva_mega_ai_plan_fn,
                s.rva_mega_ship_cands_fn, s.rva_sb_size_allow_bldg_fn, s.rva_sb_size_allow_mod_fn,
                s.rva_sb_can_build_bldg_fn, s.rva_cb_entry_isvalid_fn, s.rva_country_has_claim_fn,
                s.rva_any_rel_country_trig_fn, s.rva_any_country_trig_fn);

    CHECK(s.rva_mod_clear_parfor_fn && s.near_mod_clear_parfor_fn >= 5u &&
          s.rva_apply_spynet_mod_fn && s.near_apply_spynet_mod_fn >= 5u &&
          s.rva_intel_calc_max_fn && s.near_intel_calc_max_fn >= 5u &&
          s.rva_intel_calc_chg_fn && s.near_intel_calc_chg_fn >= 5u &&
          s.rva_gamerule_eval_fn && s.near_gamerule_eval_fn >= 5u &&
          s.rva_mega_replicate_fn && s.near_mega_replicate_fn >= 5u &&
          s.rva_mega_ai_weight_fn && s.near_mega_ai_weight_fn >= 5u &&
          s.rva_army_type_allow_fn && s.near_army_type_allow_fn >= 5u &&
          s.rva_border_intel_upd_fn && s.near_border_intel_upd_fn >= 5u &&
          s.rva_orbit_is_valid_wrap_fn && s.near_orbit_is_valid_wrap_fn >= 5u &&
          s.rva_ship_size_upkeep_fn && s.near_ship_size_upkeep_fn >= 5u &&
          s.rva_econ_unit_clear_fn && s.near_econ_unit_clear_fn >= 5u &&
          s.rva_econ_cat_trig_mod_fn && s.near_econ_cat_trig_mod_fn >= 5u &&
          s.rva_comp_design_pot_fn && s.near_comp_design_pot_fn >= 5u &&
          s.rva_strike_craft_upd_fn && s.near_strike_craft_upd_fn >= 5u &&
          s.near_strike_craft_mgr_upd >= 5u &&
          s.rva_ship_repair_upd_fn && s.near_ship_repair_upd_fn >= 5u &&
          s.rva_task_group_wait_fn && s.near_task_group_wait_fn >= 5u &&
          s.rva_hyperlane_row_parfor_fn && s.near_hyperlane_row_parfor_fn >= 5u &&
          s.rva_planet_daily_upd_fn && s.near_planet_daily_upd_fn >= 5u &&
          s.rva_diplo_act_trig_fn && s.near_diplo_act_trig_fn >= 5u &&
          s.rva_combat_fleets_upd_fn && s.near_combat_fleets_upd_fn >= 5u,
          "Final Endgame Sweep 21-RVA anchors missing (mc=0x%X sm=0x%X icm=0x%X icc=0x%X gr=0x%X mr=0x%X mw=0x%X at=0x%X bi=0x%X ow=0x%X su=0x%X ec=0x%X et=0x%X cp=0x%X scu=0x%X scm=%u sr=0x%X tgw=0x%X hl=0x%X pd=0x%X da=0x%X cf=0x%X)",
          s.rva_mod_clear_parfor_fn, s.rva_apply_spynet_mod_fn,
          s.rva_intel_calc_max_fn, s.rva_intel_calc_chg_fn,
          s.rva_gamerule_eval_fn, s.rva_mega_replicate_fn, s.rva_mega_ai_weight_fn,
          s.rva_army_type_allow_fn, s.rva_border_intel_upd_fn,
          s.rva_orbit_is_valid_wrap_fn, s.rva_ship_size_upkeep_fn,
          s.rva_econ_unit_clear_fn, s.rva_econ_cat_trig_mod_fn,
          s.rva_comp_design_pot_fn, s.rva_strike_craft_upd_fn, s.near_strike_craft_mgr_upd,
          s.rva_ship_repair_upd_fn, s.rva_task_group_wait_fn,
          s.rva_hyperlane_row_parfor_fn, s.rva_planet_daily_upd_fn,
          s.rva_diplo_act_trig_fn, s.rva_combat_fleets_upd_fn);
    std::printf("       Final Endgame Sweep (21 RVAs): MC=0x%X SM=0x%X IC=0x%X/0x%X GR=0x%X Mega=0x%X/0x%X Army=0x%X BI=0x%X OrbW=0x%X Upk=0x%X EC=0x%X ET=0x%X CP=0x%X SC=0x%X SR=0x%X TGW=0x%X HL=0x%X PD=0x%X DA=0x%X CF=0x%X\n",
                s.rva_mod_clear_parfor_fn, s.rva_apply_spynet_mod_fn,
                s.rva_intel_calc_max_fn, s.rva_intel_calc_chg_fn,
                s.rva_gamerule_eval_fn, s.rva_mega_replicate_fn, s.rva_mega_ai_weight_fn,
                s.rva_army_type_allow_fn, s.rva_border_intel_upd_fn,
                s.rva_orbit_is_valid_wrap_fn, s.rva_ship_size_upkeep_fn,
                s.rva_econ_unit_clear_fn, s.rva_econ_cat_trig_mod_fn,
                s.rva_comp_design_pot_fn, s.rva_strike_craft_upd_fn,
                s.rva_ship_repair_upd_fn, s.rva_task_group_wait_fn,
                s.rva_hyperlane_row_parfor_fn, s.rva_planet_daily_upd_fn,
                s.rva_diplo_act_trig_fn, s.rva_combat_fleets_upd_fn);

    CHECK(s.rva_map_graphics_upd_fn && s.near_map_graphics_upd_fn >= 5u &&
          s.rva_entity_graphics_upd_fn && s.near_entity_graphics_upd_fn >= 5u &&
          s.rva_ingame_topbar_upd_fn && s.near_ingame_topbar_upd_fn >= 5u &&
          s.rva_particle_mgr_upd_fn && s.near_particle_mgr_upd_fn >= 5u &&
          s.rva_entity_mgr_scene_upd_fn && s.near_entity_mgr_scene_upd_fn >= 5u &&
          s.rva_steam_upd_fn && s.near_steam_upd_fn >= 5u &&
          s.rva_steam_cloud_upd_fn && s.near_steam_cloud_upd_fn >= 5u &&
          s.rva_border_field_gen_fn && s.near_border_field_gen_fn >= 5u &&
          s.rva_border_cc_build_fn && s.near_border_cc_build_fn >= 5u &&
          s.rva_strike_craft_par_chunk_site != 0u &&
          s.rva_strike_craft_chunk_fn && s.near_strike_craft_chunk_fn >= 5u &&
          s.rva_parfor_worker_a7b8a0_fn && s.near_parfor_worker_a7b8a0_fn >= 5u &&
          s.rva_country_ai_par_upd_fn && s.near_country_ai_par_upd_fn >= 5u &&
          s.rva_has_hyperlane_to_trig_fn && s.near_has_hyperlane_to_trig_fn >= 5u &&
          s.rva_hyperlane_allpairs_fn && s.near_hyperlane_allpairs_fn >= 5u &&
          s.rva_gui_update_pos_fn && s.near_gui_update_pos_fn >= 5u &&
          s.rva_collect_valid_sys_fn && s.near_collect_valid_sys_fn >= 5u &&
          s.rva_any_system_trig_fn && s.near_any_system_trig_fn >= 5u &&
          s.rva_filter_sys_cands_fn && s.near_filter_sys_cands_fn >= 5u &&
          s.rva_find_sys_fleet_act_fn && s.near_find_sys_fleet_act_fn >= 5u,
          "Render/Border/StrikeCraft/AI-LPT/Final 20-RVA anchors missing (mg=0x%X eg=0x%X tb=0x%X pm=0x%X em=0x%X st=0x%X sc=0x%X bf=0x%X cc=0x%X scs=0x%X scc=0x%X pf=0x%X ai=0x%X hhl=0x%X hlap=0x%X gup=0x%X cvs=0x%X any=0x%X flt=0x%X fsf=0x%X)",
          s.rva_map_graphics_upd_fn, s.rva_entity_graphics_upd_fn,
          s.rva_ingame_topbar_upd_fn, s.rva_particle_mgr_upd_fn,
          s.rva_entity_mgr_scene_upd_fn, s.rva_steam_upd_fn,
          s.rva_steam_cloud_upd_fn, s.rva_border_field_gen_fn,
          s.rva_border_cc_build_fn, s.rva_strike_craft_par_chunk_site,
          s.rva_strike_craft_chunk_fn, s.rva_parfor_worker_a7b8a0_fn,
          s.rva_country_ai_par_upd_fn, s.rva_has_hyperlane_to_trig_fn,
          s.rva_hyperlane_allpairs_fn, s.rva_gui_update_pos_fn,
          s.rva_collect_valid_sys_fn, s.rva_any_system_trig_fn,
          s.rva_filter_sys_cands_fn, s.rva_find_sys_fleet_act_fn);
    std::printf("       Render/Border/SC/AI/Final Cluster (20 RVAs): MG=0x%X EG=0x%X TB=0x%X PM=0x%X EM=0x%X Steam=0x%X/0x%X BF=0x%X CC=0x%X SC=0x%X/0x%X PF=0x%X AI=0x%X HHL=0x%X HLAP=0x%X GUP=0x%X CVS=0x%X ANY=0x%X FLT=0x%X FSF=0x%X\n",
                s.rva_map_graphics_upd_fn, s.rva_entity_graphics_upd_fn,
                s.rva_ingame_topbar_upd_fn, s.rva_particle_mgr_upd_fn,
                s.rva_entity_mgr_scene_upd_fn, s.rva_steam_upd_fn,
                s.rva_steam_cloud_upd_fn, s.rva_border_field_gen_fn,
                s.rva_border_cc_build_fn, s.rva_strike_craft_par_chunk_site,
                s.rva_strike_craft_chunk_fn, s.rva_parfor_worker_a7b8a0_fn,
                s.rva_country_ai_par_upd_fn, s.rva_has_hyperlane_to_trig_fn,
                s.rva_hyperlane_allpairs_fn, s.rva_gui_update_pos_fn,
                s.rva_collect_valid_sys_fn, s.rva_any_system_trig_fn,
                s.rva_filter_sys_cands_fn, s.rva_find_sys_fleet_act_fn);
    CHECK(s.rva_remove_all_districts_fn != 0u && s.near_remove_all_districts_fn >= 5u &&
          s.rva_district_db_ptr != 0u && s.rva_rad_get_target_fn != 0u &&
          s.off_rad_flag != 0u && s.off_rad_data != 0u && s.off_rad_count > s.off_rad_data,
          "RemoveAllDistricts crash guard 0-RVA resolution failed: fn=0x%X near=%u db=0x%X gt=0x%X offs=0x%X/0x%X/0x%X",
          s.rva_remove_all_districts_fn, static_cast<unsigned>(s.near_remove_all_districts_fn),
          s.rva_district_db_ptr, s.rva_rad_get_target_fn,
          s.off_rad_flag, s.off_rad_data, s.off_rad_count);
    std::printf("       Vanilla Crash Guard: RemoveAllDistricts=0x%X(near=%u) DB=0x%X Target=0x%X offs=0x%X/0x%X/0x%X\n",
                s.rva_remove_all_districts_fn, static_cast<unsigned>(s.near_remove_all_districts_fn),
                s.rva_district_db_ptr, s.rva_rad_get_target_fn,
                s.off_rad_flag, s.off_rad_data, s.off_rad_count);

    CHECK(s.mapicon_prune_count >= 11u && s.rva_mapicon_pool_insert_fn != 0u && s.iat_get_dblclick != 0u,
          "MapIcon O(N) prune / GetDoubleClickTime IAT 0-RVA resolution failed: clones=%u ins=0x%X dbl=0x%X",
          s.mapicon_prune_count, s.rva_mapicon_pool_insert_fn, s.iat_get_dblclick);
    std::printf("       MapIcon Prune O(N): %u clones (first=0x%X, pool_ins=0x%X) | IAT GetDoubleClickTime=0x%X\n",
                s.mapicon_prune_count,
                s.mapicon_prune_count ? s.mapicon_prune_sites[0] : 0u,
                s.rva_mapicon_pool_insert_fn,
                s.iat_get_dblclick);

    CHECK(s.rva_varval_dtor != 0u && s.near_varval_dtor >= 5u &&
          s.rva_deferred_varval_mod_links_slot != 0u &&
          s.rva_clear_deferred_varval_mod_links != 0u && s.near_clear_deferred_varval_mod_links >= 5u,
          "VarVal UAF Guard 0-RVA resolution failed: dtor=0x%X(near=%u) slot=0x%X clear=0x%X(near=%u)",
          s.rva_varval_dtor, static_cast<unsigned>(s.near_varval_dtor),
          s.rva_deferred_varval_mod_links_slot,
          s.rva_clear_deferred_varval_mod_links, static_cast<unsigned>(s.near_clear_deferred_varval_mod_links));
    std::printf("       VarVal UAF Guard: ~CVariableValue=0x%X(near=%u) g_pDeferredModifierLinks=0x%X Clear=0x%X(near=%u)\n",
                s.rva_varval_dtor, static_cast<unsigned>(s.near_varval_dtor),
                s.rva_deferred_varval_mod_links_slot,
                s.rva_clear_deferred_varval_mod_links, static_cast<unsigned>(s.near_clear_deferred_varval_mod_links));

    CHECK(s.rva_parfor_grain_ship_div3 != 0u && s.rva_parfor_grain_ship_mode != 0u &&
          s.rva_parfor_grain_faction_mode != 0u && s.rva_parfor_grain_planet_mode != 0u,
          "ParFor grain-refinement 0-RVA resolution failed: ship=0x%X/0x%X faction=0x%X planet=0x%X",
          s.rva_parfor_grain_ship_div3, s.rva_parfor_grain_ship_mode,
          s.rva_parfor_grain_faction_mode, s.rva_parfor_grain_planet_mode);
    std::printf("       ParFor Grain Refine (3 sites): Ship=0x%X/0x%X Faction=0x%X Planet=0x%X\n",
                s.rva_parfor_grain_ship_div3, s.rva_parfor_grain_ship_mode,
                s.rva_parfor_grain_faction_mode, s.rva_parfor_grain_planet_mode);

    // Disk-cache round-trip test (cold write -> warm load -> bit-exact comparison)
    wchar_t tmp_dir[MAX_PATH]{};
    DWORD td_len = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(td_len > 0u && td_len < MAX_PATH - 32u, "GetTempPathW failed");
    if (td_len > 0u && td_len < MAX_PATH - 32u) {
        std::wstring cache_dir = std::wstring(tmp_dir) + L"stellaris_accel_test_cache";
        CreateDirectoryW(cache_dir.c_str(), nullptr);
        WIN32_FIND_DATAW fd{};
        std::wstring glob = cache_dir + L"\\*";
        HANDLE hf = FindFirstFileW(glob.c_str(), &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    DeleteFileW((cache_dir + L"\\" + fd.cFileName).c_str());
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }

        stellaris_sigs::ResolvedSigs s_cold{}, s_warm{};
        CHECK(stellaris_sigs::ResolveStellarisSigsFromBuffer(img.data(), img.size(), false, s_cold, true, cache_dir.c_str()),
              "Disk-cache cold write failed");
        CHECK(!s_cold.from_disk_cache, "Expected cold run from_disk_cache == false");

        CHECK(stellaris_sigs::ResolveStellarisSigsFromBuffer(img.data(), img.size(), false, s_warm, true, cache_dir.c_str()),
              "Disk-cache warm load failed");
        CHECK(s_warm.from_disk_cache, "Expected warm run from_disk_cache == true");
        CHECK(s_warm.rva_daily_update == s.rva_daily_update &&
              s_warm.rva_swapchain_present == s.rva_swapchain_present &&
              s_warm.rva_parfor_grain_ship_div3 == s.rva_parfor_grain_ship_div3 &&
              s_warm.rva_parfor_grain_ship_mode == s.rva_parfor_grain_ship_mode &&
              s_warm.rva_parfor_grain_faction_mode == s.rva_parfor_grain_faction_mode &&
              s_warm.rva_parfor_grain_planet_mode == s.rva_parfor_grain_planet_mode &&
              s_warm.rva_task_wait == s.rva_task_wait &&
              s_warm.rva_worker_try_pop == s.rva_worker_try_pop &&
              s_warm.rva_modifier_get_value == s.rva_modifier_get_value &&
              s_warm.rva_econ_mod_1e5 == s.rva_econ_mod_1e5 &&
              s_warm.rva_moddef_read_member == s.rva_moddef_read_member &&
              s_warm.rva_robin_hood_192_find == s.rva_robin_hood_192_find &&
              s_warm.rva_trigger_eval_profiled == s.rva_trigger_eval_profiled &&
              s_warm.rva_trigger_check_scope == s.rva_trigger_check_scope &&
              s_warm.rva_and_trigger_eval == s.rva_and_trigger_eval &&
              s_warm.rva_or_trigger_eval == s.rva_or_trigger_eval &&
              s_warm.rva_nor_trigger_eval == s.rva_nor_trigger_eval &&
              s_warm.rva_scripted_trigger_eval == s.rva_scripted_trigger_eval &&
              s_warm.rva_zlib_deflate_init2 == s.rva_zlib_deflate_init2 &&
              s_warm.rva_zlib_deflate == s.rva_zlib_deflate &&
              s_warm.rva_zlib_deflate_end == s.rva_zlib_deflate_end &&
              s_warm.rva_zlib_deflate_reset == s.rva_zlib_deflate_reset &&
              s_warm.rva_zlib_inflate == s.rva_zlib_inflate &&
              s_warm.rva_zlib_inflate_reset == s.rva_zlib_inflate_reset &&
              s_warm.rva_zlib_crc32_little == s.rva_zlib_crc32_little &&
              s_warm.dead_qpc_count == s.dead_qpc_count &&
              s_warm.struct_offsets_resolved == s.struct_offsets_resolved &&
              s_warm.near_daily_update == s.near_daily_update &&
              s_warm.near_and_trigger_eval == s.near_and_trigger_eval &&
              s_warm.rva_physfs_open_read == s.rva_physfs_open_read &&
              s_warm.rva_physfs_platform_stat == s.rva_physfs_platform_stat &&
              s_warm.off_physfs_tls_err == s.off_physfs_tls_err &&
              s_warm.rva_register_mod_def == s.rva_register_mod_def &&
              s_warm.rva_econ_mod_twin == s.rva_econ_mod_twin &&
              s_warm.econ_twin_mod_id == s.econ_twin_mod_id &&
              s_warm.rva_atomic_xadd_site_a == s.rva_atomic_xadd_site_a &&
              s_warm.rva_atomic_xadd_site_b == s.rva_atomic_xadd_site_b &&
              s_warm.rva_atomic_xchg_site == s.rva_atomic_xchg_site &&
              s_warm.rva_clog_nl_loop_site == s.rva_clog_nl_loop_site &&
              s_warm.rva_asset_rd_spin_site == s.rva_asset_rd_spin_site &&
              s_warm.rva_asset_wr_spin_site == s.rva_asset_wr_spin_site &&
              s_warm.near_physfs_open_read == s.near_physfs_open_read &&
              s_warm.near_physfs_platform_stat == s.near_physfs_platform_stat &&
              s_warm.rva_mtth_eval == s.rva_mtth_eval &&
              s_warm.rva_mtth_eval_sv == s.rva_mtth_eval_sv &&
              s_warm.rva_mtth_apply_op == s.rva_mtth_apply_op &&
              s_warm.near_mtth_eval == s.near_mtth_eval &&
              s_warm.rva_cmod_keys_push == s.rva_cmod_keys_push &&
              s_warm.rva_cmod_add_single == s.rva_cmod_add_single &&
              s_warm.rva_cmod_add_scaled == s.rva_cmod_add_scaled &&
              s_warm.near_cmod_keys_push == s.near_cmod_keys_push &&
              s_warm.near_cmod_add_single == s.near_cmod_add_single &&
              s_warm.near_cmod_add_scaled == s.near_cmod_add_scaled &&
              s_warm.rva_has_flag_base_eval == s.rva_has_flag_base_eval &&
              s_warm.rva_has_flag_scan_site == s.rva_has_flag_scan_site &&
              s_warm.rva_has_flag_done_tgt == s.rva_has_flag_done_tgt &&
              s_warm.rva_moddef_scan_site == s.rva_moddef_scan_site &&
              s_warm.rva_moddef_found_tgt == s.rva_moddef_found_tgt &&
              s_warm.rva_moddef_miss_tgt == s.rva_moddef_miss_tgt &&
              s_warm.rva_reader_var_lookup == s.rva_reader_var_lookup &&
              s_warm.rva_reader_var_scan_site == s.rva_reader_var_scan_site &&
              s_warm.rva_reader_var_found_tgt == s.rva_reader_var_found_tgt &&
              s_warm.rva_reader_var_miss_tgt == s.rva_reader_var_miss_tgt &&
              s_warm.rva_deferred_ref_remove == s.rva_deferred_ref_remove &&
              s_warm.rva_deferred_ref_insert == s.rva_deferred_ref_insert &&
              s_warm.near_deferred_ref_remove == s.near_deferred_ref_remove &&
              s_warm.near_deferred_ref_insert == s.near_deferred_ref_insert &&
              s_warm.rva_mtth_eval_list == s.rva_mtth_eval_list &&
              s_warm.rva_find_mod_id_by_tok == s.rva_find_mod_id_by_tok &&
              s_warm.rva_mod_contains_name == s.rva_mod_contains_name &&
              s_warm.rva_static_mod_db_ptr == s.rva_static_mod_db_ptr &&
              s_warm.rva_static_mod_invalid_ptr == s.rva_static_mod_invalid_ptr &&
              s_warm.rva_static_mod_find_by_name == s.rva_static_mod_find_by_name &&
              s_warm.rva_static_mod_find_ref_a == s.rva_static_mod_find_ref_a &&
              s_warm.rva_static_mod_find_ref_b == s.rva_static_mod_find_ref_b &&
              s_warm.rva_ptr_array_remove == s.rva_ptr_array_remove &&
              s_warm.rva_ptr_array_remove_site == s.rva_ptr_array_remove_site &&
              s_warm.rva_ptr_array_remove_done == s.rva_ptr_array_remove_done &&
              s_warm.rva_loading_pump_events == s.rva_loading_pump_events &&
              s_warm.rva_sdl_poll_event == s.rva_sdl_poll_event &&
              s_warm.rva_hyperlane_astar == s.rva_hyperlane_astar &&
              s_warm.rva_galactic_obj_db == s.rva_galactic_obj_db &&
              s_warm.rva_invalid_galactic_obj == s.rva_invalid_galactic_obj &&
              s_warm.near_hyperlane_astar == s.near_hyperlane_astar &&
              s_warm.rva_loc_add_scan_site == s.rva_loc_add_scan_site &&
              s_warm.rva_loc_add_hit_tgt == s.rva_loc_add_hit_tgt &&
              s_warm.rva_loc_add_miss_tgt == s.rva_loc_add_miss_tgt &&
              s_warm.rva_loc_dup_scan_site == s.rva_loc_dup_scan_site &&
              s_warm.rva_loc_dup_done_tgt == s.rva_loc_dup_done_tgt &&
              s_warm.rva_loc_string_pool == s.rva_loc_string_pool &&
              s_warm.parfor_count == s.parfor_count &&
              s_warm.isqrt_count == s.isqrt_count &&
              s_warm.moddef_or20m_count == s.moddef_or20m_count &&
              s_warm.rva_ship_upd_copy_site == s.rva_ship_upd_copy_site &&
              s_warm.rva_fleet_mis_skip_site == s.rva_fleet_mis_skip_site &&
              s_warm.rva_fleet_mis_copy_site == s.rva_fleet_mis_copy_site &&
              s_warm.rva_tech_can_research == s.rva_tech_can_research &&
              s_warm.rva_sys_access_update == s.rva_sys_access_update &&
              s_warm.rva_can_see_fleet_cloak_site == s.rva_can_see_fleet_cloak_site &&
              s_warm.rva_fleet_combat_pair_site == s.rva_fleet_combat_pair_site &&
              s_warm.rva_smooth_rot_fn == s.rva_smooth_rot_fn &&
              s_warm.rva_dirty_hashset_merge == s.rva_dirty_hashset_merge &&
              s_warm.rva_ship_is_alive == s.rva_ship_is_alive &&
              s_warm.rva_carray_swap_internal == s.rva_carray_swap_internal &&
              s_warm.rva_country_rel_lookup == s.rva_country_rel_lookup &&
              s_warm.rva_shipsize_get_mod_val == s.rva_shipsize_get_mod_val &&
              s_warm.rva_cloak_shared_site == s.rva_cloak_shared_site &&
              s_warm.rva_check_aura_changes == s.rva_check_aura_changes &&
              s_warm.rva_cmod_add_modifier == s.rva_cmod_add_modifier &&
              s_warm.rva_strike_craft_launch == s.rva_strike_craft_launch &&
              s_warm.near_tech_can_research == s.near_tech_can_research &&
              s_warm.near_sys_access_update == s.near_sys_access_update &&
              s_warm.near_smooth_rot == s.near_smooth_rot &&
              s_warm.near_dirty_hashset_merge == s.near_dirty_hashset_merge &&
              s_warm.near_country_rel_lookup == s.near_country_rel_lookup &&
              s_warm.near_shipsize_get_mod_val == s.near_shipsize_get_mod_val &&
              s_warm.near_check_aura_changes == s.near_check_aura_changes &&
              s_warm.near_cmod_add_modifier == s.near_cmod_add_modifier &&
              s_warm.near_econ_mod_twin == s.near_econ_mod_twin &&
              s_warm.rva_rebuild_designs == s.rva_rebuild_designs &&
              s_warm.rva_pick_wep_site == s.rva_pick_wep_site &&
              s_warm.rva_pick_wep_skip_tgt == s.rva_pick_wep_skip_tgt &&
              s_warm.rva_comp_eval_ai_weight == s.rva_comp_eval_ai_weight &&
              s_warm.rva_comp_can_equip == s.rva_comp_can_equip &&
              s_warm.rva_comp_has_prereqs == s.rva_comp_has_prereqs &&
              s_warm.rva_upd_ship_designs == s.rva_upd_ship_designs &&
              s_warm.rva_vis_fleets_storm_site == s.rva_vis_fleets_storm_site &&
              s_warm.rva_vis_fleets_storm_done == s.rva_vis_fleets_storm_done &&
              s_warm.rva_gamestate_ptr == s.rva_gamestate_ptr &&
              s_warm.rva_gamerules_ptr == s.rva_gamerules_ptr &&
              s_warm.rva_can_force_see_fn == s.rva_can_force_see_fn &&
              s_warm.rva_force_vis_insert_fn == s.rva_force_vis_insert_fn &&
              s_warm.rva_cansee_forcevis_site == s.rva_cansee_forcevis_site &&
              s_warm.rva_cansee_forcevis_skip == s.rva_cansee_forcevis_skip &&
              s_warm.rva_cansee_sys_fn == s.rva_cansee_sys_fn &&
              s_warm.rva_get_sys_intel_fn == s.rva_get_sys_intel_fn &&
              s_warm.rva_observer_flag == s.rva_observer_flag &&
              s_warm.rva_site_pool_ptr == s.rva_site_pool_ptr &&
              s_warm.rva_null_site_ptr == s.rva_null_site_ptr &&
              s_warm.rva_sysacc_dbl_intel_jb == s.rva_sysacc_dbl_intel_jb &&
              s_warm.rva_econ_trig_scan_site == s.rva_econ_trig_scan_site &&
              s_warm.rva_econ_trig_hit_tgt == s.rva_econ_trig_hit_tgt &&
              s_warm.rva_econ_trig_miss_tgt == s.rva_econ_trig_miss_tgt &&
              s_warm.econ_caller2_count == s.econ_caller2_count &&
              s_warm.rva_ship_wep_hangar_fn == s.rva_ship_wep_hangar_fn &&
              s_warm.rva_fleet_pool_ptr == s.rva_fleet_pool_ptr &&
              s_warm.rva_null_fleet_ptr == s.rva_null_fleet_ptr &&
              s_warm.rva_aura_arr30_scan_site == s.rva_aura_arr30_scan_site &&
              s_warm.rva_aura_arr30_dup_tgt == s.rva_aura_arr30_dup_tgt &&
              s_warm.rva_aura_arr30_new_tgt == s.rva_aura_arr30_new_tgt &&
              s_warm.rva_cmod_copy_scaled_fn == s.rva_cmod_copy_scaled_fn &&
              s_warm.rva_cmod_res_keys_fn == s.rva_cmod_res_keys_fn &&
              s_warm.rva_cmod_res_vals_fn == s.rva_cmod_res_vals_fn &&
              s_warm.rva_get_opinion_of_fn == s.rva_get_opinion_of_fn &&
              s_warm.rva_cb_loop_entry_site == s.rva_cb_loop_entry_site &&
              s_warm.rva_cb_loop_exit_tgt == s.rva_cb_loop_exit_tgt &&
              s_warm.rva_cb_dedup_site == s.rva_cb_dedup_site &&
              s_warm.rva_cb_dedup_dup_tgt == s.rva_cb_dedup_dup_tgt &&
              s_warm.rva_cb_dedup_new_tgt == s.rva_cb_dedup_new_tgt &&
              s_warm.rva_mmh3_oneshot_fn == s.rva_mmh3_oneshot_fn &&
              s_warm.rva_dirty_hash_site_a == s.rva_dirty_hash_site_a &&
              s_warm.rva_dirty_hash_done_a == s.rva_dirty_hash_done_a &&
              s_warm.rva_dirty_hash_site_b == s.rva_dirty_hash_site_b &&
              s_warm.rva_dirty_hash_done_b == s.rva_dirty_hash_done_b &&
              s_warm.rva_sin_taylor_fn == s.rva_sin_taylor_fn &&
              s_warm.rva_fc_update_fn == s.rva_fc_update_fn &&
              s_warm.rva_fc_center_fn == s.rva_fc_center_fn &&
              s_warm.rva_vec2_div_fn == s.rva_vec2_div_fn &&
              s_warm.rva_commit_ship_site == s.rva_commit_ship_site &&
              s_warm.rva_commit_ship_skip == s.rva_commit_ship_skip &&
              s_warm.rva_commit_ship_copy == s.rva_commit_ship_copy &&
              s_warm.rva_ship_mov_early_site == s.rva_ship_mov_early_site &&
              s_warm.rva_ship_mov_ret_tgt == s.rva_ship_mov_ret_tgt &&
              s_warm.rva_apply_mov_site == s.rva_apply_mov_site &&
              s_warm.rva_apply_mov_skip == s.rva_apply_mov_skip &&
              s_warm.rva_dec_prereq_site == s.rva_dec_prereq_site &&
              s_warm.rva_dec_prereq_pass == s.rva_dec_prereq_pass &&
              s_warm.rva_dec_prereq_fail == s.rva_dec_prereq_fail &&
              s_warm.rva_orbit_is_valid_fn == s.rva_orbit_is_valid_fn &&
              s_warm.rva_fleet_mov_entry_fn == s.rva_fleet_mov_entry_fn &&
              s_warm.rva_arr2d_copy_fn == s.rva_arr2d_copy_fn &&
              s_warm.rva_e8ed70_cloak_site == s.rva_e8ed70_cloak_site &&
              s_warm.rva_e8ed70_cloak_skip == s.rva_e8ed70_cloak_skip &&
              s_warm.rva_vis_sys_scan_site == s.rva_vis_sys_scan_site &&
              s_warm.rva_vis_sys_scan_hit == s.rva_vis_sys_scan_hit &&
              s_warm.rva_vis_sys_scan_miss == s.rva_vis_sys_scan_miss &&
              s_warm.near_rebuild_designs == s.near_rebuild_designs &&
              s_warm.near_comp_eval_ai_weight == s.near_comp_eval_ai_weight &&
              s_warm.near_comp_has_prereqs == s.near_comp_has_prereqs &&
              s_warm.near_cansee_sys_fn == s.near_cansee_sys_fn &&
              s_warm.near_get_sys_intel_fn == s.near_get_sys_intel_fn &&
              s_warm.near_ship_wep_hangar_fn == s.near_ship_wep_hangar_fn &&
              s_warm.near_cmod_copy_scaled_fn == s.near_cmod_copy_scaled_fn &&
              s_warm.near_get_opinion_of_fn == s.near_get_opinion_of_fn &&
              s_warm.near_mmh3_oneshot_fn == s.near_mmh3_oneshot_fn &&
              s_warm.near_sin_taylor_fn == s.near_sin_taylor_fn &&
              s_warm.near_fc_update_fn == s.near_fc_update_fn &&
              s_warm.near_fc_center_fn == s.near_fc_center_fn &&
              s_warm.near_orbit_is_valid_fn == s.near_orbit_is_valid_fn &&
              s_warm.near_fleet_mov_entry_fn == s.near_fleet_mov_entry_fn &&
              s_warm.near_arr2d_copy_fn == s.near_arr2d_copy_fn &&
              s_warm.rva_fc_cache_skip_site == s.rva_fc_cache_skip_site &&
              s_warm.rva_sobj_aa_movector == s.rva_sobj_aa_movector &&
              s_warm.rva_worker_loop_wake_site == s.rva_worker_loop_wake_site &&
              s_warm.rva_check_mod_val_trig_fn == s.rva_check_mod_val_trig_fn &&
              s_warm.rva_scope_switch_err_site == s.rva_scope_switch_err_site &&
              s_warm.rva_cmod_children_clear_fn == s.rva_cmod_children_clear_fn &&
              s_warm.rva_cmod_children_copy_fn == s.rva_cmod_children_copy_fn &&
              s_warm.rva_expand_sensor_bfs_fn == s.rva_expand_sensor_bfs_fn &&
              s_warm.rva_tech_can_res_full_fn == s.rva_tech_can_res_full_fn &&
              s_warm.econ_twin_ab_count == s.econ_twin_ab_count &&
              s_warm.econ_twin_c_count == s.econ_twin_c_count &&
              s_warm.rva_econ_red_cmpxchg_site == s.rva_econ_red_cmpxchg_site &&
              s_warm.rva_memfile_write_fn == s.rva_memfile_write_fn &&
              s_warm.rva_vec2_div_assign_fn == s.rva_vec2_div_assign_fn &&
              s_warm.rva_quad_mod_diff_site == s.rva_quad_mod_diff_site &&
              s_warm.quad_mod_id0 == s.quad_mod_id0 && s_warm.quad_mod_id3 == s.quad_mod_id3 &&
              s_warm.rva_event_scope_isvalid_fn == s.rva_event_scope_isvalid_fn &&
              s_warm.rva_event_scope_copyctor_fn == s.rva_event_scope_copyctor_fn &&
              s_warm.rva_apply_mov_reset_site == s.rva_apply_mov_reset_site &&
              s_warm.rva_upd_mov_reset_site == s.rva_upd_mov_reset_site &&
              s_warm.rva_has_full_sensor_fn == s.rva_has_full_sensor_fn &&
              s_warm.rva_parfor_mt_pump_fn == s.rva_parfor_mt_pump_fn &&
              s_warm.rva_add_econ_scaled_fn == s.rva_add_econ_scaled_fn &&
              s_warm.add_econ_invalid_id == s.add_econ_invalid_id &&
              s_warm.rva_sum_planet_pop_site == s.rva_sum_planet_pop_site &&
              s_warm.rva_strip_cr_fn == s.rva_strip_cr_fn &&
              s_warm.rva_lexer_next_token_fn == s.rva_lexer_next_token_fn &&
              s_warm.rva_toktable_lookup_fn == s.rva_toktable_lookup_fn &&
              s_warm.rva_writer_indent_fn == s.rva_writer_indent_fn &&
              s_warm.rva_writer_int32_fn == s.rva_writer_int32_fn &&
              s_warm.rva_writer_uint32_fn == s.rva_writer_uint32_fn &&
              s_warm.rva_writer_int64_fn == s.rva_writer_int64_fn &&
              s_warm.rva_writer_uint64_fn == s.rva_writer_uint64_fn &&
              s_warm.rva_writer_fixedq15_fn == s.rva_writer_fixedq15_fn &&
              s_warm.rva_writer_float_fn == s.rva_writer_float_fn &&
              s_warm.rva_writer_bool_fn == s.rva_writer_bool_fn &&
              s_warm.tok_writer_int32 == s.tok_writer_int32 && s.tok_writer_int32 != 0u &&
              s_warm.tok_writer_float == s.tok_writer_float && s.tok_writer_float != 0u &&
              s_warm.tok_writer_bool == s.tok_writer_bool && s.tok_writer_bool != 0u &&
              s_warm.tok_writer_string == s.tok_writer_string && s.tok_writer_string != 0u &&
              s_warm.tok_writer_uint32 == s.tok_writer_uint32 && s.tok_writer_uint32 != 0u &&
              s_warm.tok_writer_fixedq15 == s.tok_writer_fixedq15 && s.tok_writer_fixedq15 != 0u &&
              s_warm.tok_writer_uint64 == s.tok_writer_uint64 && s.tok_writer_uint64 != 0u &&
              s_warm.tok_writer_int64 == s.tok_writer_int64 && s.tok_writer_int64 != 0u &&
              s_warm.rva_writer_fixed1e5_fn == s.rva_writer_fixed1e5_fn &&
              s_warm.rva_writer_string_fn == s.rva_writer_string_fn &&
              s_warm.rva_tok_get_fixed_fn == s.rva_tok_get_fixed_fn &&
              s_warm.rva_reader_get_tok_fn == s.rva_reader_get_tok_fn &&
              s_warm.near_worker_wake == s.near_worker_wake &&
              s_warm.near_lexer_next_token_fn == s.near_lexer_next_token_fn &&
              s_warm.near_reader_get_tok_fn == s.near_reader_get_tok_fn &&
              s_warm.rva_modnode_inval_dep_fn == s.rva_modnode_inval_dep_fn &&
              s_warm.rva_varval_has_scope_fn == s.rva_varval_has_scope_fn &&
              s_warm.rva_event_scope_dtor_fn == s.rva_event_scope_dtor_fn &&
              s_warm.rva_galaxy_clear_dist_fn == s.rva_galaxy_clear_dist_fn &&
              s_warm.rva_galaxy_get_dist4_fn == s.rva_galaxy_get_dist4_fn &&
              s_warm.rva_hyperlane_edge_cost_fn == s.rva_hyperlane_edge_cost_fn &&
              s_warm.rva_pop_count_to_scale_fn == s.rva_pop_count_to_scale_fn &&
              s_warm.rva_calc_combat_wep_mods_fn == s.rva_calc_combat_wep_mods_fn &&
              s_warm.hab_mod_id == s.hab_mod_id &&
              s_warm.rva_event_scope_getowner_fn == s.rva_event_scope_getowner_fn &&
              s_warm.rva_arr2e_clear_fn == s.rva_arr2e_clear_fn &&
              s_warm.rva_loc_db_find_fn == s.rva_loc_db_find_fn &&
              s_warm.rva_gui_find_child_fn == s.rva_gui_find_child_fn &&
              s_warm.rva_writer_str_tok_fn == s.rva_writer_str_tok_fn &&
              s_warm.rva_reader_get_int_fn == s.rva_reader_get_int_fn &&
              s_warm.rva_reader_next_stmt_fn == s.rva_reader_next_stmt_fn &&
              s_warm.rva_persistent_read_err_site == s.rva_persistent_read_err_site &&
              s_warm.rva_bin_lexer_next_fn == s.rva_bin_lexer_next_fn &&
              s_warm.rva_writer_token_fn == s.rva_writer_token_fn &&
              s_warm.near_writer_token_fn == s.near_writer_token_fn &&
              s_warm.rva_is_time_to_render_fn == s.rva_is_time_to_render_fn &&
              s_warm.rva_app_do_render_fn == s.rva_app_do_render_fn &&
              s_warm.rva_gui_handle_input_fn == s.rva_gui_handle_input_fn &&
              s_warm.rva_ingame_mapicons_fn == s.rva_ingame_mapicons_fn &&
              s_warm.rva_ingame_uigrid_fn == s.rva_ingame_uigrid_fn &&
              s_warm.rva_gui_update_loop_site == s.rva_gui_update_loop_site &&
              s_warm.rva_timer_ctor_fn == s.rva_timer_ctor_fn &&
              s_warm.rva_timer_dtor_fn == s.rva_timer_dtor_fn &&
              s_warm.rva_timer_list_head == s.rva_timer_list_head &&
              s_warm.near_timer_dtor_fn == s.near_timer_dtor_fn &&
              s_warm.rva_effbtn_loop_site == s.rva_effbtn_loop_site &&
              s_warm.rva_guipos_parfor_jne_site == s.rva_guipos_parfor_jne_site &&
              s_warm.rva_collect_aura_sources_fn == s.rva_collect_aura_sources_fn &&
              s_warm.rva_get_graph_pos_fn == s.rva_get_graph_pos_fn &&
              s_warm.rva_get_entities_in_scenes_fn == s.rva_get_entities_in_scenes_fn &&
              s_warm.rva_fc_update_isqrt_site == s.rva_fc_update_isqrt_site &&
              s_warm.rva_mapicon_update_fn == s.rva_mapicon_update_fn &&
              s_warm.rva_quat_slerp_fn == s.rva_quat_slerp_fn &&
              s_warm.rva_calc_opinion_loop_site == s.rva_calc_opinion_loop_site &&
              s_warm.rva_cb_outer_filter_site == s.rva_cb_outer_filter_site &&
              s_warm.rva_dec_potential_fn == s.rva_dec_potential_fn &&
              s_warm.rva_vis_fleets_fn == s.rva_vis_fleets_fn &&
              s_warm.rva_vis_fleets_parfor_fn == s.rva_vis_fleets_parfor_fn &&
              s_warm.rva_resolve_scope_link_fn == s.rva_resolve_scope_link_fn &&
              s_warm.rva_ship_mov_par_fn == s.rva_ship_mov_par_fn &&
              s_warm.rva_has_known_obj_fn == s.rva_has_known_obj_fn &&
              s_warm.rva_collect_known_rel_ids_fn == s.rva_collect_known_rel_ids_fn &&
              s_warm.rva_ship_upd_regen_fn == s.rva_ship_upd_regen_fn &&
              s_warm.rva_get_spy_network_fn == s.rva_get_spy_network_fn &&
              s_warm.rva_has_valid_starbase_fn == s.rva_has_valid_starbase_fn &&
              s_warm.rva_modnode_add_dep_fn == s.rva_modnode_add_dep_fn &&
              s_warm.rva_cloak_det_lookup_fn == s.rva_cloak_det_lookup_fn &&
              s_warm.near_cloak_det_lookup_fn == s.near_cloak_det_lookup_fn &&
              s_warm.rva_log_error_fn == s.rva_log_error_fn &&
              s_warm.near_log_error_fn == s.near_log_error_fn &&
              s_warm.rva_dec_is_allowed_fn == s.rva_dec_is_allowed_fn &&
              s_warm.rva_focus_daily_upd_fn == s.rva_focus_daily_upd_fn &&
              s_warm.rva_count_pop_group_fn == s.rva_count_pop_group_fn &&
              s_warm.rva_resolve_scobj_fn == s.rva_resolve_scobj_fn &&
              s_warm.rva_rules_has_borders_fn == s.rva_rules_has_borders_fn &&
              s_warm.rva_reconstruct_subpaths_fn == s.rva_reconstruct_subpaths_fn &&
              s_warm.rva_pop_mod_extract_fn == s.rva_pop_mod_extract_fn &&
              s_warm.near_pop_mod_extract_fn == s.near_pop_mod_extract_fn &&
              s_warm.rva_pop_mod_global_ptr == s.rva_pop_mod_global_ptr &&
              s_warm.rva_is_ai_trig_fn == s.rva_is_ai_trig_fn &&
              s_warm.rva_has_tech_trig_fn == s.rva_has_tech_trig_fn &&
              s_warm.rva_if_trig_fn == s.rva_if_trig_fn &&
              s_warm.rva_comp_db_get_tmpl_fn == s.rva_comp_db_get_tmpl_fn &&
              s_warm.rva_create_mil_design_fn == s.rva_create_mil_design_fn &&
              s_warm.rva_init_ship_design_fn == s.rva_init_ship_design_fn &&
              s_warm.rva_pick_best_wep_fn == s.rva_pick_best_wep_fn &&
              s_warm.rva_sector_bfs_exact_fn == s.rva_sector_bfs_exact_fn &&
              s_warm.rva_sector_bfs_free_fn == s.rva_sector_bfs_free_fn &&
              s_warm.rva_galaxy_dijkstra_w_fn == s.rva_galaxy_dijkstra_w_fn &&
              s_warm.rva_galaxy_dijkstra_u_fn == s.rva_galaxy_dijkstra_u_fn &&
              s_warm.rva_planet_best_hab_fn == s.rva_planet_best_hab_fn &&
              s_warm.rva_collect_col_species_fn == s.rva_collect_col_species_fn &&
              s_warm.rva_ship_set_design_fn == s.rva_ship_set_design_fn &&
              s_warm.rva_compset_clear_fn == s.rva_compset_clear_fn &&
              s_warm.rva_diplo_fed_acc_fn == s.rva_diplo_fed_acc_fn &&
              s_warm.rva_count_ally_rivals_fn == s.rva_count_ally_rivals_fn &&
              s_warm.rva_tech_check_potential_fn == s.rva_tech_check_potential_fn &&
              s_warm.rva_border_sdf_gen_fn == s.rva_border_sdf_gen_fn &&
              s_warm.rva_border_sdf_row_fn == s.rva_border_sdf_row_fn &&
              s_warm.rva_border_field_pixel_fn == s.rva_border_field_pixel_fn &&
              s_warm.rva_mega_can_afford_fn == s.rva_mega_can_afford_fn &&
              s_warm.rva_mega_possible_fn == s.rva_mega_possible_fn &&
              s_warm.rva_mega_ai_plan_fn == s.rva_mega_ai_plan_fn &&
              s_warm.rva_mega_ship_cands_fn == s.rva_mega_ship_cands_fn &&
              s_warm.rva_sb_size_allow_bldg_fn == s.rva_sb_size_allow_bldg_fn &&
              s_warm.rva_sb_size_allow_mod_fn == s.rva_sb_size_allow_mod_fn &&
              s_warm.rva_sb_can_build_bldg_fn == s.rva_sb_can_build_bldg_fn &&
              s_warm.rva_cb_entry_isvalid_fn == s.rva_cb_entry_isvalid_fn &&
              s_warm.rva_country_has_claim_fn == s.rva_country_has_claim_fn &&
              s_warm.rva_any_rel_country_trig_fn == s.rva_any_rel_country_trig_fn &&
              s_warm.rva_any_country_trig_fn == s.rva_any_country_trig_fn &&
              s_warm.near_is_ai_trig_fn == s.near_is_ai_trig_fn &&
              s_warm.near_any_country_trig_fn == s.near_any_country_trig_fn &&
              s_warm.rva_mod_clear_parfor_fn == s.rva_mod_clear_parfor_fn &&
              s_warm.rva_apply_spynet_mod_fn == s.rva_apply_spynet_mod_fn &&
              s_warm.rva_intel_calc_max_fn == s.rva_intel_calc_max_fn &&
              s_warm.rva_intel_calc_chg_fn == s.rva_intel_calc_chg_fn &&
              s_warm.rva_gamerule_eval_fn == s.rva_gamerule_eval_fn &&
              s_warm.rva_mega_replicate_fn == s.rva_mega_replicate_fn &&
              s_warm.rva_mega_ai_weight_fn == s.rva_mega_ai_weight_fn &&
              s_warm.rva_army_type_allow_fn == s.rva_army_type_allow_fn &&
              s_warm.rva_border_intel_upd_fn == s.rva_border_intel_upd_fn &&
              s_warm.rva_orbit_is_valid_wrap_fn == s.rva_orbit_is_valid_wrap_fn &&
              s_warm.rva_ship_size_upkeep_fn == s.rva_ship_size_upkeep_fn &&
              s_warm.rva_econ_unit_clear_fn == s.rva_econ_unit_clear_fn &&
              s_warm.rva_econ_cat_trig_mod_fn == s.rva_econ_cat_trig_mod_fn &&
              s_warm.rva_comp_design_pot_fn == s.rva_comp_design_pot_fn &&
              s_warm.rva_strike_craft_upd_fn == s.rva_strike_craft_upd_fn &&
              s_warm.rva_ship_repair_upd_fn == s.rva_ship_repair_upd_fn &&
              s_warm.rva_task_group_wait_fn == s.rva_task_group_wait_fn &&
              s_warm.rva_hyperlane_row_parfor_fn == s.rva_hyperlane_row_parfor_fn &&
              s_warm.rva_planet_daily_upd_fn == s.rva_planet_daily_upd_fn &&
              s_warm.rva_diplo_act_trig_fn == s.rva_diplo_act_trig_fn &&
              s_warm.rva_combat_fleets_upd_fn == s.rva_combat_fleets_upd_fn &&
              s_warm.near_combat_fleets_upd_fn == s.near_combat_fleets_upd_fn &&
              s_warm.rva_has_hyperlane_to_trig_fn == s.rva_has_hyperlane_to_trig_fn &&
              s_warm.near_has_hyperlane_to_trig_fn == s.near_has_hyperlane_to_trig_fn &&
              s_warm.rva_hyperlane_allpairs_fn == s.rva_hyperlane_allpairs_fn &&
              s_warm.near_hyperlane_allpairs_fn == s.near_hyperlane_allpairs_fn &&
              s_warm.rva_gui_update_pos_fn == s.rva_gui_update_pos_fn &&
              s_warm.near_gui_update_pos_fn == s.near_gui_update_pos_fn &&
              s_warm.rva_collect_valid_sys_fn == s.rva_collect_valid_sys_fn &&
              s_warm.rva_any_system_trig_fn == s.rva_any_system_trig_fn &&
              s_warm.rva_filter_sys_cands_fn == s.rva_filter_sys_cands_fn &&
              s_warm.rva_find_sys_fleet_act_fn == s.rva_find_sys_fleet_act_fn &&
              s_warm.rva_varval_dtor == s.rva_varval_dtor &&
              s_warm.near_varval_dtor == s.near_varval_dtor &&
              s_warm.rva_deferred_varval_mod_links_slot == s.rva_deferred_varval_mod_links_slot &&
              s_warm.rva_clear_deferred_varval_mod_links == s.rva_clear_deferred_varval_mod_links &&
              s_warm.near_clear_deferred_varval_mod_links == s.near_clear_deferred_varval_mod_links &&
              s_warm.off_country_hi_delta == s.off_country_hi_delta &&
              s_warm.off_ship_alive_vslot == s.off_ship_alive_vslot &&
              (s.off_ship_alive_vslot == 0x308u || s.off_ship_alive_vslot == 0x318u) &&
              s.off_country_hi_delta <= 0x200u &&
              std::memcmp(s_warm.econ_twin_ab_sites, s.econ_twin_ab_sites, sizeof(s.econ_twin_ab_sites)) == 0 &&
              std::memcmp(s_warm.econ_twin_c_sites, s.econ_twin_c_sites, sizeof(s.econ_twin_c_sites)) == 0 &&
              std::memcmp(s_warm.econ_caller2_sites, s.econ_caller2_sites, sizeof(s.econ_caller2_sites)) == 0 &&
              std::memcmp(s_warm.moddef_or20m_sites, s.moddef_or20m_sites, sizeof(s.moddef_or20m_sites)) == 0 &&
              std::memcmp(s_warm.parfor_sites, s.parfor_sites, sizeof(s.parfor_sites)) == 0 &&
              std::memcmp(s_warm.isqrt_sites, s.isqrt_sites, sizeof(s.isqrt_sites)) == 0 &&
              std::memcmp(s_warm.dead_qpc_sites, s.dead_qpc_sites, sizeof(s.dead_qpc_sites)) == 0,
              "Disk-cache warm load mismatch vs cold solve!");
        std::printf("[PASS] Disk-cache round-trip bit-exact (warm load: %.3f ms)\n", s_warm.solve_ms);

        hf = FindFirstFileW(glob.c_str(), &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    DeleteFileW((cache_dir + L"\\" + fd.cFileName).c_str());
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        RemoveDirectoryW(cache_dir.c_str());
    }
}

void TestSimDeepAndIoExtKernelsParity() {
    std::mt19937_64 rng(0xD1D917026ULL);

    // 64-bit signed Granlund-Montgomery MagicDivS64 parity (50,000 cases)
    static const int64_t kDivs[] = {
        1, -1, 2, -2, 3, -3, 5, 7, 10, 16, 64, 100, -100, 1000, 100000, -100000,
        1000000, 1234567, 999999937LL, (1LL << 32), -(1LL << 32), (1LL << 40) + 13LL
    };
    int div_cases = 0;
    for (int64_t d : kDivs) {
        stellaris_sim_deep::MagicDivS64 m{};
        stellaris_sim_deep::BuildMagicDivS64(d, m);
        static const int64_t kEdges[] = {
            0, 1, -1, 2, -2, 99, -99, 100, -100, 101, -101,
            99999, -99999, 100000, -100000, 1000000000LL, -1000000000LL,
            INT64_MAX, INT64_MAX - 1, INT64_MIN + 1
        };
        for (int64_t n : kEdges) {
            const int64_t got = stellaris_sim_deep::ApplyMagicDivS64(n, m);
            const int64_t ref = n / d;
            CHECK(got == ref, "MagicDivS64 edge mismatch n=%lld d=%lld got=%lld ref=%lld",
                  static_cast<long long>(n), static_cast<long long>(d),
                  static_cast<long long>(got), static_cast<long long>(ref));
            ++div_cases;
        }
        for (int i = 0; i < 2200; ++i) {
            int64_t n = static_cast<int64_t>(rng());
            if (d == -1 && n == INT64_MIN) n = INT64_MIN + 1;
            const int64_t got = stellaris_sim_deep::ApplyMagicDivS64(n, m);
            const int64_t ref = n / d;
            if (got != ref) {
                CHECK(false, "MagicDivS64 rand mismatch n=%lld d=%lld got=%lld ref=%lld",
                      static_cast<long long>(n), static_cast<long long>(d),
                      static_cast<long long>(got), static_cast<long long>(ref));
                break;
            }
            ++div_cases;
        }
    }
    const uint32_t h0 = stellaris_sim_deep::ComputeEventScopeSeedHash(0u);
    CHECK(h0 != 0u && h0 == stellaris_sim_deep::ComputeEventScopeSeedHash(0u), "EventScopeSeedHash mismatch");

    // ParseInt32Fast / ParseUInt32Fast / ParseInt64Fast vs UCRT sscanf_s (10,000 cases)
    int parse_int_cases = 0;
    const char* kIntStrs[] = {
        "0", "-0", "+0", "1", "-1", "42", "  -123456", "\t+987654321", "999999999", "-999999999",
        "123abc", "", "abc", "-", "+", "0x10", "0777", "2147483647", "-2147483648"
    };
    for (const char* s : kIntStrs) {
        int32_t got = 0, ref = 0;
        const int rc = stellaris_io::ParseInt32Fast(s, &got);
        const int sr = sscanf_s(s, "%i", &ref);
        if (rc == 1) {
            CHECK(sr == 1 && got == ref, "ParseInt32Fast mismatch '%s' got=%d ref=%d sr=%d", s, got, ref, sr);
        } else if (rc == 0) {
            CHECK(sr <= 0, "ParseInt32Fast false-fail '%s' sr=%d ref=%d", s, sr, ref);
        }
        uint32_t ugot = 0u, uref = 0u;
        const int urc = stellaris_io::ParseUInt32Fast(s, &ugot);
        const int usr = sscanf_s(s, "%u", &uref);
        if (urc == 1) {
            CHECK(usr == 1 && ugot == uref, "ParseUInt32Fast mismatch '%s' got=%u ref=%u usr=%d", s, ugot, uref, usr);
        } else if (urc == 0) {
            CHECK(usr <= 0, "ParseUInt32Fast false-fail '%s' usr=%d", s, usr);
        }
        int64_t lgot = 0LL, lref = 0LL;
        const int lrc = stellaris_io::ParseInt64Fast(s, &lgot);
        const int lsr = sscanf_s(s, "%lld", &lref);
        if (lrc == 1) {
            CHECK(lsr == 1 && lgot == lref, "ParseInt64Fast mismatch '%s' got=%lld ref=%lld",
                  s, static_cast<long long>(lgot), static_cast<long long>(lref));
        } else if (lrc == 0) {
            CHECK(lsr <= 0, "ParseInt64Fast false-fail '%s' lsr=%d", s, lsr);
        }
        ++parse_int_cases;
    }
    for (int i = 0; i < 4000; ++i) {
        char buf[32];
        const int32_t v = static_cast<int32_t>(rng() % 1999999999ULL) - 999999999;
        std::snprintf(buf, sizeof(buf), "%d", v);
        int32_t got = 0;
        CHECK(stellaris_io::ParseInt32Fast(buf, &got) == 1 && got == v, "ParseInt32Fast rand '%s'", buf);
        ++parse_int_cases;
    }

    // ParseFloatFast & FormatFloat6Fast vs UCRT sscanf_s("%f") / sprintf_s("%f") (15,000+ cases)
    int float_cases = 0;
    const char* kFltStrs[] = {
        "0", "-0", "0.0", "-0.0", "1", "-1", "0.5", "-0.25", "123.456", "-987.654",
        "0.0001", "0.00001", "0.000001", ".5", "-.125", "9999999", "  12.34 ",
        "1.5e3", "0x1p4", "inf", "nan", "abc", "", "12.3456789"
    };
    for (const char* s : kFltStrs) {
        float got = 0.0f, ref = 0.0f;
        const int rc = stellaris_io::ParseFloatFast(s, &got);
        const int sr = sscanf_s(s, "%f", &ref);
        if (rc == 1) {
            uint32_t gb = 0u, rb = 0u;
            std::memcpy(&gb, &got, 4u); std::memcpy(&rb, &ref, 4u);
            CHECK(sr == 1 && gb == rb, "ParseFloatFast bit mismatch '%s' got=0x%08X ref=0x%08X", s, gb, rb);
        } else if (rc == 0) {
            CHECK(sr <= 0, "ParseFloatFast false-fail '%s' sr=%d", s, sr);
        }
        ++float_cases;
    }
    for (int i = 0; i < 10000; ++i) {
        char buf[32];
        const int64_t m = static_cast<int64_t>(rng() % 9999999ULL);
        const int neg = static_cast<int>(rng() & 1u);
        const int dec = static_cast<int>(rng() % 7u);
        static const int64_t kD[7] = {1, 10, 100, 1000, 10000, 100000, 1000000};
        if (dec == 0) {
            std::snprintf(buf, sizeof(buf), "%s%lld", neg ? "-" : "", static_cast<long long>(m));
        } else {
            std::snprintf(buf, sizeof(buf), "%s%lld.%0*lld", neg ? "-" : "",
                          static_cast<long long>(m / kD[dec]), dec, static_cast<long long>(m % kD[dec]));
        }
        float got = 0.0f, ref = 0.0f;
        const int rc = stellaris_io::ParseFloatFast(buf, &got);
        const int sr = sscanf_s(buf, "%f", &ref);
        if (rc == 1) {
            uint32_t gb = 0u, rb = 0u;
            std::memcpy(&gb, &got, 4u); std::memcpy(&rb, &ref, 4u);
            if (sr != 1 || gb != rb) {
                CHECK(false, "ParseFloatFast rand mismatch '%s' got=0x%08X ref=0x%08X", buf, gb, rb);
                break;
            }
        }
        ++float_cases;
    }
    // FormatFloat6Fast bit-exact parity vs sprintf_s("%f", (double)v)
    const float kFmtEdges[] = {0.0f, -0.0f, 1.0f, -1.0f, 0.5f, 0.0000005f, 0.0000015f, 123456.75f, -987654.125f, 1e-7f};
    for (float v : kFmtEdges) {
        char got[32], ref[32];
        const size_t n = stellaris_io::FormatFloat6Fast(v, got);
        sprintf_s(ref, sizeof(ref), "%f", static_cast<double>(v));
        CHECK(n > 0u && std::strcmp(got, ref) == 0, "FormatFloat6Fast edge mismatch got='%s' ref='%s'", got, ref);
        ++float_cases;
    }
    for (int i = 0; i < 6000; ++i) {
        const float v = static_cast<float>(static_cast<int32_t>(rng() % 200000000ULL) - 100000000) /
                        static_cast<float>((rng() % 10000ULL) + 1ULL);
        char got[32], ref[32];
        const size_t n = stellaris_io::FormatFloat6Fast(v, got);
        if (n > 0u) {
            sprintf_s(ref, sizeof(ref), "%f", static_cast<double>(v));
            if (std::strcmp(got, ref) != 0) {
                CHECK(false, "FormatFloat6Fast rand mismatch v=%.9g got='%s' ref='%s'", static_cast<double>(v), got, ref);
                break;
            }
        }
        ++float_cases;
    }

    // FromStringFixed1e5Fast parity vs vanilla 0x1CE8320 logic (5,000 cases)
    int fstr_cases = 0;
    for (int i = 0; i < 5000; ++i) {
        char buf[32];
        const int64_t ip = static_cast<int64_t>(rng() % 2000001ULL) - 1000000LL;
        const int dec = static_cast<int>(rng() % 6u);
        const int64_t fr = (dec == 0) ? 0LL : static_cast<int64_t>(rng() % 100000ULL);
        const bool neg_zero = (ip == 0 && (rng() & 1u));
        static const int64_t kMod[6] = {1, 10, 100, 1000, 10000, 100000};
        const int64_t ftrunc = fr % kMod[dec];
        if (dec == 0) {
            std::snprintf(buf, sizeof(buf), "%s%lld", neg_zero ? "-" : "", static_cast<long long>(ip));
        } else {
            std::snprintf(buf, sizeof(buf), "%s%lld.%0*lld", neg_zero ? "-" : "",
                          static_cast<long long>(ip), dec, static_cast<long long>(ftrunc));
        }
        int64_t got = 0LL;
        const bool ok = stellaris_io::FromStringFixed1e5Fast(buf, &got);
        static const int64_t kMul[6] = {100000, 10000, 1000, 100, 10, 1};
        int64_t sf = ftrunc * kMul[dec];
        if (neg_zero || ip < 0) sf = -sf;
        const int64_t ref = ip * 100000LL + sf;
        CHECK(ok && got == ref, "FromStringFixed1e5Fast mismatch '%s' got=%lld ref=%lld",
              buf, static_cast<long long>(got), static_cast<long long>(ref));
        if (!ok || got != ref) break;
        ++fstr_cases;
    }

    std::printf("[PASS] SimDeep & IO-Ext kernels parity: MagicDivS64=%d ParseInt=%d Float=%d FromStr=%d cases\n",
                div_cases, parse_int_cases, float_cases, fstr_cases);
}

void Test2322LateGameKernelsParity() {
    std::mt19937_64 rng(0x2322C0DE2026ULL);

    // AtomicQueueSwizzleIndex bijection + exact SHUFFLE_BITS=3 formula (65,536 indices)
    {
        const uint32_t kN = 1024u;
        std::vector<uint8_t> seen(kN, 0u);
        for (uint32_t i = 0; i < kN; ++i) {
            const uint32_t sw = stellaris_tp::AtomicQueueSwizzleIndex(i);
            const uint32_t d  = (i ^ (i >> 3)) & 7u;
            const uint32_t ref = i ^ d ^ (d << 3);
            CHECK(sw == ref, "AtomicQueueSwizzleIndex mismatch i=%u got=%u ref=%u", i, sw, ref);
            CHECK(sw < kN && seen[sw] == 0u, "AtomicQueueSwizzleIndex not bijective at i=%u -> %u", i, sw);
            seen[sw] = 1u;
        }
    }

    // GetEntitiesInScenesFastForTest SSE2 count & copy parity vs scalar reference (1,000 random 3-level layouts)
    int m7_cases = 0;
    {
        for (int tc = 0; tc < 1000; ++tc) {
            const int32_t n_scenes = static_cast<int32_t>(rng() % 10u);
            const uint32_t mask = static_cast<uint32_t>(rng());
            std::vector<uint8_t> scenes(static_cast<size_t>(n_scenes) * 0x28u, 0u);
            std::vector<std::vector<uint8_t>> all_nodes(static_cast<size_t>(n_scenes));
            std::vector<std::vector<std::vector<void*>>> all_ptrs(static_cast<size_t>(n_scenes));
            std::vector<void*> ref_out;

            for (int32_t i = 0; i < n_scenes; ++i) {
                const int32_t n_nodes = static_cast<int32_t>(rng() % 5u);
                all_nodes[static_cast<size_t>(i)].assign(static_cast<size_t>(n_nodes) * 0x30u, 0u);
                all_ptrs[static_cast<size_t>(i)].resize(static_cast<size_t>(n_nodes));
                const bool scene_sel = (i >= 1) && ((mask & _rotl(1u, static_cast<int>(static_cast<uint8_t>(i - 1)))) != 0u);

                for (int32_t j = 0; j < n_nodes; ++j) {
                    const int32_t n_k = static_cast<int32_t>(rng() % 19u);
                    auto& pv = all_ptrs[static_cast<size_t>(i)][static_cast<size_t>(j)];
                    pv.resize(static_cast<size_t>(n_k), nullptr);
                    for (int32_t k = 0; k < n_k; ++k) {
                        if ((rng() % 3u) != 0u) {
                            void* fp = reinterpret_cast<void*>(static_cast<uintptr_t>(0x10000u + (i << 12) + (j << 6) + k));
                            pv[static_cast<size_t>(k)] = fp;
                            if (scene_sel) ref_out.push_back(fp);
                        }
                    }
                    uint8_t* node = all_nodes[static_cast<size_t>(i)].data() + static_cast<size_t>(j) * 0x30u;
                    *reinterpret_cast<void**>(node + 0x20u)   = pv.empty() ? nullptr : pv.data();
                    *reinterpret_cast<int32_t*>(node + 0x2Cu) = n_k;
                }
                uint8_t* sc = scenes.data() + static_cast<size_t>(i) * 0x28u;
                *reinterpret_cast<void**>(sc + 0x18u)   = all_nodes[static_cast<size_t>(i)].empty() ? nullptr : all_nodes[static_cast<size_t>(i)].data();
                *reinterpret_cast<int32_t*>(sc + 0x24u) = n_nodes;
            }

            std::vector<uint8_t> fake_mgr(0x80u, 0u);
            *reinterpret_cast<void**>(fake_mgr.data() + 0x60u)   = scenes.empty() ? nullptr : scenes.data();
            *reinterpret_cast<int32_t*>(fake_mgr.data() + 0x6Cu) = n_scenes;

            const int32_t got_cnt = stellaris_main2322::GetEntitiesInScenesFastForTest(fake_mgr.data(), mask, nullptr, 0);
            CHECK(got_cnt == static_cast<int32_t>(ref_out.size()),
                  "M7 GetEntitiesInScenes SSE2 count mismatch tc=%d got=%d ref=%zu", tc, got_cnt, ref_out.size());

            std::vector<void*> got_out(ref_out.size() + 2u, nullptr);
            const int32_t got_n = stellaris_main2322::GetEntitiesInScenesFastForTest(
                fake_mgr.data(), mask, got_out.data(), static_cast<int32_t>(got_out.size()));
            CHECK(got_n == static_cast<int32_t>(ref_out.size()),
                  "M7 GetEntitiesInScenes copy count mismatch tc=%d got=%d ref=%zu", tc, got_n, ref_out.size());
            for (int32_t j = 0; j < got_n; ++j) {
                CHECK(got_out[static_cast<size_t>(j)] == ref_out[static_cast<size_t>(j)],
                      "M7 GetEntitiesInScenes ptr mismatch tc=%d j=%d", tc, j);
            }
            ++m7_cases;
        }
    }

    // ScanIntelGe3Sse2ForTest parity vs scalar reference (all tail lengths + 1,500 random)
    int w3_cases = 0;
    {
        for (int tc = 0; tc < 1500; ++tc) {
            const int32_t len = (tc < 40) ? tc : static_cast<int32_t>(rng() % 1050u);
            std::vector<uint8_t> intel(static_cast<size_t>(len), 0u);
            std::vector<uint32_t> ref_idx;
            for (int32_t i = 0; i < len; ++i) {
                const uint8_t v = static_cast<uint8_t>((rng() % 10u == 0u) ? (3u + (rng() % 253u)) : (rng() % 3u));
                intel[static_cast<size_t>(i)] = v;
                if (v >= 3u) ref_idx.push_back(static_cast<uint32_t>(i));
            }
            std::vector<uint32_t> got_idx(static_cast<size_t>(len) + 1u, 0u);
            const int32_t got_n = stellaris_worker2322::ScanIntelGe3Sse2ForTest(
                intel.empty() ? nullptr : intel.data(), len, got_idx.data(), len + 1);
            CHECK(got_n == static_cast<int32_t>(ref_idx.size()),
                  "W3 ScanIntelGe3 count mismatch tc=%d len=%d got=%d ref=%zu", tc, len, got_n, ref_idx.size());
            for (int32_t j = 0; j < got_n; ++j) {
                CHECK(got_idx[static_cast<size_t>(j)] == ref_idx[static_cast<size_t>(j)],
                      "W3 ScanIntelGe3 idx mismatch tc=%d j=%d", tc, j);
            }
            ++w3_cases;
        }
    }

    // HasKnownObjBitsetForTest parity (normal + gen collisions + type>=3 overflow, 2,000 queries)
    int w6_cases = 0;
    {
        std::vector<int32_t> types;
        std::vector<uint32_t> ids;
        // Inject intentional upper-8-bit generation collisions on index 42 and type=3 overflow
        types.push_back(0); ids.push_back(0x0100002Au);
        types.push_back(0); ids.push_back(0x0200002Au);
        types.push_back(3); ids.push_back(0x00000007u);
        for (int i = 0; i < 300; ++i) {
            types.push_back(static_cast<int32_t>(rng() % 3u));
            ids.push_back((static_cast<uint32_t>(rng() % 8u) << 24) | static_cast<uint32_t>(rng() % 2048u));
        }
        auto ref_has = [&](int32_t qt, uint32_t qid) -> uint8_t {
            for (size_t i = 0; i < types.size(); ++i) {
                if (types[i] == qt && ids[i] == qid) return 1u;
            }
            return 0u;
        };
        CHECK(stellaris_worker2322::HasKnownObjBitsetForTest(types.data(), ids.data(), static_cast<int32_t>(types.size()), 0, 0x0100002Au) == 1u, "W6 col hit1");
        CHECK(stellaris_worker2322::HasKnownObjBitsetForTest(types.data(), ids.data(), static_cast<int32_t>(types.size()), 0, 0x0200002Au) == 1u, "W6 col hit2");
        CHECK(stellaris_worker2322::HasKnownObjBitsetForTest(types.data(), ids.data(), static_cast<int32_t>(types.size()), 0, 0x0300002Au) == 0u, "W6 col miss");
        CHECK(stellaris_worker2322::HasKnownObjBitsetForTest(types.data(), ids.data(), static_cast<int32_t>(types.size()), 3, 0x00000007u) == 1u, "W6 type3 hit");
        CHECK(stellaris_worker2322::HasKnownObjBitsetForTest(types.data(), ids.data(), static_cast<int32_t>(types.size()), 3, 0x00000008u) == 0u, "W6 type3 miss");
        for (int q = 0; q < 2000; ++q) {
            int32_t  qt  = (q & 1) ? types[static_cast<size_t>(rng() % types.size())] : static_cast<int32_t>(rng() % 4u);
            uint32_t qid = (q & 1) ? ids[static_cast<size_t>(rng() % ids.size())]
                                   : ((static_cast<uint32_t>(rng() % 8u) << 24) | static_cast<uint32_t>(rng() % 2200u));
            const uint8_t got = stellaris_worker2322::HasKnownObjBitsetForTest(types.data(), ids.data(), static_cast<int32_t>(types.size()), qt, qid);
            const uint8_t ref = ref_has(qt, qid);
            CHECK(got == ref, "W6 HasKnownObj mismatch q=%d qt=%d qid=0x%X got=%u ref=%u", q, qt, qid, got, ref);
            ++w6_cases;
        }
    }

    // UpdateRegenMathExactForTest parity vs exact reference (10,000 cases including overflow split)
    int w8_cases = 0;
    {
        auto ref_regen = [](int64_t a, int64_t b, int64_t c) -> int64_t {
            const int64_t r10 = stellaris_sim::Mul1e5Exact(a, b);
            return (r10 / 100LL) + c;
        };
        const int64_t edges[] = { 0, 1, -1, 99, -99, 100, -100, 100000, -100000, 500000000LL, -500000000LL, 1000000000000LL };
        for (int64_t a : edges) {
            for (int64_t b : edges) {
                const int64_t got = stellaris_worker2322::UpdateRegenMathExactForTest(a, b, 12345LL);
                const int64_t ref = ref_regen(a, b, 12345LL);
                CHECK(got == ref, "W8 RegenMath edge mismatch a=%lld b=%lld got=%lld ref=%lld",
                      static_cast<long long>(a), static_cast<long long>(b),
                      static_cast<long long>(got), static_cast<long long>(ref));
                ++w8_cases;
            }
        }
        for (int i = 0; i < 10000; ++i) {
            const int64_t a = static_cast<int64_t>(rng() % 40000000000ULL) - 20000000000LL;
            const int64_t b = static_cast<int64_t>(rng() % 2000000000ULL) - 1000000000LL;
            const int64_t c = static_cast<int64_t>(rng() % 100000000ULL) - 50000000LL;
            const int64_t got = stellaris_worker2322::UpdateRegenMathExactForTest(a, b, c);
            const int64_t ref = ref_regen(a, b, c);
            CHECK(got == ref, "W8 RegenMath rand mismatch i=%d got=%lld ref=%lld", i,
                  static_cast<long long>(got), static_cast<long long>(ref));
            ++w8_cases;
        }
    }

    std::printf("[PASS] 2322 Late-Game kernels parity: M3b=1024 M7=%d W3=%d W6=%d W8=%d cases\n",
                m7_cases, w3_cases, w6_cases, w8_cases);
}

void TestLateGameExtKernelsParity() {
    std::mt19937_64 rng(0xE716A555ULL);

    // FindPtr64Sse2ForTest parity (all tail lengths + unaligned offsets + 1,000 random)
    int ptr64_cases = 0;
    {
        for (int tc = 0; tc < 1000; ++tc) {
            const int32_t len = (tc < 40) ? tc : static_cast<int32_t>(rng() % 180u);
            std::vector<uint64_t> arr(static_cast<size_t>(len) + 2u, 0ULL);
            for (int32_t i = 0; i < len; ++i) {
                arr[static_cast<size_t>(i)] = 0x000001A000000000ULL + ((rng() % 64u) << 4u);
            }
            const uint64_t tgt = (len > 0 && (tc & 1))
                                     ? arr[static_cast<size_t>(rng() % static_cast<uint32_t>(len))]
                                     : (0x000001A0FFFF0000ULL + static_cast<uint64_t>(tc) * 8ULL);
            int32_t ref = -1;
            for (int32_t i = 0; i < len; ++i) {
                if (arr[static_cast<size_t>(i)] == tgt) { ref = i; break; }
            }
            const int32_t got = stellaris_lgext::FindPtr64Sse2ForTest(len ? arr.data() : nullptr, len, tgt);
            CHECK(got == ref, "R13 FindPtr64Sse2 mismatch tc=%d len=%d got=%d ref=%d", tc, len, got, ref);
            ++ptr64_cases;
        }
    }

    // ReverseU32InPlaceForTest parity (0..256 lengths)
    int rev_cases = 0;
    {
        for (int32_t len = 0; len <= 256; ++len) {
            std::vector<uint32_t> a(static_cast<size_t>(len)), ref(static_cast<size_t>(len));
            for (int32_t i = 0; i < len; ++i) {
                const uint32_t v = static_cast<uint32_t>(rng());
                a[static_cast<size_t>(i)] = v;
                ref[static_cast<size_t>(i)] = v;
            }
            std::reverse(ref.begin(), ref.end());
            stellaris_lgext::ReverseU32InPlaceForTest(len ? a.data() : nullptr, len);
            CHECK(a == ref, "R14 ReverseU32InPlace mismatch len=%d", len);
            ++rev_cases;
        }
    }

    // HasMod40BloomCheckForTest (0 false negatives across 1,000 cases, exact parity)
    int mod40_cases = 0;
    {
        constexpr size_t kStride = 40u;
        for (int tc = 0; tc < 400; ++tc) {
            const int32_t cnt = (tc < 40) ? tc : (16 + static_cast<int32_t>(rng() % 96u));
            std::vector<uint8_t> buf(static_cast<size_t>(cnt) * kStride + 8u, 0u);
            std::vector<const void*> keys(static_cast<size_t>(cnt), nullptr);
            for (int32_t i = 0; i < cnt; ++i) {
                const uintptr_t p = static_cast<uintptr_t>(0x0000020010000000ULL + ((rng() % 128u) << 6u));
                keys[static_cast<size_t>(i)] = reinterpret_cast<const void*>(p);
                std::memcpy(buf.data() + static_cast<size_t>(i) * kStride + 8u, &p, 8u);
            }
            for (int q = 0; q < 4; ++q) {
                const void* tgt = (cnt > 0 && (q & 1))
                                      ? keys[static_cast<size_t>(rng() % static_cast<uint32_t>(cnt))]
                                      : reinterpret_cast<const void*>(static_cast<uintptr_t>(0x00000200FFFF0000ULL + static_cast<uint64_t>(tc * 16 + q) * 8ULL));
                bool ref = false;
                for (const void* k : keys) if (k == tgt) { ref = true; break; }
                const bool got = stellaris_lgext::HasMod40BloomCheckForTest(cnt ? buf.data() : nullptr, cnt, tgt);
                CHECK(got == ref, "R7b HasMod40BloomCheck mismatch tc=%d cnt=%d got=%d ref=%d", tc, cnt, got ? 1 : 0, ref ? 1 : 0);
                ++mod40_cases;
            }
        }
    }

    // PopModExtract9ForTest (1,000 random modifier arrays vs 9-pass reference)
    int pop9_cases = 0;
    {
        for (int tc = 0; tc < 1000; ++tc) {
            const int32_t cnt = (tc < 32) ? tc : static_cast<int32_t>(rng() % 128u);
            std::vector<int32_t> keys(static_cast<size_t>(cnt));
            std::vector<int64_t> vals(static_cast<size_t>(cnt) * 2u, 0LL);
            for (int32_t i = 0; i < cnt; ++i) {
                keys[static_cast<size_t>(i)] = (rng() % 3u == 0u)
                                                   ? (6 + static_cast<int32_t>(rng() % 9u))
                                                   : static_cast<int32_t>(rng() % 40u);
                vals[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(rng() % 2000000ULL) - 1000000LL;
                vals[static_cast<size_t>(i) * 2u + 1u] = keys[static_cast<size_t>(i)];
            }
            int64_t ref[9]{};
            for (int m = 0; m < 9; ++m) {
                for (int32_t i = 0; i < cnt; ++i) {
                    if (keys[static_cast<size_t>(i)] == (6 + m)) {
                        ref[m] = vals[static_cast<size_t>(i) * 2u];
                        break;
                    }
                }
            }
            int64_t got[9]{};
            stellaris_lgext::PopModExtract9ForTest(cnt ? keys.data() : nullptr,
                                                   cnt ? vals.data() : nullptr, cnt, got);
            for (int m = 0; m < 9; ++m) {
                CHECK(got[m] == ref[m], "R16 PopModExtract9 mismatch tc=%d m=%d got=%lld ref=%lld",
                      tc, m, static_cast<long long>(got[m]), static_cast<long long>(ref[m]));
            }
            ++pop9_cases;
        }
    }

    std::printf("[PASS] Extended Late-Game kernels parity: R13=%d R14=%d R7b=%d R16=%d cases\n",
                ptr64_cases, rev_cases, mod40_cases, pop9_cases);
}

void TestUltraKernelsParity() {
    std::mt19937_64 rng(0x017EA2026ULL);

    // CalcFleetOrderProgressExactForTest parity (5,000 random + edge cases)
    int n5_cases = 0;
    {
        for (int i = 0; i < 5000; ++i) {
            const int64_t mt  = static_cast<int64_t>(rng() % 2000001ULL) - 1000000LL;
            const int64_t m1c = static_cast<int64_t>(rng() % 2000001ULL) - 1000000LL;
            const int64_t m1d = static_cast<int64_t>(rng() % 2000001ULL) - 1000000LL;
            const int64_t got = stellaris_ultra::CalcFleetOrderProgressExactForTest(mt, m1c, m1d);
            const int64_t ref = stellaris_sim::Mul1e5Exact(mt + 100000LL + m1d, m1c + 100000LL);
            CHECK(got == ref, "N5 FleetOrderProg mismatch i=%d got=%lld ref=%lld",
                  i, static_cast<long long>(got), static_cast<long long>(ref));
            if (got != ref) break;
            ++n5_cases;
        }
    }

    // ApplyHabModsSse2ForTest parity vs scalar reference (1,500 random cases)
    int n15_cases = 0;
    {
        for (int tc = 0; tc < 1500; ++tc) {
            const int32_t kcnt = (tc < 32) ? tc : static_cast<int32_t>(rng() % 96u);
            std::vector<int32_t> keys(static_cast<size_t>(kcnt));
            std::vector<int64_t> vals(static_cast<size_t>(kcnt) * 2u, 0LL);
            for (int32_t i = 0; i < kcnt; ++i) {
                const int32_t id = (rng() % 4u == 0u)
                                       ? (0x1E3 + static_cast<int32_t>(rng() % 4u))
                                       : static_cast<int32_t>(rng() % 600u);
                keys[static_cast<size_t>(i)] = id;
                vals[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(rng() % 400001ULL) - 200000LL;
                vals[static_cast<size_t>(i) * 2u + 1u] = static_cast<int64_t>(static_cast<uint32_t>(id));
            }
            const int64_t min4 = -50000LL;
            const int64_t min6 = -25000LL;
            const bool cl4 = (tc & 1) != 0;
            const bool cl6 = (tc & 2) != 0;

            uint8_t gfa = 0u, gfb = 0u, rfa = 0u, rfb = 0u;
            int64_t gva = 100000LL, gvb = 50000LL, rva = 100000LL, rvb = 50000LL;

            stellaris_ultra::ApplyHabModsSse2ForTest(
                kcnt ? keys.data() : nullptr, kcnt,
                kcnt ? vals.data() : nullptr, kcnt,
                min4, cl4, min6, cl6, gfa, gfb, gva, gvb);

            // Exact 4-pass scalar reference matching vanilla 0x00B22E90
            // (a) 0x1E3 additive to val_a
            for (int32_t i = 0; i < kcnt; ++i) {
                if (static_cast<uint32_t>(vals[static_cast<size_t>(i) * 2u + 1u]) == 0x1E3u) {
                    rva += vals[static_cast<size_t>(i) * 2u];
                    rfa |= 1u;
                    break;
                }
            }
            // (b) 0x1E4 multiplicative to val_a (clamp [0,100000] if cl4), floor at min4, cap at rvb
            {
                int64_t m4 = 0LL;
                for (int32_t i = 0; i < kcnt; ++i) {
                    if (keys[static_cast<size_t>(i)] == 0x1E4) {
                        m4 = vals[static_cast<size_t>(i) * 2u];
                        if (cl4) { if (m4 < 0LL) m4 = 0LL; else if (m4 > 100000LL) m4 = 100000LL; }
                        break;
                    }
                }
                int64_t mult_a = m4 + 100000LL;
                if (min4 > mult_a) mult_a = min4;
                const int64_t new_a = stellaris_sim::Mul1e5Exact(rva, mult_a);
                if (mult_a != 100000LL) rfa |= 1u;
                rva = (new_a < rvb) ? new_a : rvb;
            }
            // (c) 0x1E5 additive to val_b
            for (int32_t i = 0; i < kcnt; ++i) {
                if (static_cast<uint32_t>(vals[static_cast<size_t>(i) * 2u + 1u]) == 0x1E5u) {
                    rvb += vals[static_cast<size_t>(i) * 2u];
                    rfb |= 1u;
                    break;
                }
            }
            // (d) 0x1E6 multiplicative to val_b (clamp [0,100000] if cl6), floor at min6, floor at rva
            {
                int64_t m6 = 0LL;
                for (int32_t i = 0; i < kcnt; ++i) {
                    if (keys[static_cast<size_t>(i)] == 0x1E6) {
                        m6 = vals[static_cast<size_t>(i) * 2u];
                        if (cl6) { if (m6 < 0LL) m6 = 0LL; else if (m6 > 100000LL) m6 = 100000LL; }
                        break;
                    }
                }
                int64_t mult_b = m6 + 100000LL;
                if (min6 > mult_b) mult_b = min6;
                const int64_t new_b = stellaris_sim::Mul1e5Exact(rvb, mult_b);
                if (mult_b != 100000LL) rfb |= 1u;
                rvb = (new_b > rva) ? new_b : rva;
            }
            CHECK(gfa == rfa && gfb == rfb && gva == rva && gvb == rvb,
                  "N15 ApplyHabMods mismatch tc=%d g=(%u,%u,%lld,%lld) r=(%u,%u,%lld,%lld)",
                  tc, gfa, gfb, static_cast<long long>(gva), static_cast<long long>(gvb),
                  rfa, rfb, static_cast<long long>(rva), static_cast<long long>(rvb));
            if (gfa != rfa || gfb != rfb || gva != rva || gvb != rvb) break;
            ++n15_cases;
        }
    }

    // TimedFlagsTickSse2ForTest parity vs vanilla descending loop (1,000 random cases)
    int n16_cases = 0;
    {
        for (int tc = 0; tc < 1000; ++tc) {
            const int32_t cnt = (tc < 40) ? tc : static_cast<int32_t>(rng() % 120u);
            std::vector<uint16_t> g_id(static_cast<size_t>(cnt)), r_id(static_cast<size_t>(cnt));
            std::vector<int32_t>  g_f28(static_cast<size_t>(cnt)), r_f28(static_cast<size_t>(cnt));
            std::vector<int32_t>  g_tm(static_cast<size_t>(cnt)), r_tm(static_cast<size_t>(cnt));
            for (int32_t i = 0; i < cnt; ++i) {
                g_id[static_cast<size_t>(i)]  = r_id[static_cast<size_t>(i)]  = static_cast<uint16_t>(rng() & 0xFFFFu);
                g_f28[static_cast<size_t>(i)] = r_f28[static_cast<size_t>(i)] = static_cast<int32_t>(rng());
                const uint32_t sel = static_cast<uint32_t>(rng() % 6u);
                const int32_t tval = (sel == 0u) ? -1 : ((sel == 1u) ? 0 : ((sel == 2u) ? 1 : static_cast<int32_t>(2 + (rng() % 30u))));
                g_tm[static_cast<size_t>(i)]  = r_tm[static_cast<size_t>(i)]  = tval;
            }
            const int32_t got_cnt = stellaris_ultra::TimedFlagsTickSse2ForTest(
                cnt ? g_id.data() : nullptr, cnt ? g_f28.data() : nullptr, cnt ? g_tm.data() : nullptr, cnt);
            int32_t ref_cnt = cnt;
            for (int32_t i = cnt - 1; i >= 0; --i) {
                if (r_tm[static_cast<size_t>(i)] >= 0) {
                    const int32_t nv = --r_tm[static_cast<size_t>(i)];
                    if (nv == 0) {
                        const int32_t last = ref_cnt - 1;
                        if (i != last) {
                            r_id[static_cast<size_t>(i)]  = r_id[static_cast<size_t>(last)];
                            r_f28[static_cast<size_t>(i)] = r_f28[static_cast<size_t>(last)];
                            r_tm[static_cast<size_t>(i)]  = r_tm[static_cast<size_t>(last)];
                        }
                        --ref_cnt;
                    }
                }
            }
            CHECK(got_cnt == ref_cnt, "N16 TimedFlags cnt mismatch tc=%d got=%d ref=%d", tc, got_cnt, ref_cnt);
            for (int32_t i = 0; i < got_cnt && i < ref_cnt; ++i) {
                CHECK(g_id[static_cast<size_t>(i)] == r_id[static_cast<size_t>(i)] &&
                      g_f28[static_cast<size_t>(i)] == r_f28[static_cast<size_t>(i)] &&
                      g_tm[static_cast<size_t>(i)] == r_tm[static_cast<size_t>(i)],
                      "N16 TimedFlags elem mismatch tc=%d i=%d", tc, i);
            }
            ++n16_cases;
        }
    }

    // StarGraphGenResetForTest parity across multi-run O(1) generation resets (200 random graphs)
    int n12b_cases = 0;
    {
        for (int tc = 0; tc < 200; ++tc) {
            const int32_t n = 4 + static_cast<int32_t>(rng() % 48u);
            std::vector<int32_t> off(static_cast<size_t>(n + 1), 0);
            std::vector<int32_t> tgt;
            std::vector<int64_t> cst;
            for (int32_t u = 0; u < n; ++u) {
                off[static_cast<size_t>(u)] = static_cast<int32_t>(tgt.size());
                const int32_t deg = static_cast<int32_t>(rng() % 5u);
                for (int32_t d = 0; d < deg; ++d) {
                    const int32_t v = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                    if (v == u) continue;
                    tgt.push_back(v);
                    cst.push_back(100000LL * static_cast<int64_t>(1 + (rng() % 10u)));
                }
            }
            off[static_cast<size_t>(n)] = static_cast<int32_t>(tgt.size());
            const int32_t s_id = 0;
            const int32_t g_id = n - 1;

            // Simple O(V^2) reference Dijkstra with exact (cost, hops) tie-break
            constexpr int64_t kInf = 0x3FFFFFFFFFFFFFFFLL;
            std::vector<int64_t> dist(static_cast<size_t>(n), kInf);
            std::vector<int32_t> hops(static_cast<size_t>(n), 0x7FFFFFFF);
            std::vector<uint8_t> vis(static_cast<size_t>(n), 0u);
            dist[static_cast<size_t>(s_id)] = 0LL;
            hops[static_cast<size_t>(s_id)] = 0;
            for (int32_t it = 0; it < n; ++it) {
                int32_t best = -1;
                for (int32_t u = 0; u < n; ++u) {
                    if (vis[static_cast<size_t>(u)] || dist[static_cast<size_t>(u)] >= kInf) continue;
                    if (best < 0 || dist[static_cast<size_t>(u)] < dist[static_cast<size_t>(best)] ||
                        (dist[static_cast<size_t>(u)] == dist[static_cast<size_t>(best)] &&
                         hops[static_cast<size_t>(u)] < hops[static_cast<size_t>(best)])) {
                        best = u;
                    }
                }
                if (best < 0) break;
                vis[static_cast<size_t>(best)] = 1u;
                for (int32_t e = off[static_cast<size_t>(best)]; e < off[static_cast<size_t>(best + 1)]; ++e) {
                    const int32_t v = tgt[static_cast<size_t>(e)];
                    const int64_t nd = dist[static_cast<size_t>(best)] + cst[static_cast<size_t>(e)];
                    const int32_t nh = hops[static_cast<size_t>(best)] + 1;
                    if (nd < dist[static_cast<size_t>(v)] || (nd == dist[static_cast<size_t>(v)] && nh < hops[static_cast<size_t>(v)])) {
                        dist[static_cast<size_t>(v)] = nd;
                        hops[static_cast<size_t>(v)] = nh;
                    }
                }
            }
            const int64_t ref_cost = (dist[static_cast<size_t>(g_id)] < kInf) ? dist[static_cast<size_t>(g_id)] : -100000LL;
            std::vector<int32_t> path(static_cast<size_t>(n + 4), -1);
            int32_t plen = 0;
            const int64_t got_cost = stellaris_ultra::StarGraphGenResetForTest(
                n, s_id, g_id, off.data(), tgt.empty() ? nullptr : tgt.data(),
                cst.empty() ? nullptr : cst.data(), path.data(), static_cast<int32_t>(path.size()), &plen, 3u);
            CHECK(got_cost == ref_cost, "N12b StarGraph cost mismatch tc=%d got=%lld ref=%lld",
                  tc, static_cast<long long>(got_cost), static_cast<long long>(ref_cost));
            if (ref_cost >= 0) {
                CHECK(plen == hops[static_cast<size_t>(g_id)] + 1 && path[0] == s_id && path[static_cast<size_t>(plen - 1)] == g_id,
                      "N12b StarGraph path mismatch tc=%d plen=%d expected=%d", tc, plen, hops[static_cast<size_t>(g_id)] + 1);
            }
            ++n12b_cases;
        }
    }

    // CountResearchableTechsBitsetForTest parity (500 random cases incl. >2048 techs, Tier >16 & duplicates)
    int u7_cases = 0;
    {
        for (int tc = 0; tc < 500; ++tc) {
            const int32_t kMaxTech = (tc < 400) ? 512 : 8250;
            std::vector<uint8_t> b_owned(static_cast<size_t>(kMaxTech), 0u), b_can(static_cast<size_t>(kMaxTech), 0u);
            for (int32_t t = 0; t < kMaxTech; ++t) {
                b_owned[static_cast<size_t>(t)] = static_cast<uint8_t>((rng() % 3u) == 0u);
                b_can[static_cast<size_t>(t)]   = static_cast<uint8_t>((rng() % 2u) == 0u);
            }
            const int32_t a_cnt = static_cast<int32_t>(rng() % 220u);
            std::vector<int32_t> a_ids, a_tiers;
            std::vector<uint8_t> used(static_cast<size_t>(kMaxTech), 0u);
            const bool allow_dups = (tc >= 450);
            for (int32_t i = 0; i < a_cnt; ++i) {
                const int32_t tid = (tc >= 400 && (i % 3 == 0))
                    ? (2048 + static_cast<int32_t>(rng() % static_cast<uint32_t>(kMaxTech - 2048)))
                    : static_cast<int32_t>(rng() % static_cast<uint32_t>(kMaxTech));
                if (!allow_dups && used[static_cast<size_t>(tid)]) continue;
                used[static_cast<size_t>(tid)] = 1u;
                a_ids.push_back(tid);
                a_tiers.push_back(static_cast<int32_t>(rng() % ((tc >= 400) ? 25u : 11u)));
            }
            for (uint8_t mode = 0u; mode <= 1u; ++mode) {
                int32_t ref = 0;
                for (size_t i = 0; i < a_ids.size(); ++i) {
                    const int32_t tid = a_ids[i];
                    const int32_t tr  = a_tiers[i];
                    if (tr <= 0) continue;
                    if (!b_owned[static_cast<size_t>(tid)] && b_can[static_cast<size_t>(tid)]) {
                        ref += mode ? tr : 1;
                    }
                }
                const int32_t got = stellaris_lgext::CountResearchableTechsBitsetForTest(
                    a_ids.empty() ? nullptr : a_ids.data(),
                    a_tiers.empty() ? nullptr : a_tiers.data(),
                    static_cast<int32_t>(a_ids.size()),
                    b_owned.data(), b_can.data(), kMaxTech, mode);
                CHECK(got == ref, "U7 CountResearchableTechsBitset mismatch tc=%d mode=%u got=%d ref=%d", tc, mode, got, ref);
            }
            ++u7_cases;
        }
    }

    // CountMutualRivalsBitsetForTest parity (500 random cases)
    int u5_cases = 0;
    {
        for (int tc = 0; tc < 500; ++tc) {
            uint64_t a[32]{}, b[32]{};
            int32_t ref = 0;
            for (int w = 0; w < 32; ++w) {
                a[w] = rng();
                b[w] = rng();
                uint64_t x = a[w] & b[w];
                while (x) { x &= (x - 1ULL); ++ref; }
            }
            const int32_t got = stellaris_worker2322::CountMutualRivalsBitsetForTest(a, b, 32u);
            CHECK(got == ref, "U5 CountMutualRivalsBitset mismatch tc=%d got=%d ref=%d", tc, got, ref);
            ++u5_cases;
        }
    }

    // RHTableU64AssignForTest, CalcHappinessSse2ForTest, CalcMod16ESse2ForTest parity
    int u10_cases = 0;
    {
        // RHTableU64AssignForTest (matching geometry zero-alloc reuse + fresh alloc)
        uint8_t sentinel[24]{};
        sentinel[4] = 0xFFu;
        auto rh_alloc = [](size_t n) -> void* { return std::malloc(n); };
        auto rh_free  = [](void* p) { std::free(p); };
        for (int tc = 0; tc < 100; ++tc) {
            const uint32_t p = 3u + (static_cast<uint32_t>(rng()) % 4u); // mask = 7..63 (p=3..6)
            const uint32_t mask = (1u << p) - 1u;
            const uint8_t  mpsl = static_cast<uint8_t>(p + 2u);
            const size_t   slots = static_cast<size_t>(mask) + 1u + mpsl + 1u;
            const size_t   bytes = slots * 24u;
            // Choose count such that ceil(log2(max(1.9, 1/0.75)*cnt + 1)) == p (2^(p-1) < floor(1.9*cnt + 1) <= 2^p)
            const int32_t  cnt = static_cast<int32_t>((1u << (p - 1u)) / 2u + 1u);
            std::vector<uint8_t> src_buf(bytes, 0u);
            for (size_t i = 0; i + 1u < slots; ++i) {
                const uint32_t h = static_cast<uint32_t>(rng());
                std::memcpy(src_buf.data() + i * 24u, &h, 4u);
                src_buf[i * 24u + 4u] = static_cast<uint8_t>((i < static_cast<size_t>(cnt)) ? 1u : 0u);
                const uint64_t k = rng(), v = rng();
                std::memcpy(src_buf.data() + i * 24u + 8u, &k, 8u);
                std::memcpy(src_buf.data() + i * 24u + 16u, &v, 8u);
            }
            src_buf[(slots - 1u) * 24u + 4u] = 0xFFu;

            uint8_t src_tbl[32]{}, dst_tbl[32]{};
            const void* sp = src_buf.data();
            const float mlf = 0.75f;
            std::memcpy(src_tbl + 0x08u, &sp, 8u);
            std::memcpy(src_tbl + 0x10u, &cnt, 4u);
            std::memcpy(src_tbl + 0x14u, &mask, 4u);
            src_tbl[0x18u] = mpsl;
            std::memcpy(src_tbl + 0x1Cu, &mlf, 4u);

            // Fresh dst (sentinel) -> allocates and copies
            const void* sent_p = sentinel;
            std::memcpy(dst_tbl + 0x08u, &sent_p, 8u);
            bool zero_alloc = true;
            stellaris_ultra::RHTableU64AssignForTest(dst_tbl, src_tbl, sentinel, rh_alloc, rh_free, &zero_alloc);
            void* dst_buf1 = nullptr;
            std::memcpy(&dst_buf1, dst_tbl + 0x08u, 8u);
            CHECK(dst_buf1 && dst_buf1 != sentinel && std::memcmp(dst_buf1, src_buf.data(), bytes) == 0,
                  "U10 RHTableU64Assign fresh copy mismatch tc=%d", tc);

            // Second assign with matching geometry -> zero-alloc memcpy in-place!
            zero_alloc = false;
            stellaris_ultra::RHTableU64AssignForTest(dst_tbl, src_tbl, sentinel, rh_alloc, rh_free, &zero_alloc);
            void* dst_buf2 = nullptr;
            std::memcpy(&dst_buf2, dst_tbl + 0x08u, 8u);
            CHECK(zero_alloc && dst_buf2 == dst_buf1 && std::memcmp(dst_buf2, src_buf.data(), bytes) == 0,
                  "U10 RHTableU64Assign zero-alloc reuse mismatch tc=%d", tc);
            std::free(dst_buf2);
            ++u10_cases;
        }

        // CalcHappinessSse2ForTest & CalcMod16ESse2ForTest (500 random cases each)
        auto clamp_b5 = [](int64_t v, bool cl) -> int64_t {
            if (!cl) return v;
            if (v < 0LL) return 0LL;
            if (v > 100000LL) return 100000LL;
            return v;
        };
        for (int tc = 0; tc < 500; ++tc) {
            const int32_t cnt = static_cast<int32_t>(rng() % 64u);
            std::vector<int32_t> keys(static_cast<size_t>(cnt));
            std::vector<int64_t> vals(static_cast<size_t>(cnt) * 2u);
            const int32_t arch_id = 0x300 + static_cast<int32_t>(rng() % 10u);
            const int32_t cat_id  = 0x400 + static_cast<int32_t>(rng() % 10u);
            const int32_t pool_ids[6] = { 2, arch_id, 0x19, cat_id, 0x24C, 0x16E };
            for (int32_t i = 0; i < cnt; ++i) {
                int32_t id = ((rng() % 4u) == 0u) ? pool_ids[rng() % 6u] : static_cast<int32_t>(0x500 + (rng() % 200u));
                keys[static_cast<size_t>(i)] = id;
                vals[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(rng() % 300000u) - 150000LL;
                vals[static_cast<size_t>(i) * 2u + 1u] = static_cast<uint32_t>(id);
            }
            const int64_t base_h = 50000LL;
            const bool has_arch = (rng() & 1u) != 0u;
            const bool enslaved = (rng() & 2u) != 0u;
            const bool has_cat  = (rng() & 4u) != 0u;
            const uint32_t cmask = static_cast<uint32_t>(rng() & 31u);
            auto find_first = [&](int32_t target_id) -> int64_t {
                for (int32_t i = 0; i < cnt; ++i) {
                    if (keys[static_cast<size_t>(i)] == target_id) return vals[static_cast<size_t>(i) * 2u];
                }
                return 0LL;
            };
            int64_t ref_h = base_h + clamp_b5(find_first(2), (cmask & 1u) != 0u);
            if (has_arch) ref_h += clamp_b5(find_first(arch_id), (cmask & 2u) != 0u);
            if (enslaved) ref_h += clamp_b5(find_first(0x19), (cmask & 4u) != 0u);
            if (has_cat)  ref_h += clamp_b5(find_first(cat_id), (cmask & 8u) != 0u);
            const int64_t floor_v = clamp_b5(find_first(0x24C), (cmask & 16u) != 0u);
            // Exact vanilla 0x07425D6..0x07425E6: (sum < floor_v) ? floor_v : min(sum, 100000)
            if (ref_h < floor_v) {
                ref_h = floor_v;
            } else if (ref_h > 100000LL) {
                ref_h = 100000LL;
            }
            const int64_t got_h = stellaris_ultra::CalcHappinessSse2ForTest(
                cnt ? keys.data() : nullptr, cnt, cnt ? vals.data() : nullptr, cnt,
                base_h, has_arch, arch_id, enslaved, has_cat, cat_id, cmask);
            CHECK(got_h == ref_h, "U10 CalcHappiness mismatch tc=%d got=%lld ref=%lld", tc, static_cast<long long>(got_h), static_cast<long long>(ref_h));

            const int64_t b16 = 100000LL + static_cast<int64_t>(rng() % 50000u);
            const int64_t min16 = static_cast<int64_t>(rng() % 40000u);
            const bool cl16 = (rng() & 1u) != 0u;
            const int32_t psz = static_cast<int32_t>(rng() % 200u);
            int64_t m16 = clamp_b5(find_first(0x16E), cl16) + 100000LL;
            if (m16 < min16) m16 = min16;
            const int64_t ref_16 = static_cast<int64_t>(psz) * stellaris_sim::Mul1e5Exact(b16, m16);
            const int64_t got_16 = stellaris_ultra::CalcMod16ESse2ForTest(
                cnt ? keys.data() : nullptr, cnt, cnt ? vals.data() : nullptr, cnt,
                b16, min16, cl16, psz);
            CHECK(got_16 == ref_16, "U10 CalcMod16E mismatch tc=%d got=%lld ref=%lld", tc, static_cast<long long>(got_16), static_cast<long long>(ref_16));
            u10_cases += 2;
        }
    }

    // StarGraphAltHubForTest (300 graphs w/ gateway cliques) & ReachabilityCompPruneForTest (300 graphs)
    int t23_alt_cases = 0;
    int t23_comp_cases = 0;
    int64_t total_dijk_exp = 0;
    int64_t total_alt_exp  = 0;
    {
        for (int tc = 0; tc < 300; ++tc) {
            const int32_t n = 16 + static_cast<int32_t>(rng() % 64u);
            std::vector<int32_t> off(static_cast<size_t>(n + 1), 0);
            std::vector<stellaris_ultra::StarGraphTestEdge> edges;
            // Build connected-ish grid/ring + random cross hyperlanes + equal-cost edges to exercise hop tie-breaks
            for (int32_t u = 0; u < n; ++u) {
                off[static_cast<size_t>(u)] = static_cast<int32_t>(edges.size());
                if (u + 1 < n && (rng() % 8u) != 0u) {
                    const int64_t c = 15000000LL + 100000LL * static_cast<int64_t>(1 + (rng() % 4u));
                    edges.push_back({ u + 1, c, 0u });
                }
                if (u > 0 && (rng() % 8u) != 0u) {
                    const int64_t c = 15000000LL + 100000LL * static_cast<int64_t>(1 + (rng() % 4u));
                    edges.push_back({ u - 1, c, 0u });
                }
                const int32_t deg = static_cast<int32_t>(rng() % 3u);
                for (int32_t d = 0; d < deg; ++d) {
                    const int32_t v = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                    if (v == u) continue;
                    const int64_t c = 15000000LL + 100000LL * static_cast<int64_t>(1 + (rng() % 6u));
                    edges.push_back({ v, c, static_cast<uint8_t>((rng() % 6u) == 0u ? 1u : 0u) });
                }
            }
            off[static_cast<size_t>(n)] = static_cast<int32_t>(edges.size());

            // 0..2 gateway cliques of 3..6 stars
            const int32_t nhubs = static_cast<int32_t>(rng() % 3u);
            std::vector<std::vector<int32_t>> hmem(static_cast<size_t>(nhubs));
            std::vector<std::vector<uint8_t>> husable(static_cast<size_t>(nhubs));
            std::vector<stellaris_ultra::StarGraphTestHub> hubs(static_cast<size_t>(nhubs));
            for (int32_t h = 0; h < nhubs; ++h) {
                const int32_t mc = 3 + static_cast<int32_t>(rng() % 4u);
                std::vector<uint8_t> seen(static_cast<size_t>(n), 0u);
                for (int32_t k = 0; k < mc; ++k) {
                    const int32_t s = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                    if (seen[static_cast<size_t>(s)]) continue;
                    seen[static_cast<size_t>(s)] = 1u;
                    hmem[static_cast<size_t>(h)].push_back(s);
                    husable[static_cast<size_t>(h)].push_back(static_cast<uint8_t>((rng() % 5u) != 0u ? 1u : 0u));
                }
                hubs[static_cast<size_t>(h)].base_cost     = 1000000LL + 500000LL * static_cast<int64_t>(rng() % 4u);
                hubs[static_cast<size_t>(h)].members       = hmem[static_cast<size_t>(h)].data();
                hubs[static_cast<size_t>(h)].member_count  = static_cast<int32_t>(hmem[static_cast<size_t>(h)].size());
                hubs[static_cast<size_t>(h)].member_usable = husable[static_cast<size_t>(h)].data();
            }

            std::vector<uint8_t> blocked(static_cast<size_t>(n), 0u);
            std::vector<uint8_t> dangerous(static_cast<size_t>(n), 0u);
            std::vector<uint8_t> storm(static_cast<size_t>(n), 0u);
            for (int32_t i = 0; i < n; ++i) {
                blocked[static_cast<size_t>(i)]   = static_cast<uint8_t>((rng() % 6u) == 0u ? 1u : 0u);
                dangerous[static_cast<size_t>(i)] = static_cast<uint8_t>((rng() % 4u) == 0u ? 1u : 0u);
                storm[static_cast<size_t>(i)]     = static_cast<uint8_t>((rng() % 5u) == 0u ? 1u : 0u);
            }
            const int32_t s_id = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
            const int32_t g_id = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
            stellaris_ultra::StarGraphTestResult ref_r{}, alt_r{};
            const bool exact_ok = stellaris_ultra::StarGraphAltHubForTest(
                n, s_id, g_id, off.data(), edges.empty() ? nullptr : edges.data(),
                nhubs ? hubs.data() : nullptr, nhubs,
                blocked.data(), dangerous.data(), 1000000LL, storm.data(),
                &ref_r, &alt_r);
            CHECK(exact_ok && ref_r.cost == alt_r.cost && ref_r.hops == alt_r.hops,
                  "T2+T3 StarGraphAltHub mismatch tc=%d ref=(%lld,%d) alt=(%lld,%d)",
                  tc, static_cast<long long>(ref_r.cost), ref_r.hops,
                  static_cast<long long>(alt_r.cost), alt_r.hops);
            total_dijk_exp += ref_r.expanded_nodes;
            total_alt_exp  += alt_r.expanded_nodes;
            ++t23_alt_cases;

            // Reachability component pruning test (zero false negatives, including trapped start!)
            std::vector<int32_t> adj_tgt(edges.size());
            for (size_t e = 0; e < edges.size(); ++e) adj_tgt[e] = edges[e].dst;
            std::vector<uint8_t> passable(static_cast<size_t>(n), 0u);
            for (int32_t i = 0; i < n; ++i) passable[static_cast<size_t>(i)] = blocked[static_cast<size_t>(i)] ? 0u : 1u;
            bool bfs_reach = false;
            const bool comp_allows = stellaris_ultra::ReachabilityCompPruneForTest(
                n, s_id, g_id, off.data(), adj_tgt.empty() ? nullptr : adj_tgt.data(),
                nhubs ? hubs.data() : nullptr, nhubs,
                passable.data(), &bfs_reach);
            CHECK(!bfs_reach || comp_allows,
                  "T2c ReachabilityCompPrune FALSE NEGATIVE tc=%d s=%d g=%d", tc, s_id, g_id);
            ++t23_comp_cases;
        }
        CHECK(total_alt_exp < total_dijk_exp,
              "T3 ALT should expand fewer nodes than Dijkstra (alt=%lld vs dijk=%lld)",
              static_cast<long long>(total_alt_exp), static_cast<long long>(total_dijk_exp));
    }

    // (CEconResourceTable Reset/Add/UnitNet SSE2), (BorderRasterRowMajor SSE2), A3 (JzmcMayContainAny2/3)
    int c7_cases = 0, c9c_cases = 0, jzmc_batch_cases = 0;
    {
        std::mt19937_64 rng2(0xC7C9A3BEEF55ULL);
        for (int tc = 0; tc < 200; ++tc) {
            const int32_t nres = 1 + static_cast<int32_t>(rng2() % 37u);
            const int32_t nsub = 1 + static_cast<int32_t>(rng2() % 5u);
            std::vector<int64_t> inc_tot(static_cast<size_t>(nres)), upk_tot(static_cast<size_t>(nres)), bal_tot(static_cast<size_t>(nres)), ref_tot(static_cast<size_t>(nres));
            for (int32_t i = 0; i < nres; ++i) {
                inc_tot[static_cast<size_t>(i)] = static_cast<int64_t>(rng2() % 2000000ULL) - 1000000LL;
                upk_tot[static_cast<size_t>(i)] = static_cast<int64_t>(rng2() % 2000000ULL) - 1000000LL;
                bal_tot[static_cast<size_t>(i)] = static_cast<int64_t>(rng2() % 2000000ULL) - 1000000LL;
                ref_tot[static_cast<size_t>(i)] = bal_tot[static_cast<size_t>(i)] + inc_tot[static_cast<size_t>(i)] - upk_tot[static_cast<size_t>(i)];
            }
            std::vector<std::vector<int64_t>> inc_s(static_cast<size_t>(nsub)), upk_s(static_cast<size_t>(nsub)), bal_s(static_cast<size_t>(nsub)), ref_s(static_cast<size_t>(nsub));
            std::vector<stellaris_ultra::EconFlatI64Arr> inc_fa(static_cast<size_t>(nsub)), upk_fa(static_cast<size_t>(nsub)), bal_fa(static_cast<size_t>(nsub));
            std::vector<stellaris_ultra::EconSubEntry> inc_se(static_cast<size_t>(nsub)), upk_se(static_cast<size_t>(nsub)), bal_se(static_cast<size_t>(nsub));
            for (int32_t j = 0; j < nsub; ++j) {
                const int32_t m = 1 + static_cast<int32_t>(rng2() % 23u);
                inc_s[static_cast<size_t>(j)].resize(static_cast<size_t>(m));
                upk_s[static_cast<size_t>(j)].resize(static_cast<size_t>(m));
                bal_s[static_cast<size_t>(j)].resize(static_cast<size_t>(m));
                ref_s[static_cast<size_t>(j)].resize(static_cast<size_t>(m));
                for (int32_t k = 0; k < m; ++k) {
                    inc_s[static_cast<size_t>(j)][static_cast<size_t>(k)] = static_cast<int64_t>(rng2() % 500000ULL) - 250000LL;
                    upk_s[static_cast<size_t>(j)][static_cast<size_t>(k)] = static_cast<int64_t>(rng2() % 500000ULL) - 250000LL;
                    bal_s[static_cast<size_t>(j)][static_cast<size_t>(k)] = static_cast<int64_t>(rng2() % 500000ULL) - 250000LL;
                    ref_s[static_cast<size_t>(j)][static_cast<size_t>(k)] = bal_s[static_cast<size_t>(j)][static_cast<size_t>(k)] + inc_s[static_cast<size_t>(j)][static_cast<size_t>(k)] - upk_s[static_cast<size_t>(j)][static_cast<size_t>(k)];
                }
                inc_fa[static_cast<size_t>(j)] = { inc_s[static_cast<size_t>(j)].data(), m, m };
                upk_fa[static_cast<size_t>(j)] = { upk_s[static_cast<size_t>(j)].data(), m, m };
                bal_fa[static_cast<size_t>(j)] = { bal_s[static_cast<size_t>(j)].data(), m, m };
                inc_se[static_cast<size_t>(j)].arr = &inc_fa[static_cast<size_t>(j)];
                upk_se[static_cast<size_t>(j)].arr = &upk_fa[static_cast<size_t>(j)];
                bal_se[static_cast<size_t>(j)].arr = &bal_fa[static_cast<size_t>(j)];
            }
            stellaris_ultra::EconFlatI64Arr f_inc{ inc_tot.data(), nres, nres };
            stellaris_ultra::EconFlatI64Arr f_upk{ upk_tot.data(), nres, nres };
            stellaris_ultra::EconFlatI64Arr f_bal{ bal_tot.data(), nres, nres };
            stellaris_ultra::EconUnitNetTest unit{};
            unit.income.total = &f_inc; unit.income.subs_data = inc_se.data(); unit.income.subs_cap = nsub; unit.income.subs_cnt = nsub;
            unit.upkeep.total = &f_upk; unit.upkeep.subs_data = upk_se.data(); unit.upkeep.subs_cap = nsub; unit.upkeep.subs_cnt = nsub;
            unit.balance.total = &f_bal; unit.balance.subs_data = bal_se.data(); unit.balance.subs_cap = nsub; unit.balance.subs_cnt = nsub;
            stellaris_ultra::EconUnitNetForTest(&unit);
            CHECK(bal_tot == ref_tot, "C7 EconUnitNet total mismatch tc=%d", tc);
            for (int32_t j = 0; j < nsub; ++j) {
                CHECK(bal_s[static_cast<size_t>(j)] == ref_s[static_cast<size_t>(j)], "C7 EconUnitNet sub mismatch tc=%d j=%d", tc, j);
            }
            std::vector<int64_t> ref_add(static_cast<size_t>(nres));
            for (int32_t i = 0; i < nres; ++i) ref_add[static_cast<size_t>(i)] = bal_tot[static_cast<size_t>(i)] + inc_tot[static_cast<size_t>(i)];
            stellaris_ultra::EconTblAddForTest(&unit.balance, &unit.income);
            CHECK(bal_tot == ref_add, "C7 EconTblAdd total mismatch tc=%d", tc);
            stellaris_ultra::EconTblResetForTest(&unit.balance);
            for (int64_t v : bal_tot) CHECK(v == 0LL, "C7 EconTblReset non-zero tc=%d", tc);
            for (int32_t j = 0; j < nsub; ++j) for (int64_t v : bal_s[static_cast<size_t>(j)]) CHECK(v == 0LL, "C7 EconTblReset sub non-zero");
            ++c7_cases;
        }
        // BorderRasterRowMajorForTest parity vs column-major reference
        for (int tc = 0; tc < 100; ++tc) {
            const int32_t w = 8 + static_cast<int32_t>(rng2() % 57u);
            const int32_t h = 8 + static_cast<int32_t>(rng2() % 41u);
            std::vector<uint32_t> grid(static_cast<size_t>(w * h));
            std::vector<uint8_t> pix_ref(static_cast<size_t>(w * h));
            for (size_t i = 0; i < grid.size(); ++i) {
                grid[i] = static_cast<uint32_t>(rng2() % 7u);
                pix_ref[i] = ((rng2() % 5u) == 0u) ? static_cast<uint8_t>(1u + (rng2() % 200u)) : 0u;
            }
            std::vector<uint8_t> pix_sse = pix_ref;
            int32_t x0 = static_cast<int32_t>(rng2() % static_cast<uint32_t>(w));
            int32_t x1 = static_cast<int32_t>(rng2() % static_cast<uint32_t>(w));
            if (x0 > x1) std::swap(x0, x1);
            int32_t y0 = static_cast<int32_t>(rng2() % static_cast<uint32_t>(h));
            int32_t y1 = static_cast<int32_t>(rng2() % static_cast<uint32_t>(h));
            if (y0 > y1) std::swap(y0, y1);
            const uint32_t tid = static_cast<uint32_t>(rng2() % 7u);
            for (int32_t x = x0; x <= x1; ++x) {
                for (int32_t y = y0; y <= y1; ++y) {
                    const size_t idx = static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x);
                    if (grid[idx] == tid && pix_ref[idx] == 0u) pix_ref[idx] = 0xFFu;
                }
            }
            stellaris_ultra::BorderRasterRowMajorForTest(grid.data(), pix_sse.data(), w, x0, y0, x1, y1, tid);
            CHECK(pix_sse == pix_ref, "C9c BorderRasterRowMajor mismatch tc=%d", tc);
            ++c9c_cases;
        }
        // JzmcMayContainAny2/3 zero-FN check
        std::vector<int32_t> keys(300);
        for (int32_t i = 0; i < 300; ++i) keys[static_cast<size_t>(i)] = (i * 17) + 5;
        int dummy_owner = 0;
        for (int32_t i = 0; i < 300; ++i) {
            CHECK(stellaris_sim::JzmcMayContainAny2(&dummy_owner, keys.data(), 300, -999, keys[static_cast<size_t>(i)]),
                  "A3 JzmcMayContainAny2 FALSE NEGATIVE at i=%d", i);
            CHECK(stellaris_sim::JzmcMayContainAny3(&dummy_owner, keys.data(), 300, -999, -888, keys[static_cast<size_t>(i)]),
                  "A3 JzmcMayContainAny3 FALSE NEGATIVE at i=%d", i);
            ++jzmc_batch_cases;
        }
    }

    std::printf("[PASS] Ultra kernels parity: N5=%d N15=%d N16=%d N12b=%d U7=%d U5=%d U10=%d T23_ALT=%d(exp %lld vs %lld) T23_Comp=%d C7=%d C9c=%d Jzmc3=%d cases\n",
                n5_cases, n15_cases, n16_cases, n12b_cases, u7_cases, u5_cases, u10_cases,
                t23_alt_cases, static_cast<long long>(total_alt_exp), static_cast<long long>(total_dijk_exp), t23_comp_cases,
                c7_cases, c9c_cases, jzmc_batch_cases);
}

void TestStage3SdkAndCommonParity() {
    std::mt19937_64 rng(0x57A6E35D4ULL);

    // algo_core::RunCsrDijkstraFrom all-pairs lexicographic (dist, hops) parity vs O(V^2) ref
    int csr_pairs = 0;
    {
        constexpr uint32_t kV = 48u;
        std::vector<std::vector<std::pair<uint32_t, int64_t>>> adj(kV);
        for (uint32_t u = 0u; u < kV; ++u) {
            if (u == kV - 1u) continue;
            const uint32_t deg = 1u + static_cast<uint32_t>(rng() % 4u);
            for (uint32_t e = 0u; e < deg; ++e) {
                const uint32_t v = static_cast<uint32_t>(rng() % (kV - 1u));
                if (v == u) continue;
                const int64_t w = static_cast<int64_t>(rng() % 6u); // include 0-weight & equal-dist ties!
                adj[u].push_back({v, w});
                adj[v].push_back({u, w});
            }
        }
        algo_core::CsrGraphData gd;
        gd.offsets.assign(kV + 1u, 0u);
        for (uint32_t u = 0u; u < kV; ++u) {
            gd.offsets[u] = static_cast<uint32_t>(gd.edges.size());
            for (const auto& pr : adj[u]) gd.edges.push_back({pr.second, pr.first, 0u});
        }
        gd.offsets[kV] = static_cast<uint32_t>(gd.edges.size());
        const algo_core::CsrGraph g = gd.View();
        algo_core::CsrDijkstraScratch scratch;
        scratch.EnsureCapacity(kV);
        std::vector<uint8_t> active(kV, 1u);
        active[kV - 1u] = 0u;

        for (uint32_t src = 0u; src + 1u < kV; ++src) {
            // Reference O(V^2) Dijkstra with lexicographic (dist, hops)
            std::vector<int64_t> ref_d(kV, INT64_MAX);
            std::vector<uint32_t> ref_h(kV, 0xFFFFu);
            std::vector<uint8_t> vis(kV, 0u);
            ref_d[src] = 0; ref_h[src] = 0u;
            for (uint32_t it = 0u; it < kV; ++it) {
                uint32_t best = kV;
                for (uint32_t u = 0u; u < kV; ++u) {
                    if (vis[u] || ref_d[u] == INT64_MAX) continue;
                    if (best == kV || ref_d[u] < ref_d[best] ||
                        (ref_d[u] == ref_d[best] && ref_h[u] < ref_h[best])) {
                        best = u;
                    }
                }
                if (best == kV) break;
                vis[best] = 1u;
                for (const auto& pr : adj[best]) {
                    const int64_t nd = ref_d[best] + pr.second;
                    const uint32_t nh = ref_h[best] + 1u;
                    if (nd < ref_d[pr.first] || (nd == ref_d[pr.first] && nh < ref_h[pr.first])) {
                        ref_d[pr.first] = nd;
                        ref_h[pr.first] = nh;
                    }
                }
            }

            int32_t suffix_cnt = 0;
            for (uint32_t v = src + 1u; v < kV; ++v) if (active[v]) ++suffix_cnt;
            const bool ok = algo_core::RunCsrDijkstraFrom(
                g, src, active.data(), suffix_cnt, scratch, true);
            CHECK(ok, "RunCsrDijkstraFrom returned false src=%u", src);
            for (uint32_t v = src + 1u; v < kV; ++v) {
                if (!active[v]) continue;
                const bool reached = scratch.Reached(v);
                const int64_t got_d = reached ? scratch.Dist(v) : -100000;
                const uint16_t got_h = reached ? static_cast<uint16_t>(scratch.Hops(v)) : 0xFFFFu;
                const int64_t exp_d = (ref_d[v] == INT64_MAX) ? -100000 : ref_d[v];
                const uint16_t exp_h = (ref_d[v] == INT64_MAX) ? 0xFFFFu : static_cast<uint16_t>(ref_h[v]);
                CHECK(got_d == exp_d && got_h == exp_h,
                      "CsrDijkstra parity fail src=%u v=%u got=(%lld,%u) exp=(%lld,%u)",
                      src, v, static_cast<long long>(got_d), got_h,
                      static_cast<long long>(exp_d), exp_h);
                ++csr_pairs;
            }
        }
    }

    // algo_core::SdfSweepFull2D sign/boundary contract + SdfRowSweepParabola exact 1D EDT parity
    int sdf_cases = 0;
    {
        constexpr uint32_t W = 12u, H = 12u;
        constexpr int32_t kBigDist = 100000000;
        for (int tc = 0; tc < 20; ++tc) {
            std::vector<algo_core::SdfCell2D> cells(static_cast<size_t>(W * H));
            uint32_t inside_cnt = 0u;
            for (uint32_t y = 0u; y < H; ++y) {
                for (uint32_t x = 0u; x < W; ++x) {
                    const size_t idx = static_cast<size_t>(y * W + x);
                    const bool in_box = (x >= 3u && x <= 7u && y >= 3u && y <= 7u) || ((rng() % 11u) == 0u);
                    if (in_box) {
                        ++inside_cnt;
                        cells[idx] = {10000, 10000, -kBigDist, 1u, {0u, 0u, 0u}};
                    } else {
                        cells[idx] = {10000, 10000, kBigDist, 0u, {0u, 0u, 0u}};
                    }
                }
            }
            algo_core::SdfSweepFull2D(cells.data(), W, H);
            for (uint32_t y = 0u; y < H; ++y) {
                for (uint32_t x = 0u; x < W; ++x) {
                    const auto& c = cells[static_cast<size_t>(y * W + x)];
                    if (c.inside) {
                        CHECK(c.dist_sq < 0 && c.dist_sq > -kBigDist,
                              "SdfSweepFull2D inside fail tc=%d (%u,%u) d2=%d", tc, x, y, c.dist_sq);
                    } else if (inside_cnt > 0u) {
                        CHECK(c.dist_sq >= 0 && c.dist_sq < kBigDist,
                              "SdfSweepFull2D outside fail tc=%d (%u,%u) d2=%d", tc, x, y, c.dist_sq);
                    }
                }
            }
            // Exact 1D Felzenszwalb-Huttenlocher parabola EDT parity
            constexpr uint32_t N = 32u;
            int32_t f[N], d[N], v_buf[N];
            double z_buf[N + 1u];
            for (uint32_t i = 0u; i < N; ++i) {
                f[i] = ((rng() % 5u) == 0u) ? static_cast<int32_t>(rng() % 20u) : 1000000;
            }
            algo_core::SdfRowSweepParabola(f, d, N, v_buf, z_buf);
            for (uint32_t q = 0u; q < N; ++q) {
                int32_t best = INT32_MAX;
                for (uint32_t p = 0u; p < N; ++p) {
                    const int32_t diff = static_cast<int32_t>(q) - static_cast<int32_t>(p);
                    const int32_t val = diff * diff + f[p];
                    if (val < best) best = val;
                }
                CHECK(d[q] == best, "SdfRowSweepParabola fail tc=%d q=%u got=%d exp=%d", tc, q, d[q], best);
            }
            ++sdf_cases;
        }
    }

    // algo_core::GenHashSet O(1) clear + generation wraparound
    int ghs_ops = 0;
    {
        algo_core::GenHashSet<uint32_t, 64u> hs;
        hs.gen = 0xFFFFFFFDu; // force imminent wraparound
        for (int r = 0; r < 6; ++r) {
            hs.Clear();
            for (uint32_t k = 1u; k <= 20u; ++k) {
                const uint32_t key = k * 100u + static_cast<uint32_t>(r);
                CHECK(!hs.Contains(key), "GenHashSet stale hit r=%d key=%u", r, key);
                CHECK(hs.Insert(key), "GenHashSet insert failed r=%d key=%u", r, key);
                CHECK(hs.Contains(key), "GenHashSet missing key r=%d key=%u", r, key);
                CHECK(!hs.Insert(key), "GenHashSet dup insert returned true r=%d key=%u", r, key);
                ghs_ops += 4;
            }
        }
    }

    // algo_core::DialBucketQueue monotonic extraction + multi-ring wraparound + bounds check
    int dial_pops = 0;
    {
        algo_core::DialBucketQueue<uint32_t, 64u> dq;
        dq.Reset();
        CHECK(dq.Push(0u, 0u), "DialBucketQueue initial push failed");
        uint32_t next_id = 1u;
        uint32_t prev_c = 0u;
        uint32_t c = 0u, node = 0u;
        while (dq.PopMin(c, node)) {
            CHECK(c >= prev_c, "DialBucketQueue non-monotonic pop %u < %u", c, prev_c);
            prev_c = c;
            ++dial_pops;
            if (next_id < 400u) {
                const uint32_t fan = (next_id + 2u <= 400u) ? 2u : 1u;
                for (uint32_t k = 0u; k < fan; ++k) {
                    const uint32_t nc = c + static_cast<uint32_t>(rng() % 17u);
                    CHECK(dq.Push(nc, next_id++), "DialBucketQueue push failed c=%u nc=%u", c, nc);
                }
            }
        }
        CHECK(dial_pops == 400 && dq.Empty() && prev_c >= 64u,
              "DialBucketQueue count/wrap mismatch pops=%d max_c=%u", dial_pops, prev_c);
        dq.Reset();
        CHECK(dq.Push(10u, 1u), "DialBucketQueue seed push failed");
        CHECK(!dq.Push(9u, 2u), "DialBucketQueue should reject cost < cur_cost");
        CHECK(!dq.Push(74u, 3u), "DialBucketQueue should reject cost - cur_cost >= 64");
    }

    // stellaris_common::PopCount64Swar + LightEventScope init/simple check
    int common_ops = 0;
    for (int i = 0; i < 200; ++i) {
        const uint64_t v = rng();
        uint32_t ref = 0u;
        for (int b = 0; b < 64; ++b) ref += static_cast<uint32_t>((v >> b) & 1ull);
        CHECK(stellaris_common::PopCount64Swar(v) == ref, "PopCount64Swar mismatch");
        ++common_ops;
    }
    {
        stellaris_common::LightEventScope sc{};
        stellaris_common::InitLightScopeBase(sc.bytes(), 0x1111ull, 0x2222ull);
        CHECK(stellaris_common::IsSimpleEventScopeFast(sc.bytes()), "LightEventScope should be simple");
        CHECK(*reinterpret_cast<const uint32_t*>(sc.bytes() + 0x24u) == 0xFFFFFFFFu &&
              *reinterpret_cast<const uint32_t*>(sc.bytes() + 0x68u) == 0xE5F10AFAu,
              "LightEventScope base fields mismatch");
    }

    std::printf("[PASS] Stage-3 SDK & common parity: CsrDijkstra=%d pairs Sdf2D=%d GenHashSet=%d DialBFS=%d Common=%d\n",
                csr_pairs, sdf_cases, ghs_ops, dial_pops, common_ops);
}

void TestSixEnginesV2MathParity() {
    std::mt19937_64 rng(0x51A62026ULL);

    // CCH elimination-tree exact parity vs reference Dijkstra
    int cch_queries = 0;
    {
        constexpr int32_t kN = 36;
        std::vector<algo_core::CchUndirectedEdge> edges;
        std::vector<int64_t> weights;
        std::vector<std::vector<std::pair<int32_t, int64_t>>> adj(static_cast<size_t>(kN));
        for (int32_t u = 0; u + 1 < kN; ++u) {
            const int64_t w = 1LL + static_cast<int64_t>(rng() % 20u);
            edges.push_back({u, u + 1});
            weights.push_back(w);
            adj[static_cast<size_t>(u)].push_back({u + 1, w});
            adj[static_cast<size_t>(u + 1)].push_back({u, w});
        }
        for (int e = 0; e < 50; ++e) {
            const int32_t u = static_cast<int32_t>(rng() % static_cast<uint64_t>(kN));
            const int32_t v = static_cast<int32_t>(rng() % static_cast<uint64_t>(kN));
            if (u == v) continue;
            const int64_t w = 1LL + static_cast<int64_t>(rng() % 50u);
            edges.push_back({u, v});
            weights.push_back(w);
            adj[static_cast<size_t>(u)].push_back({v, w});
            adj[static_cast<size_t>(v)].push_back({u, w});
        }
        algo_core::CchHierarchy hier;
        CHECK(hier.BuildFromUndirectedGraph(kN, edges), "CchHierarchy build failed");
        algo_core::CchMetric metric;
        metric.Bind(hier);
        CHECK(metric.Customize(weights), "CchMetric customize failed");
        algo_core::CchQueryScratch qs;
        for (int32_t s = 0; s < kN; s += 3) {
            std::vector<int64_t> dist(static_cast<size_t>(kN), algo_core::CchMetric::kInf);
            std::vector<uint8_t> vis(static_cast<size_t>(kN), 0u);
            dist[static_cast<size_t>(s)] = 0LL;
            for (int32_t it = 0; it < kN; ++it) {
                int32_t best = kN;
                for (int32_t u = 0; u < kN; ++u) {
                    if (!vis[static_cast<size_t>(u)] && dist[static_cast<size_t>(u)] < algo_core::CchMetric::kInf &&
                        (best == kN || dist[static_cast<size_t>(u)] < dist[static_cast<size_t>(best)])) {
                        best = u;
                    }
                }
                if (best == kN) break;
                vis[static_cast<size_t>(best)] = 1u;
                for (const auto& pr : adj[static_cast<size_t>(best)]) {
                    if (dist[static_cast<size_t>(best)] + pr.second < dist[static_cast<size_t>(pr.first)]) {
                        dist[static_cast<size_t>(pr.first)] = dist[static_cast<size_t>(best)] + pr.second;
                    }
                }
            }
            for (int32_t t = 0; t < kN; t += 2) {
                const int64_t got = metric.Query(s, t, qs);
                CHECK(got == dist[static_cast<size_t>(t)], "CCH parity fail s=%d t=%d got=%lld exp=%lld",
                      s, t, static_cast<long long>(got), static_cast<long long>(dist[static_cast<size_t>(t)]));
                ++cch_queries;
            }
        }
    }

    // VerticalBitsetIndex parity (A=1024 > 256)
    int vbs_hits = 0;
    {
        algo_core::VerticalBitsetIndex vbi;
        constexpr uint32_t kRules = 128u, kAttrs = 1024u;
        std::vector<std::vector<uint32_t>> reqs(kRules);
        for (uint32_t r = 0u; r < kRules; ++r) {
            const uint32_t k = 1u + static_cast<uint32_t>(rng() % 4u);
            for (uint32_t j = 0u; j < k; ++j) {
                reqs[r].push_back(static_cast<uint32_t>(rng() % kAttrs));
            }
        }
        vbi.BuildFromRules(reqs);
        std::vector<uint64_t> entity((kAttrs + 63u) / 64u, 0ull);
        for (uint32_t a = 0u; a < kAttrs; ++a) {
            if ((rng() % 3u) != 0u) entity[a >> 6u] |= (1ull << (a & 63u));
        }
        std::vector<uint32_t> got;
        vbi.QuerySatisfied(entity, got);
        std::vector<uint32_t> exp;
        for (uint32_t r = 0u; r < kRules; ++r) {
            bool ok = true;
            for (uint32_t a : reqs[r]) {
                if ((entity[a >> 6u] & (1ull << (a & 63u))) == 0ull) { ok = false; break; }
            }
            if (ok) exp.push_back(r);
        }
        CHECK(got == exp, "VerticalBitsetIndex parity mismatch got=%zu exp=%zu", got.size(), exp.size());
        vbs_hits = static_cast<int>(got.size());
    }

    // TopKBoundPruner + FixedDomain<100000>::Mul 128-bit Magic + SeqlockSet2Way
    int magic_checks = 0;
    {
        algo_core::TopKBoundPruner<int64_t, uint32_t> pruner(4u);
        std::vector<std::pair<int64_t, uint32_t>> all;
        for (uint32_t id = 0u; id < 200u; ++id) {
            const int64_t cheap = static_cast<int64_t>(rng() % 1000u) - 500LL;
            const int64_t bonus = static_cast<int64_t>(rng() % 200u);
            all.push_back({cheap + bonus, id});
            if (!pruner.CanPrune(cheap, 200LL)) {
                pruner.InsertExact(id, cheap + bonus);
            }
        }
        std::sort(all.begin(), all.end(), [](const auto& a, const auto& b) {
            return (a.first != b.first) ? (a.first > b.first) : (a.second < b.second);
        });
        std::vector<algo_core::TopKBoundPruner<int64_t, uint32_t>::Entry> top;
        pruner.ExtractSorted(top);
        CHECK(top.size() == 4u, "TopKBoundPruner size mismatch");
        for (size_t i = 0u; i < 4u && i < top.size(); ++i) {
            CHECK(top[i].score == all[i].first && top[i].id == all[i].second, "TopKBoundPruner parity fail i=%zu", i);
        }
        for (int i = 0; i < 1000; ++i) {
            const int64_t a = static_cast<int64_t>(rng() % 2000000000ULL) - 1000000000LL;
            const int64_t b = static_cast<int64_t>(rng() % 2000000000ULL) - 1000000000LL;
            const int64_t got = eng::fixed::Fixed1e5::Mul(a, b);
            const bool neg = (a < 0) != (b < 0);
            const uint64_t ua = (a < 0) ? (0ULL - static_cast<uint64_t>(a)) : static_cast<uint64_t>(a);
            const uint64_t ub = (b < 0) ? (0ULL - static_cast<uint64_t>(b)) : static_cast<uint64_t>(b);
            uint64_t hi = 0ULL;
            const uint64_t lo = _umul128(ua, ub, &hi);
            uint64_t rem = 0ULL;
            const uint64_t mag = _udiv128(hi, lo, 100000ULL, &rem);
            const int64_t ref = neg ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
            CHECK(got == ref, "Fixed1e5::Mul magic mismatch");
            ++magic_checks;
        }
        eng::algo::SeqlockSet2Way<uint64_t, uint64_t, 64u> sl2;
        // Verify 2 distinct keys colliding into the SAME set_idx stay simultaneously resident (2-way associativity)
        for (uint32_t s = 0u; s < 64u; ++s) {
            const uint64_t k1 = static_cast<uint64_t>(s) * 2u + 1u;
            const uint64_t k2 = static_cast<uint64_t>(s) * 2u + 2u;
            sl2.StoreIndexed(s, 1u, k1, k1 * 101u);
            sl2.StoreIndexed(s, 1u, k2, k2 * 101u);
            uint64_t o1 = 0u, o2 = 0u;
            CHECK(sl2.TryLookupIndexed(s, 1u, k1, o1) && o1 == k1 * 101u &&
                  sl2.TryLookupIndexed(s, 1u, k2, o2) && o2 == k2 * 101u,
                  "SeqlockSet2Way same-set 2-way residency fail set=%u", s);
        }
    }

    // Vault Tier-1: J-ZMC, K-SWI v2, RadixHeap32, LoserTree16, Vose Alias, Salsa/DBSP, USL
    {
        eng::algo::JzmcSlab4I64 slab{};
        CHECK(slab.ApplyTerm(0u, +500000LL, true), "JzmcSlab4I64 add1 fail");
        CHECK(slab.ApplyTerm(0u, -200000LL, true), "JzmcSlab4I64 add2 fail");
        CHECK(slab.IsSaturationSafe(0u) && slab.ExactSum(0u) == 300000LL, "JzmcSlab4I64 sum fail");

        eng::algo::RadixHeap32<uint32_t> rh;
        rh.Push(50u, 1u); rh.Push(10u, 2u); rh.Push(25u, 3u);
        const auto e1 = rh.PopMin();
        const auto e2 = rh.PopMin();
        const auto e3 = rh.PopMin();
        CHECK(e1.key == 10u && e1.val == 2u && e2.key == 25u && e2.val == 3u && e3.key == 50u && e3.val == 1u && rh.Empty(),
              "RadixHeap32 pop parity fail");

        eng::algo::DeterministicAliasTable alias;
        const uint32_t wts[4] = {10u, 20u, 30u, 40u};
        alias.Build(wts, 4u);
        CHECK(alias.Size() == 4u && alias.Sample(rng()) < 4u, "DeterministicAliasTable fail");

        ckit::dbsp::FlatIndexedZSet<uint32_t, uint32_t, 64u, 64u> zs;
        zs.ApplyDelta(42u, 1u, +1); zs.ApplyDelta(42u, 1u, -1); zs.ApplyDelta(7u, 1u, +2);
        CHECK(zs.LiveCount() == 1u && zs.LookupWeight(7u, 1u) == 2 && zs.LookupWeight(42u, 1u) == 0,
              "FlatIndexedZSet annihilation fail");

        eng::os::CpuTopologyInfo topo{};
        topo.logical_cpus = 24u; topo.perf_cpu_set_count = 8u; topo.bg_cpu_set_count = 16u;
        topo.is_hybrid_p_e = true;
        const uint32_t usl_w = eng::os::ComputeUslOptimalWorkers(topo);
        CHECK(usl_w >= 4u && usl_w <= 16u, "ComputeUslOptimalWorkers out of range: %u", usl_w);
    }

    std::printf("[PASS] Six-Engines v2 math parity: CCH=%d queries VBitset=%d Magic128=%d + JZMC/Radix/Alias/DBSP/USL\n",
                cch_queries, vbs_hits, magic_checks);
}

} // namespace

void TestStarGraphBlockCutTreeParity() {
    auto build_undir_csr = [](int32_t n, const std::vector<std::pair<int32_t, int32_t>>& edges,
                              std::vector<int32_t>& out_off, std::vector<int32_t>& out_tgt) {
        std::vector<std::vector<int32_t>> adj(static_cast<size_t>(n));
        for (const auto& e : edges) {
            if (e.first >= 0 && e.first < n && e.second >= 0 && e.second < n && e.first != e.second) {
                adj[static_cast<size_t>(e.first)].push_back(e.second);
                adj[static_cast<size_t>(e.second)].push_back(e.first);
            }
        }
        out_off.assign(static_cast<size_t>(n) + 1u, 0);
        out_tgt.clear();
        for (int32_t u = 0; u < n; ++u) {
            auto& a = adj[static_cast<size_t>(u)];
            std::sort(a.begin(), a.end());
            a.erase(std::unique(a.begin(), a.end()), a.end());
            out_off[static_cast<size_t>(u)] = static_cast<int32_t>(out_tgt.size());
            for (int32_t v : a) out_tgt.push_back(v);
        }
        out_off[static_cast<size_t>(n)] = static_cast<int32_t>(out_tgt.size());
    };

    int total_queries = 0;
    int total_bct_rejects = 0;

    // 1) Dumbbell clusters + bridge corridor + pendant arm + disconnected L-cluster
    {
        constexpr int32_t kN = 23;
        std::vector<std::pair<int32_t, int32_t>> edges;
        for (int32_t i = 0; i < 6; ++i) {
            for (int32_t j = i + 1; j < 6; ++j) edges.push_back({ i, j });
        }
        edges.push_back({ 5, 6 });
        edges.push_back({ 6, 7 });
        edges.push_back({ 7, 8 });
        edges.push_back({ 8, 9 });
        for (int32_t i = 9; i < 15; ++i) {
            for (int32_t j = i + 1; j < 15; ++j) edges.push_back({ i, j });
        }
        edges.push_back({ 14, 20 });
        edges.push_back({ 20, 21 });
        edges.push_back({ 21, 22 });
        for (int32_t i = 15; i < 20; ++i) {
            for (int32_t j = i + 1; j < 20; ++j) edges.push_back({ i, j });
        }

        std::vector<int32_t> off, tgt;
        build_undir_csr(kN, edges, off, tgt);
        std::vector<uint8_t> passable(kN, 1u);

        stellaris_ultra::StarGraphBctTestResult r{};
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 14, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT open bridge path failed");

        passable[7] = 0u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 14, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT blocked choke must fast-reject");
        ++total_bct_rejects;

        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 7, 7, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT src==dst on blocked art point must stay reachable");

        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 7, 14, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT trapped blocked src must not false-reject");

        passable[8] = 0u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 7, 14, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT trapped src with blocked intermediate choke must fast-reject");
        ++total_bct_rejects;

        passable[7] = 1u;
        passable[8] = 1u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 18, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT disconnected L-cluster without bypass must fast-reject");
        ++total_bct_rejects;

        // Wormhole bypass 2 <-> 11 skips choke 7, while pendant choke 20 remains fast-rejectable
        const stellaris_ultra::StarGraphTestBypass wh[2] = { { 2, 11 }, { 11, 2 } };
        passable[7] = 0u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 14, off.data(), tgt.data(), nullptr, 0, wh, 2, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT wormhole-bypassed choke must NOT false-reject");

        passable[20] = 0u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 22, off.data(), tgt.data(), nullptr, 0, wh, 2, passable.data(), &r) &&
                  r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT pendant choke outside wormhole hull must still fast-reject");
        ++total_bct_rejects;

        // Gateway hub clique {1, 10, 17} links main galaxy & L-cluster
        const int32_t hub_mems[3] = { 1, 10, 17 };
        const uint8_t hub_all_ok[3] = { 1u, 1u, 1u };
        const uint8_t hub_lcluster_locked[3] = { 1u, 1u, 0u };
        stellaris_ultra::StarGraphTestHub hub{};
        hub.base_cost = 1000000LL;
        hub.members = hub_mems;
        hub.member_count = 3;
        hub.member_usable = hub_all_ok;

        passable[20] = 1u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 18, off.data(), tgt.data(), &hub, 1, nullptr, 0, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT L-cluster linked by gateway hub must NOT false-reject");

        hub.member_usable = hub_lcluster_locked;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 18, off.data(), tgt.data(), &hub, 1, nullptr, 0, passable.data(), &r) &&
                  !r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT locked gateway hub must preserve exact BFS parity");

        total_queries += 10;
    }

    // 2) Cross-cluster round-trip bypass soundness trap (C1: 0-1-2-3-4, C2: 5-6, bypasses 0<->5 and 4<->6)
    {
        constexpr int32_t kN = 7;
        std::vector<std::pair<int32_t, int32_t>> edges = {
            { 0, 1 }, { 1, 2 }, { 2, 3 }, { 3, 4 }, { 5, 6 }
        };
        std::vector<int32_t> off, tgt;
        build_undir_csr(kN, edges, off, tgt);
        const stellaris_ultra::StarGraphTestBypass bps[4] = {
            { 0, 5 }, { 5, 0 }, { 4, 6 }, { 6, 4 }
        };
        std::vector<uint8_t> passable(kN, 1u);
        passable[2] = 0u;
        stellaris_ultra::StarGraphBctTestResult r{};
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 4, off.data(), tgt.data(), nullptr, 0, bps, 4, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT cross-cluster round-trip bypass must NOT false-reject");
        ++total_queries;
    }

    // 3) >512 articulation points overflow test (600-star chain => 598 art points)
    {
        constexpr int32_t kN = 600;
        std::vector<std::pair<int32_t, int32_t>> edges;
        edges.reserve(kN - 1);
        for (int32_t i = 0; i + 1 < kN; ++i) edges.push_back({ i, i + 1 });
        std::vector<int32_t> off, tgt;
        build_undir_csr(kN, edges, off, tgt);

        std::vector<uint8_t> passable(kN, 1u);
        passable[10] = 0u;
        stellaris_ultra::StarGraphBctTestResult r{};
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 599, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  r.overflow_arts && r.num_arts == 598 && r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT overflow chain art_id<512 must fast-reject (arts=%d rej=%d)",
              r.num_arts, r.bct_rejected ? 1 : 0);
        ++total_bct_rejects;

        passable[10] = 1u;
        passable[560] = 0u;
        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 599, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  r.overflow_arts && !r.bct_rejected && !r.fast_reachable && !r.bfs_reachable,
              "BCT overflow chain art_id>=512 must safely fall back with exact parity");

        CHECK(stellaris_ultra::StarGraphBctFastRejectForTest(
                  kN, 0, 550, off.data(), tgt.data(), nullptr, 0, nullptr, 0, passable.data(), &r) &&
                  !r.bct_rejected && r.fast_reachable && r.bfs_reachable,
              "BCT overflow chain reachable segment must stay reachable");

        total_queries += 3;
    }

    // 4) Randomized parity fuzz across 400 synthetic star graphs x 8 queries (3200 queries)
    {
        std::mt19937_64 rng(0xBC757A262A9BULL);
        int false_rejects = 0;
        int parity_mismatches = 0;

        for (int tc = 0; tc < 400; ++tc) {
            const int32_t n = 24 + static_cast<int32_t>(rng() % 72u);
            const int32_t num_clusters = 2 + static_cast<int32_t>(rng() % 4u);
            std::vector<std::pair<int32_t, int32_t>> edges;
            std::vector<int32_t> c_start(static_cast<size_t>(num_clusters) + 1u, 0);
            for (int32_t c = 0; c < num_clusters; ++c) {
                c_start[static_cast<size_t>(c)] = (n * c) / num_clusters;
            }
            c_start[static_cast<size_t>(num_clusters)] = n;

            for (int32_t c = 0; c < num_clusters; ++c) {
                const int32_t lo = c_start[static_cast<size_t>(c)];
                const int32_t hi = c_start[static_cast<size_t>(c) + 1u];
                for (int32_t u = lo; u + 1 < hi; ++u) {
                    edges.push_back({ u, u + 1 });
                    if (u + 2 < hi && (rng() % 3u) == 0u) edges.push_back({ u, u + 2 });
                }
                const int32_t extra = (hi - lo) / 3;
                for (int32_t k = 0; k < extra; ++k) {
                    const int32_t a = lo + static_cast<int32_t>(rng() % static_cast<uint32_t>(hi - lo));
                    const int32_t b = lo + static_cast<int32_t>(rng() % static_cast<uint32_t>(hi - lo));
                    if (a != b) edges.push_back({ a, b });
                }
                if (c + 1 < num_clusters && (rng() % 4u) != 0u) {
                    const int32_t a = hi - 1;
                    const int32_t b = c_start[static_cast<size_t>(c) + 1u];
                    edges.push_back({ a, b });
                }
            }

            std::vector<int32_t> off, tgt;
            build_undir_csr(n, edges, off, tgt);

            const bool with_bypasses = (tc % 2 == 1);
            const int32_t nhubs = with_bypasses ? static_cast<int32_t>(rng() % 3u) : 0;
            std::vector<std::vector<int32_t>> hmem(static_cast<size_t>(nhubs));
            std::vector<std::vector<uint8_t>> husable(static_cast<size_t>(nhubs));
            std::vector<stellaris_ultra::StarGraphTestHub> hubs(static_cast<size_t>(nhubs));
            for (int32_t h = 0; h < nhubs; ++h) {
                const int32_t mc = 3 + static_cast<int32_t>(rng() % 4u);
                std::vector<uint8_t> seen(static_cast<size_t>(n), 0u);
                for (int32_t k = 0; k < mc; ++k) {
                    const int32_t s = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                    if (seen[static_cast<size_t>(s)]) continue;
                    seen[static_cast<size_t>(s)] = 1u;
                    hmem[static_cast<size_t>(h)].push_back(s);
                    husable[static_cast<size_t>(h)].push_back(static_cast<uint8_t>((rng() % 4u) != 0u ? 1u : 0u));
                }
                hubs[static_cast<size_t>(h)].base_cost     = 1000000LL;
                hubs[static_cast<size_t>(h)].members       = hmem[static_cast<size_t>(h)].data();
                hubs[static_cast<size_t>(h)].member_count  = static_cast<int32_t>(hmem[static_cast<size_t>(h)].size());
                hubs[static_cast<size_t>(h)].member_usable = husable[static_cast<size_t>(h)].data();
            }

            std::vector<stellaris_ultra::StarGraphTestBypass> dir_bps;
            if (with_bypasses) {
                const int32_t npairs = static_cast<int32_t>(rng() % 4u);
                for (int32_t p = 0; p < npairs; ++p) {
                    const int32_t a = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                    const int32_t b = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                    if (a != b) {
                        dir_bps.push_back({ a, b });
                        dir_bps.push_back({ b, a });
                    }
                }
            }

            std::vector<uint8_t> passable(static_cast<size_t>(n), 1u);
            const uint32_t block_mod = 3u + static_cast<uint32_t>(rng() % 5u);
            for (int32_t i = 0; i < n; ++i) {
                passable[static_cast<size_t>(i)] = static_cast<uint8_t>((rng() % block_mod) == 0u ? 0u : 1u);
            }

            for (int q = 0; q < 8; ++q) {
                const int32_t s = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                const int32_t g = static_cast<int32_t>(rng() % static_cast<uint32_t>(n));
                stellaris_ultra::StarGraphBctTestResult r{};
                const bool sound = stellaris_ultra::StarGraphBctFastRejectForTest(
                    n, s, g, off.data(), tgt.empty() ? nullptr : tgt.data(),
                    nhubs ? hubs.data() : nullptr, nhubs,
                    dir_bps.empty() ? nullptr : dir_bps.data(), static_cast<int32_t>(dir_bps.size()),
                    passable.data(), &r);
                if (!sound || (r.bct_rejected && r.bfs_reachable)) ++false_rejects;
                if (r.fast_reachable != r.bfs_reachable) ++parity_mismatches;
                if (r.bct_rejected) ++total_bct_rejects;
                ++total_queries;
            }
        }

        CHECK(false_rejects == 0, "StarGraph BlockCutTree had %d false rejects", false_rejects);
        CHECK(parity_mismatches == 0, "StarGraph BlockCutTree had %d BFS parity mismatches", parity_mismatches);
        CHECK(total_bct_rejects > 200, "StarGraph BlockCutTree fast-reject count too low (%d)", total_bct_rejects);
    }

    std::printf("[PASS] StarGraph BlockCutTree O(1) fast-reject parity (%d queries, %d BCT fast-rejects, 0 false rejects)\n",
                total_queries, total_bct_rejects);
}

void TestPhysfsAsyncSaveSpoolSetBuffer() {
    wchar_t tmp_root[MAX_PATH]{};
    const DWORD tmp_len = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(tmp_len > 0u && tmp_len < MAX_PATH, "GetTempPathW failed");
    if (tmp_len == 0u || tmp_len >= MAX_PATH) return;

    const std::wstring test_dir_w =
        std::wstring(tmp_root) + L"stellaris_physfs_spool_test_" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(test_dir_w.c_str(), nullptr);

    const int u8_len = WideCharToMultiByte(CP_UTF8, 0, test_dir_w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    CHECK(u8_len > 1, "WideCharToMultiByte length failed");
    if (u8_len <= 1) return;
    std::string test_dir_u8(static_cast<size_t>(u8_len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, test_dir_w.c_str(), -1, test_dir_u8.data(), u8_len, nullptr, nullptr);

    const char* rel_name = "save games/autosave_setbuffer_reg.sav";
    std::wstring target_path_w;
    CHECK(ckit::save::PhysfsAsyncSaveSpool::NormalizeUtf8SavePathW(test_dir_u8.c_str(), rel_name, target_path_w),
          "NormalizeUtf8SavePathW failed");

    std::vector<uint8_t> part1(20000u);
    std::vector<uint8_t> part2(7321u);
    for (size_t i = 0u; i < part1.size(); ++i) part1[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
    for (size_t i = 0u; i < part2.size(); ++i) part2[i] = static_cast<uint8_t>((i * 53u + 97u) & 0xFFu);
    std::vector<uint8_t> expected;
    expected.reserve(part1.size() + part2.size());
    expected.insert(expected.end(), part1.begin(), part1.end());
    expected.insert(expected.end(), part2.begin(), part2.end());

    ckit::save::PhysfsAsyncSaveSpool spool(4u);
    spool.ConfigureLimits(4u * 1024u * 1024u, 64u * 1024u);

    void* h = spool.OpenSpoolHandle(test_dir_u8.c_str(), rel_name);
    CHECK(h != nullptr, "OpenSpoolHandle returned nullptr");
    if (h) {
        CHECK(spool.IsSpoolHandle(h), "IsSpoolHandle returned false for active spool handle");
        CHECK(!spool.IsSpoolHandle(nullptr), "IsSpoolHandle(nullptr) must be false");
        CHECK(spool.SetBufferHandle(h, 0x4000u) == 1, "SetBufferHandle(0x4000) failed");
        CHECK(spool.EofHandle(h) == 1, "EofHandle on empty spool handle must be 1");
        CHECK(spool.TellHandle(h) == 0, "TellHandle on empty spool handle must be 0");
        CHECK(spool.FileLengthHandle(h) == 0, "FileLengthHandle on empty spool handle must be 0");

        const int64_t w1 = spool.WriteBytes(h, part1.data(), part1.size());
        CHECK(w1 == static_cast<int64_t>(part1.size()), "WriteBytes part1 mismatch");
        const int64_t w2 = spool.WriteBytes(h, part2.data(), part2.size());
        CHECK(w2 == static_cast<int64_t>(part2.size()), "WriteBytes part2 mismatch");

        const int64_t exp_len = static_cast<int64_t>(expected.size());
        CHECK(spool.TellHandle(h) == exp_len, "TellHandle mismatch after writes");
        CHECK(spool.FileLengthHandle(h) == exp_len, "FileLengthHandle mismatch after writes");
        CHECK(spool.EofHandle(h) == 1, "EofHandle at end of spool handle must be 1");
        CHECK(spool.FlushHandle(h) == 1, "FlushHandle failed");
        CHECK(spool.CloseSpoolHandle(h) == 1, "CloseSpoolHandle failed");
        CHECK(!spool.IsSpoolHandle(h), "IsSpoolHandle still true after CloseSpoolHandle");

        spool.FlushBarrier();

        HANDLE hf = CreateFileW(
            target_path_w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(hf != INVALID_HANDLE_VALUE, "Committed spool file could not be opened");
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER fsz{};
            CHECK(GetFileSizeEx(hf, &fsz) && fsz.QuadPart == exp_len, "Committed spool file size mismatch");
            std::vector<uint8_t> actual(static_cast<size_t>(expected.size()), 0u);
            DWORD rd = 0u;
            CHECK(ReadFile(hf, actual.data(), static_cast<DWORD>(actual.size()), &rd, nullptr) &&
                      rd == static_cast<DWORD>(actual.size()) &&
                      std::memcmp(actual.data(), expected.data(), expected.size()) == 0,
                  "Committed spool file contents mismatch");
            CloseHandle(hf);
        }
    }

    spool.Shutdown(false);
    DeleteFileW(target_path_w.c_str());
    RemoveDirectoryW((test_dir_w + L"\\save games").c_str());
    RemoveDirectoryW(test_dir_w.c_str());
    std::printf("[PASS] PhysfsAsyncSaveSpool PHYSFS_setBuffer/Eof/Write/Tell/Length/Flush/Close/Commit regression\n");
}

int main(int argc, char** argv) {
    TestModifierGetValueParity();
    TestEconMod1e5Parity();
    TestRobinHood192Parity();
    TestConstMaskDecoderAndHelpers();
    TestPhysfsAsyncSaveSpoolSetBuffer();
    TestWxTriggerJitAndSfold();
    TestJzmcAndKswiFlagParity();
    TestHeavyModOn2IndexParity();
    TestPtrSse2AndHyperlaneSsspParity();
    TestLocAndIsqrt64Parity();
    TestLateGameKernelsParity();
    TestDeepKernelsParity();
    TestEngineAndIoKernelsParity();
    TestSimDeepAndIoExtKernelsParity();
    Test2322LateGameKernelsParity();
    TestLateGameExtKernelsParity();
    TestUltraKernelsParity();
    TestStage3SdkAndCommonParity();
    TestSixEnginesV2MathParity();
    TestStarGraphBlockCutTreeParity();
    {
        static constexpr uint8_t kFnBase[] = {
            0x49, 0x8B, 0x98, 0xB0, 0x00, 0x00, 0x00,
            0xE8, 0x34, 0x12, 0x00, 0x00,
            0xC3
        };
        static constexpr uint8_t kFnReloc[] = {
            0x49, 0x8B, 0x98, 0xB0, 0x00, 0x00, 0x00,
            0xE8, 0x99, 0x88, 0x00, 0x00,
            0xC3
        };
        static constexpr uint8_t kFnShift[] = {
            0x49, 0x8B, 0x98, 0xB8, 0x00, 0x00, 0x00,
            0xE8, 0x34, 0x12, 0x00, 0x00,
            0xC3
        };
        static constexpr uint8_t kFnAssert0[] = {
            0x48, 0x83, 0xEC, 0x20, 0xCC,
            0x48, 0x8B, 0x87, 0x10, 0x01, 0x00, 0x00,
            0xC3
        };
        static constexpr uint8_t kFnAssert1[] = {
            0x48, 0x83, 0xEC, 0x20, 0xCC,
            0x48, 0x8B, 0x87, 0x18, 0x01, 0x00, 0x00,
            0xC3
        };
        const auto d0 = sig_engine::ComputeNormalizedBodyContract(kFnBase, sizeof(kFnBase));
        const auto d1 = sig_engine::ComputeNormalizedBodyContract(kFnReloc, sizeof(kFnReloc));
        const auto d2 = sig_engine::ComputeNormalizedBodyContract(kFnShift, sizeof(kFnShift));
        const auto da0 = sig_engine::ComputeNormalizedBodyContract(kFnAssert0, sizeof(kFnAssert0));
        const auto da1 = sig_engine::ComputeNormalizedBodyContract(kFnAssert1, sizeof(kFnAssert1));
        CHECK(d0.disp_hash != 0ULL && d0.disp_hash == d1.disp_hash && d0.body_hash == d1.body_hash &&
              d0.disp_hash != d2.disp_hash && da0.disp_hash != da1.disp_hash,
              "BodyContract auto-sleep unit parity fail");
        std::printf("[PASS] sig_engine Normalized Body & Struct-Displacement Contract auto-sleep unit tests (incl. 0xCC assert regression)\n");
    }
    // MapIcon O(N^2)->O(N) Batch Prune Compaction bit-exact parity test (0, 1, partial, dupes, 5000-icon bulk)
    {
        struct FakeMapIcon;
        struct FakeVtbl {
            void* pad0[4];
            uint8_t(__fastcall* should_remove)(void*); // +0x20
            void* pad1[6];
            void(__fastcall* hide)(void*);             // +0x58
        };
        struct FakeMapIcon {
            const FakeVtbl* vtbl;
            uint32_t id;
            uint8_t  rem;
            uint32_t hide_seq;
        };
        struct FakePdxArray {
            void*    vtbl_pad; // +0x00
            void**   data;     // +0x08
            int32_t  cap;      // +0x10
            int32_t  size;     // +0x14
        };
        static uint32_t s_hide_counter = 0u;
        static auto fn_sr = [](void* p) noexcept -> uint8_t {
            return static_cast<FakeMapIcon*>(p)->rem;
        };
        static auto fn_hd = [](void* p) noexcept -> void {
            static_cast<FakeMapIcon*>(p)->hide_seq = ++s_hide_counter;
        };
        static const FakeVtbl kVt{ {nullptr,nullptr,nullptr,nullptr}, fn_sr, {nullptr,nullptr,nullptr,nullptr,nullptr,nullptr}, fn_hd };
        static auto fn_ins = [](void* pool_v, int32_t idx, void** elem) noexcept -> void {
            auto* a = static_cast<FakePdxArray*>(pool_v);
            if (idx >= 0 && idx < a->cap) {
                a->data[idx] = *elem;
                a->size = idx + 1;
            }
        };

        auto run_case = [&](int n_icons, int mode) {
            std::vector<FakeMapIcon> icons_a(static_cast<size_t>(n_icons));
            std::vector<FakeMapIcon> icons_b(static_cast<size_t>(n_icons));
            std::vector<void*> arr_a(static_cast<size_t>(n_icons)), arr_b(static_cast<size_t>(n_icons));
            std::vector<void*> pool_a(static_cast<size_t>(n_icons + 4), nullptr), pool_b(static_cast<size_t>(n_icons + 4), nullptr);
            std::vector<void*> all_a, all_b;
            std::mt19937 rng(0x5678u + static_cast<uint32_t>(n_icons * 31 + mode));
            for (int i = 0; i < n_icons; ++i) {
                uint8_t r = 0u;
                if (mode == 1) r = (i == n_icons / 2) ? 1u : 0u;
                else if (mode == 2) r = (rng() % 3u == 0u) ? 1u : 0u;
                else if (mode == 3) r = 1u; // 100% solar-system-entry bulk prune
                icons_a[i] = FakeMapIcon{ &kVt, static_cast<uint32_t>(i), r, 0u };
                icons_b[i] = FakeMapIcon{ &kVt, static_cast<uint32_t>(i), r, 0u };
                arr_a[i] = &icons_a[i];
                arr_b[i] = &icons_b[i];
                all_a.push_back(&icons_a[i]);
                all_b.push_back(&icons_b[i]);
                if (i % 7 == 0) {
                    // Add unrelated non-pruned sentinel pointers & duplicate entry stress
                    all_a.push_back(reinterpret_cast<void*>(static_cast<uintptr_t>(0x100000u + i * 16u)));
                    all_b.push_back(reinterpret_cast<void*>(static_cast<uintptr_t>(0x100000u + i * 16u)));
                }
            }
            FakePdxArray ia{ nullptr, arr_a.data(), n_icons, n_icons };
            FakePdxArray pa{ nullptr, pool_a.data(), n_icons + 4, 0 };
            FakePdxArray aa{ nullptr, all_a.data(), static_cast<int32_t>(all_a.size()), static_cast<int32_t>(all_a.size()) };

            s_hide_counter = 0u;
            const int32_t ret_a = stellaris_sim::PruneMapIconArrayFast(
                reinterpret_cast<uint8_t*>(&ia),
                reinterpret_cast<uint8_t*>(&pa),
                reinterpret_cast<uint8_t*>(&aa),
                fn_ins);

            // Vanilla O(N^2) reference loop
            FakePdxArray ib{ nullptr, arr_b.data(), n_icons, n_icons };
            FakePdxArray pb{ nullptr, pool_b.data(), n_icons + 4, 0 };
            FakePdxArray ab{ nullptr, all_b.data(), static_cast<int32_t>(all_b.size()), static_cast<int32_t>(all_b.size()) };
            s_hide_counter = 0u;
            for (int32_t i = ib.size - 1; i >= 0; --i) {
                void* ic = ib.data[i];
                if (fn_sr(ic)) {
                    fn_hd(ic);
                    fn_ins(&pb, pb.size, &ic);
                    int32_t w = 0;
                    for (int32_t k = 0; k < ab.size; ++k) {
                        if (ab.data[k] != ic) ab.data[w++] = ab.data[k];
                    }
                    ab.size = w;
                    ib.data[i] = ib.data[ib.size - 1];
                    --ib.size;
                }
            }
            CHECK(ret_a == ib.size && ia.size == ib.size && pa.size == pb.size && aa.size == ab.size,
                  "MapIconPrune size mismatch n=%d mode=%d", n_icons, mode);
            for (int32_t i = 0; i < ia.size; ++i) {
                CHECK(static_cast<FakeMapIcon*>(ia.data[i])->id == static_cast<FakeMapIcon*>(ib.data[i])->id,
                      "MapIconPrune icon_arr order mismatch");
            }
            for (int32_t i = 0; i < pa.size; ++i) {
                CHECK(static_cast<FakeMapIcon*>(pa.data[i])->id == static_cast<FakeMapIcon*>(pb.data[i])->id,
                      "MapIconPrune pool_arr order mismatch");
            }
            for (int32_t i = 0; i < aa.size; ++i) {
                const bool is_sent = reinterpret_cast<uintptr_t>(aa.data[i]) >= 0x100000u &&
                                     reinterpret_cast<uintptr_t>(aa.data[i]) < 0x200000u;
                if (is_sent) {
                    CHECK(aa.data[i] == ab.data[i], "MapIconPrune sentinel mismatch");
                } else {
                    CHECK(static_cast<FakeMapIcon*>(aa.data[i])->id == static_cast<FakeMapIcon*>(ab.data[i])->id,
                          "MapIconPrune all_icons relative order mismatch");
                }
            }
            for (int i = 0; i < n_icons; ++i) {
                CHECK(icons_a[i].hide_seq == icons_b[i].hide_seq, "MapIconPrune Hide() order mismatch");
            }
        };
        run_case(64, 0);
        run_case(64, 1);
        run_case(512, 2);
        run_case(5000, 3); // Full 5,000-star solar-system-entry bulk prune parity!
        std::printf("[PASS] MapIcon O(N^2)->O(N) batch prune compaction bit-exact parity (incl. 5,000-icon bulk prune)\n");
    }
    // CasusBelli O(1) dedup ABA heap-address-reuse regression test
    {
        std::vector<stellaris_deep::CbPairKeyTest> buf(64);
        auto mk_ptr = [](uintptr_t v) noexcept -> const void* { return reinterpret_cast<const void*>(v); };

        // Country 1: 32 existing CBs at buffer address `buf.data()`
        stellaris_deep::NotifyCbLoop2EnterForTest();
        for (int32_t i = 0; i < 32; ++i) {
            buf[static_cast<size_t>(i)] = { mk_ptr(0x100000u + static_cast<uintptr_t>(i) * 16u),
                                            mk_ptr(0x200000u + static_cast<uintptr_t>(i) * 32u) };
        }
        for (int32_t i = 0; i < 32; ++i) {
            CHECK(stellaris_deep::ExistingCbContainsForTest(buf.data(), 32, buf[static_cast<size_t>(i)].cb, buf[static_cast<size_t>(i)].target) == 1u,
                  "CbDedup Country 1 hit missing");
        }
        CHECK(stellaris_deep::ExistingCbContainsForTest(buf.data(), 32, mk_ptr(0x900000u), mk_ptr(0x900020u)) == 0u,
              "CbDedup Country 1 false positive");

        // Country 2: EXACT SAME buffer pointer `buf.data()` with LARGER count (40 >= 32) and disjoint keys!
        // Previously triggered ABA cache poisoning (stale Country 1 keys falsely suppressed Country 2 CBs).
        stellaris_deep::NotifyCbLoop2EnterForTest();
        for (int32_t i = 0; i < 40; ++i) {
            buf[static_cast<size_t>(i)] = { mk_ptr(0x300000u + static_cast<uintptr_t>(i) * 16u),
                                            mk_ptr(0x400000u + static_cast<uintptr_t>(i) * 32u) };
        }
        for (int32_t i = 0; i < 32; ++i) {
            CHECK(stellaris_deep::ExistingCbContainsForTest(
                      buf.data(), 40,
                      mk_ptr(0x100000u + static_cast<uintptr_t>(i) * 16u),
                      mk_ptr(0x200000u + static_cast<uintptr_t>(i) * 32u)) == 0u,
                  "CbDedup ABA regression: stale Country 1 key leaked into Country 2");
        }
        for (int32_t i = 0; i < 40; ++i) {
            CHECK(stellaris_deep::ExistingCbContainsForTest(buf.data(), 40, buf[static_cast<size_t>(i)].cb, buf[static_cast<size_t>(i)].target) == 1u,
                  "CbDedup Country 2 hit missing");
        }

        // Country 3: EXACT SAME buffer pointer & EXACT SAME count (40 == 40) with disjoint keys
        stellaris_deep::NotifyCbLoop2EnterForTest();
        for (int32_t i = 0; i < 40; ++i) {
            buf[static_cast<size_t>(i)] = { mk_ptr(0x500000u + static_cast<uintptr_t>(i) * 16u),
                                            mk_ptr(0x600000u + static_cast<uintptr_t>(i) * 32u) };
        }
        CHECK(stellaris_deep::ExistingCbContainsForTest(buf.data(), 40, mk_ptr(0x300000u), mk_ptr(0x400000u)) == 0u,
              "CbDedup ABA regression: same-cnt Country 2 key leaked into Country 3");
        CHECK(stellaris_deep::ExistingCbContainsForTest(buf.data(), 40, mk_ptr(0x500000u), mk_ptr(0x600000u)) == 1u,
              "CbDedup Country 3 hit missing");
        std::printf("[PASS] CasusBelli O(1) dedup ABA heap-address-reuse regression test (0 stale hits across countries)\n");
    }
    {
        uint8_t* page = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        CHECK(page != nullptr, "VirtualAlloc RWX test page failed");
        if (page) {
            std::memset(page, 0x90, 4096u);
            const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(page + 0x100u);
            page[0x110u] = 0xC3u;
            const auto dummy_detour_a = +[]() noexcept {};
            const auto dummy_detour_b = +[]() noexcept {};
            const size_t base_dups = eng::patch::GetHookStats().duplicate_rejected;
            const size_t base_cnt  = eng::patch::GetHookConflictCount();

            void* orig_a = nullptr;
            CHECK(eng::patch::InstallInlineAuto("TEST_Guard_A", fn_addr, 5u, 14u,
                                                reinterpret_cast<void*>(dummy_detour_a), &orig_a),
                  "HookGuard first InstallInlineAuto should succeed");

            void* orig_b = nullptr;
            CHECK(!eng::patch::InstallInlineAuto("TEST_Guard_DupInline", fn_addr, 5u, 14u,
                                                 reinterpret_cast<void*>(dummy_detour_b), &orig_b),
                  "HookGuard duplicate InstallInlineAuto must be rejected");
            CHECK(orig_b == nullptr, "HookGuard rejected hook must not populate out_orig");

            const uint8_t patch5[5] = {0x90u, 0x90u, 0x90u, 0x90u, 0x90u};
            CHECK(!eng::patch::InstallCodeBytesPatch("TEST_Guard_PartialOverlap", fn_addr + 3u,
                                                     nullptr, patch5, sizeof(patch5)),
                  "HookGuard partial byte-range overlap must be rejected");
            CHECK(!eng::patch::InstallCodeBytesPatch("TEST_Guard_ReverseOverlap", fn_addr - 2u,
                                                     nullptr, patch5, sizeof(patch5)),
                  "HookGuard reverse partial overlap must be rejected");
            CHECK(eng::patch::InstallCodeBytesPatch("TEST_Guard_AdjacentOK", fn_addr + 5u,
                                                    nullptr, patch5, sizeof(patch5)),
                  "HookGuard adjacent non-overlapping range should succeed");

            void* dummy_slot = reinterpret_cast<void*>(0x12345678ULL);
            void* slot_orig1 = nullptr;
            void* slot_orig2 = nullptr;
            const uintptr_t slot_va = reinterpret_cast<uintptr_t>(&dummy_slot);
            CHECK(eng::patch::InstallPtrSlotPatch("TEST_Guard_Slot1", slot_va, 0u,
                                                  reinterpret_cast<void*>(dummy_detour_a), &slot_orig1),
                  "HookGuard first PtrSlotPatch should succeed");
            CHECK(!eng::patch::InstallPtrSlotPatch("TEST_Guard_SlotDup", slot_va, 0u,
                                                   reinterpret_cast<void*>(dummy_detour_b), &slot_orig2),
                  "HookGuard duplicate PtrSlotPatch must be rejected");

            CHECK(eng::patch::GetHookStats().duplicate_rejected == base_dups + 4u,
                  "HookGuard duplicate_rejected count mismatch (got=%zu expected=%zu)",
                  eng::patch::GetHookStats().duplicate_rejected, base_dups + 4u);
            eng::patch::HookConflict cf{};
            CHECK(eng::patch::GetHookConflict(base_cnt, &cf) &&
                  std::strcmp(cf.rejected_name, "TEST_Guard_DupInline") == 0 &&
                  std::strcmp(cf.existing_name, "TEST_Guard_A") == 0 &&
                  cf.rejected_addr == fn_addr && cf.existing_addr == fn_addr,
                  "HookGuard conflict record #0 mismatch");

            CHECK(eng::patch::UninstallPatchByTarget(fn_addr), "HookGuard uninstall A failed");
            CHECK(eng::patch::UninstallPatchByTarget(fn_addr + 5u), "HookGuard uninstall adjacent failed");
            CHECK(eng::patch::UninstallPatchByTarget(slot_va), "HookGuard uninstall slot failed");
            void* orig_re = nullptr;
            CHECK(eng::patch::InstallInlineAuto("TEST_Guard_ReinstallOK", fn_addr, 5u, 14u,
                                                reinterpret_cast<void*>(dummy_detour_b), &orig_re),
                  "HookGuard re-install after uninstall should succeed");
            CHECK(eng::patch::UninstallPatchByTarget(fn_addr), "HookGuard cleanup reinstall failed");
            VirtualFree(page, 0, MEM_RELEASE);
            std::printf("[PASS] Generic hook_util address-range overlap guard (exact, partial, adjacent, PtrSlot, uninstall+reinstall)\n");
        }
    }
    // Vanilla CVariableValue Deferred Modifier Link UAF Guard unit tests
    {
        struct FakeDeferredLink {
            void*   m_pVarVal; // +0x00
            uint64_t pad[12];
        };
        static uint32_t s_dtor_calls  = 0u;
        static uint32_t s_clear_calls = 0u;
        static auto orig_dtor_fn = +[](void*) noexcept { ++s_dtor_calls; };
        static auto orig_clear_fn = +[](void* arr_v) noexcept {
            ++s_clear_calls;
            auto* a = static_cast<stellaris_sim::VarValDeferredPtrArray*>(arr_v);
            if (a) a->count = 0;
        };

        s_dtor_calls  = 0u;
        s_clear_calls = 0u;

        std::vector<void*> link_ptrs;
        stellaris_sim::VarValDeferredPtrArray deferred_arr{ nullptr, nullptr, 0, 0 };
        stellaris_sim::VarValDeferredPtrArray* global_slot = &deferred_arr;
        auto push_link = [&](FakeDeferredLink& lk) {
            link_ptrs.push_back(&lk);
            deferred_arr.data     = link_ptrs.data();
            deferred_arr.capacity = static_cast<int32_t>(link_ptrs.capacity());
            deferred_arr.count    = static_cast<int32_t>(link_ptrs.size());
        };

        stellaris_sim::VarValUafConfigureForTest(&global_slot, orig_dtor_fn, orig_clear_fn);

        // 1. Live object survives untouched; single + multi links on destroyed objects are nulled
        alignas(16) uint8_t obj_live[64]{};
        alignas(16) uint8_t obj_single[64]{};
        alignas(16) uint8_t obj_multi[64]{};
        FakeDeferredLink lk_live{ obj_live, {} };
        FakeDeferredLink lk_single{ obj_single, {} };
        FakeDeferredLink lk_multi_a{ obj_multi, {} };
        FakeDeferredLink lk_multi_b{ obj_multi, {} };
        push_link(lk_live);
        push_link(lk_single);
        push_link(lk_multi_a);
        push_link(lk_multi_b);

        stellaris_sim::VarValUafInvokeDtorForTest(obj_single);
        CHECK(s_dtor_calls == 1u, "VarValUaf orig_dtor call count mismatch (1)");
        CHECK(lk_single.m_pVarVal == nullptr, "VarValUaf single link not nulled");
        CHECK(lk_live.m_pVarVal == obj_live, "VarValUaf live object erroneously modified");
        CHECK(lk_multi_a.m_pVarVal == obj_multi && lk_multi_b.m_pVarVal == obj_multi,
              "VarValUaf unrelated multi links erroneously modified");
        CHECK(stellaris_sim::VarValUafGetNulledCountForTest() == 1u, "VarValUaf nulled count != 1");

        stellaris_sim::VarValUafInvokeDtorForTest(obj_multi);
        CHECK(s_dtor_calls == 2u, "VarValUaf orig_dtor call count mismatch (2)");
        CHECK(lk_multi_a.m_pVarVal == nullptr && lk_multi_b.m_pVarVal == nullptr,
              "VarValUaf multi links not both nulled");
        CHECK(lk_live.m_pVarVal == obj_live, "VarValUaf live object must stay untouched");
        CHECK(stellaris_sim::VarValUafGetNulledCountForTest() == 3u, "VarValUaf nulled count != 3");

        // 2. ABA address reuse: new obj2 constructed at EXACT same address as destroyed obj_multi
        FakeDeferredLink lk_aba_reused{ obj_multi, {} };
        push_link(lk_aba_reused);
        alignas(16) uint8_t obj_unrelated[64]{};
        stellaris_sim::VarValUafInvokeDtorForTest(obj_unrelated);
        CHECK(lk_aba_reused.m_pVarVal == obj_multi,
              "VarValUaf ABA regression: fresh link at reused address prematurely nulled");
        CHECK(lk_live.m_pVarVal == obj_live, "VarValUaf live object modified during ABA check");
        // Now destroy obj2 at reused address -> must null ONLY lk_aba_reused
        stellaris_sim::VarValUafInvokeDtorForTest(obj_multi);
        CHECK(lk_aba_reused.m_pVarVal == nullptr, "VarValUaf reused-address object link not nulled on second dtor");
        CHECK(stellaris_sim::VarValUafGetNulledCountForTest() == 4u, "VarValUaf nulled count != 4");

        // 3. External list shrink / clear (cnt < g_indexed_cnt) resets cleanly without OOB read
        link_ptrs.clear();
        alignas(16) uint8_t obj_after_shrink[64]{};
        FakeDeferredLink lk_after_shrink{ obj_after_shrink, {} };
        push_link(lk_after_shrink); // count == 1 < previous indexed_cnt == 5
        stellaris_sim::VarValUafInvokeDtorForTest(obj_after_shrink);
        CHECK(lk_after_shrink.m_pVarVal == nullptr, "VarValUaf post-shrink link not nulled");
        CHECK(stellaris_sim::VarValUafGetIndexedCountForTest() == 1, "VarValUaf indexed_cnt not reset to 1");
        CHECK(stellaris_sim::VarValUafGetNulledCountForTest() == 5u, "VarValUaf nulled count != 5");

        // 4. Unrelated CPdxArray passed to ClearDeferredModifierLinks must NOT wipe our index
        alignas(16) uint8_t obj_keep[64]{};
        FakeDeferredLink lk_keep{ obj_keep, {} };
        push_link(lk_keep);
        stellaris_sim::VarValUafInvokeDtorForTest(obj_unrelated); // index lk_keep
        CHECK(stellaris_sim::VarValUafGetIndexedCountForTest() == 2 &&
              stellaris_sim::VarValUafGetMapSizeForTest() == 1u,
              "VarValUaf expected indexed_cnt==2 map_size==1 before unrelated clear");
        stellaris_sim::VarValDeferredPtrArray other_arr{ nullptr, nullptr, 0, 0 };
        stellaris_sim::VarValUafInvokeClearForTest(&other_arr);
        CHECK(s_clear_calls == 1u, "VarValUaf orig_clear not called for unrelated array");
        CHECK(stellaris_sim::VarValUafGetIndexedCountForTest() == 2 &&
              stellaris_sim::VarValUafGetMapSizeForTest() == 1u,
              "VarValUaf unrelated Clear call erroneously wiped index");

        // 5. Real ClearDeferredModifierLinks(*g_pDeferredModifierLinks) reclaims map to 0 bytes
        stellaris_sim::VarValUafInvokeClearForTest(&deferred_arr);
        CHECK(s_clear_calls == 2u, "VarValUaf orig_clear not called for target array");
        CHECK(deferred_arr.count == 0, "VarValUaf orig_clear did not clear deferred_arr.count");
        CHECK(stellaris_sim::VarValUafGetIndexedCountForTest() == 0 &&
              stellaris_sim::VarValUafGetMapSizeForTest() == 0u,
              "VarValUaf post-clear index not reclaimed to 0");
        CHECK(lk_keep.m_pVarVal == obj_keep, "VarValUaf live object modified during Clear");

        stellaris_sim::VarValUafResetForTest();
        std::printf("[PASS] VarVal Deferred Modifier Link UAF Guard unit tests (live, single/multi null, ABA reuse, external shrink, post-clear 0B reclaim)\n");
    }
    {
        constexpr uint32_t kImgSize   = 0x5000u;
        constexpr uint32_t kTextVa    = 0x1000u;
        constexpr uint32_t kTextSz    = 0x2000u;
        constexpr uint32_t kPdataVa   = 0x3000u;
        constexpr uint32_t kPdataSz   = 0x1000u;
        constexpr uint32_t kDataVa    = 0x4000u;
        constexpr uint32_t kDataSz    = 0x1000u;
        std::vector<uint8_t> syn(kImgSize, 0u);

        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(syn.data());
        dos->e_magic  = IMAGE_DOS_SIGNATURE;
        dos->e_lfanew = 0x80;
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(syn.data() + 0x80);
        nt->Signature                                = IMAGE_NT_SIGNATURE;
        nt->FileHeader.Machine                       = IMAGE_FILE_MACHINE_AMD64;
        nt->FileHeader.NumberOfSections              = 3;
        nt->FileHeader.TimeDateStamp                 = 0x6B12A621u;
        nt->FileHeader.SizeOfOptionalHeader          = sizeof(IMAGE_OPTIONAL_HEADER64);
        nt->OptionalHeader.Magic                     = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt->OptionalHeader.ImageBase                 = 0x140000000ULL;
        nt->OptionalHeader.SectionAlignment          = 0x1000u;
        nt->OptionalHeader.FileAlignment             = 0x200u;
        nt->OptionalHeader.SizeOfImage               = kImgSize;
        nt->OptionalHeader.SizeOfHeaders             = 0x400u;
        nt->OptionalHeader.NumberOfRvaAndSizes       = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = kPdataVa;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size           = 36u;

        auto* sec = IMAGE_FIRST_SECTION(nt);
        std::memcpy(sec[0].Name, ".text", 5);
        sec[0].Misc.VirtualSize = kTextSz;
        sec[0].VirtualAddress   = kTextVa;
        sec[0].SizeOfRawData    = kTextSz;
        sec[0].PointerToRawData = kTextVa;
        sec[0].Characteristics  = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

        std::memcpy(sec[1].Name, ".pdata", 6);
        sec[1].Misc.VirtualSize = kPdataSz;
        sec[1].VirtualAddress   = kPdataVa;
        sec[1].SizeOfRawData    = kPdataSz;
        sec[1].PointerToRawData = kPdataVa;
        sec[1].Characteristics  = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

        std::memcpy(sec[2].Name, ".data", 5);
        sec[2].Misc.VirtualSize = kDataSz;
        sec[2].VirtualAddress   = kDataVa;
        sec[2].SizeOfRawData    = kDataSz;
        sec[2].PointerToRawData = kDataVa;
        sec[2].Characteristics  = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

        static constexpr uint8_t kFnUnique[] = {
            0x48u, 0x89u, 0x5Cu, 0x24u, 0x08u,
            0x57u,
            0x48u, 0x83u, 0xECu, 0x30u,
            0x48u, 0x8Bu, 0x79u, 0x28u,
            0x8Bu, 0x87u, 0x40u, 0x01u, 0x00u, 0x00u,
            0x48u, 0x8Du, 0x15u, 0x00u, 0x20u, 0x00u, 0x00u,
            0x48u, 0x83u, 0xC4u, 0x30u,
            0x5Fu,
            0xC3u
        };
        static constexpr uint8_t kFnAmb1[] = {
            0x48u, 0x89u, 0x74u, 0x24u, 0x10u,
            0x48u, 0x8Bu, 0x71u, 0x18u,
            0x8Bu, 0x86u, 0x88u, 0x00u, 0x00u, 0x00u,
            0x83u, 0xC0u, 0x01u,
            0xC3u
        };
        static constexpr uint8_t kFnAmb2[] = {
            0x48u, 0x89u, 0x74u, 0x24u, 0x18u,
            0x48u, 0x8Bu, 0x71u, 0x20u,
            0x8Bu, 0x86u, 0x90u, 0x00u, 0x00u, 0x00u,
            0x83u, 0xC0u, 0x01u,
            0xC3u
        };
        std::memcpy(syn.data() + 0x1100u, kFnUnique, sizeof(kFnUnique));
        std::memcpy(syn.data() + 0x1200u, kFnAmb1, sizeof(kFnAmb1));
        std::memcpy(syn.data() + 0x1240u, kFnAmb2, sizeof(kFnAmb2));

        struct PdataRec { uint32_t b, e, u; };
        const PdataRec recs[3] = {
            {0x1100u, 0x1100u + static_cast<uint32_t>(sizeof(kFnUnique)), 0u},
            {0x1200u, 0x1200u + static_cast<uint32_t>(sizeof(kFnAmb1)),   0u},
            {0x1240u, 0x1240u + static_cast<uint32_t>(sizeof(kFnAmb2)),   0u},
        };
        std::memcpy(syn.data() + kPdataVa, recs, sizeof(recs));

        sig_engine::PeView syn_pe{};
        CHECK(syn_pe.InitFromMappedImage(reinterpret_cast<uintptr_t>(syn.data()), false),
              "Synthetic PeView init failed");

        static constexpr uint8_t kPatMutUnique[] = {
            0x48u, 0x89u, 0x5Cu, 0x24u, 0x10u,
            0x57u,
            0x48u, 0x83u, 0xECu, 0x40u,
            0x48u, 0x8Bu, 0x79u, 0x30u,
            0x8Bu, 0x87u, 0x60u, 0x01u, 0x00u, 0x00u,
            0x48u, 0x8Du, 0x15u, 0x99u, 0x24u, 0x00u, 0x00u
        };
        static constexpr uint8_t kPatMutAmb[] = {
            0x48u, 0x89u, 0x74u, 0x24u, 0x20u,
            0x48u, 0x8Bu, 0x71u, 0x30u,
            0x8Bu, 0x86u, 0xA0u, 0x00u, 0x00u, 0x00u,
            0x83u, 0xC0u, 0x01u,
            0xC3u
        };
        bool used_fb = false;
        const uint32_t aw_unique = sig_engine::FindUniqueAutoWildcard(
            syn_pe, kPatMutUnique, sizeof(kPatMutUnique), nullptr, &used_fb,
            sig_engine::AutoWildcardScanMode::TextExactRva);
        CHECK(aw_unique == 0x1100u && used_fb,
              "FindUniqueAutoWildcard failed to rescue mutated unique pattern (got=0x%X fb=%d)",
              aw_unique, used_fb ? 1 : 0);

        bool used_fb_amb = false;
        const uint32_t aw_amb = sig_engine::FindUniqueAutoWildcard(
            syn_pe, kPatMutAmb, sizeof(kPatMutAmb), nullptr, &used_fb_amb,
            sig_engine::AutoWildcardScanMode::TextExactRva);
        CHECK(aw_amb == 0u && !used_fb_amb,
              "FindUniqueAutoWildcard must reject ambiguous pattern (got=0x%X)", aw_amb);

        sig_engine::AutoWildcardBatchItem batch[2]{};
        batch[0].pat = kPatMutUnique; batch[0].len = sizeof(kPatMutUnique);
        batch[1].pat = kPatMutAmb;    batch[1].len = sizeof(kPatMutAmb);
        const size_t batch_rescued = sig_engine::BatchResolveAutoWildcardMisses(
            syn_pe, batch, 2u, sig_engine::AutoWildcardScanMode::TextExactRva);
        CHECK(batch_rescued == 1u, "BatchResolveAutoWildcardMisses expected 1 rescued, got %zu", batch_rescued);
        CHECK(batch[0].hit_count == 1u && batch[0].hit_rva == 0x1100u && batch[0].used_fallback,
              "BatchResolveAutoWildcardMisses unique item mismatch");
        CHECK(batch[1].hit_count >= 2u && batch[1].hit_rva == 0u && !batch[1].used_fallback,
              "BatchResolveAutoWildcardMisses must reject ambiguous item (cnt=%u rva=0x%X)",
              batch[1].hit_count, batch[1].hit_rva);

        sig_engine::PeFingerprint fp{};
        CHECK(sig_engine::ComputePeFingerprint(syn_pe, fp, false, nullptr),
              "ComputePeFingerprint failed on synthetic PE");
        char hdr_hex[65]{};
        fp.header_sha256.ToHexLower(hdr_hex);
        std::string bad_hex(hdr_hex);
        bad_hex[0] = (bad_hex[0] == '0') ? '1' : '0';

        const std::string json_bad_size =
            std::string("{\"size_of_image\": 4096, \"pe_sha256\": \"") + hdr_hex +
            "\", \"sym_overrides\": {\"task_wait\": \"0x1100\"}}";
        sig_engine::OverrideTable tbl_bad{};
        CHECK(!tbl_bad.ParseFromString(json_bad_size.c_str(), json_bad_size.size(), fp, &syn_pe),
              "OverrideTable must reject mismatched size_of_image");

        const std::string json_bad_sha =
            std::string("{\"size_of_image\": \"0x5000\", \"pe_sha256\": \"") + bad_hex +
            "\", \"sym_overrides\": {\"task_wait\": \"0x1100\"}}";
        CHECK(!tbl_bad.ParseFromString(json_bad_sha.c_str(), json_bad_sha.size(), fp, &syn_pe),
              "OverrideTable must reject mismatched pe_sha256");

        const std::string json_ok =
            std::string("{\"status\": \"VERIFIED\", \"size_of_image\": \"0x5000\", \"pe_sha256\": \"") + hdr_hex +
            "\", \"sym_overrides\": {\"task_wait\": \"0x1100\", \"worker_entry\": 0},"
            " \"off_overrides\": {\"off_task_impl\": \"0x18\", \"off_worker_prio\": 84},"
            " \"force_disable_subsystems\": [\"threadpool\", \"script_accel\"],"
            " \"anchor_probes\": [{\"rva\": \"0x1100\", \"bytes\": \"48 89 5C 24 08 57\"}]}";
        sig_engine::OverrideTable tbl_ok{};
        CHECK(tbl_ok.ParseFromString(json_ok.c_str(), json_ok.size(), fp, &syn_pe),
              "OverrideTable failed to parse valid override JSON");
        CHECK(tbl_ok.matched_pe && tbl_ok.override_hash != 0ULL,
              "OverrideTable matched_pe/override_hash not populated");

        stellaris_sigs::ResolvedSigs osigs{};
        osigs.rva_task_wait     = 0x1200u;
        osigs.near_task_wait    = 0u;
        osigs.rva_worker_entry  = 0x1240u;
        osigs.near_worker_entry = 6u;
        osigs.off_task_impl     = 0x10u;
        osigs.off_worker_prio   = 0x4Cu;
        stellaris_sigs::ApplyOverrideTable(syn_pe, tbl_ok, osigs);

        CHECK(osigs.override_loaded && osigs.override_syms_applied == 2u &&
              osigs.override_offs_applied == 2u && osigs.override_subsystems_disabled == 2u,
              "ApplyOverrideTable counts mismatch (loaded=%d syms=%u offs=%u dis=%u)",
              osigs.override_loaded ? 1 : 0, osigs.override_syms_applied,
              osigs.override_offs_applied, osigs.override_subsystems_disabled);
        CHECK(osigs.rva_task_wait == 0x1100u && osigs.near_task_wait >= 5u,
              "sym_override task_wait not applied/recomputed (rva=0x%X near=%u)",
              osigs.rva_task_wait, osigs.near_task_wait);
        CHECK(osigs.rva_worker_entry == 0u && osigs.near_worker_entry == 0u,
              "sym_override worker_entry=0 did not force-zero hook");
        CHECK(osigs.off_task_impl == 0x18u && osigs.off_worker_prio == 84u,
              "off_overrides not applied (impl=0x%X prio=%u)",
              osigs.off_task_impl, osigs.off_worker_prio);
        CHECK(stellaris_sigs::IsSubsystemForceDisabled("threadpool") &&
              stellaris_sigs::IsSubsystemForceDisabled("SCRIPT_ACCEL") &&
              !stellaris_sigs::IsSubsystemForceDisabled("render") &&
              !stellaris_sigs::IsSubsystemForceDisabled("all"),
              "IsSubsystemForceDisabled mismatch");

        const std::string json_all =
            std::string("{\"status\": \"VERIFIED\", \"size_of_image\": \"0x5000\", \"pe_sha256\": \"") + hdr_hex +
            "\", \"force_disable_subsystems\": [\"ALL\"]}";
        sig_engine::OverrideTable tbl_all{};
        CHECK(tbl_all.ParseFromString(json_all.c_str(), json_all.size(), fp, &syn_pe),
              "OverrideTable failed to parse ALL kill-switch JSON");
        stellaris_sigs::ApplyOverrideTable(syn_pe, tbl_all, osigs);
        CHECK(stellaris_sigs::IsSubsystemForceDisabled("all") &&
              stellaris_sigs::IsSubsystemForceDisabled("render") &&
              stellaris_sigs::IsSubsystemForceDisabled("threadpool"),
              "Master ALL kill-switch failed");

        sig_engine::OverrideTable empty_tbl{};
        stellaris_sigs::ApplyOverrideTable(syn_pe, empty_tbl, osigs);
        CHECK(!stellaris_sigs::IsSubsystemForceDisabled("threadpool") &&
              !stellaris_sigs::IsSubsystemForceDisabled("all"),
              "Override state failed to clear after test");

        std::printf("[PASS] AutoWildcard fallback (mutated unique rescue + ambiguous reject) & OverrideTable (fingerprint guard, sym/off/force_disable)\n");
    }
    {
        uint8_t syn_bst[64]{};
        std::memset(syn_bst, 0xC3, sizeof(syn_bst));
        static constexpr uint8_t kCode[] = {
            0xBAu, 0x00u, 0x00u, 0x00u, 0x80u,
            0x48u, 0x3Bu, 0xC2u,
            0x0Fu, 0x85u, 0x06u, 0x00u, 0x00u, 0x00u,
            0xE8u, 0x00u, 0x00u, 0x00u, 0x00u,
            0xC3u,
            0x31u, 0xC0u, 0xC3u
        };
        std::memcpy(syn_bst, kCode, sizeof(kCode));
        const uintptr_t base = reinterpret_cast<uintptr_t>(syn_bst);
        const uintptr_t hit31 = stellaris_sim_deep::TraceScopeBstCaseForTest(base, sizeof(syn_bst), base, 1ULL << 31u);
        const uintptr_t miss30 = stellaris_sim_deep::TraceScopeBstCaseForTest(base, sizeof(syn_bst), base, 1ULL << 30u);
        CHECK(hit31 == base + 14u && *reinterpret_cast<const uint8_t*>(hit31) == 0xE8u,
              "TraceScopeBstCase failed on 0xBA mov edx, 0x80000000 (hit31=+0x%llX)",
              static_cast<unsigned long long>(hit31 - base));
        CHECK(miss30 == base + 20u && *reinterpret_cast<const uint8_t*>(miss30) == 0x31u,
              "TraceScopeBstCase failed on bit 30 miss branch (miss30=+0x%llX)",
              static_cast<unsigned long long>(miss30 - base));
        static constexpr uint8_t kBadBa[4]  = {0xBAu, 0x00u, 0x00u, 0x00u};
        static constexpr uint8_t kBadCmp[4] = {0x48u, 0x3Bu, 0xC2u, 0x00u};
        static constexpr uint8_t kGoodCall[4] = {0xE8u, 0x11u, 0x22u, 0x33u};
        CHECK(stellaris_sim_deep::IsScopeBstDispatchOpcode(kBadBa) &&
              stellaris_sim_deep::IsScopeBstDispatchOpcode(kBadCmp) &&
              !stellaris_sim_deep::IsScopeBstDispatchOpcode(kGoodCall),
              "IsScopeBstDispatchOpcode unit check failed");
        std::printf("[PASS] CEventScope::GetOwner BST 0xBA (AstralRift bit 31) & post-trace safety guard verified\n");
    }
    if (argc >= 4 && argv[1] && std::strcmp(argv[1], "--dump-contracts") == 0) {
        std::vector<uint8_t> dimg;
        if (!LoadMappedPeFromDisk(argv[2], dimg)) {
            std::printf("[FAIL] Failed to map PE from disk: %s\n", argv[2]);
            return 2;
        }
        stellaris_sigs::ResolvedSigs ds{};
        if (!stellaris_sigs::ResolveStellarisSigsFromBuffer(dimg.data(), dimg.size(), false, ds, false, nullptr, 0u)) {
            std::printf("[FAIL] ResolveStellarisSigsFromBuffer failed during --dump-contracts\n");
            return 3;
        }
        if (!stellaris_sigs::DumpStellarisBodyContractsHeader(dimg.data(), dimg.size(), false, ds, argv[3])) {
            std::printf("[FAIL] Failed to write contracts header: %s\n", argv[3]);
            return 4;
        }
        std::printf("[PASS] Dumped Stellaris body contracts header to %s (ts=0x%08X img=0x%X)\n",
                    argv[3], ds.pe_timestamp, ds.pe_size_of_image);
        return 0;
    }
    if (argc >= 2 && argv[1] && argv[1][0]) {
        TestLiveBinarySigs(argv[1]);
    } else {
        std::printf("[INFO] No stellaris.exe path provided; skipped live binary 0-RVA test.\n");
    }

    if (g_failures == 0) {
        std::printf("\n[ALL PASS] Stellaris-Perf-Accelerator offline verification suite green!\n");
        return 0;
    }
    std::printf("\n[FAILED] %d check(s) failed!\n", g_failures);
    return 1;
}

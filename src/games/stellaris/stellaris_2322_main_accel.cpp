#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <emmintrin.h>
#include "stellaris_2322_main_accel.h"
#include "stellaris_common.h"
#include "stellaris_frame_gov.h"
#include "stellaris_sim_accel.h"
#include "stellaris_sigs.h"
#include "fast_primitives.h"
#include "hook_util.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <new>
#include <vector>

namespace stellaris_main2322 {

namespace {

Main2322Stats g_stats{};
std::atomic<bool> g_shutting_down{false};

__forceinline bool AppendRel32Jmp(uint8_t*& p, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jmp(p, target)) return false;
    p += 5u;
    return true;
}

__forceinline bool AppendRel32Jcc(uint8_t*& p, uint8_t cc2, uintptr_t target) noexcept {
    if (!perf_hook::EmitRel32Jcc(p, cc2, target)) return false;
    p += 6u;
    return true;
}

__forceinline const uint8_t* ResolvePoolObjSlot(const uint8_t* const* pool_slot,
                                                const uint8_t* const* null_slot,
                                                uint32_t id,
                                                uint32_t gen_off) noexcept {
    return stellaris_common::ResolvePoolObj(reinterpret_cast<uintptr_t>(pool_slot),
                                            id,
                                            gen_off,
                                            reinterpret_cast<uintptr_t>(null_slot));
}

// CGuiObject::IsParentVisible (0x01DFE100) + CGui::RenderNode (0x01DC2DA0)
// + EffectButton Loop (0x003CF656) + CButtonEffect::Potential (0x00930DF0)
uintptr_t g_gui_is_vis_va   = 0u;
uintptr_t g_gui_shd_rnd_va  = 0u;
uintptr_t g_icf_ret_true_va = 0u;

using FnGuiBoolVfn   = uint8_t(__fastcall*)(const uint8_t* node);
using FnGuiParentVfn = const uint8_t*(__fastcall*)(const uint8_t* btn);
using FnEffBtnUpdate = void(__fastcall*)(const uint8_t* btn);
using FnBtnEffPot    = uint8_t(__fastcall*)(const uint8_t* self, void* scope);

FnGuiBoolVfn   g_orig_is_parent_vis = nullptr;
FnEffBtnUpdate g_fn_effbtn_update   = nullptr;
FnBtnEffPot    g_orig_btneff_pot    = nullptr;

const uint8_t* const* const* g_effbtn_arr_slot = nullptr;
const int32_t*               g_effbtn_cnt_slot = nullptr;

__forceinline uint8_t EvalIsVisibleFast(const uint8_t* node) noexcept {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(node);
    const uintptr_t fn = *reinterpret_cast<const uintptr_t*>(vt + 0x2B8u);
    if (fn == g_gui_is_vis_va)   return *(node + 0x108u);
    if (fn == g_icf_ret_true_va) return 1u;
    return reinterpret_cast<FnGuiBoolVfn>(fn)(node);
}

__declspec(noinline) static uint8_t IsParentVisibleLoopSlow(const uint8_t* cur, int32_t start_depth) noexcept {
    for (int32_t depth = start_depth; cur != nullptr && depth < 100; ++depth) {
        const uint8_t* next = *reinterpret_cast<const uint8_t* const*>(cur + 0x90u);
        if (next) {
            _mm_prefetch(reinterpret_cast<const char*>(next), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(next + 0x100u), _MM_HINT_T0);
        }
        if (EvalIsVisibleFast(cur) == 0u) return 0u;
        cur = next;
    }
    return 1u;
}

uint8_t __fastcall DetourIsParentVisible(const uint8_t* obj) {
    const uint8_t* par = *reinterpret_cast<const uint8_t* const*>(obj + 0x90u);
    if (!par) return 1u;
    // Shrink-wrapped hop 0: zero-frame leaf check on immediate parent before entering loop
    const uintptr_t pvt = *reinterpret_cast<const uintptr_t*>(par);
    const uintptr_t pfn = *reinterpret_cast<const uintptr_t*>(pvt + 0x2B8u);
    if (pfn == g_gui_is_vis_va) {
        if (*(par + 0x108u) == 0u) return 0u;
        const uint8_t* gp = *reinterpret_cast<const uint8_t* const*>(par + 0x90u);
        if (!gp) return 1u;
        return IsParentVisibleLoopSlow(gp, 1);
    }
    if (pfn == g_icf_ret_true_va) {
        const uint8_t* gp = *reinterpret_cast<const uint8_t* const*>(par + 0x90u);
        if (!gp) return 1u;
        return IsParentVisibleLoopSlow(gp, 1);
    }
    return IsParentVisibleLoopSlow(par, 0);
}

// CGui::RenderNode loop-head check (called from tiny stub at 0x01DC2DA0)
// Returns (r13b << 8) | self_vis
uint32_t __fastcall HelperRenderNodeFlags(const uint8_t* node) noexcept {
    const uint8_t* next = *reinterpret_cast<const uint8_t* const*>(node + 0x78u);
    if (next) {
        _mm_prefetch(reinterpret_cast<const char*>(next), _MM_HINT_T0);
        _mm_prefetch(reinterpret_cast<const char*>(next + 0xB8u), _MM_HINT_T0);
    }
    const uintptr_t vt   = *reinterpret_cast<const uintptr_t*>(node);
    const uintptr_t fn78 = *reinterpret_cast<const uintptr_t*>(vt + 0x78u);
    const uint8_t self_vis = (fn78 == g_gui_shd_rnd_va)
        ? *(node + 0xB9u)
        : reinterpret_cast<FnGuiBoolVfn>(fn78)(node);
    uint8_t has_vis_child = 0u;
    if (*reinterpret_cast<const void* const*>(node + 0x80u) != nullptr) {
        const uintptr_t fn2b8 = *reinterpret_cast<const uintptr_t*>(vt + 0x2B8u);
        if (fn2b8 == g_gui_is_vis_va)        has_vis_child = (*(node + 0x108u) != 0u) ? 1u : 0u;
        else if (fn2b8 == g_icf_ret_true_va) has_vis_child = 1u;
        else                                 has_vis_child = (reinterpret_cast<FnGuiBoolVfn>(fn2b8)(node) != 0u) ? 1u : 0u;
    }
    return static_cast<uint32_t>(self_vis) | (static_cast<uint32_t>(has_vis_child) << 8u);
}

bool InstallRenderNodeDevirtStub(uintptr_t site_addr, uintptr_t draw_tgt, uintptr_t skip_tgt) {
    static constexpr uint8_t kExp[9] = { 0x48u, 0x8Bu, 0x03u, 0x48u, 0x8Bu, 0xCBu, 0xFFu, 0x50u, 0x78u };
    uint8_t orig[9]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 256u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // ABI at site_addr (0x1DCBD00): all volatile GPRs dead, rbx = node (preserved).
    // Output at draw_tgt: [rsp+0x40] = self_vis, cl = self_vis, r13b = has_vis_child.

    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0x13u;
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &g_gui_shd_rnd_va, 8u); p += 8u;
    *p++ = 0x48u; *p++ = 0x39u; *p++ = 0x42u; *p++ = 0x78u;
    *p++ = 0x0Fu; *p++ = 0x85u;
    uint8_t* patch_slow1 = p; p += 4u;

    *p++ = 0x0Fu; *p++ = 0xB6u; *p++ = 0x83u;
    *p++ = 0xB9u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xBBu;
    *p++ = 0x80u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x75u;
    uint8_t* patch_nonleaf = p++;

    *p++ = 0x45u; *p++ = 0x31u; *p++ = 0xEDu;
    *p++ = 0x84u; *p++ = 0xC0u;
    if (!AppendRel32Jcc(p, 0x84u, skip_tgt)) return false;
    *p++ = 0x88u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x40u;
    *p++ = 0x89u; *p++ = 0xC1u;
    if (!AppendRel32Jmp(p, draw_tgt)) return false;

    *patch_nonleaf = static_cast<uint8_t>(static_cast<int8_t>(p - (patch_nonleaf + 1)));
    *p++ = 0x4Cu; *p++ = 0x8Bu; *p++ = 0x82u;
    *p++ = 0xB8u; *p++ = 0x02u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0x49u; *p++ = 0xB9u;
    std::memcpy(p, &g_gui_is_vis_va, 8u); p += 8u;
    *p++ = 0x4Du; *p++ = 0x39u; *p++ = 0xC8u;
    *p++ = 0x75u;
    uint8_t* patch_ret_true = p++;
    *p++ = 0x44u; *p++ = 0x8Au; *p++ = 0xABu;
    *p++ = 0x08u; *p++ = 0x01u; *p++ = 0x00u; *p++ = 0x00u;
    *p++ = 0xEBu;
    uint8_t* patch_check_vis = p++;

    *patch_ret_true = static_cast<uint8_t>(static_cast<int8_t>(p - (patch_ret_true + 1)));
    *p++ = 0x49u; *p++ = 0xB9u;
    std::memcpy(p, &g_icf_ret_true_va, 8u); p += 8u;
    *p++ = 0x4Du; *p++ = 0x39u; *p++ = 0xC8u;
    *p++ = 0x0Fu; *p++ = 0x85u;
    uint8_t* patch_slow2 = p; p += 4u;
    *p++ = 0x41u; *p++ = 0xB5u; *p++ = 0x01u;

    *patch_check_vis = static_cast<uint8_t>(static_cast<int8_t>(p - (patch_check_vis + 1)));
    *p++ = 0x88u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x40u;
    *p++ = 0x89u; *p++ = 0xC1u;
    *p++ = 0x84u; *p++ = 0xC0u;
    if (!AppendRel32Jcc(p, 0x85u, draw_tgt)) return false;
    *p++ = 0x45u; *p++ = 0x84u; *p++ = 0xEDu;
    if (!AppendRel32Jcc(p, 0x84u, skip_tgt)) return false;
    if (!AppendRel32Jmp(p, draw_tgt)) return false;

    const int32_t rel_slow1 = static_cast<int32_t>(p - (patch_slow1 + 4));
    const int32_t rel_slow2 = static_cast<int32_t>(p - (patch_slow2 + 4));
    std::memcpy(patch_slow1, &rel_slow1, 4u);
    std::memcpy(patch_slow2, &rel_slow2, 4u);

    // Stack at site_addr is already 16B-aligned with 0x20+ shadow space!
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xCBu;
    const uintptr_t fn = reinterpret_cast<uintptr_t>(&HelperRenderNodeFlags);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    *p++ = 0x88u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x40u;
    *p++ = 0x0Fu; *p++ = 0xB6u; *p++ = 0xC8u;
    *p++ = 0xC1u; *p++ = 0xE8u; *p++ = 0x08u;
    *p++ = 0x41u; *p++ = 0x88u; *p++ = 0xC5u;
    *p++ = 0x84u; *p++ = 0xC9u;
    if (!AppendRel32Jcc(p, 0x85u, draw_tgt)) return false;
    *p++ = 0x45u; *p++ = 0x84u; *p++ = 0xEDu;
    if (!AppendRel32Jcc(p, 0x84u, skip_tgt)) return false;
    if (!AppendRel32Jmp(p, draw_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_M4_RenderNodeDevirt", site_addr, orig, sizeof(orig), stub);
}

// EffectButton loop (0x003CF656..0x003CF695)
struct FalseParentSlot {
    const uint8_t* ptr = nullptr;
    uint32_t       gen = 0u;
};
FalseParentSlot g_false_par_cache[256]{};
uint32_t        g_false_par_gen = 1u;
alignas(64) std::atomic<uint32_t> g_false_par_session_gen{1u};
uint32_t        g_false_par_seen_sess = 1u;

void __fastcall HelperRunEffectButtonsLoop() noexcept {
    if (stellaris_frame::IsSkippingVisualFrame()) {
        return; // Pure UI presentation: zero sim side effects on decoupled Speed-5 frames!
    }
    if (!g_effbtn_cnt_slot || !g_effbtn_arr_slot || !g_fn_effbtn_update) return;
    const int64_t cnt = static_cast<int64_t>(*g_effbtn_cnt_slot);
    if (cnt <= 0) return;

    const uint32_t cur_sess = g_false_par_session_gen.load(std::memory_order_acquire);
    if (cur_sess != g_false_par_seen_sess) {
        std::memset(g_false_par_cache, 0, sizeof(g_false_par_cache));
        g_false_par_gen = 1u;
        g_false_par_seen_sess = cur_sess;
    } else if (++g_false_par_gen == 0u) {
        std::memset(g_false_par_cache, 0, sizeof(g_false_par_cache));
        g_false_par_gen = 1u;
    }

    for (int64_t i = 0; i < cnt; ++i) {
        const uint8_t* const* arr = *g_effbtn_arr_slot;
        const uint8_t* btn = arr[i];
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(btn);
        const uint8_t* par = (*reinterpret_cast<const FnGuiParentVfn*>(vt + 0x390u))(btn);

        const uint32_t h = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(par) >> 5u) ^
                                                 (reinterpret_cast<uintptr_t>(par) >> 13u)) & 255u;
        auto& sl = g_false_par_cache[h];
        if (sl.gen == g_false_par_gen && sl.ptr == par) {
            continue;
        }
        const uint8_t vis = g_gui_is_vis_va ? DetourIsParentVisible(par) : g_orig_is_parent_vis(par);
        if (vis == 0u) {
            sl.ptr = par;
            sl.gen = g_false_par_gen;
            continue;
        }
        // Any visible button update could toggle UI visibility -> invalidate false-parent memo immediately!
        if (++g_false_par_gen == 0u) {
            std::memset(g_false_par_cache, 0, sizeof(g_false_par_cache));
            g_false_par_gen = 1u;
        }
        g_fn_effbtn_update(btn);
    }
}

bool InstallEffBtnLoopStub(uintptr_t site_addr, uintptr_t done_tgt) {
    uint8_t orig[12]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0x4Cu || orig[1] != 0x63u || orig[2] != 0x3Du ||
        orig[7] != 0x4Du || orig[8] != 0x85u || orig[9] != 0xFFu || orig[10] != 0x7Eu) {
        return false;
    }
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // Preserve stack alignment (at 0x03CF656 we are inside 0x03CECA0 with shadow space ready)
    const uintptr_t fn = reinterpret_cast<uintptr_t>(&HelperRunEffectButtonsLoop);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_M2_EffBtnLoop", site_addr, orig, sizeof(orig), stub);
}

uint8_t __fastcall DetourButtonEffectPotential(const uint8_t* self, void* scope) {
    if (!self || !scope || !stellaris_sim::IsScriptProfilerOffExport()) {
        return g_orig_btneff_pot(self, scope);
    }
    if (*(self + 0x71u) != 0u) return 0u;
    return stellaris_sim::FastEvalChildDirect(const_cast<uint8_t*>(self + 0x80u), scope);
}

// CGuiObject::UpdatePosition (0x01DE8840)
// 100% IEEE-754 bit-exact baseline-SSE2 STLF-free update + iterative DFS
using FnGuiUpdatePos = void(__fastcall*)(uint8_t* obj, uint64_t parent_pos_packed, uint32_t stamp);
FnGuiUpdatePos g_orig_gui_update_pos = nullptr;

struct GuiPosFrame {
    uint8_t* next_sibling;
    uint64_t parent_bits;
};

__declspec(noinline) static void GuiUpdatePositionSubtree(uint8_t* cur,
                                                          uint64_t parent_bits,
                                                          uint32_t stamp) noexcept {
    GuiPosFrame stk[64];
    uint32_t sp = 0u;
    __m128 parent_v = _mm_castsi128_ps(_mm_cvtsi64_si128(static_cast<int64_t>(parent_bits)));

    for (;;) {
        uint8_t* const next_sib = *reinterpret_cast<uint8_t* const*>(cur + 0x78u);
        if (next_sib) {
            _mm_prefetch(reinterpret_cast<const char*>(next_sib + 0x58u), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(next_sib + 0xB8u), _MM_HINT_T0);
        }

        bool needs_update = (cur[0xBAu] != 0u);
        if (!needs_update) {
            const __m128 cached_v = _mm_castsi128_ps(
                _mm_loadl_epi64(reinterpret_cast<const __m128i*>(cur + 0x58u)));
            needs_update = ((_mm_movemask_ps(_mm_cmpeq_ps(parent_v, cached_v)) & 3) != 3);
        }

        if (needs_update) {
            uint8_t* const first_child = *reinterpret_cast<uint8_t* const*>(cur + 0x80u);
            if (first_child) {
                _mm_prefetch(reinterpret_cast<const char*>(first_child + 0x58u), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(first_child + 0xA0u), _MM_HINT_T0);
            }

            const __m128 local_v = _mm_castsi128_ps(
                _mm_loadl_epi64(reinterpret_cast<const __m128i*>(cur + 0x60u)));
            const __m128 new_v = _mm_add_ps(local_v, parent_v);

            cur[0xBAu] = 0u;
            _mm_storel_epi64(reinterpret_cast<__m128i*>(cur + 0x58u), _mm_castps_si128(parent_v));
            _mm_storel_epi64(reinterpret_cast<__m128i*>(cur + 0x68u), _mm_castps_si128(new_v));

            if (first_child) {
                const uint32_t prev_stamp = *reinterpret_cast<const uint32_t*>(first_child + 0xA0u);
                if (prev_stamp == 0u || prev_stamp != stamp) {
                    *reinterpret_cast<uint32_t*>(first_child + 0xA0u) = stamp;
                    const uint64_t new_bits = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_castps_si128(new_v)));
                    if (next_sib) {
                        if (sp < 64u) {
                            stk[sp].next_sibling = next_sib;
                            stk[sp].parent_bits  = parent_bits;
                            ++sp;
                            cur         = first_child;
                            parent_bits = new_bits;
                            parent_v    = new_v;
                            continue;
                        }
                        // Depth >= 64 overflow: recurse safely on first_child's sibling chain
                        GuiUpdatePositionSubtree(first_child, new_bits, stamp);
                    } else {
                        // Tail-call descent: zero stack push when no sibling remains
                        cur         = first_child;
                        parent_bits = new_bits;
                        parent_v    = new_v;
                        continue;
                    }
                }
            }
        }

        if (next_sib) {
            cur = next_sib;
            continue;
        }
        if (sp == 0u) {
            return;
        }
        --sp;
        cur         = stk[sp].next_sibling;
        parent_bits = stk[sp].parent_bits;
        parent_v    = _mm_castsi128_ps(_mm_cvtsi64_si128(static_cast<int64_t>(parent_bits)));
    }
}

void __fastcall DetourGuiUpdatePosition(uint8_t* obj, uint64_t parent_pos_packed, uint32_t stamp) noexcept {
    if (!obj) return;
    const __m128 parent_v = _mm_castsi128_ps(_mm_cvtsi64_si128(static_cast<int64_t>(parent_pos_packed)));
    if (obj[0xBAu] == 0u) {
        const __m128 cached_v = _mm_castsi128_ps(
            _mm_loadl_epi64(reinterpret_cast<const __m128i*>(obj + 0x58u)));
        if ((_mm_movemask_ps(_mm_cmpeq_ps(parent_v, cached_v)) & 3) == 3) {
            return;
        }
    }

    uint8_t* const first_child = *reinterpret_cast<uint8_t* const*>(obj + 0x80u);
    if (first_child) {
        _mm_prefetch(reinterpret_cast<const char*>(first_child + 0x58u), _MM_HINT_T0);
        _mm_prefetch(reinterpret_cast<const char*>(first_child + 0xA0u), _MM_HINT_T0);
    }

    const __m128 local_v = _mm_castsi128_ps(
        _mm_loadl_epi64(reinterpret_cast<const __m128i*>(obj + 0x60u)));
    const __m128 new_v = _mm_add_ps(local_v, parent_v);

    obj[0xBAu] = 0u;
    _mm_storel_epi64(reinterpret_cast<__m128i*>(obj + 0x58u), _mm_castps_si128(parent_v));
    _mm_storel_epi64(reinterpret_cast<__m128i*>(obj + 0x68u), _mm_castps_si128(new_v));

    if (!first_child) return;

    const uint32_t prev_stamp = *reinterpret_cast<const uint32_t*>(first_child + 0xA0u);
    if (prev_stamp != 0u && prev_stamp == stamp) return;
    *reinterpret_cast<uint32_t*>(first_child + 0xA0u) = stamp;

    const uint64_t new_bits = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_castps_si128(new_v)));
    GuiUpdatePositionSubtree(first_child, new_bits, stamp);
}

// LTCG ABI (0x01DE8840): callers keep rcx, rdx, r8..r11 & xmm3..xmm5 live across the call;
// unchanged-node fast-path clobbers only {rax, xmm0, xmm1} before saving them on the slow path.
void* EmitGuiUpdatePosLtcgStub(uintptr_t anchor_addr) noexcept {
    if (!anchor_addr) return nullptr;
    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(anchor_addr, 128u, &is_near));
    if (!stub || !is_near) return nullptr;

    uint8_t* p = stub;
    static constexpr uint8_t kFastAndProlog[] = {
        // Inline zero-frame unchanged-node fast-path (clobbers only rax, xmm0, xmm1)
        0x48u, 0x85u, 0xC9u,                                     // test rcx, rcx
        0x74u, 0x20u,                                            // je ret_fast (+0x25)
        0x80u, 0xB9u, 0xBAu, 0x00u, 0x00u, 0x00u, 0x00u,         // cmp byte ptr [rcx+0xBA], 0
        0x75u, 0x18u,                                            // jne slow_update (+0x26)
        0x66u, 0x48u, 0x0Fu, 0x6Eu, 0xC2u,                       // movq xmm0, rdx
        0xF3u, 0x0Fu, 0x7Eu, 0x49u, 0x58u,                       // movq xmm1, qword ptr [rcx+0x58]
        0x0Fu, 0xC2u, 0xC1u, 0x00u,                              // cmpeqps xmm0, xmm1
        0x0Fu, 0x50u, 0xC0u,                                     // movmskps eax, xmm0
        0x24u, 0x03u,                                            // and al, 3
        0x3Cu, 0x03u,                                            // cmp al, 3
        0x75u, 0x01u,                                            // jne slow_update (+0x26)
        0xC3u,                                                   // ret_fast: ret
        // slow_update (+0x26): preserve LTCG-live volatile regs (rcx, rdx, r8..r11, xmm3..xmm5)
        0x51u,                                                   // push rcx
        0x52u,                                                   // push rdx
        0x41u, 0x50u,                                            // push r8
        0x41u, 0x51u,                                            // push r9
        0x41u, 0x52u,                                            // push r10
        0x41u, 0x53u,                                            // push r11
        0x48u, 0x83u, 0xECu, 0x58u,                              // sub rsp, 0x58 (6 pushes + ret = 56B; +88B = 144B -> 16B aligned + 0x20 shadow)
        0x0Fu, 0x11u, 0x5Cu, 0x24u, 0x20u,                       // movups [rsp+0x20], xmm3
        0x0Fu, 0x11u, 0x64u, 0x24u, 0x30u,                       // movups [rsp+0x30], xmm4
        0x0Fu, 0x11u, 0x6Cu, 0x24u, 0x40u,                       // movups [rsp+0x40], xmm5
        0x48u, 0xB8u                                             // mov rax, imm64
    };
    std::memcpy(p, kFastAndProlog, sizeof(kFastAndProlog));
    p += sizeof(kFastAndProlog);

    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&DetourGuiUpdatePosition);
    std::memcpy(p, &fn_addr, 8u);
    p += 8u;

    static constexpr uint8_t kEpilog[] = {
        0xFFu, 0xD0u,                                            // call rax
        0x0Fu, 0x10u, 0x6Cu, 0x24u, 0x40u,                       // movups xmm5, [rsp+0x40]
        0x0Fu, 0x10u, 0x64u, 0x24u, 0x30u,                       // movups xmm4, [rsp+0x30]
        0x0Fu, 0x10u, 0x5Cu, 0x24u, 0x20u,                       // movups xmm3, [rsp+0x20]
        0x48u, 0x83u, 0xC4u, 0x58u,                              // add rsp, 0x58
        0x41u, 0x5Bu,                                            // pop r11
        0x41u, 0x5Au,                                            // pop r10
        0x41u, 0x59u,                                            // pop r9
        0x41u, 0x58u,                                            // pop r8
        0x5Au,                                                   // pop rdx
        0x59u,                                                   // pop rcx
        0xC3u
    };
    std::memcpy(p, kEpilog, sizeof(kEpilog));
    return stub;
}

bool VerifyGuiUpdatePosPrologue(uintptr_t fn_addr) noexcept {
    uint8_t buf[17]{};
    if (!perf_hook::SafeReadBytes(fn_addr, buf, sizeof(buf))) return false;
    // 0x1DE8840: 48 89 54 24 10 (mov [rsp+0x10], rdx) 56 (push rsi) 48 83 EC 30 (sub rsp,0x30)
    // 80 B9 BA 00 00 00 00 (cmp byte ptr [rcx+0xBA], 0)
    return buf[0] == 0x48u && buf[1] == 0x89u && buf[2] == 0x54u && buf[3] == 0x24u && buf[4] == 0x10u &&
           buf[10] == 0x80u && buf[11] == 0xB9u && buf[12] == 0xBAu &&
           buf[13] == 0x00u && buf[14] == 0x00u && buf[15] == 0x00u && buf[16] == 0x00u;
}

// s_AuraScratch High-Water Reuse (0x00EADF90 / 0x00EAE430)
// + CollectFleetAuraSources Full Detour (0x00EAD670) + Epoch (0x00EAEA00)
using FnAuraClear     = void(__fastcall*)(uint8_t* arr);
using FnAuraResize    = void(__fastcall*)(uint8_t* arr, int32_t new_sz);
using FnAuraParFor    = void(__fastcall*)(void* a1, void* a2, void* a3, void* a4);
using FnCollectAuras  = void(__fastcall*)(const uint8_t* fleet, uint8_t* out_scratch);
using FnShipGetOwner  = const uint8_t*(__fastcall*)(const uint8_t* ship);
using FnCtyHostile    = uint8_t(__fastcall*)(const uint8_t* a, const uint8_t* b);
using FnCtyFriendly   = uint8_t(__fastcall*)(const uint8_t* a, const uint8_t* b, uint8_t flag);
using FnCrtNew        = void*(__fastcall*)(size_t bytes);
using FnVfnFreeBuf    = void(__fastcall*)(void* arr);
using FnFleetGetCoord = const uint8_t*(__fastcall*)(const uint8_t* fleet_iface);

FnAuraClear    g_orig_aura_clear    = nullptr;
FnAuraResize   g_orig_aura_resize   = nullptr;
FnAuraParFor   g_orig_aura_parfor   = nullptr;
FnCollectAuras g_orig_collect_auras = nullptr;
FnShipGetOwner g_fn_ship_get_owner  = nullptr;
FnCtyHostile   g_fn_cty_hostile     = nullptr;
FnCtyFriendly  g_fn_cty_friendly    = nullptr;
FnCrtNew       g_fn_crt_new         = nullptr;

uintptr_t             g_aura_scratch_va   = 0u;
const uint8_t* const* g_m5_ship_pool      = nullptr;
const uint8_t* const* g_m5_null_ship      = nullptr;
const uint8_t* const* g_m5_gal_pool       = nullptr;
const uint8_t* const* g_m5_null_gal       = nullptr;
const uint8_t* const* g_m5_cty_pool       = nullptr;
const uint8_t* const* g_m5_null_cty       = nullptr;

alignas(64) std::atomic<uint32_t> g_aura_pass_epoch{1u};
alignas(64) std::atomic<uint32_t> g_aura_last_pass_ep{0u};
alignas(64) std::atomic<bool>     g_aura_pass_active{false};

// Shared per-pass system aura index (replaces per-thread TLS sys_cache -> eliminates 7x duplicate scans!)
constexpr uint32_t kAuraSysCap        = 8192u;
constexpr uint32_t kAuraArenaCap      = 65536u;
constexpr uint32_t kAuraFleetBitWords = 2048u; // Covers 131,072 fleet pool indices

struct CachedSysAuraShip {
    uint32_t       ship_id;
    int32_t        friendly_cnt;
    int32_t        hostile_cnt;
    const uint8_t* owner;
};

struct alignas(64) SharedSysAuraEntry {
    std::atomic<uint32_t> tag{0u};             // (ep << 1) = building, (ep << 1) | 1 = ready
    uint32_t              start{0u};
    uint32_t              count{0u};           // ships with (fr_cnt | ho_cnt) != 0
    int32_t               scnt{0};             // sys->ships.size()
    uint64_t              aura_fleet_bloom{0ULL}; // bit (fleet_id & 63) for ships with (self|fr) != 0
    uint8_t               any_aura{0u};        // 1 if ANY valid ship in sys->ships has (self|fr|ho) != 0
    uint8_t               overflow{0u};        // 1 if shared arena overflowed -> fall back to TLS
    uint8_t               pad[6]{};
};
static_assert(sizeof(SharedSysAuraEntry) == 64u, "SharedSysAuraEntry must occupy 1 cache line to avoid false sharing");

SharedSysAuraEntry*                g_aura_sys_table  = nullptr;
CachedSysAuraShip*                 g_aura_ship_arena = nullptr;
alignas(64) std::atomic<uint32_t>  g_aura_arena_next{0u};
alignas(64) std::atomic<uint64_t>  g_aura_active_bits[kAuraFleetBitWords]{};
alignas(64) std::atomic<uint32_t>  g_aura_active_words{0u};
alignas(64) std::atomic<uint32_t>  g_aura_active_count{0u};
alignas(64) std::atomic<uint32_t>  g_aura_active_overflow{0u};

void __fastcall DetourAuraScratchClear(uint8_t* arr) {
    if (reinterpret_cast<uintptr_t>(arr) == g_aura_scratch_va &&
        !g_shutting_down.load(std::memory_order_relaxed)) {
        // High-water reuse: keep allocated array and reset only active fleet slots inside CollectFleetAuraSources!
        return;
    }
    g_orig_aura_clear(arr);
}

void __fastcall DetourAuraScratchResize(uint8_t* arr, int32_t new_sz) {
    if (g_aura_scratch_va != 0u &&
        reinterpret_cast<uintptr_t>(arr) == g_aura_scratch_va &&
        !g_shutting_down.load(std::memory_order_relaxed)) {
        const int32_t cur_sz = *reinterpret_cast<const int32_t*>(g_aura_scratch_va + 0x14u);
        if (new_sz <= cur_sz) {
            return; // Already >= required high-water mark!
        }
    }
    g_orig_aura_resize(arr, new_sz);
}

void __fastcall DetourAuraParFor(void* a1, void* a2, void* a3, void* a4) {
    uint32_t ep = g_aura_pass_epoch.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    if ((ep & 0x7FFFFFFFu) == 0u) {
        if (g_aura_sys_table) {
            for (uint32_t i = 0u; i < kAuraSysCap; ++i) {
                g_aura_sys_table[i].tag.store(0u, std::memory_order_relaxed);
            }
        }
        ep = g_aura_pass_epoch.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    }
    g_aura_arena_next.store(0u, std::memory_order_relaxed);

    uint32_t n_words = kAuraFleetBitWords;
    if (g_aura_scratch_va != 0u) {
        const int32_t ssz = *reinterpret_cast<const int32_t*>(g_aura_scratch_va + 0x14u);
        if (ssz > 0) {
            const uint32_t need = (static_cast<uint32_t>(ssz) + 63u) >> 6u;
            if (need < n_words) n_words = need;
        }
    }
    for (uint32_t w = 0u; w < n_words; ++w) {
        g_aura_active_bits[w].store(0ULL, std::memory_order_relaxed);
    }
    g_aura_active_words.store(n_words, std::memory_order_relaxed);
    g_aura_active_count.store(0u, std::memory_order_relaxed);
    g_aura_active_overflow.store(0u, std::memory_order_relaxed);
    g_aura_pass_active.store(true, std::memory_order_release);

    g_orig_aura_parfor(a1, a2, a3, a4);

    g_aura_pass_active.store(false, std::memory_order_release);
    g_aura_last_pass_ep.store(ep, std::memory_order_release);
}

// Out-of-line growth slow path for CPdxArray<uint32_t> append (keeps DetourCollectFleetAuraSources compact!)
__declspec(noinline) static void AuraArrPushU32Slow(uint8_t* arr, uint32_t val) noexcept {
    const int32_t sz    = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const int32_t cap   = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    const int32_t grown = static_cast<int32_t>(static_cast<float>(cap) * 1.5f);
    const int32_t ncap  = (grown > sz + 1) ? grown : (sz + 1);
    uint32_t* nbuf = static_cast<uint32_t*>(g_fn_crt_new(static_cast<size_t>(ncap) * 4u));
    const uint32_t* old = *reinterpret_cast<const uint32_t* const*>(arr + 0x08u);
    if (sz > 0 && old) {
        std::memcpy(nbuf, old, static_cast<size_t>(sz) * 4u);
    }
    nbuf[sz] = val;
    *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(arr);
    (*reinterpret_cast<const FnVfnFreeBuf*>(vt + 0x18u))(arr);
    *reinterpret_cast<uint32_t**>(arr + 0x08u) = nbuf;
    *reinterpret_cast<int32_t*>(arr + 0x10u)   = ncap;
    *reinterpret_cast<int32_t*>(arr + 0x14u)   = sz + 1;
}

// Inline-5 CPdxArray<uint32_t> append without dead std::rotate (exact layout: +0 vtbl, +8 data, +0x10 cap, +0x14 size)
__forceinline void AuraArrPushU32(uint8_t* arr, uint32_t val) noexcept {
    const int32_t sz  = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const int32_t cap = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    if (sz < cap) [[likely]] {
        uint32_t* data = *reinterpret_cast<uint32_t**>(arr + 0x08u);
        data[sz] = val;
        *reinterpret_cast<int32_t*>(arr + 0x14u) = sz + 1;
        return;
    }
    AuraArrPushU32Slow(arr, val);
}

struct DipAuraSlot {
    const uint8_t* a        = nullptr;
    const uint8_t* b        = nullptr;
    uint32_t       ep       = 0u;
    uint8_t        hostile  = 0u;
    uint8_t        friendly = 0u;
    uint8_t        pad[2]{};
};

struct AuraWorkerTls {
    static constexpr uint32_t kDipSlots = 64u;
    static constexpr uint32_t kSetSlots = 1024u;
    std::vector<CachedSysAuraShip> scratch_ships;
    DipAuraSlot                    dip_cache[kDipSlots]{};
    uint32_t                       dedup_gen[kSetSlots]{};
    uint32_t                       dedup_key[kSetSlots]{};
    uint32_t                       cur_dedup_gen = 1u;
};
thread_local AuraWorkerTls t_aura_tls;

static __forceinline void RecordAuraActiveFleet(const uint8_t* fleet,
                                                const uint8_t* arr00,
                                                const uint8_t* arr30,
                                                const uint8_t* arr60,
                                                int32_t total_auras) noexcept {
    if (!g_aura_pass_active.load(std::memory_order_relaxed)) return;
    bool active = (total_auras != 0) ||
                  (*reinterpret_cast<const int32_t*>(arr00 + 0x14u) != 0) ||
                  (*reinterpret_cast<const int32_t*>(arr30 + 0x14u) != 0) ||
                  (*reinterpret_cast<const int32_t*>(arr60 + 0x14u) != 0);
    if (!active) {
        const __m128i lo16 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(fleet + 0x1318u));
        const __m128i hi16 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(fleet + 0x1324u));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(lo16, hi16), _mm_setzero_si128())) != 0xFFFF) {
            active = true;
        }
    }
    if (!active) return;
    const uint32_t fidx = *reinterpret_cast<const uint32_t*>(fleet + 0x30u) & 0xFFFFFFu;
    const uint32_t w    = fidx >> 6u;
    if (w < g_aura_active_words.load(std::memory_order_relaxed)) {
        g_aura_active_bits[w].fetch_or(1ULL << (fidx & 63u), std::memory_order_relaxed);
        if (g_aura_active_count.load(std::memory_order_relaxed) == 0u) {
            g_aura_active_count.store(1u, std::memory_order_relaxed);
        }
    } else {
        g_aura_active_overflow.store(1u, std::memory_order_relaxed);
    }
}

void __fastcall DetourCollectFleetAuraSources(const uint8_t* fleet, uint8_t* out) {
    if (!fleet || !out || !g_m5_ship_pool || !g_m5_null_ship || !g_m5_gal_pool || !g_m5_null_gal ||
        !g_m5_cty_pool || !g_m5_null_cty || !g_fn_ship_get_owner || !g_fn_cty_hostile ||
        !g_fn_cty_friendly || !g_fn_crt_new) {
        g_orig_collect_auras(fleet, out);
        if (g_aura_pass_active.load(std::memory_order_relaxed)) {
            g_aura_active_overflow.store(1u, std::memory_order_relaxed);
        }
        return;
    }

    // Reset slot in place (required by high-water s_AuraScratch reuse!)
    uint8_t* const arr00 = out + 0x00u;
    uint8_t* const arr30 = out + 0x30u;
    uint8_t* const arr60 = out + 0x60u;
    *reinterpret_cast<int32_t*>(arr00 + 0x14u) = 0;
    *reinterpret_cast<int32_t*>(arr30 + 0x14u) = 0;
    *reinterpret_cast<int32_t*>(arr60 + 0x14u) = 0;
    int32_t total_auras = 0;

    const uint8_t* const null_ship = *g_m5_null_ship;
    const uint8_t* const ship_pool = *g_m5_ship_pool;
    const uint8_t* const* sp_arr   = ship_pool ? *reinterpret_cast<const uint8_t* const* const*>(ship_pool + 0x18u) : nullptr;
    const uint32_t sp_cap          = ship_pool ? *reinterpret_cast<const uint32_t*>(ship_pool + 0x20u) : 0u;

    auto resolve_ship = [&](uint32_t sid) noexcept -> const uint8_t* {
        if (sp_arr) {
            const uint32_t idx = sid & 0xFFFFFFu;
            if (idx < sp_cap) {
                const uint8_t* sh = sp_arr[static_cast<size_t>(idx) * 2u + 1u];
                if (sh && *reinterpret_cast<const uint32_t*>(sh + 0x18u) == sid) return sh;
            }
        }
        return null_ship;
    };

    // Resolve system FIRST via [fleet+0x38]->vtable[+0x08]() (+0x20 = sys_id) to enable O(1) zero-aura-system fast-skip!
    const uint8_t* coord_iface = fleet + 0x38u;
    const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(coord_iface);
    const uint8_t* coord = (*reinterpret_cast<const FnFleetGetCoord*>(cvt + 0x08u))(coord_iface);
    const uint32_t sys_id = *reinterpret_cast<const uint32_t*>(coord + 0x20u);
    const uint8_t* sys = ResolvePoolObjSlot(g_m5_gal_pool, g_m5_null_gal, sys_id, 0x08u);
    const uint8_t* null_gal = *g_m5_null_gal;

    const int32_t  fcnt         = *reinterpret_cast<const int32_t*>(fleet + 0x32Cu);
    const bool     in_aura_pass = g_aura_pass_active.load(std::memory_order_acquire);
    const uint32_t ep           = g_aura_pass_epoch.load(std::memory_order_acquire);

    // Shared per-pass system aura lookup/build (scanned ONCE per system across all workers!)
    const CachedSysAuraShip* sys_ships_ptr        = nullptr;
    uint32_t                 sys_ships_cnt        = 0u;
    bool                     sys_zero_aura        = false;
    int32_t                  sys_total_scnt       = 0;
    uint64_t                 sys_aura_fleet_bloom = ~0ULL;

    if (sys && sys != null_gal) {
        const int32_t scnt = *reinterpret_cast<const int32_t*>(sys + 0x128Cu);
        sys_total_scnt = scnt;
        if (scnt <= 0) {
            sys_zero_aura        = true;
            sys_aura_fleet_bloom = 0ULL;
        } else {
            const uint32_t sidx = sys_id & 0xFFFFFFu;
            bool used_shared = false;
            if (in_aura_pass && g_aura_sys_table && g_aura_ship_arena && sidx < kAuraSysCap) {
                SharedSysAuraEntry& ent = g_aura_sys_table[sidx];
                const uint32_t build_tag = (ep << 1u);
                const uint32_t ready_tag = build_tag | 1u;
                uint32_t t = ent.tag.load(std::memory_order_acquire);
                if (t == ready_tag) {
                    if (ent.overflow == 0u) {
                        sys_ships_ptr        = g_aura_ship_arena + ent.start;
                        sys_ships_cnt        = ent.count;
                        sys_zero_aura        = (ent.any_aura == 0u);
                        sys_aura_fleet_bloom = ent.aura_fleet_bloom;
                        used_shared = true;
                    }
                } else {
                    if (t != build_tag &&
                        ent.tag.compare_exchange_strong(t, build_tag, std::memory_order_acq_rel)) {
                        auto& tmp = t_aura_tls.scratch_ships;
                        tmp.clear();
                        uint8_t  any_a = 0u;
                        uint64_t bloom = 0ULL;
                        const uint32_t* sysships = *reinterpret_cast<const uint32_t* const*>(sys + 0x1280u);
                        for (int32_t i = 0; i < scnt; ++i) {
                            if (i + 4 < scnt && sp_arr) {
                                const uint32_t p_idx = sysships[i + 4] & 0xFFFFFFu;
                                if (p_idx < sp_cap) {
                                    const uint8_t* psh = sp_arr[static_cast<size_t>(p_idx) * 2u + 1u];
                                    if (psh) _mm_prefetch(reinterpret_cast<const char*>(psh + 0x9C0u), _MM_HINT_T0);
                                }
                            }
                            const uint32_t sid = sysships[i];
                            const uint8_t* sh  = resolve_ship(sid);
                            if (sh == null_ship) continue;
                            const int32_t self_cnt = *reinterpret_cast<const int32_t*>(sh + 0x9DCu);
                            const int32_t fr_cnt   = *reinterpret_cast<const int32_t*>(sh + 0x9F4u);
                            const int32_t ho_cnt   = *reinterpret_cast<const int32_t*>(sh + 0xA0Cu);
                            if ((self_cnt | fr_cnt | ho_cnt) == 0) continue;
                            any_a = 1u;
                            if ((self_cnt | fr_cnt) != 0) {
                                // Verified CShip::fleet_id at +0xA58 (0xDC426C in 0x6B12A621)
                                const uint32_t sh_fid = *reinterpret_cast<const uint32_t*>(sh + 0xA58u);
                                if (sh_fid == 0xFFFFFFFFu) {
                                    bloom = ~0ULL;
                                } else {
                                    bloom |= (1ULL << (sh_fid & 63u));
                                }
                            }
                            if ((fr_cnt | ho_cnt) != 0) {
                                const uint8_t* sh_owner = g_fn_ship_get_owner(sh);
                                tmp.push_back({sid, fr_cnt, ho_cnt, sh_owner});
                            }
                        }
                        const uint32_t n_emit = static_cast<uint32_t>(tmp.size());
                        uint32_t base_pos = 0u;
                        uint8_t ov = 0u;
                        if (n_emit > 0u) {
                            base_pos = g_aura_arena_next.fetch_add(n_emit, std::memory_order_relaxed);
                            if (base_pos + n_emit <= kAuraArenaCap) {
                                std::memcpy(g_aura_ship_arena + base_pos, tmp.data(),
                                            static_cast<size_t>(n_emit) * sizeof(CachedSysAuraShip));
                            } else {
                                ov = 1u;
                            }
                        }
                        ent.start            = base_pos;
                        ent.count            = n_emit;
                        ent.scnt             = scnt;
                        ent.aura_fleet_bloom = bloom;
                        ent.any_aura         = any_a;
                        ent.overflow         = ov;
                        ent.tag.store(ready_tag, std::memory_order_release);

                        if (ov == 0u) {
                            sys_ships_ptr        = g_aura_ship_arena + base_pos;
                            sys_ships_cnt        = n_emit;
                            sys_zero_aura        = (any_a == 0u);
                            sys_aura_fleet_bloom = bloom;
                            used_shared = true;
                        } else {
                            sys_ships_ptr        = tmp.data();
                            sys_ships_cnt        = n_emit;
                            sys_zero_aura        = (any_a == 0u);
                            sys_aura_fleet_bloom = bloom;
                            used_shared = true;
                        }
                    } else if (t == build_tag) {
                        for (uint32_t spin = 0u; spin < 2048u; ++spin) {
                            _mm_pause();
                            t = ent.tag.load(std::memory_order_acquire);
                            if (t == ready_tag) break;
                        }
                        if (t == ready_tag && ent.overflow == 0u) {
                            sys_ships_ptr        = g_aura_ship_arena + ent.start;
                            sys_ships_cnt        = ent.count;
                            sys_zero_aura        = (ent.any_aura == 0u);
                            sys_aura_fleet_bloom = ent.aura_fleet_bloom;
                            used_shared = true;
                        }
                    }
                }
            }
            if (!used_shared) {
                auto& tmp = t_aura_tls.scratch_ships;
                tmp.clear();
                uint8_t  any_a = 0u;
                uint64_t bloom = 0ULL;
                const uint32_t* sysships = *reinterpret_cast<const uint32_t* const*>(sys + 0x1280u);
                for (int32_t i = 0; i < scnt; ++i) {
                    const uint32_t sid = sysships[i];
                    const uint8_t* sh  = resolve_ship(sid);
                    if (sh == null_ship) continue;
                    const int32_t self_cnt = *reinterpret_cast<const int32_t*>(sh + 0x9DCu);
                    const int32_t fr_cnt   = *reinterpret_cast<const int32_t*>(sh + 0x9F4u);
                    const int32_t ho_cnt   = *reinterpret_cast<const int32_t*>(sh + 0xA0Cu);
                    if ((self_cnt | fr_cnt | ho_cnt) == 0) continue;
                    any_a = 1u;
                    if ((self_cnt | fr_cnt) != 0) {
                        const uint32_t sh_fid = *reinterpret_cast<const uint32_t*>(sh + 0xA58u);
                        if (sh_fid == 0xFFFFFFFFu) {
                            bloom = ~0ULL;
                        } else {
                            bloom |= (1ULL << (sh_fid & 63u));
                        }
                    }
                    if ((fr_cnt | ho_cnt) != 0) {
                        const uint8_t* sh_owner = g_fn_ship_get_owner(sh);
                        tmp.push_back({sid, fr_cnt, ho_cnt, sh_owner});
                    }
                }
                sys_ships_ptr        = tmp.data();
                sys_ships_cnt        = static_cast<uint32_t>(tmp.size());
                sys_zero_aura        = (any_a == 0u);
                sys_aura_fleet_bloom = bloom;
            }
        }
    }

    // Confirmed-in-system invariant: fleet is not MIA, not in hyperlane transit, fleet->sys == sys, fcnt <= sys->ships.size()
    // -> every valid ship in fleet->ships is guaranteed present in sys->ships.
    const bool fleet_in_sys_exact =
        (sys && sys != null_gal && fcnt <= sys_total_scnt &&
         *reinterpret_cast<const uint32_t*>(fleet + 0x5A8u) == sys_id &&
         (*reinterpret_cast<const uint32_t*>(fleet + 0x1268u) & 0x20u) == 0u &&
         *reinterpret_cast<const int32_t*>(fleet + 0x690u) != 4);

    // O(1) zero-aura-system fast-skip:
    if (fleet_in_sys_exact && sys_zero_aura) {
        *reinterpret_cast<int32_t*>(out + 0x90u) = 0;
        RecordAuraActiveFleet(fleet, arr00, arr30, arr60, 0);
        return;
    }

    // Loop 2: Direct scan of fleet->ships (skipped in O(1) when aura_fleet_bloom proves fleet has 0 self/fr aura ships!)
    const uint32_t fleet_id = *reinterpret_cast<const uint32_t*>(fleet + 0x30u);
    const bool skip_loop2 = fleet_in_sys_exact &&
                            ((sys_aura_fleet_bloom & (1ULL << (fleet_id & 63u))) == 0ULL);
    if (fcnt > 0 && !skip_loop2) {
        const uint32_t* fships = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320u);
        for (int32_t i = 0; i < fcnt; ++i) {
            if (i + 4 < fcnt && sp_arr) {
                const uint32_t p_idx = fships[i + 4] & 0xFFFFFFu;
                if (p_idx < sp_cap) {
                    const uint8_t* psh = sp_arr[static_cast<size_t>(p_idx) * 2u + 1u];
                    if (psh) _mm_prefetch(reinterpret_cast<const char*>(psh + 0x9C0u), _MM_HINT_T0);
                }
            }
            const uint32_t sid = fships[i];
            const uint8_t* sh  = resolve_ship(sid);
            const int32_t self_cnt = *reinterpret_cast<const int32_t*>(sh + 0x9DCu);
            const int32_t fr_cnt   = *reinterpret_cast<const int32_t*>(sh + 0x9F4u);
            if ((self_cnt | fr_cnt) == 0) continue;
            if (self_cnt != 0) {
                AuraArrPushU32(arr00, sid);
                total_auras += self_cnt;
            }
            if (fr_cnt != 0) {
                AuraArrPushU32(arr30, sid);
                total_auras += fr_cnt;
            }
        }
    }

    // Loop 3: Scan ONLY pre-filtered aura-bearing system ships from shared per-pass index!
    if (sys_ships_cnt > 0u && sys_ships_ptr != nullptr) {
        const uint32_t owner_id = *reinterpret_cast<const uint32_t*>(fleet + 0x448u);
        const uint8_t* fleet_owner = ResolvePoolObjSlot(g_m5_cty_pool, g_m5_null_cty, owner_id, 0x20u);

        // Build fast arr30 dedup lookup ONLY for Loop 2 elements (0..a30_init_cnt-1); sys->ships IDs are unique!
        const int32_t a30_init_cnt = *reinterpret_cast<const int32_t*>(arr30 + 0x14u);
        const bool use_hash = (a30_init_cnt > 8 && a30_init_cnt < 512);
        uint32_t dgen = 0u;
        if (use_hash) {
            if (++t_aura_tls.cur_dedup_gen == 0u) {
                std::memset(t_aura_tls.dedup_gen, 0, sizeof(t_aura_tls.dedup_gen));
                t_aura_tls.cur_dedup_gen = 1u;
            }
            dgen = t_aura_tls.cur_dedup_gen;
            const uint32_t* a30_ptr = *reinterpret_cast<const uint32_t* const*>(arr30 + 0x08u);
            for (int32_t k = 0; k < a30_init_cnt; ++k) {
                const uint32_t v = a30_ptr[k];
                uint32_t p = (v * 2654435761u) & (AuraWorkerTls::kSetSlots - 1u);
                while (t_aura_tls.dedup_gen[p] == dgen && t_aura_tls.dedup_key[p] != v) {
                    p = (p + 1u) & (AuraWorkerTls::kSetSlots - 1u);
                }
                t_aura_tls.dedup_gen[p] = dgen;
                t_aura_tls.dedup_key[p] = v;
            }
        }

        for (uint32_t si = 0u; si < sys_ships_cnt; ++si) {
            const CachedSysAuraShip& sitem = sys_ships_ptr[si];
            const uint32_t sid = sitem.ship_id;
            if (a30_init_cnt > 0) {
                bool dup = false;
                if (use_hash) {
                    uint32_t p = (sid * 2654435761u) & (AuraWorkerTls::kSetSlots - 1u);
                    while (t_aura_tls.dedup_gen[p] == dgen) {
                        if (t_aura_tls.dedup_key[p] == sid) { dup = true; break; }
                        p = (p + 1u) & (AuraWorkerTls::kSetSlots - 1u);
                    }
                } else {
                    const uint32_t* a30_ptr = *reinterpret_cast<const uint32_t* const*>(arr30 + 0x08u);
                    for (int32_t k = 0; k < a30_init_cnt; ++k) {
                        if (a30_ptr[k] == sid) { dup = true; break; }
                    }
                }
                if (dup) continue;
            }

            // Per-pass TLS diplomacy memo (strictly gated on active aura pass to prevent stale/dangling CCountry*)
            uint8_t is_hostile  = 0u;
            uint8_t is_friendly = 0u;
            if (in_aura_pass) {
                const uint32_t dslot = static_cast<uint32_t>(
                    ((reinterpret_cast<uintptr_t>(sitem.owner) >> 5u) * 2654435761ULL) ^
                    ((reinterpret_cast<uintptr_t>(fleet_owner) >> 5u) * 2246822519ULL)) &
                    (AuraWorkerTls::kDipSlots - 1u);
                auto& dcache = t_aura_tls.dip_cache[dslot];
                if (dcache.ep == ep && dcache.a == sitem.owner && dcache.b == fleet_owner) {
                    is_hostile  = dcache.hostile;
                    is_friendly = dcache.friendly;
                } else {
                    is_hostile = g_fn_cty_hostile(sitem.owner, fleet_owner);
                    if (!is_hostile) {
                        is_friendly = (sitem.owner == fleet_owner)
                            ? 1u
                            : g_fn_cty_friendly(sitem.owner, fleet_owner, 1u);
                    }
                    dcache.a        = sitem.owner;
                    dcache.b        = fleet_owner;
                    dcache.hostile  = is_hostile;
                    dcache.friendly = is_friendly;
                    dcache.ep       = ep;
                }
            } else {
                is_hostile = g_fn_cty_hostile(sitem.owner, fleet_owner);
                if (!is_hostile) {
                    is_friendly = (sitem.owner == fleet_owner)
                        ? 1u
                        : g_fn_cty_friendly(sitem.owner, fleet_owner, 1u);
                }
            }

            if (is_hostile) {
                if (sitem.hostile_cnt != 0) {
                    AuraArrPushU32(arr60, sid);
                    total_auras += sitem.hostile_cnt;
                }
            } else if (is_friendly) {
                if (sitem.friendly_cnt != 0) {
                    AuraArrPushU32(arr30, sid);
                    total_auras += sitem.friendly_cnt;
                }
            }
        }
    }

    *reinterpret_cast<int32_t*>(out + 0x90u) = total_auras;
    RecordAuraActiveFleet(fleet, arr00, arr30, arr60, total_auras);
}

// Serial Aura-Diff Loop Prefetch + Zero-Aura Inline Skip (0x00EAC866)
using FnCheckAuraChanges = void(__fastcall*)(uint8_t* fleet, const uint8_t* snap);

const int32_t*         g_b4_aura_fleets_cnt_ptr   = nullptr;
uint8_t* const* const* g_b4_aura_fleets_data_ptr  = nullptr;
const uint8_t* const*  g_b4_aura_scratch_data_ptr = nullptr;
const int32_t*         g_b4_dirty_ships_cnt_ptr   = nullptr;
FnCheckAuraChanges     g_b4_fn_check_aura_changes = nullptr;

int32_t __fastcall HelperAuraDiffLoopFast() noexcept {
    const int32_t count = g_b4_aura_fleets_cnt_ptr ? *g_b4_aura_fleets_cnt_ptr : 0;
    if (count > 0 && g_b4_aura_fleets_data_ptr && g_b4_aura_scratch_data_ptr && g_b4_fn_check_aura_changes) {
        const uint32_t cur_ep  = g_aura_pass_epoch.load(std::memory_order_acquire);
        const bool bitset_ok   = (g_aura_last_pass_ep.load(std::memory_order_acquire) == cur_ep) &&
                                 (g_aura_active_overflow.load(std::memory_order_relaxed) == 0u);
        if (bitset_ok && g_aura_active_count.load(std::memory_order_relaxed) == 0u) {
            // Zero fleets in the entire galaxy have old OR new auras -> O(1) instant skip!
            return g_b4_dirty_ships_cnt_ptr ? *g_b4_dirty_ships_cnt_ptr : 0;
        }

        uint8_t* const* const fleets       = *g_b4_aura_fleets_data_ptr;
        const uint8_t* const  scratch_base = *g_b4_aura_scratch_data_ptr;
        if (fleets && scratch_base) {
            if (bitset_ok) {
                const uint32_t active_words = g_aura_active_words.load(std::memory_order_relaxed);
                for (int32_t i = 0; i < count; ++i) {
                    if (i + 8 < count) {
                        const uint8_t* const pf8 = fleets[i + 8];
                        if (pf8) _mm_prefetch(reinterpret_cast<const char*>(pf8 + 0x30u), _MM_HINT_T0);
                    }
                    uint8_t* const fleet = fleets[i];
                    const uint32_t idx   = *reinterpret_cast<const uint32_t*>(fleet + 0x30u) & 0xFFFFFFu;
                    const uint32_t w     = idx >> 6u;
                    if (w < active_words &&
                        (g_aura_active_bits[w].load(std::memory_order_relaxed) & (1ULL << (idx & 63u))) == 0ULL) {
                        continue; // Zero old AND zero new auras (verified in parallel workers!)
                    }
                    const uint8_t* const snap = scratch_base + static_cast<size_t>(idx) * 0x98u;
                    g_b4_fn_check_aura_changes(fleet, snap);
                }
            } else {
                const __m128i v_zero = _mm_setzero_si128();
                for (int32_t i = 0; i < count; ++i) {
                    if (i + 8 < count) {
                        const uint8_t* const pf8 = fleets[i + 8];
                        if (pf8) {
                            _mm_prefetch(reinterpret_cast<const char*>(pf8 + 0x30u), _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(pf8 + 0x1318u), _MM_HINT_T0);
                        }
                    }
                    if (i + 4 < count) {
                        const uint8_t* const pf4 = fleets[i + 4];
                        if (pf4) {
                            const uint32_t idx4 = *reinterpret_cast<const uint32_t*>(pf4 + 0x30u) & 0xFFFFFFu;
                            const uint8_t* const sn4 = scratch_base + static_cast<size_t>(idx4) * 0x98u;
                            _mm_prefetch(reinterpret_cast<const char*>(sn4 + 0x14u), _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(sn4 + 0x80u), _MM_HINT_T0);
                        }
                    }

                    uint8_t* const fleet = fleets[i];
                    const uint32_t idx   = *reinterpret_cast<const uint32_t*>(fleet + 0x30u) & 0xFFFFFFu;
                    const uint8_t* const snap = scratch_base + static_cast<size_t>(idx) * 0x98u;

                    // Inline zero-aura fast-skip (bit-exact with CFleet::CheckAuraChangesAndQueueDirtyShips)
                    const int32_t c0        = *reinterpret_cast<const int32_t*>(snap + 0x14u);
                    const int32_t c1        = *reinterpret_cast<const int32_t*>(snap + 0x44u);
                    const int32_t c2        = *reinterpret_cast<const int32_t*>(snap + 0x74u);
                    const int32_t total_cnt = *reinterpret_cast<const int32_t*>(snap + 0x90u);
                    if ((c0 | c1 | c2 | total_cnt) == 0) {
                        // Baseline-SSE2 28-byte zero check over fleet + [0x1318..0x1333]
                        const __m128i lo16 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(fleet + 0x1318u));
                        const __m128i hi16 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(fleet + 0x1324u));
                        const __m128i both = _mm_or_si128(lo16, hi16);
                        if (_mm_movemask_epi8(_mm_cmpeq_epi8(both, v_zero)) == 0xFFFF) {
                            continue;
                        }
                    }

                    g_b4_fn_check_aura_changes(fleet, snap);
                }
            }
        }
    }
    return g_b4_dirty_ships_cnt_ptr ? *g_b4_dirty_ships_cnt_ptr : 0;
}

bool InstallAuraDiffLoopStub(uintptr_t site_addr) noexcept {
    if (!site_addr) return false;
    uint8_t orig[0x48u]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;

    // Verify exact serial aura-diff loop bytes (0x00EAC866..0x00EAC8AE) and decode globals 0-RVA
    if (orig[0] != 0x48u || orig[1] != 0x63u || orig[2] != 0x05u ||
        orig[7] != 0x48u || orig[8] != 0x8Bu || orig[9] != 0x1Du ||
        orig[14] != 0x48u || orig[15] != 0x8Du || orig[16] != 0x3Cu || orig[17] != 0xC3u ||
        orig[18] != 0x48u || orig[19] != 0x3Bu || orig[20] != 0xDFu ||
        orig[21] != 0x74u || orig[22] != 0x31u ||
        orig[44] != 0x48u || orig[45] != 0x03u || orig[46] != 0x15u ||
        orig[51] != 0xE8u ||
        orig[65] != 0x44u || orig[66] != 0x8Bu || orig[67] != 0x35u) {
        return false;
    }

    auto dec_rel32 = [](uintptr_t ins_end, const uint8_t* p) noexcept -> uintptr_t {
        int32_t rel = 0;
        std::memcpy(&rel, p, 4u);
        return ins_end + static_cast<intptr_t>(rel);
    };

    const uintptr_t fl_cnt_va  = dec_rel32(site_addr + 7u, orig + 3u);
    const uintptr_t fl_data_va = dec_rel32(site_addr + 14u, orig + 10u);
    const uintptr_t sc_data_va = dec_rel32(site_addr + 51u, orig + 47u);
    const uintptr_t fn_chk_va  = dec_rel32(site_addr + 56u, orig + 52u);
    const uintptr_t dr_cnt_va  = dec_rel32(site_addr + 72u, orig + 68u);

    g_b4_aura_fleets_cnt_ptr   = reinterpret_cast<const int32_t*>(fl_cnt_va);
    g_b4_aura_fleets_data_ptr  = reinterpret_cast<uint8_t* const* const*>(fl_data_va);
    g_b4_aura_scratch_data_ptr = reinterpret_cast<const uint8_t* const*>(sc_data_va);
    g_b4_fn_check_aura_changes = reinterpret_cast<FnCheckAuraChanges>(fn_chk_va);
    g_b4_dirty_ships_cnt_ptr   = reinterpret_cast<const int32_t*>(dr_cnt_va);

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 32u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&HelperAuraDiffLoopFast);
    *p++ = 0x48u; *p++ = 0xB8u;                                 // mov rax, HelperAuraDiffLoopFast
    std::memcpy(p, &helper_va, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;                                 // call rax
    *p++ = 0x41u; *p++ = 0x89u; *p++ = 0xC6u;                   // mov r14d, eax
    if (!AppendRel32Jmp(p, site_addr + 0x48u)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_AuraDiffLoop_Fast", site_addr, orig, 7u, stub);
}

// CShip::TickAuras (0x00DB1590) & CAuraEntry::GetDef (0x00EAD550) Fast Path
using FnShipTickAuras   = void(__fastcall*)(uint8_t* ship);
using FnAuraEntryGetDef = const uint8_t*(__fastcall*)(const uint8_t* entry);
using FnAuraDefIsValid  = uint8_t(__fastcall*)(const uint8_t* def);

FnShipTickAuras   g_orig_ship_tick_auras    = nullptr;
FnAuraEntryGetDef g_orig_aura_entry_get_def = nullptr;
FnAuraEntryGetDef g_fn_aura_entry_get_def   = nullptr;
uintptr_t         g_aura_icf_ret_true_va    = 0u;

const uint8_t* __fastcall DetourAuraEntryGetDef(const uint8_t* entry) {
    if (entry) {
        const uint8_t* const def = *reinterpret_cast<const uint8_t* const*>(entry + 0x40u);
        if (def) {
            const uintptr_t vt    = *reinterpret_cast<const uintptr_t*>(def);
            const uintptr_t fn_iv = *reinterpret_cast<const uintptr_t*>(vt + 0x38u);
            if (fn_iv == g_aura_icf_ret_true_va) {
                return def;
            }
            if (reinterpret_cast<FnAuraDefIsValid>(fn_iv)(def) != 0u) {
                return def;
            }
        }
    }
    return g_orig_aura_entry_get_def(entry);
}

void __fastcall DetourShipTickAuras(uint8_t* ship) {
    if (!ship) return;
    const int32_t count = *reinterpret_cast<const int32_t*>(ship + 0xDE4u);
    if (count <= 0) return;

    const uint8_t* const base = *reinterpret_cast<const uint8_t* const*>(ship + 0xDD8u);
    if (!base || !g_fn_aura_entry_get_def) {
        g_orig_ship_tick_auras(ship);
        return;
    }

    for (int32_t i = 0; i < count; ++i) {
        if (i + 2 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(base + 0x10u + static_cast<size_t>(i + 2) * 0x60u + 0x40u),
                         _MM_HINT_T0);
        }
        if (i + 1 < count) {
            const uint8_t* const ndef = *reinterpret_cast<const uint8_t* const*>(
                base + 0x10u + static_cast<size_t>(i + 1) * 0x60u + 0x40u);
            if (ndef) {
                _mm_prefetch(reinterpret_cast<const char*>(ndef), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(ndef + 0x298u), _MM_HINT_T0);
            }
        }

        const uint8_t* const entry = base + 0x10u + static_cast<size_t>(i) * 0x60u;
        const uint8_t* def = *reinterpret_cast<const uint8_t* const*>(entry + 0x40u);
        bool valid = false;
        if (def) {
            const uintptr_t vt    = *reinterpret_cast<const uintptr_t*>(def);
            const uintptr_t fn_iv = *reinterpret_cast<const uintptr_t*>(vt + 0x38u);
            if (fn_iv == g_aura_icf_ret_true_va) {
                valid = true;
            } else {
                valid = (reinterpret_cast<FnAuraDefIsValid>(fn_iv)(def) != 0u);
            }
        }
        if (!valid) {
            def = g_fn_aura_entry_get_def(entry);
        }

        // Only delegate to vanilla when at least one aura has periodic damage enabled
        if (def && def[0x298u] != 0u) {
            g_orig_ship_tick_auras(ship);
            return;
        }
    }
}

bool VerifyShipTickAurasAndGetDef(uintptr_t tick_va, uintptr_t get_def_va) noexcept {
    uint8_t tbuf[0x90u]{};
    uint8_t gbuf[0x20u]{};
    if (!perf_hook::SafeReadBytes(tick_va, tbuf, sizeof(tbuf)) ||
        !perf_hook::SafeReadBytes(get_def_va, gbuf, sizeof(gbuf))) {
        return false;
    }
    bool has_de4 = false;
    bool has_298 = false;
    for (size_t i = 0u; i + 7u <= sizeof(tbuf); ++i) {
        if (!has_de4 &&
            tbuf[i] == 0x48u && tbuf[i + 1u] == 0x63u && tbuf[i + 2u] == 0x81u &&
            tbuf[i + 3u] == 0xE4u && tbuf[i + 4u] == 0x0Du && tbuf[i + 5u] == 0x00u && tbuf[i + 6u] == 0x00u) {
            has_de4 = true;
        }
        if (!has_298 &&
            tbuf[i] == 0x80u && tbuf[i + 1u] == 0xB8u &&
            tbuf[i + 2u] == 0x98u && tbuf[i + 3u] == 0x02u && tbuf[i + 4u] == 0x00u &&
            tbuf[i + 5u] == 0x00u && tbuf[i + 6u] == 0x00u) {
            has_298 = true;
        }
    }
    bool has_40 = false;
    bool has_38 = false;
    for (size_t i = 0u; i + 4u <= sizeof(gbuf); ++i) {
        if (!has_40 && gbuf[i] == 0x48u && gbuf[i + 1u] == 0x8Bu && gbuf[i + 2u] == 0x49u && gbuf[i + 3u] == 0x40u) {
            has_40 = true;
        }
        if (!has_38 && gbuf[i] == 0xFFu && gbuf[i + 1u] == 0x50u && gbuf[i + 2u] == 0x38u) {
            has_38 = true;
        }
    }
    return has_de4 && has_298 && has_40 && has_38;
}

// GetGraphicalPosition (0x00E813B0) + Outer Loop (0x01775690) O(1) Index
using FnGetGraphPos  = float*(__fastcall*)(const uint8_t* obj_plus28, float* out_vec3);
using FnGraphPosLoop = void(__fastcall*)(void* ctx);
using FnVec3Copy     = void(__fastcall*)(float* dst, const void* src);

FnGetGraphPos  g_orig_get_graph_pos  = nullptr;
FnGraphPosLoop g_orig_graph_pos_loop = nullptr;
FnVec3Copy     g_fn_vec3_copy        = nullptr;

const uint8_t* const* g_m6_idler_slot   = nullptr;
const float*          g_m6_scale_a_ptr  = nullptr;
const float*          g_m6_scale_b_ptr  = nullptr;

struct GraphPosHashIndex {
    const uint8_t*        ptr = nullptr;
    int32_t               cnt = 0;
    uint32_t              mask = 0u;
    uint32_t              gen  = 1u;
    std::vector<uint32_t> slot_gen;
    std::vector<uint32_t> slot_key;
    std::vector<int32_t>  slot_idx;
    std::atomic<uint32_t> active_tid{0u};
};
GraphPosHashIndex g_graph_pos_idx;

void __fastcall DetourGraphPosLoop(void* ctx) {
    bool claimed = false;
    const uint32_t cur_tid = GetCurrentThreadId();
    if (g_m6_idler_slot && cur_tid != 0u) {
        uint32_t expected = 0u;
        if (g_graph_pos_idx.active_tid.compare_exchange_strong(
                expected, cur_tid, std::memory_order_acq_rel, std::memory_order_acquire)) {
            claimed = true;
            bool built = false;
            const uint8_t* idler = *g_m6_idler_slot;
            const uint8_t* p198  = idler ? *reinterpret_cast<const uint8_t* const*>(idler + 0x198u) : nullptr;
            const uint8_t* tbl   = p198  ? *reinterpret_cast<const uint8_t* const*>(p198 + 0xA8u)   : nullptr;
            if (tbl) {
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tbl + 0x3Cu);
                const uint8_t* ptr = *reinterpret_cast<const uint8_t* const*>(tbl + 0x30u);
                if (ptr && cnt >= 16) {
                    uint32_t cap = 64u;
                    while (cap < static_cast<uint32_t>(cnt) * 2u) cap <<= 1u;
                    if (g_graph_pos_idx.slot_gen.size() < cap) {
                        g_graph_pos_idx.slot_gen.assign(cap, 0u);
                        g_graph_pos_idx.slot_key.resize(cap);
                        g_graph_pos_idx.slot_idx.resize(cap);
                        g_graph_pos_idx.gen = 1u;
                    } else if (++g_graph_pos_idx.gen == 0u) {
                        std::fill(g_graph_pos_idx.slot_gen.begin(), g_graph_pos_idx.slot_gen.end(), 0u);
                        g_graph_pos_idx.gen = 1u;
                    }
                    const uint32_t mask = cap - 1u;
                    const uint32_t gen  = g_graph_pos_idx.gen;
                    for (int32_t i = 0; i < cnt; ++i) {
                        const uint32_t k = *reinterpret_cast<const uint32_t*>(ptr + static_cast<size_t>(i) * 0x38u);
                        uint32_t p = (k * 2654435761u) & mask;
                        bool exists = false;
                        while (g_graph_pos_idx.slot_gen[p] == gen) {
                            if (g_graph_pos_idx.slot_key[p] == k) { exists = true; break; } // preserve first-match!
                            p = (p + 1u) & mask;
                        }
                        if (!exists) {
                            g_graph_pos_idx.slot_gen[p] = gen;
                            g_graph_pos_idx.slot_key[p] = k;
                            g_graph_pos_idx.slot_idx[p] = i;
                        }
                    }
                    g_graph_pos_idx.ptr  = ptr;
                    g_graph_pos_idx.cnt  = cnt;
                    g_graph_pos_idx.mask = mask;
                    built = true;
                }
            }
            if (!built) {
                g_graph_pos_idx.active_tid.store(0u, std::memory_order_release);
                claimed = false;
            }
        }
    }
    g_orig_graph_pos_loop(ctx);
    if (claimed) g_graph_pos_idx.active_tid.store(0u, std::memory_order_release);
}

float* __fastcall DetourGetGraphicalPosition(const uint8_t* self, float* out_v3) {
    if (g_graph_pos_idx.active_tid.load(std::memory_order_acquire) != GetCurrentThreadId() ||
        !self || !out_v3 || !g_m6_idler_slot || !g_fn_vec3_copy ||
        !g_m6_scale_a_ptr || !g_m6_scale_b_ptr) {
        return g_orig_get_graph_pos(self, out_v3);
    }
    const uint8_t* idler = *g_m6_idler_slot;
    if (!idler) return g_orig_get_graph_pos(self, out_v3);
    const uint8_t* p198 = *reinterpret_cast<const uint8_t* const*>(idler + 0x198u);
    if (!p198) return g_orig_get_graph_pos(self, out_v3);
    const uint8_t* tbl = *reinterpret_cast<const uint8_t* const*>(p198 + 0xA8u);
    if (!tbl) return g_orig_get_graph_pos(self, out_v3);
    const uint8_t* ptr = *reinterpret_cast<const uint8_t* const*>(tbl + 0x30u);
    const int32_t  cnt = *reinterpret_cast<const int32_t*>(tbl + 0x3Cu);
    if (ptr != g_graph_pos_idx.ptr || cnt != g_graph_pos_idx.cnt) {
        return g_orig_get_graph_pos(self, out_v3);
    }

    const uint32_t id = *reinterpret_cast<const uint32_t*>(self - 0x20u);
    uint32_t p = (id * 2654435761u) & g_graph_pos_idx.mask;
    const uint32_t gen = g_graph_pos_idx.gen;
    while (g_graph_pos_idx.slot_gen[p] == gen) {
        if (g_graph_pos_idx.slot_key[p] == id) {
            const int32_t idx = g_graph_pos_idx.slot_idx[p];
            const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(ptr + static_cast<size_t>(idx) * 0x38u + 8u);
            if (ent) {
                g_fn_vec3_copy(out_v3, ent + 0x24u);
                return out_v3;
            }
            break;
        }
        p = (p + 1u) & g_graph_pos_idx.mask;
    }

    // Exact IEEE-754 fallback math (0x0E81405..0x0E81496)
    constexpr float kInv = 100000.0f;
    float x = static_cast<float>(*reinterpret_cast<const int64_t*>(self + 0x18u)) / kInv;
    float z = static_cast<float>(*reinterpret_cast<const int64_t*>(self + 0x20u)) / kInv;
    float y = static_cast<float>(*reinterpret_cast<const int64_t*>(self + 0x28u)) / kInv;
    const float sc = (*reinterpret_cast<const int32_t*>(self + 0x30u) == -1)
        ? *g_m6_scale_b_ptr
        : *g_m6_scale_a_ptr;
    out_v3[0] = x * sc;
    out_v3[1] = y;
    out_v3[2] = z * sc;
    return out_v3;
}

// Hoists scene mask check to outer loop + baseline-SSE2 unaligned null test!
using FnGetEntitiesInScenes = int32_t(__fastcall*)(const uint8_t* mgr, uint32_t mask, void** out_buf, int32_t out_cap);
FnGetEntitiesInScenes g_orig_get_ent_scenes = nullptr;

int32_t __fastcall DetourGetEntitiesInScenes(const uint8_t* mgr, uint32_t mask, void** out_buf, int32_t out_cap) noexcept {
    if (!mgr) return 0;
    const int32_t n_scenes = *reinterpret_cast<const int32_t*>(mgr + 0x6Cu);
    if (n_scenes <= 1) return 0; // original requires (uint32_t)i >= 1!
    const uint8_t* const scenes = *reinterpret_cast<const uint8_t* const*>(mgr + 0x60u);
    if (!scenes) return 0;

    int32_t count = 0;
    const __m128i vzero = _mm_setzero_si128();

    if (!out_buf) {
        for (int32_t i = 1; i < n_scenes; ++i) {
            const uint32_t bit = _rotl(1u, static_cast<int>(static_cast<uint8_t>(i - 1)));
            if ((mask & bit) == 0u) continue;
            const uint8_t* const scene = scenes + static_cast<size_t>(i) * 0x28u;
            const int32_t n_nodes = *reinterpret_cast<const int32_t*>(scene + 0x24u);
            if (n_nodes <= 0) continue;
            const uint8_t* const nodes = *reinterpret_cast<const uint8_t* const*>(scene + 0x18u);
            for (int32_t j = 0; j < n_nodes; ++j) {
                const uint8_t* const node = nodes + static_cast<size_t>(j) * 0x30u;
                const int32_t n_k = *reinterpret_cast<const int32_t*>(node + 0x2Cu);
                if (n_k <= 0) continue;
                void* const* const ptrs = *reinterpret_cast<void* const* const*>(node + 0x20u);
                int32_t k = 0;
                for (; k + 4 <= n_k; k += 4) {
                    const __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptrs + k));
                    const __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptrs + k + 2));
                    const uint32_t ma = static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi32(a, vzero)));
                    const uint32_t mb = static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi32(b, vzero)));
                    count += ((ma & 0x00FFu) != 0x00FFu) + ((ma & 0xFF00u) != 0xFF00u) +
                             ((mb & 0x00FFu) != 0x00FFu) + ((mb & 0xFF00u) != 0xFF00u);
                }
                for (; k < n_k; ++k) {
                    if (ptrs[k] != nullptr) ++count;
                }
            }
        }
        return count;
    }

    for (int32_t i = 1; i < n_scenes; ++i) {
        const uint32_t bit = _rotl(1u, static_cast<int>(static_cast<uint8_t>(i - 1)));
        if ((mask & bit) == 0u) continue;
        const uint8_t* const scene = scenes + static_cast<size_t>(i) * 0x28u;
        const int32_t n_nodes = *reinterpret_cast<const int32_t*>(scene + 0x24u);
        if (n_nodes <= 0) continue;
        const uint8_t* const nodes = *reinterpret_cast<const uint8_t* const*>(scene + 0x18u);
        for (int32_t j = 0; j < n_nodes; ++j) {
            const uint8_t* const node = nodes + static_cast<size_t>(j) * 0x30u;
            const int32_t n_k = *reinterpret_cast<const int32_t*>(node + 0x2Cu);
            if (n_k <= 0) continue;
            void* const* const ptrs = *reinterpret_cast<void* const* const*>(node + 0x20u);
            for (int32_t k = 0; k < n_k; ++k) {
                void* const p = ptrs[k];
                if (p != nullptr) {
                    if (count < out_cap) out_buf[count] = p;
                    ++count;
                }
            }
        }
    }
    return count;
}

// CFleetCombat::Update (0x00E8E080) — Unpatched isqrt64 + Target Dedup
int64_t __fastcall HelperIsqrt64R8(int64_t x) noexcept {
    if (x <= 0) return 0;
    return static_cast<int64_t>(eng::algo::ExactISqrt64(static_cast<uint64_t>(x)));
}

bool InstallM8Isqrt64Stub(uintptr_t site_addr, uintptr_t done_tgt) {
    // 0x0E8E7DF: 49 83 F8 01 (cmp r8, 1) 7E 3C (jle done) 49 8B C0 (mov rax, r8) 48 99 (cqo) = 11B
    static constexpr uint8_t kExp[11] = {
        0x49u, 0x83u, 0xF8u, 0x01u, 0x7Eu, 0x3Cu, 0x49u, 0x8Bu, 0xC0u, 0x48u, 0x99u
    };
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (std::memcmp(orig, kExp, sizeof(kExp)) != 0) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 96u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    *p++ = 0x49u; *p++ = 0x83u; *p++ = 0xF8u; *p++ = 0x01u;
    if (!AppendRel32Jcc(p, 0x8Eu, done_tgt)) return false;
    // Preserve r10 & rcx (keep 16B stack alignment), call HelperIsqrt64R8(r8)
    *p++ = 0x41u; *p++ = 0x52u;
    *p++ = 0x51u;               // push rcx (now 16B aligned again!)
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x20u; // sub rsp, 0x20
    *p++ = 0x4Cu; *p++ = 0x89u; *p++ = 0xC1u; // mov rcx, r8
    const uintptr_t fn = reinterpret_cast<uintptr_t>(&HelperIsqrt64R8);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u; // call rax
    *p++ = 0x49u; *p++ = 0x89u; *p++ = 0xC0u; // mov r8, rax
    *p++ = 0x48u; *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x20u; // add rsp, 0x20
    *p++ = 0x59u;
    *p++ = 0x41u; *p++ = 0x5Au;
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_M8_FcUpdIsqrt64", site_addr, orig, sizeof(orig), stub);
}

using FnFcResolveTarget = uint8_t*(__fastcall*)(uint32_t kind, uint32_t id);
FnFcResolveTarget     g_fn_fc_resolve_tgt = nullptr;
const uint8_t* const* g_fc_null_tgt_slot  = nullptr;

uint8_t* __fastcall HelperResolveCombatTargetOnce(uint32_t kind, uint32_t id) noexcept {
    uint8_t* t = g_fn_fc_resolve_tgt(kind, id);
    if (t) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(t);
        if ((*reinterpret_cast<const FnGuiBoolVfn*>(vt + 0x78u))(t) != 0u) {
            return t;
        }
    }
    return const_cast<uint8_t*>(*g_fc_null_tgt_slot);
}

bool InstallM8TargetDedupStub(uintptr_t site_addr, uintptr_t done_tgt) {
    // 0x0E8E24E: E8 rel32 (call 0x9AC000) 48 8B C8 (mov rcx, rax) 48 8B 10 (mov rdx, [rax]) = 11B
    uint8_t orig[11]{};
    if (!perf_hook::SafeReadBytes(site_addr, orig, sizeof(orig))) return false;
    if (orig[0] != 0xE8u || orig[5] != 0x48u || orig[6] != 0x8Bu || orig[7] != 0xC8u) return false;

    bool is_near = false;
    uint8_t* stub = static_cast<uint8_t*>(perf_hook::AllocNearStubForAnchor(site_addr, 48u, &is_near));
    if (!stub || !is_near) return false;

    uint8_t* p = stub;
    // ecx = kind, edx = id already loaded! Call HelperResolveCombatTargetOnce(ecx, edx), store rdi = rax, jmp done_tgt
    const uintptr_t fn = reinterpret_cast<uintptr_t>(&HelperResolveCombatTargetOnce);
    *p++ = 0x48u; *p++ = 0xB8u;
    std::memcpy(p, &fn, 8u); p += 8u;
    *p++ = 0xFFu; *p++ = 0xD0u;
    *p++ = 0x48u; *p++ = 0x8Bu; *p++ = 0xF8u; // mov rdi, rax
    if (!AppendRel32Jmp(p, done_tgt)) return false;

    return perf_hook::InstallRawNear5Jump("STELLARIS_M8_FcTargetDedup", site_addr, orig, sizeof(orig), stub);
}

// CMapIcon::UpdateFadeAndProject (0x01799DC0) + Worker (0x017845A0)
// Hoists dt*5, camera, cam_pos, cam_fwd, VP matrix, viewport, TLS once per worker!
using FnMapIconUpd   = uint8_t(__fastcall*)(uint8_t* icon);
using FnMapIconWork  = void(__fastcall*)(uint8_t* work);
using FnGetCameraVfn = const uint8_t*(__fastcall*)(const uint8_t* idler);
using FnTlsCtxGet    = uint8_t*(__fastcall*)(void* reg);

FnMapIconUpd  g_orig_mapicon_upd  = nullptr;
FnMapIconWork g_orig_mapicon_work = nullptr;
FnTlsCtxGet   g_fn_tls_ctx_get    = nullptr;

const uint8_t* const* g_w12_game_slot     = nullptr;
const uint8_t* const* g_w12_idler_slot    = nullptr;
const uint8_t* const* g_w12_gfx_slot      = nullptr;
void*                 g_w12_tls_reg_ptr   = nullptr;

struct MapIconFrameEnv {
    float  dt5;
    float  cam_x, cam_y, cam_z;
    float  fwd_x, fwd_y, fwd_z;
    __m128 m0, m1, m2, m3;
    float  vp_w, vp_h;
};

__forceinline bool BuildMapIconFrameEnv(MapIconFrameEnv& env) noexcept {
    if (!g_w12_game_slot || !g_w12_idler_slot || !g_w12_gfx_slot) return false;
    const uint8_t* game  = *g_w12_game_slot;
    const uint8_t* idler = *g_w12_idler_slot;
    const uint8_t* gfx   = *g_w12_gfx_slot;
    if (!game || !idler || !gfx) return false;
    const uintptr_t ivt = *reinterpret_cast<const uintptr_t*>(idler);
    const uint8_t* cam = (*reinterpret_cast<const FnGetCameraVfn*>(ivt + 0xE8u))(idler);
    if (!cam) return false;
    const uint8_t* vp_obj = *reinterpret_cast<const uint8_t* const*>(gfx + 0x58u);
    if (!vp_obj) return false;

    env.dt5   = (*reinterpret_cast<const float*>(game + 0xE0u)) * 5.0f;
    env.cam_x = *reinterpret_cast<const float*>(cam + 0x180u);
    env.cam_y = *reinterpret_cast<const float*>(cam + 0x184u);
    env.cam_z = *reinterpret_cast<const float*>(cam + 0x188u);
    // Exact 0x0FCC560 forward vector: [cam+0x08], [cam+0x18], [cam+0x28]
    env.fwd_x = *reinterpret_cast<const float*>(cam + 0x08u);
    env.fwd_y = *reinterpret_cast<const float*>(cam + 0x18u);
    env.fwd_z = *reinterpret_cast<const float*>(cam + 0x28u);
    // Exact 0x1C32440 VP matrix at cam+0x80 (unaligned baseline SSE2!)
    env.m0    = _mm_loadu_ps(reinterpret_cast<const float*>(cam + 0x80u));
    env.m1    = _mm_loadu_ps(reinterpret_cast<const float*>(cam + 0x90u));
    env.m2    = _mm_loadu_ps(reinterpret_cast<const float*>(cam + 0xA0u));
    env.m3    = _mm_loadu_ps(reinterpret_cast<const float*>(cam + 0xB0u));
    env.vp_w  = static_cast<float>(*reinterpret_cast<const int32_t*>(vp_obj + 0x30u));
    env.vp_h  = static_cast<float>(*reinterpret_cast<const int32_t*>(vp_obj + 0x34u));
    return true;
}

__forceinline uint8_t UpdateMapIconExactInline(uint8_t* icon, const MapIconFrameEnv& env) noexcept {
    const uint8_t vis = *(icon + 0x84u);
    float alpha = *reinterpret_cast<const float*>(icon + 0x88u);
    alpha = vis ? (env.dt5 + alpha) : (alpha - env.dt5);
    if (*(icon + 0x8Du) != 0u) {
        alpha = vis ? 1.0f : 0.0f;
        *(icon + 0x8Du) = 0u;
    }
    if (alpha < 0.0f) alpha = 0.0f;
    else if (alpha > 1.0f) alpha = 1.0f;
    *reinterpret_cast<float*>(icon + 0x88u) = alpha;

    const float px = *reinterpret_cast<const float*>(icon + 0x58u);
    const float py = *reinterpret_cast<const float*>(icon + 0x5Cu);
    const float pz = *reinterpret_cast<const float*>(icon + 0x60u);
    const float dot = (py - env.cam_y) * env.fwd_y + (px - env.cam_x) * env.fwd_x + (pz - env.cam_z) * env.fwd_z;
    if (!(dot > 0.0f)) return 0u;

    // Exact 0x1C32440 + 0x1C32510 WorldToScreen
    __m128 v = _mm_add_ps(
        _mm_add_ps(_mm_mul_ps(_mm_set1_ps(py), env.m1), _mm_mul_ps(_mm_set1_ps(px), env.m0)),
        _mm_mul_ps(_mm_set1_ps(pz), env.m2));
    v = _mm_add_ps(v, env.m3);

    float clip[4];
    _mm_storeu_ps(clip, v);
    const float w  = clip[3];
    const float nx = clip[0] / w;
    const float ny = clip[1] / w;
    const float nz = clip[2] / w;

    const float sx = env.vp_w * (nx * 0.5f + 0.5f);
    const float sy = env.vp_h * (0.5f - ny * 0.5f);

    // Exact 0x1799F4E..0x1799FDA: note 0x1799F36 writes 0.0f for weight of old pos (+0x64/+0x68)
    const float ax = *reinterpret_cast<const float*>(icon + 0x7Cu);
    const float ay = *reinterpret_cast<const float*>(icon + 0x80u);
    const float t  = 1.0f - alpha * alpha;
    const float rx = (sx - ax) * t + ax;
    const float ry = (sy - ay) * t + ay;
    *reinterpret_cast<float*>(icon + 0x64u) = rx;
    *reinterpret_cast<float*>(icon + 0x68u) = ry;
    *reinterpret_cast<float*>(icon + 0x70u) = nz;
    return 1u;
}

uint8_t __fastcall DetourMapIconUpdate(uint8_t* icon) {
    MapIconFrameEnv env{};
    if (!icon || !BuildMapIconFrameEnv(env)) {
        return g_orig_mapicon_upd(icon);
    }
    return UpdateMapIconExactInline(icon, env);
}

void __fastcall DetourMapIconWorker(uint8_t* work) {
    MapIconFrameEnv env{};
    if (!work || !BuildMapIconFrameEnv(env)) {
        g_orig_mapicon_work(work);
        return;
    }
    auto* cur_ptr   = reinterpret_cast<volatile long*>(work);
    const int32_t n = *reinterpret_cast<const int32_t*>(work + 0x18u);
    const int32_t chunk = *reinterpret_cast<const int32_t*>(work + 0x20u);
    int32_t i = static_cast<int32_t>(_InterlockedExchangeAdd(cur_ptr, chunk));
    if (i >= n) return;

    uint8_t* const tls_ctx = (g_fn_tls_ctx_get && g_w12_tls_reg_ptr) ? g_fn_tls_ctx_get(g_w12_tls_reg_ptr) : nullptr;
    auto* const icons_arr  = *reinterpret_cast<uint8_t* const* const*>(*reinterpret_cast<const uint8_t* const*>(work + 0x28u) + 8u);
    auto* const flags_arr  = *reinterpret_cast<uint8_t* const*>(*reinterpret_cast<const uint8_t* const*>(work + 0x30u) + 8u);

    for (;;) {
        const int32_t end = (i + chunk < n) ? (i + chunk) : n;
        for (; i < end; ++i) {
            if (tls_ctx) *reinterpret_cast<int32_t*>(tls_ctx + 0x10u) = i;
            if (i + 4 < end) {
                uint8_t* picon = icons_arr[i + 4];
                if (picon) {
                    _mm_prefetch(reinterpret_cast<const char*>(picon + 0x58u), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(picon + 0x80u), _MM_HINT_T0);
                }
            }
            uint8_t* icon = icons_arr[i];
            if (*(icon + 0x8Cu) == 0u) {
                flags_arr[i] = 2u;
            } else if (UpdateMapIconExactInline(icon, env) != 0u) {
                flags_arr[i] = 1u;
            }
        }
        if (end >= n) break;
        i = static_cast<int32_t>(_InterlockedExchangeAdd(cur_ptr, chunk));
        if (i >= n) break;
    }
}

// Eigen 5.0.1 Bloat Cleanup (0x010BBEE0, 0x01E70B90, 0x003A9770, 0x01E73FA0)
using FnEigenAssertStore = void*(__fastcall*)(void* dst, int64_t r, int64_t c, const uint32_t* val);
using FnQuatSlerp        = float*(__fastcall*)(const float* q0, float* out, const float* t_ptr, const float* q1);

FnEigenAssertStore g_orig_eigen_assert = nullptr;
FnQuatSlerp        g_orig_quat_slerp   = nullptr;

void* __fastcall DetourEigenAssertStore(void* dst, int64_t /*r*/, int64_t /*c*/, const uint32_t* val) noexcept {
    *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(dst) + 4u) = *val;
    return dst;
}

float* __fastcall DetourQuatSlerp(const float* q0, float* out, const float* t_ptr, const float* q1) {
    const float t = *t_ptr;
    if (t == 0.0f) {
        const __m128 v0 = _mm_loadu_ps(q0);
        const __m128 v1 = _mm_loadu_ps(q1);
        const __m128 prod = _mm_mul_ps(v0, v1);
        float p[4];
        _mm_storeu_ps(p, prod);
        const float dot = (p[0] + p[1]) + (p[2] + p[3]);
        if (std::isfinite(dot)) {
            _mm_storeu_ps(out, v0);
            return out;
        }
    } else if (t == 1.0f) {
        const __m128 v0 = _mm_loadu_ps(q0);
        const __m128 v1 = _mm_loadu_ps(q1);
        const __m128 prod = _mm_mul_ps(v0, v1);
        float p[4];
        _mm_storeu_ps(p, prod);
        const float dot = (p[0] + p[1]) + (p[2] + p[3]);
        if (std::isfinite(dot)) {
            const __m128 res = (dot < 0.0f)
                ? _mm_xor_ps(v1, _mm_set1_ps(-0.0f))
                : v1;
            _mm_storeu_ps(out, res);
            return out;
        }
    }
    return g_orig_quat_slerp(q0, out, t_ptr, q1);
}

uint32_t PatchEigenCallsInFunction(uintptr_t host_base, uint32_t fn_begin, uint32_t fn_end,
                                   uint32_t ret4_rva, uint32_t noop_rva) {
    if (!fn_begin || fn_end <= fn_begin) return 0u;
    const uint32_t len = fn_end - fn_begin;
    std::vector<uint8_t> buf(len);
    if (!perf_hook::SafeReadBytes(host_base + fn_begin, buf.data(), len)) return 0u;

    static constexpr uint8_t kMovEax4[5] = { 0xB8u, 0x04u, 0x00u, 0x00u, 0x00u };
    static constexpr uint8_t kNop5[5]    = { 0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u };

    uint32_t patched = 0u;
    for (uint32_t i = 0u; i + 5u <= len; ++i) {
        if (buf[i] != 0xE8u) continue;
        int32_t disp = 0;
        std::memcpy(&disp, buf.data() + i + 1u, 4u);
        const uint32_t tgt = static_cast<uint32_t>(static_cast<int64_t>(fn_begin + i) + 5 + disp);
        if (ret4_rva && tgt == ret4_rva) {
            if (perf_hook::InstallCodeBytesPatch("STELLARIS_W14_EigenRet4", host_base + fn_begin + i, buf.data() + i, kMovEax4, 5u)) {
                ++patched;
                i += 4u;
            }
        } else if (noop_rva && tgt == noop_rva) {
            if (perf_hook::InstallCodeBytesPatch("STELLARIS_W14_EigenNoop", host_base + fn_begin + i, buf.data() + i, kNop5, 5u)) {
                ++patched;
                i += 4u;
            }
        }
    }
    return patched;
}

} // namespace

bool InitMain2322Accel(uintptr_t host_base, const Main2322Config& cfg) {
    g_stats = Main2322Stats{};
    const auto& s = stellaris_sigs::g_sigs;
    bool any_ok = false;

    if (s.rva_gui_is_visible_fn)    g_gui_is_vis_va   = host_base + s.rva_gui_is_visible_fn;
    if (s.rva_gui_should_render_fn) g_gui_shd_rnd_va  = host_base + s.rva_gui_should_render_fn;
    if (s.rva_icf_ret_true_fn)      g_icf_ret_true_va = host_base + s.rva_icf_ret_true_fn;

    // CGuiObject::IsParentVisible + CGui::RenderNode
    if (cfg.gui_render_devirt && g_gui_is_vis_va && g_gui_shd_rnd_va && g_icf_ret_true_va) {
        if (s.rva_gui_is_parent_vis_fn &&
            perf_hook::InstallNear5Detour("STELLARIS_M4_IsParentVis",
                                          host_base + s.rva_gui_is_parent_vis_fn,
                                          s.near_gui_is_parent_vis_fn,
                                          &DetourIsParentVisible,
                                          &g_orig_is_parent_vis)) {
            ++g_stats.m4_gui_devirt_hooks;
            any_ok = true;
        }
        if (s.rva_gui_render_node_loop_site && s.rva_gui_render_node_draw_tgt && s.rva_gui_render_node_skip_tgt &&
            InstallRenderNodeDevirtStub(host_base + s.rva_gui_render_node_loop_site,
                                        host_base + s.rva_gui_render_node_draw_tgt,
                                        host_base + s.rva_gui_render_node_skip_tgt)) {
            ++g_stats.m4_gui_devirt_hooks;
            any_ok = true;
        }
    }

    // EffectButton frame-gov gate + false-parent memo + CButtonEffect::Potential
    if (cfg.effbtn_visual_gate) {
        if (s.rva_effbtn_loop_site && s.rva_effbtn_loop_done && s.rva_effbtn_arr_ptr &&
            s.rva_effbtn_arr_cnt && s.rva_effbtn_update_fn && s.rva_gui_is_parent_vis_fn) {
            g_effbtn_arr_slot  = reinterpret_cast<const uint8_t* const* const*>(host_base + s.rva_effbtn_arr_ptr);
            g_effbtn_cnt_slot  = reinterpret_cast<const int32_t*>(host_base + s.rva_effbtn_arr_cnt);
            g_fn_effbtn_update = reinterpret_cast<FnEffBtnUpdate>(host_base + s.rva_effbtn_update_fn);
            if (!g_orig_is_parent_vis) {
                g_orig_is_parent_vis = reinterpret_cast<FnGuiBoolVfn>(host_base + s.rva_gui_is_parent_vis_fn);
            }
            if (InstallEffBtnLoopStub(host_base + s.rva_effbtn_loop_site, host_base + s.rva_effbtn_loop_done)) {
                ++g_stats.m2_effbtn_hooks;
                any_ok = true;
            }
        }
        if (s.rva_btneff_potential_fn &&
            perf_hook::InstallNear5Detour("STELLARIS_M2_BtnEffPot",
                                          host_base + s.rva_btneff_potential_fn,
                                          s.near_btneff_potential_fn,
                                          &DetourButtonEffectPotential,
                                          &g_orig_btneff_pot)) {
            ++g_stats.m2_effbtn_hooks;
            any_ok = true;
        }
    }

    // CGuiObject::UpdatePosition serial fast-path (`75 23` -> `90 90`)
    if (cfg.guipos_serial_fast && s.rva_guipos_parfor_jne_site) {
        uint8_t cur[2]{};
        if (perf_hook::SafeReadBytes(host_base + s.rva_guipos_parfor_jne_site, cur, 2u) &&
            cur[0] == 0x75u && cur[1] == 0x23u) {
            static constexpr uint8_t kNop2[2] = { 0x90u, 0x90u };
            if (perf_hook::InstallCodeBytesPatch("STELLARIS_M3a_GuiPosSerial", host_base + s.rva_guipos_parfor_jne_site, cur, kNop2, 2u)) {
                g_stats.m3a_guipos_patched = true;
                any_ok = true;
            }
        }
    }

    // CGuiObject::UpdatePosition SSE2 STLF-free iterative DFS detour (LTCG-safe wrapper)
    if (cfg.guipos_serial_fast && s.rva_gui_update_pos_fn &&
        VerifyGuiUpdatePosPrologue(host_base + s.rva_gui_update_pos_fn)) {
        void* stub = EmitGuiUpdatePosLtcgStub(host_base + s.rva_gui_update_pos_fn);
        if (stub &&
            perf_hook::InstallNear5Detour("STELLARIS_M3b_GuiUpdatePos",
                                          host_base + s.rva_gui_update_pos_fn,
                                          s.near_gui_update_pos_fn,
                                          stub,
                                          &g_orig_gui_update_pos)) {
            ++g_stats.m4_gui_devirt_hooks;
            any_ok = true;
        }
    }

    if (cfg.aura_scratch_and_full && s.rva_aura_scratch_global && s.rva_aura_scratch_clear_fn &&
        s.rva_aura_scratch_resize_fn && s.rva_aura_parfor_fn && s.rva_collect_aura_sources_fn &&
        s.rva_ship_pool_ptr && s.rva_null_ship_ptr && s.rva_galactic_obj_db && s.rva_invalid_galactic_obj &&
        s.rva_country_pool_ptr && s.rva_null_country_ptr && s.rva_ship_get_owner_fn &&
        s.rva_country_is_hostile_fn && s.rva_country_is_friendly_fn && s.rva_crt_new_fn) {
        g_aura_scratch_va  = host_base + s.rva_aura_scratch_global;
        g_m5_ship_pool     = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_ship_pool_ptr);
        g_m5_null_ship     = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_ship_ptr);
        g_m5_gal_pool      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_galactic_obj_db);
        g_m5_null_gal      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_invalid_galactic_obj);
        g_m5_cty_pool      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_country_pool_ptr);
        g_m5_null_cty      = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_null_country_ptr);
        g_fn_ship_get_owner = reinterpret_cast<FnShipGetOwner>(host_base + s.rva_ship_get_owner_fn);
        g_fn_cty_hostile    = reinterpret_cast<FnCtyHostile>(host_base + s.rva_country_is_hostile_fn);
        g_fn_cty_friendly   = reinterpret_cast<FnCtyFriendly>(host_base + s.rva_country_is_friendly_fn);
        g_fn_crt_new        = reinterpret_cast<FnCrtNew>(host_base + s.rva_crt_new_fn);

        if (!g_aura_sys_table) {
            g_aura_sys_table = new (std::nothrow) SharedSysAuraEntry[kAuraSysCap]();
        }
        if (!g_aura_ship_arena) {
            g_aura_ship_arena = new (std::nothrow) CachedSysAuraShip[kAuraArenaCap]();
        }

        // Install CollectFleetAuraSources FIRST so if it fails, we do NOT skip Clear/Resize!
        if (perf_hook::InstallNear5Detour("STELLARIS_M5_CollectAuras",
                                          host_base + s.rva_collect_aura_sources_fn,
                                          s.near_collect_aura_sources_fn,
                                          &DetourCollectFleetAuraSources,
                                          &g_orig_collect_auras)) {
            ++g_stats.m5_aura_hooks;
            if (perf_hook::InstallNear5Detour("STELLARIS_M5_AuraParFor",
                                              host_base + s.rva_aura_parfor_fn,
                                              s.near_aura_parfor_fn,
                                              &DetourAuraParFor,
                                              &g_orig_aura_parfor)) {
                ++g_stats.m5_aura_hooks;
            }
            if (perf_hook::InstallNear5Detour("STELLARIS_M5_AuraClear",
                                              host_base + s.rva_aura_scratch_clear_fn,
                                              s.near_aura_scratch_clear_fn,
                                              &DetourAuraScratchClear,
                                              &g_orig_aura_clear)) {
                ++g_stats.m5_aura_hooks;
            }
            if (perf_hook::InstallNear5Detour("STELLARIS_M5_AuraResize",
                                              host_base + s.rva_aura_scratch_resize_fn,
                                              s.near_aura_scratch_resize_fn,
                                              &DetourAuraScratchResize,
                                              &g_orig_aura_resize)) {
                ++g_stats.m5_aura_hooks;
            }
            any_ok = true;
        }
    }

    // Serial aura-diff loop prefetch + zero-aura inline skip & CShip::TickAuras fast path
    if (cfg.aura_scratch_and_full) {
        if (s.rva_aura_diff_loop_site &&
            InstallAuraDiffLoopStub(host_base + s.rva_aura_diff_loop_site)) {
            ++g_stats.m5_aura_hooks;
            any_ok = true;
        }
        if (s.rva_ship_aura_tick_fn && s.rva_aura_entry_get_fn &&
            VerifyShipTickAurasAndGetDef(host_base + s.rva_ship_aura_tick_fn,
                                         host_base + s.rva_aura_entry_get_fn)) {
            g_aura_icf_ret_true_va  = s.rva_icf_ret_true_fn ? (host_base + s.rva_icf_ret_true_fn) : 0u;
            g_fn_aura_entry_get_def = reinterpret_cast<FnAuraEntryGetDef>(host_base + s.rva_aura_entry_get_fn);
            if (perf_hook::InstallNear5Detour("STELLARIS_AuraEntry_GetDef",
                                              host_base + s.rva_aura_entry_get_fn,
                                              s.near_aura_entry_get_fn,
                                              &DetourAuraEntryGetDef,
                                              &g_orig_aura_entry_get_def)) {
                g_fn_aura_entry_get_def = g_orig_aura_entry_get_def;
                ++g_stats.m5_aura_hooks;
                any_ok = true;
            }
            if (perf_hook::InstallNear5Detour("STELLARIS_Ship_TickAuras",
                                              host_base + s.rva_ship_aura_tick_fn,
                                              s.near_ship_aura_tick_fn,
                                              &DetourShipTickAuras,
                                              &g_orig_ship_tick_auras)) {
                ++g_stats.m5_aura_hooks;
                any_ok = true;
            }
        }
    }

    if (cfg.graph_pos_hash_index && s.rva_get_graph_pos_fn && s.rva_graph_pos_loop_fn &&
        s.rva_ingame_idler_ptr && s.rva_vec3_copy_fn && s.rva_graph_scale_a_ptr && s.rva_graph_scale_b_ptr) {
        g_m6_idler_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_ingame_idler_ptr);
        g_fn_vec3_copy   = reinterpret_cast<FnVec3Copy>(host_base + s.rva_vec3_copy_fn);
        g_m6_scale_a_ptr = reinterpret_cast<const float*>(host_base + s.rva_graph_scale_a_ptr);
        g_m6_scale_b_ptr = reinterpret_cast<const float*>(host_base + s.rva_graph_scale_b_ptr);
        if (perf_hook::InstallNear5Detour("STELLARIS_M6_GraphPosLoop",
                                          host_base + s.rva_graph_pos_loop_fn,
                                          s.near_graph_pos_loop_fn,
                                          &DetourGraphPosLoop,
                                          &g_orig_graph_pos_loop)) {
            ++g_stats.m6_graph_pos_hooks;
            if (perf_hook::InstallNear5Detour("STELLARIS_M6_GetGraphPos",
                                              host_base + s.rva_get_graph_pos_fn,
                                              s.near_get_graph_pos_fn,
                                              &DetourGetGraphicalPosition,
                                              &g_orig_get_graph_pos)) {
                ++g_stats.m6_graph_pos_hooks;
            }
            any_ok = true;
        }
    }

    // CPdxEntityManager::GetEntitiesInScenes (true LTCG leaf preserving xmm0..xmm5 -> wrap!)
    if (cfg.entities_in_scenes_opt && s.rva_get_entities_in_scenes_fn) {
        if (perf_hook::InstallNear5LeafDetour("STELLARIS_M7_GetEntScenes",
                                              host_base + s.rva_get_entities_in_scenes_fn,
                                              s.near_get_entities_in_scenes_fn,
                                              &DetourGetEntitiesInScenes,
                                              &g_orig_get_ent_scenes)) {
            g_stats.m7_ent_scenes_hooked = true;
            any_ok = true;
        }
    }

    if (cfg.fleet_combat_m8_opt) {
        if (s.rva_fc_update_isqrt_site && s.rva_fc_update_isqrt_done &&
            InstallM8Isqrt64Stub(host_base + s.rva_fc_update_isqrt_site,
                                 host_base + s.rva_fc_update_isqrt_done)) {
            ++g_stats.m8_fc_patches;
            any_ok = true;
        }
        if (s.rva_fc_target_dedup_site && s.rva_fc_target_dedup_done &&
            s.rva_fc_resolve_target_fn && s.rva_fc_null_target_ptr) {
            g_fn_fc_resolve_tgt = reinterpret_cast<FnFcResolveTarget>(host_base + s.rva_fc_resolve_target_fn);
            g_fc_null_tgt_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_fc_null_target_ptr);
            if (InstallM8TargetDedupStub(host_base + s.rva_fc_target_dedup_site,
                                         host_base + s.rva_fc_target_dedup_done)) {
                ++g_stats.m8_fc_patches;
                any_ok = true;
            }
        }
    }

    if (cfg.mapicon_worker_hoist && s.rva_mapicon_update_fn && s.rva_game_ptr &&
        s.rva_ingame_idler_ptr && s.rva_graphics_ptr) {
        g_w12_game_slot   = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_game_ptr);
        g_w12_idler_slot  = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_ingame_idler_ptr);
        g_w12_gfx_slot    = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_graphics_ptr);
        if (s.rva_tls_ctx_get_fn)  g_fn_tls_ctx_get  = reinterpret_cast<FnTlsCtxGet>(host_base + s.rva_tls_ctx_get_fn);
        if (s.rva_tls_ctx_reg_ptr) g_w12_tls_reg_ptr = reinterpret_cast<void*>(host_base + s.rva_tls_ctx_reg_ptr);

        if (perf_hook::InstallNear5Detour("STELLARIS_W12_MapIconUpd",
                                          host_base + s.rva_mapicon_update_fn,
                                          s.near_mapicon_update_fn,
                                          &DetourMapIconUpdate,
                                          &g_orig_mapicon_upd)) {
            ++g_stats.w12_mapicon_hooks;
            any_ok = true;
        }
        if (s.rva_mapicon_worker_fn &&
            perf_hook::InstallNear5Detour("STELLARIS_W12_MapIconWork",
                                          host_base + s.rva_mapicon_worker_fn,
                                          s.near_mapicon_worker_fn,
                                          &DetourMapIconWorker,
                                          &g_orig_mapicon_work)) {
            ++g_stats.w12_mapicon_hooks;
            any_ok = true;
        }
    }

    if (cfg.eigen_bloat_cleanup) {
        if (s.rva_eigen_ret4_fn || s.rva_eigen_noop_fn) {
            g_stats.w14_eigen_patches += PatchEigenCallsInFunction(
                host_base, s.rva_octree_update_fn, s.rva_octree_update_end, s.rva_eigen_ret4_fn, s.rva_eigen_noop_fn);
            g_stats.w14_eigen_patches += PatchEigenCallsInFunction(
                host_base, s.rva_skel_update_fn, s.rva_skel_update_end, s.rva_eigen_ret4_fn, s.rva_eigen_noop_fn);
            if (g_stats.w14_eigen_patches > 0u) any_ok = true;
        }
        if (s.rva_eigen_assert_store_fn &&
            perf_hook::InstallNear5Detour("STELLARIS_W14_EigenAssert",
                                          host_base + s.rva_eigen_assert_store_fn,
                                          s.near_eigen_assert_store_fn,
                                          &DetourEigenAssertStore,
                                          &g_orig_eigen_assert)) {
            ++g_stats.w14_eigen_hooks;
            any_ok = true;
        }
        if (s.rva_quat_slerp_fn &&
            perf_hook::InstallNear5Detour("STELLARIS_W14_QuatSlerp",
                                          host_base + s.rva_quat_slerp_fn,
                                          s.near_quat_slerp_fn,
                                          &DetourQuatSlerp,
                                          &g_orig_quat_slerp)) {
            ++g_stats.w14_eigen_hooks;
            any_ok = true;
        }
    }

    return any_ok;
}

void NotifySessionReset() noexcept {
    g_aura_pass_active.store(false, std::memory_order_release);
    g_aura_last_pass_ep.store(0u, std::memory_order_release);
    uint32_t ep = g_aura_pass_epoch.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    if ((ep & 0x7FFFFFFFu) == 0u) {
        if (g_aura_sys_table) {
            for (uint32_t i = 0u; i < kAuraSysCap; ++i) {
                g_aura_sys_table[i].tag.store(0u, std::memory_order_relaxed);
            }
        }
        g_aura_pass_epoch.fetch_add(1u, std::memory_order_acq_rel);
    }
    g_false_par_session_gen.fetch_add(1u, std::memory_order_release);
    std::memset(g_false_par_cache, 0, sizeof(g_false_par_cache));
    g_false_par_gen = 1u;
    g_graph_pos_idx.active_tid.store(0u, std::memory_order_release);
}

void NotifyProcessShutdown() noexcept {
    g_shutting_down.store(true, std::memory_order_release);
}

Main2322Stats GetMain2322Stats() noexcept {
    return g_stats;
}

int32_t GetEntitiesInScenesFastForTest(const uint8_t* mgr, uint32_t mask, void** out_buf, int32_t out_cap) noexcept {
    return DetourGetEntitiesInScenes(mgr, mask, out_buf, out_cap);
}

} // namespace stellaris_main2322

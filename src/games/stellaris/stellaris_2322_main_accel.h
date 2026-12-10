#pragma once
#include <cstdint>

namespace stellaris_main2322 {

struct Main2322Config {
    bool effbtn_visual_gate     = true; // EffectButton frame-gov gate + false-parent memo + ButtonEffect::Potential fast path
    bool guipos_serial_fast     = true; // CGuiObject::UpdatePosition serial fast-path (kills micro-ParallelFor storm)
    bool gui_render_devirt      = true; // CGui::RenderNode & IsParentVisible devirtualization + sibling/parent prefetch
    bool aura_scratch_and_full  = true; // s_AuraScratch high-water reuse + CollectFleetAuraSources full detour
    bool graph_pos_hash_index   = true; // GetGraphicalPosition O(N)->O(1) per-pass flat hash index
    bool entities_in_scenes_opt = true; // CPdxEntityManager::GetEntitiesInScenes outer-loop mask hoist + SSE2
    bool fleet_combat_m8_opt    = true; // CFleetCombat::Update unpatched isqrt64 + target-resolve dedup
    bool mapicon_worker_hoist   = true; // CMapIcon::UpdateFadeAndProject + worker invariant hoist & inline math
    bool eigen_bloat_cleanup    = true; // Eigen 5.0.1 ret4/noop 5B patch + assert bypass + Quaternionf::slerp fast path
};

struct Main2322Stats {
    uint32_t m2_effbtn_hooks      = 0;
    bool     m3a_guipos_patched   = false;
    uint32_t m4_gui_devirt_hooks  = 0;
    uint32_t m5_aura_hooks        = 0;
    uint32_t m6_graph_pos_hooks   = 0;
    bool     m7_ent_scenes_hooked = false;
    uint32_t m8_fc_patches        = 0;
    uint32_t w12_mapicon_hooks    = 0;
    uint32_t w14_eigen_patches    = 0;
    uint32_t w14_eigen_hooks      = 0;
};

bool InitMain2322Accel(uintptr_t host_base, const Main2322Config& cfg);
void NotifySessionReset() noexcept;
void NotifyProcessShutdown() noexcept;
Main2322Stats GetMain2322Stats() noexcept;

// Pure-logic kernel exposed for offline bit-exact parity unit tests
int32_t GetEntitiesInScenesFastForTest(const uint8_t* mgr, uint32_t mask, void** out_buf, int32_t out_cap) noexcept;

} // namespace stellaris_main2322

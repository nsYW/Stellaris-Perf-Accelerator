#pragma once
#include <cstdint>

namespace stellaris_main2322 {

struct Main2322Config {
    bool effbtn_visual_gate     = true;
    bool guipos_serial_fast     = true;
    bool gui_render_devirt      = true;
    bool aura_scratch_and_full  = true;
    bool graph_pos_hash_index   = true;
    bool entities_in_scenes_opt = true;
    bool fleet_combat_m8_opt    = true;
    bool mapicon_worker_hoist   = true;
    bool eigen_bloat_cleanup    = true;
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

int32_t GetEntitiesInScenesFastForTest(const uint8_t* mgr, uint32_t mask, void** out_buf, int32_t out_cap) noexcept;

}

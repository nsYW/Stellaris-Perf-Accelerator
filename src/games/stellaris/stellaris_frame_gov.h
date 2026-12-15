#pragma once
#include <cstdint>

namespace stellaris_frame {

struct FrameGovConfig {
    bool   fg_speed5_decouple             = true;
    bool   fg_invasive_scene_skip         = false; // Opt-in: also skip GUI hover/map/entity/particle/Steam updaters on decoupled frames
    double fg_speed5_render_ms            = 16.0;
    double fg_speed5_lategame_render_ms   = 16.0;
    double fg_speed5_midtick_render_ms    = 50.0;
    double fg_input_grace_ms              = 250.0;
    double bg_render_interval_ms          = 350.0;
    bool   startup_skip_vsync             = true;
    bool   enable_fastfwd_render_throttle = true;
};

struct FrameGovStats {
    bool     present_hooked          = false;
    uint32_t decouple_hooks          = 0;
    bool     fastfwd_render_hooked   = false;
    uint64_t present_calls           = 0;
    uint64_t present_vsync_skipped   = 0;
    uint64_t frames_skipped          = 0;
    uint64_t gui_hover_skipped       = 0;
    uint64_t mapicons_skipped        = 0;
    uint64_t uigrid_skipped          = 0;
    uint64_t midtick_blocked         = 0;
    uint64_t fastfwd_render_skips    = 0;
    uint64_t map_graphics_skipped    = 0;
    uint64_t entity_graphics_skipped = 0;
    uint64_t topbar_skipped          = 0;
    uint64_t particle_skipped        = 0;
    uint64_t entity_scene_skipped    = 0;
    uint64_t steam_skipped           = 0;
    uint64_t steam_cloud_skipped     = 0;
};

bool   InitFrameGovernor(uintptr_t host_base, const FrameGovConfig& cfg);
double NowMs() noexcept;
void   NotifyDailyTick(double tick_start_ms, double tick_end_ms) noexcept;
void   NotifySessionReset() noexcept;
bool   IsSkippingVisualFrame() noexcept;
FrameGovStats GetFrameGovStats() noexcept;

} // namespace stellaris_frame

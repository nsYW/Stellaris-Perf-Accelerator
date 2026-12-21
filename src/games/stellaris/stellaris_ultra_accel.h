#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_ultra {

struct UltraAccelConfig {
    bool enable_n4b_opmod_val         = true;
    bool enable_n5_fleet_order_prog   = true;
    bool enable_n6_pooled_mod_cache   = true;
    bool enable_n9_diplo_acc          = true;
    bool enable_n10_dag_and_fleet_mov = true;
    bool enable_n11_cb_and_devirt     = true;
    bool enable_n12b_stargraph_astar  = true;
    bool enable_n14_ethic_and_ship    = true;
    bool enable_n15_hab_and_species   = true;
    bool enable_n16_micro_batch       = true;
    bool enable_u9_mod_recalc_cache   = true;
    bool enable_u10_popgroup_suite    = true;
    bool enable_u11_shared_leaves     = true;
    bool enable_t123_stargraph_nav    = true;
    bool enable_c2_res_is_visible     = true;
    bool enable_c5_devirt_expand      = true;
    bool enable_c7_econ_tbl_simd      = true;
    bool enable_c8_surveyed_sys_cache = true;
    bool enable_c9_micro_suite        = true;
    bool enable_endgame_deep_ultra    = true;
};

struct UltraAccelStats {
    uint32_t hooks_installed   = 0;
    uint32_t patches_installed = 0;
    uint64_t n4b_const_hits    = 0;
    uint64_t n5_fast_hits      = 0;
    uint64_t n6_clone_hits     = 0;
    uint64_t n9_memo_hits      = 0;
    uint64_t n10_fast_skips    = 0;
    uint64_t n11_cb_skips      = 0;
    uint64_t n12b_fast_paths   = 0;
    uint64_t n14_ethic_hits    = 0;
    uint64_t n15_species_hits  = 0;
    uint64_t n16_fast_hits     = 0;
    uint64_t u8_l2_and_wa_hits = 0;
    uint64_t u9_modnode_hits   = 0;
    uint64_t u10_popgroup_hits = 0;
    uint64_t u11_leaf_hits         = 0;
    uint32_t u11_devirt_sites      = 0;
    uint64_t t1_danger_hits        = 0;
    uint64_t t2_path_and_comp_hits = 0;
    uint64_t t3_alt_queries        = 0;
    uint64_t c2_res_vis_hits       = 0;
    uint64_t c7_econ_tbl_ops       = 0;
    uint64_t c8_surveyed_fast_runs = 0;
    uint64_t c9_micro_hits         = 0;
};

bool InitUltraAccel(uintptr_t host_base, const UltraAccelConfig& cfg);
void NotifyDailyTick() noexcept;
void NotifySessionReset() noexcept;
UltraAccelStats GetUltraAccelStats() noexcept;

int64_t CalcFleetOrderProgressExactForTest(int64_t m_target,
                                           int64_t m_11c,
                                           int64_t m_11d) noexcept;

void ApplyHabModsSse2ForTest(const int32_t* keys,
                             int32_t key_cnt,
                             const int64_t* vals16_as_i64pair,
                             int32_t val_cnt,
                             int64_t min_1e4,
                             bool clamp_1e4,
                             int64_t min_1e6,
                             bool clamp_1e6,
                             uint8_t& flag_a,
                             uint8_t& flag_b,
                             int64_t& val_a,
                             int64_t& val_b) noexcept;

int32_t TimedFlagsTickSse2ForTest(uint16_t* ids,
                                  int32_t* f28,
                                  int32_t* timers,
                                  int32_t count) noexcept;

int64_t StarGraphGenResetForTest(int32_t num_stars,
                                 int32_t start_id,
                                 int32_t goal_id,
                                 const int32_t* adj_offsets,
                                 const int32_t* adj_targets,
                                 const int64_t* adj_costs,
                                 int32_t* out_path,
                                 int32_t max_path,
                                 int32_t* out_path_len,
                                 uint32_t num_runs) noexcept;

void RHTableU64AssignForTest(uint8_t* dst_table,
                             const uint8_t* src_table,
                             const void* empty_sentinel,
                             void* (*alloc_fn)(size_t),
                             void (*free_fn)(void*),
                             bool* out_used_zero_alloc = nullptr) noexcept;

int64_t CalcHappinessSse2ForTest(const int32_t* keys,
                                 int32_t key_cnt,
                                 const int64_t* vals16_as_i64pair,
                                 int32_t val_cnt,
                                 int64_t base_happiness,
                                 bool has_arch,
                                 int32_t arch_mod_id,
                                 bool is_enslaved,
                                 bool has_cat,
                                 int32_t cat_mod_id,
                                 uint32_t clamp_bit5_mask) noexcept;

int64_t CalcMod16ESse2ForTest(const int32_t* keys,
                              int32_t key_cnt,
                              const int64_t* vals16_as_i64pair,
                              int32_t val_cnt,
                              int64_t base_val,
                              int64_t min_clamp,
                              bool clamp_bit5,
                              int32_t pop_size) noexcept;

struct StarGraphTestEdge {
    int32_t dst       = 0;
    int64_t base_cost = 0;
    uint8_t is_bypass = 0;
};

struct StarGraphTestHub {
    int64_t        base_cost     = 0;
    const int32_t* members       = nullptr;
    int32_t        member_count  = 0;
    const uint8_t* member_usable = nullptr;
};

struct StarGraphTestResult {
    int64_t cost           = -100000;
    int32_t hops           = 0;
    int32_t expanded_nodes = 0;
};

bool StarGraphAltHubForTest(int32_t num_stars,
                            int32_t start_id,
                            int32_t goal_id,
                            const int32_t* hl_offsets,
                            const StarGraphTestEdge* hl_edges,
                            const StarGraphTestHub* hubs,
                            int32_t num_hubs,
                            const uint8_t* node_blocked,
                            const uint8_t* node_dangerous,
                            int64_t storm_weight,
                            const uint8_t* node_storm,
                            StarGraphTestResult* out_ref_dijkstra,
                            StarGraphTestResult* out_alt_hub) noexcept;

bool ReachabilityCompPruneForTest(int32_t num_stars,
                                  int32_t start_id,
                                  int32_t goal_id,
                                  const int32_t* adj_offsets,
                                  const int32_t* adj_targets,
                                  const StarGraphTestHub* hubs,
                                  int32_t num_hubs,
                                  const uint8_t* passable,
                                  bool* out_bfs_reachable = nullptr) noexcept;

struct StarGraphTestBypass {
    int32_t src = 0;
    int32_t dst = 0;
};

struct StarGraphBctTestResult {
    bool    bct_rejected   = false;
    bool    fast_reachable = false;
    bool    bfs_reachable  = false;
    int32_t num_arts       = 0;
    int32_t num_safe_arts  = 0;
    bool    overflow_arts  = false;
};

bool StarGraphBctFastRejectForTest(int32_t num_stars,
                                   int32_t start_id,
                                   int32_t goal_id,
                                   const int32_t* hl_offsets,
                                   const int32_t* hl_targets,
                                   const StarGraphTestHub* hubs,
                                   int32_t num_hubs,
                                   const StarGraphTestBypass* dir_bypasses,
                                   int32_t num_dir_bypasses,
                                   const uint8_t* passable,
                                   StarGraphBctTestResult* out_result) noexcept;

struct EconFlatI64Arr {
    int64_t* data  = nullptr;
    int32_t  cap   = 0;
    int32_t  count = 0;
};

struct EconSubEntry {
    EconFlatI64Arr* arr = nullptr;
    uint64_t        pad[3]{};
};

struct EconResourceTableTest {
    EconFlatI64Arr* total     = nullptr;
    uint64_t        pad_08[3]{};
    uintptr_t       subs_vtbl = 0u;
    EconSubEntry*   subs_data = nullptr;
    int32_t         subs_cap  = 0;
    int32_t         subs_cnt  = 0;
};

struct EconUnitNetTest {
    EconResourceTableTest income{};
    EconResourceTableTest upkeep{};
    EconResourceTableTest balance{};
};

void EconTblResetForTest(EconResourceTableTest* tbl) noexcept;
void EconTblAddForTest(EconResourceTableTest* dst, const EconResourceTableTest* src) noexcept;
void EconUnitNetForTest(EconUnitNetTest* unit) noexcept;

void BorderRasterRowMajorForTest(const uint32_t* grid,
                                 uint8_t* pixels,
                                 int32_t width,
                                 int32_t min_x,
                                 int32_t min_y,
                                 int32_t max_x,
                                 int32_t max_y,
                                 uint32_t target_id) noexcept;

struct VoronoiBBoxForTest {
    int32_t min_x;
    int32_t min_y;
    int32_t max_x;
    int32_t max_y;
};

bool VoronoiRleRasterizeForTest(const uint32_t* grid,
                                uint32_t grid_len,
                                uint8_t* pixels,
                                int32_t width,
                                const VoronoiBBoxForTest* bboxes,
                                uint32_t bbox_cnt,
                                uint32_t sys_idx,
                                uint32_t sys_id) noexcept;

}

#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_ultra {

struct UltraAccelConfig {
    bool enable_n4b_opmod_val         = true; // Opinion modifier constant-value fast path
    bool enable_n5_fleet_order_prog   = true; // Fleet order progress direct 3-ID formula
    bool enable_n6_pooled_mod_cache   = true; // Recalc-pass TLS content-keyed CPooledModifier clone dedup
    bool enable_n9_diplo_acc          = true; // AI diplomacy acceptance ParFor memo + zero-tooltip skip
    bool enable_n10_dag_and_fleet_mov = true; // DAG empty-skip, fleet movement early-out, duplicate call skip
    bool enable_n11_cb_and_devirt     = true; // Casus belli manager early-out + concrete IsValid 10B devirt
    bool enable_n12b_stargraph_astar  = true; // Generation-stamped zero-memset CStarGraph::FindPath
    bool enable_n14_ethic_and_ship    = true; // Ethic attraction memo + ship repair/stats/designer opts
    bool enable_n15_hab_and_species   = true; // LTCG-safe SSE2 hab mods, zero-heap hab, fast species dedup
    bool enable_n16_micro_batch       = true; // Triggered mods/res skips, LTCG-safe SSE2 timed flags, tech shrink-wrap
    bool enable_u9_mod_recalc_cache   = true; // ModMgr::RecalcWorker hoist + EnsureUpToDate + AddNode filtered-view cache
    bool enable_u10_popgroup_suite    = true; // Colonizable species hashset, RHTableU64 assign, SSE2 CalcHappiness & CalcMod16E
    bool enable_u11_shared_leaves     = true; // CB Loop-2 hoist, GetParentSpeciesOrSelf, GetSpeciesRights, global 6B IsValid devirt
    bool enable_t123_stargraph_nav    = true; // StarGraph danger bitset, path/comp cache, gateway hubs & 8-landmark ALT A*
    bool enable_c2_res_is_visible     = true; // CStrategicResource::IsVisibleToCountry TLS L1 + 2-bank lock-free L2
    bool enable_c5_devirt_expand      = true; // Global Pool::IsValid v2 (+0x08/+0x20, r12 SIB) + sys_access redundant vcall
    bool enable_c7_econ_tbl_simd      = true; // CEconResourceTable Reset/AddInPlace/CalcNet SSE2 & memset
    bool enable_c8_surveyed_sys_cache = true; // CSensorData::UpdateSurveyedSystems per-epoch flat metadata cache
    bool enable_c9_micro_suite        = true; // TickTimedModifiers, Tech::GetModifier, BorderTexture SSE2, GetFlagshipDesign
    bool enable_endgame_deep_ultra    = true; // Endgame deep ultra suite (hyper/diplo/AI/policy/sensor/SDF)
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

// Exact fixed-point fleet order daily progress delta:
// Mul1e5Exact(m_target + 100000 + m_11d, m_11c + 100000)
int64_t CalcFleetOrderProgressExactForTest(int64_t m_target,
                                           int64_t m_11c,
                                           int64_t m_11d) noexcept;

// Fused single-pass SSE2 habitability modifier kernel for IDs {0x1E3, 0x1E4, 0x1E5, 0x1E6}.
// vals16_as_i64pair points to val_cnt entries of 16 bytes: [0]=int64 value, [1]=uint32 mod_id (low 32 bits).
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

// SSE2 descending timed-flags tick: decrements >= 0, swap-removes == 1, returns new count.
int32_t TimedFlagsTickSse2ForTest(uint16_t* ids,
                                  int32_t* f28,
                                  int32_t* timers,
                                  int32_t count) noexcept;

// Generation-stamped Dijkstra with hop tie-breaking; returns exact cost or -100000.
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

// Bit-exact CPdxRobinHoodTable<u64,u64>::operator= kernel (24B bucket stride,
// zero-alloc memcpy reuse on matching geometry, portable _BitScanReverse sizing).
void RHTableU64AssignForTest(uint8_t* dst_table,
                             const uint8_t* src_table,
                             const void* empty_sentinel,
                             void* (*alloc_fn)(size_t),
                             void (*free_fn)(void*),
                             bool* out_used_zero_alloc = nullptr) noexcept;

// Single-pass SSE2 CPopGroup::CalcHappiness over {2, arch, 0x19, cat, 0x24C};
// clamp_bit5_mask bit i enables [0, 100000] clamp for slot i.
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

// Baseline-SSE2 CPopGroup::CalcMod16E kernel for modifier ID 0x16E:
// pop_size * Mul1e5Exact(max(clamped(val_16e) + 100000, min_clamp), base_val).
int64_t CalcMod16ESse2ForTest(const int32_t* keys,
                              int32_t key_cnt,
                              const int64_t* vals16_as_i64pair,
                              int32_t val_cnt,
                              int64_t base_val,
                              int64_t min_clamp,
                              bool clamp_bit5,
                              int32_t pop_size) noexcept;

// Pure-logic directed graph + gateway clique virtual super-node + 8-landmark ALT A* kernel.
struct StarGraphTestEdge {
    int32_t dst       = 0;
    int64_t base_cost = 0;
    uint8_t is_bypass = 0;
};

struct StarGraphTestHub {
    int64_t        base_cost     = 0;       // Gateway traversal base cost (> 0)
    const int32_t* members       = nullptr; // Star IDs in this gateway clique
    int32_t        member_count  = 0;       // >= 3
    const uint8_t* member_usable = nullptr; // Optional [member_count]: 1=usable, 0=unusable (null => all usable)
};

struct StarGraphTestResult {
    int64_t cost           = -100000; // Exact shortest path cost, or -100000 if unreachable
    int32_t hops           = 0;       // Exact hop count (0 if start==goal or unreachable)
    int32_t expanded_nodes = 0;       // Number of popped nodes during search
};

// Returns true iff Gateway-Hub + 8-Landmark ALT A* matches reference Dijkstra (cost, hops) bit-for-bit.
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

// Undirected superset passable-component pruning (incl. trapped starts); returns false only if unreachable.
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

// Exact-layout CEconResourceTable / CEconUnitNet SSE2 & memset kernels for offline parity tests.
struct EconFlatI64Arr {
    int64_t* data  = nullptr; // +0x00
    int32_t  cap   = 0;       // +0x08
    int32_t  count = 0;       // +0x0C
};

struct EconSubEntry {
    EconFlatI64Arr* arr = nullptr; // +0x00
    uint64_t        pad[3]{};      // +0x08..+0x1F (stride 0x20)
};

struct EconResourceTableTest {
    EconFlatI64Arr* total     = nullptr; // +0x00
    uint64_t        pad_08[3]{};         // +0x08..+0x1F
    uintptr_t       subs_vtbl = 0u;      // +0x20
    EconSubEntry*   subs_data = nullptr; // +0x28
    int32_t         subs_cap  = 0;       // +0x30
    int32_t         subs_cnt  = 0;       // +0x34
};

struct EconUnitNetTest {
    EconResourceTableTest income{};  // +0x00
    EconResourceTableTest upkeep{};  // +0x38
    EconResourceTableTest balance{}; // +0x70
};

void EconTblResetForTest(EconResourceTableTest* tbl) noexcept;
void EconTblAddForTest(EconResourceTableTest* dst, const EconResourceTableTest* src) noexcept;
void EconUnitNetForTest(EconUnitNetTest* unit) noexcept;

// Row-major SSE2 Voronoi rasterizer over inclusive [min_x..max_x] x [min_y..max_y].
void BorderRasterRowMajorForTest(const uint32_t* grid,
                                 uint8_t* pixels,
                                 int32_t width,
                                 int32_t min_x,
                                 int32_t min_y,
                                 int32_t max_x,
                                 int32_t max_y,
                                 uint32_t target_id) noexcept;

} // namespace stellaris_ultra

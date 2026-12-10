#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_lgext {

struct LateGameExtConfig {
    bool enable_pop_group_count   = true; // CCountPopGroupTrigger::GetCount + CollectPopGroupsInScope
    bool enable_tech_and_mod_trig = true; // GetNumResearchableTechs + AnyGalaxyPlanet + HasModifier + ResolveScopeObject
    bool enable_gamerules_cache   = true; // CGameRules typed wrapper ParFor caches
    bool enable_prereqs_and_civic = true; // CPrerequisites::HasPrereqs + CHasValidCivicTrigger
    bool enable_trait_sse2        = true; // Baseline-SSE2 2-wide 64-bit pointer scans
    bool enable_path_and_hostile  = true; // ReconstructAndCacheSubpaths + CGalacticObject::HasHostileFleetFor
    bool enable_main_micro_opts   = true; // 6 main-thread micro-hotspots
    bool enable_army_and_pop_mod  = true; // CArmyType::CanSpawnOnPlanet + PopGroupModExtract
};

struct LateGameExtStats {
    uint32_t hooks_installed  = 0;
    uint64_t r5_pop_fast_hits = 0;
    uint64_t r7b_hits         = 0;
    uint64_t r8b_hits         = 0;
    uint64_t r12_hits         = 0;
    uint64_t r13_hits         = 0;
    uint64_t r14_hits         = 0;
    uint64_t r15_hits         = 0;
    uint64_t r16_hits         = 0;
};

void InstallLateGameExtAccel(uintptr_t host_base, const LateGameExtConfig& cfg);
void NotifyDailyTick();
void NotifySessionReset();
LateGameExtStats GetLateGameExtStats();

// Baseline-SSE2 2-wide unaligned 64-bit pointer scan returning index or -1
int32_t FindPtr64Sse2ForTest(const uint64_t* arr, int32_t count, uint64_t target);

// O(L) in-place uint32_t reversal helper
void ReverseU32InPlaceForTest(uint32_t* arr, int32_t count);

// 256-bit Bloom prefilter + 4-way unrolled scan over 40-byte modifier entries (key at +0x08)
bool HasMod40BloomCheckForTest(const uint8_t* entries40, int32_t count, const void* target);

// Single-pass extraction of modifier IDs {6..14} from parallel key / 16B-value arrays
void PopModExtract9ForTest(const int32_t* keys, const int64_t* vals16_as_i64pair, int32_t count, int64_t out9[9]);

// Per-country bitset + lazy tri-state kernel for CTechnologyStatus::CountResearchableTechs (area == 3)
int32_t CountResearchableTechsBitsetForTest(const int32_t* a_tech_ids,
                                            const int32_t* a_tech_tiers,
                                            int32_t a_count,
                                            const uint8_t* b_owned_flags,
                                            const uint8_t* b_can_research_flags,
                                            int32_t max_tech_id,
                                            uint8_t count_tiers);

} // namespace stellaris_lgext

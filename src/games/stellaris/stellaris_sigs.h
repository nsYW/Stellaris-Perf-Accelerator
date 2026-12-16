#pragma once
#include <cstdint>
#include <cstddef>

namespace sig_engine {
struct PeView;
struct OverrideTable;
}

namespace stellaris_sigs {

constexpr size_t kMaxDeadQpcSites     = 48u;
constexpr size_t kMaxParForSites      = 24u;
constexpr size_t kMaxIsqrtSites       = 64u;
constexpr size_t kMaxModDefOr20mSites = 8u;
constexpr size_t kMaxEconCaller2Sites = 8u;
constexpr size_t kMaxEconTwinAbSites  = 20u;
constexpr size_t kMaxEconTwinCSites   = 12u;
constexpr size_t kMaxMapIconPruneSites = 16u;

struct DeadQpcSite {
    uint32_t fn_rva   = 0; // Root function RVA containing the dead-store QPC call
    uint32_t call_rva = 0; // Exact RVA of `FF 15 <disp32>` calling QueryPerformanceCounter
};

struct ParForWaitSite {
    uint32_t site_rva = 0; // `cmp rcx, rdx; je pause` (5B: 48 3B CA 74 45)
    uint32_t loop_rva = 0; // Loop head checking task completion (`0x...C60`)
    uint32_t pump_rva = 0; // UI/timer pump target (`0x...D85`)
    uint32_t fn_rva   = 0; // Enclosing ParallelFor launcher function RVA
    uint8_t  near_fn  = 0; // Safe near-5 prologue length of fn_rva
    uint8_t  pad[3]{};
};

struct Isqrt64Site {
    uint32_t site_rva   = 0; // Start of `cmp reg, 1; jle done; ... idiv` loop
    uint32_t resume_rva = 0; // First instruction after `mov reg, r9`
    uint8_t  reg_kind   = 0; // 0 = r8, 1 = rcx
    uint8_t  pad[3]{};
};

struct ResolvedSigs {
    uint32_t pe_timestamp     = 0;
    uint32_t pe_size_of_image = 0;
    uint32_t pe_checksum      = 0;
    bool     from_disk_cache  = false;
    double   solve_ms         = 0.0;

    uint32_t iat_heap_alloc       = 0;
    uint32_t iat_heap_free        = 0;
    uint32_t iat_heap_realloc     = 0;
    uint32_t iat_heap_size        = 0;
    uint32_t iat_switch_to_thread = 0;
    uint32_t iat_qpc              = 0;
    uint32_t iat_qpf              = 0;
    uint32_t iat_d3d_compile      = 0;
    uint32_t iat_get_dblclick     = 0;

    // Mangled PhysFS exports & platform wrappers (negative VFS cache)
    uint32_t rva_physfs_freeze_config = 0;
    uint32_t rva_physfs_set_buffer    = 0;
    uint32_t rva_physfs_file_length   = 0;
    uint32_t rva_physfs_open_read     = 0; // PhysFS open_read (allocates 3 buffers + CreateFileW)
    uint32_t rva_physfs_platform_stat = 0; // __PHYSFS_platformStat (GetFileAttributesExW)

    // Core simulation & frame anchors
    uint32_t rva_daily_update         = 0; // CGameState::DailyUpdate ("Daily Tick! ")
    uint32_t rva_swapchain_present    = 0; // CD3D11Device::Present
    uint32_t rva_script_profiler_flag = 0; // Global byte flag for script_profiler

    // ThreadPool & CTask::Wait cluster
    uint32_t rva_task_wait            = 0; // CTask::Wait
    uint32_t rva_worker_try_pop       = 0; // CTaskManager::TryPopOrSleep
    uint32_t rva_worker_loop          = 0; // CTaskManager::WorkerLoop
    uint32_t rva_worker_entry         = 0; // CTaskManager::WorkerEntry
    uint32_t rva_task_add_worker      = 0; // CTaskManager::AddWorker
    uint32_t rva_task_add_workers     = 0; // CTaskManager::AddWorkers(mgr, count, prio)
    uint32_t rva_localq_try_pop       = 0; // LocalQ::TryPop
    uint32_t rva_globalq_try_pop      = 0; // GlobalQ::TryPop
    uint32_t rva_worker_wake          = 0; // CTaskManager::WorkerWake

    // Modifier & 1e5 Economy cluster
    uint32_t rva_modifier_get_value   = 0; // CModifier::GetValue (linear int32 scan + 1e5 clamp)
    uint32_t rva_econ_mod_1e5         = 0; // 1e5 fixed-point economic modifier calc (double linear scan)
    uint32_t rva_econ_mod_twin        = 0; // Twin 1e5 economic modifier calc (single linear scan, 0x1BF)
    uint32_t rva_econ_twin_scan_site  = 0; // Linear scan start inside rva_econ_mod_twin
    uint32_t rva_econ_twin_found_tgt  = 0; // Hit jump target inside rva_econ_mod_twin
    uint32_t rva_econ_twin_miss_tgt   = 0; // Miss jump target inside rva_econ_mod_twin
    uint32_t rva_moddef_read_member   = 0; // pdxmodifier.inl CModifier::ReadMember (176B-stride scan)
    uint32_t rva_moddef_scan_site     = 0; // Linear scan start inside rva_moddef_read_member (hit+miss O(1))
    uint32_t rva_moddef_found_tgt     = 0; // Hit jump target inside rva_moddef_read_member (edi=idx)
    uint32_t rva_moddef_miss_tgt      = 0; // Miss jump target inside rva_moddef_read_member
    uint32_t rva_register_mod_def     = 0; // RegisterModifierDefinition ("mod_" + 176B-stride scan)
    uint32_t rva_reg_mod_scan_site    = 0; // Linear scan start inside rva_register_mod_def
    uint32_t rva_reg_mod_found_tgt    = 0; // Hit jump target inside rva_register_mod_def
    uint32_t rva_reg_mod_miss_tgt     = 0; // Miss jump target inside rva_register_mod_def
    uint32_t rva_mod_def_db_ptr       = 0; // Global g_ModDefDB.data pointer
    uint32_t rva_mod_def_db_cnt       = 0; // Global g_ModDefDB.size int32
    uint32_t rva_robin_hood_192_find  = 0; // NPdxRobinHoodTable<int32, 192B>::Find

    // Zero-skip atomic reduce, CLog::Write O(N) newline expand, and startup asset spinlock
    uint32_t rva_atomic_xadd_site_a   = 0; // mov rcx,[r9+rax*8]; lock xadd [r8],rcx (site A)
    uint32_t rva_atomic_xadd_site_b   = 0; // mov rcx,[r9+rax*8]; lock xadd [r8],rcx (site B)
    uint32_t rva_atomic_xchg_site     = 0; // lea r8,[rax+r9*8]; xor eax,eax; xchg [r8],rax
    uint32_t rva_clog_write           = 0; // CLog::Write ("[%02d:%02d:%02d]")
    uint32_t rva_clog_nl_loop_site    = 0; // Start of O(N^2) '\n'->"\r\n" loop inside CLog::Write
    uint32_t rva_clog_nl_done_tgt     = 0; // Exit target after '\n'->"\r\n" loop
    uint32_t rva_cstring_append       = 0; // CString::Append called right before newline loop
    uint32_t rva_asset_cache_lookup   = 0; // Startup shader/asset cache lookup (global RW spinlock)
    uint32_t rva_asset_rwlock_var     = 0; // Global RW spinlock dword RVA
    uint32_t rva_asset_rd_spin_site   = 0; // Reader spin-wait loop site inside rva_asset_cache_lookup
    uint32_t rva_asset_wr_spin_site   = 0; // Writer spin-wait loop site inside rva_asset_cache_lookup

    // /GR- Trigger & MTTH/ScriptValue cluster (.rdata vtable sibling + semantic solver)
    uint32_t rva_trigger_eval_profiled = 0; // CTrigger::EvaluateProfiled (v[2])
    uint32_t rva_trigger_check_scope   = 0; // CTrigger::CheckScope (v[23])
    uint32_t rva_and_trigger_eval      = 0; // CAndTrigger::Evaluate (v[3])
    uint32_t rva_or_trigger_eval       = 0; // COrTrigger::Evaluate (v[3])
    uint32_t rva_nor_trigger_eval      = 0; // CNorTrigger::Evaluate (v[3])
    uint32_t rva_scripted_trigger_eval = 0; // CScriptedTrigger::EvaluateImpl (v[3], 0x1AF9BF0)
    uint32_t rva_mtth_eval             = 0; // CMeanTimeToHappen::EvaluateModifierNode (0x03D6CF0)
    uint32_t rva_mtth_eval_sv          = 0; // CScriptValue::Evaluate (0x03E4E90)
    uint32_t rva_mtth_apply_op         = 0; // CMeanTimeToHappen::ApplyOp (0x03D5440)

    // J-ZMC CModifier mutators & CHasFlagBaseTrigger (K-SWI / 8-wide SSE2)
    uint32_t rva_cmod_keys_push        = 0; // CPdxArray<int32>::PushBack on CModifier::m_Keys (0x02D3BA0)
    uint32_t rva_cmod_add_single       = 0; // CModifier::AddSingle (0x02C8F30)
    uint32_t rva_cmod_add_scaled       = 0; // CModifier::AddScaled (0x02C9170)
    uint32_t rva_has_flag_base_eval    = 0; // CHasFlagBaseTrigger::Evaluate (0x1B08450)
    uint32_t rva_has_flag_scan_site    = 0; // 16-bit scalar linear scan start inside 0x1B08450 (0x1B084BF)
    uint32_t rva_has_flag_done_tgt     = 0; // Epilogue `add rsp, 0x30; pop rbx; ret` (0x1B084EE)

    // Scripted-variable reader lookup & deferred-ref reverse-scan cleanup (heavy-mod O(N^2) -> O(1))
    uint32_t rva_reader_var_lookup     = 0; // reader.cpp LookupVar (0x158-stride linear scan)
    uint32_t rva_reader_var_scan_site  = 0; // Linear scan start inside rva_reader_var_lookup
    uint32_t rva_reader_var_found_tgt  = 0; // Hit jump target inside rva_reader_var_lookup (r9d=idx, r8=data)
    uint32_t rva_reader_var_miss_tgt   = 0; // Miss jump target inside rva_reader_var_lookup
    uint32_t rva_deferred_ref_remove   = 0; // CPdxArray<Entry0xA8>::RemoveAllMatchingKey (reverse scan)
    uint32_t rva_deferred_ref_insert   = 0; // CPdxArray<Entry0xA8>::InsertAt (sole mutator of deferred-ref list)

    // Startup 100% O(N^2) elimination, MTTH loop devirtualization, loading event throttle & Hyperlane A* SSSP
    uint32_t rva_mtth_eval_list          = 0; // CMeanTimeToHappen::Evaluate (0x003D7FC0)
    uint32_t rva_find_mod_id_by_tok      = 0; // FindModifierIdByToken (0x00402F30)
    uint32_t rva_mod_contains_name       = 0; // ModContainsName (0x004070C0)
    uint32_t rva_static_mod_db_ptr       = 0; // Global CStaticModifierDatabase* (0x0334A8F0)
    uint32_t rva_static_mod_invalid_ptr  = 0; // Global InvalidStaticModifier* (0x0334C8E8)
    uint32_t rva_static_mod_find_by_name = 0; // CStaticModifierDatabase::FindByName (0x00407DE0)
    uint32_t rva_static_mod_find_ref_a   = 0; // CStaticModifierDatabase::FindByNameRef A (0x004E7750)
    uint32_t rva_static_mod_find_ref_b   = 0; // CStaticModifierDatabase::FindByNameRef B (0x01BAC640)
    uint32_t rva_ptr_array_remove        = 0; // GlobalRegistry::Remove (0x0043C010)
    uint32_t rva_ptr_array_remove_site   = 0; // Linear scan + shift start inside 0x0043C010 (0x0043C027)
    uint32_t rva_ptr_array_remove_done   = 0; // Post-shift hash-bucket clear target (0x0043C0A0)
    uint32_t rva_loading_pump_events     = 0; // Loading-screen SDL_PollEvent drainer (0x01D64830)
    uint32_t rva_sdl_poll_event          = 0; // SDL_PollEvent dynapi thunk (0x01F5BF70)
    uint32_t rva_hyperlane_astar         = 0; // All-pairs Hyperlane A* pathfinder (0x00B4BDD0)
    uint32_t rva_galactic_obj_db         = 0; // Global CGalacticObject database ptr (0x0334D190)
    uint32_t rva_invalid_galactic_obj    = 0; // Global InvalidGalacticObject ptr (0x0334C978)

    // Startup localization O(D*N)->O(1) duplicate/override indexes (0x01D55890 & 0x01D560C0)
    uint32_t rva_loc_add_scan_site       = 0; // Linear scan start in CLocalisationTable::AddEntry (0x01D559D8)
    uint32_t rva_loc_add_hit_tgt         = 0; // Hit update target (0x01D559FE)
    uint32_t rva_loc_add_miss_tgt        = 0; // Miss append check target (0x01D55A2A)
    uint32_t rva_loc_dup_scan_site       = 0; // Linear dup-collect scan start (0x01D561B4)
    uint32_t rva_loc_dup_done_tgt        = 0; // Post-collect restore & log call target (0x01D56257)
    uint32_t rva_loc_string_pool         = 0; // Global localization string pool ptr (0x0338E238)

    // Late-game combat/tech/modifier/sensor/fleet/array cluster
    uint32_t rva_ship_upd_copy_site       = 0; // 0x02EE278 (ternary 7x CArray copy in 0x02EE140)
    uint32_t rva_ship_upd_call_tgt        = 0; // 0x02EE495 (call 0x0DB53A0 target)
    uint32_t rva_fleet_mis_skip_site      = 0; // 0x02EF566 (missile_count == 0 skip in 0x02EEA90)
    uint32_t rva_fleet_mis_copy_site      = 0; // 0x02EF5C5 (ternary 7x CArray copy in 0x02EEA90)
    uint32_t rva_fleet_mis_call_tgt       = 0; // 0x02EF805 (call 0x091D070 + 0x08E7E20)
    uint32_t rva_fleet_mis_next_tgt       = 0; // 0x02EFA24 (next fleet loop iter)
    uint32_t rva_strike_craft_mgr_upd     = 0; // 0x0091D070 (CStrikeCraftManager::Update)
    uint32_t rva_tech_can_research        = 0; // 0x008004B0 (CCountry::CanPotentiallyResearchTech)
    uint32_t rva_sys_access_update        = 0; // 0x00820130 (CCountry::UpdateSystemAccessAndStatusCache)
    uint32_t rva_sys_access_loop_site     = 0; // 0x008206F3 (6x 0x7EC0B0 loop start)
    uint32_t rva_sys_access_loop_done     = 0; // 0x00820726 (post-loop store)
    uint32_t rva_sys_access_check_fn      = 0; // 0x007EC0B0 (CCountry::CanAccessOwner)
    uint32_t rva_can_see_fleet_cloak_site = 0; // 0x007E4721 (unconditional cloak probe site)
    uint32_t rva_can_see_fleet_ret1_tgt   = 0; // 0x007E4750 (return 1 epilogue)
    uint32_t rva_fleet_combat_pair_site   = 0; // 0x00E8F591 (O(S1*S2) ship pair loop)
    uint32_t rva_fleet_combat_hit_tgt     = 0; // 0x00E8F6BA (target in range)
    uint32_t rva_fleet_combat_miss_tgt    = 0; // 0x00E8F6D3 (target out of range)
    uint32_t rva_ship_pool_ptr            = 0; // 0x0334CFD0 (g_ShipPool)
    uint32_t rva_null_ship_ptr            = 0; // 0x0334B5A8 (g_NullShip)
    uint32_t rva_vec2_len_sq_fn           = 0; // 0x003A9A00 (FixedVec2::LengthSq)
    uint32_t rva_smooth_rot_fn            = 0; // 0x00DB8F20 (CalcSmoothShipRotation)
    uint32_t rva_two_pi_fp                = 0; // 0x0335A058 (2*pi fixed point)
    uint32_t rva_smooth_rot_thresh        = 0; // 0x0338ABE8 (SHIP_SMOOTH_ROTATION_THRESHOLD)
    uint32_t rva_dirty_hashset_merge      = 0; // 0x00343600 (Per-thread dirty CHashSet merge/clear)
    uint32_t rva_dirty_hashset_insert     = 0; // 0x002D27F0 (CHashSet<u32>::Insert)
    uint32_t rva_ship_is_alive            = 0; // 0x00DC2550 (CShip::IsAlive)
    uint32_t rva_carray_swap_internal     = 0; // 0x0016B350 (CArray::SwapInternal)
    uint32_t rva_country_rel_lookup       = 0; // 0x00BC22B0 (CCountry relation lower_bound)
    uint32_t rva_country_rel_null         = 0; // 0x0334B820 (Null relation sentinel)
    uint32_t rva_shipsize_get_mod_val     = 0; // 0x00E427F0 (CShipSize::GetModifierValue)
    uint32_t rva_shipsize_alias_fn        = 0; // 0x00E44BE0 (CShipSize::LookupModAlias)
    uint32_t rva_cloak_shared_site        = 0; // 0x00BFAAC5 (UpdateSharedDetection main loop)
    uint32_t rva_cloak_shared_done        = 0; // 0x00BFAC76 (UpdateSharedDetection cleanup)
    uint32_t rva_cloak_map_upsert         = 0; // 0x00BFD2F0 (SharedDetectionMap::Upsert)
    uint32_t rva_check_aura_changes       = 0; // 0x00D9F450 (CFleet::CheckAuraChangesAndQueueDirtyShips)
    uint32_t rva_dirty_ships_vec          = 0; // 0x02A29AE8 (g_DirtyAuraShips)
    uint32_t rva_dirty_ships_push         = 0; // 0x00296D90 (CPdxArray<CShip*>::PushBack)
    uint32_t rva_cmod_add_modifier        = 0; // 0x002C93B0 (CModifier::AddModifier)
    uint32_t rva_copy_scaled_rot_a        = 0; // 0x002D750F (dead std::rotate<i32> in CopyScaled)
    uint32_t rva_copy_scaled_rot_b        = 0; // 0x002D75F3 (dead std::rotate<Entry16> in CopyScaled)
    uint32_t rva_strike_craft_launch      = 0; // 0x0091D430 (CStrikeCraftManager::Launch)
    uint32_t rva_combat_regen_def         = 0; // 0x03389780 (STRIKE_CRAFT_COMBAT_REGEN define)

    // Deep gameplay & main-thread acceleration cluster
    uint32_t rva_rebuild_designs          = 0; // 0x007B42A0 (CCountry::RebuildShipDesigns)
    uint32_t rva_pick_wep_site            = 0; // 0x00E562EA (PickBestWeaponComponent inverted check)
    uint32_t rva_pick_wep_skip_tgt        = 0; // 0x00E568CA (PickBestWeaponComponent continue)
    uint32_t rva_comp_eval_ai_weight      = 0; // 0x00722980 (CComponentTemplate::EvaluateAiWeight)
    uint32_t rva_comp_can_equip           = 0; // 0x005E23E0 (CanEquipComponent)
    uint32_t rva_comp_has_prereqs         = 0; // 0x00720790 (CComponentTemplate::HasPrerequisites)
    uint32_t rva_upd_ship_designs         = 0; // 0x007B47A0 (CCountry::UpdateShipDesigns)

    uint32_t rva_vis_fleets_storm_site    = 0; // 0x007E31DC (UpdateVisibleFleets storm loop)
    uint32_t rva_vis_fleets_storm_done    = 0; // 0x007E32BE (UpdateVisibleFleets post-storm)
    uint32_t rva_gamestate_ptr            = 0; // 0x0334C990 (g_pGameState)
    uint32_t rva_gamerules_ptr            = 0; // 0x0334A800 (g_pGameRules)
    uint32_t rva_can_force_see_fn         = 0; // 0x00641650 (CGameRules::CanForceSeeFleetsInSystem)
    uint32_t rva_force_vis_insert_fn      = 0; // 0x008419A0 (CHashSet<u32>::Insert in UpdateVisibleFleets)
    uint32_t rva_cansee_forcevis_site     = 0; // 0x007E4680 (CanSeeFleet force_vis FNV-1a probe)
    uint32_t rva_cansee_forcevis_skip     = 0; // 0x007E470F (CanSeeFleet skip force_vis)
    uint32_t rva_cansee_sys_fn            = 0; // 0x007E47F0 (CCountry::CanSeeSystem)
    uint32_t rva_get_sys_intel_fn         = 0; // 0x007E42E0 (CCountry::GetSystemIntelLevel)
    uint32_t rva_observer_flag            = 0; // 0x02A361CC (g_bObserver)
    uint32_t rva_site_pool_ptr            = 0; // 0x0334CEE8 (g_SitePool)
    uint32_t rva_null_site_ptr            = 0; // 0x0334C208 (g_NullSite)
    uint32_t rva_sysacc_dbl_intel_jb      = 0; // 0x0082025C (jb 0x0820425 -> 0x0820430)

    uint32_t rva_econ_trig_scan_site      = 0; // 0x0046449F (TryGetTriggeredModifier linear scan)
    uint32_t rva_econ_trig_hit_tgt        = 0; // 0x004644C5 (TryGetTriggeredModifier hit)
    uint32_t rva_econ_trig_miss_tgt       = 0; // 0x004646E9 (TryGetTriggeredModifier miss)

    uint32_t rva_ship_wep_hangar_fn       = 0; // 0x00DB5700 (CShip::UpdateWeaponAndHangarComponents)
    uint32_t rva_fleet_pool_ptr           = 0; // 0x0334A9A0 (g_FleetPool)
    uint32_t rva_null_fleet_ptr           = 0; // 0x0334AF28 (g_NullFleet)

    uint32_t rva_aura_arr30_scan_site     = 0; // 0x00EADC96 (CollectFleetAuraSources O(S^2) scan)
    uint32_t rva_aura_arr30_dup_tgt       = 0; // 0x00EADEFB (CollectFleetAuraSources dup skip)
    uint32_t rva_aura_arr30_new_tgt       = 0; // 0x00EADCBD (CollectFleetAuraSources not dup)

    uint32_t rva_cmod_copy_scaled_fn      = 0; // 0x002D72A0 (CModifier::CopyScaled)
    uint32_t rva_cmod_res_keys_fn         = 0; // 0x0028CB40 (CModifier keys reserve)
    uint32_t rva_cmod_res_vals_fn         = 0; // 0x00294BA0 (CModifier vals reserve)

    uint32_t rva_get_opinion_of_fn        = 0; // 0x007D4400 (CCountry::GetOpinionOf)

    uint32_t rva_cb_loop_entry_site       = 0; // 0x0076F440 (UpdateCasusBelli CB loop entry)
    uint32_t rva_cb_loop_exit_tgt         = 0; // 0x0076F625 (UpdateCasusBelli CB loop exit)
    uint32_t rva_cb_dedup_site            = 0; // 0x0076F542 (UpdateCasusBelli O(N) dedup scan)
    uint32_t rva_cb_dedup_dup_tgt         = 0; // 0x0076F5E7 (UpdateCasusBelli dup skip)
    uint32_t rva_cb_dedup_new_tgt         = 0; // 0x0076F56C (UpdateCasusBelli new CB)

    uint32_t rva_mmh3_oneshot_fn          = 0; // 0x01CFDAB0 (MurmurHash3_x86_32 one-shot)
    uint32_t rva_dirty_hash_site_a        = 0; // 0x0039F2F6 (16B dirty-hash site A)
    uint32_t rva_dirty_hash_done_a        = 0; // 0x0039F42C (16B dirty-hash done A)
    uint32_t rva_dirty_hash_site_b        = 0; // 0x003A625F (16B dirty-hash site B)
    uint32_t rva_dirty_hash_done_b        = 0; // 0x003A63A1 (16B dirty-hash done B)

    uint32_t rva_sin_taylor_fn            = 0; // 0x01D03EC0 (CFixedPoint::SinTaylor)

    uint32_t rva_fc_update_fn             = 0; // 0x00E905C0 (CFleetCombat::Update)
    uint32_t rva_fc_center_fn             = 0; // 0x00E93D20 (CFleetCombat::UpdateCombatCenter)
    uint32_t rva_vec2_div_fn              = 0; // 0x003A9820 (FixedVec2::operator/)

    uint32_t rva_commit_ship_site         = 0; // 0x00F5D65D (CommitShipMovement IsAlive/dirty)
    uint32_t rva_commit_ship_skip         = 0; // 0x00F5D718 (CommitShipMovement skip)
    uint32_t rva_commit_ship_copy         = 0; // 0x00F5D67D (CommitShipMovement commit copy)
    uint32_t rva_ship_mov_early_site      = 0; // 0x00DB994F (UpdateMovementParallel staging copy)
    uint32_t rva_ship_mov_ret_tgt         = 0; // 0x00DB9B79 (UpdateMovementParallel fast return)

    uint32_t rva_apply_mov_site           = 0; // 0x00F51015 (ApplyMovementSerial IsInactive call)
    uint32_t rva_apply_mov_skip           = 0; // 0x00F511B1 (ApplyMovementSerial return)

    uint32_t rva_dec_prereq_site          = 0; // 0x004E8865 (CPlanetDecision::Potential prereqs)
    uint32_t rva_dec_prereq_pass          = 0; // 0x004E88FF (CPlanetDecision::Potential post-prereqs)
    uint32_t rva_dec_prereq_fail          = 0; // 0x004E8AAD (CPlanetDecision::Potential return false)

    uint32_t rva_orbit_is_valid_fn        = 0; // 0x00F59A60 (COrbitTarget::IsValid)
    uint32_t rva_fleet_mov_entry_fn       = 0; // 0x00F4EA20 (FleetMovement tick entry)

    uint32_t rva_arr2d_copy_fn            = 0; // 0x00463E90 (2D CPdxArray<int64_t> copy)
    uint32_t rva_e8ed70_cloak_site        = 0; // 0x00E8F0B5 (0x0E8ED70 loop-invariant cloak probe)
    uint32_t rva_e8ed70_cloak_skip        = 0; // 0x00E8F0FA (0x0E8ED70 post-cloak check)
    uint32_t rva_vis_sys_scan_site        = 0; // 0x007BC2EA (UpdateSystemVisibility linear scan)
    uint32_t rva_vis_sys_scan_hit         = 0; // 0x007BC32A (UpdateSystemVisibility surveyed hit)
    uint32_t rva_vis_sys_scan_miss        = 0; // 0x007BC32F (UpdateSystemVisibility surveyed miss)

    // Extended engine gameplay & save/load/startup IO acceleration cluster
    uint32_t rva_fc_cache_skip_site       = 0; // 0x002EF07D (skip empty SObj0xAA insert in 0x02EEA90)
    uint32_t rva_fc_cache_dtor_tgt        = 0; // 0x002EF11E (inline dtor path in 0x02EEA90)
    uint32_t rva_fc_cache_next_tgt        = 0; // 0x002EF1D7 (next fleet iter in 0x02EEA90)
    uint32_t rva_fc_cache_preres_site     = 0; // 0x002EEF03 (jle +0x0E skip 3-6MB pre-reserve)
    uint32_t rva_ship_upd_miss_site       = 0; // 0x002EE3BF (0x02EE140 cache-miss static empty)
    uint32_t rva_sobj_aa_movector         = 0; // 0x0034E7F0 (SObj0xAA move-ctor POD rewrite)

    uint32_t rva_worker_loop_wake_site    = 0; // 0x01CFCB00 (WorkerLoop unconditional wake gate)

    uint32_t rva_check_mod_val_trig_fn    = 0; // 0x01B1C2B0 (CCheckModifierValueTrigger::GetValue)
    uint32_t rva_get_mod_holder_fn        = 0; // 0x00429660 (CEventScope::GetModifierHolder)

    uint32_t rva_scope_switch_err_site    = 0; // 0x01AF74AC (CScopeSwitchTrigger ErrorLog site)
    uint32_t rva_scope_switch_err_skip    = 0; // 0x01AF768D (CScopeSwitchTrigger return false)

    uint32_t rva_cmod_children_clear_fn   = 0; // 0x002D8330 (CModifierChildren::Clear)
    uint32_t rva_cmod_children_copy_fn    = 0; // 0x002D7A10 (CModifierChildren::CopyChildren)
    uint32_t rva_cmod_children_reserve_fn = 0; // 0x002D7670 (CModifierChildren::Reserve)
    uint32_t rva_cmod_null_source_ptr     = 0; // 0x02A287B0 (g_NullSource)
    uint32_t rva_pooled_mod_vtable        = 0; // 0x02528F80 (CPooledModifier vtable)

    uint32_t rva_expand_sensor_bfs_fn     = 0; // 0x00834BA0 (CCountry::ExpandSensorBFS)
    uint32_t rva_sensor_out_insert_fn     = 0; // 0x003581F0 (CPdxArray<u32>::InsertAt)
    uint32_t rva_bypass_pool_ptr          = 0; // 0x0334D028 (g_BypassPool)
    uint32_t rva_null_bypass_ptr          = 0; // 0x0334BE48 (g_NullBypass)
    uint32_t rva_bfs_bypass_fn1           = 0; // 0x0049CDB0
    uint32_t rva_bfs_bypass_fn2           = 0; // 0x006EEEE0
    uint32_t rva_bfs_bypass_fn3           = 0; // 0x0096C6E0
    uint32_t rva_bfs_bypass_fn4           = 0; // 0x0092AEC0
    uint32_t rva_bfs_bypass_fn5           = 0; // 0x00EA3000
    uint32_t rva_bfs_bypass_fn6           = 0; // 0x0049C050
    uint32_t rva_bfs_bypass_fn7           = 0; // 0x0049C380
    uint32_t rva_bfs_bypass_fn8           = 0; // 0x006F0180

    uint32_t rva_tech_can_res_full_fn     = 0; // 0x0085B090 (CTechnology::CanResearch)
    uint32_t rva_tech_check_pot_fn        = 0; // 0x00858730 (CTechnology::CheckPotential)
    uint32_t rva_tech_in_queue_fn         = 0; // 0x008F8460 (CTechManager::IsInQueue)
    uint32_t rva_tech_already_res_fn      = 0; // 0x008FA970 (CTechManager::HasResearched)
    uint32_t rva_tech_has_prereqs_fn      = 0; // 0x00B1CAF0 (CPrerequisites::HasPrereqs)
    uint32_t rva_tech_has_tier_fn         = 0; // 0x008FD9F0 (CTechManager::HasEnoughTierTechs)

    uint32_t rva_econ_trig_sib_site       = 0; // 0x004641CE (0x0464180 TryGetTriggeredModifier sibling)
    uint32_t rva_econ_trig_sib_hit        = 0; // 0x004641F4
    uint32_t rva_econ_trig_sib_miss       = 0; // 0x00464416

    uint32_t rva_econ_red_cmpxchg_site    = 0; // 0x017CAE12 (0x17CA630 zero-delta cmpxchg)
    uint32_t rva_econ_red_xadd_0          = 0; // 0x017CB500
    uint32_t rva_econ_red_xadd_1          = 0; // 0x017CBB83
    uint32_t rva_econ_red_xadd_2          = 0; // 0x017CB942
    uint32_t rva_econ_red_xadd_3          = 0; // 0x017CBA01
    uint32_t rva_econ_red_xadd_4          = 0; // 0x017CBC93

    uint32_t rva_memfile_write_fn         = 0; // 0x01D04900 (CMemoryFile::Write)
    uint32_t rva_memfile_getsize_fn       = 0; // 0x01D04820 (CMemoryFile::GetSize)
    uint32_t rva_bytearr_reserve_fn       = 0; // 0x00183240 (CPdxArray<u8>::Reserve)

    uint32_t rva_vec2_div_assign_fn       = 0; // 0x003E16B0 (FixedVec2::operator/=)
    uint32_t rva_quad_mod_diff_site       = 0; // 0x006E758E (CalcQuadModDiff1e5 4-ID scan)
    uint32_t rva_quad_mod_diff_done       = 0; // 0x006E789F (CalcQuadModDiff1e5 epilogue)
    uint32_t rva_quad_mod_min_ptr         = 0; // 0x03389D68
    uint32_t rva_quad_mod_max_ptr         = 0; // 0x03389D78

    uint32_t rva_event_scope_isvalid_fn   = 0; // 0x004280F0 (CEventScope::IsValid)
    uint32_t rva_event_scope_copyctor_fn  = 0; // 0x00428B00 (CEventScope::CEventScope copy)
    uint32_t rva_event_scope_vtbl_a       = 0; // 0x02552978
    uint32_t rva_event_scope_vtbl_b       = 0; // 0x0251E188

    uint32_t rva_apply_mov_reset_site     = 0; // 0x00F511B1 (ApplyMovementSerial 256B reset)
    uint32_t rva_upd_mov_reset_site       = 0; // 0x00F513A7 (UpdateMovementParallel 256B reset)

    uint32_t rva_has_full_sensor_fn       = 0; // 0x00630590 (CGameRules::HasFullSensorRange)
    uint32_t rva_parfor_mt_pump_fn        = 0; // 0x01CF9F80 (ParallelFor MT work-steal loop)

    uint32_t rva_add_econ_scaled_fn       = 0; // 0x00463AF0 (AddEconScaledMod)
    uint32_t rva_add_econ_tooltip_fn      = 0; // 0x01849450 (RecordEconTooltip)
    uint32_t rva_sum_planet_pop_site      = 0; // 0x00B2477A (SumPlanetPopModifiers 3-way scan)
    uint32_t rva_sum_planet_pop_done      = 0; // 0x00B24810

    uint32_t rva_strip_cr_fn              = 0; // 0x01D061C0 (StripCRToCString)
    uint32_t rva_cstring_assign_fn        = 0; // 0x00174070 (CString::Assign)

    // Save / Load / Startup pdx_parser IO acceleration cluster
    uint32_t rva_lexer_next_token_fn      = 0; // 0x01D72B70 (CLexer::NextToken)
    uint32_t rva_memfile_getchar_fn       = 0; // 0x01D04690 (CMemoryFile::GetChar)
    uint32_t rva_token_setchar_fn         = 0; // 0x01D678C0 (CToken::SetCharAt)
    uint32_t rva_get_token_table_fn       = 0; // 0x01D71B30 (GetTokenTable singleton)
    uint32_t rva_toktable_lookup_fn       = 0; // 0x01D73920 (CTokenTable::Lookup)

    uint32_t rva_writer_indent_fn         = 0; // 0x01D68710 (CWriter::WriteIndent)
    uint32_t rva_writer_kw_tok_fn         = 0; // 0x00182EB0 (CWriter::WriteKeywordToken)
    uint32_t rva_writer_int32_fn          = 0; // 0x01D69680 (CWriter::WriteInt32)
    uint32_t rva_writer_uint32_fn         = 0; // 0x01D697E0 (CWriter::WriteUInt32)
    uint32_t rva_writer_int64_fn          = 0; // 0x01D69730 (CWriter::WriteInt64)
    uint32_t rva_writer_uint64_fn         = 0; // 0x01D69890 (CWriter::WriteUInt64)
    uint32_t rva_writer_fixedq15_fn       = 0; // 0x01D695D0 (CWriter::WriteFixedQ15)
    uint32_t rva_writer_bool_fn           = 0; // 0x01D69AF0 (CWriter::WriteBool)
    uint32_t rva_tok_from_fixed_fn        = 0; // 0x01D67420 (CToken::FromFixedPoint)
    uint32_t rva_writer_fixed1e5_fn       = 0; // 0x01D67F00 (CWriter::WriteFixedPoint1e5)
    uint32_t rva_writer_string_fn         = 0; // 0x01D681F0 (CWriter::WriteString)
    uint32_t rva_writer_key_eq_fn         = 0; // 0x01D694E0 (CWriter::WriteKeyAndEquals)
    uint32_t rva_ctoken_arr_vtbl          = 0; // 0x024DDC20 (CToken CPdxArray<char> vtable)

    uint32_t rva_tok_get_fixed_fn         = 0; // 0x01D67A00 (CToken::GetFixedPoint)
    uint32_t rva_tok_get_bool_fn          = 0; // 0x01D67C50 (CToken::GetBool)
    uint32_t rva_reader_get_tok_fn        = 0; // 0x01D6B170 (CReader::GetTokenCopy)
    uint32_t rva_ctoken_copyctor_fn       = 0; // 0x002D1230 (CToken::CToken copy)

    // Deep simulation, script, distance-cache, combat-modifier, parser & UI cluster
    uint32_t rva_modnode_inval_dep_fn     = 0; // 0x002D2070 (CModifierNode::InvalidateDependents)
    uint32_t rva_modmgr_ptr               = 0; // 0x0334C970 (g_ModifierMgr)
    uint32_t rva_modnode_mark_rec_fn      = 0; // 0x002D3380 (CModifierNode::MarkDirtyRec)
    uint32_t rva_modsys_mark_dirty_fn     = 0; // 0x002D3300 (CModifierSystem::MarkNodeDirty)
    uint32_t rva_modsys_get_tls_fn        = 0; // 0x002D30B0 (CModifierSystem::GetTlsDirtySet)
    uint32_t rva_modsys_dirty_ins_fn      = 0; // 0x002D27F0 (CModifierDirtySet::Insert)

    uint32_t rva_varval_get_int_fn        = 0; // 0x003E5F60 (CVariableValue::GetIntValue)
    uint32_t rva_varval_get_int_eval_fn   = 0; // 0x003E6760 (CVariableValue::GetIntValueEval)
    uint32_t rva_varval_get_fixed_fn      = 0; // 0x003E4670 (CVariableValue::GetFixedPointValue)
    uint32_t rva_varval_check_3b40_fn     = 0; // 0x003E3B40 (CVariableValue::CheckTrigger)
    uint32_t rva_varval_3b40_eval_fn      = 0; // 0x003D8EF0 (CVariableValue::CheckTriggerEval)
    uint32_t rva_varval_get_fixed2_fn     = 0; // 0x003E4E90 (CVariableValue::GetFixedPointScoped)
    uint32_t rva_varval_has_scope_fn      = 0; // 0x003E6CF0 (CVariableValue::HasScopeChange)

    uint32_t rva_smallarr_saved_dtor_fn   = 0; // 0x002CF380 (CSmallArray<SSavedEventTarget,4>::~CSmallArray)
    uint32_t rva_smallarr_saved_clear_fn  = 0; // 0x002509E0 (CSmallArray<SSavedEventTarget,4>::Clear)
    uint32_t rva_smallarr_saved_vtbl2     = 0; // 0x0251E1E0 (base CArray vtable)
    uint32_t rva_crt_free_fn              = 0; // 0x021E2A9C (operator delete/free)
    uint32_t rva_event_scope_dtor_fn      = 0; // 0x002CF3F0 (CEventScope::~CEventScope)
    uint32_t rva_event_scope_free_ext_fn  = 0; // 0x002CED40 (CEventScope::FreeExtraData)
    uint32_t rva_event_scope_assign_fn    = 0; // 0x0042C180 (CEventScope::operator=)
    uint32_t rva_event_scope_defctor_fn   = 0; // 0x004288F0 (CEventScope::CEventScope)
    uint32_t rva_event_scope_seedctor_fn  = 0; // 0x004289C0 (CEventScope::CEventScope(seed))

    uint32_t rva_galaxy_clear_dist_fn     = 0; // 0x0081FE90 (CGalaxy::ClearDistanceCache)
    uint32_t rva_galaxy_get_dist1_fn      = 0; // 0x00838D70 (CGalaxy::GetHyperlaneDist1)
    uint32_t rva_galaxy_get_dist2_fn      = 0; // 0x00839060 (CGalaxy::GetHyperlaneDist2)
    uint32_t rva_galaxy_get_dist3_fn      = 0; // 0x00839350 (CGalaxy::GetHyperlaneDist3)
    uint32_t rva_galaxy_get_dist4_fn      = 0; // 0x00839640 (CGalaxy::GetHyperlaneDist4)

    uint32_t rva_hyperlane_edge_cost_fn   = 0; // 0x00850490 (CStarGraph::GetHyperlaneEdgeCost)
    uint32_t rva_hl_cost_add_ptr          = 0; // 0x03389728 (g_HyperlaneCostAdd)
    uint32_t rva_hl_cost_div_ptr          = 0; // 0x03389710 (g_HyperlaneCostDiv)

    uint32_t rva_pop_count_to_scale_fn    = 0; // 0x007408E0 (PopCountToScale)
    uint32_t rva_workforce_to_scale_fn    = 0; // 0x00916B00 (WorkforceToScale)
    uint32_t rva_pop_amount_scale_ptr     = 0; // 0x0334D2A0 (g_PopAmountScale)

    uint32_t rva_calc_combat_wep_mods_fn  = 0; // 0x00BAE5C0 (CShip::CalcCombatWeaponModifiers)
    uint32_t rva_wep_type_mod_tbl         = 0; // 0x02A37D88 (weapon type mod ID table)
    uint32_t rva_get_dmg_red_mods_fn      = 0; // 0x00DBD0A0 (CShip::GetDamageReductionModifiers)
    uint32_t rva_dmg_red_mod_tbl          = 0; // 0x02A37BA0 (damage reduction mod ID table)
    uint32_t rva_calc_hab_scan_site       = 0; // 0x00B226DF (CPlanet::CalcHabitability 3x scan)
    uint32_t rva_calc_hab_scan_done       = 0; // 0x00B2283C (CPlanet::CalcHabitability post-scan)
    uint32_t rva_hab_base_ptr             = 0; // 0x03389588 (g_HabitabilityAdaptedBase)

    uint32_t rva_event_scope_getowner_fn  = 0; // 0x0042A160 (CEventScope::GetOwner)
    uint32_t rva_arr2e_clear_fn           = 0; // 0x002CEBF0 (CArray<T_0x2E>::Clear)

    uint32_t rva_loc_db_find_fn           = 0; // 0x01D55E20 (CLocalisationDatabase::Find)
    uint32_t rva_loc_str_arena_ptr        = 0; // 0x0338E238 (g_LocStringArena)
    uint32_t rva_gui_find_child_fn        = 0; // 0x01DDA1A0 (CContainerWindow::FindChildByName)

    uint32_t rva_toktable_rebuild_fn      = 0; // 0x01D71BA0 (CTokenTable::RebuildIdToString)
    uint32_t rva_writer_str_tok_fn        = 0; // 0x01D69A00 (CWriter::WriteStringToken)
    uint32_t rva_reader_get_int_fn        = 0; // 0x003460E0 (CReader::GetInt)
    uint32_t rva_reader_get_float_fn      = 0; // 0x01D6CD30 (CReader::GetFloat)
    uint32_t rva_reader_get_uint_fn       = 0; // 0x01D6C8C0 (CReader::GetUInt)
    uint32_t rva_reader_report_malformed_fn = 0; // 0x01D6A590 (CReader::ReportMalformed)
    uint32_t rva_reader_next_stmt_fn      = 0; // 0x01D6BF00 (CReader::ReadNextStatement)
    uint32_t rva_ctoken_assign_fn         = 0; // 0x01D67800 (CToken::operator=)
    uint32_t rva_ctoken_move_assign_fn    = 0; // 0x001830B0 (CToken::operator=&&)
    uint32_t rva_reader_read_var_fn       = 0; // 0x01D6AA70 (CReader::ReadVarDef)
    uint32_t rva_toktable_getstr_fn       = 0; // 0x00183850 (CTokenTable::GetString)
    uint32_t rva_persistent_read_err_site = 0; // 0x01D66F34 (CPersistent::Read error-check site)
    uint32_t rva_persistent_read_loop_tgt = 0; // 0x01D66E90 (CPersistent::Read loop top)
    uint32_t rva_reader_get_string_fn     = 0; // 0x01D6C710 (CReader::GetString)
    uint32_t rva_writer_open_blk_fn       = 0; // 0x01D68850 (CWriter::WriteOpenBlock)
    uint32_t rva_writer_close_blk_fn      = 0; // 0x01D688A0 (CWriter::WriteCloseBlock)
    uint32_t rva_writer_fixed_fn          = 0; // 0x01D69560 (CWriter::WriteFixedPoint)
    uint32_t rva_writer_float_fn          = 0; // 0x01D69940 (CWriter::WriteFloat)
    uint32_t rva_reader_float_arr_fn      = 0; // 0x01D6F400 (CReader::ReadFloatArray)
    uint32_t rva_reader_int_arr_fn        = 0; // 0x01D6F6E0 (CReader::ReadIntArray)
    uint32_t rva_reader_uint_arr_fn       = 0; // 0x01D6F9B0 (CReader::ReadUIntArray)
    uint32_t rva_fixed_from_str_fn        = 0; // 0x01CE8320 (CFixedPoint::FromString)
    uint32_t rva_reader_get_fixed_fn      = 0; // 0x01D6C9C0 (CReader::GetFixedPoint)
    uint32_t rva_bin_lexer_next_fn        = 0; // 0x01D73460 (CBinaryLexer::NextToken)
    uint32_t rva_tok_reserve_fn           = 0; // 0x01D67870 (CToken::ReserveBuf)
    uint32_t rva_tok_lookup_cstr_fn       = 0; // 0x003D4870 (CTokenTable::LookupOrAdd)
    uint32_t rva_writer_token_fn          = 0; // 0x01D688E0 (CWriter::WriteToken)

    // True CPU Visual-Frame Decoupler & GUI/Timer Freeze Eliminator (18 RVAs)
    uint32_t rva_is_time_to_render_fn     = 0; // 0x00A3FB80 (CGameApplication::IsTimeToRenderFrame)
    uint32_t rva_app_do_render_fn         = 0; // 0x00A363A0 (CGameApplication::DoRender)
    uint32_t rva_gui_handle_input_fn      = 0; // 0x01DC63C0 (CGui::HandleInput)
    uint32_t rva_ingame_mapicons_fn       = 0; // 0x01189BD0 (CInGameIdler::UpdateMapIcons)
    uint32_t rva_ingame_uigrid_fn         = 0; // 0x0118A9F0 (CInGameIdler::UpdateUiGrid)
    uint32_t rva_gui_update_loop_site     = 0; // 0x01DC6BC0 (CGui::Update deferred-delete loop entry)
    uint32_t rva_gui_update_loop_done     = 0; // 0x01DC6CD1 (CGui::Update post-loop resume)
    uint32_t rva_gui_deferred_del_arr     = 0; // 0x02ACFD48 (g_GuiDeferredDelete.data)
    uint32_t rva_gui_deferred_del_cnt     = 0; // 0x02ACFD54 (g_GuiDeferredDelete.count)
    uint32_t rva_timer_ctor_fn            = 0; // 0x01D605E0 (CTimer::CTimer)
    uint32_t rva_timer_dtor_fn            = 0; // 0x01D60760 (CTimer::~CTimer)
    uint32_t rva_timer_list_head          = 0; // 0x02ACF4D0 (g_TimerList.head)
    uint32_t rva_timer_list_tail          = 0; // 0x02ACF4D8 (g_TimerList.tail)
    uint32_t rva_timer_list_cnt           = 0; // 0x02ACF4E0 (g_TimerList.count)
    uint32_t rva_timer_list_iter          = 0; // 0x02ACF4E4 (g_TimerList.iterating)
    uint32_t rva_timer_vtbl_a             = 0; // 0x027794E0 (CTimer vtable)
    uint32_t rva_timer_vtbl_b             = 0; // 0x025AF978 (CTimer base vtable)
    uint32_t rva_crt_delete_sized_fn      = 0; // 0x021E2A9C (operator delete(void*, size_t))

    // Main & Worker Late-Game Cluster
    uint32_t rva_effbtn_loop_site         = 0; // 0x003CF656
    uint32_t rva_effbtn_loop_done         = 0; // 0x003CF695
    uint32_t rva_effbtn_arr_ptr           = 0; // 0x02AA40A0
    uint32_t rva_effbtn_arr_cnt           = 0; // 0x02AA40AC
    uint32_t rva_effbtn_update_fn         = 0; // 0x01024600
    uint32_t rva_btneff_potential_fn      = 0; // 0x00930DF0
    uint32_t rva_guipos_parfor_jne_site   = 0; // 0x01DDF5C8
    uint32_t rva_gui_is_visible_fn        = 0; // 0x00FCC4D0
    uint32_t rva_gui_should_render_fn     = 0; // 0x00FCC600
    uint32_t rva_icf_ret_true_fn          = 0; // 0x001C8A60
    uint32_t rva_gui_is_parent_vis_fn     = 0; // 0x01DFE100
    uint32_t rva_gui_render_node_loop_site = 0; // 0x01DC2DA0
    uint32_t rva_gui_render_node_draw_tgt  = 0; // 0x01DC2DE1
    uint32_t rva_gui_render_node_skip_tgt  = 0; // 0x01DC3113
    uint32_t rva_aura_scratch_global      = 0; // 0x02A29B18
    uint32_t rva_aura_scratch_clear_fn    = 0; // 0x00EADF90
    uint32_t rva_aura_scratch_resize_fn   = 0; // 0x00EAE430
    uint32_t rva_aura_parfor_fn           = 0; // 0x00EAEA00
    uint32_t rva_collect_aura_sources_fn  = 0; // 0x00EAD670
    uint32_t rva_ship_get_owner_fn        = 0; // 0x00DBCC60
    uint32_t rva_country_is_hostile_fn    = 0; // 0x007D1850
    uint32_t rva_country_is_friendly_fn   = 0; // 0x007E7110
    uint32_t rva_crt_new_fn               = 0; // 0x021E2AA4
    uint32_t rva_get_graph_pos_fn         = 0; // 0x00E813B0
    uint32_t rva_graph_pos_loop_fn        = 0; // 0x01775690
    uint32_t rva_ingame_idler_ptr         = 0; // 0x0334D1D0
    uint32_t rva_vec3_copy_fn             = 0; // 0x00E824B0
    uint32_t rva_graph_scale_a_ptr        = 0; // 0x0334E020
    uint32_t rva_graph_scale_b_ptr        = 0; // 0x0334E024
    uint32_t rva_get_entities_in_scenes_fn = 0; // 0x010C46C0
    uint32_t rva_fc_update_m8_fn          = 0; // 0x00E8E080
    uint32_t rva_fc_update_isqrt_site     = 0; // 0x00E8E7DF
    uint32_t rva_fc_update_isqrt_done     = 0; // 0x00E8E821
    uint32_t rva_fc_target_dedup_site     = 0; // 0x00E8E24E
    uint32_t rva_fc_target_dedup_done     = 0; // 0x00E8E27D
    uint32_t rva_fc_resolve_target_fn     = 0; // 0x009AC000
    uint32_t rva_fc_null_target_ptr       = 0; // 0x0334AA98
    uint32_t rva_mapicon_update_fn        = 0; // 0x01799DC0
    uint32_t rva_mapicon_worker_fn        = 0; // 0x017845A0
    uint32_t rva_game_ptr                 = 0; // 0x0334D1C8
    uint32_t rva_graphics_ptr             = 0; // 0x0338DE10
    uint32_t rva_tls_ctx_get_fn           = 0; // 0x01D01D90
    uint32_t rva_tls_ctx_reg_ptr          = 0; // 0x02ACF0F0
    uint32_t rva_octree_update_fn         = 0; // 0x010BBEE0
    uint32_t rva_octree_update_end        = 0; // 0x010BD7F9
    uint32_t rva_skel_update_fn           = 0; // 0x01E70B90
    uint32_t rva_skel_update_end          = 0; // 0x01E72BA6
    uint32_t rva_eigen_ret4_fn            = 0; // 0x0041E510
    uint32_t rva_eigen_noop_fn            = 0; // 0x00172420
    uint32_t rva_eigen_assert_store_fn    = 0; // 0x003A9770
    uint32_t rva_quat_slerp_fn            = 0; // 0x01E73FA0
    uint32_t rva_opmod_eval_trig_fn       = 0; // 0x0077AF00
    uint32_t rva_opmod_eval_val_fn        = 0; // 0x0077AD70
    uint32_t rva_opmod_db_ptr             = 0; // 0x0334A320
    uint32_t rva_calc_opinion_loop_site   = 0; // 0x007D6A57
    uint32_t rva_calc_opinion_loop_done   = 0; // 0x007D6BB7
    uint32_t rva_cb_outer_filter_site     = 0; // 0x0076F45F
    uint32_t rva_cb_outer_next_tgt        = 0; // 0x0076F600
    uint32_t rva_cb_potential_fn          = 0; // 0x008AB820
    uint32_t rva_cb_isvalid_fn            = 0; // 0x008AB9B0
    uint32_t rva_dec_potential_fn         = 0; // 0x004E8700
    uint32_t rva_scope_get_planet_fn      = 0; // 0x00B00470
    uint32_t rva_planet_sys_pool_ptr      = 0; // 0x0334D180
    uint32_t rva_null_planet_sys_ptr      = 0; // 0x0334C980
    uint32_t rva_planet_is_occupied_fn    = 0; // 0x00EDCDE0
    uint32_t rva_buildq_pool_ptr          = 0; // 0x0334CF10
    uint32_t rva_null_buildq_ptr          = 0; // 0x0334C130
    uint32_t rva_builditem_pool_ptr       = 0; // 0x0334CF38
    uint32_t rva_null_builditem_ptr       = 0; // 0x0334C118
    uint32_t rva_dec_item_type_desc_ptr   = 0; // 0x02AE4C30
    uint32_t rva_vis_fleets_fn            = 0; // 0x007E3180
    uint32_t rva_vis_fleets_parfor_fn     = 0; // 0x00348DD0
    uint32_t rva_can_see_fleet_fn         = 0; // 0x007E45B0
    uint32_t rva_fleet_get_eff_sys_fn     = 0; // 0x00F94030
    uint32_t rva_country_get_rel_flags_fn = 0; // 0x007A46C0
    uint32_t rva_fleet_is_uncloaked_fn    = 0; // 0x00D98360
    uint32_t rva_u32_arr_insert_fn        = 0; // 0x003580C0
    uint32_t rva_country_pool_ptr         = 0; // 0x0334CFC8
    uint32_t rva_null_country_ptr         = 0; // 0x0334AF20
    uint32_t rva_scope_change_eval_fn     = 0; // 0x01AF7430
    uint32_t rva_resolve_scope_link_fn    = 0; // 0x0066DB20
    uint32_t rva_ship_mov_par_fn          = 0; // 0x00DB9930
    uint32_t rva_ship_mov_worker_fn       = 0; // 0x00F5D860
    uint32_t rva_ship_mov_delta_ptr       = 0; // 0x03389620
    uint32_t rva_fleet_handle_resolve_fn  = 0; // 0x0033DE20
    uint32_t rva_fleet_chk_a_fn           = 0; // 0x00D82250
    uint32_t rva_fleet_chk_b_fn           = 0; // 0x00D820D0
    uint32_t rva_fleet_chk_b_str_ptr      = 0; // 0x025B9A38
    uint32_t rva_ship_combat_mov_fn       = 0; // 0x00DB6870
    uint32_t rva_ship_noncbt_mov_fn       = 0; // 0x00DB9140
    uint32_t rva_instant_move_flag        = 0; // 0x02A361D7
    uint32_t rva_fixed_cos_fn             = 0; // 0x01D04140
    uint32_t rva_fixed_sin_fn             = 0; // 0x01D04090
    uint32_t rva_upd_sys_intel_fn         = 0; // 0x007BBA80
    uint32_t rva_has_known_obj_fn         = 0; // 0x007EB260
    uint32_t rva_obj_get_owner_a_fn       = 0; // 0x002C8D10
    uint32_t rva_obj_get_owner_b_fn       = 0; // 0x002C8D20
    uint32_t rva_collect_known_rel_ids_fn = 0; // 0x01997C70
    uint32_t rva_scope_get_country_fn     = 0; // 0x00426730
    uint32_t rva_null_rel_holder_ptr      = 0; // 0x0334B258
    uint32_t rva_ship_upd_regen_fn        = 0; // 0x00DD1A70
    uint32_t rva_regen_hull_def_ptr       = 0; // 0x03389750
    uint32_t rva_regen_armor_def_ptr      = 0; // 0x03389768
    uint32_t rva_regen_shield_def_ptr     = 0; // 0x03389760
    uint32_t rva_regen_combat_min_ptr     = 0; // 0x0338B9B8
    uint32_t rva_starbase_pool_ptr        = 0; // 0x0334D138
    uint32_t rva_null_starbase_ptr        = 0; // 0x0334AD08
    // GetSpyNetwork
    uint32_t rva_get_spy_network_fn       = 0; // 0x00BA4C80
    uint32_t rva_spynet_pool_ptr          = 0; // 0x0334D040
    uint32_t rva_null_spynet_ptr          = 0; // 0x0334C178
    uint32_t rva_has_valid_starbase_fn    = 0; // 0x009635A0
    uint32_t rva_sb_obj_pool_ptr          = 0; // 0x0334CFF8
    uint32_t rva_null_sb_obj_ptr          = 0; // 0x0334BDD0
    uint32_t rva_modnode_add_dep_fn       = 0; // 0x002C95B0
    uint32_t rva_cloak_det_lookup_fn      = 0; // 0x00BFB320

    // Extended Late-Game Cluster
    uint32_t rva_log_error_fn             = 0; // 0x01CF1910 (LogError variadic)
    uint32_t rva_err_var_not_set_site     = 0; // 0x003E438D (variable_values.cpp line 0x11D)
    uint32_t rva_err_no_mod_scope_site    = 0; // 0x003E4482 (variable_values.cpp line 0x128)
    uint32_t rva_err_var_skip_tgt         = 0; // 0x003E4503 (zero out_val + epilog)
    uint32_t rva_err_trig_var_site        = 0; // 0x003E5788 (variable_values.cpp line 0x192)
    uint32_t rva_err_trig_var_skip_tgt    = 0; // 0x003E5853 (zero out_val)
    uint32_t rva_err_dyn_flag_site        = 0; // 0x00B0215F (trigger_utils.cpp line 0x7A)
    uint32_t rva_err_dyn_flag_skip_tgt    = 0; // 0x00B02215 (cleanup & return)
    uint32_t rva_dec_is_allowed_fn        = 0; // 0x004E8AF0
    uint32_t rva_cmod_breakdown_emplace_fn = 0; // 0x002D7830
    uint32_t rva_cmod_vals_push_fn        = 0; // 0x002C9010
    uint32_t rva_ship_autofill_design_fn  = 0; // 0x007DEF60
    uint32_t rva_tok_get_or_create_fn     = 0; // 0x01D72090
    uint32_t rva_focus_daily_upd_fn       = 0; // 0x00A77770
    uint32_t rva_focus_finish_card_fn     = 0; // 0x00A03BA0
    uint32_t rva_focus_refresh_cards_fn   = 0; // 0x00A78690
    uint32_t rva_ai_strat_war_fn          = 0; // 0x00792810
    uint32_t rva_count_pop_group_fn       = 0; // 0x019C4210
    uint32_t rva_collect_pop_groups_fn    = 0; // 0x0199A960
    uint32_t rva_popgroup_pool_ptr        = 0; // 0x0334CFD8
    uint32_t rva_null_popgroup_ptr        = 0; // 0x0334B6A0
    uint32_t rva_fastfwd_render_fn        = 0; // 0x0061DF10
    uint32_t rva_loading_screen_ptr       = 0; // 0x0338C1F8
    uint32_t rva_num_researchable_techs_fn = 0; // 0x008FE360
    uint32_t rva_any_galaxy_planet_fn     = 0; // 0x01A78520
    uint32_t rva_has_modifier_trig_fn     = 0; // 0x01B06B30
    uint32_t rva_resolve_scobj_fn         = 0; // 0x00DE4470
    uint32_t rva_resolve_scobj_pool0_ptr  = 0; // 0x0334D160
    uint32_t rva_resolve_scobj_null0_ptr  = 0; // 0x0334ACB8
    uint32_t rva_resolve_scobj_abort_fn   = 0; // 0x00610D50
    uint32_t rva_rules_has_borders_fn     = 0; // 0x0062BD90
    uint32_t rva_rules_uncapped_hab_fn    = 0; // 0x0062D9D0
    uint32_t rva_rules_follow_ideo_fn     = 0; // 0x0062E5F0
    uint32_t rva_loop2_ship_upd_site      = 0; // 0x002EF420
    uint32_t rva_loop2_ships_arr_ptr      = 0; // 0x02A28800
    uint32_t rva_upd_sys_vis_fn           = 0; // 0x007BC250
    uint32_t rva_upd_sys_vis_helper_fn    = 0; // 0x007E7800
    uint32_t rva_fleet_combat_check_fn    = 0; // 0x00E8ED70
    uint32_t rva_country_is_hostile_alt_fn = 0; // 0x00820C40
    uint32_t rva_has_valid_civic_trig_fn  = 0; // 0x01B5C140
    uint32_t rva_has_trait_a_trig_fn      = 0; // 0x01AFCC00
    uint32_t rva_has_trait_b_trig_fn      = 0; // 0x01AFD960
    uint32_t rva_reconstruct_subpaths_fn  = 0; // 0x00849D70
    uint32_t rva_has_hostile_fleet_fn     = 0; // 0x00971410
    uint32_t rva_needs_hull_regen_fn      = 0; // 0x00DCC660
    uint32_t rva_add_mod_scaled2_fn       = 0; // 0x0044CAC0
    uint32_t rva_calc_speed_fn            = 0; // 0x00467770
    uint32_t rva_calc_speed_scale_ptr     = 0; // 0x0338AD60
    uint32_t rva_fleet_flag_scan_fn       = 0; // 0x00D909B0
    uint32_t rva_fleet_inactive_fn        = 0; // 0x00D90AA0
    uint32_t rva_mark_dirty_xchg_site     = 0; // 0x002D33AD
    uint32_t rva_army_can_spawn_fn        = 0; // 0x00469310
    uint32_t rva_pop_mod_extract_fn       = 0; // 0x00743510
    uint32_t rva_pop_mod_global_ptr       = 0; // 0x02A35D20

    // Ultra Late-Game Main & Worker Cluster
    uint32_t rva_ai_par_update_fn         = 0; // 0x00C93650 (CAIManager::ParallelUpdate)
    uint32_t rva_arr_clear_zero_fn        = 0; // 0x001C6CE0 (Fleet array clear leaf)
    uint32_t rva_fleet_order_prog_fn      = 0; // 0x00E15150 (CFleet order progress)
    uint32_t rva_mod_recalc_worker_fn     = 0; // 0x003A0750 (Modifier DAG recalc worker)
    uint32_t rva_pooled_mod_clone_fn      = 0; // 0x002D7B00 (CPooledModifier::Clone)
    uint32_t rva_calc_diplo_acc_fn        = 0; // 0x00C99CB0 (CalcDiploAcceptance)
    uint32_t rva_diplo_res_agr_acc_fn     = 0; // 0x00CA2E20 (CalcResearchAgreementAcc)
    uint32_t rva_diplo_def_pact_acc_fn    = 0; // 0x00CA0180 (CalcDefensivePactAcc)
    uint32_t rva_diplo_other_acc_fn       = 0; // 0x00C9E570 (CalcDiploOtherAcc)
    uint32_t rva_mod_dag_dispatch_fn      = 0; // 0x0034E220 (Modifier DAG dispatch)
    uint32_t rva_fleet_mov_calc_fn        = 0; // 0x00F52280 (FleetMovement calc worker)
    uint32_t rva_fleet_apply_mov_fn       = 0; // 0x00F51000 (ApplyMovementSerial root)
    uint32_t rva_cb_mgr_update_fn         = 0; // 0x0076EC70 (CCasusBelliManager::Update)
    uint32_t rva_stargraph_findpath_fn    = 0; // 0x00F7CB60 (CStarGraph::FindPath A*)
    uint32_t rva_ethic_country_attr_fn    = 0; // 0x00491BE0 (CEthic::CalcCountryAttraction)
    uint32_t rva_ship_upd_stats_fn        = 0; // 0x00DD1BF0 (CShip::UpdateStats)
    uint32_t rva_ship_daily_repair_fn     = 0; // 0x00DB36A0 (CShip::DailyRepair)
    uint32_t rva_ship_wep_ratios_fn       = 0; // 0x00E587A0 (AutoShipDesigner WeaponRatios)
    uint32_t rva_calc_hab_full_fn         = 0; // 0x00B25490 (CalcHabitabilityFull)
    uint32_t rva_apply_hab_mods_fn        = 0; // 0x00B22E90 (ApplyHabitabilityModifiers leaf)
    uint32_t rva_pop_cat_upd_mods_fn      = 0; // 0x0073C890 (CPopGroup::UpdateCategoryModifiers)
    uint32_t rva_collect_owned_spec_fn    = 0; // 0x007C8D80 (CCountry::CollectOwnedSpecies)
    uint32_t rva_collect_planet_spec_fn   = 0; // 0x00ED4630 (CPlanet::CollectSpeciesOnPlanet)
    uint32_t rva_bldg_trig_col_mod_fn     = 0; // 0x00F03DA0 (Building triggered colony mods)
    uint32_t rva_zone_trig_col_mod_fn     = 0; // 0x00EDECD0 (Zone triggered colony mods)
    uint32_t rva_dist_trig_col_mod_fn     = 0; // 0x00F04100 (District triggered colony mods)
    uint32_t rva_planet_pop_cmp_fn        = 0; // 0x00EDAAA0 (Planet pop compare)
    uint32_t rva_timed_flags_tick_fn      = 0; // 0x01C37470 (CTimedFlags::TickDaily leaf)
    uint32_t rva_econ_add_trig_res_fn     = 0; // 0x0184AC70 (CEconomicUnit::AddTriggeredResources)
    uint32_t rva_intel_from_pacts_fn      = 0; // 0x00890400 (CIntelManager::CalcIntelFromPacts)
    uint32_t rva_any_species_trig_fn      = 0; // 0x01AA1140 (CAnySpeciesTrigger::Evaluate)
    uint32_t rva_tech_prereq_isful_fn     = 0; // 0x00B1C0B0 (CTechPrerequisite::IsFulfilled)

    // Deep Worker & Shared-Leaf Cluster
    uint32_t rva_diplo_will_accept_fn     = 0; // 0x00C99AA0 (CDiplomaticAction::WillAccept)
    uint32_t rva_count_mutual_rivals_fn   = 0; // 0x0076B9F0 (CountMutualRivals)
    uint32_t rva_is_country_type_trig_fn  = 0; // 0x01B37A60 (CIsCountryTypeTrigger::Evaluate)
    uint32_t rva_get_species_rights_fn    = 0; // 0x008D4C20 (CSpeciesRightsManager::GetSpeciesRights)
    uint32_t rva_exists_trig_eval_fn      = 0; // 0x01B30850 (CExistsTrigger::Evaluate)
    uint32_t rva_modnode_add_node_fn      = 0; // 0x006EA180 (CModifierNode::AddNode)
    uint32_t rva_modnode_ensure_uptodate_fn = 0; // 0x002D1A20 (CModifierNode::EnsureUpToDate)
    uint32_t rva_collect_colonizable_sp_fn = 0; // 0x00826A20 (CCountry::CollectColonizableSpeciesPopGroups)
    uint32_t rva_rh_u64_assign_fn         = 0; // 0x0073A8E0 (CPdxRobinHoodTable<u64,u64>::operator=)
    uint32_t rva_pop_calc_happiness_fn    = 0; // 0x00741CA0 (CPopGroup::CalcHappiness)
    uint32_t rva_pop_calc_mod16e_fn       = 0; // 0x00743A90 (CPopGroup::CalcMod16E)
    uint32_t rva_intel_entry_update_fn    = 0; // 0x00890EF0 (CIntelEntry::Update)
    uint32_t rva_species_parent_or_self_fn = 0; // 0x00503000 (CSpecies::GetParentSpeciesOrSelf)

    // Inter-System Pathfinding Cluster
    uint32_t rva_is_dangerous_country_fn  = 0; // 0x00974240 (CGalacticObject::IsDangerousForCountry)
    uint32_t rva_can_enter_sys_nav_fn     = 0; // 0x00F82D90 (CanEnterSystemNavCheck)
    uint32_t rva_is_dangerous_cached_fn   = 0; // 0x008207E0 (CCountry::IsDangerousCached)

    // Deep Late-Game Excavation Cluster
    uint32_t rva_res_is_visible_fn        = 0; // 0x009B3A60 (CStrategicResource::IsVisibleToCountry)
    uint32_t rva_sensor_bfs2_fn           = 0; // 0x00BE2F00 (CSensorData::ExpandSensorBFS2)
    uint32_t rva_sys_blocks_sensors_fn    = 0; // 0x00635090 (CGameRules::SystemBlocksSensors)
    uint32_t rva_econ_tbl_reset_fn        = 0; // 0x00BD8390 (CEconResourceTable::Reset)
    uint32_t rva_econ_tbl_add_fn          = 0; // 0x00BDAE90 (CEconResourceTable::AddInPlace)
    uint32_t rva_econ_unit_net_fn         = 0; // 0x00BD98C0 (CEconUnitNet::CalcNet)
    uint32_t rva_upd_surveyed_sys_fn      = 0; // 0x00BE2440 (CSensorData::UpdateSurveyedSystems)
    uint32_t rva_tick_timed_mods_fn       = 0; // 0x008846F0 (TickTimedModifiers)
    uint32_t rva_tech_get_mod_fn          = 0; // 0x0085B3F0 (CTechnology::GetModifier)
    uint32_t rva_border_add_sys_fn        = 0; // 0x00AA4710 (CBorderTexture::AddSystem)
    uint32_t rva_fleet_flagship_des_fn    = 0; // 0x00D79490 (CFleet::GetFlagshipDesign)
    uint32_t rva_ai_enact_decs_fn         = 0; // 0x00CDD940 (CAIInteriorMinister::EnactDecisions)
    uint32_t rva_ai_enact_dec_lambda_fn   = 0; // 0x00CDDDA0 (EnactDecisions_PlanetLambda)
    uint32_t rva_sb_comp_potential_fn     = 0; // 0x009BFD00 (CStarbaseComponent::Potential)
    uint32_t rva_mega_potential_fn        = 0; // 0x00E69D30 (CMegastructureType::Potential)
    uint32_t rva_resolve_dyn_flag_fn      = 0; // 0x00B020C0 (ResolveDynamicFlagId)
    uint32_t rva_is_planet_class_trig_fn  = 0; // 0x01B025F0 (CIsPlanetClassTrigger::Evaluate)
    uint32_t rva_rand_gen_bulk_fn         = 0; // 0x01C358B0 (CRandom::GenerateBulk)
    uint32_t rva_ship_combat_par_fn       = 0; // 0x002EE790 (UpdateShipsCombatParallel)
    uint32_t rva_ship_combat_worker_fn    = 0; // 0x002EE140 (ShipCombatWorker)
    uint32_t rva_ship_upd_combat_fn       = 0; // 0x00DB53A0 (CShip::UpdateCombat)
    uint32_t rva_fc_find_worker_fn        = 0; // 0x002EFC70 (FleetCombatFindTargetsWorker)
    uint32_t rva_aura_diff_loop_site      = 0; // 0x00EAC866 (Serial Aura-Diff Loop in 0x0EAC510)
    uint32_t rva_ship_aura_tick_fn        = 0; // 0x00DB1590 (CShip::TickAuras)
    uint32_t rva_aura_entry_get_fn        = 0; // 0x00EAD550 (CAuraEntry::GetDef)
    uint32_t rva_null_planet_obj_ptr      = 0; // 0x0334ACB8 (g_NullPlanet)

    // AsyncAI, Intel, Diplomatic, MidTick-Frame & Policy Cluster
    uint32_t rva_pump_midtick_frame_fn    = 0; // 0x002E7760 (PumpMidTickFrame)
    uint32_t rva_async_ai_dispatch_fn     = 0; // 0x00C93990 (AsyncAI ParallelFor Dispatcher)
    uint32_t rva_spy_get_infil_level_fn   = 0; // 0x006E7EE0 (CSpyNetwork::GetInfiltrationLevel)
    uint32_t rva_intel_level_flags_fn     = 0; // 0x005CFE00 (CIntelLevel::GetIntelFlags)
    uint32_t rva_intel_pact_flags_fn      = 0; // 0x00890B20 (GetPactIntelFlags)
    uint32_t rva_intel_get_level_fn       = 0; // 0x005D00C0 (CIntelLevelDB::GetIntelLevel)
    uint32_t rva_fed_intel_a_fn           = 0; // 0x00716480 (HasFederationIntelA)
    uint32_t rva_fed_intel_b_fn           = 0; // 0x00716F50 (HasFederationIntelB)
    uint32_t rva_first_contact_lookup_fn  = 0; // 0x009EC990 (FirstContactLookup)
    uint32_t rva_any_owned_pop_group_fn   = 0; // 0x01A8DC80 (CAnyOwnedPopGroupTrigger::Evaluate)
    uint32_t rva_country_update_policies_fn = 0; // 0x00804700 (CCountry::UpdatePolicies)
    uint32_t rva_make_rival_possible_fn   = 0; // 0x00AEAA50 (CActionMakeRival::IsPossible)
    uint32_t rva_diplo_action_possible_fn = 0; // 0x00A4D9E0 (CDiplomaticAction::IsPossible)
    uint32_t rva_count_mutual_pacts_fn    = 0; // 0x0076BC00 (CRelationHolder::CountMutualPactPartners)
    uint32_t rva_diplo_dist_factor_fn     = 0; // 0x00C9C940 (CalcDistanceFactor)
    uint32_t rva_mega_can_build_sys_fn    = 0; // 0x00E65370 (CMegastructureType::CanBuildInSystem)
    uint32_t rva_sb_comp_possible_fn      = 0; // 0x009BFB00 (CStarbaseComponent::Possible)

    // Endgame Trigger/ShipDesign/Pathing/Border/AI/Diplo Cluster
    uint32_t rva_is_ai_trig_fn            = 0; // 0x01B69960 (CIsAiTrigger::v[3])
    uint32_t rva_has_tech_trig_fn         = 0; // 0x01B06480 (CHasTechnologyTrigger::v[3])
    uint32_t rva_if_trig_fn               = 0; // 0x01B45590 (CIfTrigger::v[3])
    uint32_t rva_comp_db_get_tmpl_fn      = 0; // 0x00E534A0 (CComponentTemplateDatabase::GetTemplate)
    uint32_t rva_create_mil_design_fn     = 0; // 0x007E0310 (CreateMilitaryShipDesign)
    uint32_t rva_init_ship_design_fn      = 0; // 0x007E06C0 (InitShipDesign)
    uint32_t rva_pick_best_wep_fn         = 0; // 0x00E56130 (PickBestWeaponComponent)
    uint32_t rva_sector_bfs_exact_fn      = 0; // 0x00A566D0 (SectorHyperlaneBfsExact)
    uint32_t rva_sector_bfs_free_fn       = 0; // 0x00A57070 (SectorHyperlaneBfsFree)
    uint32_t rva_galaxy_dijkstra_w_fn     = 0; // 0x0083E140 (GalaxyDijkstraWeighted)
    uint32_t rva_galaxy_dijkstra_u_fn     = 0; // 0x0083EC10 (GalaxyDijkstraUnweighted)
    uint32_t rva_planet_best_hab_fn       = 0; // 0x00B25A90 (CPlanet::GetBestSpeciesHabitability)
    uint32_t rva_collect_col_species_fn   = 0; // 0x007C8C80 (CollectColonizableSpecies)
    uint32_t rva_ship_set_design_fn       = 0; // 0x00DB0EC0 (CShip::SetDesign)
    uint32_t rva_compset_clear_fn         = 0; // 0x00734970 (CComponentSet::Clear)
    uint32_t rva_diplo_fed_acc_fn         = 0; // 0x00C9E570 (CalcFedDiploAcc)
    uint32_t rva_count_ally_rivals_fn     = 0; // 0x007FCB00 (CountAllyRivals)
    uint32_t rva_tech_check_potential_fn  = 0; // 0x00858730 (CTechnology::CheckPotential)
    uint32_t rva_border_sdf_gen_fn        = 0; // 0x015168E0 (BorderSdfGenerate)
    uint32_t rva_border_sdf_row_fn        = 0; // 0x015167E0 (BorderSdfRowSweep)
    uint32_t rva_border_field_pixel_fn    = 0; // 0x015F6490 (BorderFieldEvalPixel)
    uint32_t rva_mega_can_afford_fn       = 0; // 0x00E6AEB0 (CMegastructureType::CanAfford)
    uint32_t rva_mega_possible_fn         = 0; // 0x00E69F40 (CMegastructureType::Possible)
    uint32_t rva_mega_ai_plan_fn          = 0; // 0x00CE72A0 (CAIInteriorMinister::PlanMegastructure)
    uint32_t rva_mega_ship_cands_fn       = 0; // 0x0060CBD0 (BuildMegaShipCandidates)
    uint32_t rva_sb_size_allow_bldg_fn    = 0; // 0x008B9ED0 (CStarbaseBuilding::IsAllowedForSize)
    uint32_t rva_sb_size_allow_mod_fn     = 0; // 0x008B9F60 (CStarbaseModule::IsAllowedForSize)
    uint32_t rva_sb_can_build_bldg_fn     = 0; // 0x008C3650 (CStarbase::CanBuildBuilding)
    uint32_t rva_cb_entry_isvalid_fn      = 0; // 0x00BC3B80 (CCasusBelli::IsValid)
    uint32_t rva_country_has_claim_fn     = 0; // 0x0076E130 (CCountry::HasClaimOn)
    uint32_t rva_any_rel_country_trig_fn  = 0; // 0x019D5150 (CAnyRelCountryTrigger::v[3])
    uint32_t rva_any_country_trig_fn      = 0; // 0x019FEBF0 (CAnyCountryTrigger::v[3])

    // Final Endgame Sweep Cluster
    uint32_t rva_mod_clear_parfor_fn      = 0; // 0x0039D0E0 (Modifier Clear ParFor body)
    uint32_t rva_apply_spynet_mod_fn      = 0; // 0x006E5B90 (CSpyNetwork::ApplyMod)
    uint32_t rva_intel_calc_max_fn        = 0; // 0x00891900 (CIntelEntry::CalcMaxIntel)
    uint32_t rva_intel_calc_chg_fn        = 0; // 0x008922E0 (CIntelEntry::CalcIntelChange)
    uint32_t rva_gamerule_eval_fn         = 0; // 0x00627F70 (CGameRule::Evaluate)
    uint32_t rva_mega_replicate_fn        = 0; // 0x00E66740 (Megastructure replicate check)
    uint32_t rva_mega_ai_weight_fn        = 0; // 0x00E6AFE0 (CMegastructureType::GetAiWeight)
    uint32_t rva_army_type_allow_fn       = 0; // 0x00CE5130 (CArmyType::Allow)
    uint32_t rva_border_intel_upd_fn      = 0; // 0x00810DF0 (Border intel system add loop)
    uint32_t rva_orbit_is_valid_wrap_fn   = 0; // 0x00A0F8C0 (Orbit target IsValid wrapper)
    uint32_t rva_ship_size_upkeep_fn      = 0; // 0x017CFD00 (CShipSize upkeep eval)
    uint32_t rva_econ_unit_clear_fn       = 0; // 0x00BD89F0 (CEconUnit::Clear 9x tables)
    uint32_t rva_econ_cat_trig_mod_fn     = 0; // 0x00464440 (CEconCategory triggered mod scan)
    uint32_t rva_comp_design_pot_fn       = 0; // 0x00721540 (Component design potential eval)
    uint32_t rva_strike_craft_upd_fn      = 0; // 0x00919ED0 (CStrikeCraft::Update)
    uint32_t rva_ship_repair_upd_fn       = 0; // 0x00DB36A0 (CShip::RepairUpdate)
    uint32_t rva_task_group_wait_fn       = 0; // 0x01D08480 (CTaskGroup::WaitAll)
    uint32_t rva_hyperlane_row_parfor_fn  = 0; // 0x00B4D4E0 (Hyperlane dist row ParFor)
    uint32_t rva_planet_daily_upd_fn      = 0; // 0x00F28FA0 (CPlanet::DailyUpdate)
    uint32_t rva_diplo_act_trig_fn        = 0; // 0x005B7930 (CDiploAction trigger eval)
    uint32_t rva_combat_fleets_upd_fn     = 0; // 0x002EEA90 (CGameState::UpdateCombatAndFleets)

    // Render/UI/Steam Decouple + Border/StrikeCraft/AI-LPT Cluster
    uint32_t rva_map_graphics_upd_fn      = 0; // 0x0107FD80 (CMapGraphics::Update)
    uint32_t rva_entity_graphics_upd_fn   = 0; // 0x01082370 (CEntityGraphics::Update)
    uint32_t rva_ingame_topbar_upd_fn     = 0; // 0x0118F7B0 (CInGameInterface::UpdateTopbarAndUiGrid)
    uint32_t rva_particle_mgr_upd_fn      = 0; // 0x01E93D20 (CPdxParticleManager::Update)
    uint32_t rva_entity_mgr_scene_upd_fn  = 0; // 0x010C3100 (CPdxEntityManager::UpdateScene)
    uint32_t rva_steam_upd_fn             = 0; // 0x01E635F0 (CPdxSteam::Update)
    uint32_t rva_steam_cloud_upd_fn       = 0; // 0x01E64E10 (CPdxSteamCloud::Update)
    uint32_t rva_border_field_gen_fn      = 0; // 0x015FD960 (CBorderField::Generate)
    uint32_t rva_border_cc_build_fn       = 0; // 0x015F7CB0 (CConnectedComponents::Build)
    uint32_t rva_strike_craft_par_chunk_site = 0; // 0x009218DC (CStrikeCraftManager chunk=1 patch site)
    uint32_t rva_strike_craft_chunk_fn    = 0; // 0x00922620 (CStrikeCraft::UpdateParallelChunk)
    uint32_t rva_parfor_worker_a7b8a0_fn  = 0; // 0x00A7B8A0 (ParallelFor chunk worker)
    uint32_t rva_country_ai_par_upd_fn    = 0; // 0x01CC10F0 (CCountryAI::ParallelUpdate)
    // Blokkat Freeze / Hyperlane All-Pairs / GUI UpdatePosition Cluster
    uint32_t rva_has_hyperlane_to_trig_fn = 0; // 0x01B67720 (CHasHyperlaneToTrigger::Evaluate)
    uint32_t rva_hyperlane_allpairs_fn    = 0; // 0x00B4FC70 (Outer Hyperlane All-Pairs Matrix Rebuild)
    uint32_t rva_gui_update_pos_fn        = 0; // 0x01DE8840 (CGuiObject::UpdatePosition)
    // System-Loop O(deg) & Fleet-Action System-Search Cluster
    uint32_t rva_collect_valid_sys_fn     = 0; // 0x019A5080 (CollectAllValidGalacticObjectIds)
    uint32_t rva_any_system_trig_fn       = 0; // 0x01ABA970 (CAnySystemTrigger::Evaluate)
    uint32_t rva_filter_sys_cands_fn      = 0; // 0x01AF7E40 (FilterSystemCandidates)
    uint32_t rva_find_sys_fleet_act_fn    = 0; // 0x00FBFFD0 (CFindSystemFleetAction)
    // Vanilla Crash Guard Cluster (remove_all_districts empty-array guard)
    uint32_t rva_remove_all_districts_fn  = 0; // 0x018A1E30 (CRemoveAllDistrictsEffect::Execute)
    uint32_t rva_district_db_ptr          = 0; // 0x0335A278 (g_DistrictDB)
    uint32_t rva_rad_get_target_fn        = 0;
    uint32_t rva_mapicon_pool_insert_fn   = 0;

    // Vanilla CVariableValue Deferred Modifier Link UAF Guard (variable_value.cpp)
    uint32_t rva_varval_dtor                     = 0; // CVariableValue::~CVariableValue
    uint32_t rva_deferred_varval_mod_links_slot  = 0; // Global g_pDeferredModifierLinks slot
    uint32_t rva_clear_deferred_varval_mod_links = 0; // ClearDeferredModifierLinks

    // Native CPdxParallelFor grain-refinement immediate patch sites (0-RVA, 0-LSB)
    uint32_t rva_parfor_grain_ship_div3          = 0; // UpdateShipParallel inlined /3 magic imm32 (0x55555556 -> 0x24924925)
    uint32_t rva_parfor_grain_ship_mode          = 0; // UpdateShipParallel inlined mode imm32 (1 -> 2)
    uint32_t rva_parfor_grain_faction_mode       = 0; // PopFaction ParFor `mov r9d, 1` imm32 (1 -> 3)
    uint32_t rva_parfor_grain_planet_mode        = 0; // PlanetDaily caller `mov dword ptr [rbp+disp32], 1` imm32 (1 -> 2)

    // Legacy scalar zlib 1.2.8 cluster
    uint32_t rva_zlib_deflate_init2   = 0;
    uint32_t rva_zlib_deflate         = 0;
    uint32_t rva_zlib_deflate_end     = 0;
    uint32_t rva_zlib_deflate_reset   = 0;
    uint32_t rva_zlib_inflate_init2   = 0;
    uint32_t rva_zlib_inflate_init    = 0;
    uint32_t rva_zlib_inflate         = 0;
    uint32_t rva_zlib_inflate_end     = 0;
    uint32_t rva_zlib_inflate_reset   = 0;
    uint32_t rva_zlib_crc32_little    = 0;

    // Provably dead-store QPC call sites
    DeadQpcSite    dead_qpc_sites[kMaxDeadQpcSites]{};
    uint32_t       dead_qpc_count = 0;

    // ParallelFor main-thread busy-spin + QPC storm wait sites
    ParForWaitSite parfor_sites[kMaxParForSites]{};
    uint32_t       parfor_count = 0;

    // Inlined 64-bit idiv Newton-Raphson integer-sqrt sites (CFixedPoint::Sqrt)
    Isqrt64Site    isqrt_sites[kMaxIsqrtSites]{};
    uint32_t       isqrt_count = 0;

    // Unconditional `or dword ptr [g_ModDefDB + id*0xB0 + 0xA8], 0x20000000` MESI-storm sites
    uint32_t       moddef_or20m_sites[kMaxModDefOr20mSites]{};
    uint32_t       moddef_or20m_count = 0;

    // Secondary scalar linear-scan sites in TryGetTriggeredModifier callers
    uint32_t       econ_caller2_sites[kMaxEconCaller2Sites]{};
    uint32_t       econ_caller2_count = 0;

    // 8 CEconomicCategory twin functions (16 Site A/B + 8 Site C = 24 inlined CModifier scans)
    uint32_t       econ_twin_ab_sites[kMaxEconTwinAbSites]{};
    uint32_t       econ_twin_ab_count = 0;
    uint32_t       econ_twin_c_sites[kMaxEconTwinCSites]{};
    uint32_t       econ_twin_c_count = 0;

    uint32_t       mapicon_prune_sites[kMaxMapIconPruneSites]{};
    uint32_t       mapicon_prune_count = 0;

    // Auto-extracted struct offsets & game constants (zero hardcoding!)
    uint32_t off_task_impl         = 0; // CTask::m_pImpl (0x10)
    uint32_t off_task_state        = 0; // CTaskImpl::m_State (0x4C)
    uint32_t off_worker_prio       = 0; // SWorker::m_Priority (0x4C)
    uint32_t off_lane_scouting     = 0; // SLane::m_Scouting (0xC0)
    uint32_t off_lane_global_hdr   = 0; // SLane::m_GlobalHdr (0x2D8)
    uint32_t off_present_vsync     = 0; // CD3D11Device::m_bVSync (0x50)
    uint32_t econ_mod_id_a         = 0; // First modifier ID in econ 1e5 calc (0x1C1)
    uint32_t econ_mod_id_b         = 0; // Second modifier ID in econ 1e5 calc (0x1C0)
    uint32_t off_econ_min_val      = 0; // Offset in g_ModDefDB for min clamp value (0x13550)
    uint32_t off_econ_flag_a       = 0; // Offset in g_ModDefDB for mod A clamp flag (0x13558)
    uint32_t off_econ_flag_b       = 0; // Offset in g_ModDefDB for mod B clamp flag (0x134A8)
    uint32_t moddef_skip_tok_a     = 0; // First special token in ReadMember (0x1B)
    uint32_t moddef_skip_tok_b     = 0; // Second special token in ReadMember (0xF0)
    uint32_t off_physfs_tls_err    = 0; // PhysFS TLS error dword offset (0x350)
    uint32_t econ_twin_mod_id      = 0; // Modifier ID in twin 1e5 calc (0x1BF)
    uint32_t quad_mod_id0          = 0; // 0x187 in CalcQuadModDiff1e5
    uint32_t quad_mod_id1          = 0; // 0x188 in CalcQuadModDiff1e5
    uint32_t quad_mod_id2          = 0; // 0x189 in CalcQuadModDiff1e5
    uint32_t quad_mod_id3          = 0; // 0x18A in CalcQuadModDiff1e5
    uint32_t add_econ_invalid_id   = 0; // 0x25F in AddEconScaledMod
    uint32_t hab_mod_id            = 0; // 0x1E2 in CPlanet::CalcHabitability
    uint32_t off_country_hi_delta  = 0; // CCountry >=0x2AB0 struct delta vs v4.6.1 (0 on v4.6.1, +0x40 on v4.6.2)
    uint32_t off_ship_alive_vslot  = 0x318u; // CShip+0x20 vtable IsDead slot (0x318 on v4.6.1, 0x308 on v4.6.2)
    uint32_t off_rad_flag          = 0; // CRemoveAllDistrictsEffect::m_bEnabled (0xC0)
    uint32_t off_rad_data          = 0; // CPlanet::m_Districts.data (0x88)
    uint32_t off_rad_count         = 0; // CPlanet::m_Districts.count (0x94)
    uint32_t tok_writer_int32      = 0;
    uint32_t tok_writer_float      = 0;
    uint32_t tok_writer_bool       = 0;
    uint32_t tok_writer_string     = 0;
    uint32_t tok_writer_uint32     = 0;
    uint32_t tok_writer_fixedq15   = 0;
    uint32_t tok_writer_uint64     = 0;
    uint32_t tok_writer_int64      = 0;
    uint32_t struct_offsets_resolved = 0;

    // Safe Near-5 prologue lengths (verified instruction-boundary safe)
    uint8_t near_daily_update         = 0;
    uint8_t near_swapchain_present    = 0;
    uint8_t near_task_wait            = 0;
    uint8_t near_worker_try_pop       = 0;
    uint8_t near_worker_entry         = 0;
    uint8_t near_task_add_workers     = 0;
    uint8_t near_modifier_get_value   = 0;
    uint8_t near_econ_mod_1e5         = 0;
    uint8_t near_moddef_read_member   = 0;
    uint8_t near_robin_hood_192_find  = 0;
    uint8_t near_trigger_eval_profiled = 0;
    uint8_t near_and_trigger_eval     = 0;
    uint8_t near_or_trigger_eval      = 0;
    uint8_t near_nor_trigger_eval     = 0;
    uint8_t near_physfs_open_read     = 0;
    uint8_t near_physfs_platform_stat = 0;
    uint8_t near_mtth_eval            = 0;
    uint8_t near_cmod_keys_push       = 0;
    uint8_t near_cmod_add_single      = 0;
    uint8_t near_cmod_add_scaled      = 0;
    uint8_t near_deferred_ref_remove    = 0;
    uint8_t near_deferred_ref_insert    = 0;
    uint8_t near_mtth_eval_list         = 0;
    uint8_t near_find_mod_id_by_tok     = 0;
    uint8_t near_mod_contains_name      = 0;
    uint8_t near_static_mod_find_name   = 0;
    uint8_t near_static_mod_find_ref_a  = 0;
    uint8_t near_static_mod_find_ref_b  = 0;
    uint8_t near_hyperlane_astar        = 0;
    uint8_t near_tech_can_research      = 0;
    uint8_t near_sys_access_update      = 0;
    uint8_t near_smooth_rot             = 0;
    uint8_t near_dirty_hashset_merge    = 0;
    uint8_t near_country_rel_lookup     = 0;
    uint8_t near_shipsize_get_mod_val   = 0;
    uint8_t near_check_aura_changes     = 0;
    uint8_t near_cmod_add_modifier      = 0;
    uint8_t near_econ_mod_twin          = 0;
    uint8_t near_rebuild_designs        = 0;
    uint8_t near_comp_eval_ai_weight    = 0;
    uint8_t near_comp_has_prereqs       = 0;
    uint8_t near_cansee_sys_fn          = 0;
    uint8_t near_get_sys_intel_fn       = 0;
    uint8_t near_ship_wep_hangar_fn     = 0;
    uint8_t near_cmod_copy_scaled_fn    = 0;
    uint8_t near_get_opinion_of_fn      = 0;
    uint8_t near_mmh3_oneshot_fn        = 0;
    uint8_t near_sin_taylor_fn          = 0;
    uint8_t near_fc_update_fn           = 0;
    uint8_t near_fc_center_fn           = 0;
    uint8_t near_orbit_is_valid_fn       = 0;
    uint8_t near_fleet_mov_entry_fn      = 0;
    uint8_t near_arr2d_copy_fn           = 0;
    uint8_t near_worker_wake             = 0;
    uint8_t near_check_mod_val_trig_fn   = 0;
    uint8_t near_cmod_children_clear_fn  = 0;
    uint8_t near_cmod_children_copy_fn   = 0;
    uint8_t near_expand_sensor_bfs_fn    = 0;
    uint8_t near_tech_can_res_full_fn    = 0;
    uint8_t near_memfile_write_fn        = 0;
    uint8_t near_vec2_div_assign_fn      = 0;
    uint8_t near_event_scope_isvalid_fn  = 0;
    uint8_t near_event_scope_copyctor_fn = 0;
    uint8_t near_has_full_sensor_fn      = 0;
    uint8_t near_parfor_mt_pump_fn       = 0;
    uint8_t near_add_econ_scaled_fn      = 0;
    uint8_t near_strip_cr_fn             = 0;
    uint8_t near_lexer_next_token_fn     = 0;
    uint8_t near_toktable_lookup_fn      = 0;
    uint8_t near_writer_indent_fn        = 0;
    uint8_t near_writer_kw_tok_fn        = 0;
    uint8_t near_writer_int32_fn         = 0;
    uint8_t near_writer_uint32_fn        = 0;
    uint8_t near_writer_int64_fn         = 0;
    uint8_t near_writer_uint64_fn        = 0;
    uint8_t near_writer_fixedq15_fn      = 0;
    uint8_t near_writer_bool_fn          = 0;
    uint8_t near_tok_from_fixed_fn       = 0;
    uint8_t near_writer_fixed1e5_fn      = 0;
    uint8_t near_writer_string_fn        = 0;
    uint8_t near_tok_get_fixed_fn        = 0;
    uint8_t near_tok_get_bool_fn         = 0;
    uint8_t near_reader_get_tok_fn       = 0;
    uint8_t near_modnode_inval_dep_fn    = 0;
    uint8_t near_modsys_mark_dirty_fn    = 0;
    uint8_t near_varval_get_int_fn       = 0;
    uint8_t near_varval_get_fixed_fn     = 0;
    uint8_t near_varval_check_3b40_fn    = 0;
    uint8_t near_varval_get_fixed2_fn    = 0;
    uint8_t near_varval_has_scope_fn     = 0;
    uint8_t near_smallarr_saved_dtor_fn  = 0;
    uint8_t near_event_scope_dtor_fn     = 0;
    uint8_t near_event_scope_assign_fn   = 0;
    uint8_t near_event_scope_defctor_fn  = 0;
    uint8_t near_event_scope_seedctor_fn = 0;
    uint8_t near_galaxy_clear_dist_fn    = 0;
    uint8_t near_galaxy_get_dist1_fn     = 0;
    uint8_t near_galaxy_get_dist2_fn     = 0;
    uint8_t near_galaxy_get_dist3_fn     = 0;
    uint8_t near_galaxy_get_dist4_fn     = 0;
    uint8_t near_hyperlane_edge_cost_fn  = 0;
    uint8_t near_pop_count_to_scale_fn   = 0;
    uint8_t near_workforce_to_scale_fn   = 0;
    uint8_t near_calc_combat_wep_mods_fn = 0;
    uint8_t near_get_dmg_red_mods_fn     = 0;
    uint8_t near_event_scope_getowner_fn = 0;
    uint8_t near_arr2e_clear_fn          = 0;
    uint8_t near_loc_db_find_fn          = 0;
    uint8_t near_gui_find_child_fn       = 0;
    uint8_t near_writer_key_eq_fn        = 0;
    uint8_t near_writer_str_tok_fn       = 0;
    uint8_t near_reader_get_int_fn       = 0;
    uint8_t near_reader_get_float_fn     = 0;
    uint8_t near_reader_get_uint_fn      = 0;
    uint8_t near_reader_next_stmt_fn     = 0;
    uint8_t near_reader_get_string_fn    = 0;
    uint8_t near_writer_open_blk_fn      = 0;
    uint8_t near_writer_close_blk_fn     = 0;
    uint8_t near_writer_fixed_fn         = 0;
    uint8_t near_writer_float_fn         = 0;
    uint8_t near_reader_float_arr_fn     = 0;
    uint8_t near_reader_int_arr_fn       = 0;
    uint8_t near_reader_uint_arr_fn      = 0;
    uint8_t near_fixed_from_str_fn       = 0;
    uint8_t near_reader_get_fixed_fn     = 0;
    uint8_t near_bin_lexer_next_fn       = 0;
    uint8_t near_writer_token_fn         = 0;
    uint8_t near_is_time_to_render_fn    = 0;
    uint8_t near_app_do_render_fn        = 0;
    uint8_t near_gui_handle_input_fn     = 0;
    uint8_t near_ingame_mapicons_fn      = 0;
    uint8_t near_ingame_uigrid_fn        = 0;
    uint8_t near_timer_ctor_fn           = 0;
    uint8_t near_timer_dtor_fn           = 0;
    uint8_t near_btneff_potential_fn     = 0;
    uint8_t near_gui_is_parent_vis_fn    = 0;
    uint8_t near_aura_scratch_clear_fn   = 0;
    uint8_t near_aura_scratch_resize_fn  = 0;
    uint8_t near_aura_parfor_fn          = 0;
    uint8_t near_collect_aura_sources_fn = 0;
    uint8_t near_get_graph_pos_fn        = 0;
    uint8_t near_graph_pos_loop_fn       = 0;
    uint8_t near_get_entities_in_scenes_fn = 0;
    uint8_t near_mapicon_update_fn       = 0;
    uint8_t near_mapicon_worker_fn       = 0;
    uint8_t near_eigen_assert_store_fn   = 0;
    uint8_t near_quat_slerp_fn           = 0;
    uint8_t near_opmod_eval_trig_fn      = 0;
    uint8_t near_cb_potential_fn         = 0;
    uint8_t near_cb_isvalid_fn           = 0;
    uint8_t near_dec_potential_fn        = 0;
    uint8_t near_vis_fleets_fn           = 0;
    uint8_t near_vis_fleets_parfor_fn    = 0;
    uint8_t near_scope_change_eval_fn    = 0;
    uint8_t near_resolve_scope_link_fn   = 0;
    uint8_t near_ship_mov_par_fn         = 0;
    uint8_t near_ship_mov_worker_fn      = 0;
    uint8_t near_upd_sys_intel_fn        = 0;
    uint8_t near_has_known_obj_fn        = 0;
    uint8_t near_collect_known_rel_ids_fn = 0;
    uint8_t near_ship_upd_regen_fn       = 0;
    uint8_t near_get_spy_network_fn      = 0;
    uint8_t near_has_valid_starbase_fn   = 0;
    uint8_t near_modnode_add_dep_fn      = 0;
    uint8_t near_cloak_det_lookup_fn     = 0;
    uint8_t near_log_error_fn            = 0;
    uint8_t near_dec_is_allowed_fn       = 0;
    uint8_t near_ship_autofill_design_fn = 0;
    uint8_t near_tok_get_or_create_fn    = 0;
    uint8_t near_focus_daily_upd_fn      = 0;
    uint8_t near_focus_finish_card_fn    = 0;
    uint8_t near_focus_refresh_cards_fn  = 0;
    uint8_t near_ai_strat_war_fn         = 0;
    uint8_t near_count_pop_group_fn      = 0;
    uint8_t near_collect_pop_groups_fn   = 0;
    uint8_t near_fastfwd_render_fn       = 0;
    uint8_t near_num_researchable_techs_fn = 0;
    uint8_t near_any_galaxy_planet_fn    = 0;
    uint8_t near_has_modifier_trig_fn    = 0;
    uint8_t near_resolve_scobj_fn        = 0;
    uint8_t near_rules_has_borders_fn    = 0;
    uint8_t near_rules_uncapped_hab_fn   = 0;
    uint8_t near_rules_follow_ideo_fn    = 0;
    uint8_t near_upd_sys_vis_fn          = 0;
    uint8_t near_fleet_combat_check_fn   = 0;
    uint8_t near_tech_has_prereqs_fn     = 0;
    uint8_t near_has_valid_civic_trig_fn = 0;
    uint8_t near_has_trait_a_trig_fn     = 0;
    uint8_t near_has_trait_b_trig_fn     = 0;
    uint8_t near_reconstruct_subpaths_fn = 0;
    uint8_t near_has_hostile_fleet_fn    = 0;
    uint8_t near_needs_hull_regen_fn     = 0;
    uint8_t near_add_mod_scaled2_fn      = 0;
    uint8_t near_calc_speed_fn           = 0;
    uint8_t near_fleet_flag_scan_fn      = 0;
    uint8_t near_fleet_inactive_fn       = 0;
    uint8_t near_army_can_spawn_fn       = 0;
    uint8_t near_pop_mod_extract_fn      = 0;
    uint8_t near_opmod_eval_val_fn       = 0;
    uint8_t near_fc_update_m8_fn         = 0;
    uint8_t near_ai_par_update_fn        = 0;
    uint8_t near_arr_clear_zero_fn       = 0;
    uint8_t near_fleet_order_prog_fn     = 0;
    uint8_t near_mod_recalc_worker_fn    = 0;
    uint8_t near_pooled_mod_clone_fn     = 0;
    uint8_t near_calc_diplo_acc_fn       = 0;
    uint8_t near_diplo_res_agr_acc_fn    = 0;
    uint8_t near_diplo_def_pact_acc_fn   = 0;
    uint8_t near_diplo_other_acc_fn      = 0;
    uint8_t near_mod_dag_dispatch_fn     = 0;
    uint8_t near_fleet_mov_calc_fn       = 0;
    uint8_t near_fleet_apply_mov_fn      = 0;
    uint8_t near_cb_mgr_update_fn        = 0;
    uint8_t near_stargraph_findpath_fn   = 0;
    uint8_t near_ethic_country_attr_fn   = 0;
    uint8_t near_ship_upd_stats_fn       = 0;
    uint8_t near_ship_daily_repair_fn    = 0;
    uint8_t near_ship_wep_ratios_fn      = 0;
    uint8_t near_calc_hab_full_fn        = 0;
    uint8_t near_apply_hab_mods_fn       = 0;
    uint8_t near_pop_cat_upd_mods_fn     = 0;
    uint8_t near_collect_owned_spec_fn   = 0;
    uint8_t near_collect_planet_spec_fn  = 0;
    uint8_t near_bldg_trig_col_mod_fn    = 0;
    uint8_t near_zone_trig_col_mod_fn    = 0;
    uint8_t near_dist_trig_col_mod_fn    = 0;
    uint8_t near_planet_pop_cmp_fn       = 0;
    uint8_t near_timed_flags_tick_fn     = 0;
    uint8_t near_econ_add_trig_res_fn    = 0;
    uint8_t near_intel_from_pacts_fn     = 0;
    uint8_t near_any_species_trig_fn     = 0;
    uint8_t near_tech_prereq_isful_fn    = 0;
    uint8_t near_diplo_will_accept_fn    = 0;
    uint8_t near_count_mutual_rivals_fn  = 0;
    uint8_t near_is_country_type_trig_fn = 0;
    uint8_t near_get_species_rights_fn   = 0;
    uint8_t near_exists_trig_eval_fn     = 0;
    uint8_t near_modnode_add_node_fn     = 0;
    uint8_t near_modnode_ensure_uptodate_fn = 0;
    uint8_t near_collect_colonizable_sp_fn = 0;
    uint8_t near_rh_u64_assign_fn        = 0;
    uint8_t near_pop_calc_happiness_fn   = 0;
    uint8_t near_pop_calc_mod16e_fn      = 0;
    uint8_t near_intel_entry_update_fn   = 0;
    uint8_t near_species_parent_or_self_fn = 0;
    uint8_t near_is_dangerous_country_fn = 0;
    uint8_t near_can_enter_sys_nav_fn    = 0;
    uint8_t near_is_dangerous_cached_fn  = 0;
    uint8_t near_res_is_visible_fn       = 0;
    uint8_t near_sensor_bfs2_fn          = 0;
    uint8_t near_sys_blocks_sensors_fn   = 0;
    uint8_t near_econ_tbl_reset_fn       = 0;
    uint8_t near_econ_tbl_add_fn         = 0;
    uint8_t near_econ_unit_net_fn        = 0;
    uint8_t near_upd_surveyed_sys_fn     = 0;
    uint8_t near_tick_timed_mods_fn      = 0;
    uint8_t near_tech_get_mod_fn         = 0;
    uint8_t near_border_add_sys_fn       = 0;
    uint8_t near_fleet_flagship_des_fn   = 0;
    uint8_t near_ai_enact_decs_fn        = 0;
    uint8_t near_ai_enact_dec_lambda_fn  = 0;
    uint8_t near_sb_comp_potential_fn    = 0;
    uint8_t near_mega_potential_fn       = 0;
    uint8_t near_resolve_dyn_flag_fn     = 0;
    uint8_t near_is_planet_class_trig_fn = 0;
    uint8_t near_rand_gen_bulk_fn        = 0;
    uint8_t near_ship_combat_par_fn      = 0;
    uint8_t near_ship_combat_worker_fn   = 0;
    uint8_t near_ship_upd_combat_fn      = 0;
    uint8_t near_fc_find_worker_fn       = 0;
    uint8_t near_ship_aura_tick_fn       = 0;
    uint8_t near_aura_entry_get_fn       = 0;
    uint8_t near_tech_has_tier_fn        = 0;
    uint8_t near_pump_midtick_frame_fn   = 0;
    uint8_t near_async_ai_dispatch_fn    = 0;
    uint8_t near_spy_get_infil_level_fn  = 0;
    uint8_t near_intel_level_flags_fn    = 0;
    uint8_t near_intel_pact_flags_fn     = 0;
    uint8_t near_intel_get_level_fn      = 0;
    uint8_t near_fed_intel_a_fn          = 0;
    uint8_t near_fed_intel_b_fn          = 0;
    uint8_t near_first_contact_lookup_fn = 0;
    uint8_t near_any_owned_pop_group_fn  = 0;
    uint8_t near_country_update_policies_fn = 0;
    uint8_t near_make_rival_possible_fn  = 0;
    uint8_t near_diplo_action_possible_fn = 0;
    uint8_t near_count_mutual_pacts_fn   = 0;
    uint8_t near_diplo_dist_factor_fn    = 0;
    uint8_t near_mega_can_build_sys_fn   = 0;
    uint8_t near_sb_comp_possible_fn     = 0;
    uint8_t near_is_ai_trig_fn           = 0;
    uint8_t near_has_tech_trig_fn        = 0;
    uint8_t near_if_trig_fn              = 0;
    uint8_t near_comp_db_get_tmpl_fn     = 0;
    uint8_t near_create_mil_design_fn    = 0;
    uint8_t near_init_ship_design_fn     = 0;
    uint8_t near_pick_best_wep_fn        = 0;
    uint8_t near_sector_bfs_exact_fn     = 0;
    uint8_t near_sector_bfs_free_fn      = 0;
    uint8_t near_galaxy_dijkstra_w_fn    = 0;
    uint8_t near_galaxy_dijkstra_u_fn    = 0;
    uint8_t near_planet_best_hab_fn      = 0;
    uint8_t near_collect_col_species_fn  = 0;
    uint8_t near_ship_set_design_fn      = 0;
    uint8_t near_compset_clear_fn        = 0;
    uint8_t near_diplo_fed_acc_fn        = 0;
    uint8_t near_count_ally_rivals_fn    = 0;
    uint8_t near_tech_check_potential_fn = 0;
    uint8_t near_border_sdf_gen_fn       = 0;
    uint8_t near_border_sdf_row_fn       = 0;
    uint8_t near_border_field_pixel_fn   = 0;
    uint8_t near_mega_can_afford_fn      = 0;
    uint8_t near_mega_possible_fn        = 0;
    uint8_t near_mega_ai_plan_fn         = 0;
    uint8_t near_mega_ship_cands_fn      = 0;
    uint8_t near_sb_size_allow_bldg_fn   = 0;
    uint8_t near_sb_size_allow_mod_fn    = 0;
    uint8_t near_sb_can_build_bldg_fn    = 0;
    uint8_t near_cb_entry_isvalid_fn     = 0;
    uint8_t near_country_has_claim_fn    = 0;
    uint8_t near_any_rel_country_trig_fn = 0;
    uint8_t near_any_country_trig_fn     = 0;
    uint8_t near_mod_clear_parfor_fn     = 0;
    uint8_t near_apply_spynet_mod_fn     = 0;
    uint8_t near_intel_calc_max_fn       = 0;
    uint8_t near_intel_calc_chg_fn       = 0;
    uint8_t near_gamerule_eval_fn        = 0;
    uint8_t near_mega_replicate_fn       = 0;
    uint8_t near_mega_ai_weight_fn       = 0;
    uint8_t near_army_type_allow_fn      = 0;
    uint8_t near_border_intel_upd_fn     = 0;
    uint8_t near_orbit_is_valid_wrap_fn  = 0;
    uint8_t near_ship_size_upkeep_fn     = 0;
    uint8_t near_econ_unit_clear_fn      = 0;
    uint8_t near_econ_cat_trig_mod_fn    = 0;
    uint8_t near_comp_design_pot_fn      = 0;
    uint8_t near_strike_craft_upd_fn     = 0;
    uint8_t near_strike_craft_mgr_upd    = 0;
    uint8_t near_ship_repair_upd_fn      = 0;
    uint8_t near_task_group_wait_fn      = 0;
    uint8_t near_hyperlane_row_parfor_fn = 0;
    uint8_t near_planet_daily_upd_fn     = 0;
    uint8_t near_diplo_act_trig_fn       = 0;
    uint8_t near_combat_fleets_upd_fn    = 0;
    uint8_t near_map_graphics_upd_fn     = 0;
    uint8_t near_entity_graphics_upd_fn  = 0;
    uint8_t near_ingame_topbar_upd_fn    = 0;
    uint8_t near_particle_mgr_upd_fn     = 0;
    uint8_t near_entity_mgr_scene_upd_fn = 0;
    uint8_t near_steam_upd_fn            = 0;
    uint8_t near_steam_cloud_upd_fn      = 0;
    uint8_t near_border_field_gen_fn     = 0;
    uint8_t near_border_cc_build_fn      = 0;
    uint8_t near_strike_craft_chunk_fn   = 0;
    uint8_t near_parfor_worker_a7b8a0_fn = 0;
    uint8_t near_country_ai_par_upd_fn   = 0;
    uint8_t near_has_hyperlane_to_trig_fn = 0;
    uint8_t near_hyperlane_allpairs_fn    = 0;
    uint8_t near_gui_update_pos_fn        = 0;
    uint8_t near_collect_valid_sys_fn     = 0;
    uint8_t near_any_system_trig_fn       = 0;
    uint8_t near_filter_sys_cands_fn      = 0;
    uint8_t near_find_sys_fleet_act_fn    = 0;
    uint8_t near_remove_all_districts_fn          = 0;
    uint8_t near_varval_dtor                      = 0;
    uint8_t near_clear_deferred_varval_mod_links  = 0;

    uint32_t body_contracts_checked       = 0;
    uint32_t body_contracts_slept         = 0;
    char     body_contract_slept_names[256]{};

    uint32_t auto_wildcard_rescued        = 0;
    bool     override_loaded              = false;
    uint32_t override_syms_applied        = 0;
    uint32_t override_offs_applied        = 0;
    uint32_t override_subsystems_disabled = 0;
};

extern ResolvedSigs g_sigs;

bool IsSubsystemForceDisabled(const char* name) noexcept;
size_t GetOverrideAppliedLogCount() noexcept;
const char* GetOverrideAppliedLogLine(size_t idx) noexcept;

void ApplyOverrideTable(const sig_engine::PeView& pe,
                        const sig_engine::OverrideTable& tbl,
                        ResolvedSigs& out_sigs);

// Resolves Stellaris RVAs, offsets, and safe prologue lengths via 0-RVA semantic analysis
// with optional PE-identity-validated disk cache and Normalized Body Contract auto-sleep.
bool ResolveStellarisSigs(uintptr_t host_base,
                          bool use_disk_cache,
                          const wchar_t* cache_dir_w,
                          ResolvedSigs& out_sigs,
                          uint8_t body_contract_mode = 1u);

// Offline variant operating on a disk-mapped PeView (for test_stellaris_offline.exe).
bool ResolveStellarisSigsFromBuffer(const uint8_t* image_buf,
                                    size_t image_size,
                                    bool is_mapped_image,
                                    ResolvedSigs& out_sigs,
                                    bool use_disk_cache = false,
                                    const wchar_t* cache_dir_w = nullptr,
                                    uint8_t body_contract_mode = 1u);

bool DumpStellarisBodyContractsHeader(const uint8_t* image_buf,
                                      size_t image_size,
                                      bool is_mapped_image,
                                      const ResolvedSigs& s,
                                      const char* out_header_path);

} // namespace stellaris_sigs

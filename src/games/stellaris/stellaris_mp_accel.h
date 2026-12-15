#pragma once
#include "mp_transfer.h"
#include <cstdint>

namespace stellaris_mp {

struct MpAccelConfig {
    bool     enabled            = true;
    uint32_t steam_chunk_kb     = 64u;
    uint32_t nakama_chunk_kb    = 64u;
    uint32_t steam_window       = 10u;   // <= 640 KB in-flight (leaves ~384 KB headroom; prevents Sleep(1ms) stall)
    uint32_t nakama_window      = 24u;   // <= 1.5 MB in-flight on WebSocket/TCP Nakama
    double   timeout_sec        = 3.0;   // Fast 3.0s Go-Back-N (vs 10-30s vanilla)
    uint32_t log_channel        = 0xFFFFFFFFu;
};

struct ResolvedMpSigs {
    uint32_t rva_lf_dtor          = 0u;
    uint32_t rva_lf_start         = 0u;
    uint32_t rva_lf_send_next     = 0u;
    uint32_t rva_lf_update        = 0u;
    uint32_t rva_lf_receive       = 0u;
    uint32_t rva_lf_vtable        = 0u;
    uint32_t rva_op_new           = 0u;
    uint32_t rva_send_chunk_ctor  = 0u;
    uint32_t rva_post_command     = 0u;
    uint32_t rva_steam_send       = 0u;
    uint32_t rva_nakama_send      = 0u;
    bool     offsets_verified     = false;
};

bool ProbeStellarisMpSigs(uintptr_t mapped_base,
                          bool is_live_relocated,
                          ResolvedMpSigs& out_sigs) noexcept;

bool InitMpAccel(uintptr_t host_base, const MpAccelConfig& cfg);
void ShutdownMpAccel(bool process_terminating) noexcept;
ckit::mp::MpTransferStats GetMpAccelStats();

} // namespace stellaris_mp

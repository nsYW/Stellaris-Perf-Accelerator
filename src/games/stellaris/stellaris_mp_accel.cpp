#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "stellaris_mp_accel.h"
#include "hook_util.h"
#include "async_log.h"
#include "sig_engine.h"
#include "x64_len_dec.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

namespace stellaris_mp {

namespace {

// Verified live offsets of Stellaris CLargeFile (sizeof = 0x108, vtable = 0x0276F5C0)
// Cross-checked fail-closed by VerifySendNextOffsets() during 0-RVA resolution.
constexpr size_t kOffChunksData    = 0x20u; // CArray<uint8_t>* _Chunks.data (element stride 0x18)
constexpr size_t kOffChunksSize    = 0x2Cu; // int32_t          _Chunks.size
constexpr size_t kOffNumChunks     = 0x60u; // int32_t          _nNumChunks
constexpr size_t kOffRecvChunks    = 0x64u; // int32_t          _nReceivedChunks
constexpr size_t kOffChunkSize     = 0x68u; // int32_t          _nChunkSize
constexpr size_t kOffSessionPtr    = 0x70u; // CSession*        _pSession
constexpr size_t kOffTargetPlayer  = 0x78u; // int32_t          _nTargetPlayerId
constexpr size_t kOffLastSentChunk = 0xB4u; // int32_t          _nLastSentChunk
constexpr size_t kOffSendingFlag   = 0xC8u; // uint8_t          _bSending
constexpr size_t kChunkElemStride  = 0x18u; // sizeof(CArray<uint8_t>)
constexpr size_t kSendChunkBytes   = 0x48u; // sizeof(CSendChunk)
constexpr size_t kDataArrSizeOff   = 0x14u; // CArray<uint8_t>::size

using FnLargeFileDtor     = void*(__fastcall*)(void* self, uint32_t flags);
using FnLargeFileStart    = void(__fastcall*)(void* self, void* data_arr, uint8_t flush_session);
using FnLargeFileSendNext = void(__fastcall*)(void* self, int32_t acked_chunk);
using FnLargeFileUpdate   = void(__fastcall*)(void* self);
using FnLargeFileReceive  = void(__fastcall*)(void* self, void* chunk_arr, int32_t chunk_idx);
using FnOpNew             = void*(__fastcall*)(size_t sz);
using FnSendChunkCtor     = void*(__fastcall*)(void* mem, const void* chunk_arr, int32_t chunk_idx, void* lf, int32_t target_id);
using FnPostCommand       = void(__fastcall*)(void* session, void* cmd);
using FnSteamSendPacket   = uint8_t(__fastcall*)(void* self, void* peer, const void* data, int32_t len, uint8_t channel);
using FnNakamaSend        = uint8_t(__fastcall*)(void* self, const void* data, int32_t len, uint8_t bReliable, uint8_t bImmediateFlush);

FnLargeFileDtor     g_orig_dtor       = nullptr;
FnLargeFileStart    g_orig_start      = nullptr;
FnLargeFileSendNext g_orig_send_next  = nullptr;
FnLargeFileUpdate   g_orig_update     = nullptr;
FnLargeFileReceive  g_orig_receive    = nullptr;
FnSteamSendPacket   g_orig_steam_send = nullptr;
FnNakamaSend        g_orig_nakama     = nullptr;

FnOpNew             g_fn_op_new       = nullptr;
FnSendChunkCtor     g_fn_chunk_ctor   = nullptr;
FnPostCommand       g_fn_post_cmd     = nullptr;

ckit::mp::TransferWindowManager g_mgr{};
ckit::mp::MpTransferPolicy      g_policy{};
std::atomic<uint8_t>            g_transport_kind{static_cast<uint8_t>(ckit::mp::TransportKind::Unknown)};
bool                            g_steam_present = false;
bool                            g_active        = false;
double                          g_qpc_to_sec    = 0.0;
uint32_t                        g_log_ch        = eng::log::kInvalidChannel;

thread_local bool t_send_backpressure = false;

inline double NowSec() noexcept {
    LARGE_INTEGER q{};
    QueryPerformanceCounter(&q);
    return static_cast<double>(q.QuadPart) * g_qpc_to_sec;
}

inline void LogLine(const char* msg) noexcept {
    if (g_log_ch != eng::log::kInvalidChannel) {
        eng::log::AppendLine(g_log_ch, msg);
    }
}

uint32_t FindUniqueStringRva(const sig_engine::PeView& pe, const char* needle) noexcept {
    if (!pe.rdata.ptr || pe.rdata.SpanSize() == 0u || !needle) return 0u;
    const size_t nlen = std::strlen(needle);
    if (nlen == 0u || nlen > pe.rdata.SpanSize()) return 0u;
    const uint8_t* p = pe.rdata.ptr;
    const size_t sz  = pe.rdata.SpanSize();
    uint32_t found   = 0u;
    for (size_t i = 0u; i + nlen <= sz; ++i) {
        if (p[i] == static_cast<uint8_t>(needle[0]) && std::memcmp(p + i, needle, nlen) == 0) {
            if (found != 0u) return 0u; // non-unique
            found = pe.rdata.va + static_cast<uint32_t>(i);
        }
    }
    return found;
}

uint32_t FindUniqueTextXrefFunc(const sig_engine::PeView& pe, uint32_t target_rva) noexcept {
    if (!target_rva || !pe.text.ptr || pe.text.SpanSize() < 7u) return 0u;
    const uint8_t* code = pe.text.ptr;
    const uint32_t sz   = pe.text.SpanSize();
    uint32_t hit_fn     = 0u;
    for (uint32_t i = 0u; i + 7u <= sz; ++i) {
        // LEA reg, [rip + disp32] -> (48|4C) 8D (ModRM with mod=00 rm=101) disp32
        if ((code[i] == 0x48u || code[i] == 0x4Cu) &&
            code[i + 1u] == 0x8Du &&
            (code[i + 2u] & 0xC7u) == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, code + i + 3u, 4u);
            const int64_t dst = static_cast<int64_t>(pe.text.va + i + 7u) + static_cast<int64_t>(disp);
            if (dst == static_cast<int64_t>(target_rva)) {
                uint32_t fn_beg = 0u, fn_end = 0u;
                if (pe.LookupFunction(pe.text.va + i, fn_beg, fn_end) && pe.IsTextRva(fn_beg)) {
                    if (hit_fn != 0u && hit_fn != fn_beg) return 0u; // ambiguous across functions
                    hit_fn = fn_beg;
                }
            }
        }
    }
    return hit_fn;
}

bool FunctionReferencesRdataRva(const sig_engine::PeView& pe, uint32_t fn_rva, uint32_t target_rva) noexcept {
    uint32_t fn_beg = 0u, fn_end = 0u;
    if (!pe.LookupFunction(fn_rva, fn_beg, fn_end) || fn_end <= fn_beg) return false;
    if (!pe.IsTextRva(fn_beg) || fn_end > pe.text.va + pe.text.SpanSize()) return false;
    const uint8_t* p = pe.text.ptr + (fn_beg - pe.text.va);
    const uint32_t len = fn_end - fn_beg;
    for (uint32_t off = 0u; off + 7u <= len;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, len - off);
        if (ins.len == 0u) break;
        if (ins.len >= 7u && (p[off] == 0x48u || p[off] == 0x4Cu) &&
            p[off + 1u] == 0x8Du && (p[off + 2u] & 0xC7u) == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + off + 3u, 4u);
            if (static_cast<int64_t>(fn_beg + off + 7u) + disp == static_cast<int64_t>(target_rva)) {
                return true;
            }
        }
        off += ins.len;
    }
    return false;
}

// Decode SendNextChunk at exact instruction boundaries to extract:
//   - op_new(0x48), CSendChunk::CSendChunk, CSession::PostCommand
//   - AND fail-closed verify CLargeFile field offsets (+0x20, +0x2C, +0x70, +0x78, +0xB4).
bool ExtractSendNextHelpersAndVerify(const sig_engine::PeView& pe,
                                     uint32_t send_next_rva,
                                     uint32_t blob_str_rva,
                                     ResolvedMpSigs& out) noexcept {
    uint32_t fn_beg = 0u, fn_end = 0u;
    if (!pe.LookupFunction(send_next_rva, fn_beg, fn_end) || fn_end <= fn_beg) return false;
    if (!pe.IsTextRva(fn_beg) || fn_end > pe.text.va + pe.text.SpanSize()) return false;

    const uint8_t* p = pe.text.ptr + (fn_beg - pe.text.va);
    const uint32_t len = fn_end - fn_beg;

    uint32_t last_mov_ecx_imm = 0u;
    uint32_t op_new_rva       = 0u;
    uint32_t ctor_rva         = 0u;
    uint32_t post_rva         = 0u;
    bool     saw_ctor_call    = false;
    bool     saw_off_20       = false;
    bool     saw_off_2c       = false;
    bool     saw_off_70       = false;
    bool     saw_off_78       = false;
    bool     saw_off_b4       = false;

    for (uint32_t off = 0u; off < len;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, len - off);
        if (ins.len == 0u) break;
        const uint8_t* b = p + off;

        // Track `mov ecx, 0x48` (B9 48 00 00 00) immediately preceding operator new.
        if (ins.len == 5u && b[0] == 0xB9u) {
            std::memcpy(&last_mov_ecx_imm, b + 1u, 4u);
        }

        // Check expected CLargeFile struct displacements in [rdi + disp] (RDI holds `this`).
        for (uint32_t k = 0u; k + 2u <= ins.len; ++k) {
            if (b[k] == 0x57u || b[k] == 0x7Fu || b[k] == 0x5Fu || b[k] == 0x47u || b[k] == 0x4Fu) {
                // ModRM disp8 on [rdi + disp8]
                const uint8_t d8 = b[k + 1u];
                if (d8 == kOffChunksData)   saw_off_20 = true;
                if (d8 == kOffChunksSize)   saw_off_2c = true;
                if (d8 == kOffSessionPtr)   saw_off_70 = true;
                if (d8 == kOffTargetPlayer) saw_off_78 = true;
            }
            if (k + 5u <= ins.len && (b[k] == 0x87u || b[k] == 0x8Fu || b[k] == 0x97u || b[k] == 0xB7u || b[k] == 0xBFu)) {
                int32_t d32 = 0;
                std::memcpy(&d32, b + k + 1u, 4u);
                if (d32 == static_cast<int32_t>(kOffLastSentChunk)) saw_off_b4 = true;
            }
        }

        // Direct relative CALL (E8 rel32) at exact instruction boundary.
        if (ins.len == 5u && b[0] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, b + 1u, 4u);
            const int64_t tgt64 = static_cast<int64_t>(fn_beg + off + 5u) + static_cast<int64_t>(rel);
            if (tgt64 > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt64))) {
                const uint32_t tgt = static_cast<uint32_t>(tgt64);
                if (last_mov_ecx_imm == static_cast<uint32_t>(kSendChunkBytes)) {
                    op_new_rva = tgt;
                    last_mov_ecx_imm = 0u;
                } else if (saw_ctor_call && post_rva == 0u) {
                    post_rva = tgt;
                    saw_ctor_call = false;
                } else if (blob_str_rva && FunctionReferencesRdataRva(pe, tgt, blob_str_rva)) {
                    ctor_rva = tgt;
                    saw_ctor_call = true;
                }
            }
        } else if (ins.len == 5u && b[0] == 0xE9u && saw_ctor_call && post_rva == 0u) {
            // Tail-call JMP to CSession::PostCommand on retry branch
            int32_t rel = 0;
            std::memcpy(&rel, b + 1u, 4u);
            const int64_t tgt64 = static_cast<int64_t>(fn_beg + off + 5u) + static_cast<int64_t>(rel);
            if (tgt64 > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt64))) {
                post_rva = static_cast<uint32_t>(tgt64);
                saw_ctor_call = false;
            }
        }
        off += ins.len;
    }

    if (!op_new_rva || !ctor_rva || !post_rva) return false;
    if (!(saw_off_20 && saw_off_2c && saw_off_70 && saw_off_78 && saw_off_b4)) return false;

    out.rva_op_new          = op_new_rva;
    out.rva_send_chunk_ctor = ctor_rva;
    out.rva_post_command    = post_rva;
    out.offsets_verified    = true;
    return true;
}

bool SafeReadDataArrSize(const void* data_arr, int32_t& out_size) noexcept {
    out_size = 0;
    if (!data_arr) return false;
    __try {
        const int32_t sz = *reinterpret_cast<const int32_t*>(
            reinterpret_cast<const uint8_t*>(data_arr) + kDataArrSizeOff);
        if (sz <= 0 || sz > (1024 * 1024 * 1024)) return false;
        out_size = sz;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// In-place O(1) chunk dispatch: indexes _Chunks[c] directly without calling _Chunks.Remove(0)
// or copying into _LastSentChunk -> completely eliminates Stellaris's O(N^2) 6.5 GB copy bug.
void PumpWindowInPlace(void* self, const ckit::mp::PumpPlan& plan) {
    if (!self || plan.start_chunk >= plan.end_chunk_excl) return;
    if (!g_fn_op_new || !g_fn_chunk_ctor || !g_fn_post_cmd) return;

    auto* bytes = reinterpret_cast<uint8_t*>(self);
    for (int32_t c = plan.start_chunk; c < plan.end_chunk_excl; ++c) {
        if (bytes[kOffSendingFlag] == 0u) break;
        const int32_t total_chunks = *reinterpret_cast<const int32_t*>(bytes + kOffNumChunks);
        const int32_t recv_chunks  = *reinterpret_cast<const int32_t*>(bytes + kOffRecvChunks);
        const int32_t chunks_cnt   = *reinterpret_cast<const int32_t*>(bytes + kOffChunksSize);
        const auto*   chunks_data  = *reinterpret_cast<const uint8_t* const*>(bytes + kOffChunksData);
        void*         session      = *reinterpret_cast<void* const*>(bytes + kOffSessionPtr);
        const int32_t target_id    = *reinterpret_cast<const int32_t*>(bytes + kOffTargetPlayer);

        if (recv_chunks >= total_chunks || c < 0 || c >= total_chunks ||
            c >= chunks_cnt || !chunks_data || !session) {
            break;
        }

        void* cmd_mem = g_fn_op_new(kSendChunkBytes);
        if (!cmd_mem) {
            (void)g_mgr.OnChunkSendResult(reinterpret_cast<uintptr_t>(self), c, false, NowSec());
            break;
        }

        const void* chunk_arr = chunks_data + static_cast<size_t>(c) * kChunkElemStride;
        void* cmd = g_fn_chunk_ctor(cmd_mem, chunk_arr, c, self, target_id);
        if (!cmd) cmd = cmd_mem;

        *reinterpret_cast<int32_t*>(bytes + kOffLastSentChunk) = c;
        t_send_backpressure = false;
        g_fn_post_cmd(session, cmd);

        const bool send_ok = !t_send_backpressure;
        if (!g_mgr.OnChunkSendResult(reinterpret_cast<uintptr_t>(self), c, send_ok, NowSec())) {
            break;
        }
    }
}

void* __fastcall DetourLargeFileDtor(void* self, uint32_t flags) {
    g_mgr.OnTransferDestroyed(reinterpret_cast<uintptr_t>(self));
    return g_orig_dtor(self, flags);
}

void __fastcall DetourLargeFileStart(void* self, void* data_arr, uint8_t flush_session) {
    int32_t total_bytes = 0;
    if (self && SafeReadDataArrSize(data_arr, total_bytes) && total_bytes > 0) {
        auto tk = static_cast<ckit::mp::TransportKind>(g_transport_kind.load(std::memory_order_relaxed));
        if (tk == ckit::mp::TransportKind::Unknown) {
            tk = g_steam_present ? ckit::mp::TransportKind::SteamP2P : ckit::mp::TransportKind::Nakama;
        }
        auto* bytes = reinterpret_cast<uint8_t*>(self);
        const int32_t chunk_sz = ckit::mp::ComputeAdaptiveChunkSize(static_cast<size_t>(total_bytes), tk, g_policy);
        // Set _nChunkSize BEFORE vanilla StartSend so CStartFileTransfer transparently syncs it to vanilla clients.
        *reinterpret_cast<int32_t*>(bytes + kOffChunkSize) = chunk_sz;

        g_orig_start(self, data_arr, flush_session);

        const int32_t total_chunks = *reinterpret_cast<const int32_t*>(bytes + kOffNumChunks);
        const int32_t chunks_cnt   = *reinterpret_cast<const int32_t*>(bytes + kOffChunksSize);
        if (total_chunks > 0 && chunks_cnt >= total_chunks) {
            g_mgr.OnStartTransfer(reinterpret_cast<uintptr_t>(self),
                                  static_cast<size_t>(total_bytes),
                                  total_chunks,
                                  chunk_sz,
                                  tk,
                                  NowSec());
        }
        return;
    }
    g_orig_start(self, data_arr, flush_session);
}

void __fastcall DetourLargeFileSendNext(void* self, int32_t acked_chunk) {
    const ckit::mp::PumpPlan plan = g_mgr.OnAckReceived(reinterpret_cast<uintptr_t>(self), acked_chunk, NowSec());
    if (!plan.handled) {
        g_orig_send_next(self, acked_chunk);
        return;
    }
    PumpWindowInPlace(self, plan);
}

void __fastcall DetourLargeFileUpdate(void* self) {
    if (self) {
        const auto* bytes = reinterpret_cast<const uint8_t*>(self);
        if (bytes[kOffSendingFlag] != 0u) {
            const ckit::mp::PumpPlan plan = g_mgr.OnUpdateTick(reinterpret_cast<uintptr_t>(self), NowSec());
            if (plan.handled) {
                if (plan.start_chunk < plan.end_chunk_excl) {
                    PumpWindowInPlace(self, plan);
                }
                return;
            }
        }
    }
    g_orig_update(self);
}

void __fastcall DetourLargeFileReceive(void* self, void* chunk_arr, int32_t chunk_idx) {
    g_mgr.NotifyChunkReceived(NowSec());
    g_orig_receive(self, chunk_arr, chunk_idx);
}

uint8_t __fastcall DetourSteamSendPacket(void* self, void* peer, const void* data, int32_t len, uint8_t channel) {
    g_transport_kind.store(static_cast<uint8_t>(ckit::mp::TransportKind::SteamP2P), std::memory_order_relaxed);
    const uint8_t ok = g_orig_steam_send(self, peer, data, len, channel);
    if (!ok) t_send_backpressure = true;
    return ok;
}

uint8_t __fastcall DetourNakamaSend(void* self, const void* data, int32_t len, uint8_t bReliable, uint8_t bImmediateFlush) {
    g_transport_kind.store(static_cast<uint8_t>(ckit::mp::TransportKind::Nakama), std::memory_order_relaxed);
    if (bImmediateFlush == 0u && g_mgr.IsFlushBoostActive(NowSec())) {
        bImmediateFlush = 1u;
        g_mgr.RecordFlushBoost();
    }
    const uint8_t ok = g_orig_nakama(self, data, len, bReliable, bImmediateFlush);
    if (!ok) t_send_backpressure = true;
    return ok;
}

} // namespace

bool ProbeStellarisMpSigs(uintptr_t mapped_base,
                          bool is_live_relocated,
                          ResolvedMpSigs& out_sigs) noexcept {
    out_sigs = ResolvedMpSigs{};
    if (!mapped_base) return false;

    sig_engine::PeView pe{};
    if (!pe.InitFromMappedImage(mapped_base, is_live_relocated)) return false;

    const uint32_t str_wrong_chunk = FindUniqueStringRva(pe, "About to send wrong chunk! ");
    const uint32_t str_ack_timeout = FindUniqueStringRva(pe, "Failed to receive ack for sent chunk, resending! ");
    const uint32_t str_rx_wrong    = FindUniqueStringRva(pe, "Received the wrong chunk! ");
    const uint32_t str_blob_size   = FindUniqueStringRva(pe, "Sending blob size ");
    const uint32_t str_steam_send  = FindUniqueStringRva(pe, "[PDX STEAM] - Tried to send packet without Steam being available");
    const uint32_t str_nakama_send = FindUniqueStringRva(pe, "[PDX NAKAMA] Trying to send data that's larger than output buffer.  Will drop.");

    out_sigs.rva_lf_send_next = FindUniqueTextXrefFunc(pe, str_wrong_chunk);
    out_sigs.rva_lf_update    = FindUniqueTextXrefFunc(pe, str_ack_timeout);
    out_sigs.rva_lf_receive   = FindUniqueTextXrefFunc(pe, str_rx_wrong);
    out_sigs.rva_steam_send   = FindUniqueTextXrefFunc(pe, str_steam_send);
    out_sigs.rva_nakama_send  = FindUniqueTextXrefFunc(pe, str_nakama_send);

    if (!out_sigs.rva_lf_send_next || !out_sigs.rva_lf_update) return false;

    // Reverse-locate CLargeFile VTable in .rdata: v[11] (+0x58) == SendNextChunk && v[15] (+0x78) == Update.
    const uint64_t img_base  = is_live_relocated ? static_cast<uint64_t>(mapped_base) : pe.image_base;
    const uint64_t want_send = img_base + out_sigs.rva_lf_send_next;
    const uint64_t want_upd  = img_base + out_sigs.rva_lf_update;
    const uint8_t* rd        = pe.rdata.ptr;
    const uint32_t rd_sz     = pe.rdata.SpanSize();

    for (uint32_t off = 0x58u; off + 0x28u <= rd_sz; off += 8u) {
        uint64_t q_send = 0u, q_upd = 0u;
        std::memcpy(&q_send, rd + off, 8u);
        if (q_send != want_send) continue;
        std::memcpy(&q_upd, rd + off + 0x20u, 8u);
        if (q_upd != want_upd) continue;

        const uint32_t vt_off = off - 0x58u;
        uint64_t q_dtor = 0u, q_start = 0u;
        std::memcpy(&q_dtor,  rd + vt_off + 0x00u, 8u);
        std::memcpy(&q_start, rd + vt_off + 0x50u, 8u);
        if (q_dtor > img_base && q_start > img_base) {
            const uint32_t dtor_rva  = static_cast<uint32_t>(q_dtor - img_base);
            const uint32_t start_rva = static_cast<uint32_t>(q_start - img_base);
            if (pe.IsTextRva(dtor_rva) && pe.IsTextRva(start_rva)) {
                out_sigs.rva_lf_vtable = pe.rdata.va + vt_off;
                out_sigs.rva_lf_dtor   = dtor_rva;
                out_sigs.rva_lf_start  = start_rva;
                break;
            }
        }
    }

    if (!out_sigs.rva_lf_dtor || !out_sigs.rva_lf_start) return false;
    return ExtractSendNextHelpersAndVerify(pe, out_sigs.rva_lf_send_next, str_blob_size, out_sigs);
}

bool InitMpAccel(uintptr_t host_base, const MpAccelConfig& cfg) {
    if (g_active || !cfg.enabled || host_base == 0u) return g_active;
    g_log_ch = cfg.log_channel;

    ResolvedMpSigs sigs{};
    if (!ProbeStellarisMpSigs(host_base, true, sigs) || !sigs.offsets_verified) {
        LogLine("[MP-XFER] 0-RVA CLargeFile probe did not match — auto-sleeping safely");
        return false;
    }

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_qpc_to_sec = (freq.QuadPart > 0) ? (1.0 / static_cast<double>(freq.QuadPart)) : 0.0;

    ckit::mp::MpTransferPolicy pol{};
    pol.wire_is_base64                 = false; // Stellaris sends raw binary chunk arrays
    pol.min_chunk_bytes                = 32u * 1024u;
    pol.max_chunk_bytes                = 256u * 1024u;
    pol.steam_chunk_bytes              = std::clamp(cfg.steam_chunk_kb, 32u, 256u) * 1024u;
    pol.nakama_chunk_bytes             = std::clamp(cfg.nakama_chunk_kb, 32u, 256u) * 1024u;
    pol.steam_max_window               = std::clamp(cfg.steam_window, 1u, 16u);
    pol.nakama_max_window              = std::clamp(cfg.nakama_window, 1u, 32u);
    pol.steam_max_in_flight_wire_bytes = 640u * 1024u;  // Guard against Steam P2P 1 MB buffer Sleep(1ms) stall
    pol.max_in_flight_wire_bytes       = 1536u * 1024u; // Nakama 1.5 MB pipeline budget
    pol.retransmit_timeout_sec         = std::clamp(cfg.timeout_sec, 2.0, 30.0);
    pol.rx_flush_grace_sec             = 3.0;
    pol.compress_hotjoin               = false;

    g_policy = pol;
    g_mgr.Configure(g_policy);
    g_mgr.Reset();
    g_transport_kind.store(static_cast<uint8_t>(ckit::mp::TransportKind::Unknown), std::memory_order_relaxed);
    g_steam_present = false;

    g_fn_op_new     = reinterpret_cast<FnOpNew>(host_base + sigs.rva_op_new);
    g_fn_chunk_ctor = reinterpret_cast<FnSendChunkCtor>(host_base + sigs.rva_send_chunk_ctor);
    g_fn_post_cmd   = reinterpret_cast<FnPostCommand>(host_base + sigs.rva_post_command);

    auto install_fn = [host_base](const char* name, uint32_t rva, void* detour, void** orig) -> bool {
        if (!rva) return false;
        const uintptr_t addr = host_base + rva;
        const size_t near_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 5);
        const size_t abs_len  = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        if (near_len < 5u && abs_len < 14u) return false;
        return eng::patch::InstallInlineAuto(name, addr, near_len ? near_len : 5u, abs_len ? abs_len : 14u, detour, orig);
    };

    bool ok_lf = false;
    {
        eng::patch::PatchTransaction txn(false);
        ok_lf = install_fn("STELLARIS_CLargeFile_Dtor",     sigs.rva_lf_dtor,      reinterpret_cast<void*>(&DetourLargeFileDtor),     reinterpret_cast<void**>(&g_orig_dtor)) &&
                install_fn("STELLARIS_CLargeFile_Start",    sigs.rva_lf_start,     reinterpret_cast<void*>(&DetourLargeFileStart),    reinterpret_cast<void**>(&g_orig_start)) &&
                install_fn("STELLARIS_CLargeFile_SendNext", sigs.rva_lf_send_next, reinterpret_cast<void*>(&DetourLargeFileSendNext), reinterpret_cast<void**>(&g_orig_send_next)) &&
                install_fn("STELLARIS_CLargeFile_Update",   sigs.rva_lf_update,    reinterpret_cast<void*>(&DetourLargeFileUpdate),   reinterpret_cast<void**>(&g_orig_update));
        if (ok_lf) txn.Commit();
    }

    const bool ok_rx     = sigs.rva_lf_receive  ? install_fn("STELLARIS_CLargeFile_Recv", sigs.rva_lf_receive,  reinterpret_cast<void*>(&DetourLargeFileReceive), reinterpret_cast<void**>(&g_orig_receive)) : false;
    const bool ok_steam  = sigs.rva_steam_send  ? install_fn("STELLARIS_SteamNet_Send",   sigs.rva_steam_send,  reinterpret_cast<void*>(&DetourSteamSendPacket),  reinterpret_cast<void**>(&g_orig_steam_send)) : false;
    const bool ok_nakama = sigs.rva_nakama_send ? install_fn("STELLARIS_NakamaNet_Send",  sigs.rva_nakama_send, reinterpret_cast<void*>(&DetourNakamaSend),       reinterpret_cast<void**>(&g_orig_nakama)) : false;
    g_steam_present = ok_steam;

    g_active = ok_lf || ok_nakama || ok_steam;

    char buf[320]{};
    _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                "[MP-XFER] Active=%d | CLargeFile(O(1)+Window)=%d (Steam=%uKB/W=%u/640KB, Nakama=%uKB/W=%u/1536KB, GBN=%.1fs) | Recv=%d Steam=%d NakamaFlush=%d",
                g_active ? 1 : 0, ok_lf ? 1 : 0,
                g_policy.steam_chunk_bytes / 1024u, g_policy.steam_max_window,
                g_policy.nakama_chunk_bytes / 1024u, g_policy.nakama_max_window,
                g_policy.retransmit_timeout_sec,
                ok_rx ? 1 : 0, ok_steam ? 1 : 0, ok_nakama ? 1 : 0);
    LogLine(buf);
    return g_active;
}

void ShutdownMpAccel(bool process_terminating) noexcept {
    if (!g_active) return;
    if (!process_terminating) {
        const auto st = g_mgr.GetStats();
        if (st.transfers_started > 0u || st.flush_boosts_applied > 0u) {
            char buf[320]{};
            _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                        "[MP-XFER] Summary: transfers=%llu/%llu pipelined=%llu retx=%llu backpressure=%llu nakama_flush_boosts=%llu",
                        static_cast<unsigned long long>(st.transfers_completed),
                        static_cast<unsigned long long>(st.transfers_started),
                        static_cast<unsigned long long>(st.chunks_pipelined),
                        static_cast<unsigned long long>(st.timeout_retransmits),
                        static_cast<unsigned long long>(st.backpressure_pauses),
                        static_cast<unsigned long long>(st.flush_boosts_applied));
            LogLine(buf);
        }
        g_mgr.Reset();
    }
    g_active = false;
}

ckit::mp::MpTransferStats GetMpAccelStats() {
    return g_mgr.GetStats();
}

} // namespace stellaris_mp

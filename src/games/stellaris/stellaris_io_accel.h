#pragma once
#include <cstddef>
#include <cstdint>
#include "text_codec.h"

namespace stellaris_io {

struct IoAccelConfig {
    bool lexer_fast_ram     = true;
    bool toktable_hash      = true;
    bool writer_fast_fmt    = true;
    bool reader_fast_parse  = true;
    bool writer_ext_fuse    = true;
    bool reader_ext_parse   = true;
    bool binary_array_io    = true;
    int32_t save_indent_cap = 8;
};

struct IoAccelStats {
    bool     p1_lexer_hooked       = false;
    bool     p2_toktable_hooked    = false;
    uint32_t p3_writer_hooks       = 0;
    uint32_t p4_reader_hooks       = 0;
    uint32_t i_writer_ext_hooks    = 0;
    uint32_t i_reader_ext_hooks    = 0;
    uint32_t i_binary_array_hooks  = 0;
};

bool InitIoAccel(uintptr_t host_base, const IoAccelConfig& cfg);
void NotifySessionReset() noexcept;
IoAccelStats GetIoAccelStats() noexcept;

using eng::text::FormatInt32Fast;
using eng::text::FormatUInt32Fast;
using eng::text::FormatInt64Fast;
using eng::text::FormatUInt64Fast;
using eng::text::FormatFixed1e5Fast;
using eng::text::FormatFixedQ15Fast;
int    ParseFixed1e5Fast(const char* s, int64_t* out_val) noexcept;
int    ParseInt32Fast(const char* s, int32_t* out_val) noexcept;
int    ParseUInt32Fast(const char* s, uint32_t* out_val) noexcept;
int    ParseInt64Fast(const char* s, int64_t* out_val) noexcept;
int    ParseFloatFast(const char* s, float* out_val) noexcept;
size_t FormatFloat6Fast(float v, char* dst) noexcept;
bool   FromStringFixed1e5Fast(const char* s, int64_t* out_val) noexcept;

}

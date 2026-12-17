#pragma once
#include <cstddef>
#include <cstdint>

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

size_t FormatInt32Fast(int32_t v, char* dst) noexcept;
size_t FormatUInt32Fast(uint32_t v, char* dst) noexcept;
size_t FormatInt64Fast(int64_t v, char* dst) noexcept;
size_t FormatUInt64Fast(uint64_t v, char* dst) noexcept;
size_t FormatFixed1e5Fast(int64_t raw, char* dst) noexcept;
size_t FormatFixedQ15Fast(int64_t raw, char* dst) noexcept;
int    ParseFixed1e5Fast(const char* s, int64_t* out_val) noexcept;
int    ParseInt32Fast(const char* s, int32_t* out_val) noexcept;
int    ParseUInt32Fast(const char* s, uint32_t* out_val) noexcept;
int    ParseInt64Fast(const char* s, int64_t* out_val) noexcept;
int    ParseFloatFast(const char* s, float* out_val) noexcept;
size_t FormatFloat6Fast(float v, char* dst) noexcept;
bool   FromStringFixed1e5Fast(const char* s, int64_t* out_val) noexcept;

}

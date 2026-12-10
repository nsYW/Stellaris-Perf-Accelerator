#pragma once
#include <cstddef>
#include <cstdint>

namespace stellaris_io {

struct IoAccelConfig {
    bool lexer_fast_ram     = true; // CLexer::NextToken direct RAM-pointer scan for CMemoryFile
    bool toktable_hash      = true; // CTokenTable::Lookup O(1) flat ASCII-lowercase hash table
    bool writer_fast_fmt    = true; // CWriter 11-entry zero-sprintf / direct-binary serialization suite
    bool reader_fast_parse  = true; // CToken::GetFixedPoint / GetBool + CReader::GetTokenCopy fast path
    bool writer_ext_fuse    = true; // WriteKeyAndEquals, WriteStringToken, Open/CloseBlock, WriteFixedPoint, WriteFloat
    bool reader_ext_parse   = true; // GetInt/Float/UInt, ReadNextStatement, CPersistent::Read err-skip, GetString
    bool binary_array_io    = true; // ReadFloat/Int/UIntArray, Fixed::FromString, GetFixedPoint, CBinaryLexer, WriteToken
    int32_t save_indent_cap = 8;    // Max emitted text-save '\t' indent depth (-1 = unlimited vanilla, 0 = strip tabs, 1..64 = cap)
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
// Returns 1 = parsed ok, 0 = definitely invalid, -1 = edge case -> delegate to original sscanf
int    ParseFixed1e5Fast(const char* s, int64_t* out_val) noexcept;
int    ParseInt32Fast(const char* s, int32_t* out_val) noexcept;
int    ParseUInt32Fast(const char* s, uint32_t* out_val) noexcept;
int    ParseInt64Fast(const char* s, int64_t* out_val) noexcept;
int    ParseFloatFast(const char* s, float* out_val) noexcept;
// Returns formatted length (> 0) on fast path, or 0 if caller should delegate to sprintf("%f")
size_t FormatFloat6Fast(float v, char* dst) noexcept;
// Returns true on bit-exact fast path matching CFixedPoint::FromString, false to delegate
bool   FromStringFixed1e5Fast(const char* s, int64_t* out_val) noexcept;

} // namespace stellaris_io

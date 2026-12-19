// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace unrarun::detail::rar4 {

// RAR 1.5-4.x archive signature ("Rar!\x1A\x07\x00").
inline constexpr std::array<std::uint8_t, 7> kRar4Signature = {
    'R', 'a', 'r', '!', 0x1Au, 0x07u, 0x00u,
};

// Block header types.
inline constexpr std::uint8_t kBlockMark = 0x72u;
inline constexpr std::uint8_t kBlockMain = 0x73u;
inline constexpr std::uint8_t kBlockFile = 0x74u;
inline constexpr std::uint8_t kBlockOldComment = 0x75u;
inline constexpr std::uint8_t kBlockOldAuth = 0x76u;
inline constexpr std::uint8_t kBlockOldSub = 0x77u;
inline constexpr std::uint8_t kBlockOldRecovery = 0x78u;
inline constexpr std::uint8_t kBlockOldSign = 0x79u;
inline constexpr std::uint8_t kBlockSub = 0x7Au;
inline constexpr std::uint8_t kBlockEnd = 0x7Bu;

// Common block header flags.
inline constexpr std::uint16_t kBlockFlagSkipIfUnknown = 0x4000u;
inline constexpr std::uint16_t kBlockFlagLongBlock = 0x8000u;

// Main archive header (0x73) flags.
inline constexpr std::uint16_t kMainFlagVolume = 0x0001u;
inline constexpr std::uint16_t kMainFlagComment = 0x0002u;
inline constexpr std::uint16_t kMainFlagLock = 0x0004u;
inline constexpr std::uint16_t kMainFlagSolid = 0x0008u;
inline constexpr std::uint16_t kMainFlagNewNumbering = 0x0010u;
inline constexpr std::uint16_t kMainFlagAuth = 0x0020u;
inline constexpr std::uint16_t kMainFlagRecovery = 0x0040u;
inline constexpr std::uint16_t kMainFlagPassword = 0x0080u;
inline constexpr std::uint16_t kMainFlagFirstVolume = 0x0100u;
inline constexpr std::uint16_t kMainFlagEncryptVer = 0x0200u;

// File / sub-block header (0x74 / 0x7A) flags.
inline constexpr std::uint16_t kFileFlagSplitBefore = 0x0001u;
inline constexpr std::uint16_t kFileFlagSplitAfter = 0x0002u;
inline constexpr std::uint16_t kFileFlagPassword = 0x0004u;
inline constexpr std::uint16_t kFileFlagComment = 0x0008u;
inline constexpr std::uint16_t kFileFlagSolid = 0x0010u;
inline constexpr std::uint16_t kFileFlagWindowMask = 0x00E0u;
inline constexpr std::uint16_t kFileFlagLarge = 0x0100u;
inline constexpr std::uint16_t kFileFlagUnicode = 0x0200u;
inline constexpr std::uint16_t kFileFlagSalt = 0x0400u;
inline constexpr std::uint16_t kFileFlagVersion = 0x0800u;
inline constexpr std::uint16_t kFileFlagExtTime = 0x1000u;
inline constexpr std::uint16_t kFileFlagExtFlags = 0x2000u;

// End-of-archive header (0x7B) flags.
inline constexpr std::uint16_t kEndFlagNextVolume = 0x0001u;
inline constexpr std::uint16_t kEndFlagDataCrc = 0x0002u;
inline constexpr std::uint16_t kEndFlagRevSpace = 0x0004u;
inline constexpr std::uint16_t kEndFlagVolNumber = 0x0008u;

// Host OS identifiers stored in file headers.
inline constexpr std::uint8_t kHostOsMsdos = 0u;
inline constexpr std::uint8_t kHostOsOs2 = 1u;
inline constexpr std::uint8_t kHostOsWindows = 2u;
inline constexpr std::uint8_t kHostOsUnix = 3u;
inline constexpr std::uint8_t kHostOsMac = 4u;
inline constexpr std::uint8_t kHostOsBeos = 5u;

// Fixed header sizes.
inline constexpr std::size_t kMinBlockHeaderSize = 7u;
inline constexpr std::size_t kMinFileHeaderSize = 32u;
inline constexpr std::size_t kSaltSize = 8u;

[[nodiscard]] constexpr bool is_known_block_type(std::uint8_t type) noexcept {
    return type >= kBlockMark && type <= kBlockEnd;
}

/// Parsed common prefix of a RAR 1.5-4.x block header.
struct RawBlockHeader {
    std::uint16_t crc = 0;
    std::uint8_t type = 0;
    std::uint16_t flags = 0;
    std::uint16_t head_size = 0;
    /// Present when `(flags & kBlockFlagLongBlock) != 0` or `type` is `kBlockFile` / `kBlockSub`.
    std::uint32_t add_size = 0;
    bool has_add_size = false;
};

/// Parsed RAR 1.5-4.x main archive header (0x73).
struct MainHeader {
    bool is_volume = false;
    bool is_solid = false;
    bool has_new_numbering = false;
    bool is_first_volume = false;
    bool has_encrypted_headers = false;
    std::uint16_t flags = 0;
};

/// Parsed RAR 1.5-4.x file or sub-block header (0x74 / 0x7A).
struct FileHeader {
    std::uint64_t packed_size = 0;
    std::uint64_t unpacked_size = 0;
    std::uint8_t host_os = 0;
    std::uint32_t file_crc = 0;
    std::uint32_t dos_time = 0;
    std::uint8_t unpack_version = 0;
    /// Compression method in [0, 5] (converted from on-disk 0x30..0x35).
    std::uint8_t method = 0;
    std::uint32_t attributes = 0;
    std::uint64_t dictionary_size = 0;

    bool split_before = false;
    bool split_after = false;
    bool is_encrypted = false;
    bool is_solid = false;
    bool is_directory = false;
    bool is_symlink = false;

    /// Valid UTF-8 filename with path separators normalized to '/'.
    std::string name;
    /// Raw filename bytes as stored in the archive header.
    std::vector<std::byte> raw_name;

    std::optional<std::array<std::uint8_t, kSaltSize>> salt;
    std::optional<std::int64_t> mtime_unix_seconds;
    /// Sub-second nanoseconds in [0, 999'999'999] accompanying `mtime_unix_seconds`.
    std::uint32_t mtime_nanoseconds = 0;
};

/// Parses the 7-byte (or 11-byte when `add_size` is present) block header prefix.
[[nodiscard]] Result<RawBlockHeader> parse_raw_block_header(
    std::span<const std::uint8_t> bytes);

/// Verifies the 16-bit header CRC (low 16 bits of IEEE CRC-32) over a plaintext block header.
/// Handles legacy embedded `COMM_HEAD` sub-blocks in `kBlockFile` when `kFileFlagComment` is set,
/// and legacy `kBlockOldComment` headers whose CRC covers only bytes [2, 13).
[[nodiscard]] bool verify_block_crc16(std::span<const std::uint8_t> block_bytes) noexcept;

/// Parses a plaintext main archive header (0x73). Callers verify CRC via `verify_block_crc16`.
[[nodiscard]] Result<MainHeader> parse_main_header(
    std::span<const std::uint8_t> block_bytes);

/// Parses a plaintext file (0x74) or sub-block (0x7A) header.
/// Callers verify CRC via `verify_block_crc16`.
[[nodiscard]] Result<FileHeader> parse_file_header(
    std::span<const std::uint8_t> block_bytes);

/// Decodes a RAR4 filename field carrying `kFileFlagUnicode` (or an OEM-only fallback when
/// no NUL separator is present) into strictly valid UTF-8.
/// Handles surrogate pairs and safely sanitizes/falls back on malformed encodings.
[[nodiscard]] Result<std::string> decode_rar4_unicode_name(
    std::span<const std::uint8_t> raw_name_field);

/// Converts a packed MS-DOS date/time value to `{unix_seconds, 0}` without `mktime` or
/// timezone dependencies. Returns `std::nullopt` for zero or out-of-range calendar fields.
[[nodiscard]] std::optional<std::pair<std::int64_t, std::uint32_t>> dos_time_to_unix(
    std::uint32_t dos_time) noexcept;

/// Applies the RAR4 `kFileFlagExtTime` (0x1000) extended modification time record (odd-second
/// flag and up to 3 bytes of 100-ns ticks) on top of `base_dos_time`.
void parse_rar4_ext_time(
    std::span<const std::uint8_t> ext_bytes,
    std::uint32_t base_dos_time,
    std::optional<std::int64_t>& mtime_unix_seconds,
    std::uint32_t& mtime_nanoseconds) noexcept;

} // namespace unrarun::detail::rar4

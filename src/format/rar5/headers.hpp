// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto/crypto_backend.hpp"
#include "crypto/rar5_crypto.hpp"

#include <unrarun/entry.hpp>
#include <unrarun/error.hpp>
#include <unrarun/options.hpp>
#include <unrarun/stream.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace unrarun::detail {

inline constexpr std::uint64_t kRar5HeaderMain = 1;
inline constexpr std::uint64_t kRar5HeaderFile = 2;
inline constexpr std::uint64_t kRar5HeaderService = 3;
inline constexpr std::uint64_t kRar5HeaderEncrypt = 4;
inline constexpr std::uint64_t kRar5HeaderEnd = 5;

inline constexpr std::uint64_t kRar5FlagExtraArea = 0x0001;
inline constexpr std::uint64_t kRar5FlagDataArea = 0x0002;
inline constexpr std::uint64_t kRar5FlagSkipUnknown = 0x0004;
inline constexpr std::uint64_t kRar5FlagSplitBefore = 0x0008;
inline constexpr std::uint64_t kRar5FlagSplitAfter = 0x0010;

struct Rar5RawBlock {
    std::uint64_t type = 0;
    std::uint64_t flags = 0;
    std::uint64_t data_size = 0;
    std::uint64_t data_offset = 0;
    std::size_t extra_offset = 0; // Offset into `body` where extra area begins
    std::size_t body_pos = 0;     // Offset into `body` right after common header fields
    std::vector<std::byte> body;
};

struct Rar5MainHeader {
    bool is_volume = false;
    bool has_volume_number = false;
    bool is_solid = false;
    bool has_recovery = false;
    bool is_locked = false;
    std::uint64_t volume_number = 0;
};

struct Rar5ParsedFileHeader {
    EntryInfo info;
    std::optional<Rar5EncryptParams> encrypt;
    /// Effective LZ algorithm version (0 = 64 dist symbols, 1 = 80 dist symbols).
    std::uint8_t effective_algo = 0;
    /// True when extra record 0x05 is a RAR5 file-copy reference (redir_type == 5, WinRAR `-oi`).
    bool is_file_copy = false;
};

/// Reads the next RAR5 block header from `stream` (plain if `header_key == nullptr`,
/// AES-256-CBC decrypted if `header_key != nullptr`).
/// Returns `std::nullopt` on clean EOF. Leaves `stream` positioned at `data_offset`.
[[nodiscard]] Result<std::optional<Rar5RawBlock>> read_rar5_block(
    SeekableStream& stream,
    const Rar5DerivedKeys* header_key,
    const CryptoBackend& crypto,
    std::size_t max_header_bytes);

[[nodiscard]] Result<Rar5MainHeader> parse_rar5_main_header(const Rar5RawBlock& block);
[[nodiscard]] Result<Rar5EncryptParams> parse_rar5_archive_encrypt_header(const Rar5RawBlock& block);
[[nodiscard]] Result<Rar5ParsedFileHeader> parse_rar5_file_header(const Rar5RawBlock& block);
[[nodiscard]] Result<bool> parse_rar5_end_has_next_volume(const Rar5RawBlock& block);

} // namespace unrarun::detail

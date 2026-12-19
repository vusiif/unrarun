// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace unrarun {

struct DecodeLimits {
    /// Maximum allowed dictionary size in bytes (default 256 MiB; RAR7 allows larger).
    std::uint64_t max_dictionary_bytes = std::uint64_t{256} << 20;
    /// Maximum allowed uncompressed size per entry (0 = unlimited).
    std::uint64_t max_entry_unpacked_bytes = 0;
    /// Maximum allowed RAR5 header size (format maximum is 2 MiB).
    std::size_t max_header_bytes = std::size_t{2} << 20;
    /// Maximum prefix bytes to scan for an SFX RAR signature.
    std::size_t max_sfx_scan_bytes = std::size_t{1} << 20;
    /// Maximum RAR5 PBKDF2 log2 iteration count (format cap 24 => 16M rounds).
    std::uint8_t max_kdf_log = 24;
    /// Maximum RAR5 filter block size (format cap 4 MiB).
    std::uint32_t max_filter_block_bytes = std::uint32_t{4} << 20;
    /// Maximum queued filters per entry.
    std::size_t max_queued_filters = 8192;
};

struct OpenOptions {
    std::optional<std::string> password;
    DecodeLimits limits{};
    bool allow_sfx = true;
    bool open_volumes = true;
};

struct ExtractOptions {
    bool verify_checksum = true;
    bool overwrite_existing = false;
    bool preserve_mtime = true;
    const std::atomic<bool>* cancel_flag = nullptr;
};

} // namespace unrarun

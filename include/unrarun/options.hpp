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
    /// Maximum allowed uncompressed size per entry (0 = unlimited; set a finite cap for untrusted archives).
    std::uint64_t max_entry_unpacked_bytes = 0;
    /// Maximum allowed total uncompressed bytes across an archive extraction (0 = unlimited; set a finite cap for untrusted archives).
    std::uint64_t max_total_unpacked_bytes = 0;
    /// Maximum allowed entries parsed from archive headers.
    std::size_t max_entries = 1000000;
    /// Maximum allowed volumes in a multi-volume set.
    std::size_t max_volumes = 10000;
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
    /// Maximum memory allowed for RAR3/4 PPMd var.H sub-allocator arena in bytes (default 128 MiB).
    /// Note: RAR4 encrypted archives without `-hp` have no header MAC, so both legitimate
    /// 129-256 MiB PPMd streams under the default cap and wrong passwords that decode to
    /// random 129-256 MiB PPMd header bytes report `ErrorCode::LimitExceeded`.
    std::size_t max_ppmd_memory_bytes = std::size_t{128} << 20;
    /// Maximum archive entry path byte length for safe extraction.
    std::size_t max_path_bytes = 4096;
    /// Maximum archive entry directory nesting depth for safe extraction.
    std::size_t max_path_depth = 128;
};

struct OpenOptions {
    std::optional<std::string> password;
    DecodeLimits limits{};
    bool allow_sfx = true;
    bool open_volumes = true;
    /// Optional cooperative cancellation flag polled during signature scan and header parsing.
    const std::atomic<bool>* cancel_flag = nullptr;
};

struct ExtractOptions {
    bool verify_checksum = true;
    bool overwrite_existing = false;
    bool preserve_mtime = true;
    /// Worker thread count for batch operations (`test_all`, `extract_all`) on non-solid
    /// archives and multi-solid-block archives.
    /// `1` = deterministic single-threaded (default); `0` = auto-detect hardware concurrency.
    std::uint32_t threads = 1;
    const std::atomic<bool>* cancel_flag = nullptr;
};

} // namespace unrarun

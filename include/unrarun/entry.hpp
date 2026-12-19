// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace unrarun {

struct EntryInfo {
    /// Archive-internal path, normalized with '/' separators (UTF-8).
    std::string name;
    /// Raw filename bytes as stored in the archive header.
    std::vector<std::byte> raw_name;

    bool is_directory = false;
    bool is_link = false;
    bool is_encrypted = false;
    bool is_solid = false;
    bool split_before = false;
    bool split_after = false;
    bool size_unknown = false;

    std::uint64_t unpacked_size = 0;
    std::uint64_t packed_size = 0;
    std::uint64_t attributes = 0;
    std::uint64_t dictionary_size = 0;

    /// Compression method (0 = store, 1..5 = compressed).
    std::uint8_t method = 0;
    /// Compression algorithm version (0 = RAR5, 1 = RAR7).
    std::uint8_t algorithm_version = 0;

    /// Modification timestamp as Unix epoch seconds (UTC), when present.
    std::optional<std::int64_t> mtime_unix_seconds;
    /// Sub-second nanoseconds [0, 999'999'999] accompanying `mtime_unix_seconds`.
    std::uint32_t mtime_nanoseconds = 0;
    /// Legacy MS-DOS packed modification timestamp (local time), when present (RAR 1.5-4.x).
    std::optional<std::uint32_t> dos_time;

    std::optional<std::uint32_t> crc32;
    std::optional<std::array<std::uint8_t, 32>> blake2sp;
    /// Redirection target path (UTF-8) for symlinks, hardlinks, or `-oi` file copies, when present.
    std::optional<std::string> redirect_target;
};

} // namespace unrarun

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <cstddef>
#include <filesystem>
#include <string_view>

namespace unrarun::detail {

/// Validates strict UTF-8 encoding (rejecting overlong sequences, surrogates, and > U+10FFFF).
[[nodiscard]] bool is_valid_utf8(std::string_view s) noexcept;

/// Validates and resolves an archive-relative path strictly inside `dest_root`.
/// Rejects invalid UTF-8, path traversal (`..`), absolute paths, drive prefixes,
/// control characters, Windows reserved device names, trailing dots/spaces,
/// and excessive path length or nesting depth.
[[nodiscard]] Result<std::filesystem::path> resolve_safe_extract_path(
    const std::filesystem::path& dest_root,
    std::string_view archive_entry_name,
    std::size_t max_path_bytes = 4096,
    std::size_t max_path_depth = 128);

} // namespace unrarun::detail

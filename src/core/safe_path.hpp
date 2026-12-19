// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <filesystem>
#include <string_view>

namespace unrarun::detail {

/// Validates and resolves an archive-relative path strictly inside `dest_root`.
/// Rejects path traversal (`..`), absolute paths, drive prefixes, control characters,
/// Windows reserved device names (CON/PRN/AUX/NUL/COM1-9/LPT1-9), and trailing dots/spaces.
[[nodiscard]] Result<std::filesystem::path> resolve_safe_extract_path(
    const std::filesystem::path& dest_root,
    std::string_view archive_entry_name);

} // namespace unrarun::detail

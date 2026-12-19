// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/safe_path.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <string>

namespace unrarun::detail {

namespace {

bool is_windows_reserved_name(std::string_view component) noexcept {
    // Strip everything from first '.' onward (e.g., "NUL.txt" is still reserved on Windows).
    const auto dot = component.find('.');
    std::string_view stem = (dot == std::string_view::npos) ? component : component.substr(0, dot);
    // Trim trailing spaces when checking base name
    while (!stem.empty() && stem.back() == ' ') {
        stem.remove_suffix(1);
    }
    if (stem.empty() || stem.size() > 4) {
        return false;
    }

    std::string upper;
    upper.reserve(stem.size());
    for (char ch : stem) {
        upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
    }

    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") {
        return true;
    }
    if (upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
        upper[3] >= '1' && upper[3] <= '9') {
        return true;
    }
    return false;
}

bool has_forbidden_windows_char(std::string_view component) noexcept {
    for (const char raw_ch : component) {
        const auto ch = static_cast<unsigned char>(raw_ch);
        if (ch < 0x20u) {
            return true;
        }
        switch (ch) {
            case '<':
            case '>':
            case ':':
            case '"':
            case '|':
            case '?':
            case '*':
                return true;
            default:
                break;
        }
    }
    return false;
}

} // namespace

Result<std::filesystem::path> resolve_safe_extract_path(
    const std::filesystem::path& dest_root,
    std::string_view archive_entry_name) {
    if (archive_entry_name.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "empty archive entry path"));
    }

    // Reject absolute POSIX/Windows paths or UNC prefixes immediately.
    if (archive_entry_name.front() == '/' || archive_entry_name.front() == '\\') {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "absolute archive entry path rejected"));
    }
    if (archive_entry_name.size() >= 2 && archive_entry_name[1] == ':') {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "drive-prefixed archive entry path rejected"));
    }

    std::filesystem::path rel;
    std::size_t pos = 0;
    bool has_component = false;

    while (pos <= archive_entry_name.size()) {
        std::size_t next = archive_entry_name.find_first_of("/\\", pos);
        const bool at_end = (next == std::string_view::npos);
        const std::string_view part = at_end
            ? archive_entry_name.substr(pos)
            : archive_entry_name.substr(pos, next - pos);

        if (!part.empty() && part != ".") {
            if (part == "..") {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "path traversal ('..') rejected"));
            }
            if (has_forbidden_windows_char(part)) {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "forbidden character in archive entry path"));
            }
            if (part.back() == '.' || part.back() == ' ') {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "trailing dot/space in path component rejected"));
            }
            if (is_windows_reserved_name(part)) {
                return std::unexpected(make_error(ErrorCode::InvalidPath, "Windows reserved device name rejected"));
            }
            const std::u8string u8part(reinterpret_cast<const char8_t*>(part.data()), part.size());
            rel /= std::filesystem::path(u8part);
            has_component = true;
        }

        if (at_end) {
            break;
        }
        pos = next + 1;
    }

    if (!has_component) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "archive entry path resolves to empty relative path"));
    }

    return dest_root / rel;
}

} // namespace unrarun::detail

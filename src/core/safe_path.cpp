// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/safe_path.hpp"

#include <cstdint>
#include <string>

namespace unrarun::detail {

namespace {

constexpr char ascii_upper(char ch) noexcept {
    return (ch >= 'a' && ch <= 'z') ? static_cast<char>(ch - 'a' + 'A') : ch;
}

bool is_windows_reserved_name(std::string_view component) noexcept {
    const auto dot = component.find('.');
    std::string_view stem = (dot == std::string_view::npos) ? component : component.substr(0, dot);
    while (!stem.empty() && stem.back() == ' ') {
        stem.remove_suffix(1);
    }
    if (stem.empty() || stem.size() > 7) {
        return false;
    }

    std::string upper;
    upper.reserve(stem.size());
    for (const char ch : stem) {
        upper.push_back(ascii_upper(ch));
    }

    if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL" ||
        upper == "CONIN$" || upper == "CONOUT$") {
        return true;
    }
    if (upper.starts_with("COM") || upper.starts_with("LPT")) {
        if (upper.size() == 4 && upper[3] >= '0' && upper[3] <= '9') {
            return true;
        }
        // UTF-8 superscript digits: ¹ (U+00B9), ² (U+00B2), ³ (U+00B3)
        if (upper.size() == 5 && static_cast<std::uint8_t>(upper[3]) == 0xC2u) {
            const auto b = static_cast<std::uint8_t>(upper[4]);
            if (b == 0xB9u || b == 0xB2u || b == 0xB3u) {
                return true;
            }
        }
    }
    return false;
}

bool has_forbidden_windows_char(std::string_view component) noexcept {
    for (const char raw_ch : component) {
        const auto ch = static_cast<unsigned char>(raw_ch);
        if (ch < 0x20u || ch == 0x7Fu) {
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

bool is_valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    const std::size_t n = s.size();
    while (i < n) {
        const auto b0 = static_cast<std::uint8_t>(s[i]);
        if (b0 <= 0x7Fu) {
            ++i;
            continue;
        }
        if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= n) return false;
            const auto b1 = static_cast<std::uint8_t>(s[i + 1]);
            if ((b1 & 0xC0u) != 0x80u) return false;
            i += 2;
            continue;
        }
        if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 >= n) return false;
            const auto b1 = static_cast<std::uint8_t>(s[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(s[i + 2]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
            if (b0 == 0xE0u && b1 < 0xA0u) return false; // overlong
            if (b0 == 0xEDu && b1 >= 0xA0u) return false; // UTF-16 surrogate U+D800..U+DFFF
            i += 3;
            continue;
        }
        if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 >= n) return false;
            const auto b1 = static_cast<std::uint8_t>(s[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(s[i + 2]);
            const auto b3 = static_cast<std::uint8_t>(s[i + 3]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
            if (b0 == 0xF0u && b1 < 0x90u) return false; // overlong
            if (b0 == 0xF4u && b1 > 0x8Fu) return false; // > U+10FFFF
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

Result<std::filesystem::path> resolve_safe_extract_path(
    const std::filesystem::path& dest_root,
    std::string_view archive_entry_name,
    std::size_t max_path_bytes,
    std::size_t max_path_depth) {
    if (archive_entry_name.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "empty archive entry path"));
    }
    if (max_path_bytes > 0 && archive_entry_name.size() > max_path_bytes) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "archive entry path exceeds max_path_bytes"));
    }
    if (!is_valid_utf8(archive_entry_name)) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "archive entry path is not valid UTF-8"));
    }

    if (archive_entry_name.front() == '/' || archive_entry_name.front() == '\\') {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "absolute archive entry path rejected"));
    }
    if (archive_entry_name.size() >= 2 && archive_entry_name[1] == ':') {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "drive-prefixed archive entry path rejected"));
    }

    std::filesystem::path rel;
    std::size_t pos = 0;
    std::size_t depth = 0;

    while (pos <= archive_entry_name.size()) {
        const std::size_t next = archive_entry_name.find_first_of("/\\", pos);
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
            ++depth;
            if (max_path_depth > 0 && depth > max_path_depth) {
                return std::unexpected(make_error(ErrorCode::LimitExceeded, "archive entry path exceeds max_path_depth"));
            }
            const std::u8string u8part(reinterpret_cast<const char8_t*>(part.data()), part.size());
            rel /= std::filesystem::path(u8part);
        }

        if (at_end) {
            break;
        }
        pos = next + 1;
    }

    if (depth == 0) {
        return std::unexpected(make_error(ErrorCode::InvalidPath, "archive entry path resolves to empty relative path"));
    }

    return dest_root / rel;
}

} // namespace unrarun::detail

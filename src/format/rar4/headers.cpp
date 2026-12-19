// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/headers.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"

#include <algorithm>
#include <cstring>

namespace unrarun::detail::rar4 {

namespace {

inline constexpr std::uint32_t kTicksPerSecond = 10'000'000u;
inline constexpr std::uint32_t kNanosecondsPerTick = 100u;
inline constexpr std::uint8_t kMethodStore = 0x30u;
inline constexpr std::uint8_t kMethodMax = 0x35u;
inline constexpr std::uint32_t kDosAttrDirectory = 0x10u;
inline constexpr std::uint32_t kUnixFileTypeMask = 0xF000u;
inline constexpr std::uint32_t kUnixFileTypeSymlink = 0xA000u;
inline constexpr std::size_t kOldCommentCrcEnd = 13u;

[[nodiscard]] std::uint16_t read_le16_u8(const std::uint8_t* p) noexcept {
    const auto b0 = static_cast<std::uint16_t>(p[0]);
    const auto b1 = static_cast<std::uint16_t>(p[1]);
    return static_cast<std::uint16_t>(b0 | static_cast<std::uint16_t>(b1 << 8u));
}

[[nodiscard]] bool is_leap_year(std::int64_t year) noexcept {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

[[nodiscard]] std::uint32_t days_in_month(std::int64_t year, std::uint32_t month) noexcept {
    static constexpr std::array<std::uint32_t, 12> kDays = {
        31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u,
    };
    if (month < 1u || month > 12u) {
        return 0u;
    }
    if (month == 2u && is_leap_year(year)) {
        return 29u;
    }
    return kDays[month - 1u];
}

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6u)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.append("\xEF\xBF\xBD", 3u);
    }
}

[[nodiscard]] bool is_valid_utf8(std::span<const std::uint8_t> bytes) noexcept {
    std::size_t i = 0;
    while (i < bytes.size()) {
        const std::uint8_t b0 = bytes[i];
        if (b0 <= 0x7Fu) {
            ++i;
            continue;
        }
        if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1u >= bytes.size()) {
                return false;
            }
            const std::uint8_t b1 = bytes[i + 1u];
            if ((b1 & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2u;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2u >= bytes.size()) {
                return false;
            }
            const std::uint8_t b1 = bytes[i + 1u];
            const std::uint8_t b2 = bytes[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
                return false;
            }
            if (b0 == 0xE0u && b1 < 0xA0u) {
                return false;
            }
            if (b0 == 0xEDu && b1 >= 0xA0u) {
                return false; // UTF-16 surrogate range
            }
            i += 3u;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3u >= bytes.size()) {
                return false;
            }
            const std::uint8_t b1 = bytes[i + 1u];
            const std::uint8_t b2 = bytes[i + 2u];
            const std::uint8_t b3 = bytes[i + 3u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return false;
            }
            if (b0 == 0xF0u && b1 < 0x90u) {
                return false;
            }
            if (b0 == 0xF4u && b1 >= 0x90u) {
                return false;
            }
            i += 4u;
        } else {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::string decode_oem_fallback(std::span<const std::uint8_t> bytes) {
    if (is_valid_utf8(bytes)) {
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const std::uint8_t b : bytes) {
        append_utf8(out, static_cast<std::uint32_t>(b));
    }
    return out;
}

[[nodiscard]] std::string utf16_units_to_utf8(std::span<const std::uint16_t> units) {
    std::string out;
    out.reserve(units.size() * 2u);
    for (std::size_t i = 0; i < units.size(); ++i) {
        const std::uint16_t u = units[i];
        if (u >= 0xD800u && u <= 0xDBFFu) {
            if (i + 1u < units.size()) {
                const std::uint16_t u2 = units[i + 1u];
                if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                    const std::uint32_t hi = static_cast<std::uint32_t>(u - 0xD800u);
                    const std::uint32_t lo = static_cast<std::uint32_t>(u2 - 0xDC00u);
                    append_utf8(out, 0x10000u + ((hi << 10u) | lo));
                    ++i;
                    continue;
                }
            }
            // Unpaired high surrogate.
            append_utf8(out, 0xFFFDu);
        } else if (u >= 0xDC00u && u <= 0xDFFFu) {
            // Unpaired low surrogate.
            append_utf8(out, 0xFFFDu);
        } else {
            append_utf8(out, static_cast<std::uint32_t>(u));
        }
    }
    return out;
}

[[nodiscard]] std::size_t ext_time_area_end(
    std::span<const std::uint8_t> header,
    std::size_t ext_start) noexcept {
    if (ext_start + 2u > header.size()) {
        return ext_start;
    }
    const std::uint16_t flags = read_le16_u8(header.data() + ext_start);
    std::size_t len = 2u;
    static constexpr std::array<std::uint32_t, 4> kShifts = {12u, 8u, 4u, 0u};
    for (std::size_t index = 0; index < kShifts.size(); ++index) {
        const auto nibble = static_cast<std::uint32_t>((flags >> kShifts[index]) & 0x0Fu);
        if ((nibble & 0x08u) == 0u) {
            continue;
        }
        const std::size_t extra = static_cast<std::size_t>(nibble & 0x03u);
        if (index == 0u || index == 3u) {
            len += extra;
        } else {
            len += 4u + extra;
        }
    }
    return std::min(ext_start + len, header.size());
}

[[nodiscard]] bool has_nested_comment_block(
    std::span<const std::uint8_t> header,
    std::size_t start) noexcept {
    if (start >= header.size() || header.size() - start < kMinBlockHeaderSize) {
        return false;
    }
    const auto tail = header.subspan(start);
    if (tail[2] != kBlockOldComment) {
        return false;
    }
    const std::uint16_t flags = read_le16_u8(tail.data() + 3);
    const auto head_size = static_cast<std::size_t>(read_le16_u8(tail.data() + 5));
    if ((flags & kBlockFlagLongBlock) != 0u) {
        if (tail.size() < 17u) {
            return false;
        }
        const auto add_size = static_cast<std::size_t>(read_le32_u8(tail.data() + 7));
        return add_size <= tail.size() - 17u;
    }
    return head_size >= 13u && head_size <= tail.size();
}

[[nodiscard]] std::size_t file_header_crc_end(std::span<const std::uint8_t> header) noexcept {
    if (header.size() < kMinFileHeaderSize) {
        return header.size();
    }
    const std::uint16_t flags = read_le16_u8(header.data() + 3);
    if ((flags & kFileFlagComment) == 0u) {
        return header.size();
    }
    std::size_t end = kMinFileHeaderSize;
    if ((flags & kFileFlagLarge) != 0u) {
        if (header.size() - end < 8u) {
            return header.size();
        }
        end += 8u;
    }
    const auto name_len = static_cast<std::size_t>(read_le16_u8(header.data() + 26));
    if (header.size() - end < name_len) {
        return header.size();
    }
    end += name_len;
    if ((flags & kFileFlagSalt) != 0u) {
        if (header.size() - end < kSaltSize) {
            return header.size();
        }
        end += kSaltSize;
    }
    const std::size_t ext_end = ((flags & kFileFlagExtTime) != 0u)
        ? ext_time_area_end(header, end)
        : end;
    if (has_nested_comment_block(header, ext_end)) {
        return ext_end;
    }
    return header.size();
}

} // namespace

Result<RawBlockHeader> parse_raw_block_header(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kMinBlockHeaderSize) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 block header truncated"));
    }

    RawBlockHeader raw;
    raw.crc = read_le16_u8(bytes.data());
    raw.type = bytes[2];
    raw.flags = read_le16_u8(bytes.data() + 3);
    raw.head_size = read_le16_u8(bytes.data() + 5);

    if (raw.head_size < kMinBlockHeaderSize) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 block head_size smaller than 7"));
    }

    raw.has_add_size = (raw.flags & kBlockFlagLongBlock) != 0u
        || raw.type == kBlockFile
        || raw.type == kBlockSub;
    if (raw.has_add_size) {
        if (raw.head_size < 11u || bytes.size() < 11u) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 block header truncated before add_size"));
        }
        raw.add_size = read_le32_u8(bytes.data() + 7);
    }

    return raw;
}

bool verify_block_crc16(std::span<const std::uint8_t> block_bytes) noexcept {
    if (block_bytes.size() < kMinBlockHeaderSize) {
        return false;
    }
    const std::uint16_t stored_crc = read_le16_u8(block_bytes.data());
    const std::uint8_t type = block_bytes[2];
    const auto head_size = static_cast<std::size_t>(read_le16_u8(block_bytes.data() + 5));
    if (head_size < kMinBlockHeaderSize || block_bytes.size() < head_size) {
        return false;
    }

    const auto header = block_bytes.first(head_size);
    std::size_t crc_end = head_size;
    if (type == kBlockOldComment && head_size >= kOldCommentCrcEnd) {
        crc_end = kOldCommentCrcEnd;
    } else if (type == kBlockFile) {
        crc_end = file_header_crc_end(header);
    }

    const auto computed = static_cast<std::uint16_t>(
        crc32_bytes(header.subspan(2u, crc_end - 2u)) & 0xFFFFu);
    return computed == stored_crc;
}

Result<MainHeader> parse_main_header(std::span<const std::uint8_t> block_bytes) {
    auto raw = parse_raw_block_header(block_bytes);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    if (raw->type != kBlockMain) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 expected main archive header (0x73)"));
    }
    if (block_bytes.size() < raw->head_size) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 main archive header truncated"));
    }

    MainHeader main;
    main.flags = raw->flags;
    main.is_volume = (raw->flags & kMainFlagVolume) != 0u;
    main.is_solid = (raw->flags & kMainFlagSolid) != 0u;
    main.has_new_numbering = (raw->flags & kMainFlagNewNumbering) != 0u;
    main.is_first_volume = (raw->flags & kMainFlagFirstVolume) != 0u;
    main.has_encrypted_headers = (raw->flags & kMainFlagPassword) != 0u;
    return main;
}

Result<FileHeader> parse_file_header(std::span<const std::uint8_t> block_bytes) {
    auto raw = parse_raw_block_header(block_bytes);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    if (raw->type != kBlockFile && raw->type != kBlockSub) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 expected file or sub-block header"));
    }
    if (raw->head_size < kMinFileHeaderSize || block_bytes.size() < raw->head_size) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 file header truncated"));
    }

    const auto h = block_bytes.first(raw->head_size);
    const std::uint32_t pack_low = read_le32_u8(h.data() + 7);
    const std::uint32_t unp_low = read_le32_u8(h.data() + 11);
    const std::uint8_t host_os = h[15];
    const std::uint32_t file_crc = read_le32_u8(h.data() + 16);
    const std::uint32_t dos_time = read_le32_u8(h.data() + 20);
    const std::uint8_t unpack_version = h[24];
    const std::uint8_t method_byte = h[25];
    const auto name_len = static_cast<std::size_t>(read_le16_u8(h.data() + 26));
    const std::uint32_t attributes = read_le32_u8(h.data() + 28);

    if (method_byte < kMethodStore || method_byte > kMethodMax) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 invalid compression method byte"));
    }

    std::size_t pos = kMinFileHeaderSize;
    std::uint64_t packed_size = pack_low;
    std::uint64_t unpacked_size = unp_low;

    if ((raw->flags & kFileFlagLarge) != 0u) {
        if (h.size() - pos < 8u) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 file header truncated before 64-bit sizes"));
        }
        const std::uint32_t high_pack = read_le32_u8(h.data() + pos);
        const std::uint32_t high_unp = read_le32_u8(h.data() + pos + 4u);
        pos += 8u;
        packed_size |= (static_cast<std::uint64_t>(high_pack) << 32u);
        unpacked_size |= (static_cast<std::uint64_t>(high_unp) << 32u);
    }

    if (h.size() - pos < name_len) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 file header name extends past head_size"));
    }
    const auto name_span = h.subspan(pos, name_len);
    pos += name_len;

    FileHeader fh;
    fh.packed_size = packed_size;
    fh.unpacked_size = unpacked_size;
    fh.host_os = host_os;
    fh.file_crc = file_crc;
    fh.dos_time = dos_time;
    fh.unpack_version = unpack_version;
    fh.method = static_cast<std::uint8_t>(method_byte - kMethodStore);
    fh.attributes = attributes;
    fh.split_before = (raw->flags & kFileFlagSplitBefore) != 0u;
    fh.split_after = (raw->flags & kFileFlagSplitAfter) != 0u;
    fh.is_encrypted = (raw->flags & kFileFlagPassword) != 0u;
    fh.is_solid = (raw->flags & kFileFlagSolid) != 0u;

    // RAR 2.x-4.x mark directories with all three window bits set (0x00E0).
    // Only RAR 1.5 archives fall back to the DOS directory attribute bit (and never on Unix,
    // where st_mode can coincidentally have bit 0x10 set).
    fh.is_directory = (raw->flags & kFileFlagWindowMask) == kFileFlagWindowMask
        || (unpack_version < 20u && host_os <= kHostOsWindows && (attributes & kDosAttrDirectory) != 0u);
    fh.is_symlink = (host_os == kHostOsUnix) && ((attributes & kUnixFileTypeMask) == kUnixFileTypeSymlink);

    if (!fh.is_directory) {
        const auto dict_bits = static_cast<std::uint32_t>((raw->flags & kFileFlagWindowMask) >> 5u);
        if (dict_bits < 7u) {
            fh.dictionary_size = std::uint64_t{0x10000} << dict_bits;
        }
    }

    fh.raw_name.resize(name_span.size());
    if (!name_span.empty()) {
        std::memcpy(fh.raw_name.data(), name_span.data(), name_span.size());
    }

    if ((raw->flags & kFileFlagUnicode) != 0u) {
        auto decoded = decode_rar4_unicode_name(name_span);
        if (!decoded) {
            return std::unexpected(decoded.error());
        }
        fh.name = std::move(*decoded);
    } else {
        fh.name = decode_oem_fallback(name_span);
    }
    std::replace(fh.name.begin(), fh.name.end(), '\\', '/');

    if ((raw->flags & kFileFlagSalt) != 0u) {
        if (h.size() - pos < kSaltSize) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "RAR4 file header truncated before salt"));
        }
        std::array<std::uint8_t, kSaltSize> salt{};
        std::memcpy(salt.data(), h.data() + pos, kSaltSize);
        fh.salt = salt;
        pos += kSaltSize;
    }

    if (dos_time != 0u) {
        if (const auto unix_ts = dos_time_to_unix(dos_time)) {
            fh.mtime_unix_seconds = unix_ts->first;
            fh.mtime_nanoseconds = unix_ts->second;
            if ((raw->flags & kFileFlagExtTime) != 0u) {
                parse_rar4_ext_time(h.subspan(pos), dos_time, fh.mtime_unix_seconds, fh.mtime_nanoseconds);
            }
        }
    }

    return fh;
}

Result<std::string> decode_rar4_unicode_name(std::span<const std::uint8_t> raw_name_field) {
    const auto zero_it = std::find(raw_name_field.begin(), raw_name_field.end(), std::uint8_t{0});
    if (zero_it == raw_name_field.end()) {
        return decode_oem_fallback(raw_name_field);
    }

    const auto zero_pos = static_cast<std::size_t>(zero_it - raw_name_field.begin());
    const auto std_part = raw_name_field.first(zero_pos);
    if (zero_pos + 2u >= raw_name_field.size()) {
        return decode_oem_fallback(std_part);
    }

    const auto high_byte = static_cast<std::uint16_t>(raw_name_field[zero_pos + 1u]);
    const auto enc = raw_name_field.subspan(zero_pos + 2u);

    std::vector<std::uint16_t> units;
    units.reserve(std::max(std_part.size(), enc.size()));

    std::size_t i = 0;
    std::uint8_t flag_byte = 0;
    std::uint8_t flag_bits = 0;

    while (i < enc.size()) {
        if (flag_bits == 0u) {
            flag_byte = enc[i++];
            flag_bits = 8u;
            if (i >= enc.size()) {
                break;
            }
        }
        const auto mode = static_cast<std::uint8_t>((flag_byte >> 6u) & 0x03u);
        flag_byte = static_cast<std::uint8_t>(flag_byte << 2u);
        flag_bits = static_cast<std::uint8_t>(flag_bits - 2u);

        switch (mode) {
            case 0u: {
                if (i >= enc.size()) {
                    return decode_oem_fallback(std_part);
                }
                units.push_back(static_cast<std::uint16_t>(enc[i++]));
                break;
            }
            case 1u: {
                if (i >= enc.size()) {
                    return decode_oem_fallback(std_part);
                }
                units.push_back(static_cast<std::uint16_t>(
                    (high_byte << 8u) | static_cast<std::uint16_t>(enc[i++])));
                break;
            }
            case 2u: {
                if (i + 1u >= enc.size()) {
                    return decode_oem_fallback(std_part);
                }
                const auto lo = static_cast<std::uint16_t>(enc[i]);
                const auto hi = static_cast<std::uint16_t>(enc[i + 1u]);
                i += 2u;
                units.push_back(static_cast<std::uint16_t>((hi << 8u) | lo));
                break;
            }
            default: {
                if (i >= enc.size()) {
                    return decode_oem_fallback(std_part);
                }
                const std::uint8_t length_byte = enc[i++];
                std::size_t count = 0;
                std::uint8_t correction = 0;
                std::uint16_t hi = 0;
                if ((length_byte & 0x80u) != 0u) {
                    if (i >= enc.size()) {
                        return decode_oem_fallback(std_part);
                    }
                    correction = enc[i++];
                    count = static_cast<std::size_t>(length_byte & 0x7Fu) + 2u;
                    hi = high_byte;
                } else {
                    count = static_cast<std::size_t>(length_byte) + 2u;
                }
                if (units.size() >= std_part.size() || count > std_part.size() - units.size()) {
                    return decode_oem_fallback(std_part);
                }
                for (std::size_t k = 0; k < count; ++k) {
                    const auto lo = static_cast<std::uint8_t>(std_part[units.size()] + correction);
                    units.push_back(static_cast<std::uint16_t>(
                        (hi << 8u) | static_cast<std::uint16_t>(lo)));
                }
                break;
            }
        }
    }

    if (units.empty() && !std_part.empty()) {
        return decode_oem_fallback(std_part);
    }

    return utf16_units_to_utf8(units);
}

std::optional<std::pair<std::int64_t, std::uint32_t>> dos_time_to_unix(std::uint32_t dos_time) noexcept {
    if (dos_time == 0u) {
        return std::nullopt;
    }
    const auto year = static_cast<std::int64_t>((dos_time >> 25u) & 0x7Fu) + 1980;
    const auto month = (dos_time >> 21u) & 0x0Fu;
    const auto day = (dos_time >> 16u) & 0x1Fu;
    const auto hour = (dos_time >> 11u) & 0x1Fu;
    const auto minute = (dos_time >> 5u) & 0x3Fu;
    const auto second = (dos_time & 0x1Fu) * 2u;

    const std::uint32_t max_day = days_in_month(year, month);
    if (max_day == 0u || day < 1u || day > max_day || hour > 23u || minute > 59u || second > 59u) {
        return std::nullopt;
    }

    // Howard Hinnant's civil-to-days conversion (days since 1970-01-01).
    const std::int64_t y = year - (month <= 2u ? 1 : 0);
    const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
    const std::int64_t yoe = y - era * 400;
    const auto m = static_cast<std::int64_t>(month);
    const auto d = static_cast<std::int64_t>(day);
    const std::int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const std::int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const std::int64_t days = era * 146097 + doe - 719468;

    const std::int64_t secs = days * 86400
        + static_cast<std::int64_t>(hour) * 3600
        + static_cast<std::int64_t>(minute) * 60
        + static_cast<std::int64_t>(second);
    return std::pair<std::int64_t, std::uint32_t>{secs, 0u};
}

void parse_rar4_ext_time(
    std::span<const std::uint8_t> ext_bytes,
    std::uint32_t base_dos_time,
    std::optional<std::int64_t>& mtime_unix_seconds,
    std::uint32_t& mtime_nanoseconds) noexcept {
    if (ext_bytes.size() < 2u) {
        return;
    }
    const std::uint16_t flags = read_le16_u8(ext_bytes.data());
    const auto rmode = static_cast<std::uint8_t>((flags >> 12u) & 0x0Fu);
    if ((rmode & 0x08u) == 0u) {
        return;
    }

    const auto extra_bytes = static_cast<std::size_t>(rmode & 0x03u);
    if (2u + extra_bytes > ext_bytes.size()) {
        return;
    }

    std::int64_t base_secs = 0;
    if (mtime_unix_seconds.has_value()) {
        base_secs = *mtime_unix_seconds;
    } else if (const auto parsed = dos_time_to_unix(base_dos_time)) {
        base_secs = parsed->first;
    } else {
        return;
    }

    std::uint32_t ticks = 0;
    for (std::size_t i = 0; i < extra_bytes; ++i) {
        ticks = (static_cast<std::uint32_t>(ext_bytes[2u + i]) << 16u) | (ticks >> 8u);
    }

    const std::int64_t add_second = (rmode & 0x04u) != 0u ? 1 : 0;
    const std::uint32_t carry_secs = ticks / kTicksPerSecond;
    const std::uint32_t rem_ticks = ticks % kTicksPerSecond;

    mtime_unix_seconds = base_secs + add_second + static_cast<std::int64_t>(carry_secs);
    mtime_nanoseconds = rem_ticks * kNanosecondsPerTick;
}

} // namespace unrarun::detail::rar4

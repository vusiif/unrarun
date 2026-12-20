// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar4/filters.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace unrarun::detail::rar4 {

namespace {

[[nodiscard]] std::uint32_t abs_diff_i32(std::int32_t a, std::int32_t b) noexcept {
    const std::int64_t diff = static_cast<std::int64_t>(a) - static_cast<std::int64_t>(b);
    return static_cast<std::uint32_t>(diff < 0 ? -diff : diff);
}

void filter_e8(std::span<std::uint8_t> data, std::uint32_t file_offset, bool include_e9) noexcept {
    if (data.size() <= 4u) {
        return;
    }
    const std::size_t limit = data.size() - 4u;
    std::size_t i = 0u;
    while (i < limit) {
        const std::uint8_t b = data[i];
        if (b != 0xE8u && !(include_e9 && b == 0xE9u)) {
            ++i;
            continue;
        }
        const std::size_t cur = i + 1u;
        const std::uint32_t offset = file_offset + static_cast<std::uint32_t>(cur);
        const std::uint32_t addr = read_le32_u8(data.data() + cur);
        if (addr < 0x01000000u) {
            write_le32_u8(data.data() + cur, addr - offset);
        } else if ((addr & 0x80000000u) != 0u && ((addr + offset) & 0x80000000u) == 0u) {
            write_le32_u8(data.data() + cur, addr + 0x01000000u);
        }
        i += 5u;
    }
}

void filter_itanium(std::span<std::uint8_t> data, std::uint32_t file_offset) noexcept {
    if (data.size() <= 21u) {
        return;
    }
    const std::uint32_t base = file_offset >> 4u;
    const std::size_t blocks = (data.size() - 21u + 15u) / 16u;
    for (std::size_t block = 0; block < blocks; ++block) {
        const std::size_t pos = block * 16u;
        const std::uint32_t off = base + static_cast<std::uint32_t>(block);
        std::uint32_t mask = (0x334B0000u >> (data[pos] & 0x1Eu)) & 3u;
        if (mask != 0u) {
            ++mask;
            while (mask <= 4u) {
                const std::size_t p = pos + (static_cast<std::size_t>(mask) * 5u - 8u);
                if (((data[p + 3u] >> mask) & 15u) == 5u) {
                    const std::uint32_t raw = read_le32_u8(data.data() + p);
                    const std::uint32_t v = ((raw >> mask) - off) & 0x000FFFFFu;
                    const std::uint32_t updated = (raw & ~(0x000FFFFFu << mask)) | (v << mask);
                    write_le32_u8(data.data() + p, updated);
                }
                ++mask;
            }
        }
    }
}

std::vector<std::uint8_t> filter_delta(std::span<const std::uint8_t> data, std::size_t channels) {
    std::vector<std::uint8_t> out(data.size(), 0u);
    std::size_t src = 0u;
    for (std::size_t ch = 0; ch < channels; ++ch) {
        std::uint8_t prev = 0u;
        for (std::size_t d = ch; d < out.size(); d += channels) {
            prev = static_cast<std::uint8_t>(prev - data[src++]);
            out[d] = prev;
        }
    }
    return out;
}

std::vector<std::uint8_t> filter_rgb(
    std::span<const std::uint8_t> data,
    std::size_t width,
    std::size_t pos_r) {
    const std::size_t len = data.size();
    std::vector<std::uint8_t> out(len, 0u);
    std::size_t src = 0u;
    for (std::size_t ch = 0; ch < 3u; ++ch) {
        std::uint8_t prev = 0u;
        for (std::size_t i = ch; i < len; i += 3u) {
            std::uint8_t pred = prev;
            if (i >= 3u && i - 3u >= width) {
                const std::uint8_t up = out[i - width];
                const std::uint8_t ul = out[i - width - 3u];
                const std::int32_t p = static_cast<std::int32_t>(prev) +
                                       static_cast<std::int32_t>(up) -
                                       static_cast<std::int32_t>(ul);
                const std::uint32_t pa = abs_diff_i32(p, static_cast<std::int32_t>(prev));
                const std::uint32_t pb = abs_diff_i32(p, static_cast<std::int32_t>(up));
                const std::uint32_t pc = abs_diff_i32(p, static_cast<std::int32_t>(ul));
                if (pa <= pb && pa <= pc) {
                    pred = prev;
                } else if (pb <= pc) {
                    pred = up;
                } else {
                    pred = ul;
                }
            }
            prev = static_cast<std::uint8_t>(pred - data[src++]);
            out[i] = prev;
        }
    }
    for (std::size_t i = pos_r; i + 2u < len; i += 3u) {
        const std::uint8_t g = out[i + 1u];
        out[i] = static_cast<std::uint8_t>(out[i] + g);
        out[i + 2u] = static_cast<std::uint8_t>(out[i + 2u] + g);
    }
    return out;
}

std::vector<std::uint8_t> filter_audio(std::span<const std::uint8_t> data, std::size_t channels) {
    std::vector<std::uint8_t> out(data.size(), 0u);
    std::size_t src = 0u;
    for (std::size_t ch = 0; ch < channels; ++ch) {
        std::uint32_t prev_byte = 0u;
        std::int32_t prev_delta = 0;
        std::int32_t d1 = 0;
        std::int32_t d2 = 0;
        std::int32_t k1 = 0;
        std::int32_t k2 = 0;
        std::int32_t k3 = 0;
        std::array<std::uint32_t, 7> dif{};
        std::size_t count = 0u;

        for (std::size_t i = ch; i < data.size(); i += channels) {
            const std::int32_t d3 = d2;
            d2 = prev_delta - d1;
            d1 = prev_delta;
            const std::int32_t sum =
                8 * static_cast<std::int32_t>(prev_byte) + k1 * d1 + k2 * d2 + k3 * d3;
            const auto pred = static_cast<std::uint8_t>((sum >> 3) & 0xFF);
            const std::uint8_t enc = data[src++];
            const auto dec = static_cast<std::uint8_t>(pred - enc);
            out[i] = dec;

            prev_delta = static_cast<std::int32_t>(
                static_cast<std::int8_t>(static_cast<std::uint8_t>(dec - static_cast<std::uint8_t>(prev_byte))));
            prev_byte = dec;

            const std::int32_t d = static_cast<std::int32_t>(static_cast<std::int8_t>(enc)) * 8;
            dif[0] += abs_diff_i32(d, 0);
            dif[1] += abs_diff_i32(d, d1);
            dif[2] += abs_diff_i32(d, -d1);
            dif[3] += abs_diff_i32(d, d2);
            dif[4] += abs_diff_i32(d, -d2);
            dif[5] += abs_diff_i32(d, d3);
            dif[6] += abs_diff_i32(d, -d3);

            if ((count & 0x1Fu) == 0u) {
                std::uint32_t min_val = dif[0];
                std::size_t min_idx = 0u;
                dif[0] = 0u;
                for (std::size_t j = 1; j < dif.size(); ++j) {
                    if (dif[j] < min_val) {
                        min_val = dif[j];
                        min_idx = j;
                    }
                    dif[j] = 0u;
                }
                switch (min_idx) {
                case 1:
                    if (k1 >= -16) {
                        --k1;
                    }
                    break;
                case 2:
                    if (k1 < 16) {
                        ++k1;
                    }
                    break;
                case 3:
                    if (k2 >= -16) {
                        --k2;
                    }
                    break;
                case 4:
                    if (k2 < 16) {
                        ++k2;
                    }
                    break;
                case 5:
                    if (k3 >= -16) {
                        --k3;
                    }
                    break;
                case 6:
                    if (k3 < 16) {
                        ++k3;
                    }
                    break;
                default:
                    break;
                }
            }
            ++count;
        }
    }
    return out;
}

} // namespace

bool validate_rar4_filter_xor(std::span<const std::uint8_t> code) noexcept {
    if (code.empty()) {
        return false;
    }
    std::uint8_t x = 0u;
    for (std::uint8_t b : code) {
        x ^= b;
    }
    return x == 0u;
}

std::optional<Rar4FilterKind> identify_rar4_standard_filter(
    std::span<const std::uint8_t> code) noexcept {
    if (!validate_rar4_filter_xor(code)) {
        return std::nullopt;
    }
    const std::uint32_t crc = crc32_bytes(code);
    switch (code.size()) {
    case 53u:
        if (crc == 0xAD576887u) {
            return Rar4FilterKind::E8;
        }
        break;
    case 57u:
        if (crc == 0x3CD7E57Eu) {
            return Rar4FilterKind::E8E9;
        }
        break;
    case 120u:
        if (crc == 0x3769893Fu) {
            return Rar4FilterKind::Itanium;
        }
        break;
    case 29u:
        if (crc == 0x0E06077Du) {
            return Rar4FilterKind::Delta;
        }
        break;
    case 149u:
        if (crc == 0x1C2C5DC8u) {
            return Rar4FilterKind::Rgb;
        }
        break;
    case 216u:
        if (crc == 0xBC85E701u) {
            return Rar4FilterKind::Audio;
        }
        break;
    default:
        break;
    }
    return std::nullopt;
}

VoidResult apply_rar4_standard_filter(
    Rar4FilterKind kind,
    std::vector<std::uint8_t>& data,
    std::uint32_t file_offset,
    const std::array<std::uint32_t, 7>& regs) {
    switch (kind) {
    case Rar4FilterKind::E8:
        filter_e8(data, file_offset, false);
        return {};
    case Rar4FilterKind::E8E9:
        filter_e8(data, file_offset, true);
        return {};
    case Rar4FilterKind::Itanium:
        filter_itanium(data, file_offset);
        return {};
    case Rar4FilterKind::Delta: {
        const std::size_t ch = static_cast<std::size_t>(regs[0]);
        if (ch == 0u || ch > 1024u) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR4 DELTA filter channel count"));
        }
        data = filter_delta(data, ch);
        return {};
    }
    case Rar4FilterKind::Rgb: {
        if (regs[0] < 3u || regs[1] > 2u ||
            static_cast<std::size_t>(regs[0] - 3u) > data.size()) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR4 RGB filter parameters"));
        }
        const std::size_t width = static_cast<std::size_t>(regs[0] - 3u);
        const std::size_t pos_r = static_cast<std::size_t>(regs[1]);
        data = filter_rgb(data, width, pos_r);
        return {};
    }
    case Rar4FilterKind::Audio: {
        const std::size_t ch = static_cast<std::size_t>(regs[0]);
        if (ch == 0u || ch > 128u) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "invalid RAR4 AUDIO filter channel count"));
        }
        data = filter_audio(data, ch);
        return {};
    }
    }
    return std::unexpected(make_error(ErrorCode::UnsupportedFeature, "unknown RAR4 filter kind"));
}

} // namespace unrarun::detail::rar4

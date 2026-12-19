// SPDX-License-Identifier: GPL-3.0-or-later
#include "format/rar5/filters.hpp"

#include "core/endian.hpp"

#include <utility>

namespace unrarun::detail {

namespace {

constexpr std::uint32_t kX86FileSize = 0x01000000u;

void apply_x86(std::vector<std::uint8_t>& data, std::uint32_t file_pos, bool include_e9) noexcept {
    if (data.size() <= 4) {
        return;
    }
    const std::uint8_t mask = include_e9 ? 0xFEu : 0xFFu;
    const std::size_t limit = data.size() - 4;

    std::size_t i = 0;
    while (i < limit) {
        if ((data[i] & mask) != 0xE8u) {
            ++i;
            continue;
        }
        const std::size_t at = i + 1;
        const std::uint32_t offset = (file_pos + static_cast<std::uint32_t>(at)) % kX86FileSize;
        const std::uint32_t addr = read_le32_u8(data.data() + at);
        if ((addr & 0x80000000u) != 0u) {
            if (((addr + offset) & 0x80000000u) == 0u) {
                write_le32_u8(data.data() + at, addr + kX86FileSize);
            }
        } else if (((addr - kX86FileSize) & 0x80000000u) != 0u) {
            write_le32_u8(data.data() + at, addr - offset);
        }
        i += 5;
    }
}

void apply_arm(std::vector<std::uint8_t>& data, std::uint32_t file_pos) noexcept {
    for (std::size_t i = 0; i + 3 < data.size(); i += 4) {
        if (data[i + 3] == 0xEBu) {
            std::uint32_t v = static_cast<std::uint32_t>(data[i]) |
                              (static_cast<std::uint32_t>(data[i + 1]) << 8u) |
                              (static_cast<std::uint32_t>(data[i + 2]) << 16u);
            v -= (file_pos + static_cast<std::uint32_t>(i)) / 4u;
            data[i] = static_cast<std::uint8_t>(v & 0xFFu);
            data[i + 1] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
            data[i + 2] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
        }
    }
}

void apply_delta(
    std::vector<std::uint8_t>& data,
    std::uint32_t channels,
    std::vector<std::uint8_t>& scratch) {
    const std::size_t ch = static_cast<std::size_t>(channels);
    if (ch == 0 || data.empty()) {
        return;
    }
    scratch.assign(data.size(), 0u);
    std::size_t src = 0;
    for (std::size_t c = 0; c < ch; ++c) {
        std::uint8_t prev = 0;
        for (std::size_t dst = c; dst < data.size(); dst += ch) {
            prev = static_cast<std::uint8_t>(prev - data[src++]);
            scratch[dst] = prev;
        }
    }
    std::swap(data, scratch);
}

} // namespace

void apply_rar5_filter(
    const Rar5Filter& filter,
    std::vector<std::uint8_t>& data,
    std::uint64_t file_pos,
    std::vector<std::uint8_t>& scratch) {
    switch (filter.kind) {
        case Rar5FilterKind::Delta:
            apply_delta(data, filter.channels, scratch);
            break;
        case Rar5FilterKind::E8:
            apply_x86(data, static_cast<std::uint32_t>(file_pos), false);
            break;
        case Rar5FilterKind::E8E9:
            apply_x86(data, static_cast<std::uint32_t>(file_pos), true);
            break;
        case Rar5FilterKind::Arm:
            apply_arm(data, static_cast<std::uint32_t>(file_pos));
            break;
    }
}

} // namespace unrarun::detail

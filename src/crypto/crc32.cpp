// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/crc32.hpp"
#include "core/endian.hpp"

#include <array>

namespace unrarun::detail {

namespace {

using SliceTables = std::array<std::array<std::uint32_t, 256>, 8>;

constexpr SliceTables make_crc32_tables() noexcept {
    SliceTables tables{};
    for (std::uint32_t i = 0; i < 256u; ++i) {
        std::uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1u) != 0u ? (0xEDB88320u ^ (c >> 1u)) : (c >> 1u);
        }
        tables[0][i] = c;
    }
    for (std::size_t t = 1; t < 8; ++t) {
        for (std::uint32_t i = 0; i < 256u; ++i) {
            const std::uint32_t prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8u) ^ tables[0][prev & 0xFFu];
        }
    }
    return tables;
}

inline constexpr SliceTables kCrc32Tables = make_crc32_tables();

} // namespace

std::uint32_t crc32_update(std::uint32_t current_crc, std::span<const std::uint8_t> data) noexcept {
    std::uint32_t crc = ~current_crc;
    const std::uint8_t* p = data.data();
    std::size_t len = data.size();

    while (len >= 8) {
        const std::uint32_t lo = read_le32_u8(p) ^ crc;
        const std::uint32_t hi = read_le32_u8(p + 4);
        crc = kCrc32Tables[7][lo & 0xFFu] ^
              kCrc32Tables[6][(lo >> 8u) & 0xFFu] ^
              kCrc32Tables[5][(lo >> 16u) & 0xFFu] ^
              kCrc32Tables[4][(lo >> 24u) & 0xFFu] ^
              kCrc32Tables[3][hi & 0xFFu] ^
              kCrc32Tables[2][(hi >> 8u) & 0xFFu] ^
              kCrc32Tables[1][(hi >> 16u) & 0xFFu] ^
              kCrc32Tables[0][(hi >> 24u) & 0xFFu];
        p += 8;
        len -= 8;
    }

    while (len > 0) {
        crc = kCrc32Tables[0][(crc ^ *p) & 0xFFu] ^ (crc >> 8u);
        ++p;
        --len;
    }

    return ~crc;
}

} // namespace unrarun::detail

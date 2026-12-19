// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "core/bit_reader.hpp"

#include <unrarun/error.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace unrarun::detail {

/// Canonical Huffman table with 10-bit quick lookup table + canonical scan for lengths 11..15.
class HuffmanTable {
public:
    static constexpr std::uint32_t kQuickBits = 10;
    static constexpr std::size_t kMaxCodeLen = 15;
    static constexpr std::uint32_t kInvalidSymbol = 0xFFFFu;

    [[nodiscard]] static Result<HuffmanTable> build(std::span<const std::uint8_t> lengths);

    [[nodiscard]] inline std::uint32_t decode(BitReader& br) const noexcept {
        const std::uint32_t entry = lut_[static_cast<std::size_t>(br.bitbuf() >> (64u - kQuickBits))];
        if (entry != 0u) {
            br.consume(entry & 0x0Fu);
            return entry >> 4u;
        }
        return decode_long(br);
    }

    [[nodiscard]] bool empty() const noexcept { return symbols_.empty(); }

private:
    [[nodiscard]] std::uint32_t decode_long(BitReader& br) const noexcept;

    std::array<std::uint32_t, std::size_t{1} << kQuickBits> lut_{};
    std::array<std::uint32_t, kMaxCodeLen + 2> first_code_{};
    std::array<std::uint16_t, kMaxCodeLen + 1> first_index_{};
    std::vector<std::uint16_t> symbols_;
};

} // namespace unrarun::detail

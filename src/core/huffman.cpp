// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/huffman.hpp"

#include <algorithm>

namespace unrarun::detail {

Result<HuffmanTable> HuffmanTable::build(std::span<const std::uint8_t> lengths) {
    if (lengths.size() > 0xFFFEu) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "Huffman alphabet too large"));
    }

    std::array<std::uint32_t, kMaxCodeLen + 1> counts{};
    for (const std::uint8_t l : lengths) {
        if (l > kMaxCodeLen) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "Huffman code length exceeds 15"));
        }
        counts[l] += 1u;
    }
    counts[0] = 0;

    // Kraft inequality: oversubscribed trees are corrupt; incomplete trees are valid in RAR5.
    std::int64_t space = std::int64_t{1} << kMaxCodeLen;
    for (std::size_t len = 1; len <= kMaxCodeLen; ++len) {
        space -= static_cast<std::int64_t>(counts[len]) << (kMaxCodeLen - len);
    }
    if (space < 0) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "oversubscribed Huffman table"));
    }

    HuffmanTable table;
    std::array<std::uint32_t, kMaxCodeLen + 1> next_code{};
    std::uint32_t code = 0;
    std::uint16_t index = 0;
    for (std::size_t len = 1; len <= kMaxCodeLen; ++len) {
        next_code[len] = code;
        table.first_code_[len] = code << (kMaxCodeLen - len);
        table.first_index_[len] = index;
        index = static_cast<std::uint16_t>(index + counts[len]);
        code = (code + counts[len]) << 1u;
    }
    table.first_code_[kMaxCodeLen + 1] = std::uint32_t{1} << kMaxCodeLen;
    table.symbols_.resize(index);

    auto slot = table.first_index_;
    for (std::size_t sym = 0; sym < lengths.size(); ++sym) {
        const std::size_t len = lengths[sym];
        if (len == 0) {
            continue;
        }
        table.symbols_[slot[len]] = static_cast<std::uint16_t>(sym);
        slot[len] = static_cast<std::uint16_t>(slot[len] + 1u);

        const std::uint32_t c = next_code[len]++;
        if (len <= kQuickBits) {
            const std::uint32_t shift = kQuickBits - static_cast<std::uint32_t>(len);
            const std::size_t start = static_cast<std::size_t>(c << shift);
            const std::size_t fill_count = std::size_t{1} << shift;
            const std::uint32_t entry = (static_cast<std::uint32_t>(sym) << 4u) | static_cast<std::uint32_t>(len);
            std::fill_n(table.lut_.data() + start, fill_count, entry);
        }
    }

    return table;
}

std::uint32_t HuffmanTable::decode_long(BitReader& br) const noexcept {
    const std::uint32_t peek = static_cast<std::uint32_t>(br.bitbuf() >> (64u - kMaxCodeLen));
    for (std::size_t len = kQuickBits + 1; len <= kMaxCodeLen; ++len) {
        const std::uint16_t next_idx = (len < kMaxCodeLen)
            ? first_index_[len + 1]
            : static_cast<std::uint16_t>(symbols_.size());
        const std::uint32_t count = static_cast<std::uint32_t>(next_idx - first_index_[len]);
        const std::uint32_t base = first_code_[len];
        const std::uint32_t span = count << (kMaxCodeLen - len);
        if (peek >= base && (peek - base) < span) {
            const std::uint32_t idx =
                static_cast<std::uint32_t>(first_index_[len]) + ((peek - base) >> (kMaxCodeLen - len));
            br.consume(static_cast<std::uint32_t>(len));
            return symbols_[idx];
        }
    }
    return kInvalidSymbol;
}

} // namespace unrarun::detail

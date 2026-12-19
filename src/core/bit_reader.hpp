// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "core/endian.hpp"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// MSB-first 64-bit buffered bit reader.
/// Caller must ensure `buf` has at least `kBitReaderPad` readable bytes (including trailing zero padding).
class BitReader {
public:
    static constexpr std::size_t kPadBytes = 64;

    explicit BitReader(std::span<const std::uint8_t> padded_buf) noexcept
        : buf_(padded_buf) {
        assert(buf_.size() >= kPadBytes);
        refill();
    }

    /// Tops the buffer up to at least 56 valid bits without branching on EOF.
    inline void refill() noexcept {
        const std::size_t clamped = std::min(byte_pos_, buf_.size() - 8);
        const std::uint64_t word = read_be64_u8(buf_.data() + clamped);
        if (left_ < 64u) {
            bitbuf_ |= (word >> left_);
        }
        byte_pos_ += static_cast<std::size_t>((63u - left_) >> 3u);
        left_ |= 56u;
    }

    [[nodiscard]] inline std::uint64_t bitbuf() const noexcept { return bitbuf_; }
    [[nodiscard]] inline std::uint32_t bits_left() const noexcept { return left_; }

    /// Bit offset of the next unread bit from the start of the buffer.
    [[nodiscard]] inline std::size_t bit_pos() const noexcept {
        return byte_pos_ * 8u - static_cast<std::size_t>(left_);
    }

    /// Reads `n` bits (0 <= n <= 32). Caller must ensure `n <= bits_left()`.
    [[nodiscard]] inline std::uint32_t read_bits(std::uint32_t n) noexcept {
        assert(n <= 32u && n <= left_);
        if (n == 0u) {
            return 0u;
        }
        const std::uint32_t v = static_cast<std::uint32_t>(bitbuf_ >> (64u - n));
        bitbuf_ <<= n;
        left_ -= n;
        return v;
    }

    inline void consume(std::uint32_t n) noexcept {
        assert(n <= left_ && n < 64u);
        if (n > 0u) {
            bitbuf_ <<= n;
            left_ -= n;
        }
    }

    [[nodiscard]] inline std::uint32_t read_bits_refill(std::uint32_t n) noexcept {
        refill();
        return read_bits(n);
    }

    inline void skip_bits(std::size_t n) noexcept {
        while (n > 0u) {
            refill();
            const std::uint32_t chunk = static_cast<std::uint32_t>(std::min<std::size_t>(n, 48u));
            consume(chunk);
            n -= chunk;
        }
    }

    /// Aligns the bit position forward to the next byte boundary.
    inline void align_to_byte() noexcept {
        const std::size_t rem = bit_pos() & 7u;
        if (rem != 0u) {
            skip_bits(8u - rem);
        }
    }

private:
    std::span<const std::uint8_t> buf_;
    std::size_t byte_pos_ = 0;
    std::uint64_t bitbuf_ = 0;
    std::uint32_t left_ = 0;
};

} // namespace unrarun::detail

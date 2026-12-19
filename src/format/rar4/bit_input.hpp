// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "core/endian.hpp"

#include <unrarun/error.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace unrarun::detail::rar4 {

/// Byte stream source fed into RAR 1.5-4.x decoders.
class Rar4ByteSource {
public:
    virtual ~Rar4ByteSource() = default;
    [[nodiscard]] virtual Result<std::size_t> read(std::span<std::uint8_t> out) = 0;
};

/// Refillable MSB-first bit reader for RAR 1.5-4.x codecs (LZ & PPMd).
/// Reads past end-of-stream see trailing zero padding; `overrun()` detects truncation.
class Rar4BitInput {
public:
    static constexpr std::size_t kPad = 64;
    static constexpr std::size_t kCap = std::size_t{256} << 10;

    Rar4BitInput(std::vector<std::uint8_t>& storage, Rar4ByteSource& source)
        : buf_(storage), src_(source) {
        if (buf_.size() < kCap + kPad) {
            buf_.resize(kCap + kPad, 0u);
        }
        std::fill_n(buf_.data(), kPad, std::uint8_t{0});
    }

    /// Ensures at least 16 bytes (or all remaining bytes plus zero padding) are buffered.
    [[nodiscard]] VoidResult need() {
        if ((pos_ >> 3u) + 16u > len_) {
            return fill();
        }
        return {};
    }

    /// Peeks the next 32 bits MSB-first (at least 25 bits valid at any bit offset).
    [[nodiscard]] std::uint32_t peek32() const noexcept {
        const std::size_t max_p = buf_.size() - 8u;
        const std::size_t p = std::min(pos_ >> 3u, max_p);
        const std::uint64_t v = read_be64_u8(buf_.data() + p);
        return static_cast<std::uint32_t>((v << (pos_ & 7u)) >> 32u);
    }

    void skip(std::uint32_t n) noexcept {
        pos_ += static_cast<std::size_t>(n);
    }

    /// Reads `n` bits (0..=25) MSB-first after `need()`.
    [[nodiscard]] std::uint32_t bits(std::uint32_t n) noexcept {
        if (n == 0u) {
            return 0u;
        }
        const std::uint32_t v = static_cast<std::uint32_t>(
            static_cast<std::uint64_t>(peek32()) >> (32u - n));
        pos_ += static_cast<std::size_t>(n);
        return v;
    }

    [[nodiscard]] bool bit() noexcept {
        return bits(1u) != 0u;
    }

    void align() noexcept {
        pos_ = (pos_ + 7u) & ~std::size_t{7};
    }

    /// Reads a whole byte (used by PPMd range coder).
    [[nodiscard]] Result<std::uint8_t> byte() {
        if (auto r = need(); !r) {
            return std::unexpected(r.error());
        }
        return static_cast<std::uint8_t>(bits(8u));
    }

    /// True if more bits were consumed than existed in the input stream.
    [[nodiscard]] bool overrun() const noexcept {
        return eof_ && pos_ > len_ * 8u;
    }

    /// Number of unread bits currently buffered (0 when overrun).
    [[nodiscard]] std::size_t bits_left() const noexcept {
        const std::size_t total_bits = len_ * 8u;
        return (total_bits > pos_) ? (total_bits - pos_) : 0u;
    }

    [[nodiscard]] std::size_t bit_pos() const noexcept { return pos_; }
    [[nodiscard]] bool is_eof() const noexcept { return eof_; }

private:
    [[nodiscard]] VoidResult fill() {
        if (eof_) {
            if ((pos_ >> 3u) > len_ + 24u) {
                return std::unexpected(make_error(ErrorCode::CorruptData, "RAR4 packed data ends early"));
            }
            return {};
        }

        const std::size_t keep_from = pos_ >> 3u;
        const std::size_t keep = (len_ > keep_from) ? (len_ - keep_from) : 0u;
        if (keep_from > 0u && keep_from <= len_) {
            if (keep > 0u) {
                std::memmove(buf_.data(), buf_.data() + keep_from, keep);
            }
            pos_ -= keep_from * 8u;
        } else if (keep_from > len_) {
            pos_ -= len_ * 8u;
        }
        len_ = keep;

        while (len_ < kCap) {
            auto r = src_.read(std::span<std::uint8_t>(buf_.data() + len_, kCap - len_));
            if (!r) {
                return std::unexpected(r.error());
            }
            if (*r == 0u) {
                eof_ = true;
                break;
            }
            len_ += *r;
        }
        std::fill_n(buf_.data() + len_, kPad, std::uint8_t{0});
        return {};
    }

    std::vector<std::uint8_t>& buf_;
    Rar4ByteSource& src_;
    std::size_t pos_ = 0;
    std::size_t len_ = 0;
    bool eof_ = false;
};

/// Canonical MSB-first Huffman decoder (max code length 15 bits) for RAR 1.5-4.x.
class Rar4Huff {
public:
    static constexpr std::size_t kMaxLen = 15;
    static constexpr std::uint32_t kLutBits = 10;
    static constexpr std::uint32_t kInvalid = 0xFFFFu;

    Rar4Huff() : lut_(std::size_t{1} << kLutBits, 0u) {}

    [[nodiscard]] static Result<Rar4Huff> build(std::span<const std::uint8_t> lengths) {
        if (lengths.size() > 4095u) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "RAR4 Huffman table too large"));
        }

        std::array<std::uint32_t, kMaxLen + 1> count{};
        for (std::uint8_t l : lengths) {
            const std::size_t clamped = std::min<std::size_t>(l, kMaxLen);
            ++count[clamped];
        }
        count[0] = 0u;

        std::int64_t space = std::int64_t{1} << kMaxLen;
        for (std::size_t len = 1; len <= kMaxLen; ++len) {
            space -= static_cast<std::int64_t>(count[len]) << (kMaxLen - len);
        }
        if (space < 0) {
            return std::unexpected(make_error(ErrorCode::CorruptData, "oversubscribed RAR4 Huffman table"));
        }

        Rar4Huff h;
        std::array<std::uint32_t, kMaxLen + 1> next{};
        std::uint32_t code = 0u;
        std::uint16_t idx = 0u;
        for (std::size_t len = 1; len <= kMaxLen; ++len) {
            next[len] = code;
            h.first_[len] = code << (kMaxLen - len);
            h.index_[len] = idx;
            idx = static_cast<std::uint16_t>(idx + count[len]);
            code = (code + count[len]) << 1u;
        }
        h.first_[kMaxLen + 1] = std::uint32_t{1} << kMaxLen;
        h.index_[kMaxLen + 1] = idx;
        h.symbols_.resize(idx);

        auto slot = h.index_;
        for (std::size_t sym = 0; sym < lengths.size(); ++sym) {
            const std::size_t len = lengths[sym];
            if (len == 0u || len > kMaxLen) {
                continue;
            }
            h.symbols_[slot[len]++] = static_cast<std::uint16_t>(sym);
            const std::uint32_t c = next[len]++;
            if (len <= kLutBits) {
                const std::uint32_t shift = kLutBits - static_cast<std::uint32_t>(len);
                const std::size_t start = static_cast<std::size_t>(c << shift);
                const std::size_t span_len = std::size_t{1} << shift;
                const auto entry = static_cast<std::uint16_t>(
                    (static_cast<std::uint16_t>(sym) << 4u) | static_cast<std::uint16_t>(len));
                std::fill_n(h.lut_.data() + start, span_len, entry);
            }
        }
        return h;
    }

    [[nodiscard]] std::uint32_t decode(Rar4BitInput& inp) const noexcept {
        const std::uint32_t v = inp.peek32() >> 17u; // 15-bit MSB-aligned code
        const std::uint16_t e = lut_[static_cast<std::size_t>(v >> (kMaxLen - kLutBits))];
        if (e != 0u) {
            inp.skip(static_cast<std::uint32_t>(e & 15u));
            return static_cast<std::uint32_t>(e >> 4u);
        }
        return decode_long(inp, v);
    }

private:
    [[nodiscard]] std::uint32_t decode_long(Rar4BitInput& inp, std::uint32_t v) const noexcept {
        for (std::size_t len = kLutBits + 1u; len <= kMaxLen; ++len) {
            const std::uint32_t count = static_cast<std::uint32_t>(index_[len + 1] - index_[len]);
            const std::uint32_t span = count << (kMaxLen - len);
            if (v >= first_[len] && (v - first_[len]) < span) {
                const std::size_t i = static_cast<std::size_t>(index_[len]) +
                                      static_cast<std::size_t>((v - first_[len]) >> (kMaxLen - len));
                inp.skip(static_cast<std::uint32_t>(len));
                return static_cast<std::uint32_t>(symbols_[i]);
            }
        }
        return kInvalid;
    }

    std::vector<std::uint16_t> lut_;
    std::array<std::uint32_t, kMaxLen + 2> first_{};
    std::array<std::uint16_t, kMaxLen + 2> index_{};
    std::vector<std::uint16_t> symbols_;
};

} // namespace unrarun::detail::rar4

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

struct VintResult {
    std::uint64_t value = 0;
    std::size_t bytes_read = 0;
};

/// Decodes a RAR5 little-endian 7-bit-per-byte variable-length integer (at most 10 bytes).
[[nodiscard]] inline Result<VintResult> decode_vint(std::span<const std::byte> data) {
    std::uint64_t value = 0;
    unsigned shift = 0;
    const std::size_t limit = data.size() < 10 ? data.size() : 10;

    for (std::size_t i = 0; i < limit; ++i) {
        const auto b = std::to_integer<std::uint8_t>(data[i]);
        const std::uint64_t payload = b & 0x7Fu;
        if (i == 9 && payload > 1u) {
            return std::unexpected(make_error(ErrorCode::CorruptHeader, "vint overflows uint64_t"));
        }
        value |= (payload << shift);
        if ((b & 0x80u) == 0u) {
            return VintResult{value, i + 1};
        }
        shift += 7u;
    }

    if (data.size() < 10) {
        return std::unexpected(make_error(ErrorCode::UnexpectedEof, "truncated vint"));
    }
    return std::unexpected(make_error(ErrorCode::CorruptHeader, "vint exceeds 10 bytes"));
}

/// Convenience slice cursor for parsing RAR5 headers.
class ByteCursor {
public:
    explicit ByteCursor(std::span<const std::byte> data) noexcept : data_(data) {}

    [[nodiscard]] std::size_t remaining() const noexcept { return data_.size() - pos_; }
    [[nodiscard]] std::size_t position() const noexcept { return pos_; }
    [[nodiscard]] bool eof() const noexcept { return pos_ >= data_.size(); }

    [[nodiscard]] Result<std::uint8_t> read_u8() {
        if (remaining() < 1) {
            return std::unexpected(make_error(ErrorCode::UnexpectedEof, "unexpected EOF reading u8"));
        }
        return std::to_integer<std::uint8_t>(data_[pos_++]);
    }

    [[nodiscard]] Result<std::uint32_t> read_le32() {
        if (remaining() < 4) {
            return std::unexpected(make_error(ErrorCode::UnexpectedEof, "unexpected EOF reading u32"));
        }
        const std::byte* p = data_.data() + pos_;
        pos_ += 4;
        const auto b0 = static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[0]));
        const auto b1 = static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[1]));
        const auto b2 = static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[2]));
        const auto b3 = static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[3]));
        return b0 | (b1 << 8u) | (b2 << 16u) | (b3 << 24u);
    }

    [[nodiscard]] Result<std::uint64_t> read_le64() {
        auto lo = read_le32();
        if (!lo) return std::unexpected(lo.error());
        auto hi = read_le32();
        if (!hi) return std::unexpected(hi.error());
        return static_cast<std::uint64_t>(*lo) | (static_cast<std::uint64_t>(*hi) << 32u);
    }

    [[nodiscard]] Result<std::uint64_t> read_vint() {
        auto res = decode_vint(data_.subspan(pos_));
        if (!res) {
            return std::unexpected(res.error());
        }
        pos_ += res->bytes_read;
        return res->value;
    }

    [[nodiscard]] Result<std::span<const std::byte>> read_bytes(std::size_t n) {
        if (remaining() < n) {
            return std::unexpected(make_error(ErrorCode::UnexpectedEof, "unexpected EOF reading byte slice"));
        }
        auto slice = data_.subspan(pos_, n);
        pos_ += n;
        return slice;
    }

    [[nodiscard]] VoidResult skip(std::size_t n) {
        if (remaining() < n) {
            return std::unexpected(make_error(ErrorCode::UnexpectedEof, "unexpected EOF skipping bytes"));
        }
        pos_ += n;
        return {};
    }

private:
    std::span<const std::byte> data_;
    std::size_t pos_ = 0;
};

} // namespace unrarun::detail

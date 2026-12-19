// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/window.hpp"

#include <algorithm>
#include <cstring>

namespace unrarun::detail {

VoidResult SlidingWindow::init(std::size_t capacity, std::uint64_t max_allowed_bytes) {
    if (capacity == 0) {
        return std::unexpected(make_error(ErrorCode::CorruptHeader, "dictionary capacity cannot be zero"));
    }
    if (static_cast<std::uint64_t>(capacity) > max_allowed_bytes) {
        return std::unexpected(make_error(ErrorCode::LimitExceeded, "dictionary size exceeds DecodeLimits"));
    }
    buf_.assign(capacity, 0u);
    pos_ = 0;
    total_written_ = 0;
    return {};
}

void SlidingWindow::reset() noexcept {
    std::fill(buf_.begin(), buf_.end(), std::uint8_t{0});
    pos_ = 0;
    total_written_ = 0;
}

VoidResult SlidingWindow::copy_match(std::uint64_t distance, std::size_t length) noexcept {
    const std::size_t cap = buf_.size();
    if (distance == 0 || distance > cap) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "LZ match distance out of window range"));
    }
    if (length == 0) {
        return {};
    }

    const std::size_t dist = static_cast<std::size_t>(distance);
    std::size_t src = (pos_ >= dist) ? (pos_ - dist) : (cap - (dist - pos_));
    std::size_t dst = pos_;
    std::size_t rem = length;

    // Fast path: non-overlapping contiguous region without wrap-around.
    if (dist >= rem && src + rem <= cap && dst + rem <= cap) {
        std::memcpy(buf_.data() + dst, buf_.data() + src, rem);
        pos_ = dst + rem;
        if (pos_ == cap) {
            pos_ = 0;
        }
        total_written_ += length;
        return {};
    }

    // Fast path: single-byte RLE (distance == 1).
    if (dist == 1) {
        const std::uint8_t fill_byte = buf_[src];
        while (rem > 0) {
            const std::size_t chunk = std::min(rem, cap - dst);
            std::memset(buf_.data() + dst, fill_byte, chunk);
            dst += chunk;
            if (dst == cap) {
                dst = 0;
            }
            rem -= chunk;
        }
        pos_ = dst;
        total_written_ += length;
        return {};
    }

    // General path (handles overlap and ring wrap-around safely).
    while (rem > 0) {
        buf_[dst] = buf_[src];
        ++dst;
        if (dst == cap) {
            dst = 0;
        }
        ++src;
        if (src == cap) {
            src = 0;
        }
        --rem;
    }

    pos_ = dst;
    total_written_ += length;
    return {};
}

VoidResult SlidingWindow::read_range(std::uint64_t start_total_offset, std::span<std::uint8_t> out) const noexcept {
    const std::size_t cap = buf_.size();
    if (out.empty()) {
        return {};
    }
    if (start_total_offset > total_written_ || out.size() > total_written_ - start_total_offset) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "window read range exceeds written bytes"));
    }
    if (total_written_ - start_total_offset > cap) {
        return std::unexpected(make_error(ErrorCode::CorruptData, "window read range already overwritten"));
    }

    const std::size_t back = static_cast<std::size_t>(total_written_ - start_total_offset);
    std::size_t src = (pos_ >= back) ? (pos_ - back) : (cap - (back - pos_));
    std::size_t rem = out.size();
    std::size_t dst_off = 0;
    while (rem > 0) {
        const std::size_t chunk = std::min(rem, cap - src);
        std::memcpy(out.data() + dst_off, buf_.data() + src, chunk);
        dst_off += chunk;
        rem -= chunk;
        src += chunk;
        if (src == cap) {
            src = 0;
        }
    }
    return {};
}

} // namespace unrarun::detail

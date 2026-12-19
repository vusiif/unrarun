// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace unrarun::detail {

/// Bounded circular sliding window for LZSS decompression.
/// Supports arbitrary dictionary sizes (not restricted to powers of two, e.g., RAR7 intermediate sizes).
class SlidingWindow {
public:
    SlidingWindow() = default;

    [[nodiscard]] VoidResult init(std::size_t capacity, std::uint64_t max_allowed_bytes);
    void reset() noexcept;

    [[nodiscard]] std::size_t capacity() const noexcept { return buf_.size(); }
    [[nodiscard]] std::uint64_t total_written() const noexcept { return total_written_; }
    [[nodiscard]] std::size_t write_pos() const noexcept { return pos_; }

    inline void push_byte(std::uint8_t b) noexcept {
        buf_[pos_] = b;
        ++pos_;
        if (pos_ == buf_.size()) {
            pos_ = 0;
        }
        ++total_written_;
    }

    /// Copies `length` bytes from `distance` bytes behind the current write position.
    /// Supports overlapping (RLE) matches where `distance < length`.
    /// Note: RAR5 permits distance > total_written (reads zero-initialized window bytes).
    [[nodiscard]] VoidResult copy_match(std::uint64_t distance, std::size_t length) noexcept;

    /// Copies the slice `[start_total_offset, start_total_offset + len)` from the window into `out`.
    /// Caller must guarantee the range has not been overwritten yet.
    [[nodiscard]] VoidResult read_range(std::uint64_t start_total_offset, std::span<std::uint8_t> out) const noexcept;

    /// Direct read-only view of the underlying ring buffer.
    [[nodiscard]] std::span<const std::uint8_t> raw_buffer() const noexcept { return buf_; }

private:
    std::vector<std::uint8_t> buf_;
    std::size_t pos_ = 0;
    std::uint64_t total_written_ = 0;
};

} // namespace unrarun::detail

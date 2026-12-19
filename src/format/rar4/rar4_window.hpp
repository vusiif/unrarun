// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace unrarun::detail::rar4 {

/// Power-of-two ring sliding window (64 KiB .. 4 MiB) shared by RAR 1.5-4.x decoders.
class Rar4Window {
public:
    static constexpr std::size_t kMinWindow = std::size_t{64} << 10;
    static constexpr std::size_t kMaxWindow = std::size_t{4} << 20;

    /// Ensures the ring window is at least `min(total, kMaxWindow)` rounded up to a power of two
    /// (clamped to `[kMinWindow, kMaxWindow]`), respecting `max_dictionary_bytes`.
    /// Existing window contents are preserved if the current allocation is already large enough.
    [[nodiscard]] VoidResult reserve(std::uint64_t total, std::uint64_t max_dictionary_bytes) {
        const auto clamped_total = static_cast<std::size_t>(
            std::min<std::uint64_t>(total, static_cast<std::uint64_t>(kMaxWindow)));
        std::size_t want = std::bit_ceil(std::max<std::size_t>(clamped_total, kMinWindow));
        want = std::clamp(want, kMinWindow, kMaxWindow);

        if (max_dictionary_bytes > 0u && want > max_dictionary_bytes) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "RAR4 dictionary window exceeds configured max_dictionary_bytes"));
        }
        if (buf_.size() < want) {
            buf_.assign(want, 0u);
            mask_ = want - 1u;
            pos_ = 0u;
            written_ = 0u;
        }
        return {};
    }

    void reset() noexcept {
        pos_ = 0u;
        written_ = 0u;
    }

    void clear_contents() noexcept {
        std::fill(buf_.begin(), buf_.end(), std::uint8_t{0});
        pos_ = 0u;
        written_ = 0u;
    }

    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] std::uint64_t pos() const noexcept { return pos_; }
    [[nodiscard]] std::uint64_t written() const noexcept { return written_; }
    void set_written(std::uint64_t w) noexcept { written_ = w; }

    void put(std::uint8_t b) noexcept {
        buf_[static_cast<std::size_t>(pos_) & mask_] = b;
        ++pos_;
    }

    /// Appends `len` bytes from `dist` bytes back.
    /// Returns false if `dist` is zero, exceeds window size, or reaches before start of stream.
    [[nodiscard]] bool copy(std::size_t dist, std::size_t len) noexcept {
        const std::size_t sz = buf_.size();
        if (dist == 0u || dist > sz || static_cast<std::uint64_t>(dist) > pos_) {
            return false;
        }
        const std::size_t d = static_cast<std::size_t>(pos_) & mask_;
        const std::size_t s = (d - dist) & mask_;
        if (len <= sz && d + len <= sz && s + len <= sz) {
            if (s + len <= d) {
                std::memcpy(buf_.data() + d, buf_.data() + s, len);
            } else if (s > d) {
                std::memmove(buf_.data() + d, buf_.data() + s, len);
            } else if (dist == 1u) {
                std::fill_n(buf_.data() + d, len, buf_[s]);
            } else {
                // Overlapping RLE copy: repeat period is `dist`, double in place.
                std::size_t done = std::min(dist, len);
                std::memmove(buf_.data() + d, buf_.data() + s, done);
                while (done < len) {
                    const std::size_t n = std::min(done, len - done);
                    std::memcpy(buf_.data() + d + done, buf_.data() + d, n);
                    done += n;
                }
            }
        } else {
            for (std::size_t i = 0; i < len; ++i) {
                buf_[(d + i) & mask_] = buf_[(s + i) & mask_];
            }
        }
        pos_ += static_cast<std::uint64_t>(len);
        return true;
    }

    /// Emits bytes in `[from, to)` (absolute window positions) in contiguous slices to `out`.
    template <typename Fn>
    [[nodiscard]] VoidResult emit(std::uint64_t from, std::uint64_t to, Fn&& out) const {
        std::uint64_t p = from;
        while (p < to) {
            const std::size_t i = static_cast<std::size_t>(p) & mask_;
            const std::size_t n = static_cast<std::size_t>(
                std::min<std::uint64_t>(to - p, static_cast<std::uint64_t>(buf_.size() - i)));
            if (auto r = out(std::span<const std::uint8_t>(buf_.data() + i, n)); !r) {
                return r;
            }
            p += static_cast<std::uint64_t>(n);
        }
        return {};
    }

    /// Appends bytes in `[from, to)` into `dst`.
    void gather(std::uint64_t from, std::uint64_t to, std::vector<std::uint8_t>& dst) const {
        std::uint64_t p = from;
        while (p < to) {
            const std::size_t i = static_cast<std::size_t>(p) & mask_;
            const std::size_t n = static_cast<std::size_t>(
                std::min<std::uint64_t>(to - p, static_cast<std::uint64_t>(buf_.size() - i)));
            dst.insert(dst.end(), buf_.data() + i, buf_.data() + i + n);
            p += static_cast<std::uint64_t>(n);
        }
    }

private:
    std::vector<std::uint8_t> buf_;
    std::size_t mask_ = 0;
    std::uint64_t pos_ = 0;
    std::uint64_t written_ = 0;
};

} // namespace unrarun::detail::rar4

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <type_traits>

namespace unrarun::detail {

/// Overwrites memory in a way resistant to compiler dead-store elimination.
inline void secure_zero(void* ptr, std::size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }
    auto* volatile p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0u;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

template <typename T>
    requires std::is_trivially_copyable_v<T>
inline void secure_zero(std::span<T> buf) noexcept {
    secure_zero(buf.data(), buf.size_bytes());
}

inline void secure_wipe(std::string& s) noexcept {
    if (!s.empty()) {
        secure_zero(s.data(), s.size());
        s.clear();
    }
}

/// Constant-time equality check for equal-length byte buffers.
[[nodiscard]] inline bool constant_time_equal(
    std::span<const std::uint8_t> a,
    std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    std::uint8_t diff = 0u;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    volatile std::uint8_t vdiff = diff;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    return vdiff == 0u;
}

} // namespace unrarun::detail

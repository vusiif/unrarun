// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// Updates a running IEEE 802.3 CRC-32 value (pass 0 initially; returns finalized CRC-32).
[[nodiscard]] std::uint32_t crc32_update(std::uint32_t current_crc, std::span<const std::uint8_t> data) noexcept;

[[nodiscard]] inline std::uint32_t crc32_update(std::uint32_t current_crc, std::span<const std::byte> data) noexcept {
    return crc32_update(
        current_crc,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
}

[[nodiscard]] inline std::uint32_t crc32_bytes(std::span<const std::byte> data) noexcept {
    return crc32_update(0u, data);
}

[[nodiscard]] inline std::uint32_t crc32_bytes(std::span<const std::uint8_t> data) noexcept {
    return crc32_update(0u, data);
}

} // namespace unrarun::detail

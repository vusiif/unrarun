// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace unrarun::detail {

[[nodiscard]] inline std::uint16_t read_le16(const std::byte* p) noexcept {
    const auto b0 = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(p[0]));
    const auto b1 = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(p[1]));
    return static_cast<std::uint16_t>(b0 | (b1 << 8u));
}

[[nodiscard]] inline std::uint32_t read_le32(const std::byte* p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    return v;
}

[[nodiscard]] inline std::uint64_t read_le64(const std::byte* p) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    return v;
}

[[nodiscard]] inline std::uint32_t read_be32(const std::byte* p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    return v;
}

[[nodiscard]] inline std::uint64_t read_be64(const std::byte* p) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    return v;
}

inline void write_le32(std::byte* p, std::uint32_t v) noexcept {
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

inline void write_le64(std::byte* p, std::uint64_t v) noexcept {
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

inline void write_be32(std::byte* p, std::uint32_t v) noexcept {
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

inline void write_be64(std::byte* p, std::uint64_t v) noexcept {
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

[[nodiscard]] inline std::uint32_t read_le32_u8(const std::uint8_t* p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    return v;
}

[[nodiscard]] inline std::uint32_t read_be32_u8(const std::uint8_t* p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    return v;
}

[[nodiscard]] inline std::uint64_t read_be64_u8(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    return v;
}

inline void write_le32_u8(std::uint8_t* p, std::uint32_t v) noexcept {
    if constexpr (std::endian::native == std::endian::big) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

inline void write_be32_u8(std::uint8_t* p, std::uint32_t v) noexcept {
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

inline void write_be64_u8(std::uint8_t* p, std::uint64_t v) noexcept {
    if constexpr (std::endian::native == std::endian::little) {
        v = std::byteswap(v);
    }
    std::memcpy(p, &v, sizeof(v));
}

} // namespace unrarun::detail

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

class Sha256 {
public:
    Sha256() noexcept;

    void reset() noexcept;
    void update(std::span<const std::uint8_t> data) noexcept;
    [[nodiscard]] std::array<std::uint8_t, 32> finalize() const noexcept;

    [[nodiscard]] static std::array<std::uint8_t, 32> digest(std::span<const std::uint8_t> data) noexcept;

private:
    void compress(const std::uint8_t block[64]) noexcept;

    std::array<std::uint32_t, 8> state_{};
    std::uint64_t total_bytes_ = 0;
    std::array<std::uint8_t, 64> buf_{};
    std::size_t buf_len_ = 0;
};

/// Pre-keyed HMAC-SHA256 state for fast repeated MACs (e.g., PBKDF2 iterations).
class HmacSha256 {
public:
    explicit HmacSha256(std::span<const std::uint8_t> key) noexcept;

    [[nodiscard]] std::array<std::uint8_t, 32> mac(std::span<const std::uint8_t> data) const noexcept;

private:
    Sha256 inner_base_;
    Sha256 outer_base_;
};

[[nodiscard]] std::array<std::uint8_t, 32> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data) noexcept;

void pbkdf2_hmac_sha256(
    std::span<const std::uint8_t> password,
    std::span<const std::uint8_t> salt,
    std::uint32_t iterations,
    std::span<std::uint8_t> out) noexcept;

} // namespace unrarun::detail

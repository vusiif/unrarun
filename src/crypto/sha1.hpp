// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// FIPS 180-4 SHA-1 hasher with RAR4 block-rewrite helper (pure standard C++23).
class Sha1 {
public:
    static constexpr std::size_t kDigestBytes = 20;
    static constexpr std::size_t kBlockBytes = 64;

    Sha1() noexcept;
    ~Sha1() noexcept;
    Sha1(const Sha1&) noexcept = default;
    Sha1& operator=(const Sha1&) noexcept = default;
    Sha1(Sha1&&) noexcept = default;
    Sha1& operator=(Sha1&&) noexcept = default;

    void reset() noexcept;
    void update(std::span<const std::uint8_t> data) noexcept;
    [[nodiscard]] std::array<std::uint8_t, kDigestBytes> finalize() const noexcept;

    [[nodiscard]] static std::array<std::uint8_t, kDigestBytes> digest(
        std::span<const std::uint8_t> data) noexcept;

    /// Replaces a 64-byte block with the last 16 words (w[64..79]) of its SHA-1 message
    /// schedule written in little-endian byte order. Reproduces RAR 3.x/4.x's buffer
    /// mutation quirk for key material of 64 bytes or more.
    static void rar4_rewrite_block(std::span<std::uint8_t, kBlockBytes> block) noexcept;

private:
    void compress(const std::uint8_t block[kBlockBytes]) noexcept;

    std::array<std::uint32_t, 5> state_{};
    std::uint64_t total_bytes_ = 0;
    std::array<std::uint8_t, kBlockBytes> buf_{};
    std::size_t buf_len_ = 0;
};

} // namespace unrarun::detail

// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// FIPS 197 AES-128 block and CBC decryptor (pure standard C++23).
class Aes128Decryptor {
public:
    static constexpr std::size_t kKeyBytes = 16;
    static constexpr std::size_t kBlockBytes = 16;

    explicit Aes128Decryptor(std::span<const std::uint8_t, kKeyBytes> key) noexcept;
    ~Aes128Decryptor() noexcept;
    Aes128Decryptor(const Aes128Decryptor&) noexcept = default;
    Aes128Decryptor& operator=(const Aes128Decryptor&) noexcept = default;
    Aes128Decryptor(Aes128Decryptor&& other) noexcept;
    Aes128Decryptor& operator=(Aes128Decryptor&& other) noexcept;

    void decrypt_block(
        std::span<const std::uint8_t, kBlockBytes> in,
        std::span<std::uint8_t, kBlockBytes> out) const noexcept;

    /// Decrypts whole 16-byte blocks in place using CBC mode, updating `iv` to the last ciphertext block.
    /// `data.size()` must be a multiple of 16.
    void decrypt_cbc_inplace(
        std::span<std::uint8_t, kBlockBytes> iv,
        std::span<std::uint8_t> data) const noexcept;

private:
    // 11 round keys (initial + 10 rounds) x 16 bytes
    std::array<std::array<std::uint8_t, 16>, 11> round_keys_{};
};

} // namespace unrarun::detail

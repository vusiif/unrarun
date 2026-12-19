// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// FIPS 197 AES-256 block and CBC decryptor (pure standard C++23).
class Aes256Decryptor {
public:
    static constexpr std::size_t kKeyBytes = 32;
    static constexpr std::size_t kBlockBytes = 16;

    explicit Aes256Decryptor(std::span<const std::uint8_t, kKeyBytes> key) noexcept;
    ~Aes256Decryptor() noexcept;
    Aes256Decryptor(const Aes256Decryptor&) noexcept = default;
    Aes256Decryptor& operator=(const Aes256Decryptor&) noexcept = default;
    Aes256Decryptor(Aes256Decryptor&& other) noexcept;
    Aes256Decryptor& operator=(Aes256Decryptor&& other) noexcept;

    void decrypt_block(
        std::span<const std::uint8_t, kBlockBytes> in,
        std::span<std::uint8_t, kBlockBytes> out) const noexcept;

    /// Decrypts whole 16-byte blocks in place using CBC mode, updating `iv` to the last ciphertext block.
    /// `data.size()` must be a multiple of 16.
    void decrypt_cbc_inplace(
        std::span<std::uint8_t, kBlockBytes> iv,
        std::span<std::uint8_t> data) const noexcept;

private:
    // 15 round keys (initial + 14 rounds) x 16 bytes
    std::array<std::array<std::uint8_t, 16>, 15> round_keys_{};
};

} // namespace unrarun::detail

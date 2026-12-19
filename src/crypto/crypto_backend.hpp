// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

struct Rar5DerivedKeys {
    std::array<std::uint8_t, 32> aes_key{};
    std::array<std::uint8_t, 32> hash_key{};
    std::array<std::uint8_t, 8> password_check{};
};

/// Minimal internal cryptographic backend abstraction.
/// Default implementation is zero-dependency portable C++23; allows dropping in
/// SIMD (AES-NI / SHA-NI) or external crypto providers without changing format code.
class CryptoBackend {
public:
    virtual ~CryptoBackend() = default;

    [[nodiscard]] virtual std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual std::array<std::uint8_t, 32> sha256(
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual std::array<std::uint8_t, 32> hmac_sha256(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual Result<Rar5DerivedKeys> derive_rar5_keys(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log) const = 0;

    virtual void aes256_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 32> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept = 0;
};

[[nodiscard]] const CryptoBackend& default_crypto_backend() noexcept;

} // namespace unrarun::detail

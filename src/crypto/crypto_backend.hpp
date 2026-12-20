// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto/secure_zero.hpp"

#include <unrarun/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace unrarun::detail {

struct Rar5DerivedKeys {
    std::array<std::uint8_t, 32> aes_key{};
    std::array<std::uint8_t, 32> hash_key{};
    std::array<std::uint8_t, 8> password_check{};

    Rar5DerivedKeys() noexcept = default;
    ~Rar5DerivedKeys() noexcept {
        secure_zero(aes_key.data(), aes_key.size());
        secure_zero(hash_key.data(), hash_key.size());
        secure_zero(password_check.data(), password_check.size());
    }
    Rar5DerivedKeys(const Rar5DerivedKeys&) noexcept = default;
    Rar5DerivedKeys& operator=(const Rar5DerivedKeys&) noexcept = default;
    Rar5DerivedKeys(Rar5DerivedKeys&& other) noexcept
        : aes_key(other.aes_key),
          hash_key(other.hash_key),
          password_check(other.password_check) {
        secure_zero(other.aes_key.data(), other.aes_key.size());
        secure_zero(other.hash_key.data(), other.hash_key.size());
        secure_zero(other.password_check.data(), other.password_check.size());
    }
    Rar5DerivedKeys& operator=(Rar5DerivedKeys&& other) noexcept {
        if (this != &other) {
            aes_key = other.aes_key;
            hash_key = other.hash_key;
            password_check = other.password_check;
            secure_zero(other.aes_key.data(), other.aes_key.size());
            secure_zero(other.hash_key.data(), other.hash_key.size());
            secure_zero(other.password_check.data(), other.password_check.size());
        }
        return *this;
    }
};

struct Rar4DerivedKeys {
    std::array<std::uint8_t, 16> aes_key{};
    std::array<std::uint8_t, 16> iv{};

    Rar4DerivedKeys() noexcept = default;
    ~Rar4DerivedKeys() noexcept {
        secure_zero(aes_key.data(), aes_key.size());
        secure_zero(iv.data(), iv.size());
    }
    Rar4DerivedKeys(const Rar4DerivedKeys&) noexcept = default;
    Rar4DerivedKeys& operator=(const Rar4DerivedKeys&) noexcept = default;
    Rar4DerivedKeys(Rar4DerivedKeys&& other) noexcept
        : aes_key(other.aes_key),
          iv(other.iv) {
        secure_zero(other.aes_key.data(), other.aes_key.size());
        secure_zero(other.iv.data(), other.iv.size());
    }
    Rar4DerivedKeys& operator=(Rar4DerivedKeys&& other) noexcept {
        if (this != &other) {
            aes_key = other.aes_key;
            iv = other.iv;
            secure_zero(other.aes_key.data(), other.aes_key.size());
            secure_zero(other.iv.data(), other.iv.size());
        }
        return *this;
    }
};

/// Clamps a RAR5 password to at most 127 Unicode scalar values when valid UTF-8,
/// or to at most 127 bytes otherwise.
[[nodiscard]] std::span<const std::uint8_t> clamp_rar5_password(
    std::span<const std::uint8_t> password) noexcept;

/// Encodes a RAR4 password (UTF-8, replacing ill-formed subsequences with U+FFFD)
/// into UTF-16LE, clamped to at most 127 Unicode scalar values.
/// Returns the number of bytes written to `out`.
[[nodiscard]] std::size_t encode_rar4_password_utf16le(
    std::span<const std::uint8_t> password_utf8,
    std::span<std::uint8_t, 127u * 4u> out) noexcept;

/// Minimal internal cryptographic backend abstraction.
/// Default implementation is zero-dependency portable C++23; allows dropping in
/// SIMD (AES-NI / SHA-NI) or external crypto providers without changing format code.
class CryptoBackend {
public:
    virtual ~CryptoBackend() = default;

    [[nodiscard]] virtual std::string_view name() const noexcept = 0;

    [[nodiscard]] virtual std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual std::array<std::uint8_t, 20> sha1(
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual std::array<std::uint8_t, 32> sha256(
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual std::array<std::uint8_t, 32> hmac_sha256(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> data) const noexcept = 0;

    [[nodiscard]] virtual Rar4DerivedKeys derive_rar4_keys(
        std::span<const std::uint8_t> password_utf8,
        std::span<const std::uint8_t, 8> salt) const noexcept = 0;

    [[nodiscard]] virtual Result<Rar5DerivedKeys> derive_rar5_keys(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log) const = 0;

    virtual void aes128_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 16> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept = 0;

    virtual void aes256_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 32> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept = 0;
};

[[nodiscard]] const CryptoBackend& portable_crypto_backend() noexcept;
[[nodiscard]] const CryptoBackend& default_crypto_backend() noexcept;

} // namespace unrarun::detail

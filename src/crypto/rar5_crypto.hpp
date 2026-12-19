// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto/crypto_backend.hpp"
#include "crypto/secure_zero.hpp"

#include <unrarun/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace unrarun::detail {

struct Rar5EncryptParams {
    std::uint8_t kdf_log = 0;
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 16> iv{}; // File encryption IV (unused for header-level params)
    std::optional<std::array<std::uint8_t, 12>> password_check;
    bool tweaked_checksums = false;
};

/// Verifies derived RAR5 keys against a 12-byte stored password check field.
/// Returns true if it matches OR if the stored check is all-zero / self-inconsistent
/// (per RAR5 specification, invalid check values cannot reject a password).
[[nodiscard]] bool rar5_password_check_matches(
    const CryptoBackend& backend,
    const Rar5DerivedKeys& keys,
    std::span<const std::uint8_t, 12> stored_check) noexcept;

[[nodiscard]] std::uint32_t rar5_tweak_crc32(
    const CryptoBackend& backend,
    const Rar5DerivedKeys& keys,
    std::uint32_t raw_crc32) noexcept;

[[nodiscard]] std::array<std::uint8_t, 32> rar5_tweak_blake2sp(
    const CryptoBackend& backend,
    const Rar5DerivedKeys& keys,
    std::span<const std::uint8_t, 32> raw_digest) noexcept;

/// Thread-safe cache of derived RAR5 keys keyed by (password, salt, kdf_log).
class Rar5KdfCache {
public:
    explicit Rar5KdfCache(const CryptoBackend& backend = default_crypto_backend()) noexcept;
    ~Rar5KdfCache() noexcept;

    Rar5KdfCache(const Rar5KdfCache&) = delete;
    Rar5KdfCache& operator=(const Rar5KdfCache&) = delete;
    Rar5KdfCache(Rar5KdfCache&&) = delete;
    Rar5KdfCache& operator=(Rar5KdfCache&&) = delete;

    [[nodiscard]] Result<Rar5DerivedKeys> get_or_derive(
        std::string_view password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log);

    [[nodiscard]] std::size_t size() const;
    void clear();

private:
    struct Entry {
        std::array<std::uint8_t, 32> password_tag{};
        std::array<std::uint8_t, 16> salt{};
        std::uint8_t kdf_log = 0;
        Rar5DerivedKeys keys{};

        Entry() noexcept = default;
        ~Entry() noexcept {
            secure_zero(password_tag.data(), password_tag.size());
            secure_zero(salt.data(), salt.size());
        }
        Entry(const Entry&) noexcept = default;
        Entry& operator=(const Entry&) noexcept = default;
        Entry(Entry&& other) noexcept
            : password_tag(other.password_tag),
              salt(other.salt),
              kdf_log(other.kdf_log),
              keys(std::move(other.keys)) {
            secure_zero(other.password_tag.data(), other.password_tag.size());
            secure_zero(other.salt.data(), other.salt.size());
        }
        Entry& operator=(Entry&& other) noexcept {
            if (this != &other) {
                password_tag = other.password_tag;
                salt = other.salt;
                kdf_log = other.kdf_log;
                keys = std::move(other.keys);
                secure_zero(other.password_tag.data(), other.password_tag.size());
                secure_zero(other.salt.data(), other.salt.size());
            }
            return *this;
        }
    };

    const CryptoBackend* backend_ = nullptr;
    std::array<std::uint8_t, 32> cache_key_{};
    mutable std::mutex mutex_;
    std::vector<Entry> entries_;
};

} // namespace unrarun::detail

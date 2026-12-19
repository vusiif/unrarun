// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "crypto/crypto_backend.hpp"
#include "crypto/secure_zero.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace unrarun::detail {

/// Thread-safe HMAC-SHA256 tagged LRU cache of derived RAR4 keys keyed by (password, 8-byte salt).
class Rar4KdfCache {
public:
    explicit Rar4KdfCache(const CryptoBackend& backend = default_crypto_backend()) noexcept;
    ~Rar4KdfCache() noexcept;

    Rar4KdfCache(const Rar4KdfCache&) = delete;
    Rar4KdfCache& operator=(const Rar4KdfCache&) = delete;
    Rar4KdfCache(Rar4KdfCache&&) = delete;
    Rar4KdfCache& operator=(Rar4KdfCache&&) = delete;

    [[nodiscard]] Rar4DerivedKeys get_or_derive(
        std::string_view password,
        std::span<const std::uint8_t, 8> salt);

    [[nodiscard]] std::size_t size() const;
    void clear();

private:
    struct Entry {
        std::array<std::uint8_t, 32> password_tag{};
        std::array<std::uint8_t, 8> salt{};
        Rar4DerivedKeys keys{};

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
              keys(std::move(other.keys)) {
            secure_zero(other.password_tag.data(), other.password_tag.size());
            secure_zero(other.salt.data(), other.salt.size());
        }
        Entry& operator=(Entry&& other) noexcept {
            if (this != &other) {
                password_tag = other.password_tag;
                salt = other.salt;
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

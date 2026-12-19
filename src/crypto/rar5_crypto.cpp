// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/rar5_crypto.hpp"

#include "core/endian.hpp"

#include <algorithm>
#include <cstring>

namespace unrarun::detail {

bool rar5_password_check_matches(
    const CryptoBackend& backend,
    const Rar5DerivedKeys& keys,
    std::span<const std::uint8_t, 12> stored_check) noexcept {
    bool all_zero = true;
    for (std::size_t i = 0; i < 8; ++i) {
        if (stored_check[i] != 0u) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        return true;
    }

    const auto check_hash = backend.sha256(stored_check.first<8>());
    if (std::memcmp(check_hash.data(), stored_check.data() + 8, 4) != 0) {
        return true;
    }
    return std::memcmp(stored_check.data(), keys.password_check.data(), 8) == 0;
}

std::uint32_t rar5_tweak_crc32(
    const CryptoBackend& backend,
    const Rar5DerivedKeys& keys,
    std::uint32_t raw_crc32) noexcept {
    std::array<std::uint8_t, 4> le_crc{};
    write_le32_u8(le_crc.data(), raw_crc32);
    const auto mac = backend.hmac_sha256(keys.hash_key, le_crc);
    std::uint32_t folded = 0;
    for (std::size_t i = 0; i < 32; i += 4) {
        folded ^= read_le32_u8(mac.data() + i);
    }
    return folded;
}

std::array<std::uint8_t, 32> rar5_tweak_blake2sp(
    const CryptoBackend& backend,
    const Rar5DerivedKeys& keys,
    std::span<const std::uint8_t, 32> raw_digest) noexcept {
    return backend.hmac_sha256(keys.hash_key, raw_digest);
}

Result<Rar5DerivedKeys> Rar5KdfCache::get_or_derive(
    std::string_view password,
    std::span<const std::uint8_t, 16> salt,
    std::uint8_t kdf_log,
    std::uint8_t max_kdf_log) {
    {
        std::lock_guard lock(mutex_);
        for (const auto& e : entries_) {
            if (e.kdf_log == kdf_log &&
                e.password == password &&
                std::memcmp(e.salt.data(), salt.data(), 16) == 0) {
                return e.keys;
            }
        }
    }

    const std::span<const std::uint8_t> pw_bytes(
        reinterpret_cast<const std::uint8_t*>(password.data()), password.size());
    auto derived = backend_->derive_rar5_keys(pw_bytes, salt, kdf_log, max_kdf_log);
    if (!derived) {
        return std::unexpected(derived.error());
    }

    {
        std::lock_guard lock(mutex_);
        constexpr std::size_t kMaxCacheEntries = 64;
        if (entries_.size() >= kMaxCacheEntries) {
            entries_.erase(entries_.begin());
        }
        Entry entry;
        entry.password = std::string(password);
        std::memcpy(entry.salt.data(), salt.data(), 16);
        entry.kdf_log = kdf_log;
        entry.keys = *derived;
        entries_.push_back(std::move(entry));
    }
    return *derived;
}

std::size_t Rar5KdfCache::size() const {
    std::lock_guard lock(mutex_);
    return entries_.size();
}

void Rar5KdfCache::clear() {
    std::lock_guard lock(mutex_);
    entries_.clear();
}

} // namespace unrarun::detail

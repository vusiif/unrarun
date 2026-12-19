// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/rar5_crypto.hpp"

#include "core/endian.hpp"
#include "crypto/secure_zero.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <random>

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
    if (!constant_time_equal(
            std::span<const std::uint8_t>(check_hash).first(4),
            stored_check.subspan(8, 4))) {
        return true;
    }
    return constant_time_equal(stored_check.first(8), keys.password_check);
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

Rar5KdfCache::Rar5KdfCache(const CryptoBackend& backend) noexcept
    : backend_(&backend) {
    static std::atomic<std::uint64_t> instance_counter{0};
    std::array<std::uint8_t, 56> seed{};
    bool rd_ok = false;
    try {
        std::random_device rd;
        for (std::size_t i = 0; i < 8; ++i) {
            write_le32_u8(seed.data() + i * 4, static_cast<std::uint32_t>(rd()));
        }
        rd_ok = true;
    } catch (...) {
        // Fall through to clock / address / counter entropy below.
    }
    const auto now_ns = static_cast<std::uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const auto addr = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(this));
    const auto seq = instance_counter.fetch_add(1u, std::memory_order_relaxed);
    write_be64_u8(seed.data() + 32, now_ns);
    write_be64_u8(seed.data() + 40, addr);
    write_be64_u8(seed.data() + 48, seq ^ (rd_ok ? std::uint64_t{0xA5A5A5A5A5A5A5A5ULL} : std::uint64_t{0}));
    cache_key_ = backend_->sha256(seed);
    secure_zero(seed.data(), seed.size());
}

Rar5KdfCache::~Rar5KdfCache() noexcept {
    entries_.clear();
    secure_zero(cache_key_.data(), cache_key_.size());
}

Result<Rar5DerivedKeys> Rar5KdfCache::get_or_derive(
    std::string_view password,
    std::span<const std::uint8_t, 16> salt,
    std::uint8_t kdf_log,
    std::uint8_t max_kdf_log) {
    if (kdf_log > max_kdf_log || kdf_log > 30u) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "RAR5 KDF iteration log exceeds configured limit"));
    }

    const std::span<const std::uint8_t> raw_pw(
        reinterpret_cast<const std::uint8_t*>(password.data()), password.size());
    const auto clamped_pw = clamp_rar5_password(raw_pw);
    auto password_tag = backend_->hmac_sha256(cache_key_, clamped_pw);

    auto promote_to_mru = [this](std::size_t idx) noexcept {
        if (idx + 1 < entries_.size()) {
            Entry tmp = std::move(entries_[idx]);
            for (std::size_t k = idx; k + 1 < entries_.size(); ++k) {
                entries_[k] = std::move(entries_[k + 1]);
            }
            entries_.back() = std::move(tmp);
        }
    };

    {
        std::lock_guard lock(mutex_);
        for (std::size_t i = 0; i < entries_.size(); ++i) {
            const auto& e = entries_[i];
            const bool tag_eq = constant_time_equal(e.password_tag, password_tag);
            const bool salt_eq = constant_time_equal(e.salt, salt);
            if (e.kdf_log == kdf_log && tag_eq && salt_eq) {
                Rar5DerivedKeys hit_keys = e.keys;
                promote_to_mru(i);
                secure_zero(password_tag.data(), password_tag.size());
                return hit_keys;
            }
        }
    }

    auto derived = backend_->derive_rar5_keys(clamped_pw, salt, kdf_log, max_kdf_log);
    if (!derived) {
        secure_zero(password_tag.data(), password_tag.size());
        return std::unexpected(derived.error());
    }

    {
        std::lock_guard lock(mutex_);
        for (std::size_t i = 0; i < entries_.size(); ++i) {
            const auto& e = entries_[i];
            const bool tag_eq = constant_time_equal(e.password_tag, password_tag);
            const bool salt_eq = constant_time_equal(e.salt, salt);
            if (e.kdf_log == kdf_log && tag_eq && salt_eq) {
                promote_to_mru(i);
                secure_zero(password_tag.data(), password_tag.size());
                return std::move(*derived);
            }
        }
        constexpr std::size_t kMaxCacheEntries = 64;
        if (entries_.size() >= kMaxCacheEntries) {
            entries_.erase(entries_.begin());
        }
        Entry entry;
        entry.password_tag = password_tag;
        secure_zero(password_tag.data(), password_tag.size());
        std::memcpy(entry.salt.data(), salt.data(), 16);
        entry.kdf_log = kdf_log;
        entry.keys = *derived;
        entries_.push_back(std::move(entry));
    }
    return std::move(*derived);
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

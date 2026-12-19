// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/rar4_crypto.hpp"

#include "core/endian.hpp"
#include "crypto/secure_zero.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <random>

namespace unrarun::detail {

Rar4KdfCache::Rar4KdfCache(const CryptoBackend& backend) noexcept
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

Rar4KdfCache::~Rar4KdfCache() noexcept {
    entries_.clear();
    secure_zero(cache_key_.data(), cache_key_.size());
}

Rar4DerivedKeys Rar4KdfCache::get_or_derive(
    std::string_view password,
    std::span<const std::uint8_t, 8> salt) {
    const std::span<const std::uint8_t> raw_pw(
        reinterpret_cast<const std::uint8_t*>(password.data()), password.size());

    std::array<std::uint8_t, 127u * 4u> utf16_pw{};
    const std::size_t utf16_len = encode_rar4_password_utf16le(raw_pw, utf16_pw);
    auto password_tag = backend_->hmac_sha256(
        cache_key_,
        std::span<const std::uint8_t>(utf16_pw.data(), utf16_len));
    secure_zero(utf16_pw.data(), utf16_pw.size());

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
            if (tag_eq && salt_eq) {
                Rar4DerivedKeys hit_keys = e.keys;
                promote_to_mru(i);
                secure_zero(password_tag.data(), password_tag.size());
                return hit_keys;
            }
        }
    }

    auto derived = backend_->derive_rar4_keys(raw_pw, salt);

    {
        std::lock_guard lock(mutex_);
        for (std::size_t i = 0; i < entries_.size(); ++i) {
            const auto& e = entries_[i];
            const bool tag_eq = constant_time_equal(e.password_tag, password_tag);
            const bool salt_eq = constant_time_equal(e.salt, salt);
            if (tag_eq && salt_eq) {
                promote_to_mru(i);
                secure_zero(password_tag.data(), password_tag.size());
                return derived;
            }
        }
        constexpr std::size_t kMaxCacheEntries = 64;
        if (entries_.size() >= kMaxCacheEntries) {
            entries_.erase(entries_.begin());
        }
        Entry entry;
        entry.password_tag = password_tag;
        secure_zero(password_tag.data(), password_tag.size());
        std::memcpy(entry.salt.data(), salt.data(), 8);
        entry.keys = derived;
        entries_.push_back(std::move(entry));
    }
    return derived;
}

std::size_t Rar4KdfCache::size() const {
    std::lock_guard lock(mutex_);
    return entries_.size();
}

void Rar4KdfCache::clear() {
    std::lock_guard lock(mutex_);
    entries_.clear();
}

} // namespace unrarun::detail

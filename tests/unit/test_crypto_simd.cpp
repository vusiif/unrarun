// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "crypto/crypto_backend.hpp"
#include "crypto/rar4_crypto.hpp"
#include "crypto/rar5_crypto.hpp"
#include "crypto/simd_x86.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;

namespace {

std::span<const std::uint8_t> as_u8(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

std::vector<std::uint8_t> make_pattern(std::size_t size, std::uint8_t seed) {
    std::vector<std::uint8_t> out(size);
    std::uint32_t x = 0x9E3779B9u ^ static_cast<std::uint32_t>(seed);
    for (std::size_t i = 0; i < size; ++i) {
        x ^= x << 13u;
        x ^= x >> 17u;
        x ^= x << 5u;
        out[i] = static_cast<std::uint8_t>(x & 0xFFu);
    }
    return out;
}

class CountingCryptoBackend final : public CryptoBackend {
public:
    mutable std::atomic<std::size_t> rar4_calls{0u};
    mutable std::atomic<std::size_t> rar5_calls{0u};

    std::string_view name() const noexcept override {
        return "counting-test";
    }

    std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().crc32_update(current_crc, data);
    }

    std::array<std::uint8_t, 20> sha1(
        std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().sha1(data);
    }

    std::array<std::uint8_t, 32> sha256(
        std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().sha256(data);
    }

    std::array<std::uint8_t, 32> hmac_sha256(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> data) const noexcept override {
        return portable_crypto_backend().hmac_sha256(key, data);
    }

    Rar4DerivedKeys derive_rar4_keys(
        std::span<const std::uint8_t> password_utf8,
        std::span<const std::uint8_t, 8> salt) const noexcept override {
        rar4_calls.fetch_add(1u, std::memory_order_relaxed);
        std::array<std::uint8_t, 127u * 4u + 8u> buf{};
        const std::size_t pw_len = std::min<std::size_t>(password_utf8.size(), 127u * 4u);
        if (pw_len > 0u) {
            std::copy_n(password_utf8.begin(), pw_len, buf.begin());
        }
        std::copy_n(salt.begin(), salt.size(), buf.begin() + static_cast<std::ptrdiff_t>(pw_len));
        const auto h = portable_crypto_backend().sha256(
            std::span<const std::uint8_t>(buf.data(), pw_len + salt.size()));
        Rar4DerivedKeys out;
        std::copy_n(h.begin(), 16u, out.aes_key.begin());
        std::copy_n(h.begin() + 16, 16u, out.iv.begin());
        return out;
    }

    Result<Rar5DerivedKeys> derive_rar5_keys(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log) const override {
        rar5_calls.fetch_add(1u, std::memory_order_relaxed);
        return portable_crypto_backend().derive_rar5_keys(password, salt, kdf_log, max_kdf_log);
    }

    void aes128_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 16> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        portable_crypto_backend().aes128_cbc_decrypt_inplace(key, iv_inout, blocks_inout);
    }

    void aes256_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 32> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        portable_crypto_backend().aes256_cbc_decrypt_inplace(key, iv_inout, blocks_inout);
    }
};

std::array<std::uint8_t, 8> make_salt8(std::uint64_t idx) noexcept {
    std::array<std::uint8_t, 8> s{};
    for (std::size_t i = 0u; i < 8u; ++i) {
        s[i] = static_cast<std::uint8_t>((idx >> (i * 8u)) & 0xFFu);
    }
    return s;
}

std::array<std::uint8_t, 16> make_salt16(std::uint64_t idx) noexcept {
    std::array<std::uint8_t, 16> s{};
    for (std::size_t i = 0u; i < 8u; ++i) {
        s[i] = static_cast<std::uint8_t>((idx >> (i * 8u)) & 0xFFu);
        s[i + 8u] = static_cast<std::uint8_t>(s[i] ^ 0xA5u);
    }
    return s;
}

} // namespace

TEST_CASE("simd_backend_name_and_aes_cbc_parity") {
    const auto& simd = default_crypto_backend();
    const auto& portable = portable_crypto_backend();
    const auto feat = detect_x86_simd();
    const std::string_view expected_name =
        (feat.aesni && feat.shani) ? "x86-aesni+shani" :
        feat.aesni                 ? "x86-aesni" :
        feat.shani                 ? "x86-shani" :
                                     "portable";
    std::cout << "[INFO] default_crypto_backend().name() = " << simd.name() << "\n";
    CHECK_EQ(simd.name(), expected_name);

    const auto key128_vec = make_pattern(16, 0x11u);
    const auto key256_vec = make_pattern(32, 0x22u);
    std::array<std::uint8_t, 16> key128{};
    std::array<std::uint8_t, 32> key256{};
    for (std::size_t i = 0; i < 16; ++i) key128[i] = key128_vec[i];
    for (std::size_t i = 0; i < 32; ++i) key256[i] = key256_vec[i];

    constexpr std::array<std::size_t, 14> kBlockCounts = {
        0u, 1u, 2u, 3u, 4u, 5u, 7u, 8u, 9u, 15u, 16u, 17u, 64u, 129u,
    };

    const auto iv_init_vec = make_pattern(16, 0x33u);
    std::array<std::uint8_t, 16> iv_init{};
    for (std::size_t i = 0; i < 16; ++i) iv_init[i] = iv_init_vec[i];

    // Also test unaligned base pointer (+1 offset) to catch any alignment UB under UBSan.
    for (const std::size_t blocks : kBlockCounts) {
        const std::size_t byte_len = blocks * 16u;
        const auto ct = make_pattern(byte_len, static_cast<std::uint8_t>(blocks + 1u));

        // AES-128-CBC (aligned)
        {
            auto buf_s = ct;
            auto buf_p = ct;
            auto iv_s = iv_init;
            auto iv_p = iv_init;
            simd.aes128_cbc_decrypt_inplace(key128, iv_s, buf_s);
            portable.aes128_cbc_decrypt_inplace(key128, iv_p, buf_p);
            CHECK(buf_s == buf_p);
            CHECK(iv_s == iv_p);
        }

        // AES-128-CBC (unaligned +1)
        if (byte_len > 0u) {
            std::vector<std::uint8_t> buf_s(byte_len + 1u, 0xAAu);
            std::vector<std::uint8_t> buf_p(byte_len + 1u, 0xAAu);
            std::copy(ct.begin(), ct.end(), buf_s.begin() + 1);
            std::copy(ct.begin(), ct.end(), buf_p.begin() + 1);
            auto iv_s = iv_init;
            auto iv_p = iv_init;
            simd.aes128_cbc_decrypt_inplace(
                key128, iv_s, std::span<std::uint8_t>(buf_s.data() + 1, byte_len));
            portable.aes128_cbc_decrypt_inplace(
                key128, iv_p, std::span<std::uint8_t>(buf_p.data() + 1, byte_len));
            CHECK(buf_s == buf_p);
            CHECK(iv_s == iv_p);
        }

        // AES-256-CBC (aligned)
        {
            auto buf_s = ct;
            auto buf_p = ct;
            auto iv_s = iv_init;
            auto iv_p = iv_init;
            simd.aes256_cbc_decrypt_inplace(key256, iv_s, buf_s);
            portable.aes256_cbc_decrypt_inplace(key256, iv_p, buf_p);
            CHECK(buf_s == buf_p);
            CHECK(iv_s == iv_p);
        }

        // AES-256-CBC (unaligned +1)
        if (byte_len > 0u) {
            std::vector<std::uint8_t> buf_s(byte_len + 1u, 0x55u);
            std::vector<std::uint8_t> buf_p(byte_len + 1u, 0x55u);
            std::copy(ct.begin(), ct.end(), buf_s.begin() + 1);
            std::copy(ct.begin(), ct.end(), buf_p.begin() + 1);
            auto iv_s = iv_init;
            auto iv_p = iv_init;
            simd.aes256_cbc_decrypt_inplace(
                key256, iv_s, std::span<std::uint8_t>(buf_s.data() + 1, byte_len));
            portable.aes256_cbc_decrypt_inplace(
                key256, iv_p, std::span<std::uint8_t>(buf_p.data() + 1, byte_len));
            CHECK(buf_s == buf_p);
            CHECK(iv_s == iv_p);
        }
    }

    // Chained multi-call IV updates across mixed chunk sizes.
    auto chain_s = make_pattern((1u + 3u + 4u + 5u + 9u) * 16u, 0x77u);
    auto chain_p = chain_s;
    auto iv_s = iv_init;
    auto iv_p = iv_init;
    constexpr std::array<std::size_t, 5> kChunks = {16u, 48u, 64u, 80u, 144u};
    std::size_t off = 0u;
    for (const std::size_t len : kChunks) {
        simd.aes256_cbc_decrypt_inplace(
            key256, iv_s, std::span<std::uint8_t>(chain_s.data() + off, len));
        portable.aes256_cbc_decrypt_inplace(
            key256, iv_p, std::span<std::uint8_t>(chain_p.data() + off, len));
        CHECK(iv_s == iv_p);
        off += len;
    }
    CHECK(chain_s == chain_p);

    off = 0u;
    iv_s = iv_init;
    iv_p = iv_init;
    chain_s = make_pattern((1u + 3u + 4u + 5u + 9u) * 16u, 0x88u);
    chain_p = chain_s;
    for (const std::size_t len : kChunks) {
        simd.aes128_cbc_decrypt_inplace(
            key128, iv_s, std::span<std::uint8_t>(chain_s.data() + off, len));
        portable.aes128_cbc_decrypt_inplace(
            key128, iv_p, std::span<std::uint8_t>(chain_p.data() + off, len));
        CHECK(iv_s == iv_p);
        off += len;
    }
    CHECK(chain_s == chain_p);
}

TEST_CASE("simd_sha1_sha256_hmac_parity") {
    const auto& simd = default_crypto_backend();
    const auto& portable = portable_crypto_backend();

    // Lengths 0..300 covering 55, 56, 63, 64, 65, 119, 120, 128 byte block boundaries.
    const auto key_short = make_pattern(20, 0x41u);
    const auto key_long = make_pattern(131, 0x42u);
    for (std::size_t len = 0u; len <= 300u; ++len) {
        const auto data = make_pattern(len, static_cast<std::uint8_t>(len & 0xFFu));
        CHECK(simd.sha1(data) == portable.sha1(data));
        CHECK(simd.sha256(data) == portable.sha256(data));
        CHECK(simd.hmac_sha256(key_short, data) == portable.hmac_sha256(key_short, data));
        CHECK(simd.hmac_sha256(key_long, data) == portable.hmac_sha256(key_long, data));
    }

    // Multi-KiB buffers (including unaligned start +1)
    for (const std::size_t len : {4096u, 8193u, 65537u}) {
        const auto data = make_pattern(len + 1u, 0x99u);
        const auto sub = std::span<const std::uint8_t>(data.data() + 1, len);
        CHECK(simd.sha1(sub) == portable.sha1(sub));
        CHECK(simd.sha256(sub) == portable.sha256(sub));
        CHECK(simd.hmac_sha256(key_long, sub) == portable.hmac_sha256(key_long, sub));
    }

    // Multi-block streaming cross-boundary checks across HMAC key-size and 64-byte block boundaries.
    constexpr std::array<std::size_t, 7> kKeySizes = {0u, 1u, 32u, 63u, 64u, 65u, 128u};
    constexpr std::array<std::size_t, 15> kBoundarySizes = {
        0u, 55u, 56u, 63u, 64u, 65u, 119u, 120u, 127u, 128u, 129u, 191u, 192u, 193u, 1025u,
    };
    for (const std::size_t klen : kKeySizes) {
        const auto kbuf = make_pattern(klen + 3u, static_cast<std::uint8_t>(0x60u + klen));
        const auto key = std::span<const std::uint8_t>(kbuf.data() + 3, klen);
        for (const std::size_t mlen : kBoundarySizes) {
            const auto mbuf = make_pattern(mlen + 3u, static_cast<std::uint8_t>(0xA0u + mlen));
            const auto msg = std::span<const std::uint8_t>(mbuf.data() + 3, mlen);
            CHECK(simd.hmac_sha256(key, msg) == portable.hmac_sha256(key, msg));
            if (klen == 64u) {
                CHECK(simd.sha1(msg) == portable.sha1(msg));
                CHECK(simd.sha256(msg) == portable.sha256(msg));
            }
        }
    }
}

TEST_CASE("simd_kdf_rar5_and_rar4_parity") {
    const auto& simd = default_crypto_backend();
    const auto& portable = portable_crypto_backend();

    // RAR5 KDF parity: short, UTF-8, >127 chars, multiple kdf_log values.
    {
        const auto salt_vec = make_pattern(16, 0x55u);
        std::array<std::uint8_t, 16> salt{};
        for (std::size_t i = 0; i < 16; ++i) salt[i] = salt_vec[i];

        std::string long_utf8;
        for (int i = 0; i < 135; ++i) {
            long_utf8 += "\xE4\xB8\xAD";
        }
        const std::string invalid_utf8 =
            std::string("\x80\xC0\xAF\xE4\xB8\xED\xA0\x80\xF4\x90\x80\x80\xFF", 13u);
        const std::array<std::string_view, 5> passwords = {
            "",
            "secret",
            "p@ssw0rd-\xE4\xB8\xAD\xF0\x9F\x98\x80",
            long_utf8,
            invalid_utf8,
        };
        for (const auto pw : passwords) {
            for (const std::uint8_t kdf_log :
                 {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{4}, std::uint8_t{8}}) {
                const auto ks = simd.derive_rar5_keys(as_u8(pw), salt, kdf_log, 24);
                const auto kp = portable.derive_rar5_keys(as_u8(pw), salt, kdf_log, 24);
                CHECK(ks.has_value() && kp.has_value());
                CHECK(ks->aes_key == kp->aes_key);
                CHECK(ks->hash_key == kp->hash_key);
                CHECK(ks->password_check == kp->password_check);
            }
        }
    }

    // RAR4 KDF parity: short (<28 chars), exact n == 62/64/66/128 boundaries (ASCII len 27/28/29/60),
    // UTF-8 password lengths 62/64/66/128, and invalid UTF-8 byte sequences.
    {
        const std::array<std::uint8_t, 8> salt = {'s', 'i', 'm', 'd', 't', 'e', 's', 't'};
        const std::string_view pw_short = "password";
        const std::string_view pw_long =
            "this-password-is-deliberately-long-enough-to-exceed-64-bytes-utf16";

        const auto ks_short = simd.derive_rar4_keys(as_u8(pw_short), salt);
        const auto kp_short = portable.derive_rar4_keys(as_u8(pw_short), salt);
        CHECK(ks_short.aes_key == kp_short.aes_key);
        CHECK(ks_short.iv == kp_short.iv);

        const auto ks_long = simd.derive_rar4_keys(as_u8(pw_long), salt);
        const auto kp_long = portable.derive_rar4_keys(as_u8(pw_long), salt);
        CHECK(ks_long.aes_key == kp_long.aes_key);
        CHECK(ks_long.iv == kp_long.iv);

        for (const std::size_t len : {27u, 28u, 29u, 60u, 62u, 64u, 66u, 128u}) {
            std::string pw(len, 'a');
            for (std::size_t i = 0u; i < len; ++i) {
                pw[i] = static_cast<char>('!' + (i % 90u));
            }
            const auto ks = simd.derive_rar4_keys(as_u8(pw), salt);
            const auto kp = portable.derive_rar4_keys(as_u8(pw), salt);
            CHECK(ks.aes_key == kp.aes_key);
            CHECK(ks.iv == kp.iv);
        }

        const std::string invalid_pw(
            "\x80\xC0\xAF\xE4\xB8\xED\xA0\x80\xF4\x90\x80\x80\xFF"
            "tail-padding-to-cross-rewrite-boundary-0123456789",
            62u);
        const auto ks_inv = simd.derive_rar4_keys(as_u8(invalid_pw), salt);
        const auto kp_inv = portable.derive_rar4_keys(as_u8(invalid_pw), salt);
        CHECK(ks_inv.aes_key == kp_inv.aes_key);
        CHECK(ks_inv.iv == kp_inv.iv);
    }
}

TEST_CASE("kdf_cache_lru_eviction_and_multithreaded_stress") {
    // 1. Exact >64-entry LRU eviction semantics for Rar4KdfCache.
    {
        CountingCryptoBackend mock;
        Rar4KdfCache cache(mock);
        for (std::size_t i = 0u; i < 64u; ++i) {
            const auto s = make_salt8(i);
            const auto k = cache.get_or_derive("pw", s);
            const auto expected = mock.derive_rar4_keys(as_u8("pw"), s);
            mock.rar4_calls.fetch_sub(1u, std::memory_order_relaxed);
            CHECK(k.aes_key == expected.aes_key);
            CHECK(k.iv == expected.iv);
        }
        CHECK_EQ(cache.size(), 64u);
        CHECK_EQ(mock.rar4_calls.load(), 64u);

        // Touch entry 0 to promote it from LRU to MRU.
        (void)cache.get_or_derive("pw", make_salt8(0u));
        CHECK_EQ(mock.rar4_calls.load(), 64u);

        // Insert entry 64 -> must evict entry 1 (true LRU), keeping entry 0.
        (void)cache.get_or_derive("pw", make_salt8(64u));
        CHECK_EQ(cache.size(), 64u);
        CHECK_EQ(mock.rar4_calls.load(), 65u);

        // Entry 0 must still hit.
        (void)cache.get_or_derive("pw", make_salt8(0u));
        CHECK_EQ(mock.rar4_calls.load(), 65u);

        // Entry 1 must miss (re-derived).
        (void)cache.get_or_derive("pw", make_salt8(1u));
        CHECK_EQ(cache.size(), 64u);
        CHECK_EQ(mock.rar4_calls.load(), 66u);
    }

    // 2. Exact >64-entry LRU eviction semantics for Rar5KdfCache.
    {
        CountingCryptoBackend mock;
        Rar5KdfCache cache(mock);
        for (std::size_t i = 0u; i < 64u; ++i) {
            const auto s = make_salt16(i);
            const auto k = cache.get_or_derive("pw", s, 1u, 24u);
            CHECK(k.has_value());
        }
        CHECK_EQ(cache.size(), 64u);
        CHECK_EQ(mock.rar5_calls.load(), 64u);

        // Touch entry 0 to promote it from LRU to MRU.
        const auto hit0 = cache.get_or_derive("pw", make_salt16(0u), 1u, 24u);
        CHECK(hit0.has_value());
        CHECK_EQ(mock.rar5_calls.load(), 64u);

        // Insert entry 64 -> must evict entry 1 (true LRU), keeping entry 0.
        const auto ins64 = cache.get_or_derive("pw", make_salt16(64u), 1u, 24u);
        CHECK(ins64.has_value());
        CHECK_EQ(cache.size(), 64u);
        CHECK_EQ(mock.rar5_calls.load(), 65u);

        // Entry 0 must still hit.
        const auto hit0_again = cache.get_or_derive("pw", make_salt16(0u), 1u, 24u);
        CHECK(hit0_again.has_value());
        CHECK_EQ(mock.rar5_calls.load(), 65u);

        // Entry 1 must miss (re-derived).
        const auto miss1 = cache.get_or_derive("pw", make_salt16(1u), 1u, 24u);
        CHECK(miss1.has_value());
        CHECK_EQ(cache.size(), 64u);
        CHECK_EQ(mock.rar5_calls.load(), 66u);
    }

    // 3. Multi-threaded concurrent stress test with overlapping keys and evictions (>64 unique entries).
    {
        CountingCryptoBackend mock;
        Rar4KdfCache cache4(mock);
        Rar5KdfCache cache5(mock);
        std::atomic<bool> ok{true};

        constexpr std::size_t kThreads = 8u;
        constexpr std::size_t kIters = 128u;
        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (std::size_t t = 0u; t < kThreads; ++t) {
            threads.emplace_back([&, t]() {
                for (std::size_t i = 0u; i < kIters; ++i) {
                    const std::size_t id = (i + t * 17u) % 80u;
                    const std::string pw = "pw-" + std::to_string(id % 5u);
                    const auto s8 = make_salt8(id);
                    const auto s16 = make_salt16(id);

                    const auto got4 = cache4.get_or_derive(pw, s8);
                    const auto exp4 = mock.derive_rar4_keys(as_u8(pw), s8);
                    if (got4.aes_key != exp4.aes_key || got4.iv != exp4.iv) {
                        ok.store(false, std::memory_order_relaxed);
                    }

                    const auto got5 = cache5.get_or_derive(pw, s16, 1u, 24u);
                    const auto exp5 = portable_crypto_backend().derive_rar5_keys(as_u8(pw), s16, 1u, 24u);
                    if (!got5.has_value() || !exp5.has_value() ||
                        got5->aes_key != exp5->aes_key ||
                        got5->hash_key != exp5->hash_key ||
                        got5->password_check != exp5->password_check) {
                        ok.store(false, std::memory_order_relaxed);
                    }
                }
            });
        }
        for (auto& th : threads) {
            th.join();
        }
        CHECK(ok.load());
        CHECK(cache4.size() <= 64u);
        CHECK(cache5.size() <= 64u);
    }

    // 4. Multi-threaded smoke check on real default_crypto_backend().
    {
        const auto& backend = default_crypto_backend();
        Rar4KdfCache cache4(backend);
        Rar5KdfCache cache5(backend);
        const auto s8_a = make_salt8(11u);
        const auto s8_b = make_salt8(22u);
        const auto exp4_a = portable_crypto_backend().derive_rar4_keys(as_u8("conc"), s8_a);
        const auto exp4_b = portable_crypto_backend().derive_rar4_keys(as_u8("conc"), s8_b);
        const auto s16 = make_salt16(33u);
        const auto exp5 = portable_crypto_backend().derive_rar5_keys(as_u8("conc"), s16, 2u, 24u);
        CHECK(exp5.has_value());

        std::atomic<bool> ok{true};
        std::vector<std::thread> threads;
        threads.reserve(4u);
        for (std::size_t t = 0u; t < 4u; ++t) {
            threads.emplace_back([&, t]() {
                for (std::size_t i = 0u; i < 8u; ++i) {
                    const bool use_a = ((t + i) % 2u) == 0u;
                    const auto got4 = cache4.get_or_derive("conc", use_a ? s8_a : s8_b);
                    const auto& exp4 = use_a ? exp4_a : exp4_b;
                    if (got4.aes_key != exp4.aes_key || got4.iv != exp4.iv) {
                        ok.store(false, std::memory_order_relaxed);
                    }
                    const auto got5 = cache5.get_or_derive("conc", s16, 2u, 24u);
                    if (!got5.has_value() || got5->aes_key != exp5->aes_key ||
                        got5->hash_key != exp5->hash_key ||
                        got5->password_check != exp5->password_check) {
                        ok.store(false, std::memory_order_relaxed);
                    }
                }
            });
        }
        for (auto& th : threads) {
            th.join();
        }
        CHECK(ok.load());
        CHECK_EQ(cache4.size(), 2u);
        CHECK_EQ(cache5.size(), 1u);
    }
}

UNRARUN_TEST_MAIN()

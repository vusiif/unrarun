// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "crypto/aes256.hpp"
#include "crypto/blake2sp.hpp"
#include "crypto/crc32.hpp"
#include "crypto/crypto_backend.hpp"
#include "crypto/rar5_crypto.hpp"
#include "crypto/sha256.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;

namespace {

std::vector<std::uint8_t> from_hex(std::string_view hex) {
    auto nibble = [](char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
        return 0;
    };
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4u) | nibble(hex[i + 1])));
    }
    return out;
}

std::span<const std::uint8_t> as_u8(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

template <std::size_t N>
std::array<std::uint8_t, N> hex_array(std::string_view hex) {
    auto v = from_hex(hex);
    CHECK_EQ(v.size(), N);
    std::array<std::uint8_t, N> a{};
    std::memcpy(a.data(), v.data(), N);
    return a;
}

} // namespace

TEST_CASE("crc32_ieee_vector") {
    const auto full = crc32_bytes(as_u8("123456789"));
    CHECK_EQ(full, 0xCBF43926u);

    std::uint32_t split = 0;
    split = crc32_update(split, as_u8("1234"));
    split = crc32_update(split, as_u8("56789"));
    CHECK_EQ(split, 0xCBF43926u);
}

TEST_CASE("blake2s_rfc7693_and_blake2sp_chunking") {
    const auto d = blake2s_256(as_u8("abc"));
    const auto want = hex_array<32>("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    CHECK(d == want);

    std::vector<std::uint8_t> payload(5000);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 7u + 3u) & 0xFFu);
    }
    Blake2spHasher h1;
    h1.update(payload);

    Blake2spHasher h2;
    for (std::size_t off = 0; off < payload.size(); off += 77) {
        const std::size_t n = std::min<std::size_t>(77, payload.size() - off);
        h2.update(std::span<const std::uint8_t>(payload.data() + off, n));
    }
    CHECK(h1.finalize() == h2.finalize());
}

TEST_CASE("sha256_nist_vectors") {
    CHECK(Sha256::digest(as_u8("")) ==
          hex_array<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK(Sha256::digest(as_u8("abc")) ==
          hex_array<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(Sha256::digest(as_u8("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
          hex_array<32>("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

TEST_CASE("hmac_sha256_and_pbkdf2_vectors") {
    // RFC 4231 Test Case 2
    CHECK(hmac_sha256(as_u8("Jefe"), as_u8("what do ya want for nothing?")) ==
          hex_array<32>("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    // PBKDF2-HMAC-SHA256 c=1 and c=2
    std::array<std::uint8_t, 32> dk1{};
    pbkdf2_hmac_sha256(as_u8("password"), as_u8("salt"), 1, dk1);
    CHECK(dk1 == hex_array<32>("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"));

    std::array<std::uint8_t, 32> dk2{};
    pbkdf2_hmac_sha256(as_u8("password"), as_u8("salt"), 2, dk2);
    CHECK(dk2 == hex_array<32>("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"));
}

TEST_CASE("aes256_fips197_and_nist_cbc_vectors") {
    // FIPS 197 Appendix C.3
    {
        const auto key = hex_array<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const auto ct = hex_array<16>("8ea2b7ca516745bfeafc49904b496089");
        const auto want_pt = hex_array<16>("00112233445566778899aabbccddeeff");
        std::array<std::uint8_t, 16> pt{};
        Aes256Decryptor dec(key);
        dec.decrypt_block(ct, pt);
        CHECK(pt == want_pt);
    }

    // NIST SP 800-38A F.2.6 CBC-AES256.Decrypt (first 2 blocks)
    {
        const auto key = hex_array<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        auto iv = hex_array<16>("000102030405060708090a0b0c0d0e0f");
        auto buf = from_hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
        const auto want = from_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");

        default_crypto_backend().aes256_cbc_decrypt_inplace(key, iv, buf);
        CHECK(buf == want);
        // IV updated to last ciphertext block
        CHECK(iv == hex_array<16>("9cfc4e967edb808d679f777bc6702c7d"));
    }
}

TEST_CASE("rar5_kdf_password_check_and_cache") {
    const auto& backend = default_crypto_backend();
    std::array<std::uint8_t, 16> salt{};
    salt.fill(7u);

    auto keys = backend.derive_rar5_keys(as_u8("secret"), salt, 4, 24);
    CHECK(keys.has_value());

    // Direct PBKDF2 match for 2^4 = 16 iterations
    std::array<std::uint8_t, 32> direct_key{};
    pbkdf2_hmac_sha256(as_u8("secret"), salt, 16, direct_key);
    CHECK(keys->aes_key == direct_key);

    // Password check round-trip
    std::array<std::uint8_t, 12> stored{};
    std::memcpy(stored.data(), keys->password_check.data(), 8);
    const auto h = backend.sha256(keys->password_check);
    std::memcpy(stored.data() + 8, h.data(), 4);

    CHECK(rar5_password_check_matches(backend, *keys, stored));

    auto wrong = backend.derive_rar5_keys(as_u8("Secret"), salt, 4, 24);
    CHECK(wrong.has_value());
    CHECK(!rar5_password_check_matches(backend, *wrong, stored));

    // All-zero check value exemption (with zero or non-zero tag bytes)
    {
        std::array<std::uint8_t, 12> zero_check{};
        CHECK(rar5_password_check_matches(backend, *wrong, zero_check));
        CHECK(rar5_password_check_matches(backend, *keys, zero_check));

        zero_check[8] = 0xDEu;
        zero_check[9] = 0xADu;
        zero_check[10] = 0xBEu;
        zero_check[11] = 0xEFu;
        CHECK(rar5_password_check_matches(backend, *wrong, zero_check));
    }

    // Corrupt hash tag exemption (self-inconsistent stored check cannot reject password)
    {
        auto corrupt_tag = stored;
        corrupt_tag[8] ^= 0x01u;
        CHECK(rar5_password_check_matches(backend, *wrong, corrupt_tag));
        CHECK(rar5_password_check_matches(backend, *keys, corrupt_tag));

        // Flipping a check byte while recomputing a valid tag must still reject wrong keys.
        auto valid_mismatch = stored;
        valid_mismatch[0] ^= 0x01u;
        const auto mh = backend.sha256(std::span<const std::uint8_t>(valid_mismatch.data(), 8u));
        std::memcpy(valid_mismatch.data() + 8, mh.data(), 4);
        CHECK(!rar5_password_check_matches(backend, *keys, valid_mismatch));
    }

    // KDF log limit enforcement
    auto too_high = backend.derive_rar5_keys(as_u8("secret"), salt, 25, 24);
    CHECK(!too_high.has_value());
    CHECK_EQ(too_high.error().code, ErrorCode::LimitExceeded);

    // Cache hit test
    Rar5KdfCache cache(backend);
    auto c1 = cache.get_or_derive("secret", salt, 4, 24);
    auto c2 = cache.get_or_derive("secret", salt, 4, 24);
    CHECK(c1.has_value() && c2.has_value());
    CHECK(c1->aes_key == c2->aes_key);
    CHECK_EQ(cache.size(), 1u);

    // max_kdf_log downgrade on cache hit must be rejected
    auto downgraded = cache.get_or_derive("secret", salt, 4, 3);
    CHECK(!downgraded.has_value());
    CHECK_EQ(downgraded.error().code, ErrorCode::LimitExceeded);
    CHECK_EQ(cache.size(), 1u);
}

TEST_CASE("rar5_password_utf8_clamping_and_invalid_fallback") {
    const auto& backend = default_crypto_backend();
    std::array<std::uint8_t, 16> salt{};
    salt.fill(0x3Au);

    // U+4E2D ("中") is 3 UTF-8 bytes: E4 B8 AD
    const std::string cjk_char = "\xE4\xB8\xAD";
    std::string pw126;
    for (int i = 0; i < 126; ++i) pw126 += cjk_char;
    const std::string pw127 = pw126 + cjk_char;
    const std::string pw130 = pw127 + "XYZ";

    CHECK_EQ(clamp_rar5_password(as_u8(pw126)).size(), 126u * 3u);
    CHECK_EQ(clamp_rar5_password(as_u8(pw127)).size(), 127u * 3u);
    CHECK_EQ(clamp_rar5_password(as_u8(pw130)).size(), 127u * 3u);

    auto k126 = backend.derive_rar5_keys(as_u8(pw126), salt, 4, 24);
    auto k127 = backend.derive_rar5_keys(as_u8(pw127), salt, 4, 24);
    auto k130 = backend.derive_rar5_keys(as_u8(pw130), salt, 4, 24);
    CHECK(k126.has_value() && k127.has_value() && k130.has_value());
    CHECK(k127->aes_key == k130->aes_key);
    CHECK(k127->hash_key == k130->hash_key);
    CHECK(k127->password_check == k130->password_check);
    CHECK(k126->aes_key != k127->aes_key);

    // Invalid UTF-8 falls back to clamping at 127 raw bytes
    std::vector<std::uint8_t> invalid_pw(150, 0xFFu);
    const auto clamped_invalid = clamp_rar5_password(invalid_pw);
    CHECK_EQ(clamped_invalid.size(), 127u);

    std::vector<std::uint8_t> overlong_mixed(100, 'a');
    overlong_mixed.push_back(0xC0u);
    overlong_mixed.push_back(0xAFu);
    overlong_mixed.resize(140, 'b');
    CHECK_EQ(clamp_rar5_password(overlong_mixed).size(), 127u);
}

TEST_CASE("sha256_empty_update_and_large_hmac_pbkdf2") {
    // Empty update (null pointer, length 0) on fresh and partially updated hasher
    {
        Sha256 h;
        h.update(std::span<const std::uint8_t>{static_cast<const std::uint8_t*>(nullptr), 0});
        h.update(as_u8("ab"));
        h.update(std::span<const std::uint8_t>{static_cast<const std::uint8_t*>(nullptr), 0});
        h.update({});
        h.update(as_u8("c"));
        CHECK(h.finalize() == Sha256::digest(as_u8("abc")));
    }

    // RFC 4231 Test Case 6: key larger than SHA-256 block size (131 bytes of 0xAA)
    {
        std::array<std::uint8_t, 131> big_key{};
        big_key.fill(0xAAu);
        const auto mac = hmac_sha256(
            big_key,
            as_u8("Test Using Larger Than Block-Size Key - Hash Key First"));
        CHECK(mac == hex_array<32>("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    }

    // PBKDF2-HMAC-SHA256 with output > 32 bytes (64 bytes, multi-block)
    {
        std::array<std::uint8_t, 64> dk64{};
        pbkdf2_hmac_sha256(as_u8("password"), as_u8("salt"), 2, dk64);
        CHECK(dk64 == hex_array<64>(
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
            "830651afcb5c862f0b249bd031f7a67520d136470f5ec271ece91c07773253d9"));
    }
}

TEST_CASE("aes256_cbc_empty_and_multiblock") {
    const auto key = hex_array<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    Aes256Decryptor dec(key);

    // Zero-length buffer must be a safe no-op preserving IV
    auto iv0 = hex_array<16>("000102030405060708090a0b0c0d0e0f");
    const auto iv0_orig = iv0;
    dec.decrypt_cbc_inplace(iv0, {});
    CHECK(iv0 == iv0_orig);

    // Multi-block (4 blocks = 64 bytes) CBC matches manual chaining and 2+2 split
    std::vector<std::uint8_t> ct(64);
    for (std::size_t i = 0; i < ct.size(); ++i) {
        ct[i] = static_cast<std::uint8_t>((i * 37u + 19u) & 0xFFu);
    }
    const auto ct_orig = ct;
    auto iv_all = iv0_orig;
    dec.decrypt_cbc_inplace(iv_all, ct);

    std::vector<std::uint8_t> ct_split = ct_orig;
    auto iv_split = iv0_orig;
    dec.decrypt_cbc_inplace(iv_split, std::span<std::uint8_t>(ct_split.data(), 32));
    dec.decrypt_cbc_inplace(iv_split, std::span<std::uint8_t>(ct_split.data() + 32, 32));
    CHECK(ct == ct_split);
    CHECK(iv_all == iv_split);
    CHECK(std::equal(iv_all.begin(), iv_all.end(), ct_orig.begin() + 48));

    // Verify P_i == Dec(C_i) ^ C_{i-1}
    for (std::size_t blk = 0; blk < 4; ++blk) {
        std::array<std::uint8_t, 16> pt_blk{};
        dec.decrypt_block(std::span<const std::uint8_t, 16>(ct_orig.data() + blk * 16, 16), pt_blk);
        const std::uint8_t* prev = (blk == 0) ? iv0_orig.data() : (ct_orig.data() + (blk - 1) * 16);
        for (std::size_t j = 0; j < 16; ++j) {
            CHECK_EQ(ct[blk * 16 + j], static_cast<std::uint8_t>(pt_blk[j] ^ prev[j]));
        }
    }
}

TEST_CASE("blake2sp_multileaf_wraparound_and_rar5_tweaks") {
    // 20000 bytes > 2 full 8-leaf * 1024-byte stripes (8192 bytes)
    std::vector<std::uint8_t> payload(20000);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 131u + 17u) & 0xFFu);
    }

    Blake2spHasher single;
    single.update(payload);
    const auto d_single = single.finalize();

    Blake2spHasher chunked_small;
    for (std::size_t off = 0; off < payload.size(); off += 137) {
        const std::size_t n = std::min<std::size_t>(137, payload.size() - off);
        chunked_small.update(std::span<const std::uint8_t>(payload.data() + off, n));
    }
    CHECK(chunked_small.finalize() == d_single);

    Blake2spHasher chunked_1000;
    for (std::size_t off = 0; off < payload.size(); off += 1000) {
        const std::size_t n = std::min<std::size_t>(1000, payload.size() - off);
        chunked_1000.update(std::span<const std::uint8_t>(payload.data() + off, n));
    }
    CHECK(chunked_1000.finalize() == d_single);

    chunked_1000.reset();
    chunked_1000.update(payload);
    CHECK(chunked_1000.finalize() == d_single);

    // rar5_tweak_crc32 & rar5_tweak_blake2sp determinism and key sensitivity
    const auto& backend = default_crypto_backend();
    std::array<std::uint8_t, 16> salt{};
    salt.fill(0x5Cu);
    auto k1 = backend.derive_rar5_keys(as_u8("key-one"), salt, 4, 24);
    auto k2 = backend.derive_rar5_keys(as_u8("key-two"), salt, 4, 24);
    CHECK(k1.has_value() && k2.has_value());

    const std::uint32_t raw_crc = 0xCBF43926u;
    const std::uint32_t tc1a = rar5_tweak_crc32(backend, *k1, raw_crc);
    const std::uint32_t tc1b = rar5_tweak_crc32(backend, *k1, raw_crc);
    const std::uint32_t tc2 = rar5_tweak_crc32(backend, *k2, raw_crc);
    const std::uint32_t tc1_diff = rar5_tweak_crc32(backend, *k1, raw_crc ^ 1u);
    CHECK_EQ(tc1a, tc1b);
    CHECK(tc1a != tc2);
    CHECK(tc1a != tc1_diff);

    const auto tb1a = rar5_tweak_blake2sp(backend, *k1, d_single);
    const auto tb1b = rar5_tweak_blake2sp(backend, *k1, d_single);
    const auto tb2 = rar5_tweak_blake2sp(backend, *k2, d_single);
    auto d_modified = d_single;
    d_modified[0] ^= 0x01u;
    const auto tb1_diff = rar5_tweak_blake2sp(backend, *k1, d_modified);
    CHECK(tb1a == tb1b);
    CHECK(tb1a != tb2);
    CHECK(tb1a != tb1_diff);
    CHECK(tb1a != d_single);
}

UNRARUN_TEST_MAIN()

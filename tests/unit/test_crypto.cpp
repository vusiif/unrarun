// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "crypto/aes256.hpp"
#include "crypto/blake2sp.hpp"
#include "crypto/crc32.hpp"
#include "crypto/crypto_backend.hpp"
#include "crypto/rar5_crypto.hpp"
#include "crypto/sha256.hpp"

#include <array>
#include <cstring>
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
}

UNRARUN_TEST_MAIN()

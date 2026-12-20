// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "crypto/aes128.hpp"
#include "crypto/crypto_backend.hpp"
#include "crypto/rar4_crypto.hpp"
#include "crypto/rar_legacy_crypto.hpp"
#include "crypto/sha1.hpp"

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

TEST_CASE("sha1_fips180_4_vectors_and_streaming") {
    CHECK(Sha1::digest(as_u8("")) ==
          hex_array<20>("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    CHECK(Sha1::digest(as_u8("abc")) ==
          hex_array<20>("a9993e364706816aba3e25717850c26c9cd0d89d"));
    CHECK(Sha1::digest(as_u8("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
          hex_array<20>("84983e441c3bd26ebaae4aa1f95129e5e54670f1"));

    // Verify empty update, streaming split, and non-mutating finalize snapshot.
    Sha1 h;
    h.update(std::span<const std::uint8_t>{static_cast<const std::uint8_t*>(nullptr), 0});
    h.update(as_u8("abcdbcdecdef"));
    CHECK(h.finalize() == Sha1::digest(as_u8("abcdbcdecdef")));
    h.update({});
    h.update(as_u8("defgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
    CHECK(h.finalize() ==
          hex_array<20>("84983e441c3bd26ebaae4aa1f95129e5e54670f1"));

    // Backend delegation matches direct Sha1::digest.
    CHECK(default_crypto_backend().sha1(as_u8("abc")) ==
          hex_array<20>("a9993e364706816aba3e25717850c26c9cd0d89d"));

    // reset() restores initial state cleanly.
    h.reset();
    h.update(as_u8("abc"));
    CHECK(h.finalize() ==
          hex_array<20>("a9993e364706816aba3e25717850c26c9cd0d89d"));
}

TEST_CASE("aes128_fips197_and_nist_cbc_vectors") {
    // FIPS 197 Appendix C.1
    {
        const auto key = hex_array<16>("000102030405060708090a0b0c0d0e0f");
        const auto ct = hex_array<16>("69c4e0d86a7b0430d8cdb78070b4c55a");
        const auto want_pt = hex_array<16>("00112233445566778899aabbccddeeff");
        std::array<std::uint8_t, 16> pt{};
        Aes128Decryptor dec(key);
        dec.decrypt_block(ct, pt);
        CHECK(pt == want_pt);
    }

    // FIPS 197 Appendix B
    {
        const auto key = hex_array<16>("2b7e151628aed2a6abf7158809cf4f3c");
        const auto ct = hex_array<16>("3925841d02dc09fbdc118597196a0b32");
        const auto want_pt = hex_array<16>("3243f6a8885a308d313198a2e0370734");
        std::array<std::uint8_t, 16> pt{};
        Aes128Decryptor dec(key);
        dec.decrypt_block(ct, pt);
        CHECK(pt == want_pt);
    }

    // NIST SP 800-38A F.2.2 CBC-AES128.Decrypt (4 blocks)
    {
        const auto key = hex_array<16>("2b7e151628aed2a6abf7158809cf4f3c");
        const auto iv_orig = hex_array<16>("000102030405060708090a0b0c0d0e0f");
        const auto ct_orig = from_hex(
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516"
            "3ff1caa1681fac09120eca307586e1a7");
        const auto want_pt = from_hex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710");

        auto buf = ct_orig;
        auto iv = iv_orig;
        default_crypto_backend().aes128_cbc_decrypt_inplace(key, iv, buf);
        CHECK(buf == want_pt);
        CHECK(std::equal(iv.begin(), iv.end(), ct_orig.begin() + 48));

        // 2+2 chunked split produces identical output and IV.
        auto buf_split = ct_orig;
        auto iv_split = iv_orig;
        Aes128Decryptor dec(key);
        dec.decrypt_cbc_inplace(iv_split, std::span<std::uint8_t>(buf_split.data(), 32));
        dec.decrypt_cbc_inplace(iv_split, std::span<std::uint8_t>(buf_split.data() + 32, 32));
        CHECK(buf_split == want_pt);
        CHECK(iv_split == iv);

        // Empty input is a no-op preserving IV.
        auto iv_empty = iv_orig;
        dec.decrypt_cbc_inplace(iv_empty, {});
        CHECK(iv_empty == iv_orig);
    }
}

TEST_CASE("rar4_kdf_short_and_long_password_vectors") {
    const auto& backend = default_crypto_backend();

    // Short password (< 28 chars, UTF-16LE + 8-byte salt < 64 bytes)
    {
        const std::array<std::uint8_t, 8> salt = {1, 2, 3, 4, 5, 6, 7, 8};
        auto data = from_hex(
            "5e59cea116caa21d4dc505eba93f7bcd"
            "0d04ffea60673daf6a8f02b203c87dde");
        const std::string_view want_pt = "0123456789abcdefRAR AES CBC data";

        const auto keys = backend.derive_rar4_keys(as_u8("password"), salt);
        auto iv = keys.iv;
        backend.aes128_cbc_decrypt_inplace(keys.aes_key, iv, data);
        CHECK_EQ(data.size(), want_pt.size());
        CHECK(std::equal(data.begin(), data.end(), as_u8(want_pt).begin()));
    }

    // Long password (>= 28 chars, UTF-16LE + 8-byte salt >= 64 bytes, triggers SHA-1 block rewrite)
    {
        const std::string_view pw =
            "this-password-is-deliberately-long-enough-to-exceed-64-bytes-utf16";
        const std::array<std::uint8_t, 8> salt = {'l', 'o', 'n', 'g', 's', 'a', 'l', 't'};
        auto data = from_hex(
            "b9a7ac4b810a5cf16ed45a4cbc1e2eef"
            "537b89637ac57a1efc433c18eafd54ed");
        const std::string_view want_pt = "0123456789abcdefRAR AES CBC data";

        const auto keys = backend.derive_rar4_keys(as_u8(pw), salt);
        auto iv = keys.iv;
        backend.aes128_cbc_decrypt_inplace(keys.aes_key, iv, data);
        CHECK_EQ(data.size(), want_pt.size());
        CHECK(std::equal(data.begin(), data.end(), as_u8(want_pt).begin()));
    }

    // UTF-16LE encoding: astral code point (U+1F600), BMP CJK (U+4E2D), and ill-formed UTF-8 -> U+FFFD
    {
        std::array<std::uint8_t, 127u * 4u> out{};
        const std::size_t n_astral = encode_rar4_password_utf16le(as_u8("\xF0\x9F\x98\x80"), out);
        CHECK_EQ(n_astral, 4u);
        CHECK_EQ(out[0], 0x3Du);
        CHECK_EQ(out[1], 0xD8u);
        CHECK_EQ(out[2], 0x00u);
        CHECK_EQ(out[3], 0xDEu);

        const std::array<std::uint8_t, 1> bad_byte = {0xFFu};
        const std::size_t n_bad = encode_rar4_password_utf16le(bad_byte, out);
        CHECK_EQ(n_bad, 2u);
        CHECK_EQ(out[0], 0xFDu);
        CHECK_EQ(out[1], 0xFFu);

        // Ill-formed byte derives identical key to explicit U+FFFD ("\xEF\xBF\xBD").
        const std::array<std::uint8_t, 8> salt = {9, 8, 7, 6, 5, 4, 3, 2};
        const auto k_bad = backend.derive_rar4_keys(bad_byte, salt);
        const auto k_fffd = backend.derive_rar4_keys(as_u8("\xEF\xBF\xBD"), salt);
        CHECK(k_bad.aes_key == k_fffd.aes_key);
        CHECK(k_bad.iv == k_fffd.iv);
    }

    // Clamping at 127 Unicode scalar values
    {
        const std::string cjk_char = "\xE4\xB8\xAD";
        std::string pw126;
        for (int i = 0; i < 126; ++i) pw126 += cjk_char;
        const std::string pw127 = pw126 + cjk_char;
        const std::string pw130 = pw127 + "XYZ";

        const std::array<std::uint8_t, 8> salt = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        const auto k126 = backend.derive_rar4_keys(as_u8(pw126), salt);
        const auto k127 = backend.derive_rar4_keys(as_u8(pw127), salt);
        const auto k130 = backend.derive_rar4_keys(as_u8(pw130), salt);
        CHECK(k127.aes_key == k130.aes_key);
        CHECK(k127.iv == k130.iv);
        CHECK(k126.aes_key != k127.aes_key);
    }
}

TEST_CASE("rar4_kdf_cache") {
    const auto& backend = default_crypto_backend();
    const std::array<std::uint8_t, 8> salt1 = {1, 2, 3, 4, 5, 6, 7, 8};
    const std::array<std::uint8_t, 8> salt2 = {8, 7, 6, 5, 4, 3, 2, 1};

    Rar4KdfCache cache(backend);
    CHECK_EQ(cache.size(), 0u);

    const auto c1 = cache.get_or_derive("secret", salt1);
    const auto c2 = cache.get_or_derive("secret", salt1);
    CHECK(c1.aes_key == c2.aes_key);
    CHECK(c1.iv == c2.iv);
    CHECK_EQ(cache.size(), 1u);

    const auto direct = backend.derive_rar4_keys(as_u8("secret"), salt1);
    CHECK(c1.aes_key == direct.aes_key);
    CHECK(c1.iv == direct.iv);

    const auto c3 = cache.get_or_derive("secret", salt2);
    CHECK(c3.aes_key != c1.aes_key);
    CHECK_EQ(cache.size(), 2u);

    // Equivalent password past 127 scalar values hits existing entry.
    const std::string pw127(127, 'k');
    const std::string pw132 = pw127 + "extra";
    const auto k127 = cache.get_or_derive(pw127, salt1);
    CHECK_EQ(cache.size(), 3u);
    const auto k132 = cache.get_or_derive(pw132, salt1);
    CHECK_EQ(cache.size(), 3u);
    CHECK(k127.aes_key == k132.aes_key);
    CHECK(k127.iv == k132.iv);

    cache.clear();
    CHECK_EQ(cache.size(), 0u);
}

TEST_CASE("rar15_and_rar20_legacy_cipher_vectors") {
    // RAR 1.5 known stream cipher vector
    {
        const std::string_view pt_str = "hello world";
        std::vector<std::uint8_t> buf(pt_str.size());
        std::memcpy(buf.data(), pt_str.data(), pt_str.size());
        const auto want_ct = from_hex("2bb9f39c41a6aae71a7a7b");

        Rar15Decryptor enc(as_u8("password"));
        enc.decrypt_inplace(buf);
        CHECK(buf == want_ct);

        Rar15Decryptor dec(as_u8("password"));
        dec.decrypt_inplace(buf);
        CHECK(std::equal(buf.begin(), buf.end(), as_u8(pt_str).begin()));

        // Password is treated as a legacy C-string (truncated at NUL).
        auto buf_nul = want_ct;
        Rar15Decryptor dec_nul(as_u8(std::string_view("password\0ignored", 16)));
        dec_nul.decrypt_inplace(buf_nul);
        CHECK(std::equal(buf_nul.begin(), buf_nul.end(), as_u8(pt_str).begin()));

        // skip() advances keystream identically to decrypt_inplace().
        std::vector<std::uint8_t> tail(want_ct.begin() + 5, want_ct.end());
        Rar15Decryptor dec_skip(as_u8("password"));
        dec_skip.skip(5);
        dec_skip.decrypt_inplace(tail);
        CHECK(std::equal(tail.begin(), tail.end(), as_u8(pt_str.substr(5)).begin()));
    }

    // RAR 2.0 known 16-byte block cipher vector
    {
        const std::string_view want_pt = "0123456789abcdefRAR2.0 block pad";
        auto buf = from_hex(
            "b714545a558bcaf7bc1838171d9e31ab"
            "814072fe027676654aa53f4bb30cad07");

        Rar20Decryptor dec(as_u8("password"));
        const auto res = dec.decrypt_inplace(buf);
        CHECK(res.has_value());
        CHECK_EQ(buf.size(), want_pt.size());
        CHECK(std::equal(buf.begin(), buf.end(), as_u8(want_pt).begin()));

        // Empty input is a no-op that preserves decryptor state.
        {
            Rar20Decryptor dec_empty(as_u8("password"));
            const auto empty_res = dec_empty.decrypt_inplace({});
            CHECK(empty_res.has_value());
            auto buf_after_empty = from_hex(
                "b714545a558bcaf7bc1838171d9e31ab"
                "814072fe027676654aa53f4bb30cad07");
            CHECK(dec_empty.decrypt_inplace(buf_after_empty).has_value());
            CHECK(std::equal(buf_after_empty.begin(), buf_after_empty.end(), as_u8(want_pt).begin()));
        }

        // Multi-block (4 blocks = 64 bytes): single call matches split calls and decrypt_block().
        {
            std::vector<std::uint8_t> ct_multi(64u);
            for (std::size_t i = 0u; i < ct_multi.size(); ++i) {
                ct_multi[i] = static_cast<std::uint8_t>((i * 41u + 7u) & 0xFFu);
            }
            auto pt_single = ct_multi;
            Rar20Decryptor dec_single(as_u8("password"));
            CHECK(dec_single.decrypt_inplace(pt_single).has_value());

            auto pt_split = ct_multi;
            Rar20Decryptor dec_split(as_u8("password"));
            CHECK(dec_split.decrypt_inplace(std::span<std::uint8_t>(pt_split.data(), 16u)).has_value());
            CHECK(dec_split.decrypt_inplace(std::span<std::uint8_t>(pt_split.data() + 16u, 32u)).has_value());
            CHECK(dec_split.decrypt_inplace(std::span<std::uint8_t>(pt_split.data() + 48u, 16u)).has_value());
            CHECK(pt_split == pt_single);

            auto pt_blk = ct_multi;
            Rar20Decryptor dec_blk(as_u8("password"));
            for (std::size_t off = 0u; off < pt_blk.size(); off += Rar20Decryptor::kBlockBytes) {
                dec_blk.decrypt_block(
                    std::span<std::uint8_t, Rar20Decryptor::kBlockBytes>(pt_blk.data() + off, Rar20Decryptor::kBlockBytes));
            }
            CHECK(pt_blk == pt_single);
            CHECK(pt_single != ct_multi);
        }

        // Wrong key succeeds structurally but does not recover known plaintext.
        {
            auto wrong_buf = from_hex(
                "b714545a558bcaf7bc1838171d9e31ab"
                "814072fe027676654aa53f4bb30cad07");
            Rar20Decryptor dec_wrong(as_u8("Password"));
            CHECK(dec_wrong.decrypt_inplace(wrong_buf).has_value());
            CHECK(!std::equal(wrong_buf.begin(), wrong_buf.end(), as_u8(want_pt).begin()));
            CHECK(!std::equal(wrong_buf.begin(), wrong_buf.begin() + 16, as_u8(want_pt).begin()));
        }

        // Unaligned tail must fail with CorruptData without mutating the buffer.
        std::vector<std::uint8_t> partial(17, 0x42u);
        const auto partial_orig = partial;
        Rar20Decryptor dec2(as_u8("password"));
        const auto bad = dec2.decrypt_inplace(partial);
        CHECK(!bad.has_value());
        CHECK_EQ(bad.error().code, ErrorCode::CorruptData);
        CHECK(partial == partial_orig);
    }
}

UNRARUN_TEST_MAIN()

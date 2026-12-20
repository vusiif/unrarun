// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/simd_x86.hpp"

#if defined(UNRARUN_HAS_X86_SIMD) && \
    (defined(_M_X64) || defined(_M_IX86) || defined(__x86_64__) || defined(__i386__))

#include "crypto/secure_zero.hpp"

#include <smmintrin.h>
#include <wmmintrin.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace unrarun::detail {

namespace {

static_assert(sizeof(__m128i) == 16u);

inline __m128i loadu_128(const std::uint8_t* ptr) noexcept {
    __m128i v{};
    std::memcpy(&v, ptr, 16u);
    return v;
}

inline void storeu_128(std::uint8_t* ptr, __m128i v) noexcept {
    std::memcpy(ptr, &v, 16u);
}

inline __m128i aes_key_assist_xor(__m128i key, __m128i shuffled_assist) noexcept {
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, shuffled_assist);
}

template <int Rcon>
inline __m128i aes128_expand_step(__m128i key) noexcept {
    const __m128i assist = _mm_aeskeygenassist_si128(key, Rcon);
    return aes_key_assist_xor(key, _mm_shuffle_epi32(assist, _MM_SHUFFLE(3, 3, 3, 3)));
}

template <int Rcon>
inline __m128i aes256_expand_even(__m128i k0, __m128i k1) noexcept {
    const __m128i assist = _mm_aeskeygenassist_si128(k1, Rcon);
    return aes_key_assist_xor(k0, _mm_shuffle_epi32(assist, _MM_SHUFFLE(3, 3, 3, 3)));
}

inline __m128i aes256_expand_odd(__m128i k1, __m128i k0_next) noexcept {
    const __m128i assist = _mm_aeskeygenassist_si128(k0_next, 0x00);
    return aes_key_assist_xor(k1, _mm_shuffle_epi32(assist, _MM_SHUFFLE(2, 2, 2, 2)));
}

template <std::size_t Rounds>
inline void aes_cbc_decrypt_inplace_impl(
    const std::array<__m128i, Rounds + 1u>& dec_rk,
    std::span<std::uint8_t, 16> iv_inout,
    std::span<std::uint8_t> blocks_inout) noexcept {
    assert((blocks_inout.size() % 16u) == 0u);
    if (blocks_inout.empty()) {
        return;
    }

    __m128i prev = loadu_128(iv_inout.data());
    std::size_t off = 0u;
    const std::size_t total = blocks_inout.size();

    while (off + 64u <= total) {
        std::uint8_t* p = blocks_inout.data() + off;
        const __m128i c0 = loadu_128(p + 0u);
        const __m128i c1 = loadu_128(p + 16u);
        const __m128i c2 = loadu_128(p + 32u);
        const __m128i c3 = loadu_128(p + 48u);

        const __m128i rk0 = dec_rk[0];
        __m128i b0 = _mm_xor_si128(c0, rk0);
        __m128i b1 = _mm_xor_si128(c1, rk0);
        __m128i b2 = _mm_xor_si128(c2, rk0);
        __m128i b3 = _mm_xor_si128(c3, rk0);

        for (std::size_t r = 1u; r < Rounds; ++r) {
            const __m128i rk = dec_rk[r];
            b0 = _mm_aesdec_si128(b0, rk);
            b1 = _mm_aesdec_si128(b1, rk);
            b2 = _mm_aesdec_si128(b2, rk);
            b3 = _mm_aesdec_si128(b3, rk);
        }

        const __m128i rk_last = dec_rk[Rounds];
        b0 = _mm_aesdeclast_si128(b0, rk_last);
        b1 = _mm_aesdeclast_si128(b1, rk_last);
        b2 = _mm_aesdeclast_si128(b2, rk_last);
        b3 = _mm_aesdeclast_si128(b3, rk_last);

        storeu_128(p + 0u, _mm_xor_si128(b0, prev));
        storeu_128(p + 16u, _mm_xor_si128(b1, c0));
        storeu_128(p + 32u, _mm_xor_si128(b2, c1));
        storeu_128(p + 48u, _mm_xor_si128(b3, c2));

        prev = c3;
        off += 64u;
    }

    while (off + 16u <= total) {
        std::uint8_t* p = blocks_inout.data() + off;
        const __m128i c0 = loadu_128(p);

        __m128i b0 = _mm_xor_si128(c0, dec_rk[0]);
        for (std::size_t r = 1u; r < Rounds; ++r) {
            b0 = _mm_aesdec_si128(b0, dec_rk[r]);
        }
        b0 = _mm_aesdeclast_si128(b0, dec_rk[Rounds]);

        storeu_128(p, _mm_xor_si128(b0, prev));
        prev = c0;
        off += 16u;
    }

    storeu_128(iv_inout.data(), prev);
}

} // namespace

void aes128_cbc_decrypt_inplace_aesni(
    std::span<const std::uint8_t, 16> key,
    std::span<std::uint8_t, 16> iv_inout,
    std::span<std::uint8_t> blocks_inout) noexcept {
    assert((blocks_inout.size() % 16u) == 0u);
    if (blocks_inout.empty()) {
        return;
    }

    std::array<__m128i, 11> enc_rk{};
    enc_rk[0] = loadu_128(key.data());
    enc_rk[1] = aes128_expand_step<0x01>(enc_rk[0]);
    enc_rk[2] = aes128_expand_step<0x02>(enc_rk[1]);
    enc_rk[3] = aes128_expand_step<0x04>(enc_rk[2]);
    enc_rk[4] = aes128_expand_step<0x08>(enc_rk[3]);
    enc_rk[5] = aes128_expand_step<0x10>(enc_rk[4]);
    enc_rk[6] = aes128_expand_step<0x20>(enc_rk[5]);
    enc_rk[7] = aes128_expand_step<0x40>(enc_rk[6]);
    enc_rk[8] = aes128_expand_step<0x80>(enc_rk[7]);
    enc_rk[9] = aes128_expand_step<0x1B>(enc_rk[8]);
    enc_rk[10] = aes128_expand_step<0x36>(enc_rk[9]);

    std::array<__m128i, 11> dec_rk{};
    dec_rk[0] = enc_rk[10];
    for (std::size_t r = 1u; r < 10u; ++r) {
        dec_rk[r] = _mm_aesimc_si128(enc_rk[10u - r]);
    }
    dec_rk[10] = enc_rk[0];

    aes_cbc_decrypt_inplace_impl<10u>(dec_rk, iv_inout, blocks_inout);

    secure_zero(enc_rk.data(), sizeof(enc_rk));
    secure_zero(dec_rk.data(), sizeof(dec_rk));
}

void aes256_cbc_decrypt_inplace_aesni(
    std::span<const std::uint8_t, 32> key,
    std::span<std::uint8_t, 16> iv_inout,
    std::span<std::uint8_t> blocks_inout) noexcept {
    assert((blocks_inout.size() % 16u) == 0u);
    if (blocks_inout.empty()) {
        return;
    }

    std::array<__m128i, 15> enc_rk{};
    enc_rk[0] = loadu_128(key.data() + 0u);
    enc_rk[1] = loadu_128(key.data() + 16u);
    enc_rk[2] = aes256_expand_even<0x01>(enc_rk[0], enc_rk[1]);
    enc_rk[3] = aes256_expand_odd(enc_rk[1], enc_rk[2]);
    enc_rk[4] = aes256_expand_even<0x02>(enc_rk[2], enc_rk[3]);
    enc_rk[5] = aes256_expand_odd(enc_rk[3], enc_rk[4]);
    enc_rk[6] = aes256_expand_even<0x04>(enc_rk[4], enc_rk[5]);
    enc_rk[7] = aes256_expand_odd(enc_rk[5], enc_rk[6]);
    enc_rk[8] = aes256_expand_even<0x08>(enc_rk[6], enc_rk[7]);
    enc_rk[9] = aes256_expand_odd(enc_rk[7], enc_rk[8]);
    enc_rk[10] = aes256_expand_even<0x10>(enc_rk[8], enc_rk[9]);
    enc_rk[11] = aes256_expand_odd(enc_rk[9], enc_rk[10]);
    enc_rk[12] = aes256_expand_even<0x20>(enc_rk[10], enc_rk[11]);
    enc_rk[13] = aes256_expand_odd(enc_rk[11], enc_rk[12]);
    enc_rk[14] = aes256_expand_even<0x40>(enc_rk[12], enc_rk[13]);

    std::array<__m128i, 15> dec_rk{};
    dec_rk[0] = enc_rk[14];
    for (std::size_t r = 1u; r < 14u; ++r) {
        dec_rk[r] = _mm_aesimc_si128(enc_rk[14u - r]);
    }
    dec_rk[14] = enc_rk[0];

    aes_cbc_decrypt_inplace_impl<14u>(dec_rk, iv_inout, blocks_inout);

    secure_zero(enc_rk.data(), sizeof(enc_rk));
    secure_zero(dec_rk.data(), sizeof(dec_rk));
}

} // namespace unrarun::detail

#endif // defined(UNRARUN_HAS_X86_SIMD) && x86 arch

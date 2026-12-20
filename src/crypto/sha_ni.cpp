// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/simd_x86.hpp"

#if defined(UNRARUN_HAS_X86_SIMD) && \
    (defined(_M_X64) || defined(_M_IX86) || defined(__x86_64__) || defined(__i386__))

#include <immintrin.h>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace unrarun::detail {

namespace {

static_assert(sizeof(__m128i) == 16u);

inline __m128i loadu_128(const void* ptr) noexcept {
    __m128i v{};
    std::memcpy(&v, ptr, 16u);
    return v;
}

inline void storeu_128(void* ptr, __m128i v) noexcept {
    std::memcpy(ptr, &v, 16u);
}

inline constexpr std::array<std::uint32_t, 64> kSha256K = {
    0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u, 0x923F82A4u, 0xAB1C5ED5u,
    0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u, 0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u,
    0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
    0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u, 0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u,
    0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u, 0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u,
    0xA2BFE8A1u, 0xA81A664Bu, 0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
    0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
    0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u, 0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u,
};

inline void sha256_4rounds(__m128i& state0, __m128i& state1, __m128i w, const std::uint32_t* k) noexcept {
    __m128i msg = _mm_add_epi32(w, loadu_128(k));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
}

} // namespace

void sha256_compress_shani(
    std::uint32_t state[8],
    const std::uint8_t* blocks,
    std::size_t block_count) noexcept {
    if (block_count == 0u) {
        return;
    }

    const __m128i shuf_mask = _mm_set_epi64x(
        std::bit_cast<std::int64_t>(0x0c0d0e0f08090a0bu),
        std::bit_cast<std::int64_t>(0x0405060700010203u));

    // Load initial state: [A,B,C,D] and [E,F,G,H]
    __m128i tmp = loadu_128(state);
    __m128i state1 = loadu_128(state + 4);

    // Permute to Intel SHA-NI layout:
    //   state0 = {A, B, E, F} (lane 3 = A, lane 0 = F)
    //   state1 = {C, D, G, H} (lane 3 = C, lane 0 = H)
    tmp = _mm_shuffle_epi32(tmp, 0xB1);         // {C, D, A, B}
    state1 = _mm_shuffle_epi32(state1, 0x1B);   // {E, F, G, H}
    __m128i state0 = _mm_alignr_epi8(tmp, state1, 8);
    state1 = _mm_blend_epi16(state1, tmp, 0xF0);

    for (std::size_t bi = 0u; bi < block_count; ++bi) {
        const std::uint8_t* block = blocks + bi * 64u;
        const __m128i abef_save = state0;
        const __m128i cdgh_save = state1;

        __m128i msg0 = _mm_shuffle_epi8(loadu_128(block + 0u), shuf_mask);
        __m128i msg1 = _mm_shuffle_epi8(loadu_128(block + 16u), shuf_mask);
        __m128i msg2 = _mm_shuffle_epi8(loadu_128(block + 32u), shuf_mask);
        __m128i msg3 = _mm_shuffle_epi8(loadu_128(block + 48u), shuf_mask);

        // Rounds 0..15
        sha256_4rounds(state0, state1, msg0, &kSha256K[0]);
        sha256_4rounds(state0, state1, msg1, &kSha256K[4]);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);
        sha256_4rounds(state0, state1, msg2, &kSha256K[8]);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);
        sha256_4rounds(state0, state1, msg3, &kSha256K[12]);
        msg0 = _mm_sha256msg2_epu32(_mm_add_epi32(msg0, _mm_alignr_epi8(msg3, msg2, 4)), msg3);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);

        // Rounds 16..31
        sha256_4rounds(state0, state1, msg0, &kSha256K[16]);
        msg1 = _mm_sha256msg2_epu32(_mm_add_epi32(msg1, _mm_alignr_epi8(msg0, msg3, 4)), msg0);
        msg3 = _mm_sha256msg1_epu32(msg3, msg0);
        sha256_4rounds(state0, state1, msg1, &kSha256K[20]);
        msg2 = _mm_sha256msg2_epu32(_mm_add_epi32(msg2, _mm_alignr_epi8(msg1, msg0, 4)), msg1);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);
        sha256_4rounds(state0, state1, msg2, &kSha256K[24]);
        msg3 = _mm_sha256msg2_epu32(_mm_add_epi32(msg3, _mm_alignr_epi8(msg2, msg1, 4)), msg2);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);
        sha256_4rounds(state0, state1, msg3, &kSha256K[28]);
        msg0 = _mm_sha256msg2_epu32(_mm_add_epi32(msg0, _mm_alignr_epi8(msg3, msg2, 4)), msg3);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);

        // Rounds 32..47
        sha256_4rounds(state0, state1, msg0, &kSha256K[32]);
        msg1 = _mm_sha256msg2_epu32(_mm_add_epi32(msg1, _mm_alignr_epi8(msg0, msg3, 4)), msg0);
        msg3 = _mm_sha256msg1_epu32(msg3, msg0);
        sha256_4rounds(state0, state1, msg1, &kSha256K[36]);
        msg2 = _mm_sha256msg2_epu32(_mm_add_epi32(msg2, _mm_alignr_epi8(msg1, msg0, 4)), msg1);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);
        sha256_4rounds(state0, state1, msg2, &kSha256K[40]);
        msg3 = _mm_sha256msg2_epu32(_mm_add_epi32(msg3, _mm_alignr_epi8(msg2, msg1, 4)), msg2);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);
        sha256_4rounds(state0, state1, msg3, &kSha256K[44]);
        msg0 = _mm_sha256msg2_epu32(_mm_add_epi32(msg0, _mm_alignr_epi8(msg3, msg2, 4)), msg3);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);

        // Rounds 48..63
        sha256_4rounds(state0, state1, msg0, &kSha256K[48]);
        msg1 = _mm_sha256msg2_epu32(_mm_add_epi32(msg1, _mm_alignr_epi8(msg0, msg3, 4)), msg0);
        msg3 = _mm_sha256msg1_epu32(msg3, msg0);
        sha256_4rounds(state0, state1, msg1, &kSha256K[52]);
        msg2 = _mm_sha256msg2_epu32(_mm_add_epi32(msg2, _mm_alignr_epi8(msg1, msg0, 4)), msg1);
        sha256_4rounds(state0, state1, msg2, &kSha256K[56]);
        msg3 = _mm_sha256msg2_epu32(_mm_add_epi32(msg3, _mm_alignr_epi8(msg2, msg1, 4)), msg2);
        sha256_4rounds(state0, state1, msg3, &kSha256K[60]);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }

    // Permute back to [A,B,C,D] and [E,F,G,H]
    tmp = _mm_shuffle_epi32(state0, 0x1B);      // {F, E, B, A}
    state1 = _mm_shuffle_epi32(state1, 0xB1);   // {D, C, H, G}
    const __m128i abcd = _mm_blend_epi16(tmp, state1, 0xF0);
    const __m128i efgh = _mm_alignr_epi8(state1, tmp, 8);

    storeu_128(state, abcd);
    storeu_128(state + 4, efgh);
}

void sha1_compress_shani(
    std::uint32_t state[5],
    const std::uint8_t* blocks,
    std::size_t block_count) noexcept {
    if (block_count == 0u) {
        return;
    }

    const __m128i shuf_mask = _mm_set_epi64x(
        std::bit_cast<std::int64_t>(0x0001020304050607u),
        std::bit_cast<std::int64_t>(0x08090a0b0c0d0e0fu));

    // Load initial state: abcd = {A, B, C, D} (lane 3 = A, lane 0 = D), e0 = {E, 0, 0, 0}
    __m128i abcd = _mm_shuffle_epi32(loadu_128(state), 0x1B);
    __m128i e0 = _mm_set_epi32(std::bit_cast<int>(state[4]), 0, 0, 0);

    for (std::size_t bi = 0u; bi < block_count; ++bi) {
        const std::uint8_t* block = blocks + bi * 64u;
        const __m128i abcd_save = abcd;
        const __m128i e0_save = e0;

        __m128i msg0 = _mm_shuffle_epi8(loadu_128(block + 0u), shuf_mask);
        __m128i msg1 = _mm_shuffle_epi8(loadu_128(block + 16u), shuf_mask);
        __m128i msg2 = _mm_shuffle_epi8(loadu_128(block + 32u), shuf_mask);
        __m128i msg3 = _mm_shuffle_epi8(loadu_128(block + 48u), shuf_mask);

        // Rounds 0..19 (imm8 = 0)
        e0 = _mm_add_epi32(e0, msg0);
        __m128i e1 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);

        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);

        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
        msg1 = _mm_sha1msg1_epu32(msg1, msg2);
        msg0 = _mm_xor_si128(msg0, msg2);

        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        msg0 = _mm_sha1msg2_epu32(msg0, msg3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        msg2 = _mm_sha1msg1_epu32(msg2, msg3);
        msg1 = _mm_xor_si128(msg1, msg3);

        e0 = _mm_sha1nexte_epu32(e0, msg0);
        e1 = abcd;
        msg1 = _mm_sha1msg2_epu32(msg1, msg0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
        msg3 = _mm_sha1msg1_epu32(msg3, msg0);
        msg2 = _mm_xor_si128(msg2, msg0);

        // Rounds 20..39 (imm8 = 1)
        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        msg2 = _mm_sha1msg2_epu32(msg2, msg1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);
        msg3 = _mm_xor_si128(msg3, msg1);

        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        msg3 = _mm_sha1msg2_epu32(msg3, msg2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
        msg1 = _mm_sha1msg1_epu32(msg1, msg2);
        msg0 = _mm_xor_si128(msg0, msg2);

        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        msg0 = _mm_sha1msg2_epu32(msg0, msg3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
        msg2 = _mm_sha1msg1_epu32(msg2, msg3);
        msg1 = _mm_xor_si128(msg1, msg3);

        e0 = _mm_sha1nexte_epu32(e0, msg0);
        e1 = abcd;
        msg1 = _mm_sha1msg2_epu32(msg1, msg0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
        msg3 = _mm_sha1msg1_epu32(msg3, msg0);
        msg2 = _mm_xor_si128(msg2, msg0);

        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        msg2 = _mm_sha1msg2_epu32(msg2, msg1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);
        msg3 = _mm_xor_si128(msg3, msg1);

        // Rounds 40..59 (imm8 = 2)
        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        msg3 = _mm_sha1msg2_epu32(msg3, msg2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
        msg1 = _mm_sha1msg1_epu32(msg1, msg2);
        msg0 = _mm_xor_si128(msg0, msg2);

        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        msg0 = _mm_sha1msg2_epu32(msg0, msg3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
        msg2 = _mm_sha1msg1_epu32(msg2, msg3);
        msg1 = _mm_xor_si128(msg1, msg3);

        e0 = _mm_sha1nexte_epu32(e0, msg0);
        e1 = abcd;
        msg1 = _mm_sha1msg2_epu32(msg1, msg0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
        msg3 = _mm_sha1msg1_epu32(msg3, msg0);
        msg2 = _mm_xor_si128(msg2, msg0);

        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        msg2 = _mm_sha1msg2_epu32(msg2, msg1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);
        msg3 = _mm_xor_si128(msg3, msg1);

        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        msg3 = _mm_sha1msg2_epu32(msg3, msg2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
        msg1 = _mm_sha1msg1_epu32(msg1, msg2);
        msg0 = _mm_xor_si128(msg0, msg2);

        // Rounds 60..79 (imm8 = 3)
        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        msg0 = _mm_sha1msg2_epu32(msg0, msg3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
        msg2 = _mm_sha1msg1_epu32(msg2, msg3);
        msg1 = _mm_xor_si128(msg1, msg3);

        e0 = _mm_sha1nexte_epu32(e0, msg0);
        e1 = abcd;
        msg1 = _mm_sha1msg2_epu32(msg1, msg0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
        msg3 = _mm_sha1msg1_epu32(msg3, msg0);
        msg2 = _mm_xor_si128(msg2, msg0);

        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        msg2 = _mm_sha1msg2_epu32(msg2, msg1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
        msg3 = _mm_xor_si128(msg3, msg1);

        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        msg3 = _mm_sha1msg2_epu32(msg3, msg2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);

        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);

        e0 = _mm_sha1nexte_epu32(e0, e0_save);
        abcd = _mm_add_epi32(abcd, abcd_save);
        e0 = _mm_set_epi32(_mm_extract_epi32(e0, 3), 0, 0, 0);
    }

    storeu_128(state, _mm_shuffle_epi32(abcd, 0x1B));
    state[4] = std::bit_cast<std::uint32_t>(_mm_extract_epi32(e0, 3));
}

} // namespace unrarun::detail

#endif // defined(UNRARUN_HAS_X86_SIMD) && x86 arch

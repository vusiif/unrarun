// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace unrarun::detail::aes {

constexpr std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1u) != 0u) {
            p ^= a;
        }
        const bool hi = (a & 0x80u) != 0u;
        a = static_cast<std::uint8_t>(a << 1u);
        if (hi) {
            a ^= 0x1Bu;
        }
        b >>= 1u;
    }
    return p;
}

constexpr std::uint8_t gf_pow(std::uint8_t a, int exp) noexcept {
    std::uint8_t res = 1;
    while (exp > 0) {
        if ((exp & 1) != 0) {
            res = gf_mul(res, a);
        }
        a = gf_mul(a, a);
        exp >>= 1;
    }
    return res;
}

constexpr std::uint8_t rotl8(std::uint8_t x, unsigned r) noexcept {
    return static_cast<std::uint8_t>((x << r) | (x >> (8u - r)));
}

struct AesTables {
    std::array<std::uint8_t, 256> sbox{};
    std::array<std::uint8_t, 256> inv_sbox{};
    std::array<std::uint8_t, 256> mul9{};
    std::array<std::uint8_t, 256> mul11{};
    std::array<std::uint8_t, 256> mul13{};
    std::array<std::uint8_t, 256> mul14{};
};

constexpr AesTables make_aes_tables() noexcept {
    AesTables t{};
    for (int i = 0; i < 256; ++i) {
        const auto x = static_cast<std::uint8_t>(i);
        const std::uint8_t inv = (x == 0u) ? std::uint8_t{0u} : gf_pow(x, 254);
        const std::uint8_t s = static_cast<std::uint8_t>(
            inv ^ rotl8(inv, 1u) ^ rotl8(inv, 2u) ^ rotl8(inv, 3u) ^ rotl8(inv, 4u) ^ 0x63u);
        t.sbox[static_cast<std::size_t>(i)] = s;
        t.inv_sbox[static_cast<std::size_t>(s)] = x;
        t.mul9[static_cast<std::size_t>(i)] = gf_mul(x, 9u);
        t.mul11[static_cast<std::size_t>(i)] = gf_mul(x, 11u);
        t.mul13[static_cast<std::size_t>(i)] = gf_mul(x, 13u);
        t.mul14[static_cast<std::size_t>(i)] = gf_mul(x, 14u);
    }
    return t;
}

inline constexpr AesTables kTables = make_aes_tables();

// Rcon[1..10] covers both AES-128 (uses 1..10) and AES-256 (uses 1..7).
inline constexpr std::array<std::uint8_t, 11> kRcon = {
    0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1Bu, 0x36u,
};

inline void add_round_key(
    std::array<std::uint8_t, 16>& state,
    const std::array<std::uint8_t, 16>& rk) noexcept {
    for (std::size_t i = 0; i < 16; ++i) {
        state[i] ^= rk[i];
    }
}

inline void inv_shift_rows(std::array<std::uint8_t, 16>& s) noexcept {
    // Column-major 4x4 state:
    // row 1: indices 1, 5, 9, 13 -> shift right by 1
    std::uint8_t t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;

    // row 2: indices 2, 6, 10, 14 -> shift right by 2
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    // row 3: indices 3, 7, 11, 15 -> shift right by 3 (left by 1)
    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

inline void inv_sub_bytes(std::array<std::uint8_t, 16>& s) noexcept {
    for (auto& b : s) {
        b = kTables.inv_sbox[b];
    }
}

inline void inv_mix_columns(std::array<std::uint8_t, 16>& s) noexcept {
    for (std::size_t c = 0; c < 4; ++c) {
        const std::size_t i = c * 4;
        const std::uint8_t a0 = s[i + 0];
        const std::uint8_t a1 = s[i + 1];
        const std::uint8_t a2 = s[i + 2];
        const std::uint8_t a3 = s[i + 3];

        s[i + 0] = static_cast<std::uint8_t>(
            kTables.mul14[a0] ^ kTables.mul11[a1] ^ kTables.mul13[a2] ^ kTables.mul9[a3]);
        s[i + 1] = static_cast<std::uint8_t>(
            kTables.mul9[a0] ^ kTables.mul14[a1] ^ kTables.mul11[a2] ^ kTables.mul13[a3]);
        s[i + 2] = static_cast<std::uint8_t>(
            kTables.mul13[a0] ^ kTables.mul9[a1] ^ kTables.mul14[a2] ^ kTables.mul11[a3]);
        s[i + 3] = static_cast<std::uint8_t>(
            kTables.mul11[a0] ^ kTables.mul13[a1] ^ kTables.mul9[a2] ^ kTables.mul14[a3]);
    }
}

} // namespace unrarun::detail::aes

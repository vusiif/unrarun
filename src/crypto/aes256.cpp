// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/aes256.hpp"
#include "crypto/secure_zero.hpp"

#include <cassert>
#include <cstring>

namespace unrarun::detail {

namespace {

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
        const std::uint8_t inv = (x == 0) ? 0u : gf_pow(x, 254);
        const std::uint8_t s = static_cast<std::uint8_t>(
            inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63u);
        t.sbox[static_cast<std::size_t>(i)] = s;
        t.inv_sbox[static_cast<std::size_t>(s)] = x;
        t.mul9[static_cast<std::size_t>(i)] = gf_mul(x, 9);
        t.mul11[static_cast<std::size_t>(i)] = gf_mul(x, 11);
        t.mul13[static_cast<std::size_t>(i)] = gf_mul(x, 13);
        t.mul14[static_cast<std::size_t>(i)] = gf_mul(x, 14);
    }
    return t;
}

inline constexpr AesTables kAes = make_aes_tables();
inline constexpr std::array<std::uint8_t, 8> kRcon = {
    0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u,
};

inline void add_round_key(std::array<std::uint8_t, 16>& state, const std::array<std::uint8_t, 16>& rk) noexcept {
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
        b = kAes.inv_sbox[b];
    }
}

inline void inv_mix_columns(std::array<std::uint8_t, 16>& s) noexcept {
    for (std::size_t c = 0; c < 4; ++c) {
        const std::size_t i = c * 4;
        const std::uint8_t a0 = s[i + 0];
        const std::uint8_t a1 = s[i + 1];
        const std::uint8_t a2 = s[i + 2];
        const std::uint8_t a3 = s[i + 3];

        s[i + 0] = static_cast<std::uint8_t>(kAes.mul14[a0] ^ kAes.mul11[a1] ^ kAes.mul13[a2] ^ kAes.mul9[a3]);
        s[i + 1] = static_cast<std::uint8_t>(kAes.mul9[a0] ^ kAes.mul14[a1] ^ kAes.mul11[a2] ^ kAes.mul13[a3]);
        s[i + 2] = static_cast<std::uint8_t>(kAes.mul13[a0] ^ kAes.mul9[a1] ^ kAes.mul14[a2] ^ kAes.mul11[a3]);
        s[i + 3] = static_cast<std::uint8_t>(kAes.mul11[a0] ^ kAes.mul13[a1] ^ kAes.mul9[a2] ^ kAes.mul14[a3]);
    }
}

} // namespace

Aes256Decryptor::Aes256Decryptor(std::span<const std::uint8_t, kKeyBytes> key) noexcept {
    // FIPS 197 AES-256 key expansion: 60 32-bit words (240 bytes)
    std::array<std::uint8_t, 240> expanded{};
    std::memcpy(expanded.data(), key.data(), 32);

    std::size_t bytes_gen = 32;
    std::size_t rcon_idx = 1;
    std::array<std::uint8_t, 4> temp{};
    while (bytes_gen < 240) {
        std::memcpy(temp.data(), expanded.data() + bytes_gen - 4, 4);

        if ((bytes_gen % 32) == 0) {
            // RotWord + SubWord + Rcon
            const std::uint8_t t0 = temp[0];
            temp[0] = static_cast<std::uint8_t>(kAes.sbox[temp[1]] ^ kRcon[rcon_idx++]);
            temp[1] = kAes.sbox[temp[2]];
            temp[2] = kAes.sbox[temp[3]];
            temp[3] = kAes.sbox[t0];
        } else if ((bytes_gen % 32) == 16) {
            // SubWord only (AES-256 specific)
            for (auto& b : temp) {
                b = kAes.sbox[b];
            }
        }

        for (std::size_t j = 0; j < 4; ++j) {
            expanded[bytes_gen] = static_cast<std::uint8_t>(expanded[bytes_gen - 32] ^ temp[j]);
            ++bytes_gen;
        }
    }

    for (std::size_t r = 0; r < 15; ++r) {
        std::memcpy(round_keys_[r].data(), expanded.data() + r * 16, 16);
    }

    secure_zero(temp.data(), temp.size());
    secure_zero(expanded.data(), expanded.size());
}

Aes256Decryptor::~Aes256Decryptor() noexcept {
    secure_zero(round_keys_.data(), sizeof(round_keys_));
}

Aes256Decryptor::Aes256Decryptor(Aes256Decryptor&& other) noexcept
    : round_keys_(other.round_keys_) {
    secure_zero(other.round_keys_.data(), sizeof(other.round_keys_));
}

Aes256Decryptor& Aes256Decryptor::operator=(Aes256Decryptor&& other) noexcept {
    if (this != &other) {
        round_keys_ = other.round_keys_;
        secure_zero(other.round_keys_.data(), sizeof(other.round_keys_));
    }
    return *this;
}

void Aes256Decryptor::decrypt_block(
    std::span<const std::uint8_t, kBlockBytes> in,
    std::span<std::uint8_t, kBlockBytes> out) const noexcept {
    std::array<std::uint8_t, 16> state{};
    std::memcpy(state.data(), in.data(), 16);

    add_round_key(state, round_keys_[14]);
    for (std::size_t r = 13; r >= 1; --r) {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, round_keys_[r]);
        inv_mix_columns(state);
    }
    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, round_keys_[0]);

    std::memcpy(out.data(), state.data(), 16);
    secure_zero(state.data(), state.size());
}

void Aes256Decryptor::decrypt_cbc_inplace(
    std::span<std::uint8_t, kBlockBytes> iv,
    std::span<std::uint8_t> data) const noexcept {
    assert((data.size() % kBlockBytes) == 0);
    std::array<std::uint8_t, kBlockBytes> prev{};
    std::memcpy(prev.data(), iv.data(), kBlockBytes);

    std::array<std::uint8_t, kBlockBytes> ct{};
    std::array<std::uint8_t, kBlockBytes> dec{};

    for (std::size_t off = 0; off + kBlockBytes <= data.size(); off += kBlockBytes) {
        std::memcpy(ct.data(), data.data() + off, kBlockBytes);
        decrypt_block(ct, dec);
        for (std::size_t i = 0; i < kBlockBytes; ++i) {
            data[off + i] = static_cast<std::uint8_t>(dec[i] ^ prev[i]);
        }
        prev = ct;
    }

    std::memcpy(iv.data(), prev.data(), kBlockBytes);
    secure_zero(prev.data(), prev.size());
    secure_zero(ct.data(), ct.size());
    secure_zero(dec.data(), dec.size());
}

} // namespace unrarun::detail

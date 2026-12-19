// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/aes256.hpp"
#include "crypto/aes_common.hpp"
#include "crypto/secure_zero.hpp"

#include <cassert>
#include <cstring>

namespace unrarun::detail {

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
            temp[0] = static_cast<std::uint8_t>(aes::kTables.sbox[temp[1]] ^ aes::kRcon[rcon_idx++]);
            temp[1] = aes::kTables.sbox[temp[2]];
            temp[2] = aes::kTables.sbox[temp[3]];
            temp[3] = aes::kTables.sbox[t0];
        } else if ((bytes_gen % 32) == 16) {
            // SubWord only (AES-256 specific)
            for (auto& b : temp) {
                b = aes::kTables.sbox[b];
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

    aes::add_round_key(state, round_keys_[14]);
    for (std::size_t r = 13; r >= 1; --r) {
        aes::inv_shift_rows(state);
        aes::inv_sub_bytes(state);
        aes::add_round_key(state, round_keys_[r]);
        aes::inv_mix_columns(state);
    }
    aes::inv_shift_rows(state);
    aes::inv_sub_bytes(state);
    aes::add_round_key(state, round_keys_[0]);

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

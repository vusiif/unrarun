// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/sha256.hpp"
#include "core/endian.hpp"
#include "crypto/secure_zero.hpp"

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstring>
#include <limits>

namespace unrarun::detail {

namespace {

inline constexpr std::array<std::uint32_t, 8> kSha256Init = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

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

void sha256_compress_state(std::array<std::uint32_t, 8>& state, const std::uint8_t block[64]) noexcept {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        w[i] = read_be32_u8(block + i * 4);
    }
    for (std::size_t i = 16; i < 64; ++i) {
        const std::uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3u);
        const std::uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10u);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    std::uint32_t a = state[0];
    std::uint32_t b = state[1];
    std::uint32_t c = state[2];
    std::uint32_t d = state[3];
    std::uint32_t e = state[4];
    std::uint32_t f = state[5];
    std::uint32_t g = state[6];
    std::uint32_t h = state[7];

    for (std::size_t i = 0; i < 64; ++i) {
        const std::uint32_t s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
        const std::uint32_t ch = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
        const std::uint32_t s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
    secure_zero(w.data(), sizeof(w));
}

} // namespace

Sha256::Sha256() noexcept {
    reset();
}

Sha256::~Sha256() noexcept {
    secure_zero(state_.data(), sizeof(state_));
    secure_zero(buf_.data(), buf_.size());
    secure_zero(&buf_len_, sizeof(buf_len_));
    secure_zero(&total_bytes_, sizeof(total_bytes_));
}

void Sha256::reset() noexcept {
    state_ = kSha256Init;
    total_bytes_ = 0;
    buf_len_ = 0;
}

void Sha256::compress(const std::uint8_t block[64]) noexcept {
    sha256_compress_state(state_, block);
}

std::array<std::uint8_t, 32> Sha256::finalize_after_64_with_32(
    std::span<const std::uint8_t, 32> msg) const noexcept {
    assert(total_bytes_ == 64 && buf_len_ == 0);
    std::array<std::uint8_t, 64> block{};
    std::memcpy(block.data(), msg.data(), 32);
    block[32] = 0x80u;
    write_be64_u8(block.data() + 56, 96u * 8u);

    auto st = state_;
    sha256_compress_state(st, block.data());

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8; ++i) {
        write_be32_u8(out.data() + i * 4, st[i]);
    }
    secure_zero(block.data(), block.size());
    secure_zero(st.data(), sizeof(st));
    return out;
}

void Sha256::update(std::span<const std::uint8_t> data) noexcept {
    if (data.empty()) {
        return;
    }
    total_bytes_ += static_cast<std::uint64_t>(data.size());
    std::size_t off = 0;

    if (buf_len_ > 0) {
        const std::size_t need = 64 - buf_len_;
        const std::size_t chunk = std::min(need, data.size());
        std::memcpy(buf_.data() + buf_len_, data.data(), chunk);
        buf_len_ += chunk;
        off += chunk;
        if (buf_len_ == 64) {
            compress(buf_.data());
            buf_len_ = 0;
        }
    }

    while (off + 64 <= data.size()) {
        compress(data.data() + off);
        off += 64;
    }

    if (off < data.size()) {
        const std::size_t rem = data.size() - off;
        std::memcpy(buf_.data(), data.data() + off, rem);
        buf_len_ = rem;
    }
}

std::array<std::uint8_t, 32> Sha256::finalize() const noexcept {
    Sha256 copy = *this;
    const std::uint64_t total_bits = copy.total_bytes_ * 8u;

    copy.buf_[copy.buf_len_++] = 0x80u;
    if (copy.buf_len_ > 56) {
        std::fill(copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_), copy.buf_.end(), std::uint8_t{0});
        copy.compress(copy.buf_.data());
        copy.buf_len_ = 0;
    }
    std::fill(copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_), copy.buf_.begin() + 56, std::uint8_t{0});
    write_be64_u8(copy.buf_.data() + 56, total_bits);
    copy.compress(copy.buf_.data());

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8; ++i) {
        write_be32_u8(out.data() + i * 4, copy.state_[i]);
    }
    return out;
}

std::array<std::uint8_t, 32> Sha256::digest(std::span<const std::uint8_t> data) noexcept {
    Sha256 hasher;
    hasher.update(data);
    return hasher.finalize();
}

HmacSha256::HmacSha256(std::span<const std::uint8_t> key) noexcept {
    std::array<std::uint8_t, 64> key_block{};
    if (key.size() > 64) {
        auto hashed = Sha256::digest(key);
        std::copy(hashed.begin(), hashed.end(), key_block.begin());
        secure_zero(hashed.data(), hashed.size());
    } else {
        std::copy(key.begin(), key.end(), key_block.begin());
    }

    std::array<std::uint8_t, 64> ipad{};
    std::array<std::uint8_t, 64> opad{};
    for (std::size_t i = 0; i < 64; ++i) {
        ipad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5Cu);
    }
    inner_base_.update(ipad);
    outer_base_.update(opad);
    secure_zero(key_block.data(), key_block.size());
    secure_zero(ipad.data(), ipad.size());
    secure_zero(opad.data(), opad.size());
}

std::array<std::uint8_t, 32> HmacSha256::mac(std::span<const std::uint8_t> data) const noexcept {
    Sha256 inner = inner_base_;
    inner.update(data);
    auto inner_digest = inner.finalize();

    Sha256 outer = outer_base_;
    outer.update(inner_digest);
    secure_zero(inner_digest.data(), inner_digest.size());
    return outer.finalize();
}

std::array<std::uint8_t, 32> HmacSha256::mac_two(
    std::span<const std::uint8_t> part1,
    std::span<const std::uint8_t> part2) const noexcept {
    Sha256 inner = inner_base_;
    inner.update(part1);
    inner.update(part2);
    auto inner_digest = inner.finalize();

    Sha256 outer = outer_base_;
    outer.update(inner_digest);
    secure_zero(inner_digest.data(), inner_digest.size());
    return outer.finalize();
}

std::array<std::uint8_t, 32> HmacSha256::mac32(
    std::span<const std::uint8_t, 32> msg) const noexcept {
    auto inner_digest = inner_base_.finalize_after_64_with_32(msg);
    const auto out = outer_base_.finalize_after_64_with_32(inner_digest);
    secure_zero(inner_digest.data(), inner_digest.size());
    return out;
}

std::array<std::uint8_t, 32> hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data) noexcept {
    return HmacSha256(key).mac(data);
}

void pbkdf2_hmac_sha256(
    std::span<const std::uint8_t> password,
    std::span<const std::uint8_t> salt,
    std::uint32_t iterations,
    std::span<std::uint8_t> out) noexcept {
    if (out.empty() || iterations == 0) {
        return;
    }
    const HmacSha256 prf(password);

    std::array<std::uint8_t, 4> index_be{};
    std::array<std::uint8_t, 32> u{};
    std::array<std::uint8_t, 32> acc{};
    std::size_t produced = 0;
    std::uint32_t block_index = 1;
    while (produced < out.size()) {
        write_be32_u8(index_be.data(), block_index);
        u = prf.mac_two(salt, index_be);
        acc = u;
        for (std::uint32_t iter = 1; iter < iterations; ++iter) {
            u = prf.mac32(u);
            for (std::size_t j = 0; j < 32; ++j) {
                acc[j] ^= u[j];
            }
        }
        const std::size_t take = std::min<std::size_t>(32, out.size() - produced);
        std::memcpy(out.data() + produced, acc.data(), take);
        produced += take;
        if (produced >= out.size() || block_index == std::numeric_limits<std::uint32_t>::max()) {
            break;
        }
        ++block_index;
    }
    secure_zero(u.data(), u.size());
    secure_zero(acc.data(), acc.size());
}

} // namespace unrarun::detail

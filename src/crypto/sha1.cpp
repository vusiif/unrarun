// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/sha1.hpp"
#include "core/endian.hpp"
#include "crypto/secure_zero.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace unrarun::detail {

namespace {

inline constexpr std::array<std::uint32_t, 5> kSha1Init = {
    0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u,
};

void sha1_compress_state(std::array<std::uint32_t, 5>& state, const std::uint8_t block[64]) noexcept {
    std::array<std::uint32_t, 80> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        w[i] = read_be32_u8(block + i * 4);
    }
    for (std::size_t i = 16; i < 80; ++i) {
        w[i] = std::rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    std::uint32_t a = state[0];
    std::uint32_t b = state[1];
    std::uint32_t c = state[2];
    std::uint32_t d = state[3];
    std::uint32_t e = state[4];

    for (std::size_t i = 0; i < 80; ++i) {
        std::uint32_t f = 0;
        std::uint32_t k = 0;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }

        const std::uint32_t temp = std::rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = std::rotl(b, 30);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    secure_zero(w.data(), sizeof(w));
}

} // namespace

Sha1::Sha1() noexcept {
    reset();
}

Sha1::~Sha1() noexcept {
    secure_zero(state_.data(), sizeof(state_));
    secure_zero(buf_.data(), buf_.size());
    secure_zero(&buf_len_, sizeof(buf_len_));
    secure_zero(&total_bytes_, sizeof(total_bytes_));
}

void Sha1::reset() noexcept {
    state_ = kSha1Init;
    total_bytes_ = 0;
    buf_len_ = 0;
}

void Sha1::compress(const std::uint8_t block[kBlockBytes]) noexcept {
    sha1_compress_state(state_, block);
}

void Sha1::update(std::span<const std::uint8_t> data) noexcept {
    if (data.empty()) {
        return;
    }
    total_bytes_ += static_cast<std::uint64_t>(data.size());
    std::size_t off = 0;

    if (buf_len_ > 0) {
        const std::size_t need = kBlockBytes - buf_len_;
        const std::size_t chunk = std::min(need, data.size());
        std::memcpy(buf_.data() + buf_len_, data.data(), chunk);
        buf_len_ += chunk;
        off += chunk;
        if (buf_len_ == kBlockBytes) {
            compress(buf_.data());
            buf_len_ = 0;
        }
    }

    while (off + kBlockBytes <= data.size()) {
        compress(data.data() + off);
        off += kBlockBytes;
    }

    if (off < data.size()) {
        const std::size_t rem = data.size() - off;
        std::memcpy(buf_.data(), data.data() + off, rem);
        buf_len_ = rem;
    }
}

std::array<std::uint8_t, Sha1::kDigestBytes> Sha1::finalize() const noexcept {
    Sha1 copy = *this;
    const std::uint64_t total_bits = copy.total_bytes_ * 8u;

    copy.buf_[copy.buf_len_++] = 0x80u;
    if (copy.buf_len_ > 56) {
        std::fill(
            copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_),
            copy.buf_.end(),
            std::uint8_t{0});
        copy.compress(copy.buf_.data());
        copy.buf_len_ = 0;
    }
    std::fill(
        copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_),
        copy.buf_.begin() + 56,
        std::uint8_t{0});
    write_be64_u8(copy.buf_.data() + 56, total_bits);
    copy.compress(copy.buf_.data());

    std::array<std::uint8_t, kDigestBytes> out{};
    for (std::size_t i = 0; i < 5; ++i) {
        write_be32_u8(out.data() + i * 4, copy.state_[i]);
    }
    return out;
}

std::array<std::uint8_t, Sha1::kDigestBytes> Sha1::digest(
    std::span<const std::uint8_t> data) noexcept {
    Sha1 hasher;
    hasher.update(data);
    return hasher.finalize();
}

void Sha1::rar4_rewrite_block(std::span<std::uint8_t, kBlockBytes> block) noexcept {
    std::array<std::uint32_t, 80> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        w[i] = read_be32_u8(block.data() + i * 4);
    }
    for (std::size_t i = 16; i < 80; ++i) {
        w[i] = std::rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    for (std::size_t i = 0; i < 16; ++i) {
        write_le32_u8(block.data() + i * 4, w[64 + i]);
    }
    secure_zero(w.data(), sizeof(w));
}

} // namespace unrarun::detail

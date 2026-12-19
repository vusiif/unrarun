// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/blake2sp.hpp"
#include "core/endian.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace unrarun::detail {

namespace {

inline constexpr std::array<std::uint32_t, 8> kBlake2sIv = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

inline constexpr std::array<std::array<std::uint8_t, 16>, 10> kSigma = {{
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}};

inline void blake2s_g(
    std::array<std::uint32_t, 16>& v,
    std::size_t a, std::size_t b, std::size_t c, std::size_t d,
    std::uint32_t x, std::uint32_t y) noexcept {
    v[a] = v[a] + v[b] + x;
    v[d] = std::rotr(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = std::rotr(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y;
    v[d] = std::rotr(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = std::rotr(v[b] ^ v[c], 7);
}

} // namespace

void Blake2spHasher::LeafState::init(
    std::uint32_t node_offset, std::uint8_t node_depth, bool is_last_node) noexcept {
    std::array<std::uint8_t, 32> param{};
    param[0] = 32; // digest length
    param[1] = 0;  // key length
    param[2] = 8;  // fanout
    param[3] = 2;  // depth
    write_le32_u8(param.data() + 8, node_offset);
    param[14] = node_depth;
    param[15] = 32; // inner length

    h = kBlake2sIv;
    for (std::size_t i = 0; i < 8; ++i) {
        h[i] ^= read_le32_u8(param.data() + i * 4);
    }
    t = 0;
    buf.fill(0);
    len = 0;
    last_node = is_last_node;
}

void Blake2spHasher::LeafState::compress(const std::array<std::uint8_t, 64>& block, bool is_last) noexcept {
    std::array<std::uint32_t, 16> m{};
    for (std::size_t i = 0; i < 16; ++i) {
        m[i] = read_le32_u8(block.data() + i * 4);
    }

    std::array<std::uint32_t, 16> v{};
    std::copy_n(h.data(), 8, v.data());
    std::copy_n(kBlake2sIv.data(), 8, v.data() + 8);
    v[12] ^= static_cast<std::uint32_t>(t);
    v[13] ^= static_cast<std::uint32_t>(t >> 32u);
    if (is_last) {
        v[14] = ~v[14];
        if (last_node) {
            v[15] = ~v[15];
        }
    }

    for (const auto& s : kSigma) {
        blake2s_g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2s_g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2s_g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2s_g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2s_g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2s_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2s_g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2s_g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for (std::size_t i = 0; i < 8; ++i) {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

void Blake2spHasher::LeafState::update(std::span<const std::uint8_t> data) noexcept {
    std::size_t off = 0;
    while (off < data.size()) {
        if (len == 64) {
            t += 64;
            compress(buf, false);
            len = 0;
        }
        const std::size_t chunk = std::min(64 - len, data.size() - off);
        std::memcpy(buf.data() + len, data.data() + off, chunk);
        len += chunk;
        off += chunk;
    }
}

std::array<std::uint8_t, 32> Blake2spHasher::LeafState::finish() const noexcept {
    LeafState copy = *this;
    copy.t += copy.len;
    if (copy.len < 64) {
        std::fill(copy.buf.begin() + static_cast<std::ptrdiff_t>(copy.len), copy.buf.end(), std::uint8_t{0});
    }
    copy.compress(copy.buf, true);

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8; ++i) {
        write_le32_u8(out.data() + i * 4, copy.h[i]);
    }
    return out;
}

Blake2spHasher::Blake2spHasher() noexcept {
    reset();
}

void Blake2spHasher::reset() noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        leaves_[i].init(static_cast<std::uint32_t>(i), 0u, i == 7);
    }
    stripe_pos_ = 0;
}

void Blake2spHasher::update(std::span<const std::uint8_t> data) noexcept {
    std::size_t off = 0;
    while (off < data.size()) {
        const std::size_t leaf_idx = stripe_pos_ / 64u;
        const std::size_t leaf_rem = 64u - (stripe_pos_ % 64u);
        const std::size_t chunk = std::min(leaf_rem, data.size() - off);
        leaves_[leaf_idx].update(data.subspan(off, chunk));
        stripe_pos_ = (stripe_pos_ + chunk) % 512u;
        off += chunk;
    }
}

std::array<std::uint8_t, 32> Blake2spHasher::finalize() const noexcept {
    LeafState root{};
    root.init(0u, 1u, true);
    for (const auto& leaf : leaves_) {
        const auto digest = leaf.finish();
        root.update(digest);
    }
    return root.finish();
}

std::array<std::uint8_t, 32> blake2s_256(std::span<const std::uint8_t> data) noexcept {
    struct PlainBlake2s {
        std::array<std::uint32_t, 8> h = kBlake2sIv;
        std::uint64_t t = 0;
        std::array<std::uint8_t, 64> buf{};
        std::size_t len = 0;

        void compress(const std::array<std::uint8_t, 64>& block, bool is_last) noexcept {
            std::array<std::uint32_t, 16> m{};
            for (std::size_t i = 0; i < 16; ++i) {
                m[i] = read_le32_u8(block.data() + i * 4);
            }
            std::array<std::uint32_t, 16> v{};
            std::copy_n(h.data(), 8, v.data());
            std::copy_n(kBlake2sIv.data(), 8, v.data() + 8);
            v[12] ^= static_cast<std::uint32_t>(t);
            v[13] ^= static_cast<std::uint32_t>(t >> 32u);
            if (is_last) {
                v[14] = ~v[14];
            }
            for (const auto& s : kSigma) {
                blake2s_g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
                blake2s_g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
                blake2s_g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                blake2s_g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                blake2s_g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                blake2s_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                blake2s_g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
                blake2s_g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
            }
            for (std::size_t i = 0; i < 8; ++i) {
                h[i] ^= v[i] ^ v[i + 8];
            }
        }
    } st;

    st.h[0] ^= 0x01010020u; // digest=32, key=0, fanout=1, depth=1
    std::size_t off = 0;
    while (off < data.size()) {
        if (st.len == 64) {
            st.t += 64;
            st.compress(st.buf, false);
            st.len = 0;
        }
        const std::size_t chunk = std::min(64 - st.len, data.size() - off);
        std::memcpy(st.buf.data() + st.len, data.data() + off, chunk);
        st.len += chunk;
        off += chunk;
    }
    st.t += st.len;
    if (st.len < 64) {
        std::fill(st.buf.begin() + static_cast<std::ptrdiff_t>(st.len), st.buf.end(), std::uint8_t{0});
    }
    st.compress(st.buf, true);

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8; ++i) {
        write_le32_u8(out.data() + i * 4, st.h[i]);
    }
    return out;
}

} // namespace unrarun::detail

// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/crypto_backend.hpp"

#include "core/endian.hpp"
#include "crypto/aes128.hpp"
#include "crypto/aes256.hpp"
#include "crypto/crc32.hpp"
#include "crypto/sha1.hpp"
#include "crypto/sha256.hpp"
#include "crypto/simd_x86.hpp"

#if defined(UNRARUN_HAS_X86_SIMD) && \
    (defined(_M_X64) || defined(_M_IX86) || defined(__x86_64__) || defined(__i386__))
#define UNRARUN_ENABLE_X86_SIMD_DISPATCH 1
#endif

#include <algorithm>
#include <cstring>

namespace unrarun::detail {

namespace {

constexpr std::size_t kRar5MaxPasswordChars = 127;
constexpr std::size_t kRar4MaxPasswordChars = 127;
constexpr std::uint32_t kRar4KdfRounds = 1u << 18u;
constexpr std::uint32_t kRar4IvStride = kRar4KdfRounds / 16u;

inline bool is_utf8_cont(std::uint8_t b) noexcept {
    return (b & 0xC0u) == 0x80u;
}

inline void write_le16_u8(std::uint8_t* p, std::uint16_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
}

class PortableCryptoBackend final : public CryptoBackend {
public:
    std::string_view name() const noexcept override {
        return "portable";
    }

    std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept override {
        return ::unrarun::detail::crc32_update(current_crc, data);
    }

    std::array<std::uint8_t, 20> sha1(
        std::span<const std::uint8_t> data) const noexcept override {
        return Sha1::digest(data);
    }

    std::array<std::uint8_t, 32> sha256(
        std::span<const std::uint8_t> data) const noexcept override {
        return Sha256::digest(data);
    }

    std::array<std::uint8_t, 32> hmac_sha256(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> data) const noexcept override {
        return ::unrarun::detail::hmac_sha256(key, data);
    }

    Rar4DerivedKeys derive_rar4_keys(
        std::span<const std::uint8_t> password_utf8,
        std::span<const std::uint8_t, 8> salt) const noexcept override {
        std::array<std::uint8_t, kRar4MaxPasswordChars * 4u + 8u> raw{};
        std::size_t n = encode_rar4_password_utf16le(
            password_utf8,
            std::span<std::uint8_t, kRar4MaxPasswordChars * 4u>(
                raw.data(), kRar4MaxPasswordChars * 4u));
        std::memcpy(raw.data() + n, salt.data(), 8);
        n += 8;

        const bool slow = n >= 64u;
        const auto raw_span = std::span<const std::uint8_t>(raw.data(), n);
        Sha1 sha;
        std::uint64_t total = 0;
        std::array<std::uint8_t, 3> ctr{};
        Rar4DerivedKeys out;

        for (std::uint32_t i = 0; i < kRar4KdfRounds; ++i) {
            sha.update(raw_span);
            if (slow) {
                // Reproduce RAR 3.x/4.x's in-place rewrite of complete 64-byte SHA-1 blocks.
                const std::uint64_t end = (total + static_cast<std::uint64_t>(n)) & ~std::uint64_t{63};
                if (end > total + 64u) {
                    std::uint64_t cur = (total & ~std::uint64_t{63}) + 64u;
                    while (cur != end) {
                        const auto off = static_cast<std::size_t>(cur - total);
                        Sha1::rar4_rewrite_block(std::span<std::uint8_t, 64>(raw.data() + off, 64));
                        cur += 64u;
                    }
                }
            }
            total += static_cast<std::uint64_t>(n);

            ctr[0] = static_cast<std::uint8_t>(i & 0xFFu);
            ctr[1] = static_cast<std::uint8_t>((i >> 8u) & 0xFFu);
            ctr[2] = static_cast<std::uint8_t>((i >> 16u) & 0xFFu);
            sha.update(ctr);
            total += 3u;

            if ((i % kRar4IvStride) == 0u) {
                auto snap = sha.finalize();
                out.iv[i / kRar4IvStride] = snap[19];
                secure_zero(snap.data(), snap.size());
            }
        }

        auto digest = sha.finalize();
        for (std::size_t w = 0; w < 4; ++w) {
            const std::size_t base = w * 4;
            out.aes_key[base + 0] = digest[base + 3];
            out.aes_key[base + 1] = digest[base + 2];
            out.aes_key[base + 2] = digest[base + 1];
            out.aes_key[base + 3] = digest[base + 0];
        }

        secure_zero(digest.data(), digest.size());
        secure_zero(raw.data(), raw.size());
        secure_zero(ctr.data(), ctr.size());
        return out;
    }

    Result<Rar5DerivedKeys> derive_rar5_keys(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log) const override {
        if (kdf_log > max_kdf_log || kdf_log > 30u) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "RAR5 KDF iteration log exceeds configured limit"));
        }

        const auto pw = clamp_rar5_password(password);
        const HmacSha256 prf(pw);

        std::array<std::uint8_t, 20> first{};
        std::memcpy(first.data(), salt.data(), 16);
        write_be32_u8(first.data() + 16, 1u);

        auto u = prf.mac(first);
        secure_zero(first.data(), first.size());
        auto acc = u;

        std::array<std::array<std::uint8_t, 32>, 3> taps{};
        std::uint32_t rounds = (std::uint32_t{1} << kdf_log) - 1u;
        for (auto& tap : taps) {
            for (std::uint32_t i = 0; i < rounds; ++i) {
                u = prf.mac32(u);
                for (std::size_t j = 0; j < 32; ++j) {
                    acc[j] ^= u[j];
                }
            }
            tap = acc;
            rounds = 16u;
        }

        Rar5DerivedKeys out;
        out.aes_key = taps[0];
        out.hash_key = taps[1];
        for (std::size_t i = 0; i < 8; ++i) {
            out.password_check[i] = static_cast<std::uint8_t>(
                taps[2][i] ^ taps[2][i + 8] ^ taps[2][i + 16] ^ taps[2][i + 24]);
        }

        secure_zero(u.data(), u.size());
        secure_zero(acc.data(), acc.size());
        secure_zero(taps.data(), sizeof(taps));
        return out;
    }

    void aes128_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 16> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        const Aes128Decryptor dec(key);
        dec.decrypt_cbc_inplace(iv_inout, blocks_inout);
    }

    void aes256_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 32> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        const Aes256Decryptor dec(key);
        dec.decrypt_cbc_inplace(iv_inout, blocks_inout);
    }
};

#if defined(UNRARUN_ENABLE_X86_SIMD_DISPATCH)

inline constexpr std::array<std::uint32_t, 8> kSha256InitState = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

inline constexpr std::array<std::uint32_t, 5> kSha1InitState = {
    0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u,
};

class ShaniSha256 {
public:
    ShaniSha256() noexcept { reset(); }
    ~ShaniSha256() noexcept {
        secure_zero(state_.data(), sizeof(state_));
        secure_zero(buf_.data(), buf_.size());
        secure_zero(&buf_len_, sizeof(buf_len_));
        secure_zero(&total_bytes_, sizeof(total_bytes_));
    }
    ShaniSha256(const ShaniSha256&) noexcept = default;
    ShaniSha256& operator=(const ShaniSha256&) noexcept = default;

    void reset() noexcept {
        state_ = kSha256InitState;
        total_bytes_ = 0u;
        buf_len_ = 0u;
    }

    void update(std::span<const std::uint8_t> data) noexcept {
        if (data.empty()) {
            return;
        }
        total_bytes_ += static_cast<std::uint64_t>(data.size());
        std::size_t off = 0u;

        if (buf_len_ > 0u) {
            const std::size_t need = 64u - buf_len_;
            const std::size_t chunk = std::min(need, data.size());
            std::memcpy(buf_.data() + buf_len_, data.data(), chunk);
            buf_len_ += chunk;
            off += chunk;
            if (buf_len_ == 64u) {
                sha256_compress_shani(state_.data(), buf_.data(), 1u);
                buf_len_ = 0u;
            }
        }

        const std::size_t rem_bytes = data.size() - off;
        const std::size_t full_blocks = rem_bytes / 64u;
        if (full_blocks > 0u) {
            sha256_compress_shani(state_.data(), data.data() + off, full_blocks);
            off += full_blocks * 64u;
        }

        if (off < data.size()) {
            const std::size_t rem = data.size() - off;
            std::memcpy(buf_.data(), data.data() + off, rem);
            buf_len_ = rem;
        }
    }

    [[nodiscard]] std::array<std::uint8_t, 32> finalize() const noexcept {
        ShaniSha256 copy = *this;
        const std::uint64_t total_bits = copy.total_bytes_ * 8u;

        copy.buf_[copy.buf_len_++] = 0x80u;
        if (copy.buf_len_ > 56u) {
            std::fill(
                copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_),
                copy.buf_.end(),
                std::uint8_t{0});
            sha256_compress_shani(copy.state_.data(), copy.buf_.data(), 1u);
            copy.buf_len_ = 0u;
        }
        std::fill(
            copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_),
            copy.buf_.begin() + 56,
            std::uint8_t{0});
        write_be64_u8(copy.buf_.data() + 56, total_bits);
        sha256_compress_shani(copy.state_.data(), copy.buf_.data(), 1u);

        std::array<std::uint8_t, 32> out{};
        for (std::size_t i = 0u; i < 8u; ++i) {
            write_be32_u8(out.data() + i * 4u, copy.state_[i]);
        }
        return out;
    }

    [[nodiscard]] std::array<std::uint32_t, 8> state() const noexcept {
        return state_;
    }

    [[nodiscard]] static std::array<std::uint8_t, 32> digest(
        std::span<const std::uint8_t> data) noexcept {
        ShaniSha256 hasher;
        hasher.update(data);
        return hasher.finalize();
    }

private:
    std::array<std::uint32_t, 8> state_{};
    std::uint64_t total_bytes_ = 0u;
    std::array<std::uint8_t, 64> buf_{};
    std::size_t buf_len_ = 0u;
};

class ShaniHmacSha256 {
public:
    explicit ShaniHmacSha256(std::span<const std::uint8_t> key) noexcept {
        std::array<std::uint8_t, 64> key_block{};
        if (key.size() > 64u) {
            auto hashed = ShaniSha256::digest(key);
            std::copy(hashed.begin(), hashed.end(), key_block.begin());
            secure_zero(hashed.data(), hashed.size());
        } else {
            std::copy(key.begin(), key.end(), key_block.begin());
        }

        std::array<std::uint8_t, 64> ipad{};
        std::array<std::uint8_t, 64> opad{};
        for (std::size_t i = 0u; i < 64u; ++i) {
            ipad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36u);
            opad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5Cu);
        }
        inner_base_.update(ipad);
        outer_base_.update(opad);
        secure_zero(key_block.data(), key_block.size());
        secure_zero(ipad.data(), ipad.size());
        secure_zero(opad.data(), opad.size());
    }

    [[nodiscard]] std::array<std::uint8_t, 32> mac(
        std::span<const std::uint8_t> data) const noexcept {
        ShaniSha256 inner = inner_base_;
        inner.update(data);
        auto inner_digest = inner.finalize();

        ShaniSha256 outer = outer_base_;
        outer.update(inner_digest);
        secure_zero(inner_digest.data(), inner_digest.size());
        return outer.finalize();
    }

    [[nodiscard]] std::array<std::uint32_t, 8> inner_state() const noexcept {
        return inner_base_.state();
    }

    [[nodiscard]] std::array<std::uint32_t, 8> outer_state() const noexcept {
        return outer_base_.state();
    }

private:
    ShaniSha256 inner_base_;
    ShaniSha256 outer_base_;
};

class ShaniSha1 {
public:
    ShaniSha1() noexcept { reset(); }
    ~ShaniSha1() noexcept {
        secure_zero(state_.data(), sizeof(state_));
        secure_zero(buf_.data(), buf_.size());
        secure_zero(&buf_len_, sizeof(buf_len_));
        secure_zero(&total_bytes_, sizeof(total_bytes_));
    }
    ShaniSha1(const ShaniSha1&) noexcept = default;
    ShaniSha1& operator=(const ShaniSha1&) noexcept = default;

    void reset() noexcept {
        state_ = kSha1InitState;
        total_bytes_ = 0u;
        buf_len_ = 0u;
    }

    void update(std::span<const std::uint8_t> data) noexcept {
        if (data.empty()) {
            return;
        }
        total_bytes_ += static_cast<std::uint64_t>(data.size());
        std::size_t off = 0u;

        if (buf_len_ > 0u) {
            const std::size_t need = 64u - buf_len_;
            const std::size_t chunk = std::min(need, data.size());
            std::memcpy(buf_.data() + buf_len_, data.data(), chunk);
            buf_len_ += chunk;
            off += chunk;
            if (buf_len_ == 64u) {
                sha1_compress_shani(state_.data(), buf_.data(), 1u);
                buf_len_ = 0u;
            }
        }

        const std::size_t rem_bytes = data.size() - off;
        const std::size_t full_blocks = rem_bytes / 64u;
        if (full_blocks > 0u) {
            sha1_compress_shani(state_.data(), data.data() + off, full_blocks);
            off += full_blocks * 64u;
        }

        if (off < data.size()) {
            const std::size_t rem = data.size() - off;
            std::memcpy(buf_.data(), data.data() + off, rem);
            buf_len_ = rem;
        }
    }

    [[nodiscard]] std::array<std::uint8_t, 20> finalize() const noexcept {
        ShaniSha1 copy = *this;
        const std::uint64_t total_bits = copy.total_bytes_ * 8u;

        copy.buf_[copy.buf_len_++] = 0x80u;
        if (copy.buf_len_ > 56u) {
            std::fill(
                copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_),
                copy.buf_.end(),
                std::uint8_t{0});
            sha1_compress_shani(copy.state_.data(), copy.buf_.data(), 1u);
            copy.buf_len_ = 0u;
        }
        std::fill(
            copy.buf_.begin() + static_cast<std::ptrdiff_t>(copy.buf_len_),
            copy.buf_.begin() + 56,
            std::uint8_t{0});
        write_be64_u8(copy.buf_.data() + 56, total_bits);
        sha1_compress_shani(copy.state_.data(), copy.buf_.data(), 1u);

        std::array<std::uint8_t, 20> out{};
        for (std::size_t i = 0u; i < 5u; ++i) {
            write_be32_u8(out.data() + i * 4u, copy.state_[i]);
        }
        return out;
    }

    [[nodiscard]] static std::array<std::uint8_t, 20> digest(
        std::span<const std::uint8_t> data) noexcept {
        ShaniSha1 hasher;
        hasher.update(data);
        return hasher.finalize();
    }

private:
    std::array<std::uint32_t, 5> state_{};
    std::uint64_t total_bytes_ = 0u;
    std::array<std::uint8_t, 64> buf_{};
    std::size_t buf_len_ = 0u;
};

class SimdCryptoBackend final : public CryptoBackend {
public:
    SimdCryptoBackend() noexcept : feat_(detect_x86_simd()) {}

    [[nodiscard]] bool has_any_simd() const noexcept {
        return feat_.aesni || feat_.shani;
    }

    std::string_view name() const noexcept override {
        if (feat_.aesni && feat_.shani) {
            return "x86-aesni+shani";
        }
        if (feat_.aesni) {
            return "x86-aesni";
        }
        if (feat_.shani) {
            return "x86-shani";
        }
        return "portable";
    }

    std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept override {
        return ::unrarun::detail::crc32_update(current_crc, data);
    }

    std::array<std::uint8_t, 20> sha1(
        std::span<const std::uint8_t> data) const noexcept override {
        if (feat_.shani) {
            return ShaniSha1::digest(data);
        }
        return Sha1::digest(data);
    }

    std::array<std::uint8_t, 32> sha256(
        std::span<const std::uint8_t> data) const noexcept override {
        if (feat_.shani) {
            return ShaniSha256::digest(data);
        }
        return Sha256::digest(data);
    }

    std::array<std::uint8_t, 32> hmac_sha256(
        std::span<const std::uint8_t> key,
        std::span<const std::uint8_t> data) const noexcept override {
        if (feat_.shani) {
            return ShaniHmacSha256(key).mac(data);
        }
        return ::unrarun::detail::hmac_sha256(key, data);
    }

    Rar4DerivedKeys derive_rar4_keys(
        std::span<const std::uint8_t> password_utf8,
        std::span<const std::uint8_t, 8> salt) const noexcept override {
        if (!feat_.shani) {
            return portable_crypto_backend().derive_rar4_keys(password_utf8, salt);
        }

        std::array<std::uint8_t, kRar4MaxPasswordChars * 4u + 8u> raw{};
        std::size_t n = encode_rar4_password_utf16le(
            password_utf8,
            std::span<std::uint8_t, kRar4MaxPasswordChars * 4u>(
                raw.data(), kRar4MaxPasswordChars * 4u));
        std::memcpy(raw.data() + n, salt.data(), 8);
        n += 8;

        const bool slow = n >= 64u;
        const auto raw_span = std::span<const std::uint8_t>(raw.data(), n);
        ShaniSha1 sha;
        std::uint64_t total = 0;
        std::array<std::uint8_t, 3> ctr{};
        Rar4DerivedKeys out;

        for (std::uint32_t i = 0; i < kRar4KdfRounds; ++i) {
            sha.update(raw_span);
            if (slow) {
                // Reproduce RAR 3.x/4.x's in-place rewrite of complete 64-byte SHA-1 blocks.
                const std::uint64_t end = (total + static_cast<std::uint64_t>(n)) & ~std::uint64_t{63};
                if (end > total + 64u) {
                    std::uint64_t cur = (total & ~std::uint64_t{63}) + 64u;
                    while (cur != end) {
                        const auto off = static_cast<std::size_t>(cur - total);
                        Sha1::rar4_rewrite_block(std::span<std::uint8_t, 64>(raw.data() + off, 64));
                        cur += 64u;
                    }
                }
            }
            total += static_cast<std::uint64_t>(n);

            ctr[0] = static_cast<std::uint8_t>(i & 0xFFu);
            ctr[1] = static_cast<std::uint8_t>((i >> 8u) & 0xFFu);
            ctr[2] = static_cast<std::uint8_t>((i >> 16u) & 0xFFu);
            sha.update(ctr);
            total += 3u;

            if ((i % kRar4IvStride) == 0u) {
                auto snap = sha.finalize();
                out.iv[i / kRar4IvStride] = snap[19];
                secure_zero(snap.data(), snap.size());
            }
        }

        auto digest = sha.finalize();
        for (std::size_t w = 0; w < 4; ++w) {
            const std::size_t base = w * 4;
            out.aes_key[base + 0] = digest[base + 3];
            out.aes_key[base + 1] = digest[base + 2];
            out.aes_key[base + 2] = digest[base + 1];
            out.aes_key[base + 3] = digest[base + 0];
        }

        secure_zero(digest.data(), digest.size());
        secure_zero(raw.data(), raw.size());
        secure_zero(ctr.data(), ctr.size());
        return out;
    }

    Result<Rar5DerivedKeys> derive_rar5_keys(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t, 16> salt,
        std::uint8_t kdf_log,
        std::uint8_t max_kdf_log) const override {
        if (!feat_.shani) {
            return portable_crypto_backend().derive_rar5_keys(password, salt, kdf_log, max_kdf_log);
        }

        if (kdf_log > max_kdf_log || kdf_log > 30u) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "RAR5 KDF iteration log exceeds configured limit"));
        }

        const auto pw = clamp_rar5_password(password);
        const ShaniHmacSha256 prf(pw);

        std::array<std::uint8_t, 20> first{};
        std::memcpy(first.data(), salt.data(), 16);
        write_be32_u8(first.data() + 16, 1u);

        auto u = prf.mac(first);
        secure_zero(first.data(), first.size());
        auto acc = u;

        auto inner_base = prf.inner_state();
        auto outer_base = prf.outer_state();
        std::array<std::uint8_t, 64> block{};
        block[32] = 0x80u;
        write_be64_u8(block.data() + 56, 96u * 8u);

        std::array<std::uint32_t, 8> st{};
        std::array<std::array<std::uint8_t, 32>, 3> taps{};
        std::uint32_t rounds = (std::uint32_t{1} << kdf_log) - 1u;
        for (auto& tap : taps) {
            for (std::uint32_t i = 0; i < rounds; ++i) {
                std::memcpy(block.data(), u.data(), 32u);
                st = inner_base;
                sha256_compress_shani(st.data(), block.data(), 1u);
                for (std::size_t w = 0u; w < 8u; ++w) {
                    write_be32_u8(block.data() + w * 4u, st[w]);
                }

                st = outer_base;
                sha256_compress_shani(st.data(), block.data(), 1u);
                for (std::size_t w = 0u; w < 8u; ++w) {
                    write_be32_u8(u.data() + w * 4u, st[w]);
                }

                for (std::size_t j = 0; j < 32; ++j) {
                    acc[j] ^= u[j];
                }
            }
            tap = acc;
            rounds = 16u;
        }

        Rar5DerivedKeys out;
        out.aes_key = taps[0];
        out.hash_key = taps[1];
        for (std::size_t i = 0; i < 8; ++i) {
            out.password_check[i] = static_cast<std::uint8_t>(
                taps[2][i] ^ taps[2][i + 8] ^ taps[2][i + 16] ^ taps[2][i + 24]);
        }

        secure_zero(inner_base.data(), sizeof(inner_base));
        secure_zero(outer_base.data(), sizeof(outer_base));
        secure_zero(block.data(), block.size());
        secure_zero(st.data(), sizeof(st));
        secure_zero(u.data(), u.size());
        secure_zero(acc.data(), acc.size());
        secure_zero(taps.data(), sizeof(taps));
        return out;
    }

    void aes128_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 16> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        if (feat_.aesni) {
            aes128_cbc_decrypt_inplace_aesni(key, iv_inout, blocks_inout);
            return;
        }
        const Aes128Decryptor dec(key);
        dec.decrypt_cbc_inplace(iv_inout, blocks_inout);
    }

    void aes256_cbc_decrypt_inplace(
        std::span<const std::uint8_t, 32> key,
        std::span<std::uint8_t, 16> iv_inout,
        std::span<std::uint8_t> blocks_inout) const noexcept override {
        if (feat_.aesni) {
            aes256_cbc_decrypt_inplace_aesni(key, iv_inout, blocks_inout);
            return;
        }
        const Aes256Decryptor dec(key);
        dec.decrypt_cbc_inplace(iv_inout, blocks_inout);
    }

private:
    X86SimdFeatures feat_{};
};

#endif // defined(UNRARUN_ENABLE_X86_SIMD_DISPATCH)

} // namespace

std::span<const std::uint8_t> clamp_rar5_password(
    std::span<const std::uint8_t> password) noexcept {
    const std::size_t n = password.size();
    std::size_t i = 0;
    std::size_t code_points = 0;
    std::size_t clamp_end = n;

    while (i < n) {
        const std::uint8_t b0 = password[i];
        std::size_t seq_len = 0;

        if (b0 <= 0x7Fu) {
            seq_len = 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= n || (password[i + 1] & 0xC0u) != 0x80u) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            seq_len = 2;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 >= n) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            const std::uint8_t b1 = password[i + 1];
            const std::uint8_t b2 = password[i + 2];
            if ((b2 & 0xC0u) != 0x80u) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            if (b0 == 0xE0u) {
                if (b1 < 0xA0u || b1 > 0xBFu) {
                    return password.first(std::min(n, kRar5MaxPasswordChars));
                }
            } else if (b0 == 0xEDu) {
                if (b1 < 0x80u || b1 > 0x9Fu) {
                    return password.first(std::min(n, kRar5MaxPasswordChars));
                }
            } else if ((b1 & 0xC0u) != 0x80u) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            seq_len = 3;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 >= n) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            const std::uint8_t b1 = password[i + 1];
            const std::uint8_t b2 = password[i + 2];
            const std::uint8_t b3 = password[i + 3];
            if ((b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            if (b0 == 0xF0u) {
                if (b1 < 0x90u || b1 > 0xBFu) {
                    return password.first(std::min(n, kRar5MaxPasswordChars));
                }
            } else if (b0 == 0xF4u) {
                if (b1 < 0x80u || b1 > 0x8Fu) {
                    return password.first(std::min(n, kRar5MaxPasswordChars));
                }
            } else if ((b1 & 0xC0u) != 0x80u) {
                return password.first(std::min(n, kRar5MaxPasswordChars));
            }
            seq_len = 4;
        } else {
            return password.first(std::min(n, kRar5MaxPasswordChars));
        }

        i += seq_len;
        ++code_points;
        if (code_points == kRar5MaxPasswordChars) {
            clamp_end = i;
        }
    }

    return password.first(clamp_end);
}

std::size_t encode_rar4_password_utf16le(
    std::span<const std::uint8_t> password_utf8,
    std::span<std::uint8_t, 127u * 4u> out) noexcept {
    const std::size_t n = password_utf8.size();
    std::size_t i = 0;
    std::size_t code_points = 0;
    std::size_t written = 0;

    while (i < n && code_points < kRar4MaxPasswordChars) {
        const std::uint8_t b0 = password_utf8[i];
        std::uint32_t cp = 0xFFFDu;

        if (b0 <= 0x7Fu) {
            cp = b0;
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 < n && is_utf8_cont(password_utf8[i + 1])) {
                cp = (static_cast<std::uint32_t>(b0 & 0x1Fu) << 6u) |
                     static_cast<std::uint32_t>(password_utf8[i + 1] & 0x3Fu);
                i += 2;
            } else {
                i += 1;
            }
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            auto valid_b1 = [b0](std::uint8_t b1) noexcept {
                if (b0 == 0xE0u) return b1 >= 0xA0u && b1 <= 0xBFu;
                if (b0 == 0xEDu) return b1 >= 0x80u && b1 <= 0x9Fu;
                return is_utf8_cont(b1);
            };
            if (i + 1 < n && valid_b1(password_utf8[i + 1])) {
                if (i + 2 < n && is_utf8_cont(password_utf8[i + 2])) {
                    cp = (static_cast<std::uint32_t>(b0 & 0x0Fu) << 12u) |
                         (static_cast<std::uint32_t>(password_utf8[i + 1] & 0x3Fu) << 6u) |
                         static_cast<std::uint32_t>(password_utf8[i + 2] & 0x3Fu);
                    i += 3;
                } else {
                    i += 2;
                }
            } else {
                i += 1;
            }
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            auto valid_b1 = [b0](std::uint8_t b1) noexcept {
                if (b0 == 0xF0u) return b1 >= 0x90u && b1 <= 0xBFu;
                if (b0 == 0xF4u) return b1 >= 0x80u && b1 <= 0x8Fu;
                return is_utf8_cont(b1);
            };
            if (i + 1 < n && valid_b1(password_utf8[i + 1])) {
                if (i + 2 < n && is_utf8_cont(password_utf8[i + 2])) {
                    if (i + 3 < n && is_utf8_cont(password_utf8[i + 3])) {
                        cp = (static_cast<std::uint32_t>(b0 & 0x07u) << 18u) |
                             (static_cast<std::uint32_t>(password_utf8[i + 1] & 0x3Fu) << 12u) |
                             (static_cast<std::uint32_t>(password_utf8[i + 2] & 0x3Fu) << 6u) |
                             static_cast<std::uint32_t>(password_utf8[i + 3] & 0x3Fu);
                        i += 4;
                    } else {
                        i += 3;
                    }
                } else {
                    i += 2;
                }
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }

        if (cp <= 0xFFFFu) {
            write_le16_u8(out.data() + written, static_cast<std::uint16_t>(cp));
            written += 2;
        } else {
            const std::uint32_t v = cp - 0x10000u;
            write_le16_u8(out.data() + written, static_cast<std::uint16_t>(0xD800u + (v >> 10u)));
            write_le16_u8(out.data() + written + 2, static_cast<std::uint16_t>(0xDC00u + (v & 0x3FFu)));
            written += 4;
        }
        ++code_points;
    }

    return written;
}

const CryptoBackend& portable_crypto_backend() noexcept {
    static const PortableCryptoBackend instance;
    return instance;
}

const CryptoBackend& default_crypto_backend() noexcept {
#if defined(UNRARUN_ENABLE_X86_SIMD_DISPATCH)
    static const SimdCryptoBackend simd_instance;
    if (simd_instance.has_any_simd()) {
        return simd_instance;
    }
#endif
    return portable_crypto_backend();
}

} // namespace unrarun::detail

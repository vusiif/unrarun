// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/crypto_backend.hpp"

#include "core/endian.hpp"
#include "crypto/aes128.hpp"
#include "crypto/aes256.hpp"
#include "crypto/crc32.hpp"
#include "crypto/sha1.hpp"
#include "crypto/sha256.hpp"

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
                const auto snap = sha.finalize();
                out.iv[i / kRar4IvStride] = snap[19];
            }
        }

        const auto digest = sha.finalize();
        for (std::size_t w = 0; w < 4; ++w) {
            const std::size_t base = w * 4;
            out.aes_key[base + 0] = digest[base + 3];
            out.aes_key[base + 1] = digest[base + 2];
            out.aes_key[base + 2] = digest[base + 1];
            out.aes_key[base + 3] = digest[base + 0];
        }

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

const CryptoBackend& default_crypto_backend() noexcept {
    static const PortableCryptoBackend instance;
    return instance;
}

} // namespace unrarun::detail

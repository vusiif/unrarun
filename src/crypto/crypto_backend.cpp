// SPDX-License-Identifier: GPL-3.0-or-later
#include "crypto/crypto_backend.hpp"

#include "core/endian.hpp"
#include "crypto/aes256.hpp"
#include "crypto/crc32.hpp"
#include "crypto/sha256.hpp"

#include <algorithm>
#include <cstring>

namespace unrarun::detail {

namespace {

constexpr std::size_t kRar5MaxPasswordBytes = 127;

class PortableCryptoBackend final : public CryptoBackend {
public:
    std::uint32_t crc32_update(
        std::uint32_t current_crc,
        std::span<const std::uint8_t> data) const noexcept override {
        return ::unrarun::detail::crc32_update(current_crc, data);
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

        const auto pw = password.first(std::min(password.size(), kRar5MaxPasswordBytes));
        const HmacSha256 prf(pw);

        std::array<std::uint8_t, 20> first{};
        std::memcpy(first.data(), salt.data(), 16);
        write_be32_u8(first.data() + 16, 1u);

        auto u = prf.mac(first);
        auto acc = u;

        std::array<std::array<std::uint8_t, 32>, 3> taps{};
        std::uint32_t rounds = (std::uint32_t{1} << kdf_log) - 1u;
        for (auto& tap : taps) {
            for (std::uint32_t i = 0; i < rounds; ++i) {
                u = prf.mac(u);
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
        return out;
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

const CryptoBackend& default_crypto_backend() noexcept {
    static const PortableCryptoBackend instance;
    return instance;
}

} // namespace unrarun::detail

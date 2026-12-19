// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

/// RAR 1.5 legacy XOR stream cipher (no salt).
class Rar15Decryptor {
public:
    explicit Rar15Decryptor(std::span<const std::uint8_t> password) noexcept;
    ~Rar15Decryptor() noexcept;
    Rar15Decryptor(const Rar15Decryptor&) noexcept = default;
    Rar15Decryptor& operator=(const Rar15Decryptor&) noexcept = default;
    Rar15Decryptor(Rar15Decryptor&& other) noexcept;
    Rar15Decryptor& operator=(Rar15Decryptor&& other) noexcept;

    /// XORs `data` with the next keystream bytes (symmetric encrypt/decrypt).
    void decrypt_inplace(std::span<std::uint8_t> data) noexcept;

    /// Advances the keystream by `n` bytes without writing output.
    void skip(std::uint64_t n) noexcept;

private:
    [[nodiscard]] std::uint8_t next_mask() noexcept;

    std::array<std::uint16_t, 4> key_{};
};

/// RAR 2.0 legacy 16-byte block cipher (no salt).
class Rar20Decryptor {
public:
    static constexpr std::size_t kBlockBytes = 16;

    explicit Rar20Decryptor(std::span<const std::uint8_t> password) noexcept;
    ~Rar20Decryptor() noexcept;
    Rar20Decryptor(const Rar20Decryptor&) noexcept = default;
    Rar20Decryptor& operator=(const Rar20Decryptor&) noexcept = default;
    Rar20Decryptor(Rar20Decryptor&& other) noexcept;
    Rar20Decryptor& operator=(Rar20Decryptor&& other) noexcept;

    /// Decrypts a single 16-byte block in place and advances the internal key schedule.
    void decrypt_block(std::span<std::uint8_t, kBlockBytes> block_inout) noexcept;

    /// Decrypts whole 16-byte blocks in place. Returns `ErrorCode::CorruptData` without
    /// modifying `data` if `data.size()` is not a multiple of 16.
    [[nodiscard]] VoidResult decrypt_inplace(std::span<std::uint8_t> data);

private:
    void set_key(std::span<const std::uint8_t> password) noexcept;
    void encrypt_block_internal(std::span<std::uint8_t, kBlockBytes> block) noexcept;
    void round(
        std::size_t i,
        std::uint32_t& a,
        std::uint32_t& b,
        std::uint32_t& c,
        std::uint32_t& d) const noexcept;
    [[nodiscard]] std::uint32_t subst_long(std::uint32_t value) const noexcept;
    void update_keys(std::span<const std::uint8_t, kBlockBytes> block) noexcept;

    std::array<std::uint32_t, 4> key_{};
    std::array<std::uint8_t, 256> subst_{};
};

} // namespace unrarun::detail

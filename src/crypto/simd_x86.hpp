// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace unrarun::detail {

struct X86SimdFeatures {
    bool sse41 = false;
    bool aesni = false;
    bool shani = false;
};

[[nodiscard]] X86SimdFeatures detect_x86_simd() noexcept;

#if defined(UNRARUN_HAS_X86_SIMD)

void aes128_cbc_decrypt_inplace_aesni(
    std::span<const std::uint8_t, 16> key,
    std::span<std::uint8_t, 16> iv_inout,
    std::span<std::uint8_t> blocks_inout) noexcept;

void aes256_cbc_decrypt_inplace_aesni(
    std::span<const std::uint8_t, 32> key,
    std::span<std::uint8_t, 16> iv_inout,
    std::span<std::uint8_t> blocks_inout) noexcept;

void sha256_compress_shani(
    std::uint32_t state[8],
    const std::uint8_t* blocks,
    std::size_t block_count) noexcept;

void sha1_compress_shani(
    std::uint32_t state[5],
    const std::uint8_t* blocks,
    std::size_t block_count) noexcept;

#endif // defined(UNRARUN_HAS_X86_SIMD)

} // namespace unrarun::detail

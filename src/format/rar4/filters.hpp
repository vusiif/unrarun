// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <unrarun/error.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace unrarun::detail::rar4 {

/// Standard RAR3/4 native post-decode filters (no arbitrary RarVM bytecode interpreter).
enum class Rar4FilterKind : std::uint8_t {
    E8 = 0,
    E8E9 = 1,
    Itanium = 2,
    Delta = 3,
    Rgb = 4,
    Audio = 5,
};

/// Returns true when `code` is non-empty and its byte-wise XOR checksum equals 0.
[[nodiscard]] bool validate_rar4_filter_xor(
    std::span<const std::uint8_t> code) noexcept;

/// Recognizes one of the 6 standard RAR3/4 filters by XOR checksum + (length, CRC32).
/// Returns std::nullopt for non-standard / custom RarVM bytecode (which unrarun rejects).
[[nodiscard]] std::optional<Rar4FilterKind> identify_rar4_standard_filter(
    std::span<const std::uint8_t> code) noexcept;

/// Applies a recognized standard filter to `data` at `file_offset` using initial VM registers `regs`.
[[nodiscard]] VoidResult apply_rar4_standard_filter(
    Rar4FilterKind kind,
    std::vector<std::uint8_t>& data,
    std::uint32_t file_offset,
    const std::array<std::uint32_t, 7>& regs);

} // namespace unrarun::detail::rar4

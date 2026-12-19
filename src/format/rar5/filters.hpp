// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace unrarun::detail {

enum class Rar5FilterKind : std::uint8_t {
    Delta = 0,
    E8 = 1,
    E8E9 = 2,
    Arm = 3,
};

struct Rar5Filter {
    /// Absolute stream offset where this filter block begins.
    std::uint64_t start = 0;
    std::uint32_t length = 0;
    Rar5FilterKind kind = Rar5FilterKind::Delta;
    std::uint32_t channels = 1; // Only used for Delta (1..32)
};

/// Applies a RAR5 post-decoding filter in place on `data` (using `scratch` for DELTA).
/// `file_pos` is the offset of `data[0]` relative to the start of the current file.
void apply_rar5_filter(
    const Rar5Filter& filter,
    std::vector<std::uint8_t>& data,
    std::uint64_t file_pos,
    std::vector<std::uint8_t>& scratch);

} // namespace unrarun::detail

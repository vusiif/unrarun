// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string_view>

namespace unrarun {

inline constexpr std::uint32_t kVersionMajor = 0;
inline constexpr std::uint32_t kVersionMinor = 2;
inline constexpr std::uint32_t kVersionPatch = 1;

[[nodiscard]] std::string_view version_string() noexcept;

} // namespace unrarun

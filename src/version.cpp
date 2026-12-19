// SPDX-License-Identifier: GPL-3.0-or-later
#include <unrarun/version.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace unrarun {

namespace {

consteval std::size_t digit_count(std::uint32_t v) noexcept {
    std::size_t n = 1;
    while (v >= 10u) {
        v /= 10u;
        ++n;
    }
    return n;
}

consteval auto make_version_array() noexcept {
    constexpr std::size_t kLen =
        digit_count(kVersionMajor) + 1 + digit_count(kVersionMinor) + 1 + digit_count(kVersionPatch);
    std::array<char, kLen> out{};
    std::size_t pos = kLen;
    auto write_num = [&](std::uint32_t v) {
        do {
            out[--pos] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v > 0u);
    };
    write_num(kVersionPatch);
    out[--pos] = '.';
    write_num(kVersionMinor);
    out[--pos] = '.';
    write_num(kVersionMajor);
    return out;
}

inline constexpr auto kVersionChars = make_version_array();

} // namespace

std::string_view version_string() noexcept {
    return std::string_view{kVersionChars.data(), kVersionChars.size()};
}

} // namespace unrarun

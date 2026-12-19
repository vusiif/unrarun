// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "format/rar4/bit_input.hpp"
#include "format/rar4/rar4_window.hpp"

#include <unrarun/error.hpp>
#include <unrarun/options.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace unrarun::detail::rar4 {

/// RAR 2.0 (unpack versions 20 and 26) streaming LZ + multimedia audio decoder.
class Unpack20 {
public:
    static constexpr std::size_t kMaxWindow = std::size_t{1} << 20; // 1 MiB

    void reset() noexcept;

    [[nodiscard]] VoidResult decode(
        Rar4ByteSource& src,
        std::uint64_t unpacked_size,
        bool solid,
        const DecodeLimits& limits,
        const std::atomic<bool>* cancel_flag,
        const std::function<VoidResult(std::span<const std::uint8_t>)>& emit);

private:
    static constexpr std::size_t kMain = 298;
    static constexpr std::size_t kOffs = 48;
    static constexpr std::size_t kLens = 28;
    static constexpr std::size_t kTable = kMain + kOffs + kLens;
    static constexpr std::size_t kAudio = 257;
    static constexpr std::size_t kLevels = kAudio * 4;

    struct AudioState {
        std::array<std::int32_t, 5> k{};
        std::array<std::int32_t, 4> d{};
        std::int32_t last_delta = 0;
        std::int32_t last_char = 0;
        std::uint32_t count = 0;
        std::array<std::uint32_t, 11> dif{};
    };

    [[nodiscard]] VoidResult reserve_window(
        bool solid,
        std::uint64_t unpacked_size,
        std::uint64_t max_dictionary_bytes);

    [[nodiscard]] VoidResult read_tables(Rar4BitInput& inp);
    [[nodiscard]] VoidResult read_last_tables(Rar4BitInput& inp);

    [[nodiscard]] VoidResult run_audio(
        Rar4BitInput& inp,
        std::uint64_t end,
        const std::atomic<bool>* cancel_flag,
        std::uint64_t& steps);

    [[nodiscard]] std::uint8_t audio_byte(std::uint8_t delta) noexcept;

    [[nodiscard]] VoidResult run_lz(
        Rar4BitInput& inp,
        std::uint64_t end,
        std::uint64_t limit,
        const std::atomic<bool>* cancel_flag,
        std::uint64_t& steps);

    void push_old(std::size_t dist) noexcept;
    [[nodiscard]] VoidResult copy_match(std::size_t len, std::size_t dist, std::uint64_t limit);

    Rar4Window win_;
    std::vector<std::uint8_t> inbuf_;

    std::array<std::uint8_t, kLevels> levels_{};
    Rar4Huff main_{};
    Rar4Huff offs_{};
    Rar4Huff lens_{};
    std::array<Rar4Huff, 4> audio_tables_{};

    bool audio_block_ = false;
    std::size_t channels_ = 1;
    std::size_t cur_ = 0;
    std::array<AudioState, 4> audio_{};
    std::int32_t channel_delta_ = 0;

    std::array<std::size_t, 4> old_{};
    std::size_t last_dist_ = 0;
    std::size_t last_len_ = 0;
    bool in_block_ = false;
};

} // namespace unrarun::detail::rar4

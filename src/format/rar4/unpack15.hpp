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

/// RAR 1.5 (unpack version 15) streaming adaptive Huffman + LZ decoder.
class Unpack15 {
public:
    static constexpr std::size_t kMaxWindow = std::size_t{64} << 10; // 64 KiB

    Unpack15() noexcept;

    void reset() noexcept;

    [[nodiscard]] VoidResult decode(
        Rar4ByteSource& src,
        std::uint64_t unpacked_size,
        bool solid,
        const DecodeLimits& limits,
        const std::atomic<bool>* cancel_flag,
        const std::function<VoidResult(std::span<const std::uint8_t>)>& emit);

private:
    [[nodiscard]] VoidResult step(Rar4BitInput& inp);
    [[nodiscard]] VoidResult short_lz(Rar4BitInput& inp);
    [[nodiscard]] VoidResult long_lz(Rar4BitInput& inp);
    [[nodiscard]] VoidResult huff_decode(Rar4BitInput& inp);
    void get_flags(Rar4BitInput& inp) noexcept;

    [[nodiscard]] std::uint32_t short_len1(std::size_t pos) const noexcept;
    [[nodiscard]] std::uint32_t short_len2(std::size_t pos) const noexcept;

    [[nodiscard]] VoidResult put_byte(std::uint8_t b);
    [[nodiscard]] VoidResult copy_match(std::uint32_t dist, std::uint32_t len);
    void remember(std::uint32_t dist, std::uint32_t len) noexcept;

    Rar4Window win_;
    std::vector<std::uint8_t> inbuf_;

    std::array<std::uint16_t, 256> ch_set_{};
    std::array<std::uint16_t, 256> ch_set_a_{};
    std::array<std::uint16_t, 256> ch_set_b_{};
    std::array<std::uint16_t, 256> ch_set_c_{};
    std::array<std::uint8_t, 256> n_to_pl_{};
    std::array<std::uint8_t, 256> n_to_pl_b_{};
    std::array<std::uint8_t, 256> n_to_pl_c_{};

    std::uint32_t avr_plc_ = 0;
    std::uint32_t avr_plc_b_ = 0;
    std::uint32_t avr_ln1_ = 0;
    std::uint32_t avr_ln2_ = 0;
    std::uint32_t avr_ln3_ = 0;
    std::uint32_t max_dist3_ = 0;
    std::uint32_t nhfb_ = 0;
    std::uint32_t nlzb_ = 0;
    std::uint32_t num_huf_ = 0;
    std::uint32_t buf60_ = 0;
    bool st_mode_ = false;
    std::uint32_t l_count_ = 0;
    std::uint32_t flag_buf_ = 0;
    std::int32_t flags_cnt_ = 0;
    std::array<std::uint32_t, 4> old_dist_{};
    std::size_t old_ptr_ = 0;
    std::uint32_t last_dist_ = 0;
    std::uint32_t last_len_ = 0;
    std::uint64_t limit_ = 0;
};

} // namespace unrarun::detail::rar4

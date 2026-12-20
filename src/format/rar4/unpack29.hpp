// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "format/rar4/bit_input.hpp"
#include "format/rar4/filters.hpp"
#include "format/rar4/ppmd.hpp"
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

/// RAR 2.9 / 3.x / 4.x (unpack versions 29 and 36) streaming decoder:
/// LZ blocks with canonical Huffman tables, PPMd var.H blocks with escape
/// commands, and the 6 standard native post-decode filters.
///
/// Arbitrary/custom RarVM bytecode filters are intentionally rejected with
/// ErrorCode::UnsupportedFeature.
class Unpack29 {
public:
    static constexpr std::size_t kMaxWindow = Rar4Window::kMaxWindow; // 4 MiB

    void reset() noexcept;

    [[nodiscard]] bool last_error_was_ppmd_memory_limit() const noexcept {
        return last_error_was_ppmd_memory_limit_;
    }

    [[nodiscard]] VoidResult decode(
        Rar4ByteSource& src,
        std::uint64_t unpacked_size,
        bool solid,
        const DecodeLimits& limits,
        const std::atomic<bool>* cancel_flag,
        const std::function<VoidResult(std::span<const std::uint8_t>)>& emit);

private:
    static constexpr std::size_t kMain = 299u;
    static constexpr std::size_t kOffs = 60u;
    static constexpr std::size_t kLows = 17u;
    static constexpr std::size_t kLens = 28u;
    static constexpr std::size_t kTable = kMain + kOffs + kLows + kLens;

    static constexpr std::size_t kMaxPrograms = 1024u;
    static constexpr std::uint32_t kFormatMaxFilterBlockBytes = 0x100000u; // 1 MiB

    struct Program {
        Rar4FilterKind kind = Rar4FilterKind::E8;
        std::uint32_t block_size = 0u;
        std::uint32_t exec_count = 0u;
    };

    struct PendingFilter {
        std::size_t prog = 0u;
        std::uint64_t start = 0u;
        std::uint32_t size = 0u;
        std::array<std::uint32_t, 7> regs{};
    };

    [[nodiscard]] VoidResult reserve_window(
        bool solid,
        std::uint64_t unpacked_size,
        std::uint64_t max_dictionary_bytes);

    [[nodiscard]] VoidResult read_tables(Rar4BitInput& inp, const DecodeLimits& limits);
    [[nodiscard]] Result<std::size_t> read_len(Rar4BitInput& inp, std::size_t base) const;
    [[nodiscard]] Result<std::size_t> read_offset(Rar4BitInput& inp);

    [[nodiscard]] VoidResult run_lz(
        Rar4BitInput& inp,
        std::uint64_t end,
        std::uint64_t limit,
        const DecodeLimits& limits,
        const std::atomic<bool>* cancel_flag,
        std::uint64_t& steps);

    [[nodiscard]] VoidResult run_ppmd(
        Rar4BitInput& inp,
        std::uint64_t end,
        std::uint64_t limit,
        const DecodeLimits& limits,
        const std::atomic<bool>* cancel_flag,
        std::uint64_t& steps);

    [[nodiscard]] VoidResult end_of_block(Rar4BitInput& inp);
    void finish(Rar4BitInput& inp) noexcept;
    void push_old(std::size_t dist) noexcept;

    [[nodiscard]] VoidResult read_vm_lz(Rar4BitInput& inp, const DecodeLimits& limits);
    [[nodiscard]] VoidResult read_vm_ppmd(Rar4BitInput& inp, const DecodeLimits& limits);
    [[nodiscard]] VoidResult parse_vm(
        std::uint8_t first,
        std::span<const std::uint8_t> data,
        const DecodeLimits& limits);

    [[nodiscard]] VoidResult flush(
        std::uint64_t limit,
        const std::function<VoidResult(std::span<const std::uint8_t>)>& emit);

    Rar4Window win_;
    std::vector<std::uint8_t> inbuf_;

    std::array<std::uint8_t, kTable> levels_{};
    Rar4Huff main_{};
    Rar4Huff offs_{};
    Rar4Huff lows_{};
    Rar4Huff lens_{};

    std::array<std::size_t, 4> old_{};
    std::size_t last_len_ = 0u;
    std::size_t last_dist_ = 0u;
    std::size_t low_last_ = 0u;
    std::uint32_t low_rep_ = 0u;
    bool in_block_ = false;

    bool ppm_ = false;
    PpmdModel ppmd_{};
    std::uint8_t esc_ = PpmdModel::kDefaultEscapeChar;

    std::vector<Program> programs_;
    std::size_t last_prog_ = 0u;
    std::vector<PendingFilter> pending_;
    std::uint64_t file_start_ = 0u;
    std::vector<std::uint8_t> tmp_;
    bool last_error_was_ppmd_memory_limit_ = false;
};

} // namespace unrarun::detail::rar4

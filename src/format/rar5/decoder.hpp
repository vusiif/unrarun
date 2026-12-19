// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "core/bit_reader.hpp"
#include "core/huffman.hpp"
#include "format/rar5/filters.hpp"

#include <unrarun/error.hpp>
#include <unrarun/options.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace unrarun::detail {

/// Abstract sequential byte source for RAR5 packed (or decrypted) data.
class PackedInput {
public:
    virtual ~PackedInput() = default;
    [[nodiscard]] virtual Result<std::size_t> read(std::span<std::byte> out) = 0;

    [[nodiscard]] VoidResult read_exact(std::span<std::byte> out) {
        std::size_t done = 0;
        while (done < out.size()) {
            auto r = read(out.subspan(done));
            if (!r) return std::unexpected(r.error());
            if (*r == 0) {
                return std::unexpected(make_error(ErrorCode::UnexpectedEof, "unexpected EOF in packed RAR5 stream"));
            }
            done += *r;
        }
        return {};
    }
};

/// Stateful RAR5/RAR7 LZSS+Huffman decompressor (supports solid stream continuation).
class Rar5Decoder {
public:
    using OutputCallback = std::function<VoidResult(std::span<const std::byte>)>;

    Rar5Decoder() = default;

    /// Hints total output bytes of an upcoming solid group so small archives allocate smaller windows.
    void set_group_output_hint(std::uint64_t bytes) noexcept { group_output_hint_ = bytes; }

    /// Decodes one compressed member (method 1..5). If `solid` is true, carries over
    /// the sliding window, repeat distances, last match length, and last Huffman tables.
    [[nodiscard]] VoidResult decode_file(
        PackedInput& input,
        std::uint64_t unpacked_size,
        bool size_unknown,
        std::uint64_t dict_size,
        std::uint8_t effective_algo,
        bool solid,
        const DecodeLimits& limits,
        const ExtractOptions& extract_opts,
        const OutputCallback& on_output);

    /// Copies a method-0 (stored) file directly without disturbing solid LZ state.
    [[nodiscard]] static VoidResult copy_stored(
        PackedInput& input,
        std::uint64_t unpacked_size,
        const ExtractOptions& extract_opts,
        const OutputCallback& on_output);

private:
    struct Tables {
        HuffmanTable main;
        HuffmanTable dist;
        HuffmanTable align;
        HuffmanTable len;
        bool align_mode = false;
        std::uint32_t dist_count = 64;
    };

    struct BlockHeader {
        bool is_last = false;
        bool has_tables = false;
        std::size_t bit_size = 0;
    };

    [[nodiscard]] std::uint64_t pos() const noexcept { return lap_ + wp_; }
    [[nodiscard]] std::size_t ring_idx(std::uint64_t abs_pos) const noexcept {
        return (abs_pos >= lap_)
            ? static_cast<std::size_t>(abs_pos - lap_)
            : static_cast<std::size_t>(abs_pos + w_ - lap_);
    }

    [[nodiscard]] VoidResult ensure_window(
        std::uint64_t dict_size,
        bool solid,
        const DecodeLimits& limits);

    [[nodiscard]] Result<std::optional<BlockHeader>> read_block(
        PackedInput& input,
        const ExtractOptions& extract_opts);
    [[nodiscard]] Result<Tables> read_tables(BitReader& br, std::size_t end_bit, std::uint8_t effective_algo);
    [[nodiscard]] VoidResult read_filter(BitReader& br, const DecodeLimits& limits);
    [[nodiscard]] VoidResult run_loop(
        BitReader& br,
        const Tables& tables,
        std::size_t end_bit,
        std::size_t stop_wp,
        std::uint64_t dict_size,
        const DecodeLimits& limits);
    void copy_match_internal(std::uint64_t dist, std::size_t len) noexcept;
    void wrap_window() noexcept;
    [[nodiscard]] VoidResult flush_upto(std::uint64_t upto, const OutputCallback& on_output);
    [[nodiscard]] VoidResult emit_raw(std::uint64_t from, std::uint64_t to, const OutputCallback& on_output) const;
    void collect_raw(std::uint64_t from, std::uint64_t to, std::vector<std::uint8_t>& dst) const;

    std::vector<std::uint8_t> win_;
    std::size_t w_ = 0;
    std::uint64_t lap_ = 0;
    std::size_t wp_ = 0;
    std::uint64_t flushed_ = 0;
    std::uint64_t file_start_ = 0;
    std::uint64_t stream_start_ = 0;
    std::uint64_t group_output_hint_ = UINT64_MAX;

    std::array<std::uint64_t, 4> reps_{};
    std::size_t last_len_ = 0;
    std::unique_ptr<Tables> tables_;
    std::deque<Rar5Filter> filters_;

    std::vector<std::uint8_t> block_payload_;
    std::vector<std::uint8_t> filter_buf_;
    std::vector<std::uint8_t> filter_scratch_;
};

} // namespace unrarun::detail

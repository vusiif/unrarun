// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "format/rar4/bit_input.hpp"

#include <unrarun/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace unrarun::detail::rar4 {

/// RAR3/4 PPMd variant H decoder (context model, 12-byte unit sub-allocator,
/// 38 free lists with block gluing, SEE2 escape estimation, and carry-less
/// range decoder).
///
/// The model arena is a single flat byte vector addressed strictly by
/// bounds-checked 32-bit byte offsets (no raw pointers inside the arena).
class PpmdModel {
public:
    static constexpr std::size_t kMaxMemoryBytes = std::size_t{256} << 20u;
    static constexpr std::uint32_t kMaxOrder = 64u;
    static constexpr std::uint8_t kDefaultEscapeChar = 2u;

    PpmdModel() noexcept;

    /// Reads the PPMd block header from `inp` (flags byte, memory size byte if
    /// reset bit 0x20 is set, escape byte if bit 0x40 is set), validates memory
    /// against `max_memory_bytes` before allocating, initializes the range
    /// decoder, and returns the active escape byte.
    ///
    /// When the reset bit is clear (solid continuation), reuses the existing
    /// initialized model state (returning ErrorCode::CorruptData if the model
    /// is uninitialized or corrupted) and only re-initializes the range coder.
    [[nodiscard]] Result<std::uint8_t> init(Rar4BitInput& inp, std::size_t max_memory_bytes);

    /// Decodes one symbol/byte from the active PPMd model.
    /// Returns ErrorCode::CorruptData on uninitialized state, arena bounds
    /// violation, corrupted range/scale, or input overrun.
    [[nodiscard]] Result<std::uint8_t> decode_byte(Rar4BitInput& inp);

    /// Releases arena memory and resets model state.
    void clear() noexcept;

    [[nodiscard]] bool is_initialized() const noexcept { return ready_; }
    [[nodiscard]] bool memory_limit_exceeded() const noexcept { return memory_limit_exceeded_; }
    [[nodiscard]] std::size_t memory_bytes() const noexcept { return static_cast<std::size_t>(size_); }
    [[nodiscard]] std::uint8_t escape_char() const noexcept { return esc_char_; }

private:
    static constexpr std::uint32_t kMaxFreq = 124u;
    static constexpr std::uint32_t kUnitSize = 12u;
    static constexpr std::size_t kNumIndexes = 38u;
    static constexpr std::uint32_t kBinScale = 1u << 14u;
    static constexpr std::uint32_t kIntBits = 7u;
    static constexpr std::uint32_t kPeriodBits = 7u;
    static constexpr std::uint32_t kTop = 1u << 24u;
    static constexpr std::uint32_t kBot = 1u << 15u;

    struct See {
        std::uint16_t summ = 0u;
        std::uint8_t shift = 0u;
        std::uint8_t count = 0u;
    };

    struct SeeRef {
        bool valid = false;
        std::size_t row = 0u;
        std::size_t col = 0u;
    };

    struct EscFreqResult {
        SeeRef see{};
        std::uint32_t freq = 0u;
    };

    // Bounds-checked arena accessors (latch `corrupt_` on any violation).
    [[nodiscard]] bool check_range(std::uint32_t off, std::size_t len) const noexcept;
    [[nodiscard]] std::uint32_t safe_add(std::uint32_t base, std::uint32_t delta) noexcept;
    [[nodiscard]] std::uint8_t r8(std::uint32_t off) noexcept;
    [[nodiscard]] std::uint16_t r16(std::uint32_t off) noexcept;
    [[nodiscard]] std::uint32_t r32(std::uint32_t off) noexcept;
    void w8(std::uint32_t off, std::uint8_t val) noexcept;
    void w16(std::uint32_t off, std::uint16_t val) noexcept;
    void w32(std::uint32_t off, std::uint32_t val) noexcept;

    // Context layout (12 bytes): NumStats u16 @0, SummFreq u16 @2, Stats u32 @4, Suffix u32 @8.
    // A single-symbol context stores its inline 6-byte state at @2.
    [[nodiscard]] std::uint32_t ns(std::uint32_t c) noexcept { return r16(c); }
    [[nodiscard]] std::uint32_t summ(std::uint32_t c) noexcept { return r16(safe_add(c, 2u)); }
    [[nodiscard]] std::uint32_t stats(std::uint32_t c) noexcept { return r32(safe_add(c, 4u)); }
    [[nodiscard]] std::uint32_t suffix(std::uint32_t c) noexcept { return r32(safe_add(c, 8u)); }

    // State layout (6 bytes): Symbol u8 @0, Freq u8 @1, Successor u32 @2.
    [[nodiscard]] std::uint8_t sym(std::uint32_t s) noexcept { return r8(s); }
    [[nodiscard]] std::uint32_t freq(std::uint32_t s) noexcept { return r8(safe_add(s, 1u)); }
    [[nodiscard]] std::uint32_t succ(std::uint32_t s) noexcept { return r32(safe_add(s, 2u)); }
    void set_freq(std::uint32_t s, std::uint32_t f) noexcept {
        w8(safe_add(s, 1u), static_cast<std::uint8_t>(f));
    }
    void set_succ(std::uint32_t s, std::uint32_t v) noexcept { w32(safe_add(s, 2u), v); }

    [[nodiscard]] std::array<std::uint8_t, 6> read_state(std::uint32_t s) noexcept;
    void write_state(std::uint32_t s, const std::array<std::uint8_t, 6>& v) noexcept;
    void copy_state(std::uint32_t dst, std::uint32_t src) noexcept;
    void swap_states(std::uint32_t a, std::uint32_t b) noexcept;

    // Sub-allocator (12-byte units, 38 free lists, block gluing).
    [[nodiscard]] static constexpr std::uint32_t u2b(std::uint32_t nu) noexcept { return nu * kUnitSize; }
    [[nodiscard]] std::size_t u2i(std::uint32_t nu) noexcept;
    [[nodiscard]] std::uint32_t i2u(std::size_t idx) noexcept;

    void insert_node(std::uint32_t node, std::size_t idx) noexcept;
    [[nodiscard]] std::uint32_t remove_node(std::size_t idx) noexcept;
    void split_block(std::uint32_t ptr, std::size_t old_i, std::size_t new_i) noexcept;
    void glue_free_blocks() noexcept;
    [[nodiscard]] std::optional<std::uint32_t> alloc_units_rare(std::size_t idx) noexcept;
    [[nodiscard]] std::optional<std::uint32_t> alloc_units(std::size_t idx) noexcept;
    void copy_units(std::uint32_t dst, std::uint32_t src, std::uint32_t nu) noexcept;
    [[nodiscard]] std::uint32_t shrink_units(std::uint32_t old_ptr, std::uint32_t old_nu, std::uint32_t new_nu) noexcept;

    // Context model.
    void init_tables() noexcept;
    void init_model(std::uint32_t size, std::uint32_t order);
    void restart_model() noexcept;
    [[nodiscard]] std::optional<std::uint32_t> create_successors(bool skip) noexcept;
    void update_model() noexcept;
    void rescale() noexcept;
    [[nodiscard]] EscFreqResult make_esc_freq(std::uint32_t num_masked) noexcept;
    void next_context() noexcept;
    void update1() noexcept;
    void update1_0() noexcept;
    void update_bin() noexcept;
    void update2() noexcept;

    // Carry-less range decoder.
    [[nodiscard]] VoidResult range_init(Rar4BitInput& inp);
    [[nodiscard]] Result<std::uint32_t> threshold(std::uint32_t total);
    void rc_decode(std::uint32_t start, std::uint32_t size) noexcept;
    [[nodiscard]] VoidResult normalize(Rar4BitInput& inp);

    [[nodiscard]] Result<std::uint8_t> decode_escaped(Rar4BitInput& inp, std::array<std::uint8_t, 256>& mask);

    // Arena storage.
    std::vector<std::uint8_t> mem_;
    std::uint32_t size_ = 0u;
    std::uint32_t align_ = 0u;
    std::uint32_t text_ = 0u;
    std::uint32_t units_start_ = 0u;
    std::uint32_t lo_unit_ = 0u;
    std::uint32_t hi_unit_ = 0u;
    std::uint32_t glue_count_ = 0u;
    std::array<std::uint32_t, kNumIndexes> free_list_{};

    // Model state.
    std::uint32_t min_context_ = 0u;
    std::uint32_t max_context_ = 0u;
    std::uint32_t found_state_ = 0u;
    std::uint32_t order_fall_ = 0u;
    std::uint32_t init_esc_ = 0u;
    std::uint32_t prev_success_ = 0u;
    std::uint32_t max_order_ = 0u;
    std::uint32_t hi_bits_flag_ = 0u;
    std::int32_t run_length_ = 0;
    std::int32_t init_rl_ = 0;
    std::array<std::array<std::uint16_t, 64>, 128> bin_summ_{};
    std::array<std::array<See, 16>, 25> see_{};

    // Static lookup tables (initialized once per instance).
    std::array<std::uint8_t, kNumIndexes> indx2units_{};
    std::array<std::uint8_t, 128> units2indx_{};
    std::array<std::uint8_t, 256> ns2indx_{};
    std::array<std::uint8_t, 256> ns2bsindx_{};
    std::array<std::uint8_t, 256> hb2flag_{};

    // Range decoder state.
    std::uint32_t range_ = 0u;
    std::uint32_t code_ = 0u;
    std::uint32_t low_ = 0u;

    // Lifecycle & control state.
    std::uint8_t esc_char_ = kDefaultEscapeChar;
    bool ready_ = false;
    bool corrupt_ = false;
    bool memory_limit_exceeded_ = false;
};

} // namespace unrarun::detail::rar4

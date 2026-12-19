// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/bit_reader.hpp"
#include "core/endian.hpp"
#include "core/huffman.hpp"
#include "core/vint.hpp"
#include "core/window.hpp"

#include <array>
#include <cstdint>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;

namespace {

std::vector<std::byte> bytes_of(std::initializer_list<std::uint8_t> init) {
    std::vector<std::byte> out;
    out.reserve(init.size());
    for (auto b : init) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

} // namespace

TEST_CASE("vint_decode_boundaries") {
    {
        auto b = bytes_of({0x00});
        auto r = decode_vint(b);
        CHECK(r.has_value());
        CHECK_EQ(r->value, 0u);
        CHECK_EQ(r->bytes_read, 1u);
    }
    {
        auto b = bytes_of({0x7F});
        auto r = decode_vint(b);
        CHECK(r.has_value());
        CHECK_EQ(r->value, 127u);
        CHECK_EQ(r->bytes_read, 1u);
    }
    {
        auto b = bytes_of({0x80, 0x01});
        auto r = decode_vint(b);
        CHECK(r.has_value());
        CHECK_EQ(r->value, 128u);
        CHECK_EQ(r->bytes_read, 2u);
    }
    {
        // Maximum uint64_t: 9 bytes of 0xFF + 0x01
        auto b = bytes_of({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01});
        auto r = decode_vint(b);
        CHECK(r.has_value());
        CHECK_EQ(r->value, UINT64_MAX);
        CHECK_EQ(r->bytes_read, 10u);
    }
    {
        // Overflow on 10th byte
        auto b = bytes_of({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02});
        auto r = decode_vint(b);
        CHECK(!r.has_value());
        CHECK_EQ(r.error().code, ErrorCode::CorruptHeader);
    }
    {
        // Truncated
        auto b = bytes_of({0x81, 0x82});
        auto r = decode_vint(b);
        CHECK(!r.has_value());
        CHECK_EQ(r.error().code, ErrorCode::UnexpectedEof);
    }
}

TEST_CASE("bit_reader_msb_order_and_alignment") {
    std::vector<std::uint8_t> buf(BitReader::kPadBytes + 4, 0u);
    // 0b10110010, 0b01011100, 0b11110000, 0b00001111
    buf[0] = 0xB2u;
    buf[1] = 0x5Cu;
    buf[2] = 0xF0u;
    buf[3] = 0x0Fu;

    BitReader br(buf);
    CHECK_EQ(br.bit_pos(), 0u);
    CHECK_EQ(br.read_bits(0), 0u);
    CHECK_EQ(br.read_bits(3), 0b101u);
    CHECK_EQ(br.read_bits(5), 0b10010u);
    CHECK_EQ(br.bit_pos(), 8u);
    CHECK_EQ(br.read_bits(1), 0u);
    br.align_to_byte();
    CHECK_EQ(br.bit_pos(), 16u);
    CHECK_EQ(br.read_bits_refill(16), 0xF00Fu);
    CHECK_EQ(br.bit_pos(), 32u);
}

TEST_CASE("huffman_short_long_and_oversubscribed") {
    // Valid canonical code: sym0=1 (0), sym1=2 (10), sym2=3 (110), sym3=12 (111000000000)
    const std::array<std::uint8_t, 4> lengths = {1, 2, 3, 12};
    auto tbl_res = HuffmanTable::build(lengths);
    CHECK(tbl_res.has_value());
    const auto& tbl = *tbl_res;

    // Encode sequence: sym0(0), sym1(10), sym2(110), sym3(1110_0000_0000)
    // Bits: 0 10 110 111000000000 => 01011011 10000000 00...
    std::vector<std::uint8_t> buf(BitReader::kPadBytes + 4, 0u);
    buf[0] = 0b01011011u;
    buf[1] = 0b10000000u;
    buf[2] = 0b00000000u;

    BitReader br(buf);
    CHECK_EQ(tbl.decode(br), 0u);
    CHECK_EQ(tbl.decode(br), 1u);
    CHECK_EQ(tbl.decode(br), 2u);
    br.refill();
    CHECK_EQ(tbl.decode(br), 3u);
    CHECK_EQ(br.bit_pos(), 18u);

    // Oversubscribed tree: three symbols of length 1
    const std::array<std::uint8_t, 3> bad = {1, 1, 1};
    auto bad_res = HuffmanTable::build(bad);
    CHECK(!bad_res.has_value());
    CHECK_EQ(bad_res.error().code, ErrorCode::CorruptData);
}

TEST_CASE("sliding_window_rle_wrap_and_limits") {
    SlidingWindow win;
    // Limit enforcement
    CHECK(!win.init(1024, 512).has_value());

    // Non-power-of-two capacity (like RAR7 intermediate dict)
    CHECK(win.init(12, 1024).has_value());
    win.push_byte('A');
    win.push_byte('B');
    // Overlapping RLE copy: dist=2, len=6 -> ABABAB
    CHECK(win.copy_match(2, 6).has_value());
    // Single-byte RLE across ring wrap: dist=1, len=8 -> BBBBBBBB (total 16)
    CHECK(win.copy_match(1, 8).has_value());
    CHECK_EQ(win.total_written(), 16u);

    std::array<std::uint8_t, 12> tail{};
    CHECK(win.read_range(4, tail).has_value());
    // Written bytes [0..16): A B A B A B A B B B B B B B B B
    // Slice [4..16): A B A B B B B B B B B B
    const std::array<std::uint8_t, 12> want = {'A', 'B', 'A', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B'};
    CHECK(tail == want);

    // Reading overwritten bytes fails
    CHECK(!win.read_range(0, tail).has_value());
    // Zero distance fails
    CHECK(!win.copy_match(0, 1).has_value());
}

UNRARUN_TEST_MAIN()

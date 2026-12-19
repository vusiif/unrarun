// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "io/volume_set.hpp"

#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;

TEST_CASE("memory_stream_read_seek_tell") {
    std::vector<std::byte> data(10);
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<std::byte>(i + 1);
    }
    MemoryStream ms(std::move(data));
    CHECK_EQ(*ms.size(), 10u);
    CHECK_EQ(*ms.tell(), 0u);
    CHECK(ms.seek(4).has_value());
    std::array<std::byte, 4> buf{};
    CHECK(ms.read_exact(buf).has_value());
    CHECK_EQ(std::to_integer<int>(buf[0]), 5);
    CHECK_EQ(std::to_integer<int>(buf[3]), 8);
    CHECK_EQ(*ms.tell(), 8u);
    // Past end seek fails
    CHECK(!ms.seek(11).has_value());
}

TEST_CASE("memory_stream_copy_and_move_safety") {
    const std::vector<std::byte> expected = {
        std::byte{0x10}, std::byte{0x21}, std::byte{0x32}, std::byte{0x43}, std::byte{0x54},
    };

    // Copy construction must deep-copy owned buffer so destroying original leaves copy valid (C7)
    std::unique_ptr<MemoryStream> copy_ctor;
    {
        MemoryStream orig(expected);
        CHECK(orig.seek(1).has_value());
        copy_ctor = std::make_unique<MemoryStream>(orig);
    }
    CHECK_EQ(*copy_ctor->size(), expected.size());
    CHECK_EQ(*copy_ctor->tell(), 1u);
    std::array<std::byte, 4> buf{};
    CHECK(copy_ctor->read_exact(buf).has_value());
    for (std::size_t i = 0; i < buf.size(); ++i) {
        CHECK_EQ(std::to_integer<int>(buf[i]), std::to_integer<int>(expected[i + 1]));
    }

    // Copy assignment
    MemoryStream copy_assign(std::vector<std::byte>{std::byte{0xAA}});
    {
        MemoryStream orig(expected);
        copy_assign = orig;
    }
    CHECK_EQ(*copy_assign.size(), expected.size());
    std::vector<std::byte> read_all(expected.size());
    CHECK(copy_assign.read_exact(read_all).has_value());
    CHECK(read_all == expected);

    // Move construction and move assignment
    MemoryStream move_ctor(std::move(copy_assign));
    CHECK_EQ(*move_ctor.size(), expected.size());
    CHECK(move_ctor.seek(0).has_value());
    CHECK(move_ctor.read_exact(read_all).has_value());
    CHECK(read_all == expected);

    MemoryStream move_assign(std::vector<std::byte>{});
    move_assign = std::move(move_ctor);
    CHECK_EQ(*move_assign.size(), expected.size());
    CHECK(move_assign.seek(0).has_value());
    CHECK(move_assign.read_exact(read_all).has_value());
    CHECK(read_all == expected);

    // Borrowed-span copy shares backing view cleanly
    MemoryStream borrowed(std::span<const std::byte>(expected.data(), expected.size()));
    MemoryStream borrowed_copy(borrowed);
    CHECK_EQ(*borrowed_copy.size(), expected.size());
    CHECK(borrowed_copy.read_exact(read_all).has_value());
    CHECK(read_all == expected);
}

TEST_CASE("sfx_signature_scan_edge_bounds") {
    std::vector<std::byte> buf(64, std::byte{0x00});
    std::memcpy(buf.data() + 1, kRar5Signature.data(), kRar5Signature.size());
    MemoryStream ms(buf);

    // SIZE_MAX must not overflow scan limit calculation
    auto max_res = scan_rar_signature(ms, true, std::numeric_limits<std::size_t>::max());
    CHECK(max_res.has_value());
    CHECK_EQ(max_res->format, DetectedFormat::Rar5);
    CHECK_EQ(max_res->offset, 1u);

    // allow_sfx = true with max_scan_bytes = 0 must reject a signature at offset 1
    auto zero_res = scan_rar_signature(ms, true, 0);
    CHECK(!zero_res.has_value());
    CHECK_EQ(zero_res.error().code, ErrorCode::NotRarArchive);

    // Signature at offset 0 still matches when max_scan_bytes = 0
    std::vector<std::byte> at_zero(kRar5Signature.begin(), kRar5Signature.end());
    MemoryStream ms0(at_zero);
    auto ok0 = scan_rar_signature(ms0, true, 0);
    CHECK(ok0.has_value());
    CHECK_EQ(ok0->offset, 0u);
}

TEST_CASE("sfx_signature_scan_rar5_and_rar4") {
    // Prefixed RAR5
    std::vector<std::byte> buf(512, std::byte{0x41});
    std::memcpy(buf.data() + 273, kRar5Signature.data(), kRar5Signature.size());
    MemoryStream ms(buf);

    // Without SFX, offset 0 does not match
    auto no_sfx = scan_rar_signature(ms, false, 1024);
    CHECK(!no_sfx.has_value());
    CHECK_EQ(no_sfx.error().code, ErrorCode::NotRarArchive);

    // With SFX, finds offset 273
    auto with_sfx = scan_rar_signature(ms, true, 1024);
    CHECK(with_sfx.has_value());
    CHECK_EQ(with_sfx->format, DetectedFormat::Rar5);
    CHECK_EQ(with_sfx->offset, 273u);

    // RAR4 at offset 0
    std::vector<std::byte> rar4_buf(kRar4Signature.begin(), kRar4Signature.end());
    MemoryStream ms4(rar4_buf);
    auto m4 = scan_rar_signature(ms4, false, 1024);
    CHECK(m4.has_value());
    CHECK_EQ(m4->format, DetectedFormat::Rar4);
    CHECK_EQ(m4->offset, 0u);
}

TEST_CASE("volume_naming_new_and_old_styles") {
    {
        auto parsed = VolumeNaming::parse(std::filesystem::path("dir/archive.part02.rar"));
        CHECK(parsed.has_value());
        CHECK_EQ(parsed->second, 1u);
        CHECK_EQ(parsed->first.path_for(0).filename().string(), "archive.part01.rar");
        CHECK_EQ(parsed->first.path_for(2).filename().string(), "archive.part03.rar");
    }
    {
        auto parsed = VolumeNaming::parse(std::filesystem::path("dir/vol.rar"));
        CHECK(parsed.has_value());
        CHECK_EQ(parsed->second, 0u);
        CHECK_EQ(parsed->first.path_for(0).filename().string(), "vol.rar");
        CHECK_EQ(parsed->first.path_for(1).filename().string(), "vol.r00");
        CHECK_EQ(parsed->first.path_for(2).filename().string(), "vol.r01");
    }
    {
        auto parsed = VolumeNaming::parse(std::filesystem::path("dir/vol.r05"));
        CHECK(parsed.has_value());
        CHECK_EQ(parsed->second, 6u);
        CHECK_EQ(parsed->first.path_for(0).filename().string(), "vol.rar");
        CHECK_EQ(parsed->first.path_for(1).filename().string(), "vol.r00");
        CHECK_EQ(parsed->first.path_for(100).filename().string(), "vol.r99");
        CHECK_EQ(parsed->first.path_for(101).filename().string(), "vol.s00");
        // Out-of-range old-style index must return empty path (not invalid extension character)
        CHECK(parsed->first.path_for(1001).empty());
    }
    {
        auto parsed_s = VolumeNaming::parse(std::filesystem::path("dir/vol.s05"));
        CHECK(parsed_s.has_value());
        CHECK_EQ(parsed_s->second, 106u);
        CHECK_EQ(parsed_s->first.path_for(106).filename().string(), "vol.s05");
    }
    {
        auto parsed_z = VolumeNaming::parse(std::filesystem::path("dir/vol.Z99"));
        CHECK(parsed_z.has_value());
        CHECK_EQ(parsed_z->second, 900u);
        CHECK_EQ(parsed_z->first.path_for(900).filename().string(), "vol.Z99");
        CHECK(parsed_z->first.path_for(901).empty());
    }
}

TEST_CASE("slice_reader_concatenates_ranges") {
    std::vector<std::byte> raw(32);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<std::byte>(i);
    }
    VolumeSet vols(std::make_shared<MemoryStream>(raw));
    const std::array<DataSlice, 2> slices = {{
        DataSlice{0, 20, 5},
        DataSlice{0, 2, 4},
    }};
    SliceReader reader(vols, slices);
    CHECK_EQ(reader.total_remaining(), 9u);

    std::vector<std::byte> out;
    std::array<std::byte, 3> chunk{};
    while (true) {
        auto got = reader.read(chunk);
        CHECK(got.has_value());
        if (*got == 0) break;
        out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(*got));
    }
    CHECK_EQ(out.size(), 9u);
    const std::array<int, 9> expected = {20, 21, 22, 23, 24, 2, 3, 4, 5};
    for (std::size_t i = 0; i < 9; ++i) {
        CHECK_EQ(std::to_integer<int>(out[i]), expected[i]);
    }
}

UNRARUN_TEST_MAIN()

// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "core/safe_path.hpp"
#include "crypto/crc32.hpp"
#include "format/rar5/filters.hpp"

#include <unrarun/unrarun.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;

namespace {

void append_vint(std::vector<std::byte>& dst, std::uint64_t v) {
    do {
        auto b = static_cast<std::uint8_t>(v & 0x7Fu);
        v >>= 7u;
        if (v != 0u) {
            b |= 0x80u;
        }
        dst.push_back(static_cast<std::byte>(b));
    } while (v != 0u);
}

void append_le32(std::vector<std::byte>& dst, std::uint32_t v) {
    std::array<std::byte, 4> buf{};
    write_le32(buf.data(), v);
    dst.insert(dst.end(), buf.begin(), buf.end());
}

void append_rar5_block(std::vector<std::byte>& archive, const std::vector<std::byte>& body) {
    std::vector<std::byte> size_vint;
    append_vint(size_vint, body.size());
    std::uint32_t crc = 0;
    crc = crc32_update(crc, size_vint);
    crc = crc32_update(crc, body);
    append_le32(archive, crc);
    archive.insert(archive.end(), size_vint.begin(), size_vint.end());
    archive.insert(archive.end(), body.begin(), body.end());
}

std::vector<std::byte> make_rar5_prefix() {
    return {
        std::byte{0x52}, std::byte{0x61}, std::byte{0x72}, std::byte{0x21},
        std::byte{0x1A}, std::byte{0x07}, std::byte{0x01}, std::byte{0x00},
    };
}

} // namespace

TEST_CASE("safe_path_blocks_traversal_and_windows_hazards") {
    const std::filesystem::path root = "out_root";

    // Valid paths
    CHECK(resolve_safe_extract_path(root, "docs/readme.txt").has_value());
    CHECK(resolve_safe_extract_path(root, "a\\b\\c.bin").has_value());
    CHECK(resolve_safe_extract_path(root, "./nested/./file.txt").has_value());

    // Path traversal & absolute paths
    CHECK(!resolve_safe_extract_path(root, "").has_value());
    CHECK(!resolve_safe_extract_path(root, "../escape.txt").has_value());
    CHECK(!resolve_safe_extract_path(root, "a/../../escape.txt").has_value());
    CHECK(!resolve_safe_extract_path(root, "/etc/passwd").has_value());
    CHECK(!resolve_safe_extract_path(root, "\\Windows\\win.ini").has_value());
    CHECK(!resolve_safe_extract_path(root, "C:\\evil.exe").has_value());
    CHECK(!resolve_safe_extract_path(root, "C:evil.exe").has_value());

    // Windows reserved device names & invalid characters
    CHECK(!resolve_safe_extract_path(root, "CON").has_value());
    CHECK(!resolve_safe_extract_path(root, "sub/nul.txt").has_value());
    CHECK(!resolve_safe_extract_path(root, "COM1").has_value());
    CHECK(!resolve_safe_extract_path(root, "lpt9.log").has_value());
    CHECK(!resolve_safe_extract_path(root, "file.").has_value());
    CHECK(!resolve_safe_extract_path(root, "file ").has_value());
    CHECK(!resolve_safe_extract_path(root, "bad:name.txt").has_value());
    CHECK(!resolve_safe_extract_path(root, "bad*name.txt").has_value());
}

TEST_CASE("rar5_filters_delta_e8_e8e9_arm") {
    std::vector<std::uint8_t> scratch;

    // 1. DELTA (2 channels): original [10, 100, 12, 95, 15, 90]
    // Encoder emits channel 0 deltas: (0-10)=246, (10-12)=254, (12-15)=253
    //               channel 1 deltas: (0-100)=156, (100-95)=5, (95-90)=5
    {
        std::vector<std::uint8_t> data = {246, 254, 253, 156, 5, 5};
        Rar5Filter f{.start = 0, .length = 6, .kind = Rar5FilterKind::Delta, .channels = 2};
        apply_rar5_filter(f, data, 0, scratch);
        const std::vector<std::uint8_t> want = {10, 100, 12, 95, 15, 90};
        CHECK(data == want);
    }

    // 2. E8 & E8E9: E8 opcode at pos 0, file_pos = 100 -> offset = 101;
    // encoded addr = 0x00001000 (< 0x01000000) => decoded addr = 0x1000 - 101 = 0x0F9B
    {
        std::vector<std::uint8_t> data = {0xE8, 0x00, 0x10, 0x00, 0x00, 0xE9, 0x00, 0x20, 0x00, 0x00};
        Rar5Filter f_e8{.start = 0, .length = 10, .kind = Rar5FilterKind::E8};
        auto d1 = data;
        apply_rar5_filter(f_e8, d1, 100, scratch);
        CHECK_EQ(read_le32_u8(d1.data() + 1), 0x1000u - 101u);
        // E9 untouched in E8-only mode
        CHECK_EQ(read_le32_u8(d1.data() + 6), 0x2000u);

        Rar5Filter f_e8e9{.start = 0, .length = 10, .kind = Rar5FilterKind::E8E9};
        auto d2 = data;
        apply_rar5_filter(f_e8e9, d2, 100, scratch);
        CHECK_EQ(read_le32_u8(d2.data() + 1), 0x1000u - 101u);
        CHECK_EQ(read_le32_u8(d2.data() + 6), 0x2000u - 106u);
    }

    // 3. ARM: 0xEB at byte 3, file_pos = 16 -> word offset = 4; encoded imm24 = 0x000100 => 0x0000FC
    {
        std::vector<std::uint8_t> data = {0x00, 0x01, 0x00, 0xEB};
        Rar5Filter f_arm{.start = 0, .length = 4, .kind = Rar5FilterKind::Arm};
        apply_rar5_filter(f_arm, data, 16, scratch);
        CHECK_EQ(data[0], 0xFCu);
        CHECK_EQ(data[1], 0x00u);
        CHECK_EQ(data[2], 0x00u);
        CHECK_EQ(data[3], 0xEBu);
    }
}

TEST_CASE("rar7_v1_intermediate_dict_and_stored_file") {
    // Build a minimal valid RAR5 container with a RAR7 (algo=1) file header using an
    // intermediate non-power-of-two dictionary: base = 128 KiB << 3 = 1 MiB, inc = 8 -> 1.25 MiB (1,310,720 bytes).
    auto archive = make_rar5_prefix();

    // Main header: type=1, flags=0, archive_flags=0
    std::vector<std::byte> main_body;
    append_vint(main_body, 1);
    append_vint(main_body, 0);
    append_vint(main_body, 0);
    append_rar5_block(archive, main_body);

    const std::string payload_str = "Hello RAR7 intermediate dictionary!";
    std::vector<std::byte> payload(payload_str.size());
    std::memcpy(payload.data(), payload_str.data(), payload_str.size());
    const std::uint32_t payload_crc = crc32_bytes(payload);

    // File header: type=2, flags=0x02 (data area), data_size=payload.size()
    std::vector<std::byte> file_body;
    append_vint(file_body, 2);
    append_vint(file_body, 0x02);
    append_vint(file_body, payload.size());
    append_vint(file_body, 0x04); // file_flags: CRC32 present
    append_vint(file_body, payload.size()); // unpacked_size
    append_vint(file_body, 0); // attributes
    append_le32(file_body, payload_crc);
    // comp_info: algo=1 (bits 0..5), solid=0 (bit 6), method=0 store (bits 7..9),
    //            dict_power=3 (bits 10..14), inc=8 (bits 15..19)
    const std::uint64_t comp_info = 1u | (std::uint64_t{3} << 10u) | (std::uint64_t{8} << 15u);
    append_vint(file_body, comp_info);
    append_vint(file_body, 0); // host_os
    const std::string fname = "rar7_test.txt";
    append_vint(file_body, fname.size());
    for (char c : fname) {
        file_body.push_back(static_cast<std::byte>(c));
    }
    append_rar5_block(archive, file_body);
    archive.insert(archive.end(), payload.begin(), payload.end());

    // End header: type=5, flags=0, end_flags=0
    std::vector<std::byte> end_body;
    append_vint(end_body, 5);
    append_vint(end_body, 0);
    append_vint(end_body, 0);
    append_rar5_block(archive, end_body);

    auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(archive)));
    CHECK(arch.has_value());
    CHECK_EQ(arch->entries().size(), 1u);
    CHECK_EQ(arch->entries()[0].algorithm_version, 1u);
    CHECK_EQ(arch->entries()[0].dictionary_size, std::uint64_t{1310720});
    auto out = arch->read_entry(0);
    CHECK(out.has_value());
    CHECK(*out == payload);
}

TEST_CASE("hostile_headers_and_limits_rejected_cleanly") {
    // 1. Corrupt header CRC32
    {
        auto buf = make_rar5_prefix();
        std::vector<std::byte> main_body;
        append_vint(main_body, 1);
        append_vint(main_body, 0);
        append_vint(main_body, 0);
        append_rar5_block(buf, main_body);
        buf[8] ^= std::byte{0xFF}; // flip CRC byte
        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::ChecksumMismatch);
    }

    // 2. Excessive KDF log (> max_kdf_log)
    {
        auto buf = make_rar5_prefix();
        std::vector<std::byte> enc_body;
        append_vint(enc_body, 4); // archive encryption header
        append_vint(enc_body, 0);
        append_vint(enc_body, 0); // version 0
        append_vint(enc_body, 0); // eflags 0
        enc_body.push_back(std::byte{28}); // kdf_log = 28 (hostile DoS)
        for (int i = 0; i < 16; ++i) enc_body.push_back(std::byte{0x11});
        append_rar5_block(buf, enc_body);

        OpenOptions opts;
        opts.password = "pw";
        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)), opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
    }

    // 3. Dictionary limit exceeded & cancellation on real fixture
    const auto real_path = unrarun::test::rarchive_data_dir() / "generated" / "many-blocks.rar";
    if (std::filesystem::exists(real_path)) {
        OpenOptions tiny_dict;
        tiny_dict.limits.max_dictionary_bytes = 64 * 1024; // 64 KiB < 128 KiB minimum RAR5 dict
        auto arch = Archive::open(real_path, tiny_dict);
        CHECK(arch.has_value());
        auto t = arch->test_all();
        CHECK(!t.has_value());
        CHECK_EQ(t.error().code, ErrorCode::LimitExceeded);

        // Pre-triggered cancellation flag
        auto arch2 = Archive::open(real_path);
        CHECK(arch2.has_value());
        std::atomic<bool> cancel{true};
        ExtractOptions ex_opts;
        ex_opts.cancel_flag = &cancel;
        auto cr = arch2->test_all(ex_opts);
        CHECK(!cr.has_value());
        CHECK_EQ(cr.error().code, ErrorCode::Cancelled);

        // Corrupted payload byte detected
        auto raw = unrarun::test::read_file_bytes(real_path);
        raw[raw.size() / 2] ^= std::byte{0x55};
        auto corrupted = Archive::open(std::make_shared<MemoryStream>(std::move(raw)));
        if (corrupted.has_value()) {
            auto r = corrupted->test_all();
            CHECK(!r.has_value());
            CHECK(r.error().code == ErrorCode::CorruptData ||
                  r.error().code == ErrorCode::ChecksumMismatch ||
                  r.error().code == ErrorCode::UnexpectedEof);
        }
    }
}

UNRARUN_TEST_MAIN()

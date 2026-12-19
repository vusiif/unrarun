// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "core/safe_path.hpp"
#include "crypto/crc32.hpp"

#include <unrarun/unrarun.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <vector>

using namespace unrarun;
using namespace unrarun::detail;

namespace {

void append_vint(std::vector<std::byte>& dst, std::uint64_t v) {
    do {
        auto b = static_cast<std::uint8_t>(v & 0x7Fu);
        v >>= 7u;
        if (v != 0u) b |= 0x80u;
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

void append_main_header(std::vector<std::byte>& archive, std::uint64_t aflags = 0) {
    std::vector<std::byte> body;
    append_vint(body, 1);
    append_vint(body, 0);
    append_vint(body, aflags);
    append_rar5_block(archive, body);
}

void append_end_header(std::vector<std::byte>& archive) {
    std::vector<std::byte> body;
    append_vint(body, 5);
    append_vint(body, 0);
    append_vint(body, 0);
    append_rar5_block(archive, body);
}

void append_stored_file(
    std::vector<std::byte>& archive,
    std::string_view name,
    std::span<const std::byte> payload,
    std::uint64_t override_unpacked = UINT64_MAX,
    std::uint64_t comp_info = 0) {
    const std::uint64_t unp = (override_unpacked == UINT64_MAX) ? payload.size() : override_unpacked;
    const std::uint32_t crc = crc32_bytes(payload);

    std::vector<std::byte> body;
    append_vint(body, 2);
    append_vint(body, 0x02); // data area
    append_vint(body, payload.size());
    append_vint(body, 0x04); // CRC32 present
    append_vint(body, unp);
    append_vint(body, 0); // attributes
    append_le32(body, crc);
    append_vint(body, comp_info);
    append_vint(body, 0); // host_os
    append_vint(body, name.size());
    for (char c : name) body.push_back(static_cast<std::byte>(c));

    append_rar5_block(archive, body);
    archive.insert(archive.end(), payload.begin(), payload.end());
}

void append_file_copy(
    std::vector<std::byte>& archive,
    std::string_view name,
    std::string_view target,
    std::uint64_t unpacked_size) {
    std::vector<std::byte> extra_rec;
    append_vint(extra_rec, 5); // EXTRA_FILE_REDIRECT
    append_vint(extra_rec, 5); // redir_type = 5 (File Copy)
    append_vint(extra_rec, 0); // flags
    append_vint(extra_rec, target.size());
    for (char c : target) extra_rec.push_back(static_cast<std::byte>(c));

    std::vector<std::byte> extra_area;
    append_vint(extra_area, extra_rec.size());
    extra_area.insert(extra_area.end(), extra_rec.begin(), extra_rec.end());

    std::vector<std::byte> body;
    append_vint(body, 2);
    append_vint(body, 0x01); // extra area, no data area
    append_vint(body, extra_area.size());
    append_vint(body, 0x00); // file flags
    append_vint(body, unpacked_size);
    append_vint(body, 0); // attributes
    append_vint(body, 0); // comp_info (store)
    append_vint(body, 0); // host_os
    append_vint(body, name.size());
    for (char c : name) body.push_back(static_cast<std::byte>(c));
    body.insert(body.end(), extra_area.begin(), extra_area.end());

    append_rar5_block(archive, body);
}

} // namespace

TEST_CASE("utf8_and_path_depth_length_security") {
    const std::filesystem::path root = "safe_root";

    // Strict UTF-8 checks
    CHECK(is_valid_utf8("normal/中文/日本語/ş.txt"));
    CHECK(!is_valid_utf8(std::string_view("\xC0\xAF", 2)));          // overlong '/'
    CHECK(!is_valid_utf8(std::string_view("\xED\xA0\x80", 3)));      // UTF-16 high surrogate
    CHECK(!is_valid_utf8(std::string_view("\xF4\x90\x80\x80", 4)));  // > U+10FFFF
    CHECK(!is_valid_utf8(std::string_view("\xE2\x82", 2)));          // truncated 3-byte
    CHECK(!is_valid_utf8(std::string_view("\xFF", 1)));              // invalid lead byte

    // Rejected by safe_path
    CHECK(!resolve_safe_extract_path(root, std::string_view("a/\xC0\xAF/b", 6)).has_value());
    CHECK(!resolve_safe_extract_path(root, std::string_view("bad\x7F.txt", 8)).has_value());
    CHECK(!resolve_safe_extract_path(root, "safe.txt:ads_stream").has_value());

    // Excessive nesting depth
    std::string deep;
    for (int i = 0; i < 150; ++i) deep += "d/";
    deep += "leaf.txt";
    auto r_depth = resolve_safe_extract_path(root, deep, 4096, 128);
    CHECK(!r_depth.has_value());
    CHECK_EQ(r_depth.error().code, ErrorCode::LimitExceeded);

    // Excessive byte length
    std::string long_name(5000, 'a');
    auto r_len = resolve_safe_extract_path(root, long_name, 4096, 128);
    CHECK(!r_len.has_value());
    CHECK_EQ(r_len.error().code, ErrorCode::LimitExceeded);
}

TEST_CASE("entry_count_and_total_output_copy_bomb_limits") {
    // 1. max_entries cap
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        const std::array<std::byte, 4> payload = {std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        for (int i = 0; i < 10; ++i) {
            append_stored_file(buf, "f" + std::to_string(i) + ".bin", payload);
        }
        append_end_header(buf);

        OpenOptions opts;
        opts.limits.max_entries = 5;
        auto res = Archive::open(std::make_shared<MemoryStream>(std::move(buf)), opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, ErrorCode::LimitExceeded);
    }

    // 2. -oi file-copy fan-out bomb capped by max_total_unpacked_bytes
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        std::vector<std::byte> one_kb(1024, std::byte{0x42});
        append_stored_file(buf, "base.bin", one_kb);
        for (int i = 0; i < 20; ++i) {
            append_file_copy(buf, "copy_" + std::to_string(i) + ".bin", "base.bin", one_kb.size());
        }
        append_end_header(buf);

        // Under generous limit: all 21 entries (21 KiB) succeed
        {
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf));
            CHECK(arch.has_value());
            CHECK_EQ(arch->entries().size(), 21u);
            CHECK(arch->test_all().has_value());
        }

        // Under 10 KiB total limit: stopped cleanly with LimitExceeded
        {
            OpenOptions opts;
            opts.limits.max_total_unpacked_bytes = 10 * 1024;
            auto arch = Archive::open(std::make_shared<MemoryStream>(buf), opts);
            CHECK(arch.has_value());
            auto t = arch->test_all();
            CHECK(!t.has_value());
            CHECK_EQ(t.error().code, ErrorCode::LimitExceeded);
        }
    }
}

TEST_CASE("truncated_16mib_block_claim_and_uint64_unpacked_overflow") {
    // 1. Crafted compressed block claiming 0xFFFFFF (~16 MiB) payload in a 20-byte data area
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf);
        // flags = 0x80 (tables) | 0x40 (last) | (2 << 3) (3 size bytes) = 0xD0
        // size = 0xFF, 0xFF, 0xFF; check = 0x5A ^ flags ^ 0xFF ^ 0xFF ^ 0xFF
        const std::uint8_t flags = 0xD0u;
        const std::uint8_t check = static_cast<std::uint8_t>(0x5Au ^ flags ^ 0xFFu ^ 0xFFu ^ 0xFFu);
        std::vector<std::byte> fake_block = {
            std::byte{flags}, std::byte{check}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
            std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
        };
        // method=1 (bits 7..9 = 1 << 7 = 0x80), dict=128KiB (0)
        append_stored_file(buf, "trunc_block.bin", fake_block, 1024, 0x80);
        append_end_header(buf);

        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(arch.has_value());
        auto t = arch->test_all();
        CHECK(!t.has_value());
        CHECK_EQ(t.error().code, ErrorCode::CorruptData);
    }

    // 2. Solid stream unpacked_size near UINT64_MAX must fail cleanly without overflow
    {
        auto buf = make_rar5_prefix();
        append_main_header(buf, 0x04); // solid
        std::vector<std::byte> small(16, std::byte{0x55});
        append_stored_file(buf, "first.bin", small);
        // Second entry claims unpacked_size = UINT64_MAX - 2, compressed method 1, solid bit 0x40
        append_stored_file(buf, "overflow.bin", small, UINT64_MAX - 2, 0x80 | 0x40);
        append_end_header(buf);

        auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(buf)));
        CHECK(arch.has_value());
        auto t = arch->test_all();
        CHECK(!t.has_value());
        CHECK(t.error().code == ErrorCode::CorruptHeader || t.error().code == ErrorCode::CorruptData);
    }
}

TEST_CASE("mutation_fuzzer_truncations_and_bitflips_under_ubsan") {
    const auto data_dir = unrarun::test::rarchive_data_dir() / "generated";
    const std::array<std::pair<std::filesystem::path, std::optional<std::string>>, 2> seeds = {{
        {data_dir / "many-blocks.rar", std::nullopt},
        {data_dir / "enc-solid-headers.rar", std::string("şifre 123")},
    }};

    std::mt19937 rng(0xC0FFEE23u);

    for (const auto& [seed_path, pw] : seeds) {
        if (!std::filesystem::exists(seed_path)) continue;
        const auto orig = unrarun::test::read_file_bytes(seed_path);

        OpenOptions opts;
        opts.password = pw;
        opts.limits.max_dictionary_bytes = std::uint64_t{16} << 20;
        opts.limits.max_entry_unpacked_bytes = std::uint64_t{8} << 20;
        opts.limits.max_total_unpacked_bytes = std::uint64_t{16} << 20;

        // 1. Truncate at 100 boundary offsets (first 64 bytes + evenly spaced across archive)
        for (std::size_t cut = 0; cut < 64 && cut < orig.size(); ++cut) {
            std::vector<std::byte> slice(orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(cut));
            auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(slice)), opts);
            if (arch) {
                (void)arch->test_all();
            }
        }
        const std::size_t step = std::max<std::size_t>(1, orig.size() / 40);
        for (std::size_t cut = 64; cut < orig.size(); cut += step) {
            std::vector<std::byte> slice(orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(cut));
            auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(slice)), opts);
            if (arch) {
                (void)arch->test_all();
            }
        }

        // 2. 150 deterministic random bit-flips (for encrypted seed, keep count smaller to stay fast)
        const int flip_runs = pw.has_value() ? 30 : 150;
        for (int run = 0; run < flip_runs; ++run) {
            auto mutated = orig;
            const int num_flips = 1 + static_cast<int>(rng() % 4u);
            for (int f = 0; f < num_flips; ++f) {
                const std::size_t pos = rng() % mutated.size();
                const auto mask = static_cast<std::byte>(1u << (rng() % 8u));
                mutated[pos] ^= mask;
            }
            auto arch = Archive::open(std::make_shared<MemoryStream>(std::move(mutated)), opts);
            if (arch) {
                (void)arch->test_all();
            }
        }
    }
}

UNRARUN_TEST_MAIN()

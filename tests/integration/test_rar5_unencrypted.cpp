// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <map>
#include <string>

using namespace unrarun;

namespace {

std::filesystem::path u8_path(std::string_view utf8) {
    const std::u8string s(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size());
    return std::filesystem::path(s);
}

void verify_archive_matches_dir(
    const std::filesystem::path& archive_path,
    const std::filesystem::path& expected_dir,
    const OpenOptions& opts = {}) {
    auto arch_res = Archive::open(archive_path, opts);
    if (!arch_res) {
        unrarun::test::fail("Archive::open failed", __FILE__, __LINE__, arch_res.error().message);
    }
    auto& arch = *arch_res;

    CHECK(arch.test_all().has_value());

    std::map<std::string, std::vector<std::byte>> extracted;
    VectorSink sink;
    std::string current_name;
    auto stream_res = arch.extract_stream(
        [&](std::size_t, const EntryInfo& e) -> Result<Sink*> {
            if (e.is_directory || e.is_link) {
                return nullptr;
            }
            current_name = e.name;
            sink = VectorSink(static_cast<std::size_t>(e.unpacked_size));
            return static_cast<Sink*>(&sink);
        },
        [&](std::size_t, const EntryInfo& e) -> VoidResult {
            if (!e.is_directory && !e.is_link) {
                extracted[current_name] = sink.take();
            }
            return {};
        });
    if (!stream_res) {
        unrarun::test::fail("extract_stream failed", __FILE__, __LINE__, stream_res.error().message);
    }

    std::size_t checked_files = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(expected_dir)) {
        if (!entry.is_regular_file()) continue;
        const auto rel = std::filesystem::relative(entry.path(), expected_dir).generic_u8string();
        const std::string key(reinterpret_cast<const char*>(rel.data()), rel.size());
        auto it = extracted.find(key);
        if (it == extracted.end()) {
            unrarun::test::fail("missing expected entry", __FILE__, __LINE__, key);
        }
        const auto expected_bytes = unrarun::test::read_file_bytes(entry.path());
        CHECK_EQ(it->second.size(), expected_bytes.size());
        CHECK(it->second == expected_bytes);
        ++checked_files;
    }
    CHECK(checked_files > 0);
    CHECK_EQ(extracted.size(), checked_files);
}

} // namespace

TEST_CASE("rar5_many_blocks_solid_winrar712") {
    const auto path = unrarun::test::rarchive_data_dir() / "generated" / "many-blocks.rar";
    if (!std::filesystem::exists(path)) SKIP("missing fixture: generated/many-blocks.rar");

    auto arch_res = Archive::open(path);
    CHECK(arch_res.has_value());
    auto& arch = *arch_res;
    CHECK(arch.is_solid());
    CHECK_EQ(arch.entries().size(), 2u);
    CHECK(arch.test_all().has_value());

    // Verify random access of second entry in solid chain (4,000,000 bytes 16-bit stereo ramp).
    auto data_res = arch.read_entry(1);
    CHECK(data_res.has_value());
    CHECK_EQ(data_res->size(), 4000000u);
}

TEST_CASE("rar5_multivolume_new_style_and_middle_volume_open") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol.part1.rar")) SKIP("missing fixture: volumes/vol.part1.rar");

    verify_archive_matches_dir(dir / "vol.part1.rar", dir / "src");

    // Opening part2 directly should automatically rewind to part1 and extract all volumes.
    auto mid_res = Archive::open(dir / "vol.part2.rar");
    CHECK(mid_res.has_value());
    CHECK(mid_res->is_multi_volume());
    CHECK_EQ(mid_res->volume_count(), 3u);
    CHECK(mid_res->test_all().has_value());
}

TEST_CASE("rar5_multivolume_old_style_solid") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-solid.rar")) SKIP("missing fixture: volumes/vol-solid.rar");

    verify_archive_matches_dir(dir / "vol-solid.rar", dir / "src");
}

TEST_CASE("rar5_sfx_prefix_in_memory_stream") {
    const auto path = unrarun::test::rarchive_data_dir() / "generated" / "many-blocks.rar";
    if (!std::filesystem::exists(path)) SKIP("missing fixture: generated/many-blocks.rar");

    auto raw = unrarun::test::read_file_bytes(path);
    std::vector<std::byte> sfx(4096, std::byte{0x90});
    sfx.insert(sfx.end(), raw.begin(), raw.end());

    auto stream = std::make_shared<MemoryStream>(std::move(sfx));
    OpenOptions opts;
    opts.allow_sfx = true;
    auto arch_res = Archive::open(stream, opts);
    CHECK(arch_res.has_value());
    CHECK(arch_res->test_all().has_value());
}

TEST_CASE("rar4_archive_opens_with_rar4_format") {
    const auto rar4_path = unrarun::test::rarchive_data_dir() / "rar4" / "lz.rar";
    if (!std::filesystem::exists(rar4_path)) SKIP("missing fixture: rar4/lz.rar");

    auto res = Archive::open(rar4_path);
    CHECK(res.has_value());
    CHECK_EQ(res->format(), ArchiveFormat::Rar4);
    CHECK(res->test_all().has_value());
}

TEST_CASE("rar5_extract_all_with_unicode_filenames") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-solid.rar")) SKIP("missing fixture: volumes/vol-solid.rar");

    unrarun::test::ScopedTempDir tmp_out("unrarun_test_extract_unicode");

    auto arch = Archive::open(dir / "vol-solid.rar");
    CHECK(arch.has_value());
    ExtractOptions ex_opts;
    ex_opts.overwrite_existing = true;
    auto ex = arch->extract_all(tmp_out.path(), ex_opts);
    if (!ex) {
        unrarun::test::fail("extract_all failed", __FILE__, __LINE__, ex.error().message);
    }

    // Verify every regular file extracted to disk matches ground truth byte-for-byte.
    std::size_t verified = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir / "src")) {
        if (!entry.is_regular_file()) continue;
        const auto rel = std::filesystem::relative(entry.path(), dir / "src");
        const auto extracted_file = tmp_out.path() / rel;
        CHECK(std::filesystem::exists(extracted_file));
        CHECK(unrarun::test::read_file_bytes(extracted_file) == unrarun::test::read_file_bytes(entry.path()));
        ++verified;
    }
    std::size_t actual_files = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(tmp_out.path())) {
        if (entry.is_regular_file()) ++actual_files;
    }
    CHECK_EQ(verified, 3u);
    CHECK_EQ(actual_files, verified);

    // Explicit Unicode filename check.
    const auto unicode_file = tmp_out.path() / u8_path("gürültü.bin");
    const auto expected_file = dir / "src" / u8_path("gürültü.bin");
    CHECK(std::filesystem::exists(unicode_file));
    CHECK(unrarun::test::read_file_bytes(unicode_file) == unrarun::test::read_file_bytes(expected_file));
}

UNRARUN_TEST_MAIN()

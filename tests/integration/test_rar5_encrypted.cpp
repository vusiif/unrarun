// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include <unrarun/unrarun.hpp>

#include <filesystem>
#include <map>
#include <string>

using namespace unrarun;

namespace {

void verify_encrypted_archive_matches_dir(
    const std::filesystem::path& archive_path,
    const std::filesystem::path& expected_dir,
    std::string password,
    bool expect_encrypted_headers) {
    // 1. Missing password behavior
    {
        auto no_pw = Archive::open(archive_path);
        if (expect_encrypted_headers) {
            CHECK(!no_pw.has_value());
            CHECK_EQ(no_pw.error().code, ErrorCode::PasswordRequired);
        } else {
            CHECK(no_pw.has_value());
            CHECK(no_pw->needs_password());
            auto v = no_pw->verify_password();
            CHECK(!v.has_value());
            CHECK_EQ(v.error().code, ErrorCode::PasswordRequired);
        }
    }

    // 2. Wrong password behavior
    {
        OpenOptions wrong_opts;
        wrong_opts.password = "definitely-wrong-password";
        auto bad = Archive::open(archive_path, wrong_opts);
        if (expect_encrypted_headers) {
            CHECK(!bad.has_value());
            CHECK_EQ(bad.error().code, ErrorCode::WrongPassword);
        } else {
            CHECK(bad.has_value());
            auto v = bad->verify_password();
            CHECK(!v.has_value());
            CHECK_EQ(v.error().code, ErrorCode::WrongPassword);
            auto t = bad->test_all();
            CHECK(!t.has_value());
            CHECK_EQ(t.error().code, ErrorCode::WrongPassword);
        }
    }

    // 3. Correct password: open, verify_password, test_all, and byte-for-byte comparison
    OpenOptions ok_opts;
    ok_opts.password = std::move(password);
    auto arch_res = Archive::open(archive_path, ok_opts);
    if (!arch_res) {
        unrarun::test::fail("Archive::open with password failed", __FILE__, __LINE__, arch_res.error().message);
    }
    auto& arch = *arch_res;
    CHECK_EQ(arch.has_encrypted_headers(), expect_encrypted_headers);
    CHECK(arch.needs_password());
    CHECK(arch.verify_password().has_value());

    auto t = arch.test_all();
    if (!t) {
        unrarun::test::fail("test_all failed", __FILE__, __LINE__, t.error().message);
    }

    std::map<std::string, std::vector<std::byte>> extracted;
    VectorSink sink;
    std::string current_name;
    auto sr = arch.extract_stream(
        [&](std::size_t, const EntryInfo& e) -> Result<Sink*> {
            if (e.is_directory || e.is_link) return nullptr;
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
    if (!sr) {
        unrarun::test::fail("extract_stream failed", __FILE__, __LINE__, sr.error().message);
    }

    std::size_t checked = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(expected_dir)) {
        if (!entry.is_regular_file()) continue;
        const auto rel = std::filesystem::relative(entry.path(), expected_dir).generic_u8string();
        const std::string key(reinterpret_cast<const char*>(rel.data()), rel.size());
        auto it = extracted.find(key);
        if (it == extracted.end()) {
            unrarun::test::fail("missing expected file", __FILE__, __LINE__, key);
        }
        const auto expected_bytes = unrarun::test::read_file_bytes(entry.path());
        CHECK_EQ(it->second.size(), expected_bytes.size());
        CHECK(it->second == expected_bytes);
        ++checked;
    }
    CHECK(checked > 0);
}

} // namespace

TEST_CASE("rar5_encrypted_files_per_entry") {
    const auto dir = unrarun::test::rarchive_data_dir() / "generated";
    if (!std::filesystem::exists(dir / "enc-files.rar")) return;

    verify_encrypted_archive_matches_dir(dir / "enc-files.rar", dir / "src", "şifre 123", false);
}

TEST_CASE("rar5_encrypted_solid_with_encrypted_headers") {
    const auto dir = unrarun::test::rarchive_data_dir() / "generated";
    if (!std::filesystem::exists(dir / "enc-solid-headers.rar")) return;

    verify_encrypted_archive_matches_dir(dir / "enc-solid-headers.rar", dir / "src", "şifre 123", true);
}

TEST_CASE("rar5_multivolume_solid_encrypted_headers") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-enc.part1.rar")) return;

    verify_encrypted_archive_matches_dir(dir / "vol-enc.part1.rar", dir / "src", "parça şifresi", true);

    // Middle volume open with encrypted headers must rewind to part1 and succeed.
    OpenOptions opts;
    opts.password = "parça şifresi";
    auto mid = Archive::open(dir / "vol-enc.part2.rar", opts);
    CHECK(mid.has_value());
    CHECK_EQ(mid->volume_count(), 3u);
    CHECK(mid->test_all().has_value());
}

TEST_CASE("rar5_multivolume_winrar712_tweaked_crc32") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-pw.part1.rar")) return;

    verify_encrypted_archive_matches_dir(dir / "vol-pw.part1.rar", dir / "src", "parça şifresi", false);
}

TEST_CASE("rar5_multivolume_winrar712_solid_tweaked_blake2sp") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-pw-b2.part1.rar")) return;

    verify_encrypted_archive_matches_dir(dir / "vol-pw-b2.part1.rar", dir / "src", "parça şifresi", false);
}

UNRARUN_TEST_MAIN()

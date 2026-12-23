// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "crypto/crc32.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using namespace unrarun;

namespace {

// UTF-8 passwords and filenames matching third_party/rarchive/tests/rar4.rs.
inline constexpr std::string_view kPwMain = "parola \xE2\x9C\x93 123";
inline constexpr std::string_view kPwMainBad1 = "parola \xE2\x9C\x93 124";
inline constexpr std::string_view kPwMainBad2 = "Parola \xE2\x9C\x93 123";
inline constexpr std::string_view kPwWrong = "yanl\xC4\xB1\xC5\x9F";
inline constexpr std::string_view kPwLong =
    "bu parola yirmi sekiz karakterden uzundur ve 64 bayt\xC4\xB1 a\xC5\x9F" "ar";
inline constexpr std::string_view kPwHeaders = "ba\xC5\x9Fl\xC4\xB1k \xC5\x9Fifresi";
inline constexpr std::string_view kPwHeadersBad = "ba\xC5\x9Fl\xC4\xB1k \xC5\x9Fifresi!";
inline constexpr std::string_view kPwVolume = "par\xC3\xA7" "a \xC5\x9Fifresi";
inline constexpr std::string_view kNameKayit = "kay\xC4\xB1t.bin";
inline constexpr std::string_view kNameKlasor = "klas\xC3\xB6r";
inline constexpr std::string_view kNameBuyuk = "b\xC3\xBCy\xC3\xBCk.bin";

std::filesystem::path rar4_data_dir() {
    return unrarun::test::rarchive_data_dir() / "rar4";
}

bool ensure_rar4_fixtures() {
    return std::filesystem::exists(rar4_data_dir() / "lz.rar");
}

std::filesystem::path u8_path(std::string_view utf8) {
    const std::u8string s(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size());
    return std::filesystem::path(s);
}

std::vector<std::byte> read_source(std::string_view name) {
    return unrarun::test::read_file_bytes(rar4_data_dir() / "src" / u8_path(name));
}

OpenOptions make_opts(std::optional<std::string_view> pw) {
    OpenOptions opts;
    if (pw.has_value()) {
        opts.password = std::string(*pw);
    }
    return opts;
}

void check_archive(
    std::string_view filename,
    std::optional<std::string_view> pw,
    std::size_t expected_files) {
    const auto path = rar4_data_dir() / u8_path(filename);
    auto arch_res = Archive::open(path, make_opts(pw));
    if (!arch_res) {
        unrarun::test::fail(std::string("Archive::open failed: ") + std::string(filename),
                            __FILE__, __LINE__, arch_res.error().message);
    }
    auto& arch = *arch_res;
    CHECK_EQ(arch.format(), ArchiveFormat::Rar4);

    auto test_res = arch.test_all();
    if (!test_res) {
        unrarun::test::fail(std::string("test_all failed: ") + std::string(filename),
                            __FILE__, __LINE__, test_res.error().message);
    }

    std::vector<std::pair<std::string, std::vector<std::byte>>> extracted;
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
                extracted.emplace_back(current_name, sink.take());
            }
            return {};
        });
    if (!stream_res) {
        unrarun::test::fail(std::string("extract_stream failed: ") + std::string(filename),
                            __FILE__, __LINE__, stream_res.error().message);
    }

    CHECK_EQ(extracted.size(), expected_files);
    for (const auto& [name, data] : extracted) {
        const auto expected = read_source(name);
        CHECK_EQ(data.size(), expected.size());
        CHECK(data == expected);
        const std::uint32_t got_crc = unrarun::detail::crc32_bytes(data);
        const std::uint32_t exp_crc = unrarun::detail::crc32_bytes(expected);
        CHECK_EQ(got_crc, exp_crc);
    }
}

void check_read_entry_matches_source(
    std::string_view filename,
    std::size_t index,
    std::string_view expected_source_name) {
    const auto path = rar4_data_dir() / u8_path(filename);
    auto arch_res = Archive::open(path);
    if (!arch_res) {
        unrarun::test::fail(std::string("Archive::open failed: ") + std::string(filename),
                            __FILE__, __LINE__, arch_res.error().message);
    }
    auto data_res = arch_res->read_entry(index);
    if (!data_res) {
        unrarun::test::fail(std::string("read_entry failed: ") + std::string(filename),
                            __FILE__, __LINE__, data_res.error().message);
    }
    const auto expected = read_source(expected_source_name);
    CHECK_EQ(data_res->size(), expected.size());
    CHECK(*data_res == expected);
}

std::vector<std::byte> generate_ppmd_lcg(std::uint32_t order, std::uint32_t mb, std::uint32_t symbols, std::size_t n) {
    std::uint32_t x = order * 7u + mb;
    std::vector<std::byte> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        x = x * 1664525u + 1013904223u;
        out[i] = static_cast<std::byte>((x >> 16u) % symbols);
    }
    return out;
}

} // namespace

TEST_CASE("rar4_lz_members") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    check_archive("lz.rar", std::nullopt, 4u);
    check_archive("lz-solid.rar", std::nullopt, 4u);
    check_archive("rar40.rar", std::nullopt, 3u);
}

TEST_CASE("rar4_ppmd_members") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    check_archive("ppmd.rar", std::nullopt, 2u);
    check_archive("ppmd-solid.rar", std::nullopt, 3u);
    check_archive("ppmd-binary.rar", std::nullopt, 2u);
}

TEST_CASE("rar4_ppmd_overflow_glue_and_restart") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    struct Spec {
        const char* filename;
        std::uint32_t order;
        std::uint32_t mb;
        std::uint32_t symbols;
        std::size_t count;
    };
    const std::array<Spec, 3> specs = {{
        {"ppmd-o8-1mb-s64.rar", 8u, 1u, 64u, 120000u},
        {"ppmd-o16-1mb-s16.rar", 16u, 1u, 16u, 150000u},
        {"ppmd-o64-2mb-s8.rar", 64u, 2u, 8u, 100000u},
    }};
    for (const auto& s : specs) {
        const auto want = generate_ppmd_lcg(s.order, s.mb, s.symbols, s.count);
        auto arch_res = Archive::open(rar4_data_dir() / s.filename);
        if (!arch_res) {
            unrarun::test::fail(std::string("Archive::open failed: ") + s.filename,
                                __FILE__, __LINE__, arch_res.error().message);
        }
        CHECK_EQ(arch_res->format(), ArchiveFormat::Rar4);
        CHECK_EQ(arch_res->entries().size(), 1u);
        auto got_res = arch_res->read_entry(0);
        if (!got_res) {
            unrarun::test::fail(std::string("read_entry failed: ") + s.filename,
                                __FILE__, __LINE__, got_res.error().message);
        }
        CHECK_EQ(got_res->size(), want.size());
        CHECK(*got_res == want);
    }
}

TEST_CASE("rar4_standard_vm_filters") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    check_archive("filters.rar", std::nullopt, 5u);
    check_archive("filters-solid.rar", std::nullopt, 5u);
    check_archive("flt-e8.rar", std::nullopt, 1u);
    check_archive("flt-e8e9.rar", std::nullopt, 1u);
    check_archive("flt-itanium.rar", std::nullopt, 1u);
    check_archive("flt-rgb.rar", std::nullopt, 2u);
    check_archive("flt-rgb2.rar", std::nullopt, 1u);
    check_archive("flt-audio.rar", std::nullopt, 1u);
    check_archive("flt-audio4.rar", std::nullopt, 1u);
    check_archive("flt-delta.rar", std::nullopt, 1u);
    check_archive("flt-solid-e8.rar", std::nullopt, 3u);
}

TEST_CASE("rar4_legacy_v15_and_v20") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    check_archive("v20.rar", std::nullopt, 4u);
    check_archive("v20-solid.rar", std::nullopt, 4u);
    check_archive("v15.rar", std::nullopt, 4u);
    check_archive("v15-solid.rar", std::nullopt, 3u);
}

TEST_CASE("rar4_entry_metadata_and_solid_flags") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    {
        auto arch = Archive::open(rar4_data_dir() / "lz.rar");
        CHECK(arch.has_value());
        CHECK_EQ(arch->format(), ArchiveFormat::Rar4);
        CHECK(!arch->is_solid());
        CHECK(!arch->is_multi_volume());
        CHECK(!arch->needs_password());

        const auto entries = arch->entries();
        auto file_it = std::find_if(entries.begin(), entries.end(),
                                    [](const EntryInfo& e) { return e.name == kNameKayit; });
        CHECK(file_it != entries.end());
        CHECK(!file_it->is_directory);
        CHECK(!file_it->is_encrypted);
        CHECK(!file_it->is_link);
        CHECK_EQ(file_it->unpacked_size, static_cast<std::uint64_t>(read_source(kNameKayit).size()));
        CHECK(file_it->packed_size < file_it->unpacked_size);
        CHECK_EQ(file_it->algorithm_version, 29u);
        CHECK(file_it->crc32.has_value());
        CHECK(file_it->dos_time.has_value());
        CHECK_EQ(*file_it->dos_time, 1700000000u);

        auto dir_it = std::find_if(entries.begin(), entries.end(),
                                   [](const EntryInfo& e) { return e.name == kNameKlasor; });
        CHECK(dir_it != entries.end());
        CHECK(dir_it->is_directory);
    }

    {
        auto solid = Archive::open(rar4_data_dir() / "lz-solid.rar");
        CHECK(solid.has_value());
        CHECK(solid->is_solid());
        CHECK(solid->entries().size() >= 3u);
        CHECK(!solid->entries()[0].is_solid);
        CHECK(solid->entries()[1].is_solid);
        CHECK(solid->entries()[2].is_solid);
    }

    {
        auto v20 = Archive::open(rar4_data_dir() / "v20.rar");
        CHECK(v20.has_value());
        CHECK(v20->entries().size() >= 2u);
        CHECK_EQ(v20->entries()[1].algorithm_version, 20u);

        auto v15 = Archive::open(rar4_data_dir() / "v15.rar");
        CHECK(v15.has_value());
        CHECK(v15->entries().size() >= 2u);
        CHECK_EQ(v15->entries()[1].algorithm_version, 15u);
    }
}

TEST_CASE("rar4_encrypted_members_long_password_and_verify") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    check_archive("enc.rar", kPwMain, 3u);
    check_archive("enc-ppmd-solid.rar", kPwMain, 2u);
    check_archive("enc-long.rar", kPwLong, 2u);

    // Missing password
    {
        auto arch = Archive::open(rar4_data_dir() / "enc.rar");
        CHECK(arch.has_value());
        CHECK(arch->needs_password());
        const auto v = arch->verify_password();
        CHECK(!v.has_value());
        CHECK_EQ(v.error().code, ErrorCode::PasswordRequired);
        const auto t = arch->test_all();
        CHECK(!t.has_value());
        CHECK_EQ(t.error().code, ErrorCode::PasswordRequired);
    }

    // Wrong passwords on AES-128-CBC LZ archive. Without `-hp`, random decrypted bytes can
    // form a valid 129-256 MiB PPMd header (e.g. "wrong!" on enc.rar), which intentionally
    // preserves ErrorCode::LimitExceeded under the default 128 MiB PPMd cap (REQ-6).
    for (const std::string_view bad_pw : {kPwMainBad1, kPwMainBad2, std::string_view("x"), std::string_view("wrong!")}) {
        auto arch = Archive::open(rar4_data_dir() / "enc.rar", make_opts(bad_pw));
        CHECK(arch.has_value());
        const auto v = arch->verify_password();
        CHECK(!v.has_value());
        CHECK(v.error().code == ErrorCode::WrongPassword ||
              (bad_pw == "wrong!" && v.error().code == ErrorCode::LimitExceeded));
        const auto t = arch->test_all();
        CHECK(!t.has_value());
        if (bad_pw == "wrong!") {
            CHECK(t.error().code == ErrorCode::WrongPassword ||
                  t.error().code == ErrorCode::LimitExceeded);
        } else {
            CHECK_EQ(t.error().code, ErrorCode::WrongPassword);
        }
    }

    // Wrong and right password on encrypted PPMd solid archive
    {
        auto bad = Archive::open(rar4_data_dir() / "enc-ppmd-solid.rar", make_opts(kPwWrong));
        CHECK(bad.has_value());
        const auto v_bad = bad->verify_password();
        CHECK(!v_bad.has_value());
        CHECK_EQ(v_bad.error().code, ErrorCode::WrongPassword);

        auto good = Archive::open(rar4_data_dir() / "enc-ppmd-solid.rar", make_opts(kPwMain));
        CHECK(good.has_value());
        CHECK(good->verify_password().has_value());
    }

    {
        auto good = Archive::open(rar4_data_dir() / "enc.rar", make_opts(kPwMain));
        CHECK(good.has_value());
        CHECK(good->verify_password().has_value());
    }
}

TEST_CASE("rar4_encrypted_headers") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    const auto path = rar4_data_dir() / "enc-headers.rar";

    auto no_pw = Archive::open(path);
    CHECK(!no_pw.has_value());
    CHECK_EQ(no_pw.error().code, ErrorCode::PasswordRequired);

    auto bad_pw = Archive::open(path, make_opts(kPwHeadersBad));
    CHECK(!bad_pw.has_value());
    CHECK_EQ(bad_pw.error().code, ErrorCode::WrongPassword);

    auto ok = Archive::open(path, make_opts(kPwHeaders));
    CHECK(ok.has_value());
    CHECK(ok->has_encrypted_headers());
    CHECK(ok->needs_password());
    CHECK(ok->verify_password().has_value());

    check_archive("enc-headers.rar", kPwHeaders, 3u);
}

TEST_CASE("rar4_multivolume_sets_and_middle_volume_open") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }

    // New-style .partN.rar opened from any volume
    for (const std::string_view v : {"vol-new.part1.rar", "vol-new.part2.rar", "vol-new.part3.rar"}) {
        auto arch = Archive::open(rar4_data_dir() / u8_path(v));
        if (!arch) {
            unrarun::test::fail(std::string("Archive::open failed: ") + std::string(v),
                                __FILE__, __LINE__, arch.error().message);
        }
        CHECK(arch->is_multi_volume());
        CHECK_EQ(arch->volume_count(), 3u);
        check_archive(v, std::nullopt, 1u);
    }

    // Old-style .rar/.r00 opened from either volume
    for (const std::string_view v : {"vol-old.rar", "vol-old.r00"}) {
        auto arch = Archive::open(rar4_data_dir() / u8_path(v));
        CHECK(arch.has_value());
        CHECK(arch->is_multi_volume());
        check_archive(v, std::nullopt, 1u);
    }

    // Encrypted multi-volume new-style .partN.rar (per-volume salt)
    for (const std::string_view v : {"vol-enc.part1.rar", "vol-enc.part2.rar", "vol-enc.part3.rar"}) {
        check_archive(v, kPwVolume, 1u);
    }

    // Encrypted headers multi-volume old-style .rar/.r00
    for (const std::string_view v : {"vol-enc-headers.rar", "vol-enc-headers.r00"}) {
        const auto p = rar4_data_dir() / u8_path(v);
        auto no_pw = Archive::open(p);
        CHECK(!no_pw.has_value());
        CHECK_EQ(no_pw.error().code, ErrorCode::PasswordRequired);
        check_archive(v, kPwVolume, 1u);
    }

    // Missing middle volume lists entries but fails cleanly on extraction
    {
        unrarun::test::ScopedTempDir tmp("unrarun_rar4_missing_vol");
        for (const std::string_view v : {"vol-new.part1.rar", "vol-new.part3.rar"}) {
            std::filesystem::copy_file(rar4_data_dir() / u8_path(v), tmp.path() / u8_path(v));
        }
        auto arch = Archive::open(tmp.path() / "vol-new.part1.rar");
        CHECK(arch.has_value());
        const auto entries = arch->entries();
        CHECK(std::any_of(entries.begin(), entries.end(),
                          [](const EntryInfo& e) { return e.name == kNameBuyuk; }));
        CHECK(!arch->test_all().has_value());
    }
}

TEST_CASE("rar4_solid_random_access_read_entry") {
    if (!ensure_rar4_fixtures()) {
        SKIP("third_party/rarchive/tests/data/rar4 fixtures not present");
    }
    auto check_last_file = [](std::string_view filename) {
        auto arch = Archive::open(rar4_data_dir() / u8_path(filename));
        if (!arch) {
            unrarun::test::fail(std::string("Archive::open failed: ") + std::string(filename),
                                __FILE__, __LINE__, arch.error().message);
        }
        const auto entries = arch->entries();
        for (std::size_t i = entries.size(); i > 0; --i) {
            const std::size_t idx = i - 1;
            if (!entries[idx].is_directory && !entries[idx].is_link) {
                check_read_entry_matches_source(filename, idx, entries[idx].name);
                return;
            }
        }
        unrarun::test::fail("no regular file found", __FILE__, __LINE__, filename);
    };

    check_last_file("lz-solid.rar");
    check_last_file("ppmd-solid.rar");
    check_last_file("filters-solid.rar");
    check_last_file("v20-solid.rar");
    check_last_file("v15-solid.rar");
}

TEST_CASE("rar4_rar13_signature_rejected") {
    const std::vector<std::byte> old_sig = {
        std::byte{'R'}, std::byte{'E'}, std::byte{'~'}, std::byte{'^'},
        std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
        std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
        std::byte{0}, std::byte{0},
    };
    auto stream = std::make_shared<MemoryStream>(old_sig);
    auto res = Archive::open(stream);
    CHECK(!res.has_value());
    CHECK_EQ(res.error().code, ErrorCode::UnsupportedFormat);
}

UNRARUN_TEST_MAIN()

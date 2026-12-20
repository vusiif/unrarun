// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"
#include "crypto/crypto_backend.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace unrarun;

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
    unrarun::detail::write_le32(buf.data(), v);
    dst.insert(dst.end(), buf.begin(), buf.end());
}

void append_rar5_block(std::vector<std::byte>& archive, const std::vector<std::byte>& body) {
    std::vector<std::byte> size_vint;
    append_vint(size_vint, body.size());
    std::uint32_t crc = 0;
    crc = unrarun::detail::crc32_update(crc, size_vint);
    crc = unrarun::detail::crc32_update(crc, body);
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

void append_main_header(std::vector<std::byte>& archive) {
    std::vector<std::byte> body;
    append_vint(body, 1);
    append_vint(body, 0);
    append_vint(body, 0);
    append_rar5_block(archive, body);
}

void append_end_header(std::vector<std::byte>& archive) {
    std::vector<std::byte> body;
    append_vint(body, 5);
    append_vint(body, 0);
    append_vint(body, 0);
    append_rar5_block(archive, body);
}

void append_encrypted_stored_no_check(
    std::vector<std::byte>& archive,
    std::string_view name,
    std::string_view password,
    std::uint8_t kdf_log,
    std::span<const std::uint8_t, 16> salt,
    std::span<const std::uint8_t, 16> iv,
    std::span<const std::byte> ciphertext,
    std::uint64_t unpacked_size) {
    const auto& crypto = unrarun::detail::default_crypto_backend();
    const std::span<const std::uint8_t> pw_bytes(
        reinterpret_cast<const std::uint8_t*>(password.data()), password.size());
    auto keys = crypto.derive_rar5_keys(pw_bytes, salt, kdf_log, 20u);
    CHECK(keys.has_value());

    std::vector<std::uint8_t> plain(ciphertext.size());
    for (std::size_t i = 0; i < ciphertext.size(); ++i) {
        plain[i] = static_cast<std::uint8_t>(ciphertext[i]);
    }
    if (!plain.empty()) {
        std::array<std::uint8_t, 16> iv_copy{};
        std::copy(iv.begin(), iv.end(), iv_copy.begin());
        crypto.aes256_cbc_decrypt_inplace(keys->aes_key, iv_copy, plain);
    }
    const std::uint32_t plain_crc = crypto.crc32_update(
        0u, std::span<const std::uint8_t>(plain.data(), static_cast<std::size_t>(unpacked_size)));

    // File encryption extra record with eflags=0 (no password_check, no tweaked checksums)
    std::vector<std::byte> extra_rec;
    append_vint(extra_rec, 1); // EXTRA_ENCRYPTION
    append_vint(extra_rec, 0); // encryption version 0
    append_vint(extra_rec, 0); // eflags = 0 (no password check)
    extra_rec.push_back(static_cast<std::byte>(kdf_log));
    for (std::uint8_t b : salt) extra_rec.push_back(static_cast<std::byte>(b));
    for (std::uint8_t b : iv) extra_rec.push_back(static_cast<std::byte>(b));

    std::vector<std::byte> extra_area;
    append_vint(extra_area, extra_rec.size());
    extra_area.insert(extra_area.end(), extra_rec.begin(), extra_rec.end());

    std::vector<std::byte> body;
    append_vint(body, 2); // kRar5HeaderFile
    append_vint(body, 0x01u | 0x02u); // extra area + data area
    append_vint(body, extra_area.size());
    append_vint(body, ciphertext.size());
    append_vint(body, 0x04u); // CRC32 present
    append_vint(body, unpacked_size);
    append_vint(body, 0); // attributes
    append_le32(body, plain_crc);
    append_vint(body, 0); // comp_info (store)
    append_vint(body, 0); // host_os
    append_vint(body, name.size());
    for (char c : name) body.push_back(static_cast<std::byte>(c));
    body.insert(body.end(), extra_area.begin(), extra_area.end());

    append_rar5_block(archive, body);
    archive.insert(archive.end(), ciphertext.begin(), ciphertext.end());
}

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
            ExtractOptions par_opts;
            par_opts.threads = 4u;
            auto tp = bad->test_all(par_opts);
            CHECK(!tp.has_value());
            CHECK_EQ(tp.error().code, ErrorCode::WrongPassword);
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
    ExtractOptions par_ok_opts;
    par_ok_opts.threads = 4u;
    auto tp = arch.test_all(par_ok_opts);
    if (!tp) {
        unrarun::test::fail("parallel test_all failed", __FILE__, __LINE__, tp.error().message);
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
    CHECK_EQ(extracted.size(), checked);
}

} // namespace

TEST_CASE("rar5_encrypted_files_per_entry") {
    const auto dir = unrarun::test::rarchive_data_dir() / "generated";
    if (!std::filesystem::exists(dir / "enc-files.rar")) SKIP("missing fixture: generated/enc-files.rar");

    verify_encrypted_archive_matches_dir(dir / "enc-files.rar", dir / "src", "şifre 123", false);
}

TEST_CASE("rar5_encrypted_solid_with_encrypted_headers") {
    const auto dir = unrarun::test::rarchive_data_dir() / "generated";
    if (!std::filesystem::exists(dir / "enc-solid-headers.rar")) SKIP("missing fixture: generated/enc-solid-headers.rar");

    verify_encrypted_archive_matches_dir(dir / "enc-solid-headers.rar", dir / "src", "şifre 123", true);
}

TEST_CASE("rar5_multivolume_solid_encrypted_headers") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-enc.part1.rar")) SKIP("missing fixture: volumes/vol-enc.part1.rar");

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
    if (!std::filesystem::exists(dir / "vol-pw.part1.rar")) SKIP("missing fixture: volumes/vol-pw.part1.rar");

    verify_encrypted_archive_matches_dir(dir / "vol-pw.part1.rar", dir / "src", "parça şifresi", false);
}

TEST_CASE("rar5_multivolume_winrar712_solid_tweaked_blake2sp") {
    const auto dir = unrarun::test::rarchive_data_dir() / "volumes";
    if (!std::filesystem::exists(dir / "vol-pw-b2.part1.rar")) SKIP("missing fixture: volumes/vol-pw-b2.part1.rar");

    verify_encrypted_archive_matches_dir(dir / "vol-pw-b2.part1.rar", dir / "src", "parça şifresi", false);
}

TEST_CASE("rar5_encrypted_without_password_check_rejects_wrong_password") {
    constexpr std::string_view kGoodPw = "correct-pw-no-check";
    constexpr std::uint8_t kKdfLog = 4u;
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 16> iv{};
    for (std::size_t i = 0; i < salt.size(); ++i) {
        salt[i] = static_cast<std::uint8_t>(0x10u + i);
        iv[i] = static_cast<std::uint8_t>(0xA0u + i);
    }
    std::array<std::byte, 32> ciphertext{};
    for (std::size_t i = 0; i < ciphertext.size(); ++i) {
        ciphertext[i] = static_cast<std::byte>(0x5Au ^ static_cast<std::uint8_t>(i * 7u));
    }

    auto buf = make_rar5_prefix();
    append_main_header(buf);
    // Include an empty encrypted entry first so verify_password() must skip it and probe a non-empty entry.
    append_encrypted_stored_no_check(buf, "empty.bin", kGoodPw, kKdfLog, salt, iv, {}, 0u);
    append_encrypted_stored_no_check(buf, "secret1.bin", kGoodPw, kKdfLog, salt, iv, ciphertext, ciphertext.size());
    append_encrypted_stored_no_check(buf, "secret2.bin", kGoodPw, kKdfLog, salt, iv, ciphertext, ciphertext.size());
    append_end_header(buf);

    // Wrong password rejected by verify_password() and parallel test_all(threads=4)
    {
        OpenOptions bad_opts;
        bad_opts.password = "wrong-pw-no-check";
        auto bad = Archive::open(std::make_shared<MemoryStream>(buf), bad_opts);
        CHECK(bad.has_value());
        CHECK(bad->needs_password());
        auto vp = bad->verify_password();
        CHECK(!vp.has_value());
        CHECK_EQ(vp.error().code, ErrorCode::WrongPassword);
        ExtractOptions par_opts;
        par_opts.threads = 4u;
        auto tp = bad->test_all(par_opts);
        CHECK(!tp.has_value());
        CHECK_EQ(tp.error().code, ErrorCode::WrongPassword);
    }

    // Correct password succeeds in verify_password() and parallel test_all(threads=4)
    {
        OpenOptions ok_opts;
        ok_opts.password = std::string(kGoodPw);
        auto ok = Archive::open(std::make_shared<MemoryStream>(buf), ok_opts);
        CHECK(ok.has_value());
        CHECK(ok->verify_password().has_value());
        ExtractOptions par_opts;
        par_opts.threads = 4u;
        CHECK(ok->test_all(par_opts).has_value());
    }
}

UNRARUN_TEST_MAIN()

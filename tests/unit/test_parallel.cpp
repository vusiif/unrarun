// SPDX-License-Identifier: GPL-3.0-or-later
#include "test_framework.hpp"

#include "core/endian.hpp"
#include "crypto/crc32.hpp"
#include "format/format_reader.hpp"
#include "io/volume_set.hpp"

#include <unrarun/unrarun.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace {

// UTF-8 passwords stored via hex escapes so builds stay locale/codepage independent.
constexpr const char* kPwGenerated = "\xC5\x9F" "ifre 123";          // şifre 123
constexpr const char* kPwVolumes = "par\xC3\xA7" "a \xC5\x9F" "ifresi"; // parça şifresi
constexpr const char* kPwRar4Enc = "parola \xE2\x9C\x93 123";       // parola ✓ 123

std::filesystem::path require_fixture_dir() {
    const auto dir = unrarun::test::rarchive_data_dir();
    if (!std::filesystem::exists(dir)) {
        SKIP("third_party/rarchive/tests/data not present");
    }
    return dir;
}

unrarun::Archive open_archive_or_fail(
    const std::filesystem::path& path,
    std::optional<std::string> password = std::nullopt,
    unrarun::DecodeLimits limits = {}) {
    unrarun::OpenOptions opts;
    opts.password = std::move(password);
    opts.limits = limits;
    auto res = unrarun::Archive::open(path, opts);
    CHECK(res.has_value());
    return std::move(*res);
}

struct ExtractedTree {
    std::set<std::filesystem::path> dirs;
    std::map<std::filesystem::path, std::vector<std::byte>> files;
};

ExtractedTree collect_tree(const std::filesystem::path& root) {
    ExtractedTree tree;
    std::error_code ec;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root, ec)) {
        CHECK(!ec);
        const auto rel = entry.path().lexically_relative(root);
        if (entry.is_directory(ec)) {
            CHECK(!ec);
            tree.dirs.insert(rel);
        } else if (entry.is_regular_file(ec)) {
            CHECK(!ec);
            tree.files.emplace(rel, unrarun::test::read_file_bytes(entry.path()));
        }
    }
    CHECK(!ec);
    return tree;
}

bool has_leftover_temp_files(const std::filesystem::path& root) {
    std::error_code ec;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root, ec)) {
        CHECK(!ec);
        const std::string name = entry.path().filename().string();
        if (name.starts_with(".unrarun_tmp_")) {
            return true;
        }
    }
    CHECK(!ec);
    return false;
}

void verify_extract_matches_single_threaded(
    const std::filesystem::path& archive_path,
    std::optional<std::string> password = std::nullopt,
    std::uint32_t parallel_threads = 4u) {
    unrarun::test::ScopedTempDir dir_seq("unrarun_par_seq");
    unrarun::test::ScopedTempDir dir_par("unrarun_par_mt");

    {
        auto arch = open_archive_or_fail(archive_path, password);
        unrarun::ExtractOptions opts;
        opts.threads = 1u;
        opts.overwrite_existing = true;
        auto res = arch.extract_all(dir_seq.path(), opts);
        CHECK(res.has_value());
    }
    {
        auto arch = open_archive_or_fail(archive_path, password);
        unrarun::ExtractOptions opts;
        opts.threads = parallel_threads;
        opts.overwrite_existing = true;
        auto res = arch.extract_all(dir_par.path(), opts);
        CHECK(res.has_value());
    }

    CHECK(!has_leftover_temp_files(dir_par.path()));
    const ExtractedTree seq_tree = collect_tree(dir_seq.path());
    const ExtractedTree par_tree = collect_tree(dir_par.path());
    CHECK_EQ(seq_tree.dirs.size(), par_tree.dirs.size());
    CHECK(seq_tree.dirs == par_tree.dirs);
    CHECK_EQ(seq_tree.files.size(), par_tree.files.size());
    for (const auto& [rel, seq_bytes] : seq_tree.files) {
        const auto it = par_tree.files.find(rel);
        CHECK(it != par_tree.files.end());
        CHECK_EQ(seq_bytes.size(), it->second.size());
        CHECK(seq_bytes == it->second);
    }
}

void verify_test_all_thread_counts(
    const std::filesystem::path& archive_path,
    std::optional<std::string> password = std::nullopt) {
    constexpr std::array<std::uint32_t, 5> kThreadCounts{1u, 0u, 2u, 4u, 8u};
    for (const std::uint32_t threads : kThreadCounts) {
        auto arch = open_archive_or_fail(archive_path, password);
        unrarun::ExtractOptions opts;
        opts.threads = threads;
        auto res = arch.test_all(opts);
        CHECK(res.has_value());
    }
}

void syn_append_vint(std::vector<std::byte>& dst, std::uint64_t v) {
    do {
        auto b = static_cast<std::uint8_t>(v & 0x7Fu);
        v >>= 7u;
        if (v != 0u) {
            b |= 0x80u;
        }
        dst.push_back(static_cast<std::byte>(b));
    } while (v != 0u);
}

void syn_append_le32(std::vector<std::byte>& dst, std::uint32_t v) {
    std::array<std::byte, 4> buf{};
    unrarun::detail::write_le32(buf.data(), v);
    dst.insert(dst.end(), buf.begin(), buf.end());
}

void syn_append_block(std::vector<std::byte>& archive, const std::vector<std::byte>& body) {
    std::vector<std::byte> size_vint;
    syn_append_vint(size_vint, body.size());
    std::uint32_t crc = 0;
    crc = unrarun::detail::crc32_update(crc, size_vint);
    crc = unrarun::detail::crc32_update(crc, body);
    syn_append_le32(archive, crc);
    archive.insert(archive.end(), size_vint.begin(), size_vint.end());
    archive.insert(archive.end(), body.begin(), body.end());
}

std::vector<std::byte> syn_rar5_begin() {
    std::vector<std::byte> out = {
        std::byte{0x52}, std::byte{0x61}, std::byte{0x72}, std::byte{0x21},
        std::byte{0x1A}, std::byte{0x07}, std::byte{0x01}, std::byte{0x00},
    };
    std::vector<std::byte> main_body;
    syn_append_vint(main_body, 1u);
    syn_append_vint(main_body, 0u);
    syn_append_vint(main_body, 0u);
    syn_append_block(out, main_body);
    return out;
}

void syn_rar5_add_dir(
    std::vector<std::byte>& archive,
    std::string_view name,
    std::optional<std::uint32_t> mtime_unix = std::nullopt) {
    std::vector<std::byte> body;
    syn_append_vint(body, 2u);
    syn_append_vint(body, 0u);
    std::uint64_t fflags = 0x01u;
    if (mtime_unix.has_value()) {
        fflags |= 0x02u;
    }
    syn_append_vint(body, fflags);
    syn_append_vint(body, 0u);
    syn_append_vint(body, 0u);
    if (mtime_unix.has_value()) {
        syn_append_le32(body, *mtime_unix);
    }
    syn_append_vint(body, 0u);
    syn_append_vint(body, 0u);
    syn_append_vint(body, name.size());
    for (char c : name) {
        body.push_back(static_cast<std::byte>(c));
    }
    syn_append_block(archive, body);
}

void syn_rar5_add_file(
    std::vector<std::byte>& archive,
    std::string_view name,
    std::span<const std::byte> payload,
    std::optional<std::uint32_t> mtime_unix = std::nullopt) {
    const std::uint32_t crc = unrarun::detail::crc32_bytes(payload);
    std::vector<std::byte> body;
    syn_append_vint(body, 2u);
    syn_append_vint(body, 0x02u);
    syn_append_vint(body, payload.size());
    std::uint64_t fflags = 0x04u;
    if (mtime_unix.has_value()) {
        fflags |= 0x02u;
    }
    syn_append_vint(body, fflags);
    syn_append_vint(body, payload.size());
    syn_append_vint(body, 0u);
    if (mtime_unix.has_value()) {
        syn_append_le32(body, *mtime_unix);
    }
    syn_append_le32(body, crc);
    syn_append_vint(body, 0u);
    syn_append_vint(body, 0u);
    syn_append_vint(body, name.size());
    for (char c : name) {
        body.push_back(static_cast<std::byte>(c));
    }
    syn_append_block(archive, body);
    archive.insert(archive.end(), payload.begin(), payload.end());
}

void syn_rar5_finish(std::vector<std::byte>& archive) {
    std::vector<std::byte> end_body;
    syn_append_vint(end_body, 5u);
    syn_append_vint(end_body, 0u);
    syn_append_vint(end_body, 0u);
    syn_append_block(archive, end_body);
}

std::vector<std::byte> make_pattern(std::size_t size, std::uint8_t seed) {
    std::vector<std::byte> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<std::byte>((seed + i * 31u) & 0xFFu);
    }
    return out;
}

std::optional<std::int64_t> query_mtime_unix(const std::filesystem::path& path) {
#ifdef _WIN32
    struct _stat64 st{};
    if (::_wstat64(path.c_str(), &st) != 0) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(st.st_mtime);
#else
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(st.st_mtime);
#endif
}

// Helper to overwrite the stack frame previously occupied by a destroyed local atomic.
#if defined(_MSC_VER) && !defined(__clang__)
__declspec(noinline)
#else
__attribute__((noinline))
#endif
void clobber_stack_frame() {
    volatile std::uint8_t scratch[512]{};
    for (std::size_t i = 0; i < 512u; ++i) {
        scratch[i] = 0xFFu;
    }
    (void)scratch[0];
}

unrarun::Archive open_with_scoped_cancel_flag(
    const std::filesystem::path& path,
    std::optional<std::string> password) {
    unrarun::Archive arch = [&]() {
        std::atomic<bool> local_cancel{false};
        unrarun::OpenOptions open_opts;
        open_opts.password = std::move(password);
        open_opts.cancel_flag = &local_cancel;
        auto res = unrarun::Archive::open(path, open_opts);
        CHECK(res.has_value());
        return std::move(*res);
    }();
    clobber_stack_frame();
    return arch;
}

} // namespace

TEST_CASE("parallel_nonsolid_rar5_and_rar4_test_all") {
    const auto data = require_fixture_dir();
    verify_test_all_thread_counts(data / "generated" / "enc-files.rar", std::string(kPwGenerated));
    verify_test_all_thread_counts(data / "rar4" / "lz.rar");
    verify_test_all_thread_counts(data / "rar4" / "ppmd.rar");
    verify_test_all_thread_counts(data / "rar4" / "filters.rar");
}

TEST_CASE("parallel_nonsolid_rar5_and_rar4_extract_bit_exact") {
    const auto data = require_fixture_dir();
    verify_extract_matches_single_threaded(data / "generated" / "enc-files.rar", std::string(kPwGenerated), 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "lz.rar", std::nullopt, 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "ppmd.rar", std::nullopt, 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "filters.rar", std::nullopt, 4u);
}

TEST_CASE("parallel_solid_archives_fallback_cleanly") {
    const auto data = require_fixture_dir();
    verify_test_all_thread_counts(data / "rar4" / "lz-solid.rar");
    verify_test_all_thread_counts(data / "rar4" / "ppmd-solid.rar");
    verify_test_all_thread_counts(data / "generated" / "enc-solid-headers.rar", std::string(kPwGenerated));

    verify_extract_matches_single_threaded(data / "rar4" / "lz-solid.rar", std::nullopt, 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "ppmd-solid.rar", std::nullopt, 4u);
    verify_extract_matches_single_threaded(data / "generated" / "enc-solid-headers.rar", std::string(kPwGenerated), 4u);
}

TEST_CASE("parallel_multivolume_and_encrypted_archives") {
    const auto data = require_fixture_dir();
    verify_test_all_thread_counts(data / "volumes" / "vol.part1.rar");
    verify_test_all_thread_counts(data / "volumes" / "vol-pw.part1.rar", std::string(kPwVolumes));
    verify_test_all_thread_counts(data / "rar4" / "enc.rar", std::string(kPwRar4Enc));
    verify_test_all_thread_counts(data / "rar4" / "vol-new.part1.rar");
    verify_test_all_thread_counts(data / "rar4" / "vol-enc.part1.rar", std::string(kPwVolumes));

    verify_extract_matches_single_threaded(data / "volumes" / "vol.part1.rar", std::nullopt, 4u);
    verify_extract_matches_single_threaded(data / "volumes" / "vol-pw.part1.rar", std::string(kPwVolumes), 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "enc.rar", std::string(kPwRar4Enc), 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "vol-new.part1.rar", std::nullopt, 4u);
    verify_extract_matches_single_threaded(data / "rar4" / "vol-enc.part1.rar", std::string(kPwVolumes), 4u);
}

TEST_CASE("parallel_memory_stream_archive") {
    const auto data = require_fixture_dir();
    for (const auto& [rel, pw] : std::vector<std::pair<std::filesystem::path, std::optional<std::string>>>{
             {std::filesystem::path("rar4") / "lz.rar", std::nullopt},
             {std::filesystem::path("generated") / "enc-files.rar", std::string(kPwGenerated)},
         }) {
        const auto bytes = unrarun::test::read_file_bytes(data / rel);
        auto stream = std::make_shared<unrarun::MemoryStream>(bytes);
        unrarun::OpenOptions open_opts;
        open_opts.password = pw;
        auto arch_res = unrarun::Archive::open(stream, open_opts);
        CHECK(arch_res.has_value());

        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        CHECK(arch_res->test_all(ext_opts).has_value());

        unrarun::test::ScopedTempDir dir_par("unrarun_par_mem");
        CHECK(arch_res->extract_all(dir_par.path(), ext_opts).has_value());
        CHECK(!has_leftover_temp_files(dir_par.path()));
    }
}

TEST_CASE("parallel_enforces_max_total_unpacked_bytes") {
    const auto data = require_fixture_dir();
    for (const auto& [rel, pw] : std::vector<std::pair<std::filesystem::path, std::optional<std::string>>>{
             {std::filesystem::path("rar4") / "lz.rar", std::nullopt},
             {std::filesystem::path("generated") / "enc-files.rar", std::string(kPwGenerated)},
         }) {
        std::uint64_t total_unpacked = 0u;
        std::uint64_t max_single = 0u;
        {
            auto probe = open_archive_or_fail(data / rel, pw);
            for (const auto& e : probe.entries()) {
                if (!e.is_directory && !e.is_link) {
                    total_unpacked += e.unpacked_size;
                    max_single = std::max(max_single, e.unpacked_size);
                }
            }
        }
        CHECK(total_unpacked > 0u);

        unrarun::DecodeLimits lim;
        lim.max_total_unpacked_bytes = (max_single < total_unpacked) ? (total_unpacked - 1u) : (total_unpacked / 2u);
        auto arch = open_archive_or_fail(data / rel, pw, lim);

        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        auto res = arch.test_all(ext_opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, unrarun::ErrorCode::LimitExceeded);
    }
}

TEST_CASE("parallel_respects_cancel_flag") {
    const auto data = require_fixture_dir();
    std::atomic<bool> cancel{true};
    for (const auto& [rel, pw] : std::vector<std::pair<std::filesystem::path, std::optional<std::string>>>{
             {std::filesystem::path("rar4") / "lz.rar", std::nullopt},
             {std::filesystem::path("generated") / "enc-files.rar", std::string(kPwGenerated)},
         }) {
        auto arch = open_archive_or_fail(data / rel, pw);
        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        ext_opts.cancel_flag = &cancel;

        auto test_res = arch.test_all(ext_opts);
        CHECK(!test_res.has_value());
        CHECK_EQ(test_res.error().code, unrarun::ErrorCode::Cancelled);

        unrarun::test::ScopedTempDir dir("unrarun_par_cancel");
        auto ext_res = arch.extract_all(dir.path(), ext_opts);
        CHECK(!ext_res.has_value());
        CHECK_EQ(ext_res.error().code, unrarun::ErrorCode::Cancelled);
        CHECK(!has_leftover_temp_files(dir.path()));
    }
}

TEST_CASE("parallel_wrong_password_leaves_no_temp_files") {
    const auto data = require_fixture_dir();
    for (const auto& rel : std::vector<std::filesystem::path>{
             std::filesystem::path("generated") / "enc-files.rar",
             std::filesystem::path("rar4") / "enc.rar",
         }) {
        auto arch = open_archive_or_fail(data / rel, std::string("wrong-password-123"));
        unrarun::test::ScopedTempDir dir("unrarun_par_wrongpw");

        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        auto res = arch.extract_all(dir.path(), ext_opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, unrarun::ErrorCode::WrongPassword);
        CHECK(!has_leftover_temp_files(dir.path()));
        const ExtractedTree tree = collect_tree(dir.path());
        CHECK(tree.files.empty());
        CHECK(tree.dirs.empty());
    }
}

TEST_CASE("parallel_open_cancel_flag_not_dangling_c1") {
    const auto data = require_fixture_dir();
    for (const auto& [rel, pw] : std::vector<std::pair<std::filesystem::path, std::optional<std::string>>>{
             {std::filesystem::path("rar4") / "enc.rar", std::string(kPwRar4Enc)},
             {std::filesystem::path("generated") / "enc-files.rar", std::string(kPwGenerated)},
         }) {
        auto arch = open_with_scoped_cancel_flag(data / rel, pw);
        CHECK(arch.verify_password().has_value());

        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        CHECK(arch.test_all(ext_opts).has_value());

        unrarun::test::ScopedTempDir dir("unrarun_par_c1");
        CHECK(arch.extract_all(dir.path(), ext_opts).has_value());
        CHECK(!has_leftover_temp_files(dir.path()));
    }
}

TEST_CASE("parallel_mid_flight_cancel_cleans_temp_files") {
    class CancellingStream final : public unrarun::SeekableStream {
    public:
        CancellingStream(std::vector<std::byte> bytes, std::atomic<bool>& cancel)
            : inner_(std::move(bytes)), cancel_(cancel) {}

        void arm(std::uint64_t trigger_reads) noexcept {
            read_count_.store(0u, std::memory_order_relaxed);
            trigger_reads_.store(trigger_reads, std::memory_order_relaxed);
            armed_.store(true, std::memory_order_release);
        }

        unrarun::Result<std::size_t> read(std::span<std::byte> out) override {
            if (armed_.load(std::memory_order_acquire)) {
                const std::uint64_t count = read_count_.fetch_add(1u, std::memory_order_relaxed) + 1u;
                if (count >= trigger_reads_.load(std::memory_order_relaxed)) {
                    cancel_.store(true, std::memory_order_relaxed);
                }
            }
            return inner_.read(out);
        }

        unrarun::VoidResult seek(std::uint64_t offset) override { return inner_.seek(offset); }
        unrarun::Result<std::uint64_t> tell() const override { return inner_.tell(); }
        unrarun::Result<std::uint64_t> size() const override { return inner_.size(); }

    private:
        unrarun::MemoryStream inner_;
        std::atomic<bool>& cancel_;
        std::atomic<bool> armed_{false};
        std::atomic<std::uint64_t> read_count_{0u};
        std::atomic<std::uint64_t> trigger_reads_{0u};
    };

    auto raw = syn_rar5_begin();
    for (int i = 0; i < 16; ++i) {
        const auto payload = make_pattern(32768u, static_cast<std::uint8_t>(i));
        syn_rar5_add_file(raw, "chunk/file_" + std::to_string(i) + ".bin", payload);
    }
    syn_rar5_finish(raw);

    std::atomic<bool> cancel{false};
    auto stream = std::make_shared<CancellingStream>(std::move(raw), cancel);
    auto arch_res = unrarun::Archive::open(stream);
    CHECK(arch_res.has_value());

    stream->arm(2u);
    unrarun::test::ScopedTempDir dir("unrarun_par_midcancel");
    unrarun::ExtractOptions ext_opts;
    ext_opts.threads = 4u;
    ext_opts.cancel_flag = &cancel;
    auto ext_res = arch_res->extract_all(dir.path(), ext_opts);
    CHECK(cancel.load(std::memory_order_relaxed));
    CHECK(!ext_res.has_value());
    CHECK_EQ(ext_res.error().code, unrarun::ErrorCode::Cancelled);
    CHECK(!has_leftover_temp_files(dir.path()));
}

TEST_CASE("parallel_extract_all_total_budget_exact_boundary_no_dirs") {
    auto raw = syn_rar5_begin();
    const auto p1 = make_pattern(128u, 11u);
    const auto p2 = make_pattern(256u, 22u);
    syn_rar5_add_dir(raw, "dir_a");
    syn_rar5_add_file(raw, "dir_a/one.bin", p1);
    syn_rar5_add_dir(raw, "dir_b");
    syn_rar5_add_file(raw, "dir_b/two.bin", p2);
    syn_rar5_finish(raw);

    const std::uint64_t total = static_cast<std::uint64_t>(p1.size() + p2.size());

    // Exact budget == total passes.
    {
        auto stream = std::make_shared<unrarun::MemoryStream>(raw);
        unrarun::OpenOptions open_opts;
        open_opts.limits.max_total_unpacked_bytes = total;
        auto arch = unrarun::Archive::open(stream, open_opts);
        CHECK(arch.has_value());

        unrarun::test::ScopedTempDir dir("unrarun_par_budget_ok");
        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        CHECK(arch->extract_all(dir.path(), ext_opts).has_value());
        CHECK(!has_leftover_temp_files(dir.path()));
        CHECK_EQ(collect_tree(dir.path()).files.size(), std::size_t{2});
    }

    // Exact budget == total - 1 fails with LimitExceeded and creates zero directories (R-8).
    {
        auto stream = std::make_shared<unrarun::MemoryStream>(raw);
        unrarun::OpenOptions open_opts;
        open_opts.limits.max_total_unpacked_bytes = total - 1u;
        auto arch = unrarun::Archive::open(stream, open_opts);
        CHECK(arch.has_value());

        unrarun::test::ScopedTempDir dir("unrarun_par_budget_fail");
        unrarun::ExtractOptions ext_opts;
        ext_opts.threads = 4u;
        auto res = arch->extract_all(dir.path(), ext_opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, unrarun::ErrorCode::LimitExceeded);
        CHECK(!has_leftover_temp_files(dir.path()));
        const ExtractedTree tree = collect_tree(dir.path());
        CHECK(tree.files.empty());
        CHECK(tree.dirs.empty());
    }
}

TEST_CASE("parallel_collision_and_tilde_fallback_match_sequential") {
    const auto p_first = make_pattern(64u, 1u);
    const auto p_second = make_pattern(64u, 2u);

    for (const auto& [name_a, name_b] : std::vector<std::pair<std::string, std::string>>{
             {"dup/File.txt", "dup/file.txt"},
             {"alias/LONGFI~1.TXT", "alias/longfilename.txt"},
         }) {
        auto raw = syn_rar5_begin();
        syn_rar5_add_file(raw, name_a, p_first);
        syn_rar5_add_file(raw, name_b, p_second);
        syn_rar5_finish(raw);

        unrarun::test::ScopedTempDir dir_seq("unrarun_par_col_seq");
        unrarun::test::ScopedTempDir dir_par("unrarun_par_col_mt");

        {
            auto arch = unrarun::Archive::open(std::make_shared<unrarun::MemoryStream>(raw));
            CHECK(arch.has_value());
            unrarun::ExtractOptions opts;
            opts.threads = 1u;
            opts.overwrite_existing = true;
            CHECK(arch->extract_all(dir_seq.path(), opts).has_value());
        }
        {
            auto arch = unrarun::Archive::open(std::make_shared<unrarun::MemoryStream>(raw));
            CHECK(arch.has_value());
            unrarun::ExtractOptions opts;
            opts.threads = 4u;
            opts.overwrite_existing = true;
            CHECK(arch->extract_all(dir_par.path(), opts).has_value());
        }

        CHECK(!has_leftover_temp_files(dir_par.path()));
        const ExtractedTree seq_tree = collect_tree(dir_seq.path());
        const ExtractedTree par_tree = collect_tree(dir_par.path());
        CHECK(seq_tree.dirs == par_tree.dirs);
        CHECK(seq_tree.files == par_tree.files);
    }
}

TEST_CASE("parallel_overwrite_false_and_preserve_mtime") {
    constexpr std::uint32_t kDirMtime = 1690000000u;
    constexpr std::uint32_t kFileMtime = 1700000000u;
    const auto p_a = make_pattern(96u, 5u);
    const auto p_b = make_pattern(112u, 9u);

    auto raw = syn_rar5_begin();
    syn_rar5_add_dir(raw, "sub", kDirMtime);
    syn_rar5_add_file(raw, "sub/a.bin", p_a, kFileMtime);
    syn_rar5_add_file(raw, "sub/b.bin", p_b, kFileMtime);
    syn_rar5_finish(raw);

    // overwrite_existing = false preserves sentinel file and leaves no temp files.
    {
        unrarun::test::ScopedTempDir dir("unrarun_par_no_overwrite");
        std::filesystem::create_directories(dir.path() / "sub");
        const std::vector<std::byte> sentinel = {
            std::byte{'K'}, std::byte{'E'}, std::byte{'E'}, std::byte{'P'},
        };
        {
            std::ofstream ofs(dir.path() / "sub" / "a.bin", std::ios::binary);
            ofs.write(reinterpret_cast<const char*>(sentinel.data()), static_cast<std::streamsize>(sentinel.size()));
            CHECK(ofs.good());
        }

        auto arch = unrarun::Archive::open(std::make_shared<unrarun::MemoryStream>(raw));
        CHECK(arch.has_value());
        unrarun::ExtractOptions opts;
        opts.threads = 4u;
        opts.overwrite_existing = false;
        auto res = arch->extract_all(dir.path(), opts);
        CHECK(!res.has_value());
        CHECK_EQ(res.error().code, unrarun::ErrorCode::IoError);
        CHECK(!has_leftover_temp_files(dir.path()));
        CHECK(unrarun::test::read_file_bytes(dir.path() / "sub" / "a.bin") == sentinel);
    }

    // preserve_mtime = true restores file and directory timestamps under threads = 4.
    {
        unrarun::test::ScopedTempDir dir("unrarun_par_mtime");
        auto arch = unrarun::Archive::open(std::make_shared<unrarun::MemoryStream>(raw));
        CHECK(arch.has_value());
        unrarun::ExtractOptions opts;
        opts.threads = 4u;
        opts.overwrite_existing = true;
        opts.preserve_mtime = true;
        CHECK(arch->extract_all(dir.path(), opts).has_value());
        CHECK(!has_leftover_temp_files(dir.path()));

        const auto mt_a = query_mtime_unix(dir.path() / "sub" / "a.bin");
        const auto mt_b = query_mtime_unix(dir.path() / "sub" / "b.bin");
        const auto mt_dir = query_mtime_unix(dir.path() / "sub");
        CHECK(mt_a.has_value());
        CHECK(mt_b.has_value());
        CHECK(mt_dir.has_value());
        CHECK(std::llabs(*mt_a - static_cast<std::int64_t>(kFileMtime)) <= 2LL);
        CHECK(std::llabs(*mt_b - static_cast<std::int64_t>(kFileMtime)) <= 2LL);
        CHECK(std::llabs(*mt_dir - static_cast<std::int64_t>(kDirMtime)) <= 2LL);
    }
}

TEST_CASE("volume_set_clone_respects_worker_fd_budget") {
    unrarun::test::ScopedTempDir dir("unrarun_vol_budget");
    std::vector<std::filesystem::path> paths;
    constexpr std::size_t kVolumes = 20u;
    paths.reserve(kVolumes);
    for (std::size_t i = 0; i < kVolumes; ++i) {
        const auto p = dir.path() / ("vol_" + std::to_string(i) + ".rar");
        std::ofstream ofs(p, std::ios::binary);
        const char ch = static_cast<char>('A' + (i % 26u));
        ofs.write(&ch, 1);
        CHECK(ofs.good());
        paths.push_back(p);
    }

    unrarun::detail::VolumeSet root(paths);
    constexpr std::array<std::uint32_t, 5> kWorkerCounts{2u, 4u, 8u, 16u, 64u};
    for (const std::uint32_t workers : kWorkerCounts) {
        const std::size_t expected_budget = unrarun::detail::worker_max_open_volumes(workers);
        auto cloned = root.clone_for_worker(nullptr, expected_budget);
        CHECK_EQ(cloned.max_open_volumes(), expected_budget);
        for (std::uint32_t i = 0; i < static_cast<std::uint32_t>(kVolumes); ++i) {
            auto v = cloned.volume(i);
            CHECK(v.has_value());
            CHECK(cloned.open_volume_count() <= cloned.max_open_volumes());
        }
    }
}

UNRARUN_TEST_MAIN()
